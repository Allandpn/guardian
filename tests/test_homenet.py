"""Testes do bloqueio da rede de casa e da Tailscale para guardiões (aparelhos e executor continuam funcionando)."""
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))

from fakepihole import FakePihole
from gwharness import Env
from guardian.executor.runner import ExecConfig, Executor, pair
from guardian.gateway.config import Config
from guardian.gateway.db import Store
from guardian.gateway.homenet import HomeGuard, MSG_HOME, MSG_TAILNET, MSG_UNKNOWN
from guardian.protocol import b64, tailnet

HOME_V4 = "177.10.20.30"
HOME_V4_NEW = "177.10.20.99"
HOME_V6 = "2804:14d:5c80:8a12::42"
HOME_V6_SAME_56 = "2804:14d:5c80:8aff::1234"
OTHER_V6 = "2804:14d:5c80:8b00::1"
EXT_V4 = "189.40.50.60"
EXT_V6 = "2606:4700:4700::1111"


class HomeGuardUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(os.path.join(self.tmp.name, "g.db"))

    def tearDown(self):
        self.store.db.close()
        self.tmp.cleanup()

    def test_fail_closed_before_detection_and_allows_external_after(self):
        g = HomeGuard(self.store, enabled=True, probe=lambda: [])
        self.assertEqual(g.block_reason(EXT_V4), MSG_UNKNOWN)
        self.assertEqual(g.block_reason(EXT_V6), MSG_UNKNOWN)
        self.assertEqual(g.block_reason("100.64.0.7"), MSG_TAILNET)
        self.assertEqual(g.block_reason("fd7a:115c:a1e0::7"), MSG_TAILNET)
        self.assertEqual(g.block_reason("127.0.0.1"), MSG_HOME)
        self.assertEqual(g.block_reason("192.168.1.5"), MSG_HOME)

        # Aprende o IPv4 e o prefixo IPv6 (/56) de casa
        self.assertTrue(g.update([HOME_V4], source="gateway"))
        self.assertTrue(g.update([HOME_V4, HOME_V6], source="executor", replace_v6=True))

        self.assertIsNone(g.block_reason(EXT_V4))
        self.assertIsNone(g.block_reason(EXT_V6))
        self.assertIsNone(g.block_reason(OTHER_V6))
        self.assertEqual(g.block_reason(HOME_V4), MSG_HOME)
        self.assertEqual(g.block_reason(f"::ffff:{HOME_V4}"), MSG_HOME)
        self.assertEqual(g.block_reason(HOME_V6), MSG_HOME)
        self.assertEqual(g.block_reason(HOME_V6_SAME_56), MSG_HOME)
        self.assertEqual(g.block_reason(EXT_V4, {"Tailscale-User-Login": "allan@example.com"}), MSG_TAILNET)

    def test_persists_across_restarts_and_survives_failed_probe(self):
        g = HomeGuard(self.store, enabled=True, probe=lambda: [HOME_V4])
        self.assertTrue(g.refresh())
        g.update([HOME_V6], source="executor", replace_v6=True)

        # Novo HomeGuard no mesmo banco com sonda falhando mantém o último IP salvo
        g2 = HomeGuard(self.store, enabled=True, probe=lambda: [])
        self.assertFalse(g2.refresh())
        self.assertEqual(g2.block_reason(HOME_V4), MSG_HOME)
        self.assertEqual(g2.block_reason(HOME_V6_SAME_56), MSG_HOME)
        self.assertIsNone(g2.block_reason(EXT_V4))

    def test_home_ip_rotation_and_executor_cannot_wipe_gateway_v4(self):
        g = HomeGuard(self.store, enabled=True, probe=lambda: [HOME_V4])
        g.refresh()
        g.update([], source="executor", replace_v6=True)  # executor sem IP não apaga o IPv4 do gateway
        self.assertEqual(g.block_reason(HOME_V4), MSG_HOME)

        # IP de casa muda: novo bloqueado, antigo liberado
        g.update([HOME_V4_NEW], source="gateway")
        self.assertEqual(g.block_reason(HOME_V4_NEW), MSG_HOME)
        self.assertIsNone(g.block_reason(HOME_V4))

    def test_extra_home_nets(self):
        g = HomeGuard(self.store, enabled=True, extra_nets=("198.18.0.0/16", "189.40.50.0/24"), probe=lambda: [])
        self.assertEqual(g.block_reason(EXT_V4), MSG_HOME)
        self.assertIsNone(g.block_reason("189.40.51.1"))

    def test_probe_public_ips_fallback_and_validation(self):
        calls = []

        def fake_open(req, timeout=5.0):
            calls.append(req.full_url)
            if "api4.ipify.org" in req.full_url:
                raise OSError("timeout")
            if "ipv4.icanhazip.com" in req.full_url:
                return io.BytesIO(f"{HOME_V4}\n".encode())
            if "api6.ipify.org" in req.full_url:
                return io.BytesIO(b"100.64.0.1\n")  # lixo/tailnet: tem de ignorar
            if "ipv6.icanhazip.com" in req.full_url:
                return io.BytesIO(f"{HOME_V6}\n".encode())
            raise OSError("inesperado")

        ips = tailnet.probe_public_ips(opener=fake_open)
        self.assertEqual(ips, [HOME_V4, HOME_V6])
        self.assertIn("https://ipv4.icanhazip.com", calls)
        self.assertIn("https://ipv6.icanhazip.com", calls)

    def test_config_from_env_defaults_to_enabled(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            cfg = Config.from_env()
            self.assertTrue(cfg.block_home_network)
            self.assertEqual(cfg.home_v6_prefix, 56)
            self.assertEqual(cfg.home_ip_interval_s, 180)
        with mock.patch.dict(os.environ, {"GATEWAY_ALLOW_HOME": "1", "GATEWAY_HOME_V6_PREFIX": "64"}, clear=True):
            cfg = Config.from_env()
            self.assertFalse(cfg.block_home_network)
            self.assertEqual(cfg.home_v6_prefix, 64)


class HomeNetworkGatewayTests(unittest.TestCase):
    def setUp(self):
        self.env = Env(block_home_network=True, home_ip_interval_s=0)
        self.gw = self.env.srv.gw

    def tearDown(self):
        self.env.close()

    def _register_external(self, name="Gandalf"):
        from guardian.gateway.server import create_invite
        a, c = self.env.auth(), self.env.client()
        token = create_invite(self.env.store, "new_guardian", None, name, 3600)
        ext = {"X-Forwarded-For": EXT_V4}
        st, o, _ = c.call("POST", "/v1/register/options", {"invite": token}, headers=ext)
        self.assertEqual(st, 200, o)
        reg = a.register(b64.dec(o["publicKey"]["challenge"]))
        st, v, _ = c.call("POST", "/v1/register/verify", {"challengeId": o["challengeId"], **reg}, headers=ext)
        self.assertEqual(st, 200, v)
        return c, a, v["guardian"]["id"]

    def test_site_and_guardian_api_blocked_at_home_and_tailnet_but_open_outside(self):
        c = self.env.client()
        # 1. Antes de conhecer o IP de casa: bloqueia até IP externo (fail-closed)
        st, body, r = c.call("GET", "/", headers={"X-Forwarded-For": EXT_V4})
        self.assertEqual(st, 403)
        self.assertIn("text/html", r.getheader("Content-Type"))
        self.assertIn("aguardando identificar", body.decode("utf-8"))
        st, d, _ = c.call("POST", "/v1/auth/options", {}, headers={"X-Forwarded-For": EXT_V4})
        self.assertEqual(st, 403)
        self.assertIn("aguardando identificar", d["error"])
        # /healthz continua livre de qualquer origem (inclusive 127.0.0.1 e Tailnet)
        st, d, _ = c.call("GET", "/healthz")
        self.assertEqual((st, d), (200, {"ok": True}))
        st, d, _ = c.call("GET", "/healthz", headers={"X-Forwarded-For": "100.64.0.7"})
        self.assertEqual((st, d), (200, {"ok": True}))

        # 2. Gateway aprende IPv4 e IPv6 de casa
        self.gw.homenet.update([HOME_V4], source="gateway")
        self.gw.homenet.update([HOME_V6], source="executor", replace_v6=True)

        # De fora funciona: site, cadastro, sessão e APIs
        st, _, _ = c.call("GET", "/", headers={"X-Forwarded-For": EXT_V4})
        self.assertEqual(st, 200)
        st, _, _ = c.call("GET", "/", headers={"X-Forwarded-For": EXT_V6})
        self.assertEqual(st, 200)
        gc, _, _ = self._register_external()
        st, me, _ = gc.call("GET", "/v1/me", headers={"X-Forwarded-For": EXT_V4})
        self.assertEqual(st, 200, me)

        # Mesmo com cookie de sessão válido, dentro de casa ou na Tailnet é barrado em tudo
        for bad_headers in (
            {"X-Forwarded-For": HOME_V4},
            {"X-Forwarded-For": f"{EXT_V4}, {HOME_V4}"},  # tentativa de forjar XFF
            {"X-Forwarded-For": HOME_V6},
            {"X-Forwarded-For": HOME_V6_SAME_56},
            {"X-Forwarded-For": "100.64.0.9"},
            {"X-Forwarded-For": "fd7a:115c:a1e0::9"},
            {"X-Forwarded-For": EXT_V4, "Tailscale-User-Login": "allan@example.com"},
            {},  # 127.0.0.1 sem XFF
        ):
            st, body, r = gc.call("GET", "/", headers=bad_headers)
            self.assertEqual(st, 403, f"esperava 403 em / para {bad_headers}")
            self.assertIn("text/html", r.getheader("Content-Type"))
            self.assertIn("Acesso bloqueado", body.decode("utf-8"))
            st, _, _ = gc.call("GET", "/app.js", headers=bad_headers)
            self.assertEqual(st, 403, f"esperava 403 em /app.js para {bad_headers}")
            st, _, _ = gc.call("GET", "/v1/me", headers=bad_headers)
            self.assertEqual(st, 403, f"esperava 403 em /v1/me para {bad_headers}")
            st, _, _ = gc.call("GET", "/v1/devices", headers=bad_headers)
            self.assertEqual(st, 403, f"esperava 403 em /v1/devices para {bad_headers}")
            st, _, _ = gc.call("POST", "/v1/auth/options", {}, headers=bad_headers)
            self.assertEqual(st, 403, f"esperava 403 em /v1/auth/options para {bad_headers}")

        # Dois cabeçalhos X-Forwarded-For separados: tem de valer o último (colocado pelo Tailscale)
        import socket
        with socket.create_connection(("127.0.0.1", self.env.port), timeout=5) as s:
            raw_req = (
                f"GET / HTTP/1.0\r\nHost: localhost\r\n"
                f"X-Forwarded-For: {EXT_V4}\r\n"
                f"X-Forwarded-For: {HOME_V4}\r\n\r\n"
            ).encode()
            s.sendall(raw_req)
            resp = s.recv(4096)
        self.assertTrue(resp.startswith(b"HTTP/1.0 403"), resp[:80])

    def test_devices_and_executor_work_from_tailnet_and_home_and_executor_updates_home_ips(self):
        self.gw.homenet.update([HOME_V4], source="gateway")
        gc, _, _ = self._register_external()

        # Pareia um aparelho comum e o executor (o convite de pareamento é criado de fora)
        ext = {"X-Forwarded-For": EXT_V4}
        st, p_dev, _ = gc.call("POST", "/v1/pairings", {"kind": "device"}, headers=ext)
        self.assertEqual(st, 200, p_dev)
        from guardian.protocol import devauth
        key = devauth.new_private_key()
        spki = devauth.spki_of(key)
        dev_id = devauth.device_id(spki)
        # Aparelho se registra e opera vindo da Tailnet (100.64.0.7) e de casa
        dc = self.env.client()
        reg_body = {"pairing": p_dev["token"], "pubkey": b64.enc(spki), "name": "A56", "kind": "device"}
        data = __import__("json").dumps(reg_body).encode()
        h = {**devauth.headers(key, "POST", "/v1/devices/register", data, int(__import__("time").time()), "n12345678"),
             "X-Forwarded-For": "100.64.0.7"}
        st, res, _ = dc.call("POST", "/v1/devices/register", raw=data, headers=h)
        self.assertEqual(st, 200, res)

        # Aparelho comum tentando envenenar home_ips no relatório é ignorado
        rep_data = __import__("json").dumps({"kind": "device", "ts": 1, "home_ips": [EXT_V4]}).encode()
        h = {**devauth.headers(key, "POST", f"/v1/devices/{dev_id}/report", rep_data, int(__import__("time").time()), "n22345678"),
             "X-Forwarded-For": "100.64.0.7"}
        st, _, _ = dc.call("POST", f"/v1/devices/{dev_id}/report", raw=rep_data, headers=h)
        self.assertEqual(st, 200)
        self.assertIsNone(self.gw.homenet.block_reason(EXT_V4))

        # Polling do aparelho pela Tailnet continua 200
        h = {**devauth.headers(key, "GET", f"/v1/devices/{dev_id}/commands?after=0&wait=0", b"", int(__import__("time").time()), "n32345678"),
             "X-Forwarded-For": "100.64.0.7"}
        st, _, _ = dc.call("GET", f"/v1/devices/{dev_id}/commands?after=0&wait=0", headers=h)
        self.assertEqual(st, 200)

        # Executor de verdade envia relatório vindo de 127.0.0.1 e informa o IPv6 de casa
        st, p_ex, _ = gc.call("POST", "/v1/pairings", {"kind": "executor"}, headers=ext)
        self.assertEqual(st, 200, p_ex)
        st, me, _ = gc.call("GET", "/v1/me", headers=ext)
        self.assertEqual(st, 200, me)
        pairing = b64.enc(__import__("json").dumps({
            "v": 1, "url": self.env.cfg.origin, "rp": self.env.cfg.rp_id, "token": p_ex["token"],
            "guardians": me["trust"],
        }).encode())
        fake = FakePihole()
        with tempfile.TemporaryDirectory() as td:
            try:
                ecfg = ExecConfig(td, fake.url, "senha", "canario.example", home_ip_probe=True)
                pair(ecfg, pairing)
                ex = Executor(ecfg, ip_probe=lambda: [HOME_V4, HOME_V6])
                with mock.patch("guardian.executor.runner.local_ips_checked", return_value=({HOME_V6, "192.168.1.50", "100.64.0.1"}, True)):
                    ex.report()
            finally:
                fake.close()

        # Agora o prefixo IPv6 de casa está bloqueado e home_ips não vaza no relatório em /v1/devices
        self.assertEqual(self.gw.homenet.block_reason(HOME_V6_SAME_56), MSG_HOME)
        st, devs, _ = gc.call("GET", "/v1/devices", headers=ext)
        self.assertEqual(st, 200, devs)
        ex_row = next(x for x in devs["devices"] if x["kind"] == "executor")
        self.assertNotIn("home_ips", ex_row["report"])
        self.assertNotIn("home_v6_checked", ex_row["report"])


if __name__ == "__main__":
    unittest.main()
