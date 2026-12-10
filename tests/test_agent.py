import http.client
import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))

from authenticator import command, envelope  # noqa: E402
from gwharness import Env  # noqa: E402
from guardian.agent import actions  # noqa: E402
from guardian.agent import agent as agent_mod  # noqa: E402
from guardian.agent.agent import Agent, AgentConfig, pair  # noqa: E402
from guardian.agent.ui import UiServer  # noqa: E402
from guardian.protocol import commands as cmds  # noqa: E402
from test_executor import pairing_string  # noqa: E402
from test_roles import register  # noqa: E402

SHA = "b" * 64


class FakeSys(actions.Sys):
    """Sem Windows: guarda o que seria executado e devolve respostas combinadas."""

    def __init__(self):
        super().__init__(tempfile.mkdtemp())
        self.calls, self.downloads, self.replies, self.hash = [], [], [], SHA
        self.ips = ["100.64.0.9", "192.168.1.5"]

    def run(self, cmd, timeout, env=None, idle_s=None):
        self.calls.append((cmd, timeout))
        if isinstance(cmd, list) and cmd and str(cmd[0]).endswith("powershell.exe"):
            self.script = open(cmd[-1], encoding="utf-8-sig").read()  # o arquivo existe enquanto o script roda
        return self.replies.pop(0) if self.replies else (0, "ok")

    def download(self, url, dest, max_bytes=0):
        self.downloads.append(url)
        open(dest, "wb").write(b"x")
        return self.hash

    def copy_hashed(self, src, dst, max_bytes=0):
        self.copies = getattr(self, "copies", []) + [(src, dst)]
        open(dst, "wb").write(b"x")
        return self.hash

    def signature(self, path):
        self.sig_checked = getattr(self, "sig_checked", []) + [path]
        return getattr(self, "sig", ("Valid", "Wireshark Foundation"))

    def file_info(self, path):
        return {"size": 98000000, "sha256": self.hash, "status": "Valid", "signer": "Wireshark Foundation"}

    def installed_programs(self):
        snaps = getattr(self, "snaps", None)
        return dict(snaps.pop(0)) if snaps else {}

    def winget(self):
        return "winget.exe"

    def tailscale_ips(self):
        return self.ips


class AgentEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = Env()
        cls.c, cls.a, cls.gid = cls.env.register_guardian("Ana")
        st, inv, _ = cls.c.call("POST", "/v1/invites", {"kind": "new_guardian", "name": "Bia"})
        cls.dc, cls.da, cls.dgid = register(cls.env, inv["token"])
        cls.tmp = tempfile.TemporaryDirectory()
        cls.cfg = AgentConfig(cls.tmp.name)
        st, p, _ = cls.c.call("POST", "/v1/pairings", {"kind": "device"})
        pair(cls.cfg, pairing_string(cls.env, cls.c, p["token"]), "pc-de-teste")
        cls.now = [float(int(time.time()))]
        cls.sys = FakeSys()
        cls.ag = Agent(cls.cfg, cls.sys, now=lambda: cls.now[0])
        cls.dev = cls.ag.dev
        cls.ag.report()

    @classmethod
    def tearDownClass(cls):
        cls.env.close()
        cls.tmp.cleanup()

    def send(self, type_, args, who=None):
        c, a, g = who or (self.c, self.a, self.gid)
        (st, r, _), _ = self.env.sign_post(c, a, g, self.dev, type_, {**args, "not_after": int(self.now[0]) + 3600})
        self.assertEqual(st, 200, r)

    def last(self):
        return self.ag.last_executed

    def audit(self):
        return [i["text"] for i in self.c.call("GET", "/v1/audit")[1]["items"] if i["kind"] == "executed"]

    def test_00_pairing_pins_roles_and_refuses_strings_without_them(self):
        t = self.ag.consumer.trust.guardians
        self.assertEqual((t[self.gid].role, t[self.dgid].role), ("admin", "domains"))      # o guardião comum NÃO vira guardião-mor
        st, p, _ = self.c.call("POST", "/v1/pairings", {"kind": "device"})
        old = json.loads(__import__("guardian.protocol.b64", fromlist=["dec"]).dec(pairing_string(self.env, self.c, p["token"])))
        for g in old["guardians"].values():
            g.pop("role")
        from guardian.protocol import b64
        with tempfile.TemporaryDirectory() as d, self.assertRaises(ValueError):
            pair(AgentConfig(d), b64.enc(json.dumps(old).encode()))
        self.assertEqual(os.listdir(d) if os.path.isdir(d) else [], [])                    # nem a chave ficou, e o gateway não registrou

    def test_01_report_declares_the_pc(self):
        d = next(x for x in self.c.call("GET", "/v1/devices")[1]["devices"] if x["id"] == self.dev)
        self.assertEqual(d["report"]["platform"], "windows")
        self.assertEqual(d["report"]["tsIps"], ["100.64.0.9"])        # só endereço da Tailscale vale
        self.assertIn(self.gid, d["report"]["trust"])
        self.assertEqual(d["name"], "pc-de-teste")

    def test_02_run_script_executes_and_reports_output(self):
        self.sys.replies.append((0, "Windows 11\n"))
        self.send(cmds.T_WIN_RUN, {"name": "versão", "script": "Get-ComputerInfo", "timeout_s": 90})
        self.assertEqual(self.ag.step(wait_s=0), 1)
        self.assertTrue(self.last()["ok"], self.last())
        cmd, timeout = self.sys.calls[-1]
        self.assertEqual(cmd[:6], ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"])
        self.assertEqual((timeout, self.sys.script), (90, "Get-ComputerInfo"))
        self.assertFalse(os.path.exists(cmd[-1]))                        # apagou o script
        self.ag.report()
        d = next(x for x in self.c.call("GET", "/v1/devices")[1]["devices"] if x["id"] == self.dev)
        self.assertEqual((d["report"]["runs"][-1]["out"], d["report"]["runs"][-1]["ok"]), ("Windows 11", True))
        self.assertTrue(any("win_run ok" in t for t in self.audit()), self.audit())

    def test_03_failed_script_is_reported_as_failed(self):
        self.sys.replies.append((1, "erro: sem permissão"))
        self.send(cmds.T_WIN_RUN, {"script": "exit 1"})
        self.ag.step(wait_s=0)
        self.assertFalse(self.last()["ok"])
        self.assertIn("código 1", self.last()["msg"])
        self.assertFalse(self.ag.runs[-1]["ok"])

    def test_04_winget_install_builds_a_silent_exact_command(self):
        self.send(cmds.T_WIN_INSTALL, {"name": "Git", "source": "winget", "id": "Git.Git", "version": "2.44.0"})
        self.ag.step(wait_s=0)
        self.assertTrue(self.last()["ok"], self.last())
        argv = self.sys.calls[-1][0]
        self.assertEqual(argv[:4], ["winget.exe", "install", "--id", "Git.Git"])
        for flag in ("--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--version") + 1], "2.44.0")
        self.assertEqual(argv[argv.index("--source") + 1], "winget")

    def test_05_installer_by_link_checks_the_hash_before_running(self):
        url = {"name": "App", "source": "url", "url": "https://exemplo.com/setup.msi", "sha256": SHA, "kind": "msi", "args": "ALLUSERS=1"}
        n = len(self.sys.calls)
        self.send(cmds.T_WIN_INSTALL, url)
        self.ag.step(wait_s=0)
        self.assertTrue(self.last()["ok"], self.last())
        self.assertIn('msiexec /i "', self.sys.calls[-1][0])
        self.assertTrue(self.sys.calls[-1][0].endswith('/qn /norestart ALLUSERS=1'))
        self.sys.hash = "c" * 64                                          # arquivo diferente do aprovado
        n = len(self.sys.calls)
        self.send(cmds.T_WIN_INSTALL, {**url, "kind": "exe"})
        self.ag.step(wait_s=0)
        self.assertFalse(self.last()["ok"])
        self.assertIn("SHA-256", self.last()["msg"])
        self.assertEqual(len(self.sys.calls), n)                          # nada foi executado
        self.sys.hash = SHA

    FILE = {"name": "Wireshark", "source": "file", "path": "C:\\Users\\allan\\Downloads\\Wireshark-4.6.9-x64.exe", "sha256": SHA,
            "kind": "exe", "args": "/S", "publisher": "Wireshark Foundation"}

    def test_05b_local_file_is_copied_then_checked_then_run(self):
        self.sys.sig = ("Valid", "Wireshark Foundation")
        n = len(self.sys.calls)
        self.send(cmds.T_WIN_INSTALL, self.FILE)
        self.ag.step(wait_s=0)
        self.assertTrue(self.last()["ok"], self.last())
        src, dst = self.sys.copies[-1]
        self.assertEqual(src, self.FILE["path"])
        self.assertTrue(dst.endswith("setup.exe"))                         # o que roda é a CÓPIA na pasta protegida, não o original
        self.assertEqual(self.sys.sig_checked[-1], dst)                    # a assinatura foi conferida na cópia
        self.assertEqual(len(self.sys.calls), n + 1)
        self.assertTrue(self.sys.calls[-1][0].endswith('setup.exe" /S'))
        self.assertNotIn("Downloads", self.sys.calls[-1][0])

    def test_05c_local_file_refused_when_hash_or_signature_do_not_match(self):
        n = len(self.sys.calls)
        self.sys.hash = "d" * 64                                           # o arquivo mudou depois da aprovação (ou é outro)
        self.send(cmds.T_WIN_INSTALL, self.FILE)
        self.ag.step(wait_s=0)
        self.assertFalse(self.last()["ok"])
        self.assertIn("SHA-256 do arquivo", self.last()["msg"])
        self.sys.hash = SHA
        for sig in (("NotSigned", ""), ("Valid", "Outra Empresa"), ("HashMismatch", "Wireshark Foundation")):
            self.sys.sig = sig
            self.send(cmds.T_WIN_INSTALL, self.FILE)
            self.ag.step(wait_s=0)
            self.assertFalse(self.last()["ok"], sig)
            self.assertIn("assinatura digital recusada", self.last()["msg"])
        self.sys.sig = ("Valid", "Wireshark Foundation")
        self.assertEqual(len(self.sys.calls), n)                           # nada foi executado em nenhum dos casos

    def test_05d_local_file_without_publisher_only_checks_the_hash(self):
        self.sys.sig = ("NotSigned", "")
        self.send(cmds.T_WIN_INSTALL, {k: v for k, v in self.FILE.items() if k != "publisher"})
        self.ag.step(wait_s=0)
        self.assertTrue(self.last()["ok"], self.last())
        self.sys.sig = ("Valid", "Wireshark Foundation")

    def test_05e_unexpected_error_becomes_a_failure_not_a_crash(self):
        class Boom(RuntimeError):
            pass
        orig = self.sys.run
        self.sys.run = lambda *a, **k: (_ for _ in ()).throw(Boom("disco cheio"))
        try:
            self.send(cmds.T_WIN_RUN, {"script": "x"})
            self.ag.step(wait_s=0)                                         # não levanta: o agente continua vivo
        finally:
            self.sys.run = orig
        self.assertFalse(self.last()["ok"])
        self.assertIn("erro inesperado: Boom", self.last()["msg"])
        self.send(cmds.T_WIN_RUN, {"script": "depois"})                    # e o próximo comando roda normalmente
        self.ag.step(wait_s=0)
        self.assertTrue(self.last()["ok"], self.last())

    def test_05f_a_stuck_installer_does_not_block_the_agent(self):
        import threading
        gate, started = threading.Event(), threading.Event()
        orig = self.sys.run

        def slow(cmd, timeout, env=None, idle_s=None):
            if isinstance(cmd, str) and "setup.exe" in cmd:
                started.set()
                gate.wait(20)                                              # o instalador espera uma janela que ninguém vê
            return orig(cmd, timeout, env)

        self.sys.run = slow
        stop = threading.Event()
        self.ag.start_worker(stop)
        try:
            self.send(cmds.T_WIN_INSTALL, {"name": "Preso", "source": "url", "url": "https://exemplo.com/p.exe", "sha256": SHA, "kind": "exe"})
            self.assertEqual(self.ag.step(wait_s=0), 1)                    # o agente aceitou e voltou na hora
            self.assertTrue(started.wait(10))
            self.assertEqual(self.ag.current["name"], "Preso")             # e sabe dizer o que está rodando
            self.ag.report()
            d = next(x for x in self.c.call("GET", "/v1/devices")[1]["devices"] if x["id"] == self.dev)
            self.assertEqual(d["report"]["busy"]["name"], "Preso")         # o guardião também vê "executando Preso"
            self.assertEqual(self.ag.step(wait_s=0), 0)                    # continua conversando com o gateway enquanto isso
            gate.set()
            for _ in range(100):
                if self.ag.current is None and self.ag.last_executed.get("type") == cmds.T_WIN_INSTALL:
                    break
                time.sleep(0.1)
            self.assertTrue(self.ag.last_executed["ok"], self.ag.last_executed)
            self.assertIsNone(self.ag.current)
        finally:
            stop.set()
            gate.set()
            self.sys.run = orig
            self.ag.async_exec = False

    URL_INSTALL = {"name": "Prog", "source": "url", "url": "https://exemplo.com/p.exe", "sha256": SHA, "kind": "exe", "args": "/S"}

    def test_05g_install_is_verified_by_what_appeared_in_the_installed_programs(self):
        self.sys.snaps = [{"Antigo": "1"}, {"Antigo": "1", "Prog": "2.0"}]
        self.send(cmds.T_WIN_INSTALL, self.URL_INSTALL)
        self.ag.step(wait_s=0)
        run = self.ag.runs[-1]
        self.assertTrue(self.last()["ok"])
        self.assertEqual((run["verified"], run["installed"], run["needs_help"]), (True, ["Prog 2.0"], False))
        self.assertIn("Conferido: Prog 2.0", self.last()["msg"])
        self.assertEqual(run["req"]["url"], self.URL_INSTALL["url"])        # o pedido original acompanha, para pedir de novo com outros argumentos
        self.assertNotIn("not_after", run["req"])

    def test_05h_exit_code_zero_without_anything_new_is_flagged(self):
        self.sys.snaps = [{"Antigo": "1"}, {"Antigo": "1"}]                  # nada mudou (o caso do Wireshark sem o Npcap seria outro: o programa apareceu)
        self.send(cmds.T_WIN_INSTALL, self.URL_INSTALL)
        self.ag.step(wait_s=0)
        run = self.ag.runs[-1]
        self.assertTrue(self.last()["ok"])                                    # o código foi bom...
        self.assertEqual((run["verified"], run["needs_help"]), (False, True))   # ...mas ninguém confirmou: dispara a análise
        self.assertIn("não achei programa novo", self.last()["msg"])

    def test_05i_version_change_counts_and_failures_need_help(self):
        self.sys.snaps = [{"Prog": "1.0"}, {"Prog": "2.0"}]
        self.send(cmds.T_WIN_INSTALL, self.URL_INSTALL)
        self.ag.step(wait_s=0)
        self.assertEqual(self.ag.runs[-1]["installed"], ["Prog 1.0 -> 2.0"])
        self.sys.snaps = [{"X": "1"}, {"X": "1"}]                           # com o registro legível, falha = verificado False
        self.sys.replies.append((1603, "erro fatal"))
        self.send(cmds.T_WIN_INSTALL, self.URL_INSTALL)
        self.ag.step(wait_s=0)
        run = self.ag.runs[-1]
        self.assertFalse(self.last()["ok"])
        self.assertEqual((run["verified"], run["needs_help"], run["rc"]), (False, True, 1603))

    def test_05j_scripts_are_never_flagged_for_analysis(self):
        self.send(cmds.T_WIN_RUN, {"script": "Write-Output oi"})
        self.ag.step(wait_s=0)
        self.assertNotIn("needs_help", self.ag.runs[-1])
        self.assertNotIn("req", self.ag.runs[-1])                             # o texto do script não vai no registro que o gateway pode analisar

    def test_06_exe_installer_and_reboot_code(self):
        self.sys.replies.append((3010, "reiniciar"))
        self.send(cmds.T_WIN_INSTALL, {"name": "Prog", "source": "url", "url": "https://exemplo.com/p.exe", "sha256": SHA, "kind": "exe", "args": "/S"})
        self.ag.step(wait_s=0)
        self.assertTrue(self.last()["ok"])
        self.assertIn("reiniciar", self.last()["msg"])
        self.assertTrue(self.sys.calls[-1][0].endswith('setup.exe" /S'))

    def test_07_agent_refuses_what_the_gateway_would_not_catch(self):
        n = len(self.sys.calls)
        # domínios-guardião assinando direto para o agente (sem passar pelo gateway)
        p = command(self.dev, self.dgid, 1, cmds.T_WIN_RUN, {"script": "whoami", "not_after": int(self.now[0]) + 60})
        self.ag.handle(envelope(p, self.da.sign_command(self.dgid, p)))
        self.assertIn("recusado", self.last()["msg"])
        # comando vencido: o relógio do agente manda
        self.send(cmds.T_WIN_RUN, {"script": "vencido"})
        self.now[0] += 7200
        self.ag.step(wait_s=0)
        self.assertFalse(self.last()["ok"])
        self.assertIn("venceu", self.last()["msg"])
        self.now[0] -= 7200
        self.assertEqual(len(self.sys.calls), n)

    def test_07b_agent_accepts_command_outside_guardian_window(self):
        """O PC pode estar desligado na hora em que o guardião assinou (dentro da janela no gateway) e só ligar depois."""
        n = len(self.sys.calls)
        g = self.ag.consumer.trust.guardians[self.gid]
        old_window = g.window
        # Janela que não inclui o horário atual do relógio do agente (self.now[0])
        import datetime
        today = datetime.datetime.fromtimestamp(self.now[0], datetime.timezone.utc).weekday()
        g.window = {"days": [(today + 3) % 7], "from": 0, "to": 60, "utc_offset_min": 0}
        try:
            self.send(cmds.T_WIN_RUN, {"name": "Fora da janela", "script": "Write-Output ok"})
            self.ag.step(wait_s=0)
            self.assertTrue(self.last()["ok"], self.last())
            self.assertEqual(len(self.sys.calls), n + 1)
        finally:
            g.window = old_window

    def test_08_replay_and_restart_do_not_run_twice(self):
        n = len(self.sys.calls)
        self.send(cmds.T_WIN_RUN, {"script": "uma vez só"})
        got = self.ag.gw.call("GET", f"/v1/devices/{self.dev}/commands?after={self.ag.state.data['after']}&wait=0")
        env = got["commands"][0]["envelope"]
        self.ag.handle(env)
        self.assertEqual(len(self.sys.calls), n + 1)
        self.ag.handle(env)                                                # o mesmo envelope de novo
        self.assertIn("recusado", self.last()["msg"])
        again = Agent(self.cfg, self.sys, now=lambda: self.now[0])         # reinício: o contador gasto ficou no disco
        again.handle(env)
        self.assertEqual(len(self.sys.calls), n + 1)
        self.ag.state.data["after"] = got["commands"][0]["seq"]
        self.ag.state.save()

    def test_09_not_a_windows_command_is_unsupported(self):
        (st, r, _), _ = self.env.sign_post(self.c, self.a, self.gid, self.dev, "set_config", {"x": 1})
        self.assertEqual(st, 200)                                         # o gateway deixa passar (é tipo de aparelho)...
        self.ag.step(wait_s=0)
        self.assertFalse(self.last()["ok"])                                # ...mas o agente não faz
        self.assertIn("não suportado", self.last()["msg"])

    def test_10b_ui_keeps_this_pc_blocks_when_another_device_is_noisy(self):
        """O limite da lista local vale por aparelho/dispositivo da rede: um celular barulhento não tira daqui o PC nem a TV."""
        from unittest import mock
        other = [{"dev": "x" * 20, "domain": f"d{i}.exemplo.net", "src": "own", "list": "", "count": 1, "last": 2000 - i} for i in range(400)]
        tv = [{"dev": "net-192-168-2-51", "name": "tv-sala", "domain": "tv.exemplo.com", "src": "own", "list": "", "count": 2, "last": 5}]
        mine = [{"dev": self.dev, "domain": "sketchup.exemplo.com", "src": "own", "list": "", "count": 3, "last": 10}]
        net = [{"id": "net-192-168-2-51", "name": "tv-sala", "ip": "192.168.2.51"}]

        def fake(method, path, body=None):
            return {"items": other + tv + mine, "devices": [], "net": net} if "/blocked" in path else {"requests": [], "admin": []}
        with mock.patch.object(self.ag.gw, "call", side_effect=fake):
            st = self.ag.ui_state()
        domains_ = [b["domain"] for b in st["blocked"]]
        self.assertIn("sketchup.exemplo.com", domains_)
        self.assertIn("tv.exemplo.com", domains_)
        self.assertEqual(st["net"], net)
        self.assertEqual(sum(1 for b in st["blocked"] if b["dev"] == "x" * 20), agent_mod.UI_BLOCKED_MAX)

    def test_10_local_ui_state_and_requests(self):
        self.ag.gw.call("POST", f"/v1/devices/{self.dev}/report", {"kind": "device", "platform": "windows"})
        srv = UiServer(self.ag, 0)
        srv.start()
        try:
            port = srv.port

            def call(method, path, body=None, host=None, origin=None, extra=None):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                h = {"Host": host or f"localhost:{port}", **(extra or {})}
                if origin:
                    h["Origin"] = origin
                if body is not None:
                    h["Content-Type"] = "application/json"
                c.request(method, path, json.dumps(body) if body is not None else None, h)
                r = c.getresponse()
                data = r.read()
                return r.status, (json.loads(data) if r.getheader("Content-Type", "").startswith("application/json") else data)

            ok_post = {"origin": f"http://localhost:{port}", "extra": {"X-Guardian-Agent": "1"}}
            st, s = call("GET", "/api/state")
            self.assertEqual((st, s["gateway_ok"], s["dev"]), (200, True, self.dev))
            self.assertEqual(call("GET", "/", host="evil.example")[0], 403)                      # DNS rebinding
            self.assertEqual(call("GET", "/api/state", host=f"localhost:{port + 1}")[0], 403)
            self.assertEqual(call("POST", "/api/request", {"kind": "install", "payload": {}}, **{"origin": "http://evil.example", "extra": {"X-Guardian-Agent": "1"}})[0], 403)
            self.assertEqual(call("POST", "/api/request", {"kind": "install", "payload": {}}, origin=f"http://localhost:{port}")[0], 403)   # sem o cabeçalho
            self.assertEqual(call("POST", "/api/request", {"kind": "outro"}, **ok_post)[0], 400)
            # conferir um instalador que a pessoa já baixou: só .exe/.msi dentro de C:\\Users, nunca rede nem pastas do sistema
            from unittest import mock
            with mock.patch("os.path.isfile", return_value=True):
                st, r = call("POST", "/api/inspect", {"path": self.FILE["path"]}, **ok_post)
                self.assertEqual(st, 200, r)
                self.assertEqual((r["sha256"], r["status"], r["signer"], r["kind"], r["name"]), (SHA, "Valid", "Wireshark Foundation", "exe", "Wireshark-4.6.9-x64"))
                for bad in ("\\\\servidor\\pasta\\a.exe", "C:\\Windows\\System32\\cmd.exe", "C:\\Users\\..\\Windows\\a.exe", "C:\\Users\\allan\\a.bat", "relativo.exe", 5, None):
                    self.assertEqual(call("POST", "/api/inspect", {"path": bad}, **ok_post)[0], 400, bad)
            self.assertEqual(call("POST", "/api/inspect", {"path": self.FILE["path"]}, host="evil.example")[0], 403)
            self.assertEqual(call("POST", "/api/inspect", {"path": self.FILE["path"]})[0], 403)                  # sem origem nem cabeçalho
            st, r = call("POST", "/api/request", {"kind": "install", "payload": {"name": "x", "source": "winget", "id": "a;b"}}, **ok_post)
            self.assertEqual(st, 400, r)
            self.assertIn("winget", r["error"])
            st, r = call("POST", "/api/request", {"kind": "install", "payload": {"name": "7-Zip", "source": "winget", "id": "7zip.7zip"}}, **ok_post)
            self.assertEqual(st, 200, r)
            st, s = call("GET", "/api/state")
            self.assertEqual([a["status"] for a in s["admin"]][:1], ["open"])
            self.assertIn("7zip.7zip", s["admin"][0]["text"])
            for path, ctype in (("/", b"<!doctype html>"), ("/agent.js", b"import"), ("/ui.js", b"export"), ("/style.css", b":root")):
                st, data = call("GET", path)
                self.assertEqual(st, 200, path)
                self.assertIn(ctype, data, path)
        finally:
            srv.shutdown()
            srv.server_close()


class ActionsUnit(unittest.TestCase):
    def test_suggested_silent_args_and_known_exit_code(self):
        from guardian.agent.agent import suggest_args
        self.assertEqual(suggest_args("exe", "DBeaver Corp"), "/S /allusers")
        self.assertEqual(suggest_args("exe", "Wireshark Foundation"), "/S")
        self.assertEqual(suggest_args("exe", ""), "/S")
        self.assertEqual(suggest_args("msi", "Qualquer"), "")
        fake = FakeSys()
        fake.replies.append((666660, ""))
        res = actions.install(fake, {"name": "DBeaver", "source": "url", "url": "https://exemplo.com/d.exe", "sha256": SHA, "kind": "exe", "args": "/S"})
        self.assertFalse(res.ok)
        self.assertIn("/S /allusers", res.msg)

    def test_timeout_message_explains_the_interactive_installer(self):
        fake = FakeSys()
        fake.replies.append((-1, "x\n[tempo limite estourado]"))
        res = actions.install(fake, {"name": "Npcap", "source": "url", "url": "https://exemplo.com/n.exe", "sha256": SHA, "kind": "exe", "timeout_s": 120})
        self.assertFalse(res.ok)
        self.assertIn("provavelmente espera uma janela", res.msg)
        self.assertEqual(fake.calls[-1][1], 120)                           # usou o tempo limite do pedido
        fake.replies.append((1603, "falhou"))
        self.assertNotIn("janela", actions.install(fake, {"name": "A", "source": "url", "url": "https://exemplo.com/a.exe", "sha256": SHA, "kind": "exe"}).msg)
        self.assertEqual(fake.calls[-1][1], actions.INSTALL_TIMEOUT_S)     # sem timeout_s: o padrão

    def test_winget_download_failure_names_the_blocked_domain(self):
        out = "Found 7-Zip [7zip.7zip] Version 26.04\nDownloading https://www.7-zip.org/a/7z2604-x64.exe\nInternetOpenUrl() failed.\n0x80072ee7 : unknown error"
        self.assertEqual(actions.download_blocked_host(out), "www.7-zip.org")
        self.assertIsNone(actions.download_blocked_host("Installer failed with exit code: 1603"))
        self.assertIsNone(actions.download_blocked_host("0x80072ee7 sem linha de download"))
        fake = FakeSys()
        fake.replies.append((2147954407, out))
        res = actions.install(fake, {"name": "7-Zip", "source": "winget", "id": "7zip.7zip"})
        self.assertFalse(res.ok)
        self.assertIn("Peça a liberação de 7-zip.org", res.msg)

    def test_clip_keeps_head_and_tail(self):
        long = "A" * 3000 + "B" * 3000
        out = actions.clip(long, 1000)
        self.assertTrue(out.startswith("A" * 500) and out.endswith("B" * 500))
        self.assertLess(len(out), 1100)
        self.assertEqual(actions.clip("  curto  "), "curto")

    def test_https_only_redirect(self):
        import urllib.error
        import urllib.request
        h = actions._HttpsOnly()
        req = urllib.request.Request("https://a.example/x")
        with self.assertRaises(urllib.error.URLError):
            h.redirect_request(req, None, 302, "Found", {}, "http://b.example/x")


if __name__ == "__main__":
    unittest.main()


class InstallerHeuristics(unittest.TestCase):
    def test_tipo_do_instalador_e_argumentos(self):
        from guardian.agent.agent import suggest_args
        d = tempfile.mkdtemp()
        sysx = actions.Sys(d)
        for name, body, kind in (("a.exe", b"MZ" + b"x" * 5000 + b"Inno Setup Setup Data (6.2)", "inno"),
                                 ("b.exe", b"MZ" + b"Nullsoft Install System v3" + b"x" * 100, "nsis"),
                                 ("c.exe", b"MZ" + b"y" * 9000, "")):
            p = os.path.join(d, name)
            open(p, "wb").write(body)
            self.assertEqual(sysx.installer_type(p), kind)
        self.assertIn("/VERYSILENT", suggest_args("exe", "Tien Do Nam", "inno"))
        self.assertEqual(suggest_args("exe", "Acme", "nsis"), "/S")
        self.assertEqual(suggest_args("exe", "Acme", ""), "/S")
        self.assertEqual(suggest_args("exe", "DBeaver Corp", "nsis"), "/S /allusers")

    def test_marca_na_fronteira_dos_blocos(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "f.exe")
        open(p, "wb").write(b"z" * (4 * 1024 * 1024 - 5) + b"InnoSetupLdrWindow")
        self.assertEqual(actions.Sys(d).installer_type(p), "inno")

    def test_processo_parado_e_morto_e_ativo_nao(self):
        class Quieto(actions.Sys):
            def activity(self, pid):
                return (0, 0)
        class Ocupado(actions.Sys):
            n = 0
            def activity(self, pid):
                self.n += 1
                return (self.n * 10_000_000, 0)
        old = actions.IDLE_POLL_S
        actions.IDLE_POLL_S = 0.2
        try:
            dorme = [sys.executable, "-c", "import time; time.sleep(30)"]
            t0 = time.time()
            rc, out = Quieto(tempfile.mkdtemp()).run(dorme, 60, idle_s=1)
            self.assertEqual(rc, -1)
            self.assertIn("[parado:", out)
            self.assertLess(time.time() - t0, 15)
            rc, out = Ocupado(tempfile.mkdtemp()).run([sys.executable, "-c", "import time; time.sleep(2); print('feito')"], 60, idle_s=1)
            self.assertEqual((rc, out.strip()), (0, "feito"))
        finally:
            actions.IDLE_POLL_S = old
