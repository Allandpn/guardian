"""Confere os scripts de vigia/reparo do Pi e o compose do gateway."""
import pathlib
import re
import unittest

from guardian.deployer import policy

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _extract_heredoc(text: str, marker: str) -> str:
    m = re.search(rf"<<'{marker}'\n(.*?)\n{marker}\n", text, re.S)
    assert m is not None, f"bloco <<'{marker}' não encontrado"
    return m.group(1)


class VigiaAndReparoScripts(unittest.TestCase):
    def test_scripts_use_lf_and_posix_shebang(self):
        for rel in ("tools/visita-pi/vigia-instalar.sh", "tools/visita-pi/guardian-reparo.sh"):
            raw = (ROOT / rel).read_bytes()
            self.assertNotIn(b"\r\n", raw, f"{rel} contém CRLF")
            self.assertTrue(raw.startswith(b"#!/bin/sh\n"), f"{rel} sem shebang #!/bin/sh")

    def test_vigia_embedded_in_reparo_matches_installer(self):
        inst = (ROOT / "tools/visita-pi/vigia-instalar.sh").read_text(encoding="utf-8")
        rep = (ROOT / "tools/visita-pi/guardian-reparo.sh").read_text(encoding="utf-8")
        self.assertEqual(_extract_heredoc(inst, "VIGIA"), _extract_heredoc(rep, "VIGIA"))
        # systemd unit and timer must also match
        self.assertEqual(
            re.findall(r"<<'UNIT'\n(.*?)\nUNIT\n", inst, re.S),
            re.findall(r"<<'UNIT'\n(.*?)\nUNIT\n", rep, re.S),
        )

    def test_vigia_avoids_bashisms_and_has_staged_recovery(self):
        inst = (ROOT / "tools/visita-pi/vigia-instalar.sh").read_text(encoding="utf-8")
        vigia = _extract_heredoc(inst, "VIGIA")
        for bad in ("[[", "pipefail", "function ", "\nsource "):
            self.assertNotIn(bad, vigia, f"bashismo em vigia.sh: {bad!r}")
        for required in (
            "docker update --memory 384m",
            "tailscale status --peers=false",
            "systemctl restart docker",
            "systemctl reboot",
            "86400",
            "1800",
            "last-outage.log",
        ):
            self.assertIn(required, vigia)

    def test_docker_compose_tailscale_hardening_and_policy(self):
        txt = (ROOT / "deploy/docker-compose.yml").read_text(encoding="utf-8")
        for expected in ("TS_AUTHKEY: ${TS_AUTHKEY:-}", "GOMEMLIMIT: 256MiB", "1.1.1.1", "8.8.8.8", "mem_limit: 384m", "pids_limit: 256"):
            self.assertIn(expected, txt)
        # Estrutura equivalente à saída de `docker compose config --format json`
        proj = str(ROOT)
        cfg = {
            "name": "deploy",
            "services": {
                "tailscale": {
                    "image": "tailscale/tailscale:stable",
                    "hostname": "guardian-gw",
                    "environment": {
                        "TS_AUTHKEY": "",
                        "TS_EXTRA_ARGS": "--advertise-tags=tag:gateway",
                        "TS_USERSPACE": "true",
                        "TS_STATE_DIR": "/var/lib/tailscale",
                        "TS_SERVE_CONFIG": "/config/serve.json",
                        "GOMEMLIMIT": "256MiB",
                    },
                    "dns": ["1.1.1.1", "8.8.8.8"],
                    "volumes": [
                        {"type": "volume", "source": "ts-state", "target": "/var/lib/tailscale"},
                        {"type": "bind", "source": str(ROOT / "deploy" / "serve.json"), "target": "/config/serve.json", "read_only": True},
                    ],
                    "networks": {"guardian_net": None},
                    "cap_drop": ["ALL"],
                    "security_opt": ["no-new-privileges:true"],
                    "read_only": True,
                    "tmpfs": ["/tmp"],
                    "mem_limit": 402653184,
                    "pids_limit": 256,
                    "restart": "unless-stopped",
                },
                "gateway": {
                    "build": {"context": proj, "dockerfile": "deploy/Dockerfile"},
                    "network_mode": "service:tailscale",
                    "depends_on": {"tailscale": {"condition": "service_started"}},
                    "user": "10001:10001",
                    "volumes": [{"type": "volume", "source": "gateway-data", "target": "/data"}],
                    "read_only": True,
                    "tmpfs": ["/tmp"],
                    "cap_drop": ["ALL"],
                    "security_opt": ["no-new-privileges:true"],
                    "cpus": 0.5,
                    "mem_limit": 268435456,
                    "pids_limit": 128,
                    "restart": "unless-stopped",
                },
            },
            "networks": {"guardian_net": {"name": "guardian_net", "driver": "bridge"}},
            "volumes": {"ts-state": None, "gateway-data": None},
        }
        self.assertEqual(policy.violations(cfg, proj, allowed_names={"guardian_net"}), [])


if __name__ == "__main__":
    unittest.main()
