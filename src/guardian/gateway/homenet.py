"""Bloqueio de acesso ao Guardian a partir da rede de casa e da Tailscale.

Mantém as rotas dos aparelhos e do executor funcionando de casa, mas impede abrir o site ou usar qualquer rota
de guardião (login, comandos, cofre...) quando a requisição vem:
  - da Tailscale (100.64.0.0/10, fd7a:115c:a1e0::/48 ou cabeçalhos Tailscale-User-*);
  - de endereço privado/local (loopback, LAN, link-local);
  - do IP público de casa (IPv4 exato ou prefixo IPv6, detectados pelo próprio gateway e pelo executor no Pi).

O último endereço conhecido fica salvo no banco (`meta['home_net']`): se a consulta externa falhar, continua bloqueando
o último IP conhecido; se nunca conseguiu descobrir nenhum IP de casa, fecha por segurança até identificar.
"""
import html
import ipaddress
import json
import threading
import time

from ..protocol import tailnet

META_KEY = "home_net"
DEFAULT_V6_PREFIX = 56
MSG_TAILNET = "o Guardian não pode ser usado pela Tailscale ou na rede de casa"
MSG_HOME = "o Guardian não pode ser usado na rede de casa; abra de outra rede"
MSG_UNKNOWN = "aguardando identificar o endereço da rede de casa; tente novamente em instantes"
MSG_BAD_IP = "endereço de origem inválido"


def _parse_nets(raw: tuple[str, ...] | list[str]) -> tuple:
    nets = []
    for item in raw:
        try:
            nets.append(ipaddress.ip_network(item.strip(), strict=False))
        except ValueError:
            continue
    return tuple(nets)


def _v6_net_str(ip: ipaddress.IPv6Address, prefix: int) -> str:
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def blocked_html(reason: str) -> bytes:
    """Página 403 mínima sem CSS/JS inline (respeita a CSP estrita do gateway)."""
    safe = html.escape(reason)
    body = (
        "<!doctype html>\n"
        '<html lang="pt-BR">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '  <meta name="color-scheme" content="dark">\n'
        "  <title>Acesso bloqueado — NotToday Guardian</title>\n"
        "</head>\n"
        "<body>\n"
        "  <main>\n"
        "    <h1>Acesso bloqueado nesta rede</h1>\n"
        f"    <p>{safe}.</p>\n"
        "    <p>O Guardian só pode ser usado fora da rede de casa e sem a Tailscale.</p>\n"
        "  </main>\n"
        "</body>\n"
        "</html>\n"
    )
    return body.encode("utf-8")


class HomeGuard:
    def __init__(self, store, enabled: bool = True, v6_prefix: int = DEFAULT_V6_PREFIX,
                 extra_nets: tuple[str, ...] = (), probe=tailnet.probe_public_ips, now=time.time):
        self.store = store
        self.enabled = enabled
        self.v6_prefix = max(48, min(128, int(v6_prefix)))
        self.extra_nets = _parse_nets(extra_nets)
        self.probe = probe
        self.now = now
        self.lock = threading.Lock()
        self.gw_v4 = ""
        self.gw_v4_ts = 0
        self.gw_v6: list[str] = []
        self.gw_v6_ts = 0
        self.exec_v4 = ""
        self.exec_v4_ts = 0
        self.exec_v6: list[str] = []
        self.exec_v6_ts = 0
        self._load()

    def _load(self) -> None:
        raw = self.store.meta_get(META_KEY)
        if not raw:
            return
        try:
            d = json.loads(raw)
        except ValueError:
            return
        if not isinstance(d, dict):
            return
        v4 = tailnet.parse_global_ip(d.get("gw_v4", ""))
        if v4 and v4.version == 4:
            self.gw_v4 = str(v4)
            self.gw_v4_ts = int(d.get("gw_v4_ts") or 0)
        ev4 = tailnet.parse_global_ip(d.get("exec_v4", ""))
        if ev4 and ev4.version == 4:
            self.exec_v4 = str(ev4)
            self.exec_v4_ts = int(d.get("exec_v4_ts") or 0)
        self.gw_v6 = self._valid_v6_nets(d.get("gw_v6"))
        self.gw_v6_ts = int(d.get("gw_v6_ts") or 0) if self.gw_v6 else 0
        self.exec_v6 = self._valid_v6_nets(d.get("exec_v6"))
        self.exec_v6_ts = int(d.get("exec_v6_ts") or 0) if self.exec_v6 else 0

    @staticmethod
    def _valid_v6_nets(raw) -> list[str]:
        if not isinstance(raw, list):
            return []
        out = []
        for x in raw[:8]:
            if not isinstance(x, str):
                continue
            try:
                net = ipaddress.ip_network(x.strip(), strict=False)
            except ValueError:
                continue
            if net.version == 6 and net.network_address.is_global and not tailnet.is_tailnet(net.network_address):
                s = str(net)
                if s not in out:
                    out.append(s)
        return sorted(out)

    def _save_locked(self) -> None:
        data = {
            "gw_v4": self.gw_v4, "gw_v4_ts": self.gw_v4_ts,
            "gw_v6": self.gw_v6, "gw_v6_ts": self.gw_v6_ts,
            "exec_v4": self.exec_v4, "exec_v4_ts": self.exec_v4_ts,
            "exec_v6": self.exec_v6, "exec_v6_ts": self.exec_v6_ts,
        }
        self.store.meta_set(META_KEY, json.dumps(data, separators=(",", ":")))

    def update(self, ips: list[str], source: str = "gateway", replace_v6: bool = False) -> bool:
        """Registra IPs públicos de casa detectados pelo gateway ou informados pelo executor do Pi."""
        v4s: list[str] = []
        v6s: list[str] = []
        for raw in ips[:16]:
            ip = tailnet.parse_global_ip(raw)
            if ip is None:
                continue
            if ip.version == 4:
                s = str(ip)
                if s not in v4s:
                    v4s.append(s)
            else:
                s = _v6_net_str(ip, self.v6_prefix)
                if s not in v6s:
                    v6s.append(s)
        v6s.sort()
        ts = int(self.now())
        changed = False
        with self.lock:
            if source == "gateway":
                if v4s:
                    if self.gw_v4 != v4s[0]:
                        changed = True
                    self.gw_v4, self.gw_v4_ts = v4s[0], ts
                if v6s:
                    if self.gw_v6 != v6s:
                        changed = True
                    self.gw_v6, self.gw_v6_ts = v6s, ts
            elif source == "executor":
                if v4s:
                    if self.exec_v4 != v4s[0]:
                        changed = True
                    self.exec_v4, self.exec_v4_ts = v4s[0], ts
                if v6s:
                    if self.exec_v6 != v6s:
                        changed = True
                    self.exec_v6, self.exec_v6_ts = v6s, ts
                elif replace_v6:
                    if self.exec_v6:
                        changed = True
                    self.exec_v6, self.exec_v6_ts = [], ts
            if changed:
                self._save_locked()
        return bool(v4s or v6s)

    def refresh(self) -> bool:
        """Consulta os IPs públicos de saída do gateway e atualiza o estado. Nunca lança exceção."""
        if not self.probe:
            return False
        try:
            ips = self.probe()
        except Exception:  # noqa: BLE001
            return False
        if not isinstance(ips, (list, tuple)):
            return False
        return self.update([x for x in ips if isinstance(x, str)], source="gateway")

    def has_home_ip(self) -> bool:
        with self.lock:
            return bool(self.gw_v4 or self.exec_v4 or self.gw_v6 or self.exec_v6 or self.extra_nets)

    def block_reason(self, ip_str: str, headers=None) -> str | None:
        """Devolve o motivo do bloqueio, ou None se a requisição veio de uma rede externa permitida."""
        if not self.enabled:
            return None
        if headers is not None:
            for k in ("Tailscale-User-Login", "Tailscale-User-Name"):
                if (headers.get(k) or "").strip():
                    return MSG_TAILNET
        ip = tailnet.parse_ip(ip_str)
        if ip is None:
            return MSG_BAD_IP
        if tailnet.is_tailnet(ip):
            return MSG_TAILNET
        if not ip.is_global:
            return MSG_HOME
        for net in self.extra_nets:
            if ip.version == net.version and ip in net:
                return MSG_HOME
        with self.lock:
            v4s = {x for x in (self.gw_v4, self.exec_v4) if x}
            v6_raw = list(dict.fromkeys(self.gw_v6 + self.exec_v6))
        if not v4s and not v6_raw and not self.extra_nets:
            return MSG_UNKNOWN
        if ip.version == 4 and str(ip) in v4s:
            return MSG_HOME
        if ip.version == 6:
            for net_str in v6_raw:
                if ip in ipaddress.ip_network(net_str, strict=False):
                    return MSG_HOME
        return None
