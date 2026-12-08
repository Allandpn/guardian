"""IPs de aparelhos na Tailscale e utilitários de IP público (usados pelo gateway e pelo executor)."""
import ipaddress
import urllib.error
import urllib.request

TAILNET_V4 = ipaddress.ip_network("100.64.0.0/10")
TAILNET_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
MAX_IPS = 4

PUBLIC_V4_URLS = (
    "https://api4.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://ifconfig.me/ip",
)
PUBLIC_V6_URLS = (
    "https://api6.ipify.org",
    "https://ipv6.icanhazip.com",
)


def parse_ip(raw: str):
    """Converte texto em endereço IPv4 ou IPv6 canônico (desembrulhando ::ffff:x.x.x.x). None se inválido."""
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    return ip.ipv4_mapped or ip if ip.version == 6 else ip


def is_tailnet(ip) -> bool:
    return ip in (TAILNET_V4 if ip.version == 4 else TAILNET_V6)


def parse_global_ip(raw: str):
    """Só endereço IPv4 ou IPv6 público (roteável na internet e fora da Tailscale). None para o resto."""
    ip = parse_ip(raw)
    if ip is None or not ip.is_global or is_tailnet(ip):
        return None
    return ip


def probe_public_ips(timeout: float = 5.0, opener=urllib.request.urlopen) -> list[str]:
    """Descobre o IP público de saída (IPv4 e, se houver rota, IPv6). Nunca lança exceção."""
    found: list[str] = []
    for version, urls in ((4, PUBLIC_V4_URLS), (6, PUBLIC_V6_URLS)):
        for url in urls:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "guardian"})
                with opener(req, timeout=timeout) as r:
                    text = r.read(128).decode("ascii", "ignore")
                ip = parse_global_ip(text)
                if ip is not None and ip.version == version:
                    found.append(str(ip))
                    break
            except (urllib.error.URLError, TimeoutError, OSError, ValueError):
                continue
    return found


def valid_ips(raw) -> list[str]:
    """Só endereços da Tailscale, em forma canônica, sem repetição. Qualquer outra coisa é ignorada."""
    out: list[str] = []
    if not isinstance(raw, list):
        return out
    for x in raw[:MAX_IPS * 2]:
        try:
            ip = ipaddress.ip_address(x.strip()) if isinstance(x, str) else None
        except ValueError:
            continue
        if ip is not None and ip in (TAILNET_V4 if ip.version == 4 else TAILNET_V6) and str(ip) not in out:
            out.append(str(ip))
    return out[:MAX_IPS]


def ip_map(claims: dict[str, list]) -> dict[str, str]:
    """{aparelho: IPs declarados} -> {IP: aparelho}. Um IP declarado por mais de um aparelho é ambíguo e não vale para nenhum."""
    owners: dict[str, set[str]] = {}
    for dev, ips in claims.items():
        for ip in valid_ips(ips):
            owners.setdefault(ip, set()).add(dev)
    return {ip: next(iter(d)) for ip, d in owners.items() if len(d) == 1}
