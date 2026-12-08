"""Laço do executor: puxa comandos, verifica, aplica no Pi-hole, expira liberações temporárias e se reporta."""
import ipaddress
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from ..protocol import b64, commands as cmds, devauth, tailnet
from . import domains
from .health import Health
from .pihole import Pihole, PiholeError
from .veto import Veto

MIN_TTL_S, MAX_TTL_S = 60, 30 * 24 * 3600
REPORT_EVERY_S = 60
HOME_IP_EVERY_S = 180
LIST_CAP = 500
BATCH_MAX = 50
PARENTS_BATCH_MAX = 80
BLOCKS_EVERY_S = 10
BLOCKS_CHUNK = 150
BLOCKS_BACKFILL_S = 3600
NET_PAGES = 20                    # até 20 mil consultas por leitura dos clientes que não são aparelhos pareados
QUERIED_MAX = 1000  # domínios consultados por aparelho em cada envio
NET_SKIP = {"127.0.0.1", "::1"}   # o próprio Pi-hole
OWN_STATUSES = {"REGEX", "DENYLIST", "REGEX_CNAME", "DENYLIST_CNAME"}
LIST_STATUSES = {"GRAVITY", "GRAVITY_CNAME"}


@dataclass
class ExecConfig:
    state_dir: str
    pihole_url: str
    pihole_password: str
    canary: str
    pihole_ca: str | None = None
    clients: dict | None = None       # {IP do aparelho na Tailscale: id do aparelho protegido}
    allow_mode: str = "exact"         # "regex": grava domínio + subdomínios como regex no Pi-hole (o guardião só vê o domínio)
    gravity_db: str | None = None     # gravity.db do Pi-hole: o que está nas listas dele (conteúdo adulto) não pode ser liberado; None desliga
    deploy_dir: str | None = None     # pasta do deployer (root): o executor deixa pedidos em inbox/ e lê offers.json e status.json; None = sem deploy
    home_ip_probe: bool = False       # consulta o IP público de casa (v4/v6) para enviar ao gateway no relatório (ligado no serviço)


def local_ips_checked() -> tuple[set[str], bool]:
    """Os endereços desta máquina (e se a leitura pelo comando `ip` funcionou)."""
    try:
        r = subprocess.run(["ip", "-o", "addr", "show"], capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            return set(), False
        out = r.stdout
    except (OSError, subprocess.SubprocessError):
        return set(), False
    return {f[3].split("/")[0] for f in (line.split() for line in out.splitlines()) if len(f) > 3 and f[2] in ("inet", "inet6")}, True


def local_ips() -> set[str]:
    """Os endereços desta máquina (o Pi-hole falando consigo mesmo, pela Tailscale ou pela rede, não é cliente de ninguém)."""
    return local_ips_checked()[0]


def net_id(ip: str) -> str | None:
    """Identificador de um cliente da rede que não é aparelho pareado ('net-192-168-2-90'). None se não for um IP."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return "net-" + (a.exploded if a.version == 6 else str(a)).replace(".", "-").replace(":", "-")


def _fmt_ttl(s: int) -> str:
    return f"{s // 86400} d" if s >= 86400 and s % 86400 == 0 else f"{s // 3600} h" if s >= 3600 and s % 3600 == 0 else f"{max(1, s // 60)} min"


class GatewayClient:
    def __init__(self, base: str, key, timeout: float = 40.0):
        self.base, self.key, self.timeout = base.rstrip("/"), key, timeout

    def call(self, method: str, path: str, body: dict | None = None, wait_s: float = 0):
        data = json.dumps(body).encode() if body is not None else b""
        h = devauth.headers(self.key, method, path, data, int(time.time()), os.urandom(9).hex())
        req = urllib.request.Request(self.base + path, data=data if method == "POST" else None, method=method, headers=h)
        if method == "POST":
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout + wait_s) as r:
                return json.loads(r.read(4_000_000) or b"{}")
        except urllib.error.HTTPError as e:
            raise GatewayError(e.code, e.read(2000).decode("utf-8", "replace")) from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise GatewayError(0, str(e)) from e


def _upload_file(gw: "GatewayClient", path: str, file: str, sha: str, size: int) -> None:
    """Envia um arquivo grande em pedaços (o gateway confere o SHA-256 da URL). A assinatura cobre esse SHA-256."""
    import http.client
    import urllib.parse
    u = urllib.parse.urlsplit(gw.base)
    conn = (http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection)(u.netloc, timeout=300)
    h = devauth.headers_digest(gw.key, "POST", path, sha, int(time.time()), os.urandom(9).hex())
    h["Content-Length"] = str(size)
    try:
        conn.putrequest("POST", u.path.rstrip("/") + path)
        for k, v in h.items():
            conn.putheader(k, v)
        conn.endheaders()
        with open(file, "rb") as f:
            while True:
                chunk = f.read(64 * 1024)
                if not chunk:
                    break
                conn.send(chunk)
        r = conn.getresponse()
        body = r.read(2000).decode("utf-8", "replace")
        if r.status != 200:
            raise GatewayError(r.status, body)
    except OSError as e:
        raise GatewayError(0, str(e)) from e
    finally:
        conn.close()


class GatewayError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(f"gateway {status}: {msg}")
        self.status = status


def parse_pairing(text: str) -> dict:
    try:
        d = json.loads(b64.dec(text.strip()))
        assert d["v"] == 1 and isinstance(d["guardians"], dict)
        return {"url": str(d["url"]).rstrip("/"), "rp": str(d["rp"]), "token": str(d["token"]), "guardians": d["guardians"]}
    except (ValueError, KeyError, AssertionError, TypeError) as e:
        raise ValueError("string de pareamento inválida") from e


class State:
    """Estado persistente: confiança fixada, contadores, cursor da fila e liberações temporárias."""

    def __init__(self, path: str):
        self.path = path
        self.lock = threading.RLock()
        self.data: dict[str, Any] = {"gateway": None, "consumer": None, "after": 0, "temp": [], "blocked_since": 0}
        if os.path.exists(path):
            with open(path) as f:
                self.data.update(json.load(f))

    def save(self) -> None:
        with self.lock:
            self._save()

    def _save(self) -> None:
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.data, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.path)


def load_or_create_key(path: str):
    from cryptography.hazmat.primitives import serialization
    if os.path.exists(path):
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), None)
    key = devauth.new_private_key()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return key


def pair(cfg: ExecConfig, pairing: str, name: str = "Pi-hole") -> str:
    """Registra o executor no gateway e fixa os guardiões do pareamento. Devolve o fingerprint."""
    p = parse_pairing(pairing)
    os.makedirs(cfg.state_dir, mode=0o700, exist_ok=True)
    key = load_or_create_key(os.path.join(cfg.state_dir, "executor.pem"))
    spki = devauth.spki_of(key)
    dev = devauth.device_id(spki)
    gw = GatewayClient(p["url"], key)
    body = {"pairing": p["token"], "pubkey": b64.enc(spki), "name": name, "kind": "executor"}
    gw.call("POST", "/v1/devices/register", body)
    st = State(os.path.join(cfg.state_dir, "state.json"))
    trust = cmds.Trust(p["rp"], p["url"], {g: cmds.Guardian(v["name"], dict(v["creds"])) for g, v in p["guardians"].items()})
    st.data.update(gateway=p["url"], consumer=cmds.Consumer(dev, trust).to_json(), after=0)
    st.save()
    return devauth.fingerprint(spki)


class Executor:
    def __init__(self, cfg: ExecConfig, pihole: Pihole | None = None, now=time.time, ip_probe=tailnet.probe_public_ips):
        self.cfg = cfg
        self.now = now
        self.ip_probe = ip_probe
        self.key = load_or_create_key(os.path.join(cfg.state_dir, "executor.pem"))
        self.state = State(os.path.join(cfg.state_dir, "state.json"))
        if not self.state.data["consumer"]:
            raise RuntimeError("executor não pareado: rode 'pair' primeiro")
        self.consumer = cmds.Consumer.from_json(self.state.data["consumer"])
        self.dev = devauth.device_id(devauth.spki_of(self.key))
        self.gw = GatewayClient(self.state.data["gateway"], self.key)
        self.pihole = pihole or Pihole(cfg.pihole_url, cfg.pihole_password, cfg.pihole_ca)
        self.executed: list[dict] = []
        self.failed: dict[str, str] = {}  # domínios que o último lote não aplicou, e por quê
        self._env: dict | None = None     # o comando assinado em execução: vai inteiro para o deployer, que confere a assinatura de novo
        self.last_report = 0.0
        self.health = Health()
        self._lists: dict | None = None
        self._lists_ts = 0.0
        self._home_probed: list[str] = []
        self._home_probe_ts = 0.0
        self.veto = Veto(cfg.gravity_db, self.state.data.get("veto_parents"))

    # --- execução ---------------------------------------------------------------
    def _guard(self, domain, allow: bool = False) -> str:
        d = domains.normalize(domain)
        canary = domains.normalize(self.cfg.canary) if self.cfg.canary else None
        if canary and d == canary:
            raise ValueError("o domínio-canário não pode ser alterado")
        if allow and canary and self.cfg.allow_mode == "regex" and canary.endswith("." + domains.rule_domain(d)):
            raise ValueError("a liberação cobriria o domínio-canário")  # a regex inclui os subdomínios
        if allow and (domains.is_public_suffix(d) or domains.is_public_suffix(domains.rule_domain(d))):
            raise ValueError("não se libera um sufixo inteiro (como com.br)")  # www.com.br vira a regra de com.br inteiro
        if allow:
            why = self.veto.reason(d, self.cfg.allow_mode == "regex")
            if why:
                raise ValueError(f"vetado: {why}")
        return d

    def _put(self, list_: str, d: str, who: str) -> None:
        if self.cfg.allow_mode == "regex":
            self.pihole.put_domain(list_, domains.to_regex(d), f"guardian:{who}", kind="regex")
        else:
            self.pihole.put_domain(list_, d, f"guardian:{who}")

    def _del(self, list_: str, d: str) -> None:
        """Tira o domínio da lista nas duas formas (exata e a regex gerada aqui); regras escritas à mão não são tocadas."""
        self.pihole.delete_domain(list_, d)
        for rx in domains.regex_forms(d):  # a atual (sem "www.") e a antiga (host inteiro)
            self.pihole.delete_domain(list_, rx, kind="regex")

    def _entries(self, list_: str) -> list[dict]:
        """Entradas da lista como domínios simples: as exatas e as regex geradas aqui."""
        out = {e["domain"]: e for e in self.pihole.list_entries(list_)}
        for e in self.pihole.list_entries(list_, kind="regex"):
            d = domains.from_regex(e["domain"])
            if d:
                out.setdefault(d, {"domain": d, "comment": e["comment"], "at": e.get("at", 0), "rx": True})  # rx: a regra cobre também os subdomínios
        return list(out.values())

    @staticmethod
    def _ttl(args: dict) -> int | None:
        ttl = args.get("ttl_s")
        if ttl is None:
            return None
        if not isinstance(ttl, int) or isinstance(ttl, bool) or not MIN_TTL_S <= ttl <= MAX_TTL_S:
            raise ValueError("duração fora do limite (1 min a 30 dias)")
        return ttl

    def _drop_temp(self, list_: str, domain: str) -> None:
        self.state.data["temp"] = [t for t in self.state.data["temp"] if (t["list"], t["domain"]) != (list_, domain)]

    def apply(self, cmd: dict) -> str:
        """Executa um comando já aceito (assinatura, papel, horário e contador conferidos). Devolve o resumo para o histórico."""
        t = cmd["type"]
        if t in cmds.TRUST_TYPES:
            return self._apply_trust(cmd)
        handler = {"pihole_allow": self._apply_one, "pihole_deny": self._apply_one, "pihole_batch": self._apply_batch,
                   "pihole_remove": self._apply_remove, cmds.T_PARENT_BLOCK: self._apply_parent_block,
                   cmds.T_DEPLOY: lambda c: self._queue_deploy(c["args"], c["guardian"], c["ctr"]),
                   cmds.T_PROJECT_ADD: lambda c: self._queue_project_add(c["args"], c["guardian"], c["ctr"]),
                   cmds.T_PI_RUN: lambda c: self._queue_pi_run(c["args"], c["guardian"], c["ctr"])}.get(t)
        if handler is None:
            raise ValueError(f"comando desconhecido: {t}")
        return handler(cmd)

    # Peças do apply: cada tipo de comando, e o que liberar e bloquear têm em comum (avulso ou em lote).
    def _add_temp(self, list_: str, d: str, ttl: int | None) -> None:
        if ttl:
            self.state.data["temp"].append({"list": list_, "domain": d, "expires": int(self.now()) + ttl})

    def _allow(self, d: str, ttl: int | None, who: str) -> None:
        self._put("allow", d, who)
        self._drop_temp("allow", d)
        self._add_temp("allow", d, ttl)

    def _deny(self, d: str, who: str) -> None:
        self._put("deny", d, who)
        self._del("allow", d)  # a lista de permissão vence a de bloqueio, então sai de lá
        self._drop_temp("allow", d)
        self._drop_temp("deny", d)

    @staticmethod
    def _summary(*parts: str) -> str:
        return " | ".join(p for p in parts if p)

    def _apply_trust(self, cmd: dict) -> str:
        self.consumer.apply_trust(cmd)
        if self.cfg.deploy_dir:   # a confiança do deployer acompanha (passkey nova do mestre, mestre novo)
            try:
                self._to_deployer({"kind": "trust", "guardian": cmd["guardian"]}, cmd["ctr"], "trust")
            except ValueError as e:
                return f"confiança atualizada (o deployer não recebeu: {e})"
        return "confiança atualizada"

    def _apply_one(self, cmd: dict) -> str:
        a, who, allow = cmd["args"], cmd["guardian"], cmd["type"] == "pihole_allow"
        d, ttl = self._guard(a.get("domain"), allow=allow), self._ttl(a)
        if allow:
            self._allow(d, ttl, who)
        else:
            self._deny(d, who)
            self._add_temp("deny", d, ttl)
        return f"{'liberado' if allow else 'bloqueado'} {d}" + (f" por {_fmt_ttl(ttl)}" if ttl else " (sem prazo)")

    def _apply_batch(self, cmd: dict) -> str:
        items, who = cmd["args"].get("items"), cmd["guardian"]
        if not isinstance(items, list) or not 1 <= len(items) <= BATCH_MAX:
            raise ValueError("lote inválido")
        ok: list[str] = []
        bad: list[str] = []
        blocked_now: list[str] = []
        self.failed = {}
        for it in items:
            try:
                if not isinstance(it, dict):
                    raise ValueError("item inválido")
                if it.get("deny") is True:
                    d = self._guard(it.get("domain"), allow=False)
                    self._deny(d, who)
                    blocked_now.append(d)
                    continue
                d, ttl = self._guard(it.get("domain"), allow=True), self._ttl(it)
                self._allow(d, ttl, who)
                ok.append(f"{d} por {_fmt_ttl(ttl)}" if ttl else d)
            except (ValueError, PiholeError) as e:  # um item que falha não derruba os outros
                name = str(it.get("domain"))[:60] if isinstance(it, dict) else "?"
                bad.append(f"{name}: {e}")
                self.failed[name] = str(e)[:100]
        if bad and not ok and not blocked_now:
            raise ValueError("; ".join(bad))
        return self._summary(f"liberados: {', '.join(ok)}" if ok else "", f"bloqueados: {', '.join(blocked_now)}" if blocked_now else "",
                             f"falharam: {'; '.join(bad)}" if bad else "")

    def _apply_parent_block(self, cmd: dict) -> str:
        a = cmd["args"]
        action = a.get("action")
        if action not in ("add", "remove"):
            raise ValueError("ação inválida")
        items = a.get("domains") if "domains" in a else [a.get("domain")]  # vários numa assinatura só
        if not isinstance(items, list) or not 1 <= len(items) <= PARENTS_BATCH_MAX:
            raise ValueError("lista de sites inválida")
        done: list[str] = []
        same: list[str] = []
        bad: list[str] = []
        for raw in items:
            try:
                d = domains.rule_domain(raw)
                changed = self.veto.add_parent(raw) if action == "add" else self.veto.remove_parent(raw)
            except ValueError as e:
                bad.append(f"{str(raw)[:60]}: {e}")
                continue
            (done if changed else same).append(d)
        self.state.data["veto_parents"] = list(self.veto.parents)
        self.state.save()
        if bad and not done and not same:
            raise ValueError("; ".join(bad))
        verb, past = ("vetados", "já estavam vetados") if action == "add" else ("vetos removidos", "não estavam vetados")
        return self._summary(f"{verb}: {', '.join(done)}" if done else "", f"{past}: {', '.join(same)}" if same else "",
                             f"falharam: {'; '.join(bad)}" if bad else "")

    def _apply_remove(self, cmd: dict) -> str:
        a = cmd["args"]
        list_ = a.get("list")
        if list_ not in ("allow", "deny"):
            raise ValueError("lista inválida")
        raw = a["domains"] if "domains" in a else [a.get("domain")]  # vários numa assinatura só
        if not isinstance(raw, list) or not 1 <= len(raw) <= BATCH_MAX:
            raise ValueError("lote inválido")
        done: list[str] = []
        bad: list[str] = []
        for x in raw:
            try:
                d = self._guard(x)
                self._del(list_, d)
                self._drop_temp(list_, d)
                done.append(d)
            except (ValueError, PiholeError) as e:  # um item que falha não derruba os outros
                bad.append(f"{str(x)[:60]}: {e}")
        if bad and not done:
            raise ValueError("; ".join(bad))
        return f"removido de {'liberados' if list_ == 'allow' else 'bloqueados'}: {', '.join(done)}" + (f" | falharam: {'; '.join(bad)}" if bad else "")

    def _to_deployer(self, req: dict, ctr: int, label: str) -> None:
        """Deixa um pedido na caixa do deployer (root), com o comando assinado inteiro: ele não confia no executor e confere tudo de novo."""
        if not self.cfg.deploy_dir:
            raise ValueError("este executor não está ligado a um deployer")
        inbox = os.path.join(self.cfg.deploy_dir, "inbox")
        req = {**req, "envelope": self._env, "ts": int(self.now())}
        tmp = os.path.join(inbox, f".tmp-{ctr}")
        try:
            with open(tmp, "w") as f:
                json.dump(req, f)
            # o deployer processa em ordem de nome: hora e contador com largura fixa (passkey nova antes do deploy que a usa)
            os.replace(tmp, os.path.join(inbox, f"{int(self.now())}-{ctr:012d}-{label}.json"))
        except OSError as e:
            raise ValueError(f"não consegui entregar o pedido ao deployer: {e}")

    def _queue_deploy(self, a: dict, who: str, ctr: int) -> str:
        try:
            cmds.check_deploy_args(a)
        except cmds.CommandError as e:
            raise ValueError(str(e))
        self._to_deployer({"project": a["project"], "commit": a["commit"], "sensitive_ok": bool(a.get("sensitive_ok")), "guardian": who}, ctr, a["project"])
        return f"deploy pedido: {a['project']} {a['commit'][:8]}"

    def _queue_pi_run(self, a: dict, who: str, ctr: int) -> str:
        """Script no Pi: o executor não roda nada (não tem poder para isso); entrega o comando assinado ao deployer, que roda como root."""
        try:
            cmds.check_pi_run_args(a)
        except cmds.CommandError as e:
            raise ValueError(str(e))
        self._to_deployer({"kind": "pi_run", "script": a["script"], "name": a.get("name", ""), "timeout_s": a.get("timeout_s", 600), "guardian": who}, ctr, "script")
        return f"script no Pi pedido: {(a.get('name') or 'sem nome')[:60]}"

    def _queue_project_add(self, a: dict, who: str, ctr: int) -> str:
        """Pedido de cadastro: o deployer confere o dono do repositório, o pacote e se o repositório é público."""
        try:
            cmds.check_project_add_args(a)
        except cmds.CommandError as e:
            raise ValueError(str(e))
        self._to_deployer({"kind": "project_add", "name": a["name"], "github": a["github"], "pkg": a["pkg"], "guardian": who}, ctr, "add-" + a["name"])
        return f"cadastro de app pedido: {a['name']} ({a['github']})"

    def sync_apks(self) -> int:
        """Leva ao gateway os APKs que o deployer baixou e ainda não estão lá (o aparelho os baixa do gateway depois do comando assinado)."""
        if not self.cfg.deploy_dir:
            return 0
        try:
            with open(os.path.join(self.cfg.deploy_dir, "apk-offers.json")) as f:
                offers = json.load(f).get("offers", [])
        except (OSError, ValueError):
            return 0
        want = {o["sha256"]: o for o in offers if isinstance(o, dict) and isinstance(o.get("sha256"), str) and len(o["sha256"]) == 64}
        if not want:
            return 0
        have = set(self.gw.call("GET", f"/v1/devices/{self.dev}/apks").get("have", []))
        sent = 0
        for sha in want:
            if sha in have:
                continue
            file = os.path.join(self.cfg.deploy_dir, "apks", sha + ".apk")
            try:
                size = os.path.getsize(file)
            except OSError:
                continue
            _upload_file(self.gw, f"/v1/devices/{self.dev}/apks/{sha}", file, sha, size)
            sent += 1
        return sent

    def _deploy_report(self) -> dict | None:
        """O que o deployer publicou: versões que o mestre pode aprovar e o resultado dos últimos deploys."""
        if not self.cfg.deploy_dir:
            return None
        out: dict = {}
        for key, name in (("offers", "offers.json"), ("status", "status.json"), ("apps", "apk-offers.json")):
            try:
                with open(os.path.join(self.cfg.deploy_dir, name)) as f:
                    out[key] = json.load(f)
            except (OSError, ValueError):
                out[key] = None
        return out

    def expire_temp(self) -> None:
        keep, now = [], int(self.now())
        for t in self.state.data["temp"]:
            if t["expires"] > now:
                keep.append(t)
                continue
            try:
                self._del(t["list"], t["domain"])
                self.executed.append({"type": "expirou", "ok": True, "msg": f"{t['list']} {t['domain']}"})
            except PiholeError as e:
                keep.append(t)  # tenta de novo no próximo ciclo
                print("expirar falhou:", e, file=sys.stderr)
        self.state.data["temp"] = keep
        self.state.save()

    def handle(self, env: dict) -> None:
        try:
            v = self.consumer.accept(env, now=self.now())  # janela de horário: relógio do executor, não o do navegador
        except cmds.CommandError as e:
            self.executed.append({"type": "?", "ok": False, "msg": f"recusado: {e}"})
            return
        self.failed = {}
        self._env = env
        try:
            msg = self.apply(v.cmd)
            self.executed.append({"type": v.cmd["type"], "ok": True, "msg": msg, **({"failed": self.failed} if self.failed else {})})
        except (ValueError, cmds.CommandError, PiholeError) as e:
            self.executed.append({"type": v.cmd["type"], "ok": False, "msg": str(e), **({"failed": self.failed} if self.failed else {})})
        self.state.data["consumer"] = self.consumer.to_json()  # contador consumido, deu certo ou não
        self.state.save()

    def _home_ips(self) -> tuple[list[str], bool]:
        """IPs públicos desta rede (IPv6 global direto das interfaces do Pi + IPv4/IPv6 consultados fora)."""
        addrs, ok = local_ips_checked()
        ips: set[str] = set()
        for raw in addrs:
            ip = tailnet.parse_global_ip(raw)
            if ip is not None:
                ips.add(str(ip))
        if self.cfg.home_ip_probe and self.ip_probe and (not self._home_probe_ts or self.now() - self._home_probe_ts >= HOME_IP_EVERY_S):
            try:
                probed = self.ip_probe()
                if isinstance(probed, (list, tuple)) and probed:
                    self._home_probed = [str(ip) for x in probed if (ip := tailnet.parse_global_ip(x)) is not None]
            except Exception:  # noqa: BLE001
                pass
            self._home_probe_ts = self.now()
        ips.update(self._home_probed)
        return sorted(ips), ok

    # --- relatório ---------------------------------------------------------------
    def report(self) -> None:
        r: dict[str, Any] = {"kind": "executor", "ts": int(self.now()), "canary_set": bool(self.cfg.canary),
             "ctrs": self.consumer.last_ctr, "temp": self.state.data["temp"][:100],
             "trust": {g: sorted(v.creds) for g, v in self.consumer.trust.guardians.items()},
             "roles": {g: v.role for g, v in self.consumer.trust.guardians.items()},
             "executed": self.executed[-50:]}
        home_ips, v6_checked = self._home_ips()
        if home_ips or v6_checked:
            r["home_ips"] = home_ips
            r["home_v6_checked"] = v6_checked
        try:
            r["health"] = self.health.sample(int(self.now()))  # o desempenho do Pi, para o site; falha aqui não impede o relatório
        except Exception as e:  # noqa: BLE001
            print("saúde:", e, file=sys.stderr)
        dr = self._deploy_report()
        if dr is not None:
            r["deploy"] = dr
            try:
                self.sync_apks()
            except (GatewayError, OSError) as e:
                print("apks:", e, file=sys.stderr)
        try:
            allow, deny = self._entries("allow"), self._entries("deny")
            # As entradas do Guardian vêm primeiro: com centenas de entradas suas no Pi-hole, o corte alfabético escondia as liberações dele.
            for name, entries in (("allow", allow), ("deny", deny)):
                # As mais recentes primeiro (a lista é cortada em LIST_CAP); `_at` é quando a entrada foi criada no Pi-hole.
                mine = [e for e in sorted(entries, key=lambda e: (-e.get("at", 0), e["domain"])) if e["comment"].startswith("guardian:")]
                others = sorted(e["domain"] for e in entries if not e["comment"].startswith("guardian:"))
                shown = [e["domain"] for e in mine] + others
                r[name] = shown[:LIST_CAP]
                kept = set(r[name])
                r[name + "_at"] = {e["domain"]: e["at"] for e in entries if e.get("at") and e["domain"] in kept}
                r[name + "_total"] = len(entries)
                r[name + "_by"] = {e["domain"]: e["comment"][9:] for e in entries if e["comment"].startswith("guardian:")}
            r["pihole_ok"] = True
            r["veto"] = self._veto_report(allow)
        except PiholeError as e:
            r["pihole_ok"], r["pihole_error"] = False, str(e)[:200]
        self.gw.call("POST", f"/v1/devices/{self.dev}/report", r)
        self.executed.clear()
        self.last_report = time.monotonic()

    def _veto_report(self, allow: list[dict]) -> dict:
        """Os sites vetados pelo mestre e a auditoria: liberações que o veto não deixaria passar hoje (a lista muda todo dia)."""
        self.veto.refresh()
        bad = []
        for e in allow:
            why = self.veto.reason(e["domain"], bool(e.get("rx")))  # exata só cobre ela mesma; a regex cobre os subdomínios
            if why:
                bad.append({"domain": e["domain"], "why": why, "by": e["comment"][9:] if e["comment"].startswith("guardian:") else ""})
        bad.sort(key=lambda x: x["domain"])
        return {"on": self.veto.enabled, "parents": sorted(self.veto.parents), "listed": len(self.veto.listed),
                "audit": bad[:100], "audit_total": len(bad)}

    # --- bloqueios ---------------------------------------------------------------
    def _list_name(self, list_id) -> str:
        """Nome da lista que bloqueou. O Pi-hole grava o id com sinal negativo nas consultas (-25 = lista 25).
        Lista que não existe mais (o dono a tirou) vira "lista removida (#N)"; sem id nenhum, ""."""
        if not isinstance(list_id, int) or isinstance(list_id, bool) or list_id == 0:
            return ""
        if self._lists is None or self.now() - self._lists_ts > 600:
            try:
                self._lists = self.pihole.list_names()
            except PiholeError:
                self._lists = self._lists or {}
            self._lists_ts = self.now()
        return self._lists.get(abs(list_id)) or f"lista removida (#{abs(list_id)})"

    def known_clients(self) -> dict:
        """IP -> aparelho: os que os aparelhos declaram no relatório (via gateway) e, por cima, o CLIENTS escrito à mão."""
        try:
            got = self.gw.call("GET", f"/v1/devices/{self.dev}/clients").get("clients", [])
            self._auto_clients = tailnet.ip_map({c["dev"]: c["ips"] for c in got
                                                 if isinstance(c, dict) and isinstance(c.get("dev"), str) and isinstance(c.get("ips"), list)})
        except (GatewayError, KeyError, TypeError) as e:
            print("clientes:", e, file=sys.stderr)  # sem o gateway, vale o último mapa bom
        return {**getattr(self, "_auto_clients", {}), **(self.cfg.clients or {})}

    def _blocked_entry(self, per: dict, q: dict, canary: str | None) -> float | None:
        """Soma um bloqueio ao mapa do aparelho. Devolve o horário dele (para avançar o ponto de leitura) ou None se não é bloqueio."""
        status, t = q.get("status"), q.get("time")
        kind = "own" if status in OWN_STATUSES else "list" if status in LIST_STATUSES else None
        if kind is None or not isinstance(t, (int, float)):
            return None
        cname = str(status).endswith("_CNAME")
        raw = q.get("cname") if cname and q.get("cname") else q.get("domain")
        try:
            d = domains.normalize(raw)
        except ValueError:
            return float(t)
        if d == canary:  # o canário é o teste de saúde do aparelho: bloqueado de propósito, não é pedido de ninguém
            return float(t)
        # Tudo que foi bloqueado aparece, com o motivo: "own" (nada liberou; dá para pedir), "list" (lista; só para ver)
        # e "veto" (site vetado pelo mestre; só para ver). Só "own" vira pedido de liberação.
        parent = self.veto.master_parent(d)
        src = "veto" if parent else kind
        e = per.setdefault(d, {"domain": d, "count": 0, "first": int(t), "last": int(t), "src": src, "list": "", "cname": cname})
        e["count"] += 1
        e["first"], e["last"] = min(e["first"], int(t)), max(e["last"], int(t))
        if src == "veto":
            e["list"] = parent
        elif src == "list" and not e["list"]:
            e["list"] = self._list_name(q.get("list_id"))
        return float(t)

    @staticmethod
    def _query_entry(per: dict, q: dict, canary: str | None) -> None:
        """Soma uma consulta (de qualquer resultado) ao mapa do aparelho: quantas vezes e quantas foram bloqueadas."""
        t = q.get("time")
        if not isinstance(t, (int, float)):
            return
        try:
            d = domains.normalize(q.get("domain"))
        except ValueError:
            return
        if d == canary:
            return
        blocked = 1 if q.get("status") in OWN_STATUSES or q.get("status") in LIST_STATUSES else 0
        e = per.setdefault(d, {"domain": d, "count": 0, "blocked": 0, "first": int(t), "last": int(t)})
        e["count"] += 1
        e["blocked"] += blocked
        e["first"], e["last"] = min(e["first"], int(t)), max(e["last"], int(t))

    def collect_blocks(self) -> int:
        """Lê no Pi-hole o que foi bloqueado e envia ao gateway: dos aparelhos pareados (com pedido de liberação) e dos outros
        clientes da rede (só para ver). Devolve quantos domínios."""
        clients = self.known_clients()
        since = self.state.data.get("blocked_since") or self.now() - BLOCKS_BACKFILL_S
        newest = since
        canary = domains.normalize(self.cfg.canary) if self.cfg.canary else None
        per_dev: dict[str, dict] = {}
        seen_dev: dict[str, dict] = {}  # tudo que cada aparelho consultou (bloqueado ou não)
        for ip, dev in clients.items():
            for q in self.pihole.queries(since, ip):
                self._blocked_entry(per_dev.setdefault(dev, {}), q, canary)
                self._query_entry(seen_dev.setdefault(dev, {}), q, canary)
                qt = q.get("time")
                if isinstance(qt, (int, float)):
                    newest = max(newest, float(qt))
        net: dict[str, dict] = {}  # id de rede -> {"name", "ip", "items"}
        mine = local_ips()
        for q in self.pihole.queries(since, None, max_pages=NET_PAGES):
            c: dict = q["client"] if isinstance(q.get("client"), dict) else {}
            ip = c.get("ip")
            if not isinstance(ip, str) or ip in clients or ip in NET_SKIP or ip in mine:
                continue
            nid = net_id(ip)
            if nid is None:
                continue
            n = net.setdefault(nid, {"name": str(c.get("name") or ip)[:60], "ip": ip, "items": {}, "seen": {}})
            self._blocked_entry(n["items"], q, None)
            self._query_entry(n["seen"], q, None)
            qt = q.get("time")
            if isinstance(qt, (int, float)):
                newest = max(newest, float(qt))
        total = 0
        for dev in sorted(per_dev):
            items = sorted(per_dev[dev].values(), key=lambda x: x["last"], reverse=True)
            for i in range(0, len(items), BLOCKS_CHUNK):
                self.gw.call("POST", f"/v1/devices/{self.dev}/blocked", {"dev": dev, "items": items[i:i + BLOCKS_CHUNK]})
            total += len(items)
        for nid in sorted(net):
            n = net[nid]
            items = sorted(n["items"].values(), key=lambda x: x["last"], reverse=True)
            for i in range(0, len(items), BLOCKS_CHUNK):
                self.gw.call("POST", f"/v1/devices/{self.dev}/blocked", {"dev": nid, "name": n["name"], "ip": n["ip"], "items": items[i:i + BLOCKS_CHUNK]})
            total += len(items)
        for dev in sorted(seen_dev):
            self._send_queried({"dev": dev}, seen_dev[dev])
        for nid in sorted(net):
            self._send_queried({"dev": nid, "name": net[nid]["name"], "ip": net[nid]["ip"]}, net[nid]["seen"])
        if newest > since:
            self.state.data["blocked_since"] = newest + 0.000001
            self.state.save()
        return total

    def _send_queried(self, head: dict, per: dict) -> None:
        items = sorted(per.values(), key=lambda x: x["last"], reverse=True)[:QUERIED_MAX]
        for i in range(0, len(items), BLOCKS_CHUNK):
            self.gw.call("POST", f"/v1/devices/{self.dev}/queried", {**head, "items": items[i:i + BLOCKS_CHUNK]})

    def _blocks_loop(self, stop) -> None:
        while not stop.is_set():
            try:
                self.collect_blocks()
            except (GatewayError, PiholeError) as e:
                print("bloqueios:", e, file=sys.stderr)
            stop.wait(BLOCKS_EVERY_S)

    # --- laço --------------------------------------------------------------------
    def step(self, wait_s: int = 25) -> int:
        """Um ciclo: consulta a fila, aplica o que veio, expira o que venceu e reporta se for hora. Devolve quantos comandos."""
        path = f"/v1/devices/{self.dev}/commands?after={self.state.data['after']}&wait={wait_s}"
        got = self.gw.call("GET", path, wait_s=wait_s)
        n = 0
        for c in got.get("commands", []):
            self.handle(c["envelope"])
            self.state.data["after"] = max(self.state.data["after"], c["seq"])
            self.state.save()
            n += 1
        self.expire_temp()
        if n or time.monotonic() - self.last_report >= REPORT_EVERY_S:
            self.report()
        return n

    def run(self, stop) -> None:
        delay = 2
        threading.Thread(target=self._blocks_loop, args=(stop,), daemon=True).start()
        while not stop.is_set():
            try:
                self.step()
                delay = 2
            except (GatewayError, PiholeError) as e:
                print("erro:", e, file=sys.stderr)
                stop.wait(delay)
                delay = min(delay * 2, 60)
        self.pihole.logout()
