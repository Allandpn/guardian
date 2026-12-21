#!/bin/sh
# Conserto do site do Guardian SEM o site (ele está fora do ar) e sem teclado: vai na partição de boot do SSD e o cmdline.txt o chama uma vez,
# como root (o mesmo jeito do guardian-visita.sh; veja docs/VISITA-PI.md). Ninguém ganha senha nem sudo: faz só o que está aqui e se apaga.
#
# O que faz:
#   1) Anota o diagnóstico completo (contêineres, OOM no kernel anterior, registros do vigia/gateway/Tailscale, DNS interno, firewall, serviços)
#      em guardian-reparo.log na partição de boot;
#   2) Reaplica o firewall, sobe o limite do contêiner do Tailscale para 384m/256 pids sem recriá-lo (preserva o volume ts-state),
#      liga/reinicia o Tailscale se necessário e recria só o contêiner do site (gateway);
#   3) Instala/atualiza o vigia novo (/usr/local/lib/guardian-root/vigia.sh + guardian-vigia.timer) na mesma visita.

SELF=/usr/local/sbin/guardian-reparo.sh
UNIT=/etc/systemd/system/guardian-reparo.service
ENVF=/etc/guardian-reparo.env
ME=$(readlink -f "$0")
GW=deploy-gateway-1
TS=deploy-tailscale-1
FW=/usr/local/lib/guardian-root/firewall.sh

if [ "$ME" != "$SELF" ]; then
  # ------------------------------------------------------------------ fase 1 (antes dos serviços)
  BOOT=$(dirname "$ME")
  LOG="$BOOT/guardian-reparo.log"
  echo "== $(date '+%F %T') fase 1 ($BOOT)" >> "$LOG"
  sed -i -e 's/ systemd\.run=[^ ]*//g' -e 's/ systemd\.run_success_action=[^ ]*//g' -e 's/ systemd\.unit=kernel-command-line\.target//g' "$BOOT/cmdline.txt"
  echo "cmdline.txt de volta ao normal: $(cat "$BOOT/cmdline.txt")" >> "$LOG"
  install -m 0700 -o root -g root "$ME" "$SELF"
  printf 'BOOT=%s\n' "$BOOT" > "$ENVF"
  cat > "$UNIT" <<EOF
[Unit]
Description=Guardian: conserto do site (roda uma vez e se apaga)
Wants=network-online.target
After=network-online.target docker.service

[Service]
Type=oneshot
EnvironmentFile=$ENVF
ExecStart=$SELF
TimeoutStartSec=900

[Install]
WantedBy=multi-user.target
EOF
  mkdir -p /etc/systemd/system/multi-user.target.wants
  ln -sf "$UNIT" /etc/systemd/system/multi-user.target.wants/guardian-reparo.service
  echo "fase 2 instalada; reiniciando" >> "$LOG"
  sync
  exit 0
fi

# -------------------------------------------------------------------- fase 2 (arranque normal, depois do Docker)
BOOT=${BOOT:-/boot/firmware}
LOG="$BOOT/guardian-reparo.log"
exec >> "$LOG" 2>&1
echo "== $(date '+%F %T') fase 2"
section() { echo; echo "---- $1"; }
netns() { p=$(docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null); [ -n "$p" ] && [ "$p" != 0 ] && readlink "/proc/$p/ns/net"; }
probe() {   # o site responde de dentro da rede do Tailscale? (é o caminho que o Funnel usa)
  timeout 10 docker exec "$TS" wget -q -T 5 -O - http://127.0.0.1:8080/healthz 2>&1 | head -c 200
}
ORIGIN=$(sed -n 's/^GATEWAY_ORIGIN=//p' /opt/guardian/deploy/gateway.env 2>/dev/null | tr -d '\r" ')
probe_pub() {
  [ -n "$ORIGIN" ] || { echo "(sem GATEWAY_ORIGIN)"; return 1; }
  curl -fsS -m 10 "$ORIGIN/healthz" 2>&1 | head -c 200
}

section "Docker";                 systemctl is-active docker; systemctl is-enabled docker
if ! systemctl is-active --quiet docker; then
  echo "o Docker estava parado: ligando"
  systemctl start docker; systemctl enable docker 2>/dev/null
  systemctl --no-pager status docker 2>&1 | tail -15
fi
sleep 30   # o Docker termina de subir os contêineres que reiniciam sozinhos
section "contêineres";            docker ps -a --format '{{.Names}}\t{{.Status}}\t{{.Image}}'
section "estado do Tailscale e do site"
for c in "$TS" "$GW"; do
  docker inspect -f "$c: {{.State.Status}} saída={{.State.ExitCode}} OOM={{.State.OOMKilled}} reinícios={{.RestartCount}} mem={{.HostConfig.Memory}} pids={{.HostConfig.PidsLimit}} inicio={{.State.StartedAt}} fim={{.State.FinishedAt}} erro={{.State.Error}} política={{.HostConfig.RestartPolicy.Name}}" "$c" 2>&1
done
section "OOM no boot anterior";   journalctl -k -b -1 --no-pager 2>&1 | grep -i -E 'oom|killed process|out of memory' | tail -20 || true
section "versão no ar";           git -C /opt/guardian -c safe.directory=/opt/guardian log -1 --oneline
section "serviços e timers";      systemctl --no-pager --plain list-units 'guardian*' 2>&1 | head -20; systemctl --no-pager list-timers 'guardian*' 2>&1 | head -10
section "vigia (histórico)";      journalctl -t guardian-vigia -n 60 --no-pager 2>&1
if [ -f /var/lib/guardian-vigia/last-outage.log ]; then
  section "última queda (vigia)"; cat /var/lib/guardian-vigia/last-outage.log 2>&1
fi
section "Tailscale do Pi";        timeout 10 tailscale status 2>&1 | head -20
section "Tailscale do contêiner"; timeout 10 docker exec "$TS" tailscale status 2>&1 | head -20; timeout 10 docker exec "$TS" tailscale funnel status 2>&1 | head -20
section "DNS e saída do contêiner"
timeout 10 docker exec "$TS" cat /etc/resolv.conf 2>&1
timeout 10 docker exec "$TS" wget --spider -T 5 -S https://controlplane.tailscale.com 2>&1 | head -10
section "firewall (iptables)"
iptables -S DOCKER-USER 2>&1
iptables -S GUARDIAN_GW 2>&1
iptables -S INPUT 2>&1 | grep -i 'br-guardian' || true
section "rede: site x Tailscale"; echo "site=$(netns "$GW") tailscale=$(netns "$TS")"
section "site responde (antes)";  probe; echo
section "publicação (antes)";     probe_pub; echo
section "registro do Tailscale (fim)"; docker logs --tail 80 "$TS" 2>&1 | grep -v -i 'authkey'
section "registro do site (fim)";      docker logs --tail 60 "$GW" 2>&1
section "deployer (fim)";         journalctl -u guardian-deployer -n 25 --no-pager 2>&1
section "executor (fim)";         journalctl -u guardian-executor -n 15 --no-pager 2>&1

section "conserto"
if [ -x "$FW" ]; then
  "$FW" 2>&1 || echo "aviso: $FW falhou"
elif [ -x /opt/guardian/deploy/firewall.sh ]; then
  /opt/guardian/deploy/firewall.sh 2>&1 || echo "aviso: /opt/guardian/deploy/firewall.sh falhou"
fi

if docker update --memory 384m --memory-swap 768m --pids-limit 256 "$TS" 2>&1 \
   || docker update --memory 384m --pids-limit 256 "$TS" 2>&1; then
  echo "limites do $TS atualizados para 384m / 256 pids"
else
  echo "aviso: não foi possível atualizar limites do $TS"
fi

st=$(docker inspect -f '{{.State.Status}}' "$TS" 2>/dev/null)
if [ "$st" != "running" ]; then
  echo "o contêiner do Tailscale estava em '$st': iniciando o mesmo contêiner (sem recriar, a identidade dele fica no volume)"
  [ "$st" = "restarting" ] && docker stop -t 10 "$TS" 2>&1
  docker start "$TS" 2>&1
  sleep 20
elif ! timeout 10 docker exec "$TS" tailscale status --peers=false >/dev/null 2>&1 || ! probe_pub >/dev/null 2>&1; then
  echo "o Tailscale do contêiner não estava atendendo: reiniciando o mesmo contêiner"
  docker restart "$TS" 2>&1
  sleep 20
fi
docker inspect -f "$TS agora: {{.State.Status}} OOM={{.State.OOMKilled}} reinícios={{.RestartCount}} mem={{.HostConfig.Memory}}" "$TS" 2>&1
docker logs --tail 30 "$TS" 2>&1 | grep -v -i 'authkey'

cd /opt/guardian && docker compose --env-file deploy/gateway.env -f deploy/docker-compose.yml up -d --no-deps --force-recreate gateway
sleep 20

section "atualizar vigia"
D=/usr/local/lib/guardian-root
mkdir -p "$D" /var/lib/guardian-vigia
cat > "$D/vigia.sh" <<'VIGIA'
#!/bin/sh
TS=deploy-tailscale-1
GW=deploy-gateway-1
S=/var/lib/guardian-vigia
FW=/usr/local/lib/guardian-root/firewall.sh
mkdir -p "$S"
log() { logger -t guardian-vigia "$*"; echo "$*"; }
count() { n=$(( $(cat "$S/$1" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$S/$1"; echo "$n"; }
ok() { echo 0 > "$S/$1"; }
now_s() { date +%s; }

apply_fw() {
  if [ -x "$FW" ]; then
    "$FW" >/dev/null 2>&1 || log "firewall falhou"
  elif [ -x /opt/guardian/deploy/firewall.sh ]; then
    /opt/guardian/deploy/firewall.sh >/dev/null 2>&1 || log "firewall (/opt) falhou"
  fi
}

bump_limits() {
  mem=$(timeout 10 docker inspect -f '{{.HostConfig.Memory}}' "$TS" 2>/dev/null || echo 0)
  case "$mem" in ''|*[!0-9]*) mem=0 ;; esac
  if [ "$mem" -gt 0 ] && [ "$mem" -lt 402653184 ]; then
    if out=$(timeout 15 docker update --memory 384m --memory-swap 768m --pids-limit 256 "$TS" 2>&1) \
       || out=$(timeout 15 docker update --memory 384m --pids-limit 256 "$TS" 2>&1); then
      log "limite do Tailscale ajustado para 384m/256 pids (era $mem bytes)"
    else
      log "docker update falhou: $out"
    fi
  fi
}

recreate_gw() {
  out=$(cd /opt/guardian && timeout 90 docker compose --env-file deploy/gateway.env -f deploy/docker-compose.yml up -d --no-deps --force-recreate gateway 2>&1) \
    || log "recriar o site falhou: $out"
}

mark_outage() {
  if [ ! -f "$S/outage_since" ]; then
    now_s > "$S/outage_since"
  fi
  since=$(cat "$S/outage_since" 2>/dev/null || now_s)
  case "$since" in ''|*[!0-9]*) since=$(now_s); echo "$since" > "$S/outage_since" ;; esac
  echo $(( $(now_s) - since ))
}

clear_outage() {
  ok site
  ok pub
  ok docker
  rm -f "$S/outage_since"
}

save_snapshot() {
  {
    echo "== $(date '+%F %T') queda prolongada (${1}s)"
    timeout 15 docker ps -a --format '{{.Names}}\t{{.Status}}\t{{.Image}}' 2>&1 || true
    for c in "$TS" "$GW"; do
      timeout 10 docker inspect -f "$c: status={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} restarts={{.RestartCount}} mem={{.HostConfig.Memory}} err={{.State.Error}}" "$c" 2>&1 || true
    done
    echo "-- tailscale status (host)"
    timeout 10 tailscale status 2>&1 | head -20 || true
    echo "-- tailscale status (container)"
    timeout 10 docker exec "$TS" tailscale status 2>&1 | head -20 || true
    echo "-- resolv.conf (container)"
    timeout 10 docker exec "$TS" cat /etc/resolv.conf 2>&1 || true
    echo "-- logs $TS"
    timeout 10 docker logs --tail 50 "$TS" 2>&1 | grep -v -i 'authkey' || true
    echo "-- logs $GW"
    timeout 10 docker logs --tail 40 "$GW" 2>&1 || true
  } > "$S/last-outage.log" 2>&1
}

maybe_escalate() {
  timeout 10 tailscale status >/dev/null 2>&1 || { log "Tailscale do Pi fora do ar: sem escalar"; return 0; }
  outage=$(mark_outage)
  now=$(now_s)

  # Etapa 3 (último recurso): >= 60 min fora com o Pi online, uptime >= 30 min, no máximo 1x a cada 24h.
  last_rb=$(cat "$S/last_reboot" 2>/dev/null || echo 0)
  case "$last_rb" in ''|*[!0-9]*) last_rb=0 ;; esac
  up=$(cut -d. -f1 /proc/uptime 2>/dev/null || echo 0)
  case "$up" in ''|*[!0-9]*) up=0 ;; esac
  if [ "$outage" -ge 3600 ] && [ "$up" -ge 1800 ] && [ $(( now - last_rb )) -ge 86400 ]; then
    log "guardian-gw fora há ${outage}s com Pi online (uptime=${up}s): reiniciando o Pi (último recurso)"
    save_snapshot "$outage"
    echo "$now" > "$S/last_reboot"
    rm -f "$S/outage_since"
    sync
    systemctl reboot
    exit 0
  fi

  # Etapa 2: >= 20 min fora com o Pi online (cooldown 30 min): reinicia o serviço Docker inteiro e reaplica o firewall.
  last_dk=$(cat "$S/docker_restart" 2>/dev/null || echo 0)
  case "$last_dk" in ''|*[!0-9]*) last_dk=0 ;; esac
  if [ "$outage" -ge 1200 ] && [ $(( now - last_dk )) -ge 1800 ]; then
    log "guardian-gw fora há ${outage}s com Pi online: reiniciando serviço Docker e reaplicando firewall"
    save_snapshot "$outage"
    echo "$now" > "$S/docker_restart"
    systemctl restart docker 2>&1 || log "reiniciar docker falhou"
    sleep 15
    apply_fw
    bump_limits
    timeout 30 docker start "$TS" >/dev/null 2>&1 || true
    sleep 10
    recreate_gw
    return 0
  fi
}

# 0) Docker ativo e respondendo?
if ! systemctl is-active --quiet docker; then
  log "Docker parado: ligando"
  systemctl start docker
  sleep 10
  apply_fw
  exit 0
fi
if ! timeout 15 docker info >/dev/null 2>&1; then
  n=$(count docker)
  log "Docker não responde ($n)"
  if [ "$n" -ge 2 ]; then
    log "Docker travado há $n verificações: reiniciando serviço Docker"
    systemctl restart docker
    sleep 15
    apply_fw
    ok docker
  fi
  maybe_escalate
  exit 0
fi
ok docker

bump_limits

# 1) Contêiner do Tailscale está rodando?
st=$(timeout 10 docker inspect -f '{{.State.Status}}' "$TS" 2>/dev/null || true)
if [ "$st" != running ]; then
  oom=$(timeout 10 docker inspect -f '{{.State.OOMKilled}}' "$TS" 2>/dev/null || true)
  ec=$(timeout 10 docker inspect -f '{{.State.ExitCode}}' "$TS" 2>/dev/null || true)
  log "Tailscale do Guardian em '${st:-ausente}' (exit=$ec oom=$oom): recuperando (mesmo contêiner)"
  apply_fw
  if [ "$st" = restarting ]; then
    timeout 30 docker stop -t 10 "$TS" >/dev/null 2>&1 || true
  fi
  timeout 30 docker start "$TS" >/dev/null 2>&1 || log "docker start $TS falhou"
  sleep 10
  recreate_gw
  maybe_escalate
  exit 0
fi

# 2) Site responde por dentro da rede do Tailscale? (não encerra antes de checar a publicação!)
if timeout 10 docker exec "$TS" wget -q -T 5 -O - http://127.0.0.1:8080/healthz 2>/dev/null | grep -q '"ok"'; then
  ok site
else
  n=$(count site)
  if [ "$n" -ge 2 ]; then
    log "site sem resposta interna há $n verificações: recriando só o contêiner do site"
    recreate_gw
    ok site
  fi
fi

# 3) Publicação responde pela tailnet e o Tailscale interno está conectado?
timeout 10 tailscale status >/dev/null 2>&1 || { log "Tailscale do Pi fora do ar: esperando"; exit 0; }
ORIGIN=$(sed -n 's/^GATEWAY_ORIGIN=//p' /opt/guardian/deploy/gateway.env 2>/dev/null | tr -d '\r" ')
[ -n "$ORIGIN" ] || exit 0

ts_ok=0
timeout 10 docker exec "$TS" tailscale status --peers=false >/dev/null 2>&1 && ts_ok=1
pub_ok=0
curl -fsS -m 10 "$ORIGIN/healthz" 2>/dev/null | grep -q '"ok"' && pub_ok=1

if [ "$ts_ok" = 1 ] && [ "$pub_ok" = 1 ]; then
  clear_outage
  exit 0
fi

n=$(count pub)
outage=$(mark_outage)
log "publicação falhou (n=$n outage=${outage}s ts_ok=$ts_ok pub_ok=$pub_ok)"
last=$(cat "$S/restart" 2>/dev/null || echo 0)
case "$last" in ''|*[!0-9]*) last=0 ;; esac
if [ "$n" -ge 3 ] && [ $(( $(now_s) - last )) -ge 900 ]; then
  log "publicação sem resposta há $n verificações (${outage}s): reaplicando firewall, reiniciando $TS e recriando $GW"
  now_s > "$S/restart"
  apply_fw
  timeout 45 docker restart "$TS" >/dev/null 2>&1 || log "reiniciar o Tailscale falhou"
  sleep 10
  recreate_gw
  ok pub
  exit 0
fi
maybe_escalate
VIGIA
chmod 0755 "$D/vigia.sh"
cat > /etc/systemd/system/guardian-vigia.service <<'UNIT'
[Unit]
Description=Guardian: vigia do site (conserta sozinho)
After=docker.service network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/lib/guardian-root/vigia.sh
TimeoutStartSec=300
UNIT
cat > /etc/systemd/system/guardian-vigia.timer <<'UNIT'
[Unit]
Description=Guardian: vigia do site a cada 2 min
[Timer]
OnBootSec=3min
OnUnitInactiveSec=2min
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl enable --now guardian-vigia.timer
systemctl list-timers guardian-vigia.timer --no-pager 2>&1 | head -3

section "rede depois";            echo "site=$(netns "$GW") tailscale=$(netns "$TS")"
section "Tailscale depois";       timeout 10 docker exec "$TS" tailscale status 2>&1 | head -20
section "site responde (depois)"
r=$(probe)
echo "$r"
section "publicação (depois)"
p=$(probe_pub)
echo "$p"
if echo "$r" | grep -q '"ok"' && echo "$p" | grep -q '"ok"'; then
  RES=OK
elif echo "$r" | grep -q '"ok"'; then
  RES=SITE_OK_PUB_FALHOU
  section "logs do Tailscale após falha de publicação"
  docker logs --tail 40 "$TS" 2>&1 | grep -v -i 'authkey'
else
  RES=FALHOU
fi

rm -f /etc/systemd/system/multi-user.target.wants/guardian-reparo.service "$UNIT" "$ENVF" "$BOOT/guardian-reparo.sh"
systemctl daemon-reload
echo; echo "== $(date '+%F %T') fim ($RES)"
sync
rm -f "$SELF"
