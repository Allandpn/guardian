#!/bin/sh
# Instala o VIGIA do Guardian no Pi. Para colar em PC > Executar agora > Raspberry Pi (o mestre assina; roda como root, uma vez).
# O vigia roda a cada 2 min e conserta sozinho o que derruba o site, em etapas:
#   - Docker parado ou travado (religa/reinicia e reaplica o firewall);
#   - Contêiner do Tailscale parado, em loop (restarting) ou com limite antigo de 128m (sobe limite para 384m/256 pids sem recriar);
#   - Site sem responder por dentro (recria só o contêiner do site, sem pular a checagem do Tailscale);
#   - Publicação ou Tailscale interno fora (etapa 1: reaplica firewall + reinicia Tailscale + recria site;
#     etapa 2 após 20 min com o Pi online: reinicia o serviço Docker inteiro;
#     etapa 3 após 60 min com o Pi online: reinicia o Pi, no máximo 1x a cada 24h e com uptime >= 30 min).
# Nunca recria o contêiner do Tailscale nem mexe nos volumes. Registro: journalctl -t guardian-vigia e /var/lib/guardian-vigia/last-outage.log
set -e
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
echo "== primeira verificação"
"$D/vigia.sh" || echo "(vigia saiu com código $?)"
echo "== timer"; systemctl list-timers guardian-vigia.timer --no-pager | head -3
