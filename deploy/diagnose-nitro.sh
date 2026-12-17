#!/usr/bin/env bash
# Read-only health report for Nitro, plus an optional restart.
#   sudo bash diagnose-nitro.sh            # report only
#   sudo bash diagnose-nitro.sh --restart   # report, then restart the service
set -uo pipefail

echo "== time =="; date -Is
echo "== service =="; systemctl --no-pager --lines=20 status nitro || true
echo "== unit =="; systemctl cat nitro 2>/dev/null | sed -n '1,40p'
echo "== restart count =="; systemctl show nitro -p NRestarts -p ActiveState -p SubState -p MemoryCurrent -p TasksCurrent || true
echo "== memory =="; free -m; echo "-- swap --"; swapon --show || true
echo "== disk =="; df -h / /var /var/lib/nitro 2>/dev/null | sort -u
echo "== load =="; uptime
echo "== oom kills =="; journalctl -k --since '-2 days' | grep -i -E 'out of memory|oom-kill' | tail -n 20 || true
echo "== listen 9090 =="; ss -ltnp | grep -E ':9090|:22|:80|:443' || echo "nothing listening on those ports"
echo "== http from the host (TLS first, then plain HTTP) =="
curl -skS -o /dev/null -w 'local https 9090: %{http_code} in %{time_total}s\n' --max-time 10 https://127.0.0.1:9090/healthz || true
curl -sS -o /dev/null -w 'local http  9090: %{http_code} in %{time_total}s\n' --max-time 10 http://127.0.0.1:9090/healthz || true
echo "== nitro log (100 lines) =="; journalctl -u nitro -n 100 --no-pager || true
echo "== nitro db and files =="; ls -lh /var/lib/nitro/ 2>/dev/null || true
echo "== firewall chains =="
iptables -S NITRO 2>/dev/null | head -n 60 || echo "no NITRO chain (IPv4)"
ip6tables -S NITRO6 2>/dev/null | head -n 60 || echo "no NITRO6 chain (IPv6)"
echo "== nginx =="; nginx -t 2>&1 | tail -n 3 || true

if [[ "${1:-}" == "--restart" ]]; then
  echo "== restart =="
  systemctl restart nitro
  sleep 3
  systemctl --no-pager --lines=5 status nitro || true
  curl -skS -o /dev/null -w 'local 9090 after restart: %{http_code}\n' --max-time 10 https://127.0.0.1:9090/healthz || true
fi
