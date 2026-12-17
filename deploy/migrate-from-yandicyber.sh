#!/usr/bin/env bash
# Explicit migration of an installed YandiCyber host to Nitro. Requires root.
# Back up before replacement; preserve users/log evidence; start in detect/dry-run.
set -Eeuo pipefail
[[ "$EUID" -eq 0 ]] || { echo 'Run as root.' >&2; exit 1; }
PACKAGE="${1:?Usage: migrate-from-yandicyber.sh /path/nitro.deb [backup-dir]}"
BACKUP="${2:-/root/nitro-migration-$(date -u +%Y%m%d-%H%M%S)}"
[[ -f "$PACKAGE" && -f /var/lib/yandicyber/yandicyber.db ]] || { echo 'Package or legacy database not found.' >&2; exit 1; }
install -d -m 700 "$BACKUP"
if [[ ! -f "$BACKUP/config-and-app.tar.gz" ]]; then
  tar -czf "$BACKUP/config-and-app.tar.gz" /opt/yandicyber /etc/systemd/system/yandicyber.service /etc/nginx /etc/fail2ban 2>/dev/null
fi
iptables-save > "$BACKUP/iptables.before"
ip6tables-save > "$BACKUP/ip6tables.before"
rollback() {
  trap - ERR
  systemctl stop nitro 2>/dev/null || true
  tar -xzf "$BACKUP/config-and-app.tar.gz" -C /
  systemctl daemon-reload
  systemctl start yandicyber 2>/dev/null || true
  echo "Migration failed; legacy service/files restored. Backup: $BACKUP" >&2
  exit 1
}
trap rollback ERR
systemctl stop yandicyber
install -d -m 750 /var/lib/nitro
export NITRO_MIGRATION_BACKUP="$BACKUP"
python3 - <<'PY'
import sqlite3,os,ipaddress
from pathlib import Path
backup=Path(os.environ['NITRO_MIGRATION_BACKUP'])
old=sqlite3.connect('/var/lib/yandicyber/yandicyber.db')
for target in (backup/'legacy-database.db',Path('/var/lib/nitro/nitro.db')):
    new=sqlite3.connect(str(target));old.backup(new);new.close();target.chmod(0o600)
old.close()
db=sqlite3.connect('/var/lib/nitro/nitro.db')
for key,value in (('dry_run','1'),('agent_mode','detect'),('auto_block','0')):
    db.execute('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(key,value))
# Preserve the operator's SSH source as an explicit anti-lockout guard.
peer=os.environ.get('SSH_CONNECTION','').split()
if peer:
    try:
        ip=str(ipaddress.ip_address(peer[0]))
        row=db.execute("SELECT value FROM settings WHERE key='agent_allowlist'").fetchone()
        items=[v.strip() for v in (row[0] if row else '').split(',') if v.strip()]
        if ip not in items:items.append(ip)
        db.execute("INSERT INTO settings(key,value) VALUES('agent_allowlist',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(','.join(items),))
    except ValueError:pass
db.execute('DELETE FROM sessions');db.commit();db.close()
PY
if [[ -f /opt/yandicyber/config/config.json ]]; then cp /opt/yandicyber/config/config.json "$BACKUP/legacy-config.json"; fi
dpkg --remove yandicyber
dpkg --install "$PACKAGE"
if [[ -f "$BACKUP/legacy-config.json" ]]; then
  install -d /opt/nitro/config
  install -m 600 "$BACKUP/legacy-config.json" /opt/nitro/config/config.json
fi
# Rename only the old product's chains; existing ban rules and jump ordering stay intact.
for pair in 'iptables YANDICYBER NITRO' 'ip6tables YANDICYBER6 NITRO6'; do
  read -r tool old new <<< "$pair"
  if "$tool" -S "$old" >/dev/null 2>&1 && ! "$tool" -S "$new" >/dev/null 2>&1; then "$tool" -E "$old" "$new"; fi
done
systemctl restart nitro
for attempt in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:9090/ >/dev/null; then break; fi
  sleep 1
done
curl -fsS http://127.0.0.1:9090/ | grep -q 'Nitro'
systemctl is-active --quiet nitro
# Retire leftovers that dpkg does not own (runtime caches and persisted legacy data).
if [[ -d /opt/yandicyber ]]; then mv /opt/yandicyber "$BACKUP/legacy-runtime"; fi
if [[ -d /var/lib/yandicyber ]]; then mv /var/lib/yandicyber "$BACKUP/legacy-data"; fi
systemctl disable yandicyber 2>/dev/null || true
trap - ERR
echo "Nitro installed; legacy runtime retired. Users/evidence preserved; detect mode and dry-run on. Backup: $BACKUP"
