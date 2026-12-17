#!/usr/bin/env bash
# Install from a Nitro source directory: sudo bash nitro-install.sh --yes
# Auto-detects Ubuntu, Debian, RHEL, Rocky, AlmaLinux, CentOS Stream, Fedora
# and Amazon Linux 2023, then installs the required packages and console.
set -Eeuo pipefail
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR=/opt/nitro
DATA_DIR=/var/lib/nitro
SERVICE=/etc/systemd/system/nitro.service
HOST="${NITRO_HOST:-127.0.0.1}"
PORT="${NITRO_PORT:-9090}"
LAN_SOURCE="${NITRO_LAN_SOURCE:-}"
TLS_CERT="${NITRO_TLS_CERT:-}"
TLS_KEY="${NITRO_TLS_KEY:-}"
DRY_RUN=0; YES=0; DO_PACKAGES=1; DO_FIREWALL=1
SENSOR=unchanged; INLINE_PORTS=80,443,8080,8443; REPLACE_VENDOR=0
usage() {
 cat <<'EOF'
Nitro installer (run beside nitro/, deploy/ and config/)
  --dry-run           Print the plan without changes (no root required)
  --yes, -y           Install without the APPLY prompt
  --no-packages       Never run a package manager
  --no-firewall       Never change or start a firewall
  --host ADDRESS      New install bind address (default 127.0.0.1)
  --port PORT         New install port (default 9090)
  --lan-source CIDR   Explicit management network to allow in an active firewall
  --sensor MODE       unchanged (default), passive or inline
  --inline-ports LIST Web TCP ports; excludes SSH and the management console
  --replace-vendor    Explicitly replace an active vendor Suricata service
Existing service configuration, TLS drop-ins, users and settings are preserved.
Remote listeners require NITRO_TLS_CERT and NITRO_TLS_KEY on new installations.
EOF
}
while (($#)); do
 case "$1" in
  --dry-run) DRY_RUN=1;; --yes|-y) YES=1;; --no-packages) DO_PACKAGES=0;;
  --no-firewall) DO_FIREWALL=0;; --host) HOST="${2:?Missing host}"; shift;;
  --port) PORT="${2:?Missing port}"; shift;; --lan-source) LAN_SOURCE="${2:?Missing network}"; shift;;
  --sensor) SENSOR="${2:?Missing sensor mode}"; shift;; --inline-ports) INLINE_PORTS="${2:?Missing ports}"; shift;;
  --replace-vendor) REPLACE_VENDOR=1;;
  --help|-h) usage; exit 0;; *) echo "Unknown option: $1" >&2; exit 2;;
 esac; shift
done
[[ -d "$SRC_DIR/nitro" && -d "$SRC_DIR/deploy" ]] || { echo 'Run this installer from the complete Nitro source distribution.' >&2; exit 1; }
OS_RELEASE=/etc/os-release
if ((DRY_RUN)) && [[ -n "${NITRO_TEST_OS_RELEASE:-}" ]]; then OS_RELEASE="$NITRO_TEST_OS_RELEASE";fi
[[ -r "$OS_RELEASE" ]] || { echo 'Missing /etc/os-release.' >&2;exit 1; }
. "$OS_RELEASE"
# Distro and package manager detection.
DISTRO_ID="$(printf '%s' "${ID:-}" | tr '[:upper:]' '[:lower:]')"
DISTRO_LIKE=" $(printf '%s' "${ID_LIKE:-}" | tr '[:upper:]' '[:lower:]') "
major="${VERSION_ID%%.*}"
FAMILY=''
case "$DISTRO_ID" in
 ubuntu)
  FAMILY=debian; [[ "$major" =~ ^[0-9]+$ && "$major" -ge 22 ]] || { echo 'Use Ubuntu 22.04 or newer.' >&2;exit 1; };;
 debian)
  FAMILY=debian; [[ "$major" =~ ^[0-9]+$ && "$major" -ge 12 ]] || { echo 'Use Debian 12 or newer.' >&2;exit 1; };;
 rocky|almalinux|rhel|redhat)
  FAMILY=rhel; [[ "$major" =~ ^[0-9]+$ && "$major" -ge 8 ]] || { echo 'RHEL family 8 or newer is required.' >&2; exit 1; };;
 centos)
  FAMILY=rhel; [[ "${NAME:-}" == *Stream* && "$major" =~ ^[0-9]+$ && "$major" -ge 9 ]] || { echo 'Use CentOS Stream 9 or newer. CentOS Linux is end of life.' >&2; exit 1; };;
 fedora)
  FAMILY=rhel;;
 amzn)
  FAMILY=rhel; [[ "$major" == 2023 ]] || { echo 'Use Amazon Linux 2023; Amazon Linux 2 is unsupported.' >&2;exit 1; };;
 *)
  case "$DISTRO_LIKE" in
   *" debian "*|*" ubuntu "*) FAMILY=debian;;
   *" rhel "*|*" fedora "*|*" centos "*) FAMILY=rhel;;
   *) echo "Unsupported distribution: ${PRETTY_NAME:-unknown}" >&2; exit 1;;
  esac;;
esac
NEED_PM=0; ((DO_PACKAGES && !DRY_RUN)) && NEED_PM=1
if [[ "$FAMILY" == debian ]]; then
 PM=apt
 if ((NEED_PM)) && ! command -v apt-get >/dev/null 2>&1; then echo 'apt-get was not found. Install apt or use a supported distribution.' >&2; exit 1; fi
 MANDATORY=(ca-certificates curl tar python3)
 OPTIONAL=(python3-yaml python3-venv python3-pip iproute2 iptables ipset auditd tzdata)
else
 if command -v dnf >/dev/null 2>&1; then PM=dnf
 elif command -v yum >/dev/null 2>&1; then PM=yum
 elif ((NEED_PM)); then echo 'dnf/yum was not found. Install the package manager or use a supported distribution.' >&2; exit 1
 else PM=dnf; fi
 MANDATORY=(ca-certificates curl tar)
 OPTIONAL=(iproute iptables ipset audit tzdata)
 if [[ "$DISTRO_ID" == amzn ]]; then
  MANDATORY+=(python3 python3-pip); OPTIONAL+=(python3-pyyaml python3-yaml)
 elif [[ "$major" == 8 && "$DISTRO_ID" != fedora ]]; then
  MANDATORY+=(python3.11 python3.11-pip); OPTIONAL+=(python3.11-pyyaml python3-pyyaml)
 else
  MANDATORY+=(python3 python3-pip); OPTIONAL+=(python3-pyyaml python3-yaml)
 fi
fi
[[ "$PORT" =~ ^[0-9]{1,5}$ && "$PORT" -ge 1 && "$PORT" -le 65535 ]] || { echo 'Invalid port.' >&2; exit 1; }
[[ "$HOST" =~ ^[a-zA-Z0-9:.-]+$ ]] || { echo 'Invalid listener address.' >&2; exit 1; }
find_python() {
 for candidate in python3 python3.13 python3.12 python3.11 python3.10 python3.9; do
  if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; assert sys.version_info >= (3,9)' >/dev/null 2>&1; then
   command -v "$candidate"; return 0
  fi
 done
 return 1
}
PYTHON="$(find_python || true)"
printf 'Host: %s\n' "${PRETTY_NAME:-unknown}"
printf 'Detected: ID=%s version=%s family=%s package-manager=%s\n' "${DISTRO_ID:-unknown}" "${VERSION_ID:-unknown}" "$FAMILY" "$PM"
printf 'Runtime: %s\n' "${PYTHON:-install Python >=3.9}"
printf 'Required packages: %s\n' "${MANDATORY[*]}"
printf 'Optional packages (best effort): %s\n' "${OPTIONAL[*]}"
printf 'Firewall: active manager only; explicit source required\n'
[[ "$SENSOR" == unchanged || "$SENSOR" == passive || "$SENSOR" == inline ]] || { echo 'Sensor must be unchanged, passive or inline.' >&2;exit 2; }
if [[ "$SENSOR" != unchanged ]]; then OPTIONAL+=(suricata);fi
if (( ! DO_FIREWALL )) && [[ "$SENSOR" != unchanged ]]; then echo '--no-firewall requires --sensor unchanged; changing sensor modes can change existing hooks.' >&2;exit 2;fi
if [[ "$SENSOR" == inline ]]; then
 IFS=, read -ra ports <<< "$INLINE_PORTS"
 ((${#ports[@]})) || { echo 'Inline ports are required.' >&2;exit 2; }
 for port in "${ports[@]}"; do
  [[ "$port" =~ ^[0-9]{1,5}$ ]] && ((10#$port >= 1 && 10#$port <= 65535 && 10#$port != 22 && 10#$port != PORT)) || { echo 'Invalid inline port: do not queue SSH or the Nitro console.' >&2;exit 2; }
 done
fi
printf 'Architecture: %s\nSensor: %s\n' "$(uname -m)" "$SENSOR"
echo 'Integration discovery: nginx/apache, UFW/firewalld/iptables, auditd, Suricata and SELinux.'
for tool in nginx apachectl apache2ctl httpd ufw firewall-cmd iptables auditctl suricata getenforce; do
 if command -v "$tool" >/dev/null 2>&1; then printf '  %s: available\n' "$tool"; fi
done
echo 'Existing service states and firewall manager are preserved.'
((DO_PACKAGES)) || echo 'Package installation disabled, including optional packages.'
((DO_FIREWALL)) || echo 'All firewall changes disabled.'
((DRY_RUN)) && { echo 'Dry run: no changes made.'; exit 0; }
[[ $EUID -eq 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] || { echo 'A booted systemd Linux host is required. This container/session has no service manager.' >&2;exit 1; }
if (( ! YES )); then read -r -p 'Type APPLY to install Nitro: ' answer </dev/tty; [[ "$answer" == APPLY ]] || exit 1; fi
pkg_install() {
 case "$PM" in
  apt) DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@";;
  dnf) dnf install -y --setopt=install_weak_deps=False "$@";;
  yum) yum install -y "$@";;
 esac
}
if ((DO_PACKAGES)); then
 echo 'Updating package metadata...'
 case "$PM" in
  apt) apt-get update -y;;
  dnf) dnf makecache -y >/dev/null 2>&1 || true;;
  yum) yum makecache -y >/dev/null 2>&1 || true;;
 esac
 echo "Installing required packages: ${MANDATORY[*]}"
 pkg_install "${MANDATORY[@]}" || {
  echo "Required package installation failed. Enable the OS repositories and retry. On RHEL/Rocky/Alma/CentOS register the host first; on Amazon Linux check network access." >&2
  exit 1
 }
 for pkg in "${OPTIONAL[@]}"; do
  if pkg_install "$pkg" >/dev/null 2>&1; then printf '  installed: %s\n' "$pkg"
  else printf '  optional package skipped: %s\n' "$pkg"; fi
 done
fi
if [[ -z "$PYTHON" ]]; then PYTHON="$(find_python || true)";fi
[[ -n "$PYTHON" ]] || { echo 'Install Python >=3.9, then run again. System Python is never replaced.' >&2; exit 1; }
# Use an isolated runtime only when the chosen Python lacks YAML.
RUNTIME_SITE=''
if ! "$PYTHON" -c 'import yaml' >/dev/null 2>&1; then
 ((DO_PACKAGES)) || { echo 'PyYAML is missing for the chosen interpreter; --no-packages forbids installing it.' >&2;exit 1; }
 echo 'PyYAML is missing; preparing an isolated runtime.'
 rm -rf /opt/nitro-runtime
 if "$PYTHON" -m venv /opt/nitro-runtime >/dev/null 2>&1 && /opt/nitro-runtime/bin/python -m pip install --disable-pip-version-check 'PyYAML>=6.0,<7'; then
  PYTHON=/opt/nitro-runtime/bin/python
 else
  rm -rf /opt/nitro-runtime; mkdir -p /opt/nitro-runtime
  if "$PYTHON" -m pip install --disable-pip-version-check --target /opt/nitro-runtime 'PyYAML>=6.0,<7'; then
   RUNTIME_SITE=/opt/nitro-runtime
  else
   echo 'Could not install PyYAML. Install python3-pyyaml (or python3-yaml), then retry.' >&2; exit 1
  fi
 fi
fi
RUNTIME_PATH="${RUNTIME_SITE:+:$RUNTIME_SITE}"
PYTHONPATH="/opt/nitro$RUNTIME_PATH" "$PYTHON" -c 'import sqlite3,ssl,yaml; from zoneinfo import ZoneInfo;ZoneInfo("Asia/Yangon")' || { echo 'Python runtime check failed (sqlite3, ssl, yaml or tzdata missing).' >&2; exit 1; }
"$PYTHON" - "$HOST" "$LAN_SOURCE" <<'PY'
import ipaddress,sys
ipaddress.ip_address(sys.argv[1])
if sys.argv[2]: ipaddress.ip_network(sys.argv[2],strict=True)
PY
if [[ ! -f "$SERVICE" ]]; then
 if [[ "$HOST" != 127.0.0.1 && "$HOST" != ::1 && ( -z "$TLS_CERT" || -z "$TLS_KEY" ) ]]; then echo 'Remote listener requires TLS certificate/key. Use localhost with an HTTPS reverse proxy instead.' >&2; exit 1; fi
fi
TLS_ARGS=''
if [[ -n "$TLS_CERT" || -n "$TLS_KEY" ]]; then
 [[ -r "$TLS_CERT" && -r "$TLS_KEY" && "$TLS_CERT" != *[[:space:]]* && "$TLS_KEY" != *[[:space:]]* && "$TLS_CERT" =~ ^/[a-zA-Z0-9/_.-]+$ && "$TLS_KEY" =~ ^/[a-zA-Z0-9/_.-]+$ ]] || { echo 'Both TLS paths must be readable absolute paths using letters, digits, slash, underscore, dot or hyphen.' >&2; exit 1; }
 "$PYTHON" - "$TLS_CERT" "$TLS_KEY" <<'PY'
import ssl,sys
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(sys.argv[1],sys.argv[2])
PY
 TLS_ARGS="--cert $TLS_CERT --key $TLS_KEY"
fi
install -d -m 750 "$DATA_DIR"
BACKUP="$(mktemp -d /var/lib/nitro/install-backup.XXXXXXXX)"
chmod 700 "$BACKUP"
STAGE="$(mktemp -d /opt/nitro-stage.XXXXXXXX)"
# Stage before replacing anything, including installation from /opt/nitro itself.
tar -C "$SRC_DIR" --exclude='__pycache__' --exclude='*.pyc' -cf - nitro deploy config docs README.md pyproject.toml nitro-install.sh nitro-agent-install.sh LICENSE | tar -C "$STAGE" -xf -
"$PYTHON" -m compileall -q "$STAGE/nitro"
[[ ! -f "$SERVICE" ]] || cp -a "$SERVICE" "$BACKUP/nitro.service"
[[ ! -f /usr/local/bin/nitro ]] || cp -a /usr/local/bin/nitro "$BACKUP/nitro-cli"
[[ ! -d "$APP_DIR" ]] || cp -a "$APP_DIR" "$BACKUP/app"
"$PYTHON" - "$DATA_DIR/nitro.db" "$BACKUP/nitro.db" <<'PY'
import sqlite3,sys,pathlib
if pathlib.Path(sys.argv[1]).exists():
 with sqlite3.connect(sys.argv[1]) as src,sqlite3.connect(sys.argv[2]) as dst:src.backup(dst)
PY
WAS_ACTIVE=0
systemctl is-active --quiet nitro && WAS_ACTIVE=1
rollback() {
 trap - ERR
 echo "Installation failed. Restoring application and service from $BACKUP" >&2
 systemctl stop nitro || true
 # Preserve the failed tree for review, then restore an exact application tree.
 if [[ -d "$APP_DIR" ]]; then mv "$APP_DIR" "$BACKUP/failed-app"; fi
 if [[ -d "$BACKUP/app" ]]; then cp -a "$BACKUP/app" "$APP_DIR"; fi
 # Keep the current evidence database. Its consistent pre-upgrade backup is available.
 if [[ -f "$BACKUP/nitro.service" ]]; then cp -a "$BACKUP/nitro.service" "$SERVICE"; else unlink "$SERVICE" 2>/dev/null || true; fi
 if [[ -f "$BACKUP/nitro-cli" ]]; then cp -a "$BACKUP/nitro-cli" /usr/local/bin/nitro; else unlink /usr/local/bin/nitro 2>/dev/null || true; fi
 systemctl daemon-reload
 if ((WAS_ACTIVE)); then systemctl restart nitro || true; else systemctl stop nitro || true; fi
 exit 1
}
trap rollback ERR
install -d -m 755 "$APP_DIR"
cp -a "$STAGE/." "$APP_DIR/"
chmod -R go-w "$APP_DIR/nitro" "$APP_DIR/deploy"
if command -v restorecon >/dev/null 2>&1; then restorecon -RF "$APP_DIR" "$DATA_DIR"; fi
if [[ ! -f "$SERVICE" ]]; then
 cat > "$SERVICE" <<EOF
[Unit]
Description=Nitro defense operations
After=network.target
[Service]
Type=simple
WorkingDirectory=/opt/nitro
Environment=PYTHONPATH=/opt/nitro$RUNTIME_PATH
Environment=NITRO_DB=/var/lib/nitro/nitro.db
ExecStart=$PYTHON -m nitro web --host $HOST --port $PORT $TLS_ARGS
Restart=on-failure
RestartSec=5
TimeoutStopSec=30
NoNewPrivileges=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
[Install]
WantedBy=multi-user.target
EOF
fi
install -d -m 755 /usr/local/bin
cat > /usr/local/bin/nitro <<EOF
#!/bin/sh
export PYTHONPATH=/opt/nitro$RUNTIME_PATH
exec $PYTHON -m nitro "\$@"
EOF
chmod 755 /usr/local/bin/nitro
# First install gets a unique password, never a shared default.
PYTHONPATH="$APP_DIR$RUNTIME_PATH" "$PYTHON" - "$DATA_DIR" <<'PY'
import secrets,sys,os
from pathlib import Path
from nitro.webui.store import Store
from nitro.webui import auth
root=Path(sys.argv[1])
with Store(root/'nitro.db') as s:
 if not s.db.execute('SELECT 1 FROM users LIMIT 1').fetchone():
  auth.seed_admin(s)
PY
if [[ -f "$APP_DIR/deploy/debian/nitro-network-recovery.service" ]]; then
 sed "s|/usr/bin/python3|$PYTHON|g" "$APP_DIR/deploy/debian/nitro-network-recovery.service" > /etc/systemd/system/nitro-network-recovery.service
 chmod 644 /etc/systemd/system/nitro-network-recovery.service
fi
systemctl daemon-reload
if [[ -f /etc/systemd/system/nitro-network-recovery.service ]]; then
 systemctl enable nitro-network-recovery.service
fi
systemctl enable nitro
systemctl restart nitro
sleep 2
systemctl is-active --quiet nitro
"$PYTHON" - "$STAGE" <<'PYTHON_CLEANUP'
import shutil,sys
shutil.rmtree(sys.argv[1])
PYTHON_CLEANUP
trap - ERR
# Optional scoped access rule; never enables or reloads a firewall daemon.
if ((DO_FIREWALL)) && [[ -n "$LAN_SOURCE" ]]; then
 FAMILY_IP=ipv4; [[ "$LAN_SOURCE" != *:* ]] || FAMILY_IP=ipv6
 if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  zones="$(firewall-cmd --get-active-zones | awk '/^[^ ]/{print $1}')"
  [[ -n "$zones" ]] || zones="$(firewall-cmd --get-default-zone)"
  for zone in $zones; do
   rule="rule family=\"$FAMILY_IP\" source address=\"$LAN_SOURCE\" port port=\"$PORT\" protocol=\"tcp\" accept"
   firewall-cmd --zone="$zone" --add-rich-rule="$rule"
   firewall-cmd --permanent --zone="$zone" --add-rich-rule="$rule"
  done
 elif command -v ufw >/dev/null && ufw status | grep -q '^Status: active'; then
  ufw allow proto tcp from "$LAN_SOURCE" to any port "$PORT" comment 'nitro management'
 else echo 'No active supported firewall. No access rule was added.'; fi
fi
printf 'Nitro is active. Existing TLS and service configuration preserved.\nBackup: %s\n' "$BACKUP"
[[ ! -f "$DATA_DIR/bootstrap-credentials.txt" ]] || echo "First-install credentials: $DATA_DIR/bootstrap-credentials.txt (root only)."
if [[ "$SENSOR" != unchanged ]]; then
 SENSOR_ARGS=(); [[ "$SENSOR" != passive ]] || SENSOR_ARGS+=(--passive)
 (( ! REPLACE_VENDOR )) || SENSOR_ARGS+=(--replace-vendor)
 PYTHONPATH="$APP_DIR$RUNTIME_PATH" "$PYTHON" "$APP_DIR/deploy/install-passive-sensor.py" --inline-ports "$INLINE_PORTS" "${SENSOR_ARGS[@]}"
fi
printf 'Console: %s://%s:%s/\n' "$([[ -n "$TLS_ARGS" ]] && echo https || echo http)" "$HOST" "$PORT"
echo 'Local access: SSH forward this port, or configure an HTTPS reverse proxy.'
echo 'NitroBan: built in. NitroWAF needs a compatible nginx/Apache ModSecurity connector and OWASP CRS. Use Host to attach it to the intended site.'
echo 'Default install observes with dry run enabled. Review the allowlist and switch to active response in Settings when ready.'
