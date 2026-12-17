#!/usr/bin/env bash
# Nitro Ubuntu installer.
# Detects the missing security packages, installs them, and starts the console.
#
#   sudo bash deploy/install-ubuntu.sh --dry-run     # show the plan only
#   sudo bash deploy/install-ubuntu.sh               # install and enable
#
# Safe defaults: the console listens on 0.0.0.0, blocks are in dry run,
# ufw allows SSH before it is enabled, and port 9090 is LAN only.
set -euo pipefail

DRY_RUN=0
ASSUME_YES=0
PORT="${NITRO_PORT:-9090}"
HOST="${NITRO_HOST:-0.0.0.0}"
LAN_SOURCE="${NITRO_LAN_SOURCE:-}"
# LAN_SOURCE is filled below from the host IP when the env value is empty.
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="/var/lib/nitro"
SERVICE="/etc/systemd/system/nitro.service"

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

say()  { printf '%s\n' "$*"; }
ok()   { printf '  [ok]   %s\n' "$*"; }
miss() { printf '  [miss] %s\n' "$*"; }

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo bash $0" >&2
  exit 1
fi

[[ -f /etc/os-release ]] || { echo "/etc/os-release not found" >&2; exit 1; }
# shellcheck disable=SC1091
. /etc/os-release
say "Host: ${PRETTY_NAME:-unknown}"
case "${ID:-}" in
  ubuntu|debian|kali) ;;
  *) say "This installer targets Ubuntu/Debian. Package names may differ." ;;
esac

say ""
say "Package check"
PACKAGES=(
  nginx
  fail2ban
  ufw
  iptables
  ipset
  libnginx-mod-http-modsecurity
  modsecurity-crs
  python3
  openssh-server
  apparmor
  unattended-upgrades
)
MISSING=()
for pkg in "${PACKAGES[@]}"; do
  if dpkg -s "$pkg" >/dev/null 2>&1; then
    ok "$pkg"
  else
    miss "$pkg"
    MISSING+=("$pkg")
  fi
done

say ""
say "Network check"
LAN_SOURCES=""
if [[ -z "$LAN_SOURCE" ]]; then
  HOST_IP="${NITRO_HOST_IP:-}"
  if [[ -z "$HOST_IP" ]]; then
    HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
  fi
  # Every address on this host gets its own /24 rule (VM NAT + host-only).
  ALL_IPS="${NITRO_HOST_IPS:-$(hostname -I 2>/dev/null)}"
  for ip in $ALL_IPS; do
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    case "$ip" in 127.*|169.254.*) continue ;; esac
    net="${ip%.*}.0/24"
    case " $LAN_SOURCES " in *" $net "*) ;; *) LAN_SOURCES="${LAN_SOURCES:+$LAN_SOURCES }$net" ;; esac
  done
  if [[ -n "$LAN_SOURCES" ]]; then
    LAN_SOURCE="$(printf '%s' "$LAN_SOURCES" | awk '{print $1}')"
    ok "host IPs $ALL_IPS -> LAN $LAN_SOURCES"
  else
    miss "no host IP found; set NITRO_LAN_SOURCE to your network"
  fi
else
  LAN_SOURCES="$LAN_SOURCE"
  ok "LAN from env: $LAN_SOURCE"
fi

say ""
say "Service check"
command -v nginx >/dev/null 2>&1 && ok "nginx binary" || miss "nginx binary"
command -v fail2ban-client >/dev/null 2>&1 && ok "fail2ban client" || miss "fail2ban client"
command -v ipset >/dev/null 2>&1 && ok "ipset" || miss "ipset"
command -v sshd >/dev/null 2>&1 && ok "sshd" || miss "sshd"
command -v aa-status >/dev/null 2>&1 && ok "apparmor" || miss "apparmor"
command -v unattended-upgrade >/dev/null 2>&1 && ok "unattended-upgrades" || miss "unattended-upgrades"
if command -v ufw >/dev/null 2>&1; then
  ufw status | grep -qiE '^Status: active' && ok "ufw is active" || miss "ufw is inactive"
else
  miss "ufw"
fi

say ""
if [[ ${#MISSING[@]} -gt 0 ]]; then
  say "Plan: apt-get install -y ${MISSING[*]}"
else
  say "Plan: no package to install"
fi
say "Plan: enable nginx, fail2ban, apparmor and unattended-upgrades, allow OpenSSH, then start the console"
say "Plan: console listens on ${HOST}:${PORT}, dry run on"
if [[ -n "$LAN_SOURCES" ]]; then
  say "Plan: allow $LAN_SOURCES to port ${PORT} in ufw (LAN only)"
else
  say "Plan: no LAN ufw rule (set NITRO_LAN_SOURCE to add one)"
fi
say "Plan: write the DVWA, Juice Shop, bWAPP, WebGoat and DoS rules and the native ModSecurity CRS includes"

if [[ "$DRY_RUN" -eq 1 ]]; then
  say ""
  say "Dry run only. No change was made."
  exit 0
fi

if [[ "$ASSUME_YES" -ne 1 ]]; then
  say ""
  read -r -p "Type APPLY to install and change the host: " answer
  [[ "$answer" == "APPLY" ]] || { say "Aborted. No change was made."; exit 1; }
fi

export DEBIAN_FRONTEND=noninteractive
if [[ ${#MISSING[@]} -gt 0 ]]; then
  apt-get update -y
  apt-get install -y "${MISSING[@]}"
fi

# OWASP CRS path used by the generated rules.
if [[ -d /usr/share/modsecurity-crs && ! -e /etc/modsecurity/crs ]]; then
  mkdir -p /etc/modsecurity
  ln -s /usr/share/modsecurity-crs /etc/modsecurity/crs
fi

# Native CRS includes for ModSecurity-nginx. The package file
# /usr/share/modsecurity-crs/owasp-crs.load is Apache syntax
# (IncludeOptional) and nginx rejects it. The native text lives in ONE
# place: deploy/modsecurity/modsecurity_includes.conf. This installer
# copies that file verbatim; the web installer does the same thing.
MODSEC_INCLUDES="/etc/nginx/modsecurity_includes.conf"
MODSEC_SOURCE="${SRC_DIR}/deploy/modsecurity/modsecurity_includes.conf"
# The includes pull in the DVWA lab rules, so install that file first.
MODSEC_DVWA="/etc/modsecurity/dvwa-rules.conf"
MODSEC_DVWA_SOURCE="${SRC_DIR}/deploy/modsecurity/dvwa-rules.conf"
if [[ ! -f "$MODSEC_DVWA_SOURCE" ]]; then
  miss "DVWA rules source not found: $MODSEC_DVWA_SOURCE"
elif [[ -f "$MODSEC_DVWA" ]] && cmp -s "$MODSEC_DVWA_SOURCE" "$MODSEC_DVWA"; then
  ok "$MODSEC_DVWA already has the DVWA rules"
else
  mkdir -p /etc/modsecurity
  if [[ -f "$MODSEC_DVWA" && ! -e "${MODSEC_DVWA}.nitro.bak" ]]; then
    cp -a "$MODSEC_DVWA" "${MODSEC_DVWA}.nitro.bak"
  fi
  install -m 644 "$MODSEC_DVWA_SOURCE" "$MODSEC_DVWA"
  ok "wrote DVWA rules to $MODSEC_DVWA"
fi
MODSEC_JUICE="/etc/modsecurity/juice-rules.conf"
MODSEC_JUICE_SOURCE="${SRC_DIR}/deploy/modsecurity/juice-rules.conf"
if [[ ! -f "$MODSEC_JUICE_SOURCE" ]]; then
  miss "Juice Shop rules source not found: $MODSEC_JUICE_SOURCE"
elif [[ -f "$MODSEC_JUICE" ]] && cmp -s "$MODSEC_JUICE_SOURCE" "$MODSEC_JUICE"; then
  ok "$MODSEC_JUICE already has the Juice Shop rules"
else
  mkdir -p /etc/modsecurity
  if [[ -f "$MODSEC_JUICE" && ! -e "${MODSEC_JUICE}.nitro.bak" ]]; then
    cp -a "$MODSEC_JUICE" "${MODSEC_JUICE}.nitro.bak"
  fi
  install -m 644 "$MODSEC_JUICE_SOURCE" "$MODSEC_JUICE"
  ok "wrote Juice Shop rules to $MODSEC_JUICE"
fi
MODSEC_BWAPP="/etc/modsecurity/bwapp-rules.conf"
MODSEC_BWAPP_SOURCE="${SRC_DIR}/deploy/modsecurity/bwapp-rules.conf"
if [[ ! -f "$MODSEC_BWAPP_SOURCE" ]]; then
  miss "bWAPP rules source not found: $MODSEC_BWAPP_SOURCE"
elif [[ -f "$MODSEC_BWAPP" ]] && cmp -s "$MODSEC_BWAPP_SOURCE" "$MODSEC_BWAPP"; then
  ok "$MODSEC_BWAPP already has the bWAPP rules"
else
  mkdir -p /etc/modsecurity
  if [[ -f "$MODSEC_BWAPP" && ! -e "${MODSEC_BWAPP}.nitro.bak" ]]; then
    cp -a "$MODSEC_BWAPP" "${MODSEC_BWAPP}.nitro.bak"
  fi
  install -m 644 "$MODSEC_BWAPP_SOURCE" "$MODSEC_BWAPP"
  ok "wrote bWAPP rules to $MODSEC_BWAPP"
fi
MODSEC_WEBGOAT="/etc/modsecurity/webgoat-rules.conf"
MODSEC_WEBGOAT_SOURCE="${SRC_DIR}/deploy/modsecurity/webgoat-rules.conf"
if [[ ! -f "$MODSEC_WEBGOAT_SOURCE" ]]; then
  miss "WebGoat rules source not found: $MODSEC_WEBGOAT_SOURCE"
elif [[ -f "$MODSEC_WEBGOAT" ]] && cmp -s "$MODSEC_WEBGOAT_SOURCE" "$MODSEC_WEBGOAT"; then
  ok "$MODSEC_WEBGOAT already has the WebGoat rules"
else
  mkdir -p /etc/modsecurity
  if [[ -f "$MODSEC_WEBGOAT" && ! -e "${MODSEC_WEBGOAT}.nitro.bak" ]]; then
    cp -a "$MODSEC_WEBGOAT" "${MODSEC_WEBGOAT}.nitro.bak"
  fi
  install -m 644 "$MODSEC_WEBGOAT_SOURCE" "$MODSEC_WEBGOAT"
  ok "wrote WebGoat rules to $MODSEC_WEBGOAT"
fi
MODSEC_DOS="/etc/modsecurity/dos-rules.conf"
MODSEC_DOS_SOURCE="${SRC_DIR}/deploy/modsecurity/dos-rules.conf"
if [[ ! -f "$MODSEC_DOS_SOURCE" ]]; then
  miss "DoS rules source not found: $MODSEC_DOS_SOURCE"
elif [[ -f "$MODSEC_DOS" ]] && cmp -s "$MODSEC_DOS_SOURCE" "$MODSEC_DOS"; then
  ok "$MODSEC_DOS already has the DoS rules"
else
  mkdir -p /etc/modsecurity
  if [[ -f "$MODSEC_DOS" && ! -e "${MODSEC_DOS}.nitro.bak" ]]; then
    cp -a "$MODSEC_DOS" "${MODSEC_DOS}.nitro.bak"
  fi
  install -m 644 "$MODSEC_DOS_SOURCE" "$MODSEC_DOS"
  ok "wrote DoS rules to $MODSEC_DOS"
fi
MODSEC_NITROENGINE="/etc/modsecurity/nitro-rules.conf"
MODSEC_NITROENGINE_SOURCE="${SRC_DIR}/deploy/modsecurity/nitro-rules.conf"
if [[ ! -f "$MODSEC_NITROENGINE_SOURCE" ]]; then
  miss "Nitro engine rules source not found: $MODSEC_NITROENGINE_SOURCE"
elif [[ -f "$MODSEC_NITROENGINE" ]] && cmp -s "$MODSEC_NITROENGINE_SOURCE" "$MODSEC_NITROENGINE"; then
  ok "$MODSEC_NITROENGINE already has the Nitro engine rules"
else
  mkdir -p /etc/modsecurity
  if [[ -f "$MODSEC_NITROENGINE" && ! -e "${MODSEC_NITROENGINE}.nitro.bak" ]]; then
    cp -a "$MODSEC_NITROENGINE" "${MODSEC_NITROENGINE}.nitro.bak"
  fi
  install -m 644 "$MODSEC_NITROENGINE_SOURCE" "$MODSEC_NITROENGINE"
  ok "wrote Nitro engine rules to $MODSEC_NITROENGINE"
fi
if [[ -d /usr/share/modsecurity-crs/rules && ( -e /etc/modsecurity/crs/crs-setup.conf || -e /usr/share/modsecurity-crs/crs-setup.conf ) ]]; then
  if [[ ! -f "$MODSEC_SOURCE" ]]; then
    miss "includes source not found: $MODSEC_SOURCE"
  elif [[ -f "$MODSEC_INCLUDES" ]] && cmp -s "$MODSEC_SOURCE" "$MODSEC_INCLUDES"; then
    ok "$MODSEC_INCLUDES already has the native CRS includes"
  else
    if [[ -f "$MODSEC_INCLUDES" && ! -e "${MODSEC_INCLUDES}.nitro.bak" ]]; then
      cp -a "$MODSEC_INCLUDES" "${MODSEC_INCLUDES}.nitro.bak"
    fi
    install -m 644 "$MODSEC_SOURCE" "$MODSEC_INCLUDES"
    ok "wrote native CRS includes to $MODSEC_INCLUDES"
  fi
else
  miss "CRS rules not found; skipping $MODSEC_INCLUDES"
fi

systemctl enable --now nginx >/dev/null 2>&1 || true
systemctl enable --now fail2ban >/dev/null 2>&1 || true
systemctl enable --now apparmor >/dev/null 2>&1 || true
systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true

# Open SSH before enabling ufw, so a remote session stays open.
if command -v ufw >/dev/null 2>&1; then
  ufw allow OpenSSH >/dev/null 2>&1 || true
  if [[ -n "$LAN_SOURCES" ]]; then
    for src in $LAN_SOURCES; do
      ufw allow proto tcp from "$src" to any port "$PORT" comment 'nitro console LAN' >/dev/null 2>&1 || true
    done
  fi
  if ! ufw status | grep -qiE '^Status: active'; then
    ufw --force enable >/dev/null 2>&1 || true
  fi
fi

mkdir -p "$DATA_DIR"
chmod 750 "$DATA_DIR"

cat > "$SERVICE" <<EOF
[Unit]
Description=Nitro security console
After=network.target nginx.service

[Service]
Type=simple
WorkingDirectory=${SRC_DIR}
Environment=PYTHONPATH=${SRC_DIR}
Environment=NITRO_DB=${DATA_DIR}/nitro.db
ExecStart=/usr/bin/python3 -m nitro web --host ${HOST} --port ${PORT}
Restart=always
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictRealtime=yes
RestrictNamespaces=yes

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now nitro
sleep 1
systemctl --no-pager --lines=3 status nitro || true

say ""
say "Console: http://${HOST}:${PORT}/ (use this server LAN IP address)"
say "User:    saturnmgmg"
say "Password: the install default. Change it at the first login."
if [[ -n "$LAN_SOURCES" ]]; then
  say "Firewall: port ${PORT} is open to $LAN_SOURCES only."
else
  say "Firewall: no LAN rule was added. Set NITRO_LAN_SOURCE and reinstall."
fi
