#!/usr/bin/env bash
# Nitro agent one-click installer for Ubuntu/Debian/Rocky/CentOS/RHEL.
#
# Usage:
#   sudo bash deploy/nitro-install.sh                # inline IPS (fail-open)
#   sudo bash deploy/nitro-install.sh --passive     # passive IDS
#   sudo bash deploy/nitro-install.sh --dry-run     # show the plan only
#
# Run it from the repository root (or deploy/) so the sensor rules and
# Python installer next to this script can be found.
set -euo pipefail

DRY_RUN=0
INLINE=1
INLINE_PORTS="80,443,8080,8443"
ASSUME_YES=0

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --inline) INLINE=1 ;;
    --passive) INLINE=0 ;;
    --inline-ports=*) INLINE_PORTS="${arg#*=}" ;;
    --yes|-y) ASSUME_YES=1 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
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

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "$ID" in
  ubuntu|debian) FAMILY="debian" ;;
  rocky|centos|rhel|almalinux|ol) FAMILY="rhel" ;;
  *) echo "Unsupported OS: ${PRETTY_NAME:-unknown}" >&2; exit 1 ;;
esac

say "Host: ${PRETTY_NAME:-unknown} (family: $FAMILY)"
say ""

# --- package installation -----------------------------------------------------
install_packages() {
  if [[ "$FAMILY" == "debian" ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y suricata python3 iproute2 iptables ip6tables
  else
    if ! command -v dnf >/dev/null 2>&1; then
      yum install -y epel-release 2>/dev/null || true
    else
      dnf install -y epel-release 2>/dev/null || true
    fi
    if command -v dnf >/dev/null 2>&1; then
      dnf install -y suricata python3 iproute iptables ip6tables
    else
      yum install -y suricata python3 iproute iptables ip6tables
    fi
  fi
}

say "Package check"
for p in suricata python3; do
  if command -v "$p" >/dev/null 2>&1; then ok "$p"; else miss "$p"; fi
done

if [[ "$DRY_RUN" -eq 1 ]]; then
  say ""
  say "Dry run only. Would install: suricata python3 (and deps) via $FAMILY package manager."
  if [[ "$INLINE" -eq 1 ]]; then
    say "Then run install-passive-sensor.py --replace-vendor --inline-ports=$INLINE_PORTS (inline IPS, default)."
  else
    say "Then run install-passive-sensor.py --replace-vendor --passive (passive IDS)."
  fi
  exit 0
fi

if [[ "$ASSUME_YES" -ne 1 ]]; then
  say ""
  read -r -p "Type APPLY to install the Nitro agent on this host: " answer
  [[ "$answer" == "APPLY" ]] || { say "Aborted. No change was made."; exit 1; }
fi

install_packages

if ! command -v suricata >/dev/null 2>&1; then
  echo "suricata not installed; aborting" >&2
  exit 1
fi

# --- create suricata user/group if missing (defensive) -----------------------
if ! id suricata >/dev/null 2>&1; then
  if [[ "$FAMILY" == "debian" ]]; then
    useradd --system --no-create-home --shell /usr/sbin/nologin suricata || true
  else
    useradd -r -s /sbin/nologin suricata || true
  fi
fi

# --- run the Python sensor installer ----------------------------------------
SENSOR_INSTALLER="${SRC_DIR}/deploy/install-passive-sensor.py"
if [[ ! -f "$SENSOR_INSTALLER" ]]; then
  echo "Missing $SENSOR_INSTALLER" >&2
  exit 1
fi

ARGS=(--replace-vendor)
if [[ "$INLINE" -eq 1 ]]; then
  ARGS+=(--inline-ports="$INLINE_PORTS")
else
  ARGS+=(--passive)
fi

python3 "$SENSOR_INSTALLER" "${ARGS[@]}"

say ""
say "Nitro agent installed. Sensor: systemctl status nitro-sensor"
say "Logs: /var/log/nitro/suricata/eve.json"