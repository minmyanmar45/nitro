#!/usr/bin/env bash
# Nitro Agent bootstrap. Verified HTTPS transport; no pipe-to-shell required.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=l
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARGS=("$@")
ADMIN="${NITRO_ADMIN_URL:-}"
CONFIG=""; APPLY=0; SENSOR=""; WITH_SENSOR=0
for ((i=0;i<${#ARGS[@]};i++)); do
 case "${ARGS[$i]}" in
 --center-url) ADMIN="${ARGS[$((i+1))]:-}";;
 --config) CONFIG="${ARGS[$((i+1))]:-}";;
 --apply) APPLY=1;;
 --sensor) SENSOR="${ARGS[$((i+1))]:-}";;
 --with-suricata) WITH_SENSOR=1;;
 esac
done
PYTHON="$(command -v python3 || true)"
if [[ "$APPLY" == 1 ]]; then
 [[ "$EUID" == 0 ]] || { echo 'Run with sudo/root for --apply.' >&2; exit 1; }
 . /etc/os-release
 case "${ID:-}" in
 ubuntu|debian) apt-get update; apt-get install -y python3 ca-certificates curl iproute2 iptables
  if [[ "$WITH_SENSOR" == 1 ]]; then apt-get install -y suricata; fi;;
 rhel|rocky|centos|almalinux|fedora|amzn)
  [[ "$ID" != amzn || "${VERSION_ID%%.*}" == 2023 ]] || { echo "Amazon Linux 2023 is required." >&2;exit 1; }
  [[ "$ID" != centos || "$NAME" == *Stream* && "${VERSION_ID%%.*}" -ge 9 ]] || { echo "CentOS Stream 9+ is required." >&2;exit 1; }
  [[ "${VERSION_ID%%.*}" -ge 8 ]] || { echo 'RHEL/Rocky 8+ or CentOS Stream 9+ is required.' >&2;exit 1; }
  dnf install -y python3 ca-certificates curl iproute iptables
  if [[ "$WITH_SENSOR" == 1 ]]; then
   dnf install -y suricata || { echo 'Enable a trusted Suricata repository (EPEL on Rocky/CentOS, approved repository on RHEL) then retry.' >&2;exit 1; }
  fi;;
 *) echo 'Supported platforms: Ubuntu, RHEL, Rocky Linux, CentOS Stream.' >&2;exit 1;;
 esac
 PYTHON="$(command -v python3)"
 if ! "$PYTHON" -c 'import sys;raise SystemExit(sys.version_info<(3,9))'; then
  if command -v dnf >/dev/null; then dnf install -y python3.11;PYTHON="$(command -v python3.11)";fi
 fi
fi
[[ -n "$PYTHON" ]] || { echo 'Install Python 3.9+ first.' >&2;exit 1; }
"$PYTHON" -c 'import sys;raise SystemExit(sys.version_info<(3,9))' || { echo 'Python 3.9+ is required.' >&2;exit 1; }
if [[ ! -f "$ROOT/deploy/install-host-agent.py" ]]; then
 if [[ -z "$ADMIN" && -n "$CONFIG" ]]; then ADMIN="$("$PYTHON" -c 'import json,sys;print(json.load(open(sys.argv[1]))["center_url"])' "$CONFIG")";fi
 [[ "$ADMIN" == https://* ]] || { echo 'Supply --center-url https://ADMIN:9090 or --config /root/agent.json.' >&2;exit 1; }
 TMP="$(mktemp -d)";trap 'rm -rf "$TMP"' EXIT
 curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 "${ADMIN%/}/downloads/nitro-agent.tar.gz" -o "$TMP/agent.tar.gz"
 "$PYTHON" - "$TMP" <<'PY'
import tarfile,sys
from pathlib import Path
root=Path(sys.argv[1])
with tarfile.open(root/'agent.tar.gz') as t:
 for m in t.getmembers():
  if not m.isfile() or Path(m.name).is_absolute() or '..' in Path(m.name).parts:raise SystemExit('Unsafe agent bundle')
 t.extractall(root)
PY
 ROOT="$TMP"
fi
"$PYTHON" "$ROOT/deploy/install-host-agent.py" "${ARGS[@]}"
