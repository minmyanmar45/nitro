#!/usr/bin/env bash
# Nitro one-click bootstrap: local checkout or GitHub source over verified HTTPS.
# curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/minmyanmar45/nitro/main/nitro-install.sh | sudo bash -s -- --yes
set -Eeuo pipefail
NITRO_VERSION="${NITRO_VERSION:-v0.8.6}"
if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then
 cat <<'EOF'
Nitro Defense In Depth installer
  --yes                 Install without an interactive APPLY prompt
  --dry-run             Detect this host and print a plan; make no host changes
  --no-packages          Do not install OS/Python packages
  --dependencies-only    Install/check dependencies without installing the service
  --no-firewall          Do not change firewall access rules
  --host IP             Bind address (default 127.0.0.1)
  --port PORT           Console port (default 9090)
  --lan-source CIDR     Allow only this management network in an active firewall
  --sensor MODE        unchanged (default), passive or inline; installs Suricata
  --inline-ports LIST   Web TCP ports for inline IPS (default 80,443,8080,8443)
  --replace-vendor      Explicitly replace an active vendor Suricata service

Auto-detects Ubuntu, Debian, RHEL, Rocky, AlmaLinux, CentOS Stream,
Fedora and Amazon Linux 2023, then installs missing dependencies.

Remote listening requires NITRO_TLS_CERT and NITRO_TLS_KEY.
NITRO_VERSION selects v0.8.6 (default), main or a 40-character commit.
NITRO_SHA256 optionally pins the downloaded source archive digest.
Existing users, TLS settings, policy and stopped integrations are preserved.
EOF
 exit 0
fi
SCRIPT="${BASH_SOURCE[0]:-}"
if [[ -n "$SCRIPT" && -f "$SCRIPT" ]]; then
 SOURCE="$(cd "$(dirname "$SCRIPT")" && pwd)"
 if [[ -f "$SOURCE/deploy/install-console.sh" && -d "$SOURCE/nitro" ]]; then
  exec bash "$SOURCE/deploy/install-console.sh" "$@"
 fi
fi
[[ "$NITRO_VERSION" == main || "$NITRO_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ || "$NITRO_VERSION" =~ ^[0-9a-f]{40}$ ]] || { echo 'Use main, a release tag (v0.8.6) or a full commit ID.' >&2;exit 2; }
[[ -z "${NITRO_SHA256:-}" || "$NITRO_SHA256" =~ ^[a-fA-F0-9]{64}$ ]] || { echo 'NITRO_SHA256 must contain exactly 64 hexadecimal characters.' >&2;exit 2; }
MISSING=(); BOOT_YES=0; BOOT_PACKAGES=1
for arg in "$@"; do
 case "$arg" in --yes|-y) BOOT_YES=1;; --dry-run|--no-packages) BOOT_PACKAGES=0;; esac
done
for tool in curl tar gzip sha256sum awk mktemp cut; do command -v "$tool" >/dev/null || MISSING+=("$tool");done
if ((${#MISSING[@]})); then
 ((EUID==0 && BOOT_YES && BOOT_PACKAGES)) || { echo "Missing bootstrap tools: ${MISSING[*]}. Install curl, tar, gzip and coreutils, or run as root with --yes." >&2;exit 1; }
 echo "Installing missing download tools: ${MISSING[*]}"
 if command -v apt-get >/dev/null; then
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl tar gzip coreutils gawk
 elif command -v dnf >/dev/null; then
  dnf install -y --setopt=install_weak_deps=False ca-certificates curl tar gzip coreutils gawk
 elif command -v yum >/dev/null; then
  yum install -y ca-certificates curl tar gzip coreutils gawk
 else echo 'No supported package manager is available for bootstrap dependencies.' >&2;exit 1; fi
fi
TEMP_DIR="$(mktemp -d)";trap 'rm -rf "$TEMP_DIR"' EXIT
URL="https://codeload.github.com/minmyanmar45/nitro/tar.gz/$NITRO_VERSION"
curl --fail --silent --show-error --location --retry 3 --connect-timeout 15 --max-time 180 --max-filesize 104857600 --proto '=https' --proto-redir '=https' --tlsv1.2 "$URL" -o "$TEMP_DIR/source.tar.gz"
DIGEST="$(sha256sum "$TEMP_DIR/source.tar.gz" | cut -d' ' -f1)"
if [[ -n "${NITRO_SHA256:-}" && "$DIGEST" != "${NITRO_SHA256,,}" ]]; then echo 'Archive checksum mismatch. Nitro was not installed.' >&2;exit 1;fi
# Reject links, special files, absolute paths and traversal before extraction.
tar -tzf "$TEMP_DIR/source.tar.gz" > "$TEMP_DIR/members"
awk 'BEGIN{bad=0} /^\// || /(^|\/)\.\.(\/|$)/ {bad=1} END{exit bad}' "$TEMP_DIR/members" || { echo 'Unsafe archive paths.' >&2;exit 1; }
tar -tvzf "$TEMP_DIR/source.tar.gz" > "$TEMP_DIR/types"
awk 'substr($0,1,1)!="-" && substr($0,1,1)!="d" {bad=1} END{exit bad}' "$TEMP_DIR/types" || { echo 'Archive contains unsupported links or special files.' >&2;exit 1; }
mkdir "$TEMP_DIR/source"
tar --extract --gzip --file="$TEMP_DIR/source.tar.gz" --directory="$TEMP_DIR/source" --strip-components=1 --no-same-owner --no-same-permissions
[[ -f "$TEMP_DIR/source/deploy/install-console.sh" && -d "$TEMP_DIR/source/nitro" ]] || { echo 'Incomplete Nitro release.' >&2;exit 1; }
printf 'Nitro source: %s\nArchive SHA256: %s\n' "$NITRO_VERSION" "$DIGEST"
bash "$TEMP_DIR/source/deploy/install-console.sh" "$@"
