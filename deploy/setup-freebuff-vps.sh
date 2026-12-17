#!/usr/bin/env bash
# Set up freebuff CLI and the ai_agent project on a fresh VPS.
# Run as root:
#   bash setup-freebuff-vps.sh
set -euo pipefail

PROJECT_DIR="${PROJECT_DIR:-/root/ai_agent}"
NODE_MAJOR="${NODE_MAJOR:-22}"

say() { printf '%s\n' "$*"; }

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root" >&2; exit 1
fi

# --- Node.js via NodeSource ---------------------------------------------------
if ! command -v node >/dev/null 2>&1 || [[ "$(node -v 2>/dev/null | cut -d. -f1 | tr -d v)" -lt 18 ]]; then
  say "Installing Node.js ${NODE_MAJOR}.x via NodeSource..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y
    apt-get install -y curl ca-certificates gnupg
    curl -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" | bash -
    apt-get install -y nodejs
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y curl
    curl -fsSL "https://rpm.nodesource.com/setup_${NODE_MAJOR}.x" | bash -
    dnf install -y nodejs
  else
    echo "Unsupported package manager" >&2; exit 1
  fi
fi

say "Node: $(node -v)  npm: $(npm -v)"

# --- freebuff CLI -------------------------------------------------------------
if ! command -v freebuff >/dev/null 2>&1; then
  say "Installing freebuff CLI..."
  npm install -g freebuff
fi
say "freebuff: $(freebuff -v 2>&1 || true)"

# --- project dir --------------------------------------------------------------
mkdir -p "$PROJECT_DIR"
if [[ -f /root/ai_agent.tar.gz ]]; then
  say "Extracting /root/ai_agent.tar.gz -> $PROJECT_DIR"
  tar xzf /root/ai_agent.tar.gz -C / --strip-components=0 2>/dev/null || tar xzf /root/ai_agent.tar.gz -C /root
fi

say ""
say "Done. Next steps:"
say "  1) cd $PROJECT_DIR"
say "  2) freebuff login       # sign in (opens a browser/prints a URL)"
say "  3) freebuff            # start the agent in the project folder"
say "Config dir: ~/.config/manicode  (set FREEBUFF_CONFIG_DIR to move it)"
