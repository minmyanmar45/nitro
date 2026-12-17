#!/usr/bin/env bash
# Compatibility entrypoint.
set -Eeuo pipefail
exec bash "$(dirname "${BASH_SOURCE[0]}")/../nitro-install.sh" "$@"
