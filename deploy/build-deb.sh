#!/usr/bin/env bash
# Reproducible layout from repository sources; does not install or run services.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$(mktemp -d -t nitro-build.XXXXXXXX)"
trap 'rm -rf "$BUILD_DIR"' EXIT
STAGE="$BUILD_DIR/stage"
mkdir -p "$STAGE/DEBIAN" "$STAGE/opt/nitro/config" "$STAGE/usr/local/bin" "$STAGE/etc/systemd/system" "$STAGE/usr/share/nitro" "$ROOT/out"
cp "$ROOT/deploy/debian/control" "$ROOT/deploy/debian/postinst" "$ROOT/deploy/debian/prerm" "$STAGE/DEBIAN/"
chmod 755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm"
cp "$ROOT/deploy/debian/nitro.service" "$STAGE/etc/systemd/system/nitro.service"
cp "$ROOT/deploy/debian/nitro-network-recovery.service" "$STAGE/etc/systemd/system/nitro-network-recovery.service"
chmod 644 "$STAGE/etc/systemd/system/"*.service
cp "$ROOT/deploy/debian/nitro-watchdog" "$ROOT/deploy/debian/nitro-watchdog.service" "$ROOT/deploy/debian/nitro-watchdog.timer" "$ROOT/deploy/debian/nitro-limits.conf" "$STAGE/usr/share/nitro/"
chmod 755 "$STAGE/usr/share/nitro/nitro-watchdog"
cp "$ROOT/LICENSE" "$ROOT/README.md" "$ROOT/pyproject.toml" "$ROOT/nitro-install.sh" "$ROOT/nitro-agent-install.sh" "$STAGE/opt/nitro/"
mkdir -p "$STAGE/opt/nitro/config/sensors"
cp "$ROOT/config/nitrowaf.conf" "$STAGE/opt/nitro/config/"
cp "$ROOT/config/agent.example.json" "$STAGE/opt/nitro/config/"
cp "$ROOT/config/sensors/"* "$STAGE/opt/nitro/config/sensors/"
if [[ -f "$ROOT/config/config.example.json" ]]; then
  cp "$ROOT/config/config.example.json" "$STAGE/opt/nitro/config/"
fi
tar -C "$ROOT" --exclude='__pycache__' --exclude='*.pyc' -cf - nitro deploy docs | tar -C "$STAGE/opt/nitro" -xf -
cat > "$STAGE/usr/local/bin/nitro" <<'WRAPPER'
#!/bin/sh
export PYTHONPATH=/opt/nitro
exec /usr/bin/python3 -m nitro "$@"
WRAPPER
chmod 755 "$STAGE/usr/local/bin/nitro"
VERSION="$(sed -n 's/^Version: //p' "$STAGE/DEBIAN/control")"
dpkg-deb --root-owner-group --build "$STAGE" "$ROOT/out/nitro_${VERSION}_all.deb"
