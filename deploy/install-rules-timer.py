#!/usr/bin/env python3
"""Install a daily systemd timer that refreshes Suricata community rules.

Dry-run by default. With --apply the timer is written, enabled and started.
The rule fetch script validates the rules and asks Suricata to reload them
with USR2, so an inline sensor does not drop queued packets during an update.
"""
import argparse, json, os, sys
from pathlib import Path

SERVICE = Path("/etc/systemd/system/nitro-rules-update.service")
TIMER = Path("/etc/systemd/system/nitro-rules-update.timer")
FETCH = "/opt/nitro/deploy/fetch-community-rules.py"
SERVICE_TEXT = f"""[Unit]
Description=Nitro community Suricata rule update
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 {FETCH} --restart
Nice=10
"""
TIMER_TEXT = """[Unit]
Description=Daily Nitro community rule update
[Timer]
OnCalendar=*-*-* {time}:00
Persistent=true
RandomizedDelaySec=1800
[Install]
WantedBy=timers.target
"""


def validate_time(value):
    parts = str(value).split(":")
    if len(parts) != 2 or not all(p.isdigit() for p in parts):
        raise ValueError("Use HH:MM, for example 03:30.")
    hour, minute = int(parts[0]), int(parts[1])
    if not 0 <= hour <= 23 or not 0 <= minute <= 59:
        raise ValueError("Use HH:MM in 24-hour time.")
    return f"{hour:02d}:{minute:02d}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--time", default="03:30")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        at = validate_time(args.time)
        plan = {"dry_run": not args.apply, "time": at, "service": str(SERVICE), "timer": str(TIMER),
                "exec": f"/usr/bin/python3 {FETCH} --restart",
                "note": "Runs fetch-community-rules.py, validates with suricata -T and reloads rules with USR2."}
        if not args.apply:
            print(json.dumps(plan, indent=2))
            return
        if os.geteuid() != 0:
            raise RuntimeError("Run as root with --apply.")
        SERVICE.parent.mkdir(parents=True, exist_ok=True)
        SERVICE.write_text(SERVICE_TEXT)
        TIMER.write_text(TIMER_TEXT.replace("{time}", at))
        import subprocess
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        subprocess.run(["systemctl", "enable", "--now", "nitro-rules-update.timer"], check=True)
        print(json.dumps({"ok": True, "timer": str(TIMER), "time": at}, indent=2))
    except (ValueError, RuntimeError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        sys.exit(1)


if __name__ == "__main__":
    main()
