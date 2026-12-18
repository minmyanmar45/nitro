#!/usr/bin/env python3
"""Install and configure the Wazuh agent for Nitro SIEM integration.

Usage:
  python3 deploy/install-wazuh-agent.py --manager 10.0.0.5 --dry-run
  python3 deploy/install-wazuh-agent.py --manager 10.0.0.5 --apply
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

WAZUH_CONF = Path("/var/ossec/etc/ossec.conf")
NITRO_LOGS = [
    "/var/log/nitro/wazuh-events.jsonl",
    "/var/log/nitro/siem-events.jsonl",
    "/var/log/auth.log",
    "/var/log/nginx/access.log",
    "/var/log/nginx/error.log",
    "/var/log/fail2ban.log",
]


def run(cmd, dry=False):
    print("  " + " ".join(cmd))
    if dry:
        return 0
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print("  ERROR:", r.stderr.strip() or r.stdout.strip())
    return r.returncode


def install_agent(manager, dry=False):
    if shutil.which("wazuh-agentd"):
        print("[*] Wazuh agent already installed")
        return
    print("[*] Adding Wazuh repository")
    run(["bash", "-c",
         "curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | "
         "gpg --no-default-keyring --keyring /usr/share/keyrings/wazuh.gpg --import && "
         "chmod 644 /usr/share/keyrings/wazuh.gpg"], dry=dry)
    run(["bash", "-c",
         'echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] '
         'https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list'], dry=dry)
    run(["apt-get", "update"], dry=dry)
    env = os.environ.copy()
    env["WAZUH_MANAGER"] = manager
    env["DEBIAN_FRONTEND"] = "noninteractive"
    print("[*] Installing wazuh-agent")
    if dry:
        print(f"  WAZUH_MANAGER={manager} apt-get install -y wazuh-agent")
    else:
        subprocess.run(["apt-get", "install", "-y", "wazuh-agent"],
                      env=env, check=False)


def configure_localfile(dry=False):
    if not WAZUH_CONF.exists() and not dry:
        print("[!] ossec.conf not found; is Wazuh agent installed?")
        return
    # Build localfile blocks
    blocks = ""
    for p in NITRO_LOGS:
        if not Path(p).exists() and not dry:
            continue
        fmt = "json" if p.endswith(".jsonl") else "syslog"
        label = '\n    <label key="@source">nitro</label>' if p == "/var/log/nitro/wazuh-events.jsonl" else ""
        blocks += f"""
  <localfile>
    <log_format>{fmt}</log_format>
    <location>{p}</location>{label}
  </localfile>
"""
    # Append before </ossec_config>
    if dry:
        print("[dry-run] would append localfile blocks:")
        print(blocks)
        return
    text = WAZUH_CONF.read_text()
    if "wazuh-events.jsonl" in text:
        print("[*] Nitro localfile already configured")
        return
    text = text.replace("</ossec_config>", blocks + "\n</ossec_config>")
    WAZUH_CONF.write_text(text)
    print("[*] Configured Nitro log monitoring in ossec.conf")


def enable_service(dry=False):
    run(["systemctl", "daemon-reload"], dry=dry)
    run(["systemctl", "enable", "wazuh-agent"], dry=dry)
    run(["systemctl", "restart", "wazuh-agent"], dry=dry)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manager", required=True, help="Wazuh manager IP/hostname")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    dry = not args.apply
    if args.dry_run:
        dry = True
    print(f"[*] Wazuh agent install (manager={args.manager}, dry={dry})")
    install_agent(args.manager, dry=dry)
    configure_localfile(dry=dry)
    if not dry:
        enable_service(dry=False)
    print("[*] Done")
    if dry:
        print("[*] Re-run with --apply to execute")


if __name__ == "__main__":
    main()
