#!/usr/bin/env python3
"""Install the lightweight Nitro host agent on another Linux host.

Dry-run by default: prints the planned files and service changes.
Use --apply to install. The agent needs only Python 3.9+ and systemd.
Optional sensor modes need Suricata installed on that host.
"""
import argparse, json, os, shutil, sys, subprocess, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGENT_SRC = ROOT / "deploy" / "nitro-host-agent.py"
FETCH_SRC = ROOT / "deploy" / "fetch-community-rules.py"
RULES = ("nitro.rules", "nitro-ips.rules")
AGENT_BIN = Path("/usr/local/sbin/nitro-host-agent")
CONFIG = Path("/etc/nitro/agent.json")
UNIT = Path("/etc/systemd/system/nitro-agent.service")
FETCH_DST = Path("/opt/nitro-agent/fetch-community-rules.py")

UNIT_TEXT = """[Unit]
Description=Nitro lightweight host agent
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/sbin/nitro-host-agent --config /etc/nitro/agent.json
Restart=on-failure
RestartSec=10
Nice=10
NoNewPrivileges=yes
[Install]
WantedBy=multi-user.target
"""


def build_config(args):
    config = {
        "center_url": args.center_url.rstrip("/"),
        "token": args.token,
        "host_id": args.host_id,
        "insecure": bool(args.insecure),
        "ca": args.ca or "",
        "interval": max(5, min(300, int(args.interval))),
        "sensor_mode": args.sensor or "",
    }
    if getattr(args,'config',''):
        config.update(json.loads(Path(args.config).read_text()))
    if getattr(args,'enrollment_token_file',''):config['enrollment_token_file']=args.enrollment_token_file
    if not config.get('token'):config.pop('token',None)
    config.setdefault('firewall_backend','auto');config.setdefault('cloudflare',{'enabled':False,'manage':False})
    return config


def validate(args):
    cfg=build_config(args)
    from urllib.parse import urlparse
    parsed=urlparse(cfg.get('center_url',''))
    if parsed.scheme!='https' or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError('A valid HTTPS --center-url or config center_url is required.')
    if not (cfg.get('token') or cfg.get('enrollment_token') or cfg.get('enrollment_token_file') or Path('/var/lib/nitro-agent/identity.json').exists()):
        raise ValueError('Supply --enrollment-token-file or an enrollment token in the root-only config.')
    if cfg.get('sensor_mode') not in ('','passive','inline','off'):
        raise ValueError('Sensor mode must be passive, inline or off.')
    if not AGENT_SRC.is_file():
        raise ValueError("Agent source file is missing: " + str(AGENT_SRC))


def plan(args):
    return {
        "dry_run": not args.apply, "center_url": build_config(args)["center_url"],
        "files": {str(AGENT_BIN): "agent script (0755)", str(CONFIG): "agent config (0600)",
                  "/etc/nitro/nitro.rules": "Nitro alert rules",
                  "/etc/nitro/nitro-ips.rules": "Nitro IPS drop rules",
                  str(FETCH_DST): "community rule updater"},
        "service": "nitro-agent.service (enabled, started)",
        "sensor_mode": build_config(args).get("sensor_mode") or "leave unchanged until the center sends a command",
        "note": "The agent makes outbound requests only. It does not listen on a port. "
                "Suricata must be installed separately before passive or inline mode can start.",
    }


def install(args):
    if os.geteuid() != 0:
        raise RuntimeError("Run this installer as root with --apply.")
    if getattr(args,'reconnect',False):
        if not (build_config(args).get('enrollment_token_file') or build_config(args).get('enrollment_token') or build_config(args).get('token')):raise ValueError('Reconnect requires a new invitation token file.')
        state=Path('/var/lib/nitro-agent')
        subprocess.run(['systemctl','stop','nitro-agent'],check=False)
        for name in ('identity.json','enrollment.json'):
            source=state/name
            if source.exists():
                backup=source.with_name(name+'.previous');shutil.copyfile(source,backup);backup.chmod(0o600);source.unlink()
    config_dir = CONFIG.parent
    config_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(config_dir, 0o755)
    shutil.copyfile(AGENT_SRC, AGENT_BIN)
    os.chmod(AGENT_BIN, 0o755)
    shutil.copyfile(ROOT/'deploy'/'nitro_agent_runtime.py',AGENT_BIN.with_name('nitro_agent_runtime.py'))
    os.chmod(AGENT_BIN.with_name('nitro_agent_runtime.py'),0o644)
    for name in RULES:
        source = ROOT / "config" / "sensors" / name
        shutil.copyfile(source, config_dir / name)
        os.chmod(config_dir / name, 0o644)
    FETCH_DST.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(FETCH_SRC, FETCH_DST)
    os.chmod(FETCH_DST, 0o755)
    cfg=build_config(args)
    if CONFIG.exists():shutil.copyfile(CONFIG,CONFIG.with_suffix('.json.bak'));os.chmod(CONFIG.with_suffix('.json.bak'),0o600)
    fd,tmp=tempfile.mkstemp(dir=str(config_dir),prefix='.agent-')
    with os.fdopen(fd,'w') as handle:json.dump(cfg,handle,indent=2)
    os.replace(tmp,CONFIG);os.chmod(CONFIG,0o600)
    UNIT.parent.mkdir(parents=True, exist_ok=True)
    UNIT.write_text(UNIT_TEXT.replace("/usr/bin/python3 ",sys.executable+" "))
    if getattr(args,'with_community_rules',False):
        rules_unit=Path('/etc/systemd/system/nitro-agent-rules.service')
        rules_unit.write_text('[Unit]\nDescription=Nitro agent validated community rules update\n[Service]\nType=oneshot\nExecStart='+sys.executable+' /opt/nitro-agent/fetch-community-rules.py --restart\n')
        Path('/etc/systemd/system/nitro-agent-rules.timer').write_text('[Unit]\nDescription=Daily Nitro agent rules\n[Timer]\nOnCalendar=*-*-* 03:30:00\nRandomizedDelaySec=1800\nPersistent=true\n[Install]\nWantedBy=timers.target\n')
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "nitro-agent"], check=True)
    subprocess.run(["systemctl", "restart", "nitro-agent"], check=True)
    if getattr(args,'with_community_rules',False):subprocess.run(['systemctl','enable','--now','nitro-agent-rules.timer'],check=True)
    print(json.dumps({"ok": True, "agent": str(AGENT_BIN), "config": str(CONFIG),
                      "service": "nitro-agent.service", "sensor_mode": args.sensor or ""}, indent=2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--center-url", default="")
    parser.add_argument("--token", default="", help="Legacy option; prefer a root-only token file.")
    parser.add_argument("--enrollment-token-file", default="")
    parser.add_argument("--config", default="")
    parser.add_argument("--reconnect", action="store_true", help="Replace this host credential using a new Admin reconnect invitation.")
    parser.add_argument("--with-community-rules", action="store_true")
    parser.add_argument("--with-suricata", action="store_true", help="Handled by nitro-agent-install.sh")
    parser.add_argument("--host-id", default="")
    parser.add_argument("--insecure", action="store_true", help="Accept a self-signed center certificate.")
    parser.add_argument("--ca", default="", help="Path to a CA certificate for the center.")
    parser.add_argument("--interval", type=int, default=15)
    parser.add_argument("--sensor", choices=("", "passive", "inline", "off"), default="inline",
                        help="Optional initial sensor mode (needs Suricata).")
    parser.add_argument("--apply", action="store_true", help="Install and start the agent.")
    args = parser.parse_args()
    try:
        validate(args)
        if not args.apply:
            print(json.dumps(plan(args), indent=2))
            return
        install(args)
    except (ValueError, RuntimeError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        sys.exit(1)


if __name__ == "__main__":
    main()
