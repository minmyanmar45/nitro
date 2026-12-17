#!/usr/bin/env python3
"""Install the requested server-side weekly update job; no Codex runtime needed."""
from pathlib import Path
import argparse,os,subprocess,json
SERVICE='''[Unit]
Description=NitroBan and NitroWAF upstream review and validated CRS update
After=network-online.target
[Service]
Type=oneshot
WorkingDirectory=/opt/nitro
Environment=PYTHONPATH=/opt/nitro
ExecStart=/usr/bin/python3 -m nitro.security_updates --apply
Nice=15
TimeoutStartSec=600
'''
TIMER='''[Unit]
Description=Weekly Nitro security rule update
[Timer]
OnCalendar=Sun *-*-* 03:30:00 Asia/Yangon
Persistent=true
RandomizedDelaySec=1800
[Install]
WantedBy=timers.target
'''
p=argparse.ArgumentParser();p.add_argument('--apply',action='store_true');a=p.parse_args()
if a.apply:
 if os.geteuid()!=0:raise SystemExit('Root required')
 policy=Path('/etc/nitro/nitrowaf.conf');policy.parent.mkdir(parents=True,exist_ok=True)
 if not policy.exists():policy.write_text('nitroengine = on\n')
 root=Path('/etc/systemd/system');(root/'nitro-security-update.service').write_text(SERVICE);(root/'nitro-security-update.timer').write_text(TIMER)
 subprocess.run(['systemctl','disable','--now','nitro-rules-update.timer'],check=False,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 subprocess.run(['systemctl','daemon-reload'],check=True);subprocess.run(['systemctl','enable','--now','nitro-security-update.timer'],check=True)
print(json.dumps({'ok':True,'applied':a.apply,'schedule':'Sunday 03:30 Asia/Yangon + up to 30min jitter'}))
