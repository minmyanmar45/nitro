#!/usr/bin/env python3
"""Back up and upgrade an existing Debian/Ubuntu Nitro Admin; plan by default.
Preserves users, policy settings and the intentionally stopped Fail2ban service.
Optional local-agent enrollment never changes the current sensor mode.
"""
import argparse,json,os,shutil,sqlite3,subprocess,sys,time
from pathlib import Path


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--package',required=True)
    parser.add_argument('--enroll-local',action='store_true')
    parser.add_argument('--admin-url',default='')
    parser.add_argument('--ca',default='')
    parser.add_argument('--apply',action='store_true')
    args=parser.parse_args()
    package=Path(args.package).resolve()
    if not package.is_file():raise SystemExit('Nitro Debian package not found.')
    subprocess.run(['dpkg-deb','--contents',str(package)],stdout=subprocess.DEVNULL,check=True)
    if args.enroll_local and not args.admin_url.startswith('https://'):raise SystemExit('--enroll-local requires an HTTPS --admin-url with a trusted certificate.')
    if not args.apply:
        print(json.dumps({'dry_run':True,'package':str(package),'backup':'/root/nitro-backup-<timestamp>','preserve':['users','policy settings','fail2ban state'],'local_agent':args.enroll_local,'sensor_changes':False},indent=2));return
    if os.geteuid()!=0:raise SystemExit('Root is required with --apply.')
    app=Path('/opt/nitro');db=Path('/var/lib/nitro/nitro.db');backup=Path('/root')/('nitro-backup-'+time.strftime('%Y%m%d-%H%M%S'));backup.mkdir(mode=0o700)
    with sqlite3.connect(db) as src,sqlite3.connect(backup/'nitro.db') as dst:src.backup(dst)
    shutil.copytree(app,backup/'app')
    def state():return {key:subprocess.run(['systemctl',key,'fail2ban'],capture_output=True,text=True).stdout.strip() for key in ('is-active','is-enabled')}
    old_state=state();(backup/'fail2ban-state.json').write_text(json.dumps(old_state))
    installed=subprocess.run(['dpkg','-i',str(package)],capture_output=True,text=True)
    (backup/'install.log').write_text(installed.stdout+installed.stderr)
    if installed.returncode or subprocess.run(['systemctl','is-active','--quiet','nitro']).returncode:raise SystemExit('Upgrade/service check failed; inspect '+str(backup/'install.log'))
    with sqlite3.connect(db) as now,sqlite3.connect(backup/'nitro.db') as old:
        if now.execute('SELECT username,pw_hash,is_admin,disabled FROM users ORDER BY username').fetchall()!=old.execute('SELECT username,pw_hash,is_admin,disabled FROM users ORDER BY username').fetchall():raise SystemExit('Account preservation check failed; inspect backup.')
        keys=['dry_run','agent_mode','ban_minutes','firewall_backend','cf_enabled','feed_block_enabled']
        for key in keys:
            if now.execute('SELECT value FROM settings WHERE key=?',(key,)).fetchall()!=old.execute('SELECT value FROM settings WHERE key=?',(key,)).fetchall():raise SystemExit('Policy preservation check failed for '+key)
    if state()!=old_state:raise SystemExit('Fail2ban state changed unexpectedly; inspect service before continuing.')
    if args.enroll_local:
        sys.path.insert(0,str(app))
        from nitro.webui import center
        from nitro.webui.store import Store
        cfg_path=Path('/etc/nitro/agent.json')
        if cfg_path.exists():cfg=json.loads(cfg_path.read_text())
        else:cfg={}
        cfg.update(center_url=args.admin_url.rstrip('/'),sensor_mode='',interval=15,insecure=False,ca=args.ca)
        if not Path('/var/lib/nitro-agent/identity.json').exists():
            with Store(db) as store:invitation=center.create_enrollment(store,'Nitro Admin local host','upgrade')
            invite=Path('/etc/nitro/admin-enrollment-token');invite.parent.mkdir(parents=True,exist_ok=True)
            invite.write_text(invitation['token']);invite.chmod(0o600);cfg['enrollment_token_file']=str(invite)
        saved=backup/'local-agent.json';saved.write_text(json.dumps(cfg));saved.chmod(0o600)
        subprocess.run([sys.executable,str(app/'deploy/install-host-agent.py'),'--config',str(saved),'--apply'],check=True)
    print(json.dumps({'ok':True,'backup':str(backup),'fail2ban_preserved':True,'accounts_preserved':True,'policies_preserved':True,'local_agent_installed':args.enroll_local,'note':'Confirm the local agent heartbeat and certificate validation in Fleet overview.'},indent=2))


if __name__=='__main__':main()
