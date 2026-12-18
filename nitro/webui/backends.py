"""Timed owned UFW / firewalld leases. Does not enable competing firewalls."""
import hashlib,ipaddress,json,os,shutil,subprocess,threading,time
LOCK=threading.RLock()

def run(args):
    return subprocess.run(args,capture_output=True,text=True,timeout=20)

def selected(store):
    name=store.setting('firewall_backend','auto')
    if name!='auto':return name
    try:
        if shutil.which('firewall-cmd') and run(['firewall-cmd','--state']).returncode==0:return 'firewalld'
        if shutil.which('ufw'):
            status=run(['ufw','status'])
            if status.returncode==0 and 'status: active' in status.stdout.lower():return 'ufw'
    except (OSError,subprocess.SubprocessError):
        pass
    return 'iptables' if shutil.which('iptables') else 'ufw'

def _early_drop(ip):
    """Best-effort DROP in Nitro's own INPUT chain, before UFW accepts ESTABLISHED."""
    v6=':' in ip; table='ip6tables' if v6 else 'iptables'; chain='NITRO6' if v6 else 'NITRO'
    if not (shutil.which(table) or shutil.which('iptables')):return False
    try:
        run([table,'-N',chain])
        if run([table,'-C','INPUT','-j',chain]).returncode!=0:
            run([table,'-I','INPUT','1','-j',chain])
        if run([table,'-C',chain,'-s',ip,'-j','DROP']).returncode!=0:
            if run([table,'-A',chain,'-s',ip,'-j','DROP']).returncode:return False
        return run([table,'-C',chain,'-s',ip,'-j','DROP']).returncode==0
    except (OSError,subprocess.SubprocessError):return False

def lease(store,ip):
    row=store.db.execute('SELECT * FROM firewall_leases WHERE ip=?',(ip,)).fetchone()
    return dict(row) if row else None

def block(store,ip,reason,duration,source,actor,backend=None):
    from . import firewall,control
    ip=str(ipaddress.ip_address(ip));backend=backend or selected(store);dry=firewall.is_dry_run(store)
    if backend not in ('ufw','firewalld'):return {'ok':False,'error':'Unsupported backend'}
    with LOCK:
        existing=lease(store,ip)
        if existing and existing['backend']!=backend:return {'ok':False,'error':'Remove the existing lease before changing its backend.'}
        config={};commands=[]
        if backend=='firewalld':
            if not shutil.which('firewall-cmd'):return {'ok':False,'error':'firewalld is not installed.'}
            result=run(['firewall-cmd','--get-active-zones'])
            if result.returncode:return {'ok':False,'error':'Cannot inspect active firewalld zones.'}
            zones=[line.strip() for line in result.stdout.splitlines() if line and not line[0].isspace()]
            if not zones:
                default=run(['firewall-cmd','--get-default-zone'])
                if default.returncode:return {'ok':False,'error':'No active/default zone available.'}
                zones=[default.stdout.strip()]
            if any(not __import__('re').fullmatch(r'[A-Za-z0-9_-]+',z) for z in zones):return {'ok':False,'error':'Invalid zone name.'}
            rule=f'rule family="ipv{ipaddress.ip_address(ip).version}" priority="-50" source address="{ip}" log prefix="NITRO_FIREWALLD_DROP " limit value="6/m" drop'
            config={'zones':zones,'rule':rule}
            commands=[['firewall-cmd','--zone='+z,'--add-rich-rule='+rule,'--timeout='+str(duration*60)] for z in zones]
        else:
            marker='nitro-lease-'+hashlib.sha256(ip.encode()).hexdigest()[:12]
            config={'marker':marker}
            commands=[['ufw','insert','1','deny','from',ip,'to','any','comment',marker]]
        if dry:
            store.add_ban(ip,reason,source,duration,applied=False)
            return {'ok':True,'dry_run':True,'applied':False,'commands':commands,'backend':backend}
        if os.geteuid()!=0:return {'ok':False,'error':'Root is required.'}
        if backend=='ufw':
            status=run(['ufw','status']) if shutil.which('ufw') else None
            if not status or status.returncode or 'status: active' not in status.stdout.lower():
                return {'ok':False,'error':'UFW must already be active.'}
        error='';applied=False
        try:
            if backend=='firewalld' and existing:
                prior=json.loads(existing['config'])
                for zone in prior['zones']:
                    if run(['firewall-cmd','--zone='+zone,'--query-rich-rule='+prior['rule']]).returncode==0:
                        removed=run(['firewall-cmd','--zone='+zone,'--remove-rich-rule='+prior['rule']])
                        if removed.returncode:raise RuntimeError('Cannot refresh owned firewalld lease.')
            already_ufw=backend=='ufw' and existing and config['marker'] in run(['ufw','status','numbered']).stdout
            if not already_ufw:
                for command in commands:
                    p=run(command)
                    if p.returncode:raise RuntimeError(p.stderr.strip() or p.stdout.strip())
            if backend=='firewalld':
                applied=all(run(['firewall-cmd','--zone='+z,'--query-rich-rule='+config['rule']]).returncode==0 for z in config['zones'])
            else:
                check=run(['ufw','status','numbered'])
                applied=check.returncode==0 and any(config['marker'] in row['rule'] for row in control._parse_ufw_rules(check.stdout)['blocked'])
            if not applied:raise RuntimeError('Backend verification failed.')
            if backend=='ufw':config['early_drop']=_early_drop(ip)
        except (OSError,RuntimeError,subprocess.SubprocessError) as exc:error=str(exc)
        # Retain ownership even on partial application, so cleanup can remove it.
        store.db.execute('INSERT OR REPLACE INTO firewall_leases(ip,backend,config,expires,created) VALUES(?,?,?,?,?)',(ip,backend,json.dumps(config),time.time()+duration*60,time.time()));store.db.commit()
        store.add_ban(ip,reason,source,duration,applied=applied)
        store.audit(actor,'firewall.'+backend+'.block',f'{ip} applied={applied} duration_minutes={duration}')
        return {'ok':not error,'applied':applied,'dry_run':False,'backend':backend,'error':error,'commands':commands}

def unblock(store,ip,actor):
    from . import firewall,control,coordination
    record=lease(store,ip)
    if not record:return {'ok':False,'error':'No owned backend lease.'}
    if firewall.is_dry_run(store):return {'ok':True,'dry_run':True,'removed':False}
    if os.geteuid()!=0:return {'ok':False,'error':'Root is required.'}
    cfg=json.loads(record['config']);commands=[]
    with LOCK:
        try:
            if record['backend']=='firewalld':
                for zone in cfg['zones']:
                    query=run(['firewall-cmd','--zone='+zone,'--query-rich-rule='+cfg['rule']])
                    if query.returncode not in (0,1):raise RuntimeError('Cannot inspect firewalld rule; lease retained.')
                    if query.returncode==0:
                        commands.append(['firewall-cmd','--zone='+zone,'--remove-rich-rule='+cfg['rule']])
            else:
                check=run(['ufw','status','numbered'])
                if check.returncode:raise RuntimeError('Cannot inspect UFW rules; lease retained.')
                rows=control._parse_ufw_rules(check.stdout)['blocked']
                commands=[['ufw','--force','delete',str(r['number'])] for r in sorted(rows,key=lambda r:-r['number']) if cfg['marker'] in r['rule']]
            for command in commands:
                p=run(command)
                if p.returncode:raise RuntimeError(p.stderr or p.stdout)
            if record['backend']=='ufw' and cfg.get('early_drop'):
                if run(['iptables','-C','NITRO','-s',ip,'-j','DROP']).returncode==0:
                    if run(['iptables','-D','NITRO','-s',ip,'-j','DROP']).returncode:
                        raise RuntimeError('Cannot remove Nitro early drop rule; lease retained.')
            store.db.execute('DELETE FROM firewall_leases WHERE ip=?',(ip,));store.db.commit();store.remove_ban(ip)
            if actor not in ('coordinator','expiry','allowlist'):coordination.hold(store,ip,actor)
            store.audit(actor,'firewall.'+record['backend']+'.unblock',ip)
            return {'ok':True,'dry_run':False,'removed':True,'commands':commands}
        except (OSError,RuntimeError,subprocess.SubprocessError) as exc:return {'ok':False,'error':str(exc)}

def expire(store):
    for row in store.db.execute('SELECT ip FROM firewall_leases WHERE expires<=? ORDER BY expires LIMIT 100',(time.time(),)).fetchall():unblock(store,row['ip'],'expiry')
