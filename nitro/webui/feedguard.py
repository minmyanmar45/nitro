"""Owned IPv4 feed rules with persistent per-IP exemptions."""
import ipaddress,json,shutil,subprocess,threading,time
from pathlib import Path
from . import agent,firewall
LOCK=threading.RLock()
BLOCK='nitro_feed4'; SAFE='nitro_feed_safe4'; ALLOW='nitro_feed_allow4'; CHAIN='NITRO_FEEDS'

def exceptions(store):return json.loads(store.setting('feed_exceptions','[]') or '[]')
def status(store,ip=''):
    address=ipaddress.IPv4Address(ip) if ip else None
    query='SELECT feed,ip FROM feed_ips';args=[]
    if address:query+=' WHERE start<=? AND end>=?';args=[int(address),int(address)]
    rows=[dict(r) for r in store.db.execute(query+' ORDER BY feed,ip LIMIT 100',args)] if address else []
    matching=store.db.execute('SELECT COUNT(*) FROM feed_ips WHERE start<=? AND end>=?',(int(address),int(address))).fetchone()[0] if address else 0
    active=store.db.execute('SELECT COUNT(DISTINCT ip) FROM feed_ips JOIN feeds ON feeds.name=feed_ips.feed WHERE feeds.enabled=1').fetchone()[0]
    return {'enabled':store.get_bool('feed_block_enabled',True),'dry_run':firewall.is_dry_run(store),'active_ranges':active,'matching_total':matching,'total':store.feed_total(),'rows':rows,'feeds':store.list_feeds(),'exceptions':exceptions(store),'last_error':store.setting('feed_block_error',''),'last_applied':store.setting('feed_block_applied',''),'note':'Blacklist feed layer protects direct origin IPv4 traffic. Block all enables every stored feed and clears per-IP feed exceptions; management and Cloudflare proxy protections remain. Unblock all disables only this feed layer, preserves downloaded lists and does not remove other firewall, country, WAF or agent bans. Exact IP search checks all stored ranges.'}

def _run(argv):
    p=subprocess.run(argv,text=True,capture_output=True,timeout=30)
    if p.returncode:raise RuntimeError(p.stderr.strip() or 'Command failed: '+argv[0])
    return p

def _present(argv):
    p=subprocess.run(argv,text=True,capture_output=True,timeout=15)
    if p.returncode not in (0,1):raise RuntimeError(p.stderr.strip() or 'Cannot inspect feed firewall rules.')
    return p.returncode==0

def _set(name,nets):
    stage=name+'_new'
    script=f'create {name} hash:net family inet maxelem 524288 -exist\ncreate {stage} hash:net family inet maxelem 524288 -exist\nflush {stage}\n'
    script+=''.join(f'add {stage} {net} -exist\n' for net in sorted(set(nets)))
    p=subprocess.run(['ipset','restore'],input=script,text=True,capture_output=True,timeout=60)
    if p.returncode:raise RuntimeError(p.stderr.strip())
    _run(['ipset','swap',stage,name]);_run(['ipset','destroy',stage])

def _is_ipv4(value):
    try:
        return ipaddress.ip_network(str(value).strip(),strict=False).version==4
    except (ValueError,TypeError):
        return False

def _sync_crowdsec(ips):
    """Keep Nitro's admin allowlist out of CrowdSec bans when CrowdSec is present."""
    if not ips or not shutil.which('cscli'):
        return
    try:
        inspect=subprocess.run(['cscli','allowlists','inspect','nitro-admin'],capture_output=True,text=True,timeout=20)
        if inspect.returncode!=0:
            subprocess.run(['cscli','allowlists','create','nitro-admin','-d','Nitro admin allowlist'],capture_output=True,text=True,timeout=20)
        for ip in sorted(set(ips)):
            subprocess.run(['cscli','allowlists','add','nitro-admin',ip,'-d','Nitro allowlist'],capture_output=True,text=True,timeout=20)
            subprocess.run(['cscli','decisions','delete','-i',ip],capture_output=True,text=True,timeout=20)
    except (OSError,subprocess.SubprocessError):
        return

def apply(store):
    with LOCK:
        dry=firewall.is_dry_run(store); enabled=store.get_bool('feed_block_enabled',True)
        if dry:return {'ok':True,'dry_run':True,'applied':False}
        try:
            if not shutil.which('ipset') or not shutil.which('iptables'):raise RuntimeError('ipset and iptables are required.')
            jump=['-m','comment','--comment','nitro-feed-guard','-j',CHAIN]
            if not enabled:
                while _present(['iptables','-w','5','-C','INPUT']+jump):_run(['iptables','-w','5','-D','INPUT']+jump)
                store.set_setting('feed_block_error','');return {'ok':True,'applied':False,'enabled':False}
            nets=[]
            for row in store.db.execute('SELECT DISTINCT ip FROM feed_ips JOIN feeds ON feeds.name=feed_ips.feed WHERE feeds.enabled=1'):
                net=ipaddress.IPv4Network(row['ip'],strict=False)
                if net.prefixlen==0:raise RuntimeError('Refusing an entire-internet /0 feed entry.')
                nets.append(str(net))
            protected=['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','198.18.0.0/15','224.0.0.0/4','240.0.0.0/4']
            protected+=agent.allowlist(store)
            protected+=json.loads((Path(__file__).parent/'cloudflare_ranges.json').read_text())
            protected+=[r['ip'] for r in store.db.execute('SELECT ip FROM sessions WHERE expires>?',(time.time(),))]
            # Host interface addresses must remain reachable even if a feed lists them.
            p=subprocess.run(['ip','-j','address','show'],capture_output=True,text=True,timeout=5)
            if p.returncode:raise RuntimeError('Cannot inspect host addresses safely.')
            protected += [a['local'] for item in json.loads(p.stdout) for a in item.get('addr_info',[]) if a.get('family')=='inet']
            safe=[]
            for value in protected:
                try:
                    net=ipaddress.ip_network(value,strict=False)
                    if net.version==4:safe.append(str(net))
                except (ValueError,TypeError):pass
            _set(SAFE,safe);_set(ALLOW,[str(ipaddress.IPv4Network(ip+'/32')) for ip in exceptions(store)])
            _set(BLOCK,nets)
            management=agent.allowlist(store)+[r['ip'] for r in store.db.execute('SELECT ip FROM sessions WHERE expires>?',(time.time(),))]
            _sync_crowdsec([ip for ip in management if _is_ipv4(ip)])
            subprocess.run(['iptables','-w','5','-N',CHAIN],capture_output=True)
            rule=['-m','set','--match-set',BLOCK,'src','-m','set','!','--match-set',SAFE,'src','-m','set','!','--match-set',ALLOW,'src','-j','DROP']
            if not _present(['iptables','-w','5','-C',CHAIN]+rule):_run(['iptables','-w','5','-A',CHAIN]+rule)
            if not _present(['iptables','-w','5','-C','INPUT']+jump):_run(['iptables','-w','5','-I','INPUT','1']+jump)
            if not _present(['iptables','-w','5','-C',CHAIN]+rule) or not _present(['iptables','-w','5','-C','INPUT']+jump):raise RuntimeError('Feed firewall rule verification failed.')
            store.set_setting('feed_block_error','');store.set_setting('feed_block_applied',str(time.time()))
            return {'ok':True,'applied':True,'ranges':len(nets),'dry_run':False}
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
            store.set_setting('feed_block_error',str(exc));return {'ok':False,'error':str(exc),'applied':False}

def action(store,data,actor):
    with LOCK:
        what=data.get('action');dry=firewall.is_dry_run(store)
        previous={key:store.setting(key,default) for key,default in [('feed_block_enabled','1'),('feed_exceptions','[]')]}
        previous_feeds=[(r['name'],r['enabled']) for r in store.db.execute('SELECT name,enabled FROM feeds')]
        if what in ('enable','disable','block-all','unblock-all'):
            if not dry:
                store.set_setting('feed_block_enabled','1' if what in ('enable','block-all') else '0')
                if what=='block-all':
                    store.set_setting('feed_exceptions','[]')
                    store.db.execute('UPDATE feeds SET enabled=1');store.db.commit()
        elif what in ('except','reblock'):
            ip=str(ipaddress.IPv4Address(str(data.get('ip','')).strip()))
            values=set(exceptions(store))
            if what=='except':values.add(ip)
            else:values.discard(ip)
            if not dry:store.set_setting('feed_exceptions',json.dumps(sorted(values)))
        else:raise ValueError('Invalid feed action')
        result=apply(store)
        if not dry and not result.get('ok'):
            for key,value in previous.items():store.set_setting(key,value)
            store.db.executemany('UPDATE feeds SET enabled=? WHERE name=?',[(enabled,name) for name,enabled in previous_feeds]);store.db.commit()
            rollback=apply(store)
            if not rollback.get('ok'):result['rollback_error']=rollback.get('error','Cannot restore previous feed policy.')
            store.set_setting('feed_block_error',result.get('error','Feed policy change failed.'))
        result['action']=what
        result['stored_ranges']=store.feed_total()
        if what=='except' and result.get('ok') and not dry:
            from . import coordination
            result['agent_hold_until']=coordination.hold(store,ip,actor)
        store.audit(actor,'feeds.'+what,f'ip={data.get("ip","")} dry_run={dry} ok={result["ok"]}')
        return result
