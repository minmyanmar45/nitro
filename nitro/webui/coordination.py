"""Bounded correlation, independent lifecycle verification and operator intent.
LLM output is advisory only; this module never interprets log text as commands.
"""
import ipaddress,json,shlex,shutil,subprocess,time,re
from . import firewall

def read(store,key,default):
    try:return json.loads(store.setting(key,'') or 'null') or default
    except (ValueError,TypeError):return default

def hold(store,ip,actor,minutes=60):
    ip=str(ipaddress.ip_address(ip));until=time.time()+max(1,min(1440,minutes))*60
    store.set_setting('response_hold:'+ip,str(until))
    store.audit(actor,'agent.manual-hold',f'{ip} until={until} agent-only; other layers retain their own policy')
    return until

def hold_until(store,ip):
    try:return float(store.setting('response_hold:'+ip,'0') or 0)
    except (ValueError,TypeError):return 0

def pause_until(store):
    try:return float(store.setting('agent_pause_until','0') or 0)
    except (ValueError,TypeError):return 0

def native_rules():
    ips=set();families=set();errors=[]
    for version,binary,chain in ((4,'iptables-save',firewall.CHAIN),(6,'ip6tables-save',firewall.CHAIN6)):
        if not shutil.which(binary):continue
        try:
            p=subprocess.run([binary,'-t','filter'],text=True,capture_output=True,timeout=15)
            if p.returncode:errors.append(binary+' failed');continue
            families.add(version)
            for line in p.stdout.splitlines():
                args=shlex.split(line)
                if len(args)==6 and args[:3]==['-A',chain,'-s'] and args[4:]==['-j','DROP']:
                    net=ipaddress.ip_network(args[3],strict=False)
                    if net.prefixlen==net.max_prefixlen:ips.add(str(net.network_address))
        except (OSError,ValueError,subprocess.SubprocessError) as exc:errors.append(type(exc).__name__+': '+binary)
    return ips,families,errors

def reconcile(store):
    """Only exact owned rules; never flush or rewrite external enforcement."""
    from . import backends
    backends.expire(store)
    now=time.time();ips,families,errors=native_rules();expired=[];drift=[]
    if not firewall.is_dry_run(store):
        rows=store.db.execute("SELECT * FROM bans WHERE active=1 ORDER BY CASE WHEN expires IS NOT NULL AND expires>0 AND expires<=? THEN 0 ELSE 1 END, created LIMIT 1000",(now,)).fetchall()
        for row in rows:
            if backends.lease(store,row['ip']):continue
            try:address=ipaddress.ip_address(row['ip'])
            except ValueError:continue
            if address.version not in families:continue
            ip=str(address)
            if row['expires'] and row['expires']<=now:
                if len(expired)>=100:continue
                if ip in ips:
                    binary='iptables' if address.version==4 else 'ip6tables';chain=firewall.CHAIN if address.version==4 else firewall.CHAIN6
                    try:
                        p=subprocess.run([binary,'-w','5','-D',chain,'-s',ip,'-j','DROP'],text=True,capture_output=True,timeout=15)
                        if p.returncode:errors.append('Expired native rule removal failed: '+ip);continue
                    except (OSError,subprocess.SubprocessError):errors.append('Expired native rule removal failed: '+ip);continue
                store.remove_ban(ip);expired.append(ip)
                store.audit('coordinator','block.expired',ip+' owned origin rule only')
            elif row['applied'] and ip not in ips:
                store.db.execute('UPDATE bans SET applied=0 WHERE ip=?',(ip,));store.db.commit();drift.append(ip)
                store.audit('coordinator','block.drift',ip+' recorded rule missing; marked unapplied')
    result={'at':now,'expired':expired,'missing_rules':drift,'errors':errors,'verified_native_rules':len(ips),'native_ips':sorted(ips)[:1000],'native_ips_truncated':len(ips)>1000,'families_verified':sorted(families)}
    store.set_setting('defense_reconcile',json.dumps(result));return result

def correlate(store,hours=1):
    now=time.time();rows=store.db.execute('SELECT id,epoch,ip,source,attack_code,severity,enforcement,rule_ref FROM events WHERE epoch>=? ORDER BY epoch DESC LIMIT 2000',(now-hours*3600,)).fetchall()
    groups={}
    for row in rows:
        ip=row['ip']
        if not ip:continue
        g=groups.setdefault(ip,{'ip':ip,'sources':set(),'codes':set(),'evidence_ids':[],'first':row['epoch'],'last':row['epoch'],'detections':0,'enforcement_events':0})
        g['sources'].add(row['source'] or 'unknown');g['first']=min(g['first'],row['epoch'])
        if len(g['evidence_ids'])<8:g['evidence_ids'].append(row['id'])
        if row['enforcement']:g['enforcement_events']+=1
        elif row['severity'] in ('low','medium','high','critical') and row['attack_code'] not in ('WEB-OTHER','WEB-ERROR','AUTH-SSH-OK'):
            g['detections']+=1;g['codes'].add(row['attack_code'])
    out=[]
    for g in groups.values():
        if not g['detections'] and not g['enforcement_events']:continue
        g['sources']=sorted(g['sources']);g['codes']=sorted(g['codes']);g['hold_until']=hold_until(store,g['ip'])
        g['correlation']='multiple log sources; same-IP association' if len(g['sources'])>1 else 'single-source observation'
        out.append(g)
    out.sort(key=lambda g:(-g['detections'],-len(g['sources']),-g['last']))
    return {'hours':hours,'events_examined':len(rows),'bounded':len(rows)==2000,'incidents':out[:50],
            'note':'Same-IP correlation is context, not proof of identity or exploit success. Historical blocked logs do not prove an active ban.'}

def collect(store):
    from . import agent,control
    state={'at':time.time(),'correlation':correlate(store),'reconcile':read(store,'defense_reconcile',{}),'health':agent.health(store),'layers':{}}
    try:
        for row in control.fail2ban_blocked()[:500]:
            item=state['layers'].setdefault(row['ip'],[])
            item.append({'owner':'fail2ban','scope':row['jail'],'state':'observed current ban'})
    except Exception:state['fail2ban_error']='Cannot inspect jail state'
    for row in store.db.execute('SELECT ip,applied FROM bans WHERE active=1 AND (expires IS NULL OR expires>?) LIMIT 1000',(time.time(),)):
        state['layers'].setdefault(row['ip'],[]).append({'owner':'nitro-origin','state':'recorded applied' if row['applied'] else 'pending / dry run'})
    try:
        for row in control.ufw_blocked():
            match=re.search(r'\b(?:DENY|REJECT)\s+IN\s+(\S+)',row['rule'])
            if match:state['layers'].setdefault(match[1],[]).append({'owner':'ufw','state':'observed deny/reject rule','scope':row['rule']})
    except Exception:state['ufw_error']='Cannot inspect UFW rules'
    state['feed']={'enabled':store.get_bool('feed_block_enabled',True),'error':store.setting('feed_block_error',''),'last_applied':store.setting('feed_block_applied','')}
    state['cloudflare']={'connected':store.get_bool('cf_enabled',False),'auto_edge':store.get_bool('cf_auto_edge',False),'last_sync':store.setting('cf_last_sync',''),'error':store.setting('cf_last_error','')}
    if state['cloudflare']['connected'] and store.get_bool('cf_control_enabled',False):
        try:
            from . import cloudflare
            current=cloudflare.list_blocks(store)
            state['cloudflare']['managed_ips']=current['ips'] if current.get('enabled') else []
            state['cloudflare']['verified_at']=time.time()
        except Exception:state['cloudflare']['verification_error']='Cannot inspect managed edge rule'
    state['gaps']=[]
    firewall_health=state['health'].get('firewall',{})
    if not firewall_health.get('nitroban_active',firewall_health.get('fail2ban_active')):state['gaps'].append({'layer':'nitroban','message':'NitroBan is off or its worker heartbeat is not current. Review the native controls.'})
    engine=state['health'].get('modsecurity_engine','')
    if engine!='On':state['gaps'].append({'layer':'modsecurity','message':'Engine '+(engine or 'unknown')+': review false positives and enable enforcement explicitly in Control.'})
    if not state['cloudflare']['connected']:state['gaps'].append({'layer':'cloudflare','message':'Optional edge integration not connected. Origin rules do not block requests at Cloudflare.'})
    if state['feed']['error']:state['gaps'].append({'layer':'feeds','message':state['feed']['error']})
    store.set_setting('defense_snapshot',json.dumps(state));return state

def snapshot(store):
    state=read(store,'defense_snapshot',{})
    now=time.time();holds=[{'ip':r['key'].split(':',1)[1],'until':float(r['value'])} for r in store.db.execute("SELECT key,value FROM settings WHERE key LIKE 'response_hold:%' AND CAST(value AS REAL)>?",(now,))]
    return {**state,'pending':not bool(state),'stale':bool(state and now-state['at']>180),
            'pause_until':pause_until(store),'pause_reason':store.setting('agent_pause_reason',''),'holds':holds[:100],
            'workers':{'ingest_at':store.setting('monitor_last_ingest',''),'response_at':store.setting('response_worker_at',''),'response_error':store.setting('response_worker_error',''),'coordination_error':store.setting('coordination_worker_error','')},
            'policy':'Deterministic evidence policy authorizes actions; AI advises only. Origin, jail, WAF and edge retain separate ownership and scope.'}

def outcome(store,ok):
    failures=int(store.setting('agent_failure_streak','0') or 0)
    failures=0 if ok else failures+1;store.set_setting('agent_failure_streak',str(failures))
    if failures>=3:
        store.set_setting('agent_pause_until',str(time.time()+300));store.set_setting('agent_pause_reason','Circuit breaker: repeated response failures (5 min)')
