"""Nitro Agent: durable telemetry, verified firewall leases and zone-scoped edge control.
Only Python's standard library is required. Never execute received shell text.
"""
import hashlib,ipaddress,json,os,re,ssl,subprocess,tempfile,time,urllib.error,urllib.request
from datetime import datetime,timezone
from pathlib import Path

API='https://api.cloudflare.com/client/v4'

def atomic(path,data):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    fd,name=tempfile.mkstemp(prefix='.'+path.name,dir=str(path.parent))
    try:
        with os.fdopen(fd,'w') as f:json.dump(data,f);f.flush();os.fsync(f.fileno())
        os.replace(name,path);os.chmod(path,0o600)
    finally:
        if os.path.exists(name):os.unlink(name)

def read(path,default=None):
    try:return json.loads(Path(path).read_text())
    except (OSError,ValueError):return {} if default is None else default

def validate_config(cfg):
    from urllib.parse import urlparse
    u=urlparse(str(cfg.get('center_url','')))
    if u.scheme!='https' or not u.hostname or u.username or u.password or u.query or u.fragment:
        raise ValueError('center_url must be an HTTPS URL without credentials, query or fragment.')
    if cfg.get('firewall_backend','auto') not in ('auto','iptables','firewalld','ufw'):raise ValueError('Unsupported firewall backend.')
    return cfg

def guard_ip(value,config):
    addr=ipaddress.ip_address(str(value or '').strip())
    if not addr.is_global:raise ValueError('Only exact public IP addresses may be blocked.')
    for entry in config.get('protected_ips',[]):
        if addr in ipaddress.ip_network(entry,strict=False):raise ValueError('Protected management address.')
    # Bundled provider ranges are maintained by release; never origin-block an edge proxy.
    cf4=['173.245.48.0/20','103.21.244.0/22','103.22.200.0/22','103.31.4.0/22','141.101.64.0/18','108.162.192.0/18','190.93.240.0/20','188.114.96.0/20','197.234.240.0/22','198.41.128.0/17','162.158.0.0/15','104.16.0.0/13','104.24.0.0/14','172.64.0.0/13','131.0.72.0/22','2400:cb00::/32','2606:4700::/32','2803:f800::/32','2405:b500::/32','2405:8100::/32','2a06:98c0::/29','2c0f:f248::/32']
    if any(addr in ipaddress.ip_network(n) for n in cf4):raise ValueError('Cloudflare proxy range is protected.')
    return str(addr)

def backend(config,run):
    selected=config.get('firewall_backend','auto')
    if selected!='auto':return selected
    return 'firewalld' if run(['firewall-cmd','--state']).returncode==0 else 'iptables'

def firewall(ip,action,config,state_dir,run,minutes=129600):
    ip=guard_ip(ip,config) if action=='block' else str(ipaddress.ip_address(ip))
    path=Path(state_dir)/'native-leases.json';leases=read(path);prior=leases.get(ip)
    name=(prior or {}).get('backend') or backend(config,run)
    table='ip6tables' if ':' in ip else 'iptables';chain='NITRO-AGENT';marker='nitro-agent-'+hashlib.sha256(ip.encode()).hexdigest()[:16]
    zones=[];rule=''
    def save_intent():
        leases[ip]={'backend':name,'expires':time.time()+minutes*60,'zones':zones,'rule':rule,'verified':False}
        atomic(path,leases)
    def check(args):
        result=run(args)
        if result.returncode:raise RuntimeError('Firewall operation failed; no verified success was recorded.')
        return result
    if name=='firewalld':
        check(['firewall-cmd','--state'])
        if prior:zones=prior.get('zones',[])
        else:
            active=check(['firewall-cmd','--get-active-zones']).stdout
            zones=[line.strip() for line in active.splitlines() if line and not line[0].isspace()]
            if not zones:zones=[check(['firewall-cmd','--get-default-zone']).stdout.strip()]
        if not zones or any(not re.fullmatch(r'[\w-]+',z) for z in zones):raise ValueError('No valid active firewall zone.')
        rule=f'rule family="ipv{ipaddress.ip_address(ip).version}" priority="-100" source address="{ip}" drop'
        if prior:rule=prior.get('rule',rule)
        if action=='block':
            if not prior and any(run(['firewall-cmd','--zone='+z,'--query-rich-rule='+rule]).returncode==0 for z in zones):raise RuntimeError('Matching external firewalld rule already exists; ownership was not claimed.')
            save_intent()
        for z in zones:
            cmd=['firewall-cmd','--zone='+z]
            present=run(cmd+['--query-rich-rule='+rule]).returncode==0
            if action=='block':
                if present and prior:check(cmd+['--remove-rich-rule='+rule]);present=False
                if not present:check(cmd+['--add-rich-rule='+rule,'--timeout='+str(minutes*60)])
                check(cmd+['--query-rich-rule='+rule])
            elif prior and present:check(cmd+['--remove-rich-rule='+rule])
            if action=='unblock' and prior and run(cmd+['--query-rich-rule='+rule]).returncode==0:raise RuntimeError('Firewall removal could not be verified.')
    elif name=='ufw':
        if 'Status: active' not in check(['ufw','status']).stdout:raise RuntimeError('UFW is not active.')
        args=['deny','from',ip,'to','any','comment',marker]
        if action=='block':
            if not prior and marker in check(['ufw','status','numbered']).stdout:raise RuntimeError('Existing UFW marker is not owned by this lease store.')
            save_intent()
            if marker not in check(['ufw','status','numbered']).stdout:check(['ufw','insert','1']+args)
            if marker not in check(['ufw','status','numbered']).stdout:raise RuntimeError('UFW rule verification failed.')
        elif prior:
            check(['ufw','--force','delete']+args)
            if marker in check(['ufw','status','numbered']).stdout:raise RuntimeError('UFW removal verification failed.')
    elif name=='iptables':
        args=['-s',ip,'-m','comment','--comment','nitro-agent','-j','DROP']
        if action=='block':
            save_intent()
            run([table,'-w','5','-N',chain])
            if run([table,'-w','5','-C',chain]+args).returncode:check([table,'-w','5','-I',chain,'1']+args)
            if run([table,'-w','5','-C','INPUT','-j',chain]).returncode:check([table,'-w','5','-I','INPUT','1','-j',chain])
            check([table,'-w','5','-C',chain]+args);check([table,'-w','5','-C','INPUT','-j',chain])
        elif prior:
            if run([table,'-w','5','-C',chain]+args).returncode==0:check([table,'-w','5','-D',chain]+args)
            if run([table,'-w','5','-C',chain]+args).returncode==0:raise RuntimeError('DROP rule removal verification failed.')
    else:raise ValueError('Unsupported firewall backend.')
    if action=='block':leases[ip]={'backend':name,'expires':time.time()+minutes*60,'zones':zones,'rule':rule,'verified':True}
    elif prior:leases.pop(ip,None)
    atomic(path,leases)
    return {'ok':True,'message':('Verified '+action+' with '+name) if action=='block' or prior else 'No owned lease; other firewall rules were left intact.'}

def expire(config,state_dir,run):
    for ip,lease in read(Path(state_dir)/'native-leases.json').items():
        if lease.get('expires',0)<=time.time():firewall(ip,'unblock',config,state_dir,run)


def log_event(line,source):
    # These parsers report enforcement evidence; they never interpret logs as commands.
    ip=None;action='';code='';attack='';now=time.time()
    if source=='ufw':
        m=re.search(r'\bSRC=([\da-fA-F:.]+)',line)
        if '[UFW BLOCK]' not in line or not m:return None
        ip=m[1];action='block';code='FW-UFW-DROP';attack='UFW recorded a packet drop'
    elif source=='fail2ban':
        m=re.search(r'\[(.*?)\]\s+(Ban|Unban)\s+([\da-fA-F:.]+)',line)
        if not m:return None
        ip=m[3];action='ban' if m[2]=='Ban' else 'unban';code='AUTH-FAIL2BAN';attack='Fail2ban '+m[2]+' in '+m[1]
    elif source=='modsecurity':
        if not ('ModSecurity' in line and ('Access denied' in line or 'denied with code' in line)):return None
        m=re.search(r'\[client ([\da-fA-F:.]+)\]',line)
        if not m:return None
        ip=m[1];action='block';code='WAF-MODSECURITY';attack='ModSecurity denied a web request'
    else:return None
    try:ip=str(ipaddress.ip_address(ip))
    except ValueError:return None
    stamp=re.search(r'\b(\d{4}-\d\d-\d\d[T ][\d:.]+(?:Z|[+-]\d\d:\d\d)?)',line)
    inferred=True
    if stamp:
        try:now=datetime.fromisoformat(stamp[1].replace('Z','+00:00')).timestamp();inferred=False
        except ValueError:pass
    return {'ip':ip,'epoch':now,'source':source,'enforcement':action,'attack_code':code,'attack':attack,'severity':'medium','raw':line[:2000]+(' [time=collection time]' if inferred else '')}


def collect(config,state_dir,parse_eve):
    """Offsets and unsent records commit atomically; retry on failed heartbeats."""
    path=Path(state_dir)/'outbox.json';state=read(path,{'events':[],'offsets':{}})
    state.setdefault('events',[]);state.setdefault('offsets',{})
    paths=config.get('log_paths') or {'suricata':['/var/log/nitro/suricata/eve.json'],'ufw':['/var/log/ufw.log'],'fail2ban':['/var/log/fail2ban.log'],'modsecurity':['/var/log/apache2/error.log','/var/log/httpd/error_log','/var/log/nginx/error.log']}
    for source,files in paths.items():
        for filename in files:
            file=Path(filename)
            try:
                st=file.stat();old=state['offsets'].get(filename,{})
                offset=old.get('offset',0) if old.get('inode')==st.st_ino else 0
                if offset>st.st_size:offset=0
                if not old or old.get('inode')!=st.st_ino:
                    window=max(4096,min(1048576,int(config.get('initial_backfill_bytes',262144))))
                    if st.st_size>window:
                        offset=st.st_size-window
                        with file.open('rb') as start:start.seek(offset);offset+=len(start.readline())
                        state['initial_bytes_skipped']=state.get('initial_bytes_skipped',0)+offset
                if len(state['events'])>=10000:state['backpressure']=True;continue
                with file.open('rb') as f:f.seek(offset);chunk=f.read(262144)
                end=chunk.rfind(b'\n')+1
                if not end:continue
                complete=chunk[:end].decode('utf8','replace')
                events=parse_eve(complete) if source=='suricata' else [e for e in (log_event(line,source) for line in complete.splitlines()) if e]
                if len(state['events'])+len(events)>10000:state['backpressure']=True;continue
                for e in events:e.setdefault('source',source)
                state['events'].extend(events);state['offsets'][filename]={'inode':st.st_ino,'offset':offset+end}
            except (OSError,ValueError):continue
    atomic(path,state);return state

def acknowledge(state_dir,count):
    path=Path(state_dir)/'outbox.json';state=read(path,{'events':[],'offsets':{}})
    state['events']=state['events'][count:];state['backpressure']=len(state['events'])>=10000;atomic(path,state)


def cf_request(config,path,method='GET',body=None):
    cf=config.get('cloudflare') or {};secretfile=Path(cf.get('api_token_file','/etc/nitro/cloudflare-token'))
    if secretfile.stat().st_mode & 0o077:raise ValueError('Cloudflare token file must have mode 0600.')
    secret=secretfile.read_text().strip()
    if not re.fullmatch(r'[a-fA-F0-9]{32}',str(cf.get('zone_id',''))):raise ValueError('A valid Cloudflare zone_id is required.')
    req=urllib.request.Request(API+path,data=json.dumps(body).encode() if body is not None else None,method=method,headers={'Authorization':'Bearer '+secret,'Content-Type':'application/json','User-Agent':'Nitro-Agent/0.6.0'})
    try:
        with urllib.request.urlopen(req,timeout=15) as r:data=json.loads(r.read(4000000))
    except Exception:raise RuntimeError('Cloudflare request failed; verify token permissions, zone and plan availability.') from None
    if data.get('success') is False or data.get('errors'):raise RuntimeError('Cloudflare rejected the request; no successful edge action was recorded.')
    return data

def cloudflare(config,state_dir,action='sync',ip=None,minutes=129600):
    cf=config.get('cloudflare') or {}
    if not cf.get('enabled'):raise ValueError('Cloudflare is disabled in this agent config.')
    zone=cf.get('zone_id','');prefix='/zones/'+zone+'/firewall/access_rules/rules';path=Path(state_dir)/'cloudflare.json';state=read(path,{'leases':{}})
    state.setdefault('leases',{})
    if action in ('block','unblock') and not cf.get('manage'):raise ValueError('Set cloudflare.manage=true in the agent config to permit edge changes.')
    if action=='block':
        ip=guard_ip(ip,config);note='Nitro Agent managed '+hashlib.sha256((str(config.get('host_id') or Path('/etc/machine-id').read_text().strip())+zone+ip).encode()).hexdigest()[:24]
        if ip not in state['leases']:
            result=cf_request(config,prefix,'POST',{'mode':'block','configuration':{'target':'ip6' if ':' in ip else 'ip','value':ip},'notes':note})['result']
            state['leases'][ip]={'id':result['id'],'notes':note,'expires':time.time()+minutes*60};atomic(path,state)
        else:state['leases'][ip]['expires']=time.time()+minutes*60;atomic(path,state)
        owned=state['leases'][ip];result=cf_request(config,prefix+'/'+owned['id'])['result']
        if result.get('notes')!=owned['notes'] or result.get('mode')!='block' or result.get('configuration',{}).get('value')!=ip:raise RuntimeError('Cloudflare rule verification failed.')
        return {'ok':True,'message':'Verified Cloudflare zone IP block.'}
    if action=='unblock':
        ip=str(ipaddress.ip_address(ip));owned=state['leases'].get(ip)
        if not owned:return {'ok':True,'message':'No owned Cloudflare rule; external rules were left intact.'}
        existing=cf_request(config,prefix+'/'+owned['id'])['result']
        if existing.get('notes')!=owned['notes'] or existing.get('configuration',{}).get('value')!=ip:raise RuntimeError('Cloudflare rule ownership changed; refusing deletion.')
        cf_request(config,prefix+'/'+owned['id'],'DELETE');state['leases'].pop(ip);atomic(path,state)
        return {'ok':True,'message':'Owned Cloudflare block removed; unrelated rules retained.'}
    now=time.time()
    if len(read(Path(state_dir)/'outbox.json',{'events':[]})['events'])>9900:raise RuntimeError('Cloudflare collection paused: evidence outbox is full.')
    # Poll at most once/minute and overlap to handle delayed provider telemetry.
    for address,lease in list(state['leases'].items()):
        if lease.get('expires',now+1)<=now and cf.get('manage'):cloudflare(config,state_dir,'unblock',address)
    state=read(path,state)
    query='query($zone:string,$filter:FirewallEventsAdaptiveFilter_InputObject){viewer{zones(filter:{zoneTag:$zone}){firewallEventsAdaptive(limit:100,orderBy:[datetime_DESC],filter:$filter){datetime action clientIP clientRequestPath source}}}}'
    fmt=lambda t:datetime.fromtimestamp(t,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    since=max(now-3600,state.get('last_sync',now-300)-120)
    data=cf_request(config,'/graphql','POST',{'query':query,'variables':{'zone':zone,'filter':{'datetime_geq':fmt(since),'datetime_leq':fmt(now)}}})
    zones=data.get('data',{}).get('viewer',{}).get('zones',[])
    if not zones:raise RuntimeError('No Cloudflare zone telemetry available; check access and dataset permissions.')
    events=[]
    for row in zones[0].get('firewallEventsAdaptive',[]):
        try:address=str(ipaddress.ip_address(row.get('clientIP')));epoch=datetime.fromisoformat(row['datetime'].replace('Z','+00:00')).timestamp()
        except (ValueError,TypeError,KeyError):continue
        action=row.get('action','');events.append({'ip':address,'epoch':epoch,'source':'cloudflare','enforcement':'block' if action in ('block','drop') else 'challenge' if 'challenge' in action else 'detect','severity':'medium','attack_code':'EDGE-CLOUDFLARE','attack':'Cloudflare '+action,'path':str(row.get('clientRequestPath',''))[:500],'raw':json.dumps(row)[:2000]})
    outpath=Path(state_dir)/'outbox.json';outbox=read(outpath,{'events':[],'offsets':{}})
    outbox['events'].extend(events);atomic(outpath,outbox)
    state.update(last_sync=now,error='',reported=len(events),limited=len(events)>=100);atomic(path,state)
    return {'ok':True,'message':'Cloudflare telemetry synchronized.'}

def reconcile(config,state_dir,run):
    """Repair missing owned, unexpired leases without extending their deadline."""
    import math
    repaired=[];errors=[];leases=read(Path(state_dir)/'native-leases.json')
    for ip,item in list(leases.items())[:100]:
        if item.get('expires',0)<=time.time():continue
        name=item.get('backend');present=False
        try:
            if name=='iptables':
                table='ip6tables' if ':' in ip else 'iptables'
                present=run([table,'-w','5','-C','NITRO-AGENT','-s',ip,'-m','comment','--comment','nitro-agent','-j','DROP']).returncode==0 and run([table,'-w','5','-C','INPUT','-j','NITRO-AGENT']).returncode==0
            elif name=='ufw':present='Status: active' in run(['ufw','status']).stdout and ('nitro-agent-'+hashlib.sha256(ip.encode()).hexdigest()[:16]) in run(['ufw','status','numbered']).stdout
            elif name=='firewalld':present=bool(item.get('zones')) and all(run(['firewall-cmd','--zone='+z,'--query-rich-rule='+item['rule']]).returncode==0 for z in item['zones'])
            if not present:
                firewall(ip,'block',config,state_dir,run,max(1,math.ceil((item['expires']-time.time())/60)))
                # Preserve the original lease expiry, including sub-minute remainder.
                current=read(Path(state_dir)/'native-leases.json');current[ip]['expires']=item['expires'];atomic(Path(state_dir)/'native-leases.json',current);repaired.append(ip)
        except (OSError,ValueError,RuntimeError):errors.append(ip)
    return {'checked':min(100,len(leases)),'limited':len(leases)>100,'repaired':len(repaired),'unverified_ips':errors}
