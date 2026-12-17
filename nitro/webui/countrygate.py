"""Explicit opt-in country allow-only gate, independent of other block layers."""
import ipaddress,json,os,shutil,subprocess,threading,time,urllib.request
from pathlib import Path
from . import agent,cloudflare,firewall
LOCK=threading.RLock()
CHAIN='NITRO_GEO';REF='nitro-country-allow-only'
CATALOG=json.loads((Path(__file__).parent/'countries.json').read_text())
CODES={c['cc'] for c in CATALOG}


def allowed(values):
    if not isinstance(values,list) or len(values)>249:raise ValueError('Select valid country codes.')
    codes={str(v).upper() for v in values}|{'MM'}
    if not codes<=CODES:raise ValueError('Unknown country code.')
    return sorted(codes)


def status(store):
    return {'allowed':allowed(json.loads(store.setting('geo_gate_allowed','["MM"]'))),
            'origin_enabled':store.get_bool('geo_gate_origin',False),'edge_enabled':store.get_bool('geo_gate_edge',False),
            'edge_ready':store.get_bool('cf_enabled',False) and store.get_bool('cf_control_enabled',False),
            'last_applied':store.setting('geo_gate_applied',''),'error':store.setting('geo_gate_error',''),
            'edge_error':store.setting('geo_gate_edge_error',''),'dry_run':firewall.is_dry_run(store),
            'data_source':'RIPEstat RIR allocation country (approximate; may differ from physical location or Cloudflare geolocation)',
            'note':'Myanmar always remains in this policy allowlist. This is not an exemption from other IP/feed/WAF/country blocks. Unknown/non-allowed countries are denied. Origin protects direct inbound IPv4/IPv6; proxied visitors require the separate Cloudflare edge policy.'}


def run(argv,input=None):
    p=subprocess.run(argv,input=input,text=True,capture_output=True,timeout=60)
    if p.returncode:raise RuntimeError(p.stderr.strip()[:500] or 'Firewall command failed: '+argv[0])
    return p


def check(argv):return subprocess.run(argv,capture_output=True,text=True,timeout=15).returncode==0


def parse_feed(body,version):
    result=[]
    for line in body.splitlines():
        line=line.strip()
        if not line or line.startswith('#'):continue
        net=ipaddress.ip_network(line,strict=True)
        if net.version!=version or net.prefixlen==0 or not net.network_address.is_global:raise ValueError('Invalid country range feed.')
        result.append(str(net))
        if len(result)>131072:raise ValueError('Country feed too large.')
    if not result:raise ValueError('Country range feed is empty; previous policy retained.')
    return sorted(set(result))


def ranges(store,cc,version):
    key=f'geo_gate_feed:{cc}:{version}'
    saved=store.setting(key,'')
    if saved:
        data=json.loads(saved)
        if time.time()-data['at']<86400:return data['nets']
    # RIPEstat RIR allocation data provides both families in one bounded request.
    # Allocation country is an approximation, not a visitor's physical location.
    url='https://stat.ripe.net/data/country-resource-list/data.json?resource='+cc.lower()+'&v4_format=prefix'
    req=urllib.request.Request(url,headers={'User-Agent':'Nitro country policy'})
    with urllib.request.urlopen(req,timeout=15) as response:body=response.read(5_000_001)
    if len(body)>5_000_000:raise ValueError('Country feed exceeds size limit.')
    payload=json.loads(body)
    data=payload.get('data') or {};resources=data.get('resources') or {}
    if payload.get('status')!='ok' or payload.get('data_call_name')!='country-resource-list':raise ValueError('Country dataset validation failed.')
    parsed={}
    for family in (4,6):
        values=resources.get('ipv'+str(family))
        if not isinstance(values,list) or any(not isinstance(v,str) for v in values):raise ValueError('Country dataset lacks address families.')
        parsed[family]=parse_feed('\n'.join(values),family) if values else []
    if not parsed[4] and not parsed[6]:raise ValueError('No ranges available for '+cc+'; policy not changed.')
    for family in (4,6):store.set_setting(f'geo_gate_feed:{cc}:{family}',json.dumps({'at':time.time(),'nets':parsed[family],'source':'RIPEstat RIR allocations'}))
    return parsed[version]


def guards(store,caller=''):
    values=agent.allowlist(store)+[r['ip'] for r in store.db.execute('SELECT ip FROM sessions WHERE expires>?',(time.time(),))]
    if caller:values.append(caller)
    values+=json.loads(store.setting('geo_gate_management','[]'))
    safe=[]
    for value in values:
        try:
            net=ipaddress.ip_network(value,strict=False)
            if net.prefixlen==0:raise ValueError('Management allowlist cannot contain /0.')
            safe.append(str(net))
        except TypeError:continue
    return sorted(set(safe))


def edge_apply(store,codes,enabled,protected):
    if not store.get_bool('cf_enabled',False) or not store.get_bool('cf_control_enabled',False):
        raise ValueError('Connect Cloudflare and enable edge control first.')
    with cloudflare._LOCK:
        current=cloudflare.ruleset(store)
        rule=next((r for r in (current or {}).get('rules',[]) if r.get('ref')==REF),None)
        base='/zones/'+cloudflare.zone_id(store)+'/rulesets/'
        if not enabled:
            if rule:cloudflare.request(store,base+current['id']+'/rules/'+rule['id'],'DELETE')
            return
        expression='not (ip.src.country in {'+' '.join('"'+c+'"' for c in codes)+'})'
        public=[v for v in protected if ipaddress.ip_network(v).network_address.is_global]
        if public:expression+=' and not (ip.src in {'+' '.join(public)+'})'
        body={'ref':REF,'action':'block','enabled':True,'description':'Nitro country allow-only (Myanmar protected)','expression':expression}
        if rule:cloudflare.request(store,base+current['id']+'/rules/'+rule['id'],'PATCH',body)
        elif current:cloudflare.request(store,base+current['id']+'/rules','POST',body)
        else:cloudflare.request(store,'/zones/'+cloudflare.zone_id(store)+'/rulesets','POST',{'name':'Nitro zone security','kind':'zone','phase':cloudflare.PHASE,'rules':[body]})


def origin_apply(store,codes,enabled,protected):
    if os.geteuid()!=0 or any(not shutil.which(c) for c in ('iptables','ip6tables','ipset')):raise RuntimeError('Root, iptables, ip6tables and ipset required; no competing firewall is started.')
    if not enabled:
        for binary in ('iptables','ip6tables'):
            while check([binary,'-w','5','-C','INPUT','-j',CHAIN]):run([binary,'-w','5','-D','INPUT','-j',CHAIN])
        return
    # Download/validate every family before touching enforcement.
    networks={v:sorted({net for cc in codes for net in ranges(store,cc,v)}) for v in (4,6)}
    protected+=json.loads((Path(__file__).parent/'cloudflare_ranges.json').read_text())
    protected+=['10.0.0.0/8','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.168.0.0/16','::1/128','fc00::/7','fe80::/10']
    from ..sensors.network import host_networks
    protected+=[str(n) for n in host_networks(store)]
    for version,binary in ((4,'iptables'),(6,'ip6tables')):
        name='nitro_geo_allow'+str(version);stage=name+'_stage';family='inet' if version==4 else 'inet6'
        safe={str(ipaddress.ip_network(n,strict=False)) for n in protected if ipaddress.ip_network(n,strict=False).version==version}
        nets=sorted(set(networks[version])|safe)
        if len(nets)>131072:raise ValueError('Combined allowlist too large.')
        script=f'create {name} hash:net family {family} maxelem 131072 -exist\ncreate {stage} hash:net family {family} maxelem 131072 -exist\nflush {stage}\n'+''.join(f'add {stage} {n}\n' for n in nets)
        run(['ipset','restore'],script);run(['ipset','swap',stage,name]);run(['ipset','destroy',stage])
        # Atomic table transaction: only our chain is rewritten; external rules stay.
        rule=f'-m set ! --match-set {name} src -m conntrack --ctstate NEW -m limit --limit 6/min --limit-burst 10 -j LOG --log-prefix "NITRO_GEO_DROP "'
        restore=f'*filter\n:{CHAIN} - [0:0]\n-F {CHAIN}\n-A {CHAIN} -i lo -j RETURN\n-A {CHAIN} -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n-A {CHAIN} -p ipv6-icmp -j RETURN\n' if version==6 else f'*filter\n:{CHAIN} - [0:0]\n-F {CHAIN}\n-A {CHAIN} -i lo -j RETURN\n-A {CHAIN} -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n'
        restore+=f'-A {CHAIN} {rule}\n-A {CHAIN} -m set ! --match-set {name} src -j DROP\nCOMMIT\n'
        run([binary+'-restore','-w','5','--noflush'],restore)
        if not check([binary,'-w','5','-C','INPUT','-j',CHAIN]):run([binary,'-w','5','-I','INPUT','1','-j',CHAIN])
        if not check([binary,'-w','5','-C',CHAIN,'-m','set','!','--match-set',name,'src','-j','DROP']):raise RuntimeError('Country gate verification failed.')
    store.set_setting('geo_gate_applied',str(time.time()))


def action(store,data,actor,caller):
    with LOCK:
        target=data.get('target');enabled=data.get('enabled')
        if target not in ('origin','edge') or type(enabled) is not bool:raise ValueError('Choose origin or edge and enable/disable.')
        codes=allowed(data.get('allowed',status(store)['allowed']))
        # Both active layers must share one selection; edit one only after disabling the other.
        other='edge' if target=='origin' else 'origin'
        if enabled and store.get_bool('geo_gate_'+other,False) and codes!=status(store)['allowed']:raise ValueError('Disable the other country gate before changing the shared country list.')
        protected=guards(store,caller)
        previous=status(store)
        if firewall.is_dry_run(store):return {'ok':True,'dry_run':True,'allowed':codes,'target':target,'enabled':enabled}
        try:
            if target=='origin':origin_apply(store,codes,enabled,list(protected))
            else:edge_apply(store,codes,enabled,protected)
            store.set_setting('geo_gate_'+target,'1' if enabled else '0')
            if enabled:
                store.set_setting('geo_gate_allowed',json.dumps(codes));store.set_setting('geo_gate_management',json.dumps(protected))
            store.set_setting('geo_gate_'+('error' if target=='origin' else 'edge_error'),'')
            store.audit(actor,'country.gate',f'target={target} enabled={enabled} allowed={codes}')
            return {'ok':True,'dry_run':False,'policy':status(store)}
        except Exception as exc:
            # On failed initial enable, detach only our new origin jump, preserving external rules.
            if target=='origin':
                try:origin_apply(store,previous['allowed'],previous['origin_enabled'],list(protected))
                except Exception as rollback:store.set_setting('geo_gate_error','Rollback failed: '+str(rollback))
            prior_error=store.setting('geo_gate_error','') if target=='origin' else ''
            store.set_setting('geo_gate_'+('error' if target=='origin' else 'edge_error'),str(exc)+('; '+prior_error if prior_error.startswith('Rollback failed:') else ''))
            raise


def reconcile(store):
    if not store.get_bool('geo_gate_origin',False) or firewall.is_dry_run(store):return
    with LOCK:
        try:
            origin_apply(store,status(store)['allowed'],True,guards(store))
            store.set_setting('geo_gate_error','')
        except Exception as exc:store.set_setting('geo_gate_error',str(exc))
