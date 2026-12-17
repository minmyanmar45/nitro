"""Paginated cross-layer IP inventory and explicit, revalidated actions."""
import copy
import ipaddress
import math
import threading
import time
from pathlib import Path
from . import sourceblocks, firewall, evidence
from .store import Store
from .monitor import calendar_bounds

_LOCK = threading.Lock()
_ACTION_LOCK = threading.Lock()
_CACHE = {}
_RUNNING = set()
_GENERATION = {}
TTL = 30
PAGE_SIZE = 50


def table(store):
    store.db.execute('CREATE TABLE IF NOT EXISTS custom_ips (ip TEXT PRIMARY KEY, reason TEXT NOT NULL, updated REAL NOT NULL)')
    store.db.commit()


def invalidate(path):
    key=str(Path(path).resolve())
    with _LOCK:
        _GENERATION[key]=_GENERATION.get(key,0)+1
        if key in _CACHE:_CACHE[key]['expires']=0


def snapshot(path, refresh=False):
    key=str(Path(path).resolve())
    if refresh:invalidate(path)
    with _LOCK:
        entry=_CACHE.get(key,{})
        if time.monotonic()>=entry.get('expires',0) and key not in _RUNNING:
            _RUNNING.add(key);generation=_GENERATION.get(key,0)
            def collect():
                try:
                    with Store(Path(key)) as store:
                        data=sourceblocks.inventory(store,limit=None)
                        from . import backends
                        data['backend']=backends.selected(store)
                        data['dry_run']=firewall.is_dry_run(store)
                    with _LOCK:
                        if generation==_GENERATION.get(key,0):
                            _CACHE[key]={'data':data,'at':time.time(),'expires':time.monotonic()+TTL}
                except Exception:
                    with _LOCK:
                        prior=_CACHE.setdefault(key,{})
                        prior.update(error='Cannot collect layer inventory. Previous results may be stale.',expires=time.monotonic()+5)
                finally:
                    with _LOCK:_RUNNING.discard(key)
            threading.Thread(target=collect,daemon=True,name='nitro-custom-inventory').start()
        return {'data':copy.deepcopy(entry.get('data',{})),'pending':not bool(entry.get('data')),
                'refreshing':key in _RUNNING,'collected_at':entry.get('at'),
                'stale':time.monotonic()>=entry.get('expires',0),'error':entry.get('error','')}


def page(store, query, inventory=None):
    table(store)
    try: number=int(query.get('page','1'))
    except (ValueError,TypeError):raise ValueError('Page must be a positive integer.')
    if number<1:raise ValueError('Page must be a positive integer.')
    search=str(query.get('ip','')).strip()
    if len(search)>100:raise ValueError('IP search is too long.')
    snap=inventory if inventory is not None else snapshot(store.path,query.get('refresh')=='1')
    period=str(query.get("period","all"))
    bounds=None if period in ("all","recent") else calendar_bounds(period,str(query.get("date","")))
    if period=='recent':
        try:hours=max(1,min(720,int(query.get('hours',24))))
        except (ValueError,TypeError):raise ValueError('Choose a valid time range.')
        bounds=(time.time()-hours*3600,time.time())
    history_where="enforcement IN ('block','ban')"
    history_args=[]
    if bounds:
        history_where+=' AND epoch>=? AND epoch<?';history_args.extend(bounds)
    history={};history_sources={};unassigned=0
    for row in store.db.execute('SELECT ip,source,COUNT(*) n,MIN(epoch) first,MAX(epoch) last FROM events WHERE '+history_where+' GROUP BY ip,source',history_args):
        history_sources[row['source'] or 'unknown']=history_sources.get(row['source'] or 'unknown',0)+row['n']
        try:ip=str(ipaddress.ip_address(row['ip']))
        except (ValueError,TypeError):unassigned+=row['n'];continue
        h=history.setdefault(ip,{'count':0,'sources':{},'first':row['first'],'last':row['last']})
        h['count']+=row['n'];h['sources'][row['source'] or 'unknown']=row['n']
        h['first']=min(h['first'],row['first']);h['last']=max(h['last'],row['last'])
    groups={}
    for row in snap.get('data',{}).get('rows',[]):
        try:
            network=ipaddress.ip_network(row['ip'],strict=False)
            key=str(network.network_address) if network.prefixlen==network.max_prefixlen else str(network)
        except ValueError:continue
        group=groups.setdefault(key,{'ip':key,'layers':[],'manual_reason':'','updated':0})
        group['layers'].append(row)
    for row in store.db.execute('SELECT * FROM custom_ips ORDER BY updated DESC'):
        group=groups.setdefault(row['ip'],{'ip':row['ip'],'layers':[],'manual_reason':'','updated':0})
        group.update(manual_reason=row['reason'],updated=row['updated'])
    for ip in history:
        groups.setdefault(ip,{'ip':ip,'layers':[],'manual_reason':'','updated':0})
    items=[]
    for group in groups.values():
        if search and search.lower() not in group['ip'].lower():continue
        ban=store.db.execute('SELECT * FROM bans WHERE ip=?',(group['ip'],)).fetchone()
        group['history']=history.get(group['ip'])
        if bounds:
            start,end=bounds
            timestamps=[group['updated'],ban['created'] if ban else 0]
            matched=any(start<=t<end for t in timestamps if t) or store.db.execute('SELECT 1 FROM events WHERE ip=? AND epoch>=? AND epoch<? LIMIT 1',(group['ip'],start,end)).fetchone()
            if not matched:continue
        # Database records are not native layer verification. Keep that distinction.
        native=[r for r in group['layers'] if r['source'] not in ('nitro','modsecurity')]
        recorded=bool(ban and ban['active'] and (not ban['expires'] or ban['expires']>time.time()))
        group['nitro_applied_record']=bool(recorded and ban['applied'])
        group['state']='Active layer rule' if native else 'Nitro applied record' if group['nitro_applied_record'] else 'Dry run / pending' if recorded else 'Historical WAF evidence' if any(r['source']=='modsecurity' for r in group['layers']) else 'Historical block / ban · current rule not found' if group['history'] else 'No current direct rule found'
        group['active']=bool(native or group['nitro_applied_record'])
        group['reason']=group['manual_reason'] or (ban['reason'] if ban else '') or 'The layer rule does not identify an attack. Open evidence to inspect associated logs.'
        group['sources']=sorted({r['source'] for r in group['layers']} | set((group['history'] or {}).get('sources',{})))
        group['shared']='/' in group['ip']
        items.append(group)
    items.sort(key=lambda g:(not g['active'],-max(g['updated'],(g['history'] or {}).get('last',0)),g['ip']))
    total=len(items);pages=max(1,math.ceil(total/PAGE_SIZE));number=min(number,pages)
    rows=items[(number-1)*PAGE_SIZE:number*PAGE_SIZE]
    for group in rows:
        event=store.db.execute("SELECT id,attack,attack_code,severity,epoch,source FROM events WHERE ip=? AND attack_code NOT IN ('WEB-OTHER','WEB-ERROR','AUTH-SSH-OK') ORDER BY epoch DESC,id DESC LIMIT 1",(group['ip'],)).fetchone()
        if group['history']:
            event=store.db.execute('SELECT id,attack,attack_code,severity,epoch,source FROM events WHERE ip=? AND '+history_where+' ORDER BY epoch DESC,id DESC LIMIT 1',[group['ip'],*history_args]).fetchone()
        group['latest_evidence']=dict(event) if event else None
    return {'history_summary':{'logs':sum(history_sources.values()),'unique_ips':len(history),'sources':history_sources,'unassigned_logs':unassigned,'period':period,'start':bounds[0] if bounds else None,'end':bounds[1] if bounds else None},'rows':rows,'pagination':{'page':number,'pages':pages,'total':total,'page_size':PAGE_SIZE,'has_previous':number>1,'has_next':number<pages},
            'pending':snap.get('pending',False),'refreshing':snap.get('refreshing',False),'stale':snap.get('stale',False),'collected_at':snap.get('collected_at'),
            'errors':snap.get('data',{}).get('errors',[])+([snap['error']] if snap.get('error') else []),
            'note':'50 IPs or shared ranges per page. Current direct rules, Nitro records and historical WAF evidence are labeled separately. Default policies, country/feed membership and indirect rules can still block an IP. Same-IP logs are context, not a confirmed root cause.'}


def detail(store, value, query=None):
    ip=str(ipaddress.ip_address(value))
    inventory=sourceblocks.inventory(store,ip,limit=None)
    query=query or {};period=query.get('period','all');args=[ip]
    where="ip=? AND enforcement IN ('block','ban')"
    if period not in ('all','recent'):
        start,end=calendar_bounds(period,str(query.get('date','')))
        where+=' AND epoch>=? AND epoch<?';args.extend([start,end])
    elif period=='recent':
        try:hours=max(1,min(720,int(query.get('hours',24))))
        except (ValueError,TypeError):raise ValueError('Choose a valid time range.')
        where+=' AND epoch>=? AND epoch<?';args.extend([time.time()-hours*3600,time.time()])
    block_events=[]
    for row in store.db.execute('SELECT * FROM events WHERE '+where+' ORDER BY epoch DESC,id DESC LIMIT 20',args):
        event=dict(row);event['raw']=str(event.get('raw') or '')[:16000];event['explanation']=evidence.describe(event);block_events.append(event)
    rows=[]
    for row in store.db.execute('SELECT * FROM events WHERE ip=? ORDER BY epoch DESC,id DESC LIMIT 20',(ip,)):
        event=dict(row);event['raw']=str(event.get('raw') or '')[:16000]
        event['explanation']=evidence.describe(event);rows.append(event)
    ban=store.db.execute('SELECT reason,source,created,expires,active,applied FROM bans WHERE ip=?',(ip,)).fetchone()
    from .trust_policy import contains
    return {'trusted':contains(store,ip),'block_events':block_events,'ip':ip,'layers':inventory['rows'],'errors':inventory['errors'],'note':inventory['note'],
            'events':rows,'ban':dict(ban) if ban else None,
            'evidence_note':'These are the latest 20 stored records for this IP. They may be unrelated to the current rule. A rule without request evidence cannot establish the attack method or payload.'}


def action(store, data, actor):
    ip=str(ipaddress.ip_address(str(data.get('ip','')).strip()))
    name=data.get('action')
    with _ACTION_LOCK:
        table(store)
        if name=='block':
            reason=str(data.get('reason') or '').strip()[:500]
            if not reason:raise ValueError('Enter a reason for this manual block.')
            guards=[g for g in firewall.guard_reasons(store,ip) if not g.startswith('manual unblock hold')]
            if guards:return {'ok':False,'error':'Protected address: '+', '.join(guards)}
            from . import banpolicy
            minutes=banpolicy.minutes(store,data.get('minutes'))
            result=firewall.block(store,ip,reason,minutes,source='custom',actor=actor)
            if result.get('ok'):
                store.db.execute('INSERT OR REPLACE INTO custom_ips(ip,reason,updated) VALUES(?,?,?)',(ip,reason,time.time()));store.db.commit()
                if result.get('applied'):store.set_setting('response_hold:'+ip,'0')
        elif name=='unblock':
            # Reinspect current rule ownership on each mutation, never trust the cache.
            row_id=str(data.get('id',''))
            current=sourceblocks.inventory(store,ip,limit=None)
            row=next((r for r in current['rows'] if r['id']==row_id),None)
            if not row:return {'ok':False,'error':'This rule changed or no longer exists. Refresh its details.'}
            if row.get('action')=='waf-exception':
                return {'ok':False,'error':'A historical ModSecurity denial is not an active IP ban. Use Control to review WAF rules; this toggle does not bypass web inspection.'}
            result=sourceblocks.unblock(store,ip,row_id,actor)
            if result.get('ok') and not result.get('dry_run'):
                store.db.execute('INSERT OR IGNORE INTO custom_ips(ip,reason,updated) VALUES(?,?,?)',(ip,'Previously inspected or unblocked in Custom',time.time()));store.db.commit()
        else:raise ValueError('Unknown Custom IP action.')
        invalidate(store.path)
        return result


def _global_ips(rows):
    ips=[]
    for row in rows:
        try:address=ipaddress.ip_address(row['ip'])
        except (ValueError,TypeError):continue
        if address.is_global and str(address) not in ips:ips.append(str(address))
    return ips


def enforcement_summary(store, snap=None, hours=24):
    """Current observed direct blocks plus recent NitroWAF request blocks."""
    snap=snapshot(store.path) if snap is None else snap
    data=snap.get('data',{})
    host_layers=('fail2ban','ufw','iptables','firewalld')
    layers={name:set() for name in (*host_layers,'nitro')}
    ranges=set()
    for row in data.get('rows',[]):
        if row['source'] not in host_layers:continue
        try:net=ipaddress.ip_network(row['ip'],strict=False)
        except ValueError:continue
        if net.prefixlen!=net.max_prefixlen:
            ranges.add(str(net));continue
        layers[row['source']].add(str(net.network_address))
    native=set().union(*(layers[k] for k in host_layers))
    now=time.time()
    for row in store.db.execute('SELECT ip FROM bans WHERE active=1 AND applied=1 AND (expires IS NULL OR expires>?)',(now,)):
        if row['ip'] in native:layers['nitro'].add(row['ip'])
    recorded=store.db.execute('SELECT COUNT(*) FROM bans WHERE active=1 AND applied=1 AND (expires IS NULL OR expires>?)',(now,)).fetchone()[0]
    try:window=max(1,min(720,int(hours)))
    except (TypeError,ValueError):window=24
    since=now-window*3600
    waf_ips=_global_ips(store.db.execute("SELECT DISTINCT ip FROM events WHERE source='modsecurity' AND enforcement IN ('block','deny') AND epoch>=? AND ip IS NOT NULL ORDER BY ip LIMIT 500",(since,)))
    try:
        waf_bans=_global_ips(store.db.execute("SELECT DISTINCT j.ip FROM jail_bans j JOIN bans b ON b.ip=j.ip WHERE j.jail='nitro-waf' AND j.applied=1 AND j.expires>? AND b.active=1 AND b.applied=1 AND (b.expires IS NULL OR b.expires>?) ORDER BY j.ip LIMIT 500",(now,now)))
    except Exception:
        waf_bans=[]
    layers['nitrowaf']=set(waf_ips)|set(waf_bans)
    return {'total':len(native),'layers':{k:len(v) for k,v in layers.items()},'shared_ranges':len(ranges),
            'nitro_unverified':recorded-len(layers['nitro']),'backend':data.get('backend','Collecting'),
            'dry_run':data.get('dry_run'),'pending':snap.get('pending',False),'refreshing':snap.get('refreshing',False),
            'stale':snap.get('stale',False),'at':snap.get('collected_at'),'errors':data.get('errors',[])+([snap['error']] if snap.get('error') else []),
            'nitrowaf':{'window_hours':window,'request_ips':waf_ips[:50],'request_total':len(waf_ips),
                        'ban_ips':waf_bans[:50],'ban_total':len(waf_bans)},
            'note':'Current direct host-IP rules, deduplicated across host layers. Layer totals overlap. Nitro counts applied records with a matching observed native rule. NitroWAF counts recent request-level block/deny IPs and active NitroWAF firewall bans separately; a WAF request block is not always a host firewall ban. Bans use the selected firewall (ufw/iptables/firewalld) with the default lease of 90 days (about 3 months). Shared ranges, feed/country sets and default policies are separate; this is not a count of blocked visitors or historical events.'}
