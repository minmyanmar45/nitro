"""Country attack ranking and explicit unknown-location source blocking."""
import ipaddress
import json
import time
from pathlib import Path
from . import agent, cloudflare, firewall

CATALOG = json.loads((Path(__file__).parent/'countries.json').read_text())
SECURITY = "(COALESCE(enforcement,'')<>'' OR (COALESCE(attack_code,'') NOT IN ('','WEB-OTHER','WEB-ERROR') AND severity IN ('low','medium','high','critical')))"


def overview(store, hours, query=''):
    since=time.time()-hours*3600
    counts={r['cc']:r['n'] for r in store.db.execute(f"SELECT UPPER(TRIM(cc)) cc,COUNT(*) n FROM events WHERE epoch>=? AND {SECURITY} GROUP BY UPPER(TRIM(cc))",(since,))}
    countries=sorted([{**c,'n':counts.get(c['cc'],0)} for c in CATALOG],key=lambda c:(-c['n'],c['country']))
    unknown_sql="COALESCE(UPPER(TRIM(cc)),'') NOT IN ("+','.join('?' for _ in CATALOG)+')'
    base=f'FROM events WHERE epoch>=? AND {SECURITY} AND {unknown_sql}'
    params=[since]+[c['cc'] for c in CATALOG]
    total=dict(store.db.execute('SELECT COUNT(*) n,COUNT(DISTINCT ip) ips '+base,params).fetchone())
    if query:
        query=str(ipaddress.ip_address(query));base+=' AND ip=?';params.append(query)
    rows=[]
    for r in store.db.execute('SELECT ip,COUNT(*) n,MAX(epoch) last '+base+' GROUP BY ip ORDER BY n DESC,ip LIMIT 100',params):
        row=dict(r)
        ban=store.db.execute('SELECT applied FROM bans WHERE ip=? AND active=1 AND (expires IS NULL OR expires>?)',(row['ip'],time.time())).fetchone()
        row['blocked']=bool(ban and ban['applied'])
        row['planned']=bool(ban and not ban['applied'])
        row['protected']=protected(store,row['ip'])
        rows.append(row)
    from . import countrygate
    return {'gate':countrygate.status(store),'countries':countries,'blocked':firewall.country_blocks(store),'hours':hours,
            'unknown':{'n':total['n'],'ips':total['ips'],'rows':rows,'limit':100},
            'count_note':'Attack/security detections in the selected period; ordinary WEB-OTHER/WEB-ERROR traffic excluded. Geolocation is not proof of attacker nationality.'}


def protected(store, ip, caller=''):
    try: address=ipaddress.ip_address(ip)
    except (ValueError,TypeError):return 'Invalid address'
    if not address.is_global:return 'Local/private/reserved address'
    if str(address)==caller:return 'Current admin connection'
    if agent.is_allowlisted(store,str(address)):return 'Administrator allowlist'
    if cloudflare.is_proxy_ip(store,str(address)):return 'Cloudflare proxy network'
    if store.db.execute('SELECT 1 FROM sessions WHERE expires>? AND ip=? LIMIT 1',(time.time(),str(address))).fetchone():return 'Active admin/session address'
    return ''


def block_unknown(store, ips, hours, minutes, actor, caller):
    if not isinstance(ips,list) or not 1<=len(ips)<=100:raise ValueError('Select 1–100 source IPs.')
    ips=list(dict.fromkeys(str(ipaddress.ip_address(ip)) for ip in ips))
    if not 1<=minutes<=5256000:raise ValueError('Duration must be 1–5256000 minutes.')
    results=[]
    for ip in ips:
        reason=protected(store,ip,caller)
        # Re-check current evidence instead of trusting the browser selection.
        evidence = None
        if not reason:
            sql = f"SELECT 1 FROM events WHERE ip=? AND epoch>=? AND {SECURITY} AND COALESCE(UPPER(TRIM(cc)),'') NOT IN (" + ','.join('?' for _ in CATALOG) + ') LIMIT 1'
            evidence=store.db.execute(sql,[ip,time.time()-hours*3600]+[c['cc'] for c in CATALOG]).fetchone()
        if reason or not evidence:
            results.append({'ip':ip,'ok':False,'error':reason or 'No unknown-location attack evidence in this period.'});continue
        result=firewall.block(store,ip,'Unknown-location attack source; explicit admin selection',minutes,source='unknown-location',actor=actor)
        results.append({'ip':ip,**result})
    return {'ok':True,'results':results,'dry_run':firewall.is_dry_run(store)}
