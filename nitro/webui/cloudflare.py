"""Zone-scoped Cloudflare integration. Tokens never leave server-side storage.
Controls Nitro's owned WAF rule and explicit HTTP/3 zone setting; other rules are preserved.
"""
from __future__ import annotations
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict
from .store import Store

API = 'https://api.cloudflare.com/client/v4'
PHASE = 'http_request_firewall_custom'
REF = 'nitro_managed_blocklist'
_LOCK = threading.RLock()


class CloudflareError(Exception):
    pass


def token_path(store: Store) -> Path:
    return store.path.with_name('cloudflare-token')


def token(store: Store) -> str:
    try:
        return token_path(store).read_text().strip()
    except OSError:
        return ''


def request(store: Store, path: str, method: str = 'GET', body=None, credential=None):
    secret = token(store) if credential is None else credential
    if not secret:
        raise CloudflareError('Add a Cloudflare API token first.')
    headers = {'Authorization':'Bearer '+secret, 'Accept':'application/json', 'User-Agent':'Nitro/0.3.10'}
    payload = None
    if body is not None:
        payload = json.dumps(body).encode()
        headers['Content-Type'] = 'application/json'
    req = urllib.request.Request(API+path, data=payload, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req,timeout=20) as response:
            data = json.loads(response.read(4_000_000))
    except urllib.error.HTTPError as exc:
        status = exc.code
        exc.close()
        # Never echo provider request/response bodies: they may contain secrets.
        raise CloudflareError('Cloudflare HTTP %s. Check token permissions, zone, plan limits or retry later.' % status) from None
    except (OSError, ValueError):
        raise CloudflareError('Cloudflare connection failed. Check network access and retry.') from None
    if not isinstance(data,dict) or data.get('success') is False or data.get('errors'):
        raise CloudflareError('Cloudflare rejected the request. Check permissions and dataset availability.')
    return data


def zone_id(store: Store) -> str:
    value = store.setting('cf_zone_id','')
    if not re.fullmatch(r'[a-fA-F0-9]{32}',value):
        raise CloudflareError('A valid 32-character Zone ID is required.')
    return value


def settings(store: Store) -> Dict[str,Any]:
    return {'enabled':store.get_bool('cf_enabled',False), 'zone_id':store.setting('cf_zone_id',''),
            'zone_name':store.setting('cf_zone_name',''), 'token_saved':bool(token(store)),
            'control_enabled':store.get_bool('cf_control_enabled',False),
            'auto_edge':store.get_bool('cf_auto_edge',False),
            'last_sync':store.setting('cf_last_sync',''), 'last_error':store.setting('cf_last_error',''),
            'dry_run':store.get_bool('dry_run',False), 'sync_seconds':60,
            'realip_installed':Path('/etc/nginx/conf.d/nitro-cloudflare-realip.conf').is_file()}



def http3_status(store: Store) -> Dict[str, Any]:
    if not store.get_bool('cf_enabled', False) or not token(store):
        return {'ok': True, 'connected': False, 'value': None, 'editable': False,
                'zone_name': store.setting('cf_zone_name', ''), 'checked_at': None}
    with _LOCK:
        result = request(store, '/zones/' + zone_id(store) + '/settings/http3').get('result')
        if not isinstance(result, dict) or result.get('id') != 'http3' or result.get('value') not in ('on', 'off'):
            raise CloudflareError('No valid HTTP/3 state was returned by Cloudflare. Refresh before making changes.')
        return {'ok': True, 'connected': True, 'value': result['value'],
                'editable': result.get('editable') is True,
                'control_enabled': store.get_bool('cf_control_enabled', False),
                'dry_run': store.get_bool('dry_run', True),
                'zone_name': store.setting('cf_zone_name', ''), 'checked_at': time.time()}


def change_http3(store: Store, value, actor: str) -> Dict[str, Any]:
    if value not in ('on', 'off'): raise CloudflareError('HTTP/3 must be on or off.')
    with _LOCK:
        current = http3_status(store)
        if not current['connected']: raise CloudflareError('Connect your Cloudflare zone first.')
        if not current['control_enabled']: raise CloudflareError('Enable edge control in Cloudflare connection settings first.')
        if current['value'] == value:
            return {**current, 'applied': False, 'note': 'Cloudflare HTTP/3 is already ' + value + '.'}
        if not current['editable']: raise CloudflareError('HTTP/3 is read-only for this zone. Check Zone Settings Read/Edit permissions and plan availability.')
        if store.get_bool('dry_run', True):
            store.audit(actor, 'http3.cloudflare.preview', 'target=' + value)
            return {**current, 'applied': False, 'requested_value': value,
                    'note': 'Dry run: Cloudflare HTTP/3 was not changed.'}
        store.audit(actor, 'http3.cloudflare.request', 'target=' + value)
        try:
            request(store, '/zones/' + zone_id(store) + '/settings/http3', 'PATCH', {'value': value})
            verified = http3_status(store)
        except CloudflareError:
            raise CloudflareError('HTTP/3 update was not verified. Refresh before retrying. Check Zone Settings Read/Edit permissions and network access.') from None
        if verified['value'] != value: raise CloudflareError('Cloudflare has not confirmed the requested HTTP/3 state. Refresh before retrying.')
        store.audit(actor, 'http3.cloudflare.verified', 'value=' + value)
        return {**verified, 'applied': True, 'note': 'Cloudflare HTTP/3 is ' + value + '; confirmed by reading the provider setting again.'}

def connect(store: Store, data: Dict[str,Any], actor: str) -> Dict[str,Any]:
    with _LOCK:
        zone = str(data.get('zone_id','')).strip()
        secret = str(data.get('api_token','')).strip() or token(store)
        if not re.fullmatch(r'[a-fA-F0-9]{32}',zone):
            raise CloudflareError('Enter the 32-character Zone ID from your Cloudflare zone overview.')
        if not secret or len(secret)>512 or any(c.isspace() for c in secret):
            raise CloudflareError('Enter a valid API token. Global API keys are not supported.')
        verified = request(store,'/user/tokens/verify',credential=secret).get('result',{})
        if verified.get('status') != 'active':
            raise CloudflareError('The API token is not active.')
        result = request(store,'/zones/'+zone,credential=secret).get('result',{})
        if result.get('id') != zone:
            raise CloudflareError('This API token cannot read the selected zone.')
        name = str(result.get('name',''))[:253]
        old_zone = store.setting('cf_zone_id','')
        fd,temporary = tempfile.mkstemp(prefix='.cf-',dir=str(store.path.parent))
        try:
            with os.fdopen(fd,'w') as handle: handle.write(secret)
            os.chmod(temporary,0o600)
            os.replace(temporary,token_path(store))
        finally:
            if os.path.exists(temporary): os.unlink(temporary)
        store.set_setting('cf_zone_id',zone)
        store.set_setting('cf_zone_name',name)
        store.set_setting('cf_enabled','1')
        store.set_setting('cf_control_enabled','1' if data.get('control_enabled') is True else '0')
        store.set_setting('cf_auto_edge','1' if data.get('auto_edge') is True and data.get('control_enabled') is True else '0')
        if old_zone != zone:
            store.set_setting('cf_event_cursor','')
        store.set_setting('cf_last_error','')
        store.audit(actor,'cloudflare.connect','zone='+zone)
        return settings(store)


def disconnect(store: Store, actor: str):
    with _LOCK:
        store.set_setting('cf_enabled','0')
        store.set_setting('cf_control_enabled','0')
        store.set_setting('cf_auto_edge','0')
        try: token_path(store).unlink()
        except FileNotFoundError: pass
        store.audit(actor,'cloudflare.disconnect','Existing remote WAF rule remains in place.')
    return settings(store)


def ranges(store: Store):
    try:
        value = json.loads(store.setting('cf_ip_ranges','[]'))
        if not value:
            value = json.loads(Path(__file__).with_name('cloudflare_ranges.json').read_text())
        return [ipaddress.ip_network(item) for item in value]
    except (OSError,ValueError,TypeError):
        return []


def is_proxy_ip(store: Store, ip: str) -> bool:
    try:
        address = ipaddress.ip_address(ip)
        return any(address in network for network in ranges(store) if address.version==network.version)
    except ValueError:
        return False


def refresh_ranges(store: Store):
    try:
        with urllib.request.urlopen(API+'/ips',timeout=15) as response:
            data = json.loads(response.read(100_000))
        result = data['result']
        values = result['ipv4_cidrs']+result['ipv6_cidrs']
        networks = [ipaddress.ip_network(value) for value in values]
        if not 5 <= len(networks) <= 100 or any(n.prefixlen==0 or not n.is_global for n in networks):
            raise ValueError()
    except (OSError,ValueError,KeyError,TypeError):
        raise CloudflareError('Could not validate official Cloudflare IP ranges.') from None
    store.set_setting('cf_ip_ranges',json.dumps([str(n) for n in networks]))
    store.set_setting('cf_ranges_updated',str(time.time()))
    return networks


def ruleset(store: Store):
    zone = zone_id(store)
    try:
        return request(store,'/zones/'+zone+'/rulesets/phases/'+PHASE+'/entrypoint')['result']
    except CloudflareError as exc:
        if 'HTTP 404.' in str(exc): return None
        raise


def owned_ips(rule):
    if rule.get('ref') != REF or rule.get('action')!='block':
        raise CloudflareError('The Nitro WAF rule was externally modified; review it in Cloudflare.')
    match = re.fullmatch(r'\s*ip\.src\s+in\s*\{([^}]*)\}\s*',rule.get('expression',''))
    if not match: raise CloudflareError('Unexpected Nitro WAF expression; refusing to overwrite it.')
    try: return {str(ipaddress.ip_address(v)) for v in match[1].split()}
    except ValueError: raise CloudflareError('Invalid IP in the owned WAF rule.') from None


def list_blocks(store: Store):
    current = ruleset(store)
    rule = next((r for r in (current or {}).get('rules',[]) if r.get('ref')==REF),None)
    return {'ips':sorted(owned_ips(rule)) if rule else [],'rule_id':rule.get('id','') if rule else '',
            'enabled':rule.get('enabled',True) if rule else False}


def expiry_table(store: Store):
    store.db.execute("CREATE TABLE IF NOT EXISTS cloudflare_bans (zone TEXT, ip TEXT, expires REAL, PRIMARY KEY(zone,ip))")
    store.commit()


def remember_expiry(store: Store, ip: str, remove: bool, minutes: int):
    expiry_table(store)
    zone=zone_id(store)
    if remove:
        store.db.execute("DELETE FROM cloudflare_bans WHERE zone=? AND ip=?",(zone,ip))
    else:
        store.db.execute("INSERT INTO cloudflare_bans(zone,ip,expires) VALUES(?,?,?) ON CONFLICT(zone,ip) DO UPDATE SET expires=excluded.expires",(zone,ip,time.time()+minutes*60))
    store.commit()


def change_ip(store: Store, ip: str, remove: bool, actor: str, minutes: int=129600):
    if not isinstance(minutes,int) or not 1<=minutes<=5256000:
        raise CloudflareError("Ban duration must be between 1 and 5256000 minutes.")
    from . import firewall
    try:
        address = ipaddress.ip_address(ip)
        ip = str(address)
    except ValueError: raise CloudflareError('Enter a valid IPv4 or IPv6 address.') from None
    if not remove:
        guards = firewall.guard_reasons(store,ip)
        if not address.is_global: guards.append('not a public unicast IP')
        if guards: raise CloudflareError('Protected IP: '+', '.join(dict.fromkeys(guards)))
    with _LOCK:
        if not store.get_bool('cf_enabled',False): raise CloudflareError('Connect Cloudflare first.')
        if not store.get_bool('cf_control_enabled',False): raise CloudflareError('Enable edge control in connection settings first.')
        zone = zone_id(store)
        current = ruleset(store)
        rule = next((r for r in (current or {}).get('rules',[]) if r.get('ref')==REF),None)
        ips = owned_ips(rule) if rule else set()
        before = set(ips)
        ips.discard(ip) if remove else ips.add(ip)
        if len(ips)>200: raise CloudflareError('Nitro managed rule is limited to 200 IPs. Use Cloudflare lists for larger deployments.')
        dry = store.get_bool('dry_run',False)
        if dry:
            store.audit(actor,'cloudflare.plan',('unblock ' if remove else 'block ')+ip)
            return {'ok':True,'dry_run':True,'applied':False,'ips':sorted(ips),'note':'Dry run: no Cloudflare rule changed.'}
        if before == ips and (not rule or rule.get('enabled',True)):
            remember_expiry(store,ip,remove,minutes)
            return {'ok':True,'dry_run':False,'applied':True,'ips':sorted(ips),'note':'Already in the requested state.'}
        endpoint='/zones/'+zone+'/rulesets/'
        body={'action':'block','expression':'ip.src in {'+' '.join(sorted(ips))+'}',
              'description':'Nitro managed IP blocklist','ref':REF,'enabled':True}
        if rule and not ips:
            request(store,endpoint+current['id']+'/rules/'+rule['id'],'DELETE')
        elif rule:
            request(store,endpoint+current['id']+'/rules/'+rule['id'],'PATCH',body)
        elif current:
            request(store,endpoint+current['id']+'/rules','POST',body)
        else:
            request(store,'/zones/'+zone+'/rulesets','POST',{'name':'Nitro zone security',
                'kind':'zone','phase':PHASE,'rules':[body]})
        remember_expiry(store,ip,remove,minutes)
        store.audit(actor,'cloudflare.unblock' if remove else 'cloudflare.block',ip)
        return {'ok':True,'dry_run':False,'applied':True,'ips':sorted(ips)}


def expire_blocks(store: Store):
    if not store.get_bool('cf_enabled',False) or not store.get_bool('cf_control_enabled',False) or store.get_bool('dry_run',False):
        return 0
    expiry_table(store)
    rows=store.db.execute("SELECT ip FROM cloudflare_bans WHERE zone=? AND expires<=? LIMIT 20",(zone_id(store),time.time())).fetchall()
    done=0
    for row in rows:
        change_ip(store,row['ip'],True,'cloudflare-expiry')
        done+=1
    return done


def sync_events(store: Store, actor: str='cloudflare'):
    from . import events
    if not store.get_bool('cf_enabled',False): return {'added':0,'connected':False}
    zone=zone_id(store)
    now=time.time()
    try: cursor=float(store.setting('cf_event_cursor','0') or 0)
    except ValueError: cursor=0
    # Bounded catch-up with overlap; source hashes deduplicate repeated polls.
    overlap=0 if store.setting('cf_cursor_no_overlap','0')=='1' else 5
    since=max(now-86400,cursor-overlap) if cursor else now-3600
    iso=lambda value:datetime.fromtimestamp(value,timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    query='''query Events($zone: string, $filter: FirewallEventsAdaptiveFilter_InputObject) {
      viewer { zones(filter: {zoneTag: $zone}) {
        firewallEventsAdaptive(limit: 1000, orderBy: [datetime_ASC], filter: $filter) {
          action clientIP clientCountryName clientRequestPath clientRequestQuery datetime source userAgent rayName ruleId
        }
      }} }'''
    data=request(store,'/graphql','POST',{'query':query,'variables':{'zone':zone,
        'filter':{'datetime_geq':iso(since),'datetime_leq':iso(now)}}})
    try: rows=data['data']['viewer']['zones'][0]['firewallEventsAdaptive']
    except (KeyError,IndexError,TypeError): raise CloudflareError('Cloudflare event dataset is unavailable for this token/zone.') from None
    added=0;latest=since
    for row in rows:
        try:
            ip=str(ipaddress.ip_address(row['clientIP']))
            epoch=datetime.fromisoformat(row['datetime'].replace('Z','+00:00')).timestamp()
        except (ValueError,KeyError,TypeError): continue
        path=str(row.get('clientRequestPath') or '')
        query=str(row.get('clientRequestQuery') or '')
        target=path+('?' + query if query else '')
        code,name,severity=events.classify(target,str(row.get('userAgent') or ''),'')
        if code=='WEB-OTHER': code,name='CF-SECURITY-EVENT','Cloudflare security event'
        action=str(row.get('action') or 'unknown')
        # Cloudflare calls bypass/allow events security events too; preserve actions.
        enforcement='block' if action in ('block','drop') else 'challenge' if 'challenge' in action.lower() else 'detect'
        evidence={'ray':row.get('rayName'),'rule':row.get('ruleId'),'action':action,'source':row.get('source'),'datetime':row.get('datetime'),'clientIP':ip,'country':row.get('clientCountryName'),'userAgent':str(row.get('userAgent') or '')[:1000]}
        raw=json.dumps({'zone':zone,'event':row},sort_keys=True)
        event={'epoch':epoch,'ts':row['datetime'],'ip':ip,'source':'cloudflare',
          'path':target[:2000],'target':path[:500],'user_agent':str(row.get('userAgent') or '')[:1000],
          'country':str(row.get('clientCountryName') or ''),'attack_code':code,'attack':name,
          'severity':severity if enforcement=='detect' and action=='log' else 'info',
          'enforcement':enforcement,'rule_ref':str(row.get('ruleId') or ''),
          'raw':json.dumps(evidence,sort_keys=True)+'\n'+target[:2000], 'raw_hash':hashlib.sha256(raw.encode()).hexdigest()}
        if store.add_event(event): added+=1
        latest=max(latest,epoch)
    store.commit()
    warning=''
    if len(rows)<1000:
        latest=now
        store.set_setting('cf_cursor_no_overlap','0')
    elif latest<=since+5:
        # GraphQL exposes sampled, second-granularity events without a page cursor.
        # A dense second must not trap every later sync in the same capped page.
        latest+=1
        store.set_setting('cf_cursor_no_overlap','1')
        warning='Cloudflare sample limit reached in a dense interval. Some events may be missing; use Logpush for high-volume complete logs.'
    store.set_setting('cf_event_cursor',str(latest))
    store.set_setting('cf_last_sync',str(now));store.set_setting('cf_last_error',warning)
    store.audit(actor,'cloudflare.sync','added='+str(added))
    return {'added':added,'fetched':len(rows),'sampled':True,'backlog':len(rows)>=1000}


def install_realip(store: Store, actor: str):
    """Trust only validated official proxy networks, with nginx test/rollback."""
    from . import control
    networks=refresh_ranges(store)
    text='# Nitro: official Cloudflare proxy addresses only\n'+''.join('set_real_ip_from %s;\n'%n for n in networks)
    text+='real_ip_header CF-Connecting-IP;\nreal_ip_recursive on;\n'
    if store.get_bool('dry_run',False):return {'ok':True,'dry_run':True,'snippet':text}
    if os.geteuid()!=0: raise CloudflareError('Nginx configuration requires root privileges.')
    path=Path('/etc/nginx/conf.d/nitro-cloudflare-realip.conf')
    previous=path.read_text() if path.exists() else None
    control._atomic_write(str(path),text)
    tested=control._run(['nginx','-t'])
    reloaded=control._run(['systemctl','reload','nginx']) if tested['returncode']==0 else None
    if tested['returncode']!=0 or not reloaded or reloaded['returncode']!=0:
        if previous is None:path.unlink(missing_ok=True)
        else:control._atomic_write(str(path),previous)
        control._run(['nginx','-t'])
        control._run(['systemctl','reload','nginx'])
        raise CloudflareError('Nginx test/reload failed; the previous config was restored. Check existing real-IP directives.')
    store.audit(actor,'cloudflare.realip','Installed official Cloudflare trusted proxy ranges')
    return {'ok':True,'dry_run':False,'applied':True}
