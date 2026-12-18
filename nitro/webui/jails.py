"""Native, timed jails backed by verified Nitro firewall leases.

The response worker consumes fresh normalized events, never raw shell commands.
Automatic response obeys agent mode, dry-run, operator holds and IP guards.
"""
from __future__ import annotations
import ipaddress
import time
from typing import Any, Dict, Optional
from . import firewall, banpolicy
from .store import Store
from ..nitrocrs import RULES as CRS_RULES
CRS_REFS={f'suricata:{r[0]+offset}' for r in CRS_RULES for offset in (0,100)}

DEFAULT_JAILS = {
    'nitro-ssh': {'maxretry': 5, 'findtime': 600, 'ports': 'ssh'},
    'nitro-web': {'maxretry': 1, 'findtime': 600, 'ports': 'http,https'},
    'nitro-brute': {'maxretry': 8, 'findtime': 600, 'ports': 'http,https'},
    'nitro-waf': {'maxretry': 1, 'findtime': 600, 'ports': 'http,https'},
    'nitro-crs': {'maxretry': 1, 'findtime': 600, 'ports': 'http,https'},
    'nitro-flood': {'maxretry': 1, 'findtime': 60, 'ports': 'http,https'},
    'nitro-scan': {'maxretry': 1, 'findtime': 60, 'ports': 'http,https'},
}

def _ensure_tables(store):
    if getattr(store, '_native_jails_ready', False):
        return
    store.db.executescript('''
    CREATE TABLE IF NOT EXISTS jail_attempts(id INTEGER PRIMARY KEY AUTOINCREMENT,
        jail TEXT NOT NULL, ip TEXT NOT NULL, ts REAL NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_jail_attempts_jail_ip ON jail_attempts(jail,ip);
    CREATE INDEX IF NOT EXISTS idx_jail_attempts_ts ON jail_attempts(ts);
    CREATE TABLE IF NOT EXISTS jail_bans(ip TEXT PRIMARY KEY,jail TEXT NOT NULL,
        created REAL,expires REAL,times_banned INTEGER DEFAULT 1,applied INTEGER DEFAULT 0);
    ''')
    if 'applied' not in {r['name'] for r in store.db.execute('PRAGMA table_info(jail_bans)')}:
        # Old rows were never verified, and must not be displayed as real blocks.
        store.db.execute('ALTER TABLE jail_bans ADD COLUMN applied INTEGER DEFAULT 0')
    if 'event_id' not in {r['name'] for r in store.db.execute('PRAGMA table_info(jail_attempts)')}:
        store.db.execute('ALTER TABLE jail_attempts ADD COLUMN event_id INTEGER')
    store.db.execute('CREATE UNIQUE INDEX IF NOT EXISTS idx_jail_attempt_event ON jail_attempts(event_id)')
    store.db.execute('CREATE TABLE IF NOT EXISTS nitro_behaviour(event_id INTEGER PRIMARY KEY,ip TEXT,ts REAL,path TEXT,status INTEGER)')
    store.db.execute('CREATE INDEX IF NOT EXISTS idx_nitro_behaviour_ip_ts ON nitro_behaviour(ip,ts)')
    store.db.commit()
    store._native_jails_ready = True

def _incremental_bantime(base, times_banned):
    return min(base * (2 ** min(6, max(0, times_banned - 1))), banpolicy.MAX_MINUTES * 60)

def jail_status(store):
    _ensure_tables(store)
    now=time.time();detail={};blocked=[]
    for jail,cfg in DEFAULT_JAILS.items():
        rows=store.db.execute('''SELECT j.ip FROM jail_bans j JOIN bans b ON b.ip=j.ip
            WHERE j.jail=? AND j.applied=1 AND j.expires>? AND b.active=1
            AND b.applied=1 AND b.source='nitro-jail' AND b.expires>?''',(jail,now,now)).fetchall()
        ips=[r['ip'] for r in rows]
        failed=store.db.execute('SELECT COUNT(*) FROM jail_attempts WHERE jail=? AND ts>=?',(jail,now-cfg['findtime'])).fetchone()[0]
        detail[jail]={'currently_banned':len(ips),'currently_failed':failed,'banned_ips':ips,'raw':f'native jail {jail}'}
        blocked.extend({'source':'nitro-jail','jail':jail,'ip':ip,'reason':f'Native jail {jail}: verified firewall lease'} for ip in ips)
    return {'installed':True,'active':True,'jails':sorted(DEFAULT_JAILS),'detail':detail,'blocked':blocked,
            'raw':'Nitro native jail engine','mode':store.setting('agent_mode','auto'),
            'worker_at':store.setting('jail_worker_at',''),'worker_error':store.setting('jail_worker_error','')}

def jail_action(store, action, jail='', ip='', actor='system'):
    action=str(action or '').lower().strip();jail=str(jail or 'nitro-web').strip()
    jail={'sshd':'nitro-ssh','ssh':'nitro-ssh'}.get(jail,jail)
    if action not in ('restart','reload','banip','unbanip') or jail not in DEFAULT_JAILS:
        return {'ok':False,'error':'Unknown native jail or action.'}
    _ensure_tables(store);dry=firewall.is_dry_run(store)
    if action in ('restart','reload'):
        return {**sync_jail_policy(store),'dry_run':dry,'action':action,'jail':jail,'commands':[],'results':[]}
    try:ip=str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:return {'ok':False,'error':'This is not a valid IP address.'}
    base={'action':action,'jail':jail,'ip':ip,'dry_run':dry,'results':[]}
    if dry:
        # Preview must not remove records, shorten a lease or alter real rules.
        return {**base,'ok':True,'applied':False,'verified':False,'removed':False,'commands':[], 'status':jail_status(store)}
    row=store.db.execute('SELECT * FROM jail_bans WHERE ip=?',(ip,)).fetchone()
    current=store.db.execute('SELECT * FROM bans WHERE ip=? AND active=1',(ip,)).fetchone()
    if action=='unbanip':
        if not row or row['jail']!=jail:
            return {**base,'ok':False,'error':'This jail does not own a lease for that IP.'}
        if current and current['source']!='nitro-jail':
            return {**base,'ok':False,'error':'A different policy owns this IP. Remove it from Custom IP control.'}
        result=firewall.unblock(store,ip,actor)
        if result.get('ok') and not result.get('dry_run'):
            store.db.execute('UPDATE jail_bans SET applied=0, expires=? WHERE ip=?',(time.time(),ip));store.db.commit()
            store.db.execute('DELETE FROM jail_attempts WHERE ip=?',(ip,));store.db.commit()
        return {**base,**result,'status':jail_status(store)}
    guards=firewall.guard_reasons(store,ip)
    if guards:return {**base,'ok':False,'applied':False,'verified':False,'error':'Protected IP: '+', '.join(guards)}
    if current and current['source']!='nitro-jail' and store.applied_ban(ip):
        return {**base,'ok':True,'applied':True,'verified':False,'unchanged':True,'error':'Existing block belongs to another policy; no jail ownership claimed.'}
    times=(int(row['times_banned']) if row else 0)+1
    seconds=_incremental_bantime(banpolicy.minutes(store)*60,times)
    reason=('NitroWAF: high or critical attack source' if jail in ('nitro-waf','nitro-web','nitro-crs') else f'Native jail {jail}: repeated failures')
    result=firewall.block(store,ip,reason,seconds//60,'nitro-jail',actor)
    applied=bool(result.get('ok') and result.get('applied') and not result.get('dry_run'))
    if applied:
        now=time.time()
        store.db.execute('''INSERT INTO jail_bans(ip,jail,created,expires,times_banned,applied)
            VALUES(?,?,?,?,?,1) ON CONFLICT(ip) DO UPDATE SET jail=excluded.jail,
            created=excluded.created,expires=excluded.expires,times_banned=excluded.times_banned,applied=1''',
            (ip,jail,now,now+seconds,times));store.db.commit()
        store.db.execute('DELETE FROM jail_attempts WHERE ip=?',(ip,));store.db.commit()
    store.audit(actor,'jail.banip',f'{jail} {ip} applied={applied} seconds={seconds}')
    if applied:
        label='NitroWAF: nitro-waf' if jail=='nitro-waf' else 'NitroBan: '+jail
        store.add_event({'epoch':time.time(),'ts':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'ip':ip,'source':'nitroban','attack':label,'attack_code':'NITRO-BAN','severity':'high','enforcement':'ban','rule_ref':jail,'raw':f'NitroBan verified {jail} {ip} lease_seconds={seconds} at={time.time_ns()}'})
        store.commit()
    return {**base,**result,'applied':applied,'verified':applied,'status':jail_status(store)}

def jail_blocked(store: Optional[Store]=None):
    if store is None:
        with Store() as s:return jail_status(s)['blocked']
    return jail_status(store)['blocked']

def jail_unban(store,jail,ip,actor='system'):
    return jail_action(store,'unbanip',jail,ip,actor)

def record_failure(store,jail,ip,epoch=None,event_id=None):
    _ensure_tables(store)
    if jail not in DEFAULT_JAILS:return None
    try:ip=str(ipaddress.ip_address(ip))
    except ValueError:return None
    if firewall.guard_reasons(store,ip):return None
    cfg=DEFAULT_JAILS[jail];now=time.time();ts=now if epoch is None else float(epoch)
    if not now-cfg['findtime']<=ts<=now+5:return None
    if store.applied_ban(ip):return None
    inserted=store.db.execute('INSERT OR IGNORE INTO jail_attempts(jail,ip,ts,event_id) VALUES(?,?,?,?)',(jail,ip,ts,event_id));store.db.commit()
    if not inserted.rowcount:return None
    count=store.db.execute('SELECT COUNT(*) FROM jail_attempts WHERE jail=? AND ip=? AND ts>=?',(jail,ip,now-cfg['findtime'])).fetchone()[0]
    if count<cfg['maxretry']:return None
    # Detection stays available in observe mode; only explicit auto mode enforces.
    if store.setting('agent_mode','auto')!='auto':return {'ok':True,'detected':True,'applied':False,'mode':store.setting('agent_mode','auto')}
    from . import coordination
    if coordination.pause_until(store)>now:return {'ok':True,'paused':True,'applied':False}
    return jail_action(store,'banip',jail,ip,'native-jail')

def initialize(store):
    _ensure_tables(store)
    if not store.setting('jail_event_cursor',''):
        store.set_setting('jail_event_cursor',str(store.db.execute('SELECT COALESCE(MAX(id),0) FROM events').fetchone()[0]))

def cycle(store):
    """Bounded durable event cursor; restart does not replay old attacks."""
    initialize(store)
    now=time.time()
    rows=store.db.execute('SELECT id,epoch,ip,source,attack_code,severity,status,enforcement,path,rule_ref FROM events WHERE id>? ORDER BY id LIMIT 500',
        (int(store.setting('jail_event_cursor','0')),)).fetchall()
    started = time.monotonic()
    processed = 0
    for row in rows:
        # Yield between bounded batches so scoring and other workers get CPU.
        if processed and time.monotonic() - started > 2:
            break
        source=row['source'] or '';code=row['attack_code'] or ''
        if source not in ('demo','cloudflare','fail2ban','ufw','iptables','firewalld'):
            jail=None
            if source in ('auth','sshd') and code in ('AUTH-SSH-FAIL','AUTH-SSH-INVALID'):jail='nitro-ssh'
            elif source in ('nginx','apache'):
                if row['status']==401:jail='nitro-brute'
                elif code.startswith('NITRO-') and row['severity'] in ('high','critical'):jail='nitro-crs'
                elif code.startswith('WEB-') and row['severity'] in ('high','critical'):jail='nitro-web'
            elif source=='modsecurity' and row['enforcement'] in ('block','deny'):jail='nitro-waf'
            elif source=='suricata' and str(row['rule_ref'] or '') in CRS_REFS:
                # An observed pattern is weaker evidence than an inline denial.
                jail='nitro-waf' if row['enforcement']=='block' else 'nitro-crs'
            if jail=='nitro-waf' and (not row['epoch'] or now-row['epoch']>86400):jail=None
            if jail and store.setting('agent_mode','auto')!='off':
                attempt_ts=row['epoch']
                # A delayed WAF audit line is still new evidence (cursor-based),
                # so give the attempt its ingestion time instead of the old log time.
                if jail=='nitro-waf' and (not attempt_ts or now-attempt_ts>600):attempt_ts=now
                record_failure(store,jail,row['ip'],attempt_ts,row['id'])
        if source in ('nginx','apache') and store.setting('agent_mode','auto')!='off':
            behaviour(store,row)
        store.set_setting('jail_event_cursor',str(row['id']))
        processed += 1
    store.db.execute('DELETE FROM jail_attempts WHERE ts<?',(time.time()-600,))
    store.db.execute('DELETE FROM nitro_behaviour WHERE ts<?',(time.time()-60,));store.db.commit()
    # The shared reconciler owns timed kernel-rule removal. Expired rows remain
    # as escalation history, but status excludes both expired and unapplied bans.
    store.set_setting('jail_worker_at',str(time.time()));store.set_setting('jail_worker_error','')
    return {'events':processed, 'more':processed<len(rows) or len(rows)==500}

def sync_jail_policy(store):
    try:mins=banpolicy.minutes(store)
    except ValueError as exc:return {'ok':False,'error':str(exc)}
    if not firewall.is_dry_run(store):
        store.set_setting('jail_sync_at',str(time.time()));store.set_setting('jail_sync_error','')
    return {'ok':True,'minutes':mins,'jails':sorted(DEFAULT_JAILS)}


def behaviour(store,row):
    """Source-level request burst and distinct 404 probe detection, bounded 60s.
    No claim to mitigate distributed bandwidth saturation or encrypted payloads.
    """
    now=time.time()
    if not row['epoch'] or not now-60<=row['epoch']<=now+5:return
    ip=row['ip']
    import re
    if re.search(r'\.(?:css|js|png|jpg|jpeg|gif|svg|ico|woff2?|ttf)(?:[?]|$)',str(row['path'] or ''),re.I):return
    if firewall.guard_reasons(store,ip) or store.applied_ban(ip):return
    store.db.execute('INSERT OR IGNORE INTO nitro_behaviour VALUES(?,?,?,?,?)',
        (row['id'],ip,row['epoch'],str(row['path'] or '').split('?')[0][:300],row['status']));store.commit()
    flood=store.db.execute('SELECT COUNT(*) FROM nitro_behaviour WHERE ip=? AND ts>=?',(ip,now-10)).fetchone()[0]
    scans=store.db.execute('SELECT COUNT(DISTINCT path) FROM nitro_behaviour WHERE ip=? AND ts>=? AND status=404',(ip,now-60)).fetchone()[0]
    try:limit=max(100,min(10000,int(store.setting('nitroban_flood_limit','300'))))
    except ValueError:limit=300
    if flood>=limit:return record_failure(store,'nitro-flood',ip,row['epoch'])
    if scans>=30:return record_failure(store,'nitro-scan',ip,row['epoch'])
