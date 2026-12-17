"""One administrator-adjustable lease duration: 90 days by default."""
import hashlib,json,os,subprocess,time
from pathlib import Path
DEFAULT_MINUTES=90*24*60
MAX_MINUTES=3650*24*60
POLICY_PATH=Path('/etc/fail2ban/jail.d/zzzzzz-nitro-duration.local')
RETENTION_PATH=Path('/etc/fail2ban/fail2ban.d/zzzzzz-nitro-duration.local')

def minutes(store,override=None):
    value=store.setting('ban_minutes',str(DEFAULT_MINUTES)) if override is None else override
    try:value=int(value)
    except (ValueError,TypeError):raise ValueError('Block duration must be an integer number of minutes.')
    if not 1<=value<=MAX_MINUTES:raise ValueError('Block duration must be 1 minute–3650 days.')
    return value

def status(store):
    return {'minutes':minutes(store),'days':minutes(store)/1440,'default_days':90,'max_days':3650,
            'backend':store.setting('firewall_backend','auto'),'fail2ban_sync_error':store.setting('bantime_sync_error',''),
            'fail2ban_sync_at':store.setting('bantime_sync_at',''),
            'jail_sync_at':store.setting('jail_sync_at',''),
            'jail_sync_error':store.setting('jail_sync_error',''),
            'note':'Applies to new timed IP bans from NitroBan, NitroWAF and manual blocks. The default is 90 days (about 3 months), applied through the selected ufw/iptables/firewalld backend. Feed/country policies remain until removed.'}

def sync_fail2ban(store):
    """Native Nitro jail policy sync (replaces external fail2ban)."""
    from . import jails
    dry = store.get_bool("dry_run", False)
    if dry:
        store.set_setting('bantime_sync_error', '')
        return {'ok': True, 'dry_run': True}
    result = jails.sync_jail_policy(store)
    if result.get('ok'):
        store.set_setting('bantime_sync_error', '')
    else:
        store.set_setting('bantime_sync_error', result.get('error', ''))
    return result
