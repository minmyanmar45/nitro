"""Small, shared dashboard snapshots; HTTP requests never run host commands.

Each period has at most one collector. The UI receives explicit freshness and
keeps the last successful snapshot during collection failures.
"""
import copy
import threading
import time
from pathlib import Path
from .store import Store
from . import monitor

TTL = 3
_LOCK = threading.Lock()
_CACHE = {}
_RUNNING = set()
MAX_ENTRIES = 16


def collect(path, hours):
    now = time.time()
    since = now - hours * 3600
    with Store(Path(path)) as store:
        store.db.execute('BEGIN')
        maximum = store.db.execute('SELECT COALESCE(MAX(id),0) FROM events').fetchone()[0]
        groups = store.db.execute('''SELECT attack_code, attack, severity, source,
            enforcement, COUNT(*) n FROM events WHERE epoch>=? AND epoch<?
            GROUP BY attack_code,attack,severity,source,enforcement''', (since, now)).fetchall()
        severity, attacks, layers = {}, {}, {}
        total = blocked = 0
        names = {'nitroban': 'NitroBan', 'fail2ban': 'Legacy jail logs', 'modsecurity': 'NitroWAF',
                 'suricata': 'Nitro IPS', 'cloudflare': 'Cloudflare', 'nitro': 'Nitro response',
                 'ufw': 'Host firewall', 'iptables': 'Host firewall', 'firewalld': 'Host firewall'}
        for row in groups:
            n = row['n']; total += n
            severity[row['severity']] = severity.get(row['severity'], 0) + n
            item = attacks.setdefault(row['attack_code'], dict(attack_code=row['attack_code'],
                attack=row['attack'], severity=row['severity'], n=0))
            item['n'] += n
            denied = row['enforcement'] in ('block', 'ban')
            blocked += n if denied else 0
            name = names.get(row['source'], 'Nitro sensors')
            layer = layers.setdefault(name, dict(name=name, events=0, blocked=0))
            layer['events'] += n; layer['blocked'] += n if denied else 0
        unique = store.db.execute("SELECT COUNT(DISTINCT ip) FROM events WHERE epoch>=? AND epoch<? AND ip<>''", (since, now)).fetchone()[0]
        countries = [dict(r) for r in store.db.execute('''SELECT cc,country,COUNT(*) n FROM events
            WHERE epoch>=? AND epoch<? GROUP BY cc,country ORDER BY n DESC LIMIT 8''', (since, now))]
        chart = monitor.chart(store, since, now, maximum)
        recent = [dict(r) for r in store.db.execute('''SELECT id,epoch,ip,cc,attack,severity,source,
            enforcement FROM events WHERE epoch>=? AND epoch<? AND severity IN ('high','critical')
            ORDER BY epoch DESC,id DESC LIMIT 8''', (since, now))]
        store.db.commit()
        from .customips import enforcement_summary
        current = enforcement_summary(store, hours=hours)
        health = {key: store.setting(key, '') for key in (
            'monitor_last_ingest', 'response_worker_at', 'response_worker_error',
            'network_sensor_heartbeat', 'jail_worker_at', 'jail_worker_error')}
        return {'hours': hours, 'summary': {'total': total, 'unique_ips': unique,
            'by_severity': severity, 'by_attack': sorted(attacks.values(), key=lambda r: -r['n']),
            'by_country': countries, 'blocked_logs': blocked}, 'chart': chart,
            'layers': sorted(layers.values(), key=lambda r: -r['events']),
            'recent': recent, 'current_enforcement': current, 'health': health,
            'at': now, 'poll_seconds': TTL, 'event_max': maximum}


def read(path, hours=24):
    hours = max(1, min(720, int(hours)))
    key = (str(Path(path).resolve()), hours)
    now = time.monotonic()
    with _LOCK:
        entry = _CACHE.get(key, {})
        if now >= entry.get('expires', 0) and key not in _RUNNING:
            # Bound memory and the number of collectors, including unusual periods.
            if len(_CACHE) >= MAX_ENTRIES and key not in _CACHE:
                idle = next((k for k in _CACHE if k not in _RUNNING), None)
                if idle is not None: _CACHE.pop(idle)
            if len(_RUNNING) < 4:
                _RUNNING.add(key)
                def refresh():
                    try:
                        data = collect(*key)
                        with _LOCK:
                            _CACHE[key] = {'data': data, 'expires': time.monotonic()+TTL}
                    except Exception as exc:
                        with _LOCK:
                            old = _CACHE.setdefault(key, {})
                            old.update(expires=time.monotonic()+TTL, error=type(exc).__name__)
                    finally:
                        with _LOCK: _RUNNING.discard(key)
                threading.Thread(target=refresh, name='nitro-dashboard', daemon=True).start()
        result = copy.deepcopy(entry.get('data', {}))
        at = result.get('at')
        result['snapshot'] = {'pending': not bool(at), 'refreshing': key in _RUNNING,
            'at': at, 'age_seconds': max(0, time.time()-at) if at else None,
            'stale': bool(at and time.time()-at > 15), 'error': entry.get('error', '')}
        return result
