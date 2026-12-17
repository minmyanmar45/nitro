"""Administrator-owned permanent allowlist across host defense layers.

Entries may be exact addresses, CIDR blocks or inclusive start-end ranges.
Rules are stored in the database and applied to NitroBan guards, NitroWAF
bypass/rate controls, UFW/iptables/firewalld permit rules and Suricata PASS
rules. Application is all-or-nothing with validation before reload.
"""
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import threading
import time
from pathlib import Path
from . import trust_policy
from .. import wafconfig

LOCK = threading.RLock()
SENSOR = Path('/etc/nitro/sensor.yaml')
RULES = Path('/etc/nitro/trusted.rules')
RATE = Path('/etc/nginx/conf.d/00-nitrowaf-rate.conf')
STATE = Path('/var/lib/nitro/trusted-state.json')
LOCK_PATH = Path('/var/lib/nitro/security-rules/update.lock')
LAYERS = ('nitroban', 'nitrowaf', 'ufw', 'iptables', 'firewalld', 'suricata')
LAYER_NAMES = {
    'nitroban': 'NitroBan',
    'nitrowaf': 'NitroWAF',
    'ufw': 'UFW',
    'iptables': 'iptables / ip6tables',
    'firewalld': 'firewalld',
    'suricata': 'Suricata',
}


def run(argv, input=None, timeout=30, check=True):
    p = subprocess.run(argv, input=input, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(argv[0] + ': ' + (p.stderr or p.stdout)[-1200:])
    return p


def active(unit):
    return bool(shutil.which('systemctl')) and run(
        ['systemctl', 'is-active', '--quiet', unit], check=False).returncode == 0


def _version(entry):
    return ipaddress.ip_network(str(entry), strict=False).version


def waf_rules(entries):
    return ('# Nitro-owned permanent allowlist bypass; managed on the Allowlist page.\n' +
            ('SecRule REMOTE_ADDR "@ipMatch ' + ','.join(entries) +
             '" "id:9930000,phase:1,pass,nolog,ctl:ruleEngine=Off,msg:\'Nitro allowlist\'"\n'
             if entries else ''))


def sensor_rules(entries):
    lines = ['# Nitro-owned permanent allowlist; PASS precedes DROP. Existing flows may persist.']
    for i, ip in enumerate(entries):
        for offset, src, dst in ((0, ip, 'any'), (1, 'any', ip)):
            lines.append(
                f'pass ip {src} any -> {dst} any '
                f'(msg:"Nitro allowlist"; sid:{9931000 + i * 2 + offset}; rev:1;)')
    return '\n'.join(lines) + '\n'


def sensor_config(text):
    line = '  - ' + str(RULES)
    text = re.sub(r'(?m)^\s*-\s*' + re.escape(str(RULES)) + r'\s*\n', '', text)
    if not re.search(r'(?m)^rule-files:\s*$', text):
        raise ValueError('Sensor requires a Nitro-managed rule-files section.')
    text = re.sub(r'(?m)^rule-files:\s*$', 'rule-files:\n' + line, text, count=1)
    text = re.sub(r'(?m)^action-order:[^\n]*(?:\n[ \t]+[^\n]*)*\n?', '', text)
    return text.rstrip() + '\n\naction-order: [pass, drop, reject, alert]\n'


def firewall_rules(entries):
    """Highest-priority owned iptables/ip6tables ACCEPT chain."""
    results = {}
    for family, binary in ((4, 'iptables'), (6, 'ip6tables')):
        members = [ip for ip in entries if _version(ip) == family]
        if not shutil.which(binary) or not shutil.which(binary + '-restore'):
            if members:
                raise RuntimeError(binary + ' is required for this address family.')
            results[str(family)] = {'state': 'not-installed', 'count': 0}
            continue
        chain = 'NITRO_TRUST' + str(family)
        listing = run([binary, '-w', '5', '-S', 'INPUT']).stdout
        rules = [shlex.split(line) for line in listing.splitlines() if line.startswith('-A INPUT ')]
        hook = ['-m', 'comment', '--comment', 'nitro-trusted', '-j', chain]
        owned = [r for r in rules if r[2:] == hook]
        script = '*filter\n:' + chain + ' - [0:0]\n-F ' + chain + '\n'
        script += ''.join(
            '-A ' + chain + ' -s ' + ip +
            ' -m comment --comment nitro-trusted -j ACCEPT\n' for ip in members)
        script += ''.join('-D INPUT ' + ' '.join(hook) + '\n' for _ in owned)
        if members:
            script += '-I INPUT 1 ' + ' '.join(hook) + '\n'
        script += 'COMMIT\n'
        run([binary + '-restore', '-w', '5', '--noflush'], input=script)
        after = run([binary, '-w', '5', '-S', 'INPUT']).stdout
        first = next((v for v in after.splitlines() if v.startswith('-A INPUT ')), '')
        if members and '-j ' + chain not in first:
            raise RuntimeError('Allowlist INPUT priority could not be verified.')
        for ip in members:
            run([binary, '-w', '5', '-C', chain, '-s', ip,
                 '-m', 'comment', '--comment', 'nitro-trusted', '-j', 'ACCEPT'])
        results[str(family)] = {'state': 'verified', 'count': len(members)}
    return results


def _ufw_rows():
    listing = run(['ufw', 'status', 'numbered']).stdout
    rows = []
    for line in listing.splitlines():
        line = line.strip()
        # UFW prints: [ n ] <To> ALLOW IN <From> # comment
        match = re.match(
            r'^\[\s*(\d+)\]\s+(.*?)\s+(ALLOW|DENY|REJECT|LIMIT)\s+'
            r'(?:IN|OUT|FWD)\s+([^#]+)', line, re.I)
        if not match:
            continue
        source = match.group(4).strip().split()[0] if match.group(4).strip() else ''
        if not source or source.lower() == 'anywhere':
            continue
        rows.append({
            'number': int(match.group(1)),
            'source': source,
            'action': match.group(3).upper(),
            'owned': 'nitro-trusted' in line,
        })
    return rows


def ufw_rules(entries):
    """Owned UFW allow rules. Does not enable UFW or edit user rules."""
    if not shutil.which('ufw'):
        return {'state': 'not-installed', 'count': 0, 'validated': False,
                'detail': 'UFW is not installed.'}
    status = run(['ufw', 'status'], check=False)
    if status.returncode or 'status: active' not in status.stdout.lower():
        return {'state': 'inactive', 'count': 0, 'validated': False,
                'detail': 'UFW is not active; no competing firewall was started.'}
    current = _ufw_rows()
    for row in sorted([r for r in current if r['owned']], key=lambda r: -r['number']):
        run(['ufw', '--force', 'delete', str(row['number'])])
    for entry in entries:
        current = _ufw_rows()
        if any(r['source'] == entry and r['action'] == 'ALLOW' for r in current):
            continue
        run(['ufw', 'allow', 'from', entry, 'comment', 'nitro-trusted'])
    after = _ufw_rows()
    missing = [entry for entry in entries
               if not any(r['source'] == entry and r['action'] == 'ALLOW' for r in after)]
    if missing:
        raise RuntimeError('UFW allow rule verification failed for: ' + ', '.join(missing[:5]))
    return {'state': 'verified', 'count': len(entries), 'validated': True,
            'detail': f'{len(entries)} allow rule(s) verified in active UFW.'}


def firewalld_rules(entries, previous):
    if not shutil.which('firewall-cmd') or not active('firewalld'):
        state = 'not-installed' if not shutil.which('firewall-cmd') else 'inactive'
        return {'state': state, 'count': 0, 'validated': False,
                'detail': 'firewalld is not active; no competing firewall was started.'}
    zones = run(['firewall-cmd', '--get-zones']).stdout.split()

    def rule(ip):
        family = 'ipv4' if _version(ip) == 4 else 'ipv6'
        return f'rule family="{family}" priority="-32768" source address="{ip}" accept'

    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    owned = set(state.get('firewalld_owned', []))
    next_owned = set(owned)
    for zone in zones:
        for permanent in (False, True):
            base = ['firewall-cmd'] + (['--permanent'] if permanent else []) + ['--zone=' + zone]
            for ip in sorted(set(previous) - set(entries)):
                key = json.dumps([zone, permanent, ip])
                if key in owned:
                    if run(base + ['--query-rich-rule=' + rule(ip)], check=False).returncode == 0:
                        run(base + ['--remove-rich-rule=' + rule(ip)])
                    next_owned.discard(key)
            for ip in entries:
                key = json.dumps([zone, permanent, ip])
                if run(base + ['--query-rich-rule=' + rule(ip)], check=False).returncode != 0:
                    next_owned.add(key)
                    save_state({'firewalld_owned': sorted(next_owned)})
                    run(base + ['--add-rich-rule=' + rule(ip)])
                if run(base + ['--query-rich-rule=' + rule(ip)], check=False).returncode != 0:
                    raise RuntimeError('firewalld allow rule verification failed in zone ' + zone + '.')
    save_state({'firewalld_owned': sorted(next_owned)})
    return {'state': 'verified', 'zones': zones, 'count': len(entries), 'validated': True,
            'detail': 'Highest-priority accept rules in all zones; runtime and permanent.'}


def save_state(changes):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    try:
        state = json.loads(STATE.read_text())
    except (OSError, ValueError):
        state = {}
    state.update(changes)
    tmp = STATE.with_suffix('.tmp')
    tmp.write_text(json.dumps(state))
    tmp.chmod(0o600)
    tmp.replace(STATE)


def configure(entries):
    files = {}
    layers = {}
    root = wafconfig.ROOT
    if (root / 'root.conf').exists() and shutil.which('nginx'):
        files[root / 'trusted.conf'] = waf_rules(entries)
        root_text = (root / 'root.conf').read_text()
        include = 'Include ' + str(root / 'trusted.conf')
        if include not in root_text:
            root_text = include + '\n' + root_text
        files[root / 'root.conf'] = root_text
        for p in (root / 'nginx').glob('*.on.conf'):
            text = p.read_text().replace(
                'limit_conn nitrowaf_connections ', 'limit_conn nitrowaf_trusted_connections ')
            if str(root / 'nitro-crs.conf') in text and str(root / 'trusted.conf') not in text:
                text = 'modsecurity_rules_file ' + str(root / 'trusted.conf') + ';\n' + text
            files[p] = text
        if RATE.exists():
            files[RATE] = wafconfig.rate_config(entries)
        layers['nitrowaf'] = {
            'state': 'configuration-tested', 'validated': True, 'count': len(entries),
            'detail': 'NitroWAF bypass rule and trusted rate key prepared.'}
    else:
        layers['nitrowaf'] = {
            'state': 'not-configured', 'validated': False, 'count': 0,
            'detail': 'Configure NitroWAF before this bypass can apply.'}
    if SENSOR.exists() and shutil.which('suricata'):
        files[RULES] = sensor_rules(entries)
        files[SENSOR] = sensor_config(SENSOR.read_text())
        layers['suricata'] = {
            'state': 'configuration-tested', 'validated': True, 'count': len(entries),
            'detail': 'Suricata PASS rules prepared before DROP rules.'}
    else:
        layers['suricata'] = {
            'state': 'not-configured', 'validated': False, 'count': 0,
            'detail': 'The PASS rules are installed when the Nitro sensor is configured.'}
    return files, layers


def _covers(entries, ip):
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except (ValueError, TypeError):
        return False
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    for net in trust_policy.networks(entries):
        if address.version == net.version and address in net:
            return True
    return False


def _native_bans():
    """Exact source addresses in Nitro-owned iptables DROP chains."""
    from . import firewall
    found = set()
    for binary, chain in (('iptables', firewall.CHAIN),
                          ('ip6tables', firewall.CHAIN6)):
        if not shutil.which(binary):
            continue
        result = run([binary, '-w', '5', '-S', chain], check=False)
        if result.returncode:
            continue
        for line in result.stdout.splitlines():
            try:
                args = shlex.split(line)
            except ValueError:
                continue
            if (len(args) == 6 and args[:3] == ['-A', chain, '-s']
                    and args[4:] == ['-j', 'DROP']):
                try:
                    net = ipaddress.ip_network(args[3], strict=False)
                except ValueError:
                    continue
                if net.prefixlen == net.max_prefixlen:
                    found.add(str(net.network_address))
    return found


def release_owned(store, entries, actor):
    """Remove Nitro-owned bans and firewall rules that cover allowlisted IPs."""
    from . import firewall
    if not entries:
        return {'removed': [], 'errors': []}
    targets = set()
    for row in store.db.execute('SELECT ip FROM bans WHERE active=1'):
        if _covers(entries, row['ip']):
            targets.add(row['ip'])
    try:
        for row in store.db.execute('SELECT ip FROM firewall_leases'):
            if _covers(entries, row['ip']):
                targets.add(row['ip'])
    except Exception:
        pass
    try:
        for row in store.db.execute('SELECT ip FROM jail_bans WHERE applied=1'):
            if _covers(entries, row['ip']):
                targets.add(row['ip'])
    except Exception:
        pass
    try:
        for ip in _native_bans():
            if _covers(entries, ip):
                targets.add(ip)
    except Exception:
        pass
    removed = []
    errors = []
    for ip in sorted(targets):
        try:
            result = firewall.unblock(store, ip, actor)
        except Exception as exc:
            result = {'ok': False, 'error': str(exc)}
        if not result.get('ok') or result.get('error'):
            errors.append(ip + ': ' + str(result.get('error') or 'removal failed')[:160])
            continue
        try:
            store.db.execute('UPDATE jail_bans SET applied=0, expires=? WHERE ip=?',
                             (time.time(), ip))
            store.db.execute('DELETE FROM jail_attempts WHERE ip=?', (ip,))
            store.db.commit()
        except Exception:
            pass
        removed.append(ip)
    return {'removed': removed, 'errors': errors}


def status(store):
    entries = trust_policy.values(store)
    try:
        report = json.loads(store.setting('trusted_report', '{}') or '{}')
    except ValueError:
        report = {}
    revision = hashlib.sha256(json.dumps(entries).encode()).hexdigest()
    reported = report.get('layers') if isinstance(report, dict) else {}
    if not isinstance(reported, dict):
        reported = {}
    if 'iptables' not in reported and isinstance(reported.get('firewall'), dict):
        reported = {**reported, 'iptables': reported['firewall']}
    stale = bool(report and report.get('revision') not in (None, revision))
    layers = {}
    for key in LAYERS:
        item = dict(reported.get(key) or {
            'state': 'not-applied', 'validated': False, 'count': 0,
            'detail': 'No allowlist apply result is stored for this layer.'})
        item['name'] = LAYER_NAMES[key]
        item['at'] = report.get('at') if isinstance(report, dict) else None
        if stale:
            item.update(state='stale', validated=False, stale=True,
                        detail='The stored report belongs to a different allowlist. Save again to apply.')
        layers[key] = item
    return {
        'entries': entries, 'ips': entries, 'count': len(entries),
        'max_ips': trust_policy.MAX_IPS,
        'dry_run': store.get_bool('dry_run', True),
        'revision': revision, 'report': report, 'layers': layers,
        'updated_at': store.setting('trusted_updated_at', ''),
        'note': ('Permanent allowlist exceptions bypass NitroBan, managed NitroWAF inspection '
                 'and rate limits, UFW/iptables/firewalld host denies and managed Suricata denies. '
                 'Saving an entry removes Nitro-owned firewall bans for that address automatically. '
                 'Bans owned by other tools or policies remain; remove them in Custom IP control. '
                 'Authentication, Cloudflare and provider policies remain independent. '
                 'Removing an entry restores normal policy; established flows may continue until closed.'),
    }


def apply(store, raw_entries, actor, revision=None):
    entries = trust_policy.parse(raw_entries)
    with LOCK:
        before = status(store)
        old = before['entries']
        if revision is not None and revision != before['revision']:
            raise ValueError('The allowlist changed. Refresh before saving.')
        if before['dry_run']:
            return {**before, 'ok': True, 'preview': entries, 'applied': False, 'dry_run': True}
        if os.geteuid() != 0:
            raise ValueError('Root privileges are required to apply allowlist rules.')
        LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOCK_PATH.open('a') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError('A security rule update is running. Retry after it finishes.') from None
            files, layers = configure(entries)
            saved = {p: p.read_bytes() if p.exists() else None for p in files}
            old_setting = store.setting('trusted_ips', '[]')
            old_report = store.setting('trusted_report', '')
            old_updated = store.setting('trusted_updated_at', '')
            old_legacy = store.setting('agent_allowlist', '')
            try:
                store.set_setting('trusted_ips', json.dumps(entries))
                if old_legacy:
                    store.set_setting('agent_allowlist', '')
                for p, text in files.items():
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(text)
                if layers['nitrowaf']['state'] == 'configuration-tested':
                    run(['nginx', '-t'], timeout=60)
                if layers['suricata']['state'] == 'configuration-tested':
                    run(['suricata', '-T', '-c', str(SENSOR)], timeout=120)
                layers['iptables'] = {
                    'state': 'verified', 'validated': True, 'count': len(entries),
                    'families': firewall_rules(entries),
                    'detail': 'Top-priority ACCEPT chain verified for available address families.'}
                layers['ufw'] = ufw_rules(entries)
                layers['firewalld'] = firewalld_rules(entries, old)
                if layers['nitrowaf']['state'] == 'configuration-tested':
                    if active('nginx'):
                        run(['systemctl', 'reload', 'nginx'])
                        layers['nitrowaf'].update(
                            state='applied', detail='Validated by nginx -t and loaded by nginx.')
                    else:
                        layers['nitrowaf'].update(
                            state='configured-inactive',
                            detail='Validated by nginx -t; nginx is not active.')
                if layers['suricata']['state'] == 'configuration-tested':
                    unit = 'nitro-sensor' if active('nitro-sensor') or not active('suricata') else 'suricata'
                    if active(unit):
                        run(['systemctl', 'kill', '--signal=USR2', unit])
                        layers['suricata'].update(
                            state='reload-requested', detail='Validated by suricata -T; rule reload requested.')
                    else:
                        layers['suricata'].update(
                            state='configured-inactive',
                                                            detail='Validated by suricata -T; the sensor service is not active.')
                try:
                    released = release_owned(store, entries, actor)
                except Exception as exc:
                    released = {'removed': [], 'errors': [str(exc)[:200]]}
                detail = 'NitroBan and agent guards skip allowlist entries.'
                if released['removed']:
                    detail += (' Removed ' + str(len(released['removed'])) +
                               ' Nitro-owned firewall ban(s): ' +
                               ', '.join(released['removed'][:10]) + '.')
                if released['errors']:
                    detail += (' Ban removal errors: ' +
                               '; '.join(released['errors'][:5]))
                layers['nitroban'] = {
                    'state': 'applied', 'validated': True, 'count': len(entries),
                    'unbanned': released['removed'],
                    'unban_errors': released['errors'],
                    'detail': detail,
                }
            except Exception as exc:
                store.set_setting('trusted_ips', old_setting)
                store.set_setting('trusted_report', old_report)
                store.set_setting('trusted_updated_at', old_updated)
                store.set_setting('agent_allowlist', old_legacy)
                for p, data in saved.items():
                    if data is None:
                        p.unlink(missing_ok=True)
                    else:
                        p.write_bytes(data)
                recovery = []
                for fn in (lambda: firewall_rules(old),
                           lambda: ufw_rules(old),
                           lambda: firewalld_rules(old, entries)):
                    try:
                        fn()
                    except Exception as error:
                        recovery.append(str(error)[:200])
                if layers.get('nitrowaf', {}).get('state') not in ('not-configured', 'configured-inactive'):
                    try:
                        run(['nginx', '-t'])
                        run(['systemctl', 'reload', 'nginx'])
                    except Exception as error:
                        recovery.append(str(error)[:200])
                report = {'ok': False, 'at': time.time(), 'revision': before['revision'],
                          'error': str(exc)[:1200], 'rollback_errors': recovery}
                store.set_setting('trusted_report', json.dumps(report))
                store.audit(actor, 'allowlist.failed', str(exc)[:500])
                return {**status(store), 'ok': False, 'applied': False, 'error': str(exc)[:1200]}
            now = time.time()
            report = {'ok': True, 'at': now, 'revision': before['revision'], 'layers': layers}
            # status() must show the new revision with the report just built.
            report['revision'] = hashlib.sha256(json.dumps(entries).encode()).hexdigest()
            store.set_setting('trusted_report', json.dumps(report))
            store.set_setting('trusted_updated_at', str(now))
            store.audit(
                actor, 'allowlist.save',
                'count=' + str(len(entries)) +
                ' added=' + ','.join(sorted(set(entries) - set(old))) +
                ' removed=' + ','.join(sorted(set(old) - set(entries))))
            save_state({'ips': entries})
            return {**status(store), 'ok': True, 'applied': True}


_LAST = 0


def reconcile(store):
    """Restore owned INPUT priority after reboot or other firewall reloads."""
    global _LAST
    if store.get_bool('dry_run', True) or time.time() - _LAST < 15:
        return
    _LAST = time.time()
    entries = trust_policy.values(store)
    with LOCK:
        try:
            if entries:
                firewall_rules(entries)
            store.set_setting('trusted_reconcile_error', '')
            report = json.loads(store.setting('trusted_report', '{}') or '{}')
            sensor = (report.get('layers') or {}).get('suricata', {})
            if sensor.get('state') == 'reload-requested':
                unit = 'nitro-sensor' if active('nitro-sensor') or not active('suricata') else 'suricata'
                logs = run(['journalctl', '-u', unit, '--since', '@' + str(int(report.get('at', 0))),
                            '-n', '50', '--no-pager', '-o', 'cat'], check=False).stdout
                if 'rule reload complete' in logs:
                    sensor['state'] = 'applied'
                    store.set_setting('trusted_report', json.dumps(report))
        except Exception as exc:
            store.set_setting('trusted_reconcile_error', str(exc)[:1200])
