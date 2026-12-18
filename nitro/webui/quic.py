"""Origin-only inbound UDP/443 policy. Never edits Cloudflare or TCP rules.

A comment identifies the exact owned IPv4/IPv6 rules. Saved policy is reapplied
by Nitro on startup and periodically, including after a firewall reload.
"""
import os
import shutil
import shlex
import subprocess
import threading
import time
from pathlib import Path

LOCK = threading.RLock()
RULE = ['-p', 'udp', '--dport', '443', '-m', 'comment', '--comment', 'nitro-quic-udp443', '-j', 'DROP']


def run(args):
    return subprocess.run(args, capture_output=True, text=True, timeout=8)


def ipv6_enabled():
    # No IPv6 kernel stack means no IPv6 rule is required.
    return Path('/proc/net/if_inet6').exists()


def families():
    return [('IPv4', 'iptables')] + ([('IPv6', 'ip6tables')] if ipv6_enabled() else [])


def inspect():
    result = []
    for name, tool in families():
        row = {'family': name, 'tool': tool, 'blocked': False, 'present': False, 'error': ''}
        if not shutil.which(tool):
            row['error'] = tool + ' is unavailable.'
        else:
            try:
                p = run([tool, '-w', '3', '-C', 'INPUT'] + RULE)
                if p.returncode not in (0, 1):
                    row['error'] = 'Cannot inspect ' + tool + ' rules. Root/netfilter access is required.'
                else:
                    row['present'] = p.returncode == 0
                    if row['present']:
                        listing = run([tool, '-w', '3', '-S', 'INPUT'])
                        if listing.returncode:
                            row['error'] = 'Cannot verify input rule order for ' + tool + '.'
                        else:
                            first = next((shlex.split(line) for line in listing.stdout.splitlines() if line.startswith('-A INPUT ')), [])
                            # iptables prints an implicit UDP matcher which was not in argv.
                            if '-m' in first:
                                for i in range(len(first)-2, -1, -1):
                                    if first[i:i+2] == ['-m', 'udp']: del first[i:i+2]
                            row['blocked'] = first == ['-A', 'INPUT'] + RULE
            except (OSError, subprocess.SubprocessError):
                row['error'] = 'Could not inspect ' + tool + ' rules.'
        result.append(row)
    return result


def status(store):
    with LOCK:
        rows = inspect()
        errors = [row['error'] for row in rows if row['error']]
        return {'ok': True, 'desired_blocked': store.get_bool('quic_block_enabled', False),
                'configured': store.setting('quic_block_enabled', '') != '',
                'blocked': all(row['blocked'] and not row['error'] for row in rows),
                'available': not errors, 'families': rows, 'errors': errors,
                'dry_run': store.get_bool('dry_run', True),
                'checked_at': time.time(), 'last_error': store.setting('quic_policy_error', ''),
                'scope': 'Inbound UDP/443 to this VPS only. TCP/443, SSH, forwarding and outgoing traffic are unchanged.'}


def _apply(blocked):
    """Idempotent exact-rule changes. Never flush tables or start a firewall."""
    rows = inspect()
    if any(row['error'] for row in rows):
        raise RuntimeError(' '.join(row['error'] for row in rows if row['error']))
    changed = []
    try:
        for row in rows:
            tool = row['tool']
            if blocked and not row['blocked']:
                if row['present']:
                    p = run([tool, '-w', '3', '-D', 'INPUT'] + RULE)
                    if p.returncode: raise RuntimeError('Cannot reposition the owned UDP/443 rule.')
                    changed.append((tool, True))
                p = run([tool, '-w', '3', '-I', 'INPUT', '1'] + RULE)
                if p.returncode: raise RuntimeError('Cannot insert the owned ' + row['family'] + ' UDP/443 rule.')
                if not row['present']: changed.append((tool, False))
            elif not blocked and row['present']:
                # Remove only Nitro's exact marker/protocol/port/action tuple.
                p = run([tool, '-w', '3', '-D', 'INPUT'] + RULE)
                if p.returncode: raise RuntimeError('Cannot remove the owned ' + row['family'] + ' UDP/443 rule.')
                changed.append((tool, True))
        verified = inspect()
        if any(row['error'] or (not row['blocked'] if blocked else row['present']) for row in verified):
            raise RuntimeError('UDP/443 rule verification failed. Refresh status before retrying.')
    except (OSError, subprocess.SubprocessError, RuntimeError):
        # Revert changes from this attempt, preserving pre-existing owned rules.
        for tool, was_blocked in reversed(changed):
            try:
                present = run([tool, '-w', '3', '-C', 'INPUT'] + RULE).returncode == 0
                if was_blocked and not present:
                    run([tool, '-w', '3', '-I', 'INPUT', '1'] + RULE)
                elif not was_blocked and present:
                    run([tool, '-w', '3', '-D', 'INPUT'] + RULE)
            except (OSError, subprocess.SubprocessError): pass
        raise


def change(store, blocked, actor):
    if type(blocked) is not bool:
        raise ValueError('blocked must be true or false.')
    with LOCK:
        current = status(store)
        if store.get_bool('dry_run', True):
            store.audit(actor, 'quic.preview', 'block_udp443=' + str(blocked))
            return {**current, 'applied': False, 'requested_blocked': blocked,
                    'note': 'Dry run: no firewall or saved protocol policy was changed.'}
        if os.geteuid() != 0: raise ValueError('Root/netfilter access is required.')
        try: _apply(blocked)
        except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
            store.audit(actor, 'quic.failed', type(exc).__name__)
            raise ValueError('UDP/443 change failed; previous rules were restored where possible. Refresh status to inspect both families. ' + str(exc)) from None
        store.set_setting('quic_block_enabled', '1' if blocked else '0')
        store.set_setting('quic_policy_error', '')
        store.audit(actor, 'quic.block' if blocked else 'quic.allow', 'inbound UDP/443; IPv4 and enabled IPv6; verified owned rules')
        return {**status(store), 'applied': True,
                'note': 'Inbound UDP/443 block enabled and verified.' if blocked else 'Nitro UDP/443 block removed. Other firewall policies can still deny this traffic.'}


def reconcile(store):
    # Deployment alone has no effect. Enforce only an explicit saved admin choice.
    if store.setting('quic_block_enabled', '') == '' or store.get_bool('dry_run', True): return
    with LOCK:
        try:
            _apply(store.get_bool('quic_block_enabled', False))
            store.set_setting('quic_policy_error', '')
        except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
            store.set_setting('quic_policy_error', str(exc)[:500])
