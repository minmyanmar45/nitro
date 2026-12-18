"""HTTP/3 protocol negotiation at the origin, separate from packet filtering.

Only an owned http-context include is written. Existing site directives are
never rewritten automatically; local overrides must be reviewed explicitly.
"""
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from .. import nginx

POLICY = Path('/etc/nginx/conf.d/00-nitro-http3.conf')
MARKER = '# Nitro managed HTTP/3 protocol policy'
LOCK = threading.RLock()


def run(args):
    return subprocess.run(args, capture_output=True, text=True, timeout=15)


def _sections(dump):
    return re.split(r'(?m)^# configuration file ([^\n]+):\s*\n', dump)


def inspect():
    if not shutil.which('nginx'):
        return {'available': False, 'value': None, 'can_enable': False,
                'reason': 'This origin control requires nginx. Apache and other servers are not modified.'}
    try:
        version = run(['nginx', '-V'])
        supports = '--with-http_v3_module' in version.stdout + version.stderr
        config = run(['nginx', '-T'])
        if config.returncode:
            return {'available': False, 'value': None, 'can_enable': False, 'reason': 'nginx configuration validation failed. No files were changed.'}
        parts = _sections(config.stdout)
        owned = False; texts = []; issues = []
        for i in range(1, len(parts), 2):
            path, text = parts[i], nginx._strip_comments(parts[i+1])
            if Path(path).resolve() == POLICY.resolve(): owned = True; continue
            texts.append(text)
            if re.search(r'\bhttp3(?:_hq)?\s+(?:on|off)\s*;', text):
                issues.append('Site-owned HTTP/3 directives exist; remove conflicting overrides before using this global control.')
            if re.search(r'\badd_header\s+[\"\x27]?Alt-Svc\b', text, re.I):
                issues.append('Site-owned Alt-Svc headers exist; manage their advertisements at the site before using this global control.')
        active = '\n'.join(texts)
        listeners = bool(re.search(r'\blisten\s+[^;]*\bquic\b[^;]*;', active))
        # Do not claim to enable HTTP/3 without explicit preconfigured QUIC/TLS listeners.
        value = 'off'
        if supports and listeners:
            value = 'on'
            if owned:
                policy = nginx._strip_comments(POLICY.read_text())
                if re.search(r'\bhttp3\s+off\s*;', policy): value = 'off'
            if issues: value = None
        if not supports:
            reason = 'This nginx build has no HTTP/3 module. Origin HTTP/3 is unavailable; enabling requires a compatible HTTP/3 build and configured TLS/QUIC listeners.'
        elif not listeners:
            reason = 'No QUIC listener is configured. Enabling requires an administrator-configured TLS/QUIC listener; existing listeners and certificates are preserved.'
        else:
            reason = 'Negotiation is controlled for the configured nginx origin listeners. Existing HTTP/3 connections can drain during a graceful reload.'
        included = bool(re.search(r'\binclude\s+/etc/nginx/conf\.d/\*\.conf\s*;', active))
        return {'available': True, 'value': value, 'module_supported': supports,
                'listener_configured': listeners, 'can_enable': supports and listeners and not issues,
                'can_disable': not issues and (included or owned), 'managed_include': owned,
                'issues': sorted(set(issues)), 'include_supported': included, 'reason': reason}
    except (OSError, subprocess.SubprocessError):
        return {'available': False, 'value': None, 'can_enable': False, 'reason': 'Cannot inspect nginx. Root/configuration access is required.'}


def status(store):
    with LOCK:
        data = inspect()
        data.update(ok=True, dry_run=store.get_bool('dry_run', True),
                    desired=store.setting('origin_http3_value', ''), checked_at=time.time(),
                    scope='Direct visitor to this nginx origin only. Cloudflare is separate. No UDP firewall policy is written.')
        return data


def change(store, value, actor):
    if value not in ('on', 'off'): raise ValueError('HTTP/3 must be on or off.')
    with LOCK:
        before = status(store)
        if not before['available']: raise ValueError(before['reason'])
        if value == 'on' and not before['can_enable']: raise ValueError(before['reason'] + ' ' + ' '.join(before.get('issues', [])))
        if value == 'off' and not before.get('can_disable'):
            raise ValueError('Cannot safely apply global HTTP/3 policy: ' + ' '.join(before.get('issues', [])) + ' A standard http-context /etc/nginx/conf.d/*.conf include is required.')
        if store.get_bool('dry_run', True):
            return {**before, 'applied': False, 'requested_value': value,
                    'note': 'Dry run: nginx, firewall and saved HTTP/3 policy were not changed.'}
        if os.geteuid() != 0: raise ValueError('Root configuration access is required.')
        previous = POLICY.read_bytes() if POLICY.exists() else None
        if previous is not None and not previous.startswith(MARKER.encode()):
            raise ValueError('The protocol policy path contains a site-owned file. It was preserved.')
        content = MARKER + '\n# Controls negotiation; no UDP/443 DROP rules are created.\n'
        if before['module_supported']:
            content += 'http3 ' + value + ';\nhttp3_hq off;\n'
        else:
            content += '# HTTP/3 is unavailable in this nginx build; effective protocol state is Off.\n'
        try:
            POLICY.parent.mkdir(parents=True, exist_ok=True)
            POLICY.write_text(content); POLICY.chmod(0o644)
            if run(['nginx', '-t']).returncode: raise ValueError('nginx validation failed. Previous protocol configuration restored.')
            if run(['nginx', '-s', 'reload']).returncode: raise ValueError('nginx reload failed. Previous protocol configuration restored.')
            after = status(store)
            if not after['available'] or after['value'] != value:
                raise ValueError('Requested HTTP/3 negotiation state was not verified. Previous configuration restored.')
            # Migrate only Nitro's old blanket UDP/443 rule after protocol Off is verified.
            from . import quic
            legacy = quic.change(store, False, actor)
            if not legacy['applied']: raise ValueError('Could not remove the legacy Nitro UDP/443 block.')
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            if previous is None: POLICY.unlink(missing_ok=True)
            else: POLICY.write_bytes(previous)
            run(['nginx', '-t']); run(['nginx', '-s', 'reload'])
            raise ValueError(str(exc)) from None
        store.set_setting('origin_http3_value', value)
        store.audit(actor, 'http3.origin.' + value, 'nginx negotiation verified; legacy Nitro UDP/443 block removed')
        return {**status(store), 'applied': True, 'note': 'Origin HTTP/3 is ' + value + '. nginx configuration verified; the legacy Nitro UDP/443 block is removed. Independent firewall rules may still apply.'}
