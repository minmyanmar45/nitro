"""Nitro passive network, web and TCP sensor event normalization.

Reads Suricata EVE JSON for inbound traffic to the protected host:

- ``alert``: every Nitro signature alert plus any other IDS alert, with full
  packet/flow/HTTP/TLS metadata and MITRE ATT&CK / lab category metadata.
- ``http``: plaintext inbound HTTP transactions that match the shared
  Nitro attack signatures. Normal requests are filtered out (not stored).
- ``tls``/``flow``/``dns``: not stored one by one; metadata is ignored.
- ``stats``: refreshes the sensor heartbeat.

In passive mode the sensor never blocks traffic itself; the Nitro response
worker reads stored events and applies timed ufw/firewalld/iptables blocks.
"""
from __future__ import annotations

import ipaddress
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from .taxonomy import NETWORK_SIDS, OBSERVATION_SIDS, describe

_CACHE = (0.0, [])


def host_networks(store):
    global _CACHE
    import subprocess
    if time.monotonic() - _CACHE[0] > 30:
        networks = []
        try:
            p = subprocess.run(['ip', '-j', 'address', 'show'], text=True, capture_output=True, timeout=5)
            if p.returncode == 0:
                for iface in json.loads(p.stdout):
                    for item in iface.get('addr_info', []):
                        if 'local' in item:
                            networks.append(ipaddress.ip_network(item['local'], strict=False))
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        _CACHE = (time.monotonic(), networks)
    extra = []
    for value in str(store.setting('sensor_home_networks', '') or '').replace(',', ' ').split():
        try:
            extra.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            pass
    return _CACHE[1] + extra


def _stamp(data: Dict[str, Any]) -> datetime:
    return datetime.fromisoformat(str(data['timestamp']).replace('Z', '+00:00'))


def _inbound_to_host(dst, store) -> bool:
    return any(dst in net for net in host_networks(store) if net.version == dst.version)


def _httplike(data: Dict[str, Any]) -> Dict[str, Any]:
    """Pull the interesting HTTP/TLS/flow fields from one EVE record."""
    http = data.get('http') or {}
    tls = data.get('tls') or {}
    flow = data.get('flow') or {}
    out: Dict[str, Any] = {}
    if isinstance(http, dict) and http:
        out['http'] = {k: http.get(k) for k in (
            'hostname', 'url', 'http_method', 'protocol', 'http_user_agent',
            'http_content_type', 'http_refer', 'status', 'length', 'redirect',
            'request_headers') if http.get(k) not in (None, '')}
        headers = out['http'].get('request_headers')
        if isinstance(headers, dict):
            out['http']['request_headers'] = {str(k)[:80]: str(v)[:400] for k, v in list(headers.items())[:30]}
        elif headers is not None:
            out['http']['request_headers'] = str(headers)[:2000]
    if isinstance(tls, dict) and tls.get('sni'):
        out['tls'] = {'sni': str(tls.get('sni'))[:255], 'version': tls.get('version'),
                      'fingerprint': tls.get('fingerprint')}
    if isinstance(flow, dict) and flow:
        out['flow'] = {k: flow.get(k) for k in ('pkts_toserver', 'bytes_toserver', 'pkts_toclient',
                                                'bytes_toclient', 'start', 'state') if flow.get(k) not in (None, '')}
    for key in ('app_proto', 'in_iface', 'flow_id', 'vlan', 'ether'):
        if data.get(key) not in (None, '', []):
            out[key] = data.get(key) if key != 'ether' else str(data.get(key))[:80]
    return out


def parse_eve(line: str, store) -> Optional[Dict[str, Any]]:
    """Normalize one Suricata EVE line. Synchronous and side-effect limited."""
    try:
        data = json.loads(line)
        if not isinstance(data, dict):
            return None
        kind = data.get('event_type')
        if kind == 'stats':
            stamp = _stamp(data).timestamp()
            if stamp <= time.time() + 60:
                store.set_setting('network_sensor_heartbeat', str(stamp))
            return None
        if kind == 'http':
            return _parse_http_event(data, line, store)
        if kind != 'alert':
            return None
        alert = data.get('alert') or {}
        if not isinstance(alert, dict):
            return None
        src = ipaddress.ip_address(data['src_ip'])
        dst = ipaddress.ip_address(data['dest_ip'])
        # Only inbound alerts targeting the protected host; never ban a remote server
        # merely because it responded to a local client's outbound connection.
        if not _inbound_to_host(dst, store):
            return None
        sid = int(alert['signature_id'])
        stamp = _stamp(data)
        epoch = stamp.timestamp()
        if epoch > time.time() + 60:
            return None
        # Packet-only scans can be spoofed: visible to operators, never auto-scored.
        observed = sid in OBSERVATION_SIDS
        code = 'NET-OBSERVE-' + str(sid) if observed else 'NET-IDS-' + str(sid)
        severity = 'low' if observed else {1: 'critical', 2: 'high', 3: 'medium'}.get(
            int(alert.get('severity', 3)), 'medium')
        blocked = alert.get('action') in ('blocked', 'drop', 'reject')
        http = data.get('http') or {}
        extra = _httplike(data)
        meta = describe(code)
        raw = line[:16000]
        event = {
            'ip': str(src), 'epoch': epoch,
            'ts': stamp.astimezone(timezone.utc).isoformat(),
            'source': 'suricata',
            'attack': str(alert.get('signature', 'IDS alert'))[:200],
            'attack_code': code,
            'severity': severity,
            'method': str(http.get('http_method') or data.get('proto', '')),
            'path': str(http.get('url') or (data.get('tls') or {}).get('sni') or '')[:2000],
            'target': str(dst) + ':' + str(data.get('dest_port', '')),
            'user_agent': str(http.get('http_user_agent') or '')[:300],
            'status': http.get('status') if isinstance(http.get('status'), int) else None,
            'enforcement': 'block' if blocked else '',
            'rule_ref': 'suricata:' + str(sid),
            'raw': raw,
        }
        # Metadata is useful in the stored raw JSON for the evidence panel.
        if meta.get('mitre'):
            event['raw'] = json.dumps({**{k: v for k, v in data.items() if k != 'payload'},
                                       'nitro': {'mitre': meta['mitre'], 'owasp': meta['owasp'],
                                                 'labs': meta['labs'], 'sid': sid,
                                                 'signature_name': NETWORK_SIDS.get(str(sid), ('', ''))[1]}},
                                      default=str)[:16000]
        return event
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def _parse_http_event(data: Dict[str, Any], line: str, store) -> Optional[Dict[str, Any]]:
    """Classify a plaintext inbound HTTP transaction; store only attack matches."""
    try:
        src = ipaddress.ip_address(data['src_ip'])
        dst = ipaddress.ip_address(data['dest_ip'])
        if not _inbound_to_host(dst, store):
            return None
        stamp = _stamp(data)
        epoch = stamp.timestamp()
        if epoch > time.time() + 60 or epoch < time.time() - 86400:
            return None
        http = data.get('http') or {}
        if not isinstance(http, dict):
            return None
        url = str(http.get('url') or '')
        host = str(http.get('hostname') or '')
        ua = str(http.get('http_user_agent') or '')
        method = str(http.get('http_method') or '')
        from ..webui import events as event_mod
        code, name, severity = event_mod.classify(f'{host} {url}', ua, f'{host} {url} {ua}')
        if code in ('WEB-OTHER', 'WEB-ERROR'):
            return None
        meta = describe(code)
        detail = {
            'event_type': 'http', 'timestamp': data.get('timestamp'),
            'src_ip': str(src), 'dest_ip': str(dst),
            'src_port': data.get('src_port'), 'dest_port': data.get('dest_port'),
            'proto': data.get('proto', 'TCP'), 'in_iface': data.get('in_iface'),
            'flow_id': data.get('flow_id'), 'app_proto': data.get('app_proto'),
            'http': {k: http.get(k) for k in ('hostname', 'url', 'http_method', 'protocol',
                                               'http_user_agent', 'http_content_type', 'http_refer',
                                               'status', 'length') if http.get(k) not in (None, '')},
            'nitro': {'mitre': meta['mitre'], 'owasp': meta['owasp'], 'labs': meta['labs'],
                      'detector': 'nitro-http-sensor'},
        }
        status = http.get('status')
        return {
            'ip': str(src), 'epoch': epoch,
            'ts': stamp.astimezone(timezone.utc).isoformat(),
            'source': 'suricata', 'attack': name, 'attack_code': code,
            'severity': severity, 'method': method,
            'path': url[:2000], 'target': ((host + url) if host else url)[:2000],
            'user_agent': ua[:300],
            'status': status if isinstance(status, int) else None,
            'enforcement': '', 'rule_ref': 'suricata:http',
            'raw': json.dumps(detail, default=str)[:16000],
        }
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


RULE_FILES = ('nitro.rules', 'nitro-ips.rules')


def inline_status() -> Dict[str, Any]:
    """Detect whether the installed sensor service runs inline on NFQUEUE."""
    unit = Path('/etc/systemd/system/nitro-sensor.service')
    config = Path('/etc/nitro/sensor.yaml')
    inline = False
    try:
        inline = ' -q ' in unit.read_text() and 'nfq:' in config.read_text()
    except OSError:
        pass
    return {'mode': 'inline NFQUEUE' if inline else 'passive IDS', 'inline': inline}


def rule_summary() -> Dict[str, Any]:
    """Count Nitro network signatures (alert + IPS drop) and their categories."""
    base = Path(__file__).resolve().parents[2] / 'config/sensors/nitro.rules'
    root = base.parent
    sids = []
    for name in RULE_FILES:
        path = root / name
        try:
            for line in path.read_text().splitlines():
                if line.startswith('#') or ' sid:' not in line:
                    continue
                marker = 'sid:' + line.split(' sid:', 1)[1].split(';', 1)[0].strip()
                sid = marker.split(':', 1)[1]
                sids.append({'sid': sid, 'signature': line.split('msg:"', 1)[1].split('"', 1)[0]
                             if 'msg:"' in line else '',
                             'action': line.split(' ', 1)[0],
                             'mitre': NETWORK_SIDS.get(sid, ('', ''))[0],
                             'observation_only': int(sid) in OBSERVATION_SIDS})
        except (OSError, ValueError):
            pass
    return {'rules_path': str(base), 'signatures': len(sids),
            'drop_signatures': sum(1 for row in sids if row['action'] == 'drop'),
            'observation_only': sum(1 for row in sids if row['observation_only']),
            'actionable': sum(1 for row in sids if not row['observation_only']),
            'sids': sids}


def status(store):
    path = Path('/var/log/nitro/suricata/eve.json')
    summary = rule_summary()
    return {
        'eve_path': str(path), 'readable': path.is_file(),
        'last_event': store.setting('network_sensor_last_event', ''),
        'heartbeat': store.setting('network_sensor_heartbeat', ''),
        'home_networks': [str(net) for net in host_networks(store)],
        'coverage': {'network_tcp_alerts': True, 'plaintext_http_classification': True,
                     'web_log_parser': True, 'tls_payload': 'requires decrypted web/WAF logs'},
        'signatures': summary['signatures'], 'actionable_signatures': summary['actionable'],
        'observation_only_signatures': summary['observation_only'],
        'drop_signatures': summary['drop_signatures'], 'inline': inline_status(),
        'note': ('Network IDS/IPS for inbound TCP/network alerts plus plaintext HTTP classification '
                 'against the shared Nitro attack signatures, with web/WAF log sensors as well. '
                 'TLS payloads require decrypted web/WAF logs. Stateless scan alerts are '
                 'observation-only to avoid spoofed-IP bans. Confirmed strong alerts are stored '
                 'as detailed events and the response worker applies timed ufw/firewalld/iptables blocks '
                 'when agent mode is auto and dry run is off. Inline NFQUEUE mode adds immediate '
                 'fail-open drops for high-confidence web attacks, sensitive paths and flood rates.'),
    }
