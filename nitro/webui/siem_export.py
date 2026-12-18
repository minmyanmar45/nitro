"""SIEM event export via syslog, webhook, and JSONL files.

Reads configuration from environment variables:
  NITRO_SIEM_SYSLOG_HOST   - syslog server hostname (optional)
  NITRO_SIEM_SYSLOG_PORT   - syslog server port (default 514)
  NITRO_SIEM_WEBHOOK_URL   - webhook URL to POST events to (optional)
  NITRO_SIEM_FORMAT        - payload format: json (default), cef, ecs
  NITRO_SIEM_FILE          - JSONL file for SIEM agents (optional; default
                            /var/log/nitro/siem-events.jsonl when set to "auto")
  NITRO_WAZUH_EVENTS_FILE  - Wazuh agent JSONL file (default
                            /var/log/nitro/wazuh-events.jsonl)
  NITRO_SIEM_SPLUNK_HEC    - Splunk HEC URL (optional, uses webhook transport)
  NITRO_SIEM_SPLUNK_TOKEN  - Splunk HEC token (optional)
"""
from __future__ import annotations

import json
import os
import socket
import threading
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict

_SEVERITY_TO_LEVEL = {
    "critical": 12,
    "high": 8,
    "medium": 5,
    "low": 3,
    "info": 2,
}

_SEVERITY_TO_SPLUNK = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}


def _mitre_text(code: str) -> str:
    try:
        from ..sensors import taxonomy
        return taxonomy.mitre_text(code) or ""
    except Exception:
        return ""


def _mitre_id(text: str) -> str:
    import re
    m = re.search(r"\b(T\d{4}(?:\.\d{3})?)\b", text or "")
    return m.group(1) if m else ""


def _hostname() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return "nitro"


def _wazuh_event(event: Dict[str, Any]) -> Dict[str, Any]:
    code = str(event.get("attack_code", "") or "")
    sev = str(event.get("severity", "low") or "low").lower()
    mitre_text = _mitre_text(code)
    mitre_id = _mitre_id(mitre_text)
    tactics = ""
    if " · " in mitre_text:
        tactics = mitre_text.split(" · ")[0].strip()
    out = {
        "timestamp": event.get("ts") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "nitro": True,
        "nitro_event_id": event.get("id") or event.get("epoch"),
        "location": "nitro",
        "full_log": str(event.get("raw", ""))[:4000],
        "rule": {
            "id": _code_to_rule_id(code),
            "level": _SEVERITY_TO_LEVEL.get(sev, 3),
            "description": str(event.get("attack", "") or code or "Nitro event"),
            "mitre": {
                "id": [mitre_id] if mitre_id else [],
                "tactic": [tactics] if tactics else [],
                "technique": [mitre_text] if mitre_text else [],
            },
            "groups": ["nitro", sev, str(event.get("source", "") or "unknown")],
        },
        "agent": {
            "name": os.environ.get("NITRO_WAZUH_AGENT_NAME", "").strip() or _hostname(),
            "ip": event.get("ip", ""),
        },
        "data": {
            "srcip": event.get("ip", ""),
            "dstport": event.get("target", ""),
            "protocol": "TCP",
            "action": event.get("enforcement", "detect"),
            "attack_code": code,
            "attack": event.get("attack", ""),
            "severity": sev,
            "source": event.get("source", ""),
            "method": event.get("method", ""),
            "path": event.get("path", ""),
            "status": event.get("status"),
            "user_agent": (event.get("user_agent") or "")[:512],
            "country": event.get("country", ""),
            "cc": event.get("cc", ""),
            "city": event.get("city", ""),
            "isp": event.get("isp", ""),
            "os": event.get("os", ""),
            "device": event.get("device", ""),
            "rule_ref": event.get("rule_ref", ""),
            "epoch": event.get("epoch"),
            "mitre": mitre_text,
        },
    }
    return out


def _code_to_rule_id(code: str) -> int:
    # Stable numeric rule id derived from code hash, in Wazuh range 100000+
    import hashlib
    h = hashlib.sha256((code or "NITRO").encode()).hexdigest()
    return 100000 + (int(h[:6], 16) % 900000)


def _ecs_event(event: Dict[str, Any]) -> Dict[str, Any]:
    code = str(event.get("attack_code", "") or "")
    sev = str(event.get("severity", "low") or "low").lower()
    mitre_text = _mitre_text(code)
    mitre_id = _mitre_id(mitre_text)
    return {
        "@timestamp": event.get("ts") or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "event": {
            "kind": "alert",
            "category": ["intrusion_detection"],
            "type": ["indicator"],
            "severity": _SEVERITY_TO_LEVEL.get(sev, 3),
            "action": event.get("enforcement", "detect"),
            "code": code,
            "reason": event.get("attack", ""),
        },
        "source": {"ip": event.get("ip", ""), "geo": {"country_name": event.get("country", ""), "country_iso_code": event.get("cc", ""), "city_name": event.get("city", "")}},
        "destination": {"port": None},
        "http": {"request": {"method": event.get("method", ""), "path": event.get("path", "")}, "response": {"status_code": event.get("status")}},
        "user_agent": {"original": (event.get("user_agent") or "")[:512]},
        "rule": {"name": event.get("attack", ""), "id": code, "reference": event.get("rule_ref", "")},
        "threat": {"technique": {"id": mitre_id, "name": mitre_text}} if mitre_id else {},
        "observer": {"name": "nitro", "type": "ips", "vendor": "nitro"},
        "message": str(event.get("raw", ""))[:4000],
        "tags": ["nitro", sev, str(event.get("source", "") or "")],
    }


def _cef_event(event: Dict[str, Any]) -> str:
    code = str(event.get("attack_code", "") or "NITRO")
    sev = str(event.get("severity", "low") or "low").lower()
    level = _SEVERITY_TO_LEVEL.get(sev, 3)
    name = str(event.get("attack", "") or code).replace("|", "\\|")
    src = str(event.get("ip", "") or "")
    msg = str(event.get("raw", "") or "").replace("\n", " ")[:512]
    return (
        f"CEF:0|Nitro|NitroIPS|1.0|{code}|{name}|{level}|"
        f"src={src} act={event.get('enforcement', 'detect')} "
        f"msg={msg} cs1={event.get('source', '')} cs1Label=source "
        f"cs2={event.get('target', '')} cs2Label=target "
        f"cn1={level} cn1Label=severity"
    )


def _syslog_send(host, port, message):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(message.encode("utf-8", "replace"), (host, port))
        sock.close()
    except Exception:
        pass


def _webhook_send(url, payload, headers=None):
    try:
        data = json.dumps(payload).encode("utf-8")
        h = {"Content-Type": "application/json"}
        if headers:
            h.update(headers)
        req = urllib.request.Request(url, data=data, headers=h, method="POST")
        urllib.request.urlopen(req, timeout=5)
    except Exception:
        pass


def _splunk_hec_send(url, token, payload):
    if not url or not token:
        return
    headers = {"Authorization": f"Splunk {token}"}
    # Splunk HEC expects {"event": {...}, "sourcetype": ..., "index": ...}
    hec = {"event": payload, "sourcetype": "nitro:security", "index": "nitro"}
    _webhook_send(url, hec, headers=headers)


def _file_append(path, line):
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def _format_payload(event, fmt):
    if fmt == "cef":
        return _cef_event(event)
    if fmt == "ecs":
        return _ecs_event(event)
    if fmt == "wazuh":
        return _wazuh_event(event)
    return event


def export_event(event):
    """Export a single event to configured SIEM targets (non-blocking)."""
    syslog_host = os.environ.get("NITRO_SIEM_SYSLOG_HOST", "").strip()
    syslog_port = int(os.environ.get("NITRO_SIEM_SYSLOG_PORT", "514"))
    webhook_url = os.environ.get("NITRO_SIEM_WEBHOOK_URL", "").strip()
    fmt = os.environ.get("NITRO_SIEM_FORMAT", "json").strip().lower()
    siem_file = os.environ.get("NITRO_SIEM_FILE", "").strip()
    wazuh_file = os.environ.get("NITRO_WAZUH_EVENTS_FILE", "").strip()
    splunk_url = os.environ.get("NITRO_SIEM_SPLUNK_HEC", "").strip()
    splunk_token = os.environ.get("NITRO_SIEM_SPLUNK_TOKEN", "").strip()

    if siem_file == "auto":
        siem_file = "/var/log/nitro/siem-events.jsonl"

    # The settings-driven Wazuh export lives in wazuh.py.  Only write here
    # when NITRO_WAZUH_EVENTS_FILE is set explicitly, to avoid duplicate lines.
    if not (syslog_host or webhook_url or splunk_url or siem_file or wazuh_file):
        return

    def _do():
        payload = _format_payload(event, fmt if fmt in ("cef", "ecs") else "json")
        # Wazuh always gets Wazuh-format JSONL
        wazuh_payload = _wazuh_event(event)
        # Syslog
        if syslog_host:
            if fmt == "cef":
                _syslog_send(syslog_host, syslog_port, f"<134>nitro {_cef_event(event)}")
            else:
                _syslog_send(syslog_host, syslog_port, f"<134>nitro {json.dumps(payload, default=str)}")
        # Webhook (generic)
        if webhook_url:
            _webhook_send(webhook_url, payload)
        # Splunk HEC
        if splunk_url:
            _splunk_hec_send(splunk_url, splunk_token, payload)
        # File (generic SIEM)
        if siem_file:
            _file_append(siem_file, json.dumps(payload, default=str))
        # Wazuh JSONL file (legacy environment configuration)
        if wazuh_file:
            _file_append(wazuh_file, json.dumps(wazuh_payload, default=str))

    threading.Thread(target=_do, daemon=True).start()


def export_batch(events):
    """Export a batch of events."""
    for ev in events:
        export_event(ev)
