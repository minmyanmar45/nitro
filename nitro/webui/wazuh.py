"""Wazuh SIEM export for Nitro high and critical attack blocks.

The same policy as Telegram applies: only high/critical block, ban or deny
events are forwarded, and one alert is sent per source IP in a 15-minute
window.  Agent block/ban decisions are forwarded too.

The Wazuh agent reads one JSON object per line from the events file with
``<log_format>json</log_format>``.  Every alert carries the Nitro hostname,
uptime and version, so Wazuh can show which Nitro host sent the alert and how
long it has been up.  A small status event is written every minute, so Wazuh
always has current hostname and uptime values even when there is no attack.

Settings (stored in the settings table, admin only):
  wazuh_enabled       "1" or "0"
  wazuh_min_severity  "high" (high + critical) or "critical"
  wazuh_events_file   JSON lines file inside /var/log
"""
from __future__ import annotations

import json
import os
import queue
import re
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_EVENTS_FILE = "/var/log/nitro/wazuh-events.jsonl"
MIN_ALLOWED = {"high": 3, "critical": 4}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
BLOCK_ACTIONS = ("block", "ban", "deny")
HEARTBEAT_SECONDS = 60
MAX_RECENT_KEYS = 500
IP_ALERT_WINDOW_SECONDS = 900
IP_RECENT_MAX = 2000

_LOCK = threading.Lock()
_FILE_LOCK = threading.Lock()
_QUEUE: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=2000)
_WORKER: Optional[threading.Thread] = None
_RECENT: List[str] = []
_IP_RECENT: Dict[str, float] = {}
_shutdown = threading.Event()


# ---- settings ---------------------------------------------------------

def enabled(store) -> bool:
    return store.get_bool("wazuh_enabled", False)


def min_severity(store) -> str:
    value = str(store.setting("wazuh_min_severity", "high") or "high").lower()
    return value if value in MIN_ALLOWED else "high"


def validate_events_file(value: Any) -> str:
    raw = str(value or "").strip() or DEFAULT_EVENTS_FILE
    path = Path(raw)
    if not path.is_absolute():
        raise ValueError("Wazuh events file must be an absolute path inside /var/log.")
    resolved = path.resolve()
    try:
        resolved.relative_to("/var/log")
    except ValueError as exc:
        raise ValueError("Wazuh events file must be inside /var/log.") from exc
    if resolved.is_dir():
        raise ValueError("Wazuh events file must be a file, not a folder.")
    return str(resolved)


def events_file(store) -> str:
    try:
        return validate_events_file(store.setting("wazuh_events_file", DEFAULT_EVENTS_FILE))
    except ValueError:
        return DEFAULT_EVENTS_FILE


def should_forward(severity: str, minimum: str) -> bool:
    rank = SEVERITY_RANK.get(str(severity or "").lower(), 0)
    return rank >= MIN_ALLOWED.get(str(minimum or "high").lower(), 3)


# ---- host details -----------------------------------------------------

def hostname() -> str:
    try:
        return socket.gethostname() or "nitro"
    except Exception:  # noqa: BLE001
        return "nitro"


def uptime_seconds() -> float:
    try:
        return float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0


def uptime_text(seconds: Optional[float] = None) -> str:
    total = int(uptime_seconds() if seconds is None else seconds)
    if total <= 0:
        return "unknown"
    days, rest = divmod(total, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def _version() -> str:
    try:
        from .. import __version__
        return str(__version__)
    except Exception:  # noqa: BLE001
        return ""


def _mitre_text(code: str) -> str:
    try:
        from ..sensors import taxonomy
        return taxonomy.mitre_text(str(code or "")) or ""
    except Exception:  # noqa: BLE001
        return ""


def _effective_severity(event: Dict[str, Any]) -> str:
    try:
        from . import telegram
        return telegram.effective_severity(event)
    except Exception:  # noqa: BLE001
        stored = str(event.get("severity") or "").lower()
        return stored if stored in SEVERITY_RANK else "low"


def _timestamp(event: Dict[str, Any]) -> str:
    ts = str(event.get("ts") or "").strip()
    if ts:
        return ts
    try:
        epoch = float(event.get("epoch") or time.time())
    except (TypeError, ValueError):
        epoch = time.time()
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _action(event: Dict[str, Any]) -> str:
    enforcement = str(event.get("enforcement") or "").lower()
    if enforcement == "ban":
        return "banned"
    if enforcement in BLOCK_ACTIONS:
        return "blocked"
    return "detected"


def _evidence(event: Dict[str, Any]) -> str:
    parts = [f"log_source={event.get('source') or 'unknown'}"]
    if event.get("rule_ref"):
        parts.append(f"rule_ref={event.get('rule_ref')}")
    if event.get("user_agent"):
        parts.append(f"user_agent={str(event.get('user_agent'))[:300]}")
    parts.append(f"event_id={event.get('id') or event.get('epoch') or 'n/a'}")
    if event.get("method") or event.get("status"):
        parts.append(f"request={event.get('method') or ''} {event.get('status') or ''}".strip())
    return "; ".join(parts)[:1500]


def _base_payload(event_type: str) -> Dict[str, Any]:
    seconds = uptime_seconds()
    return {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "nitro_schema": "1.0",
        "nitro_event_type": event_type,
        "nitro_hostname": hostname(),
        "nitro_uptime": uptime_text(seconds),
        "nitro_uptime_seconds": int(seconds),
        "nitro_version": _version(),
    }


def format_event(event: Dict[str, Any], event_type: str = "alert") -> Dict[str, Any]:
    """Build a flat JSON object that the Wazuh JSON decoder can index."""
    severity = _effective_severity(event)
    code = str(event.get("attack_code") or "NITRO")
    enforcement = str(event.get("enforcement") or "").lower() or "detect"
    attack = str(event.get("attack") or code)
    raw = str(event.get("raw") or "")
    payload = _base_payload(event_type)
    payload.update({
        "timestamp": _timestamp(event),
        "nitro_event_id": event.get("id") or event.get("epoch"),
        "nitro_epoch": event.get("epoch"),
        "nitro_severity": severity,
        "nitro_attack_code": code,
        "nitro_attack": attack,
        "nitro_action": _action(event),
        "nitro_enforcement": enforcement,
        "nitro_source": str(event.get("source") or "unknown"),
        "nitro_srcip": str(event.get("ip") or ""),
        "nitro_country": str(event.get("country") or ""),
        "nitro_cc": str(event.get("cc") or ""),
        "nitro_city": str(event.get("city") or ""),
        "nitro_isp": str(event.get("isp") or ""),
        "nitro_os": str(event.get("os") or ""),
        "nitro_device": str(event.get("device") or ""),
        "nitro_method": str(event.get("method") or ""),
        "nitro_path": str(event.get("path") or ""),
        "nitro_target": str(event.get("target") or event.get("path") or ""),
        "nitro_status": event.get("status"),
        "nitro_rule_ref": str(event.get("rule_ref") or ""),
        "nitro_user_agent": str(event.get("user_agent") or "")[:512],
        "nitro_mitre": _mitre_text(code),
        "nitro_evidence": _evidence(event),
        "nitro_raw": raw[:4000],
    })
    return payload


def _heartbeat_payload() -> Dict[str, Any]:
    payload = _base_payload("status")
    payload.update({
        "nitro_severity": "info",
        "nitro_attack_code": "NITRO-STATUS",
        "nitro_attack": "Nitro host status",
        "nitro_action": "status",
        "nitro_enforcement": "none",
        "nitro_source": "nitro",
        "nitro_evidence": f"host={hostname()} uptime={uptime_text()} Nitro is running.",
        "nitro_raw": "",
    })
    return payload


def _test_payload() -> Dict[str, Any]:
    payload = _base_payload("test")
    payload.update({
        "nitro_severity": "high",
        "nitro_attack_code": "NITRO-TEST",
        "nitro_attack": "Nitro Wazuh integration test",
        "nitro_action": "test",
        "nitro_enforcement": "none",
        "nitro_source": "nitro",
        "nitro_srcip": "127.0.0.1",
        "nitro_target": hostname(),
        "nitro_evidence": f"Wazuh test event from {hostname()} uptime {uptime_text()}",
        "nitro_raw": f"Nitro Wazuh test event from {hostname()} uptime {uptime_text()}",
    })
    return payload


# ---- file writer ------------------------------------------------------

def _write_line(path: str, payload: Dict[str, Any]) -> None:
    line = json.dumps(payload, default=str, ensure_ascii=False, separators=(",", ":"))
    target = Path(path)
    with _FILE_LOCK:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")
            handle.flush()


def _record(db_path: str, ok: bool, error: str = "", count_event: bool = False) -> None:
    if not db_path:
        return
    try:
        from .store import Store
        with Store(Path(db_path)) as store:
            if ok:
                store.set_setting("wazuh_last_ok", str(int(time.time())))
                store.set_setting("wazuh_last_error", "")
                if count_event:
                    try:
                        sent = int(store.setting("wazuh_events_sent", "0") or 0) + 1
                    except (TypeError, ValueError):
                        sent = 1
                    store.set_setting("wazuh_events_sent", str(sent))
            else:
                store.set_setting("wazuh_last_error", (error or "Wazuh write failed")[:300])
    except Exception:  # noqa: BLE001
        pass


# ---- queue ------------------------------------------------------------

def _mark_recent(key: str) -> bool:
    if not key:
        return True
    global _RECENT
    with _LOCK:
        if key in _RECENT:
            return False
        if len(_RECENT) >= MAX_RECENT_KEYS:
            _RECENT = _RECENT[MAX_RECENT_KEYS // 2:]
        _RECENT.append(key)
        return True


def _ensure_worker() -> None:
    global _WORKER
    with _LOCK:
        if _WORKER is None or not _WORKER.is_alive():
            _WORKER = threading.Thread(target=_worker, name="wazuh-export", daemon=True)
            _WORKER.start()


def _worker() -> None:
    while not _shutdown.is_set():
        try:
            job = _QUEUE.get(timeout=1)
        except queue.Empty:
            continue
        except Exception:  # noqa: BLE001
            break
        try:
            _write_line(job["path"], job["payload"])
            _record(job["db"], True, count_event=True)
        except Exception as exc:  # noqa: BLE001
            _record(job["db"], False, f"{type(exc).__name__}: {exc}")
        finally:
            _QUEUE.task_done()


def _ip_seen_recently(ip: Any) -> bool:
    """True and refresh time when this source IP was sent within the window."""
    value = str(ip or "").strip()
    if not value:
        return False
    now = time.time()
    with _LOCK:
        stale = [key for key, stamp in _IP_RECENT.items()
                 if now - stamp >= IP_ALERT_WINDOW_SECONDS]
        for key in stale:
            _IP_RECENT.pop(key, None)
        if value in _IP_RECENT:
            return True
        _IP_RECENT[value] = now
        if len(_IP_RECENT) > IP_RECENT_MAX:
            oldest = min(_IP_RECENT, key=_IP_RECENT.get)
            _IP_RECENT.pop(oldest, None)
        return False


def _ip_unmark(ip: Any) -> None:
    value = str(ip or "").strip()
    if not value:
        return
    with _LOCK:
        _IP_RECENT.pop(value, None)


def _enqueue(store, key: str, path: str, payload: Dict[str, Any],
             ip: Any = "") -> None:
    if _ip_seen_recently(ip):
        return
    if not _mark_recent(key):
        return
    _ensure_worker()
    try:
        _QUEUE.put_nowait({"path": path, "payload": payload,
                           "db": str(getattr(store, "path", "") or "")})
    except queue.Full:
        _ip_unmark(ip)
        try:
            store.set_setting("wazuh_last_error",
                              "Wazuh export queue full; event dropped.")
        except Exception:  # noqa: BLE001
            pass


# ---- triggers ---------------------------------------------------------

def event_added(store, event: Dict[str, Any]) -> None:
    """Called after a new event is stored.  Same policy as Telegram:
    only high/critical block, ban or deny events, one per source IP per window."""
    try:
        if not enabled(store):
            return
        enforcement = str(event.get("enforcement") or "").lower()
        if enforcement not in BLOCK_ACTIONS:
            return
        severity = _effective_severity(event)
        if not should_forward(severity, min_severity(store)):
            return
        path = events_file(store)
        key = "event:" + str(event.get("raw_hash") or
                             f"{event.get('ip')}:{event.get('epoch')}:{event.get('attack_code')}")
        _enqueue(store, key, path, format_event(event, "alert"), event.get("ip"))
    except Exception:  # noqa: BLE001 - Wazuh failure must never break ingestion
        pass


def format_decision(candidate: Dict[str, Any], decision: Dict[str, Any],
                    event: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Build a Wazuh alert for a live block or ban applied by the Nitro agent."""
    banned = decision.get("action") in ("act", "act-fail2ban")
    detail = decision.get("detail") if isinstance(decision.get("detail"), dict) else {}
    applied: List[str] = []
    result = detail.get("result")
    if isinstance(result, dict):
        for name, record in result.items():
            if isinstance(record, dict) and record.get("applied"):
                applied.append({"firewall": "Firewall", "fail2ban": "Fail2ban",
                                "cloudflare": "Cloudflare"}.get(name, str(name)))
    if event is None:
        event = {
            "epoch": time.time(), "ip": candidate.get("ip", ""),
            "attack": decision.get("reason") or "Attack detected",
            "attack_code": ", ".join(sorted((candidate.get("codes") or {}).keys()))
            or "NITRO-AGENT",
            "severity": "high", "source": "nitro",
            "target": "server", "raw": decision.get("reason") or "",
        }
    payload = format_event(event, "alert")
    payload.update({
        "nitro_action": "banned" if banned else "blocked",
        "nitro_enforcement": "ban" if banned else "block",
        "nitro_agent_score": decision.get("score", candidate.get("score", 0)),
        "nitro_agent_band": str(decision.get("band") or candidate.get("band") or ""),
        "nitro_agent_action": str(decision.get("action") or ""),
    })
    response = ("Response applied: " + ", ".join(applied) if applied
                else "Response: local block recorded by the Nitro agent")
    evidence = str(payload.get("nitro_evidence") or "")
    payload["nitro_evidence"] = (evidence + "; " + response)[:1500]
    return payload


def _evidence_row(store, candidate: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    try:
        from . import telegram
        return telegram._evidence_row(store, candidate)
    except Exception:  # noqa: BLE001
        return None


def agent_action(store, candidate: Dict[str, Any], decision: Dict[str, Any]) -> None:
    """Called after the Nitro agent applies a live block or ban."""
    try:
        if not enabled(store):
            return
        if not decision.get("applied") or decision.get("dry_run"):
            return
        if decision.get("action") not in ("act", "act-fail2ban"):
            return
        row = _evidence_row(store, candidate)
        severity = _effective_severity(row) if row else "high"
        if not should_forward(severity, min_severity(store)):
            return
        path = events_file(store)
        key = (f"decision:{candidate.get('ip')}:"
               f"{candidate.get('last_seen') or int(time.time())}:"
               f"{decision.get('action')}")
        _enqueue(store, key, path, format_decision(candidate, decision, row),
                 candidate.get("ip"))
    except Exception:  # noqa: BLE001
        pass


def send_test(store) -> Dict[str, Any]:
    try:
        path = validate_events_file(store.setting("wazuh_events_file", DEFAULT_EVENTS_FILE))
        _write_line(path, _test_payload())
        _record(str(getattr(store, "path", "") or ""), True, count_event=True)
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"[:300]
        _record(str(getattr(store, "path", "") or ""), False, error)
        return {"ok": False, "error": error,
                "message": f"Could not write the Wazuh test event: {error}"}
    return {
        "ok": True,
        "path": path,
        "hostname": hostname(),
        "uptime": uptime_text(),
        "message": f"Test event written to {path} from {hostname()} (uptime {uptime_text()}).",
    }


def heartbeat_tick(db_path: Path, minimum_interval: int = HEARTBEAT_SECONDS) -> None:
    """Write a status event with hostname and uptime when one is due."""
    try:
        from .store import Store
        with Store(Path(db_path)) as store:
            if not enabled(store):
                return
            now = time.time()
            try:
                last = float(store.setting("wazuh_last_heartbeat", "0") or 0)
            except (TypeError, ValueError):
                last = 0.0
            if now - last < minimum_interval:
                return
            path = events_file(store)
            _write_line(path, _heartbeat_payload())
            store.set_setting("wazuh_last_heartbeat", str(int(now)))
            _record(str(store.path), True)
    except Exception as exc:  # noqa: BLE001
        try:
            from .store import Store
            with Store(Path(db_path)) as store:
                store.set_setting("wazuh_last_error", f"{type(exc).__name__}: {exc}"[:300])
        except Exception:  # noqa: BLE001
            pass


def heartbeat_loop(db_path: Path, interval: int = 30) -> None:
    while True:
        heartbeat_tick(db_path)
        time.sleep(interval)
