"""Telegram alerts for high/critical attack blocks and bans.

One alert is sent per source IP in a 15-minute window, so different URLs
from the same attacker do not flood Telegram while the first attack is
blocked at the host firewall.

Settings (stored in the settings table, admin only):
  telegram_enabled       "1" or "0"
  telegram_bot_token     Bot API token from @BotFather
  telegram_chat_ids      newline or comma separated chat IDs / @channels
  telegram_min_severity  "high" (high + critical) or "critical"

Alerts are sent as plain text through a small background queue, so a slow
Telegram API never delays log ingestion or a firewall block.
"""
from __future__ import annotations

import json
import queue
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

MAX_CHATS = 20
MAX_MESSAGE = 4000
MAX_RECENT_KEYS = 500
IP_ALERT_WINDOW_SECONDS = 900
IP_RECENT_MAX = 2000
CHAT_MIN_INTERVAL = 1.1
MAX_429_RETRIES = 5
MAX_RETRY_WAIT = 180

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
MIN_ALLOWED = {"high": 3, "critical": 4}
BLOCK_ACTIONS = ("block", "ban", "deny")

_CHAT_RE = re.compile(r"^(?:-?\d{5,20}|@[A-Za-z][A-Za-z0-9_]{3,63})$")
_LOCK = threading.Lock()
_QUEUE: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=500)
_WORKER: Optional[threading.Thread] = None
_RECENT: List[str] = []
_MAX_RECENT = 500
_IP_RECENT: Dict[str, float] = {}
_CHAT_LAST_SENT: Dict[str, float] = {}
_shutdown = threading.Event()


# ---- settings ---------------------------------------------------------

def enabled(store) -> bool:
    return store.get_bool("telegram_enabled", False)


def token(store) -> str:
    return str(store.setting("telegram_bot_token", "") or "").strip()


def parse_chats(value: Any) -> List[str]:
    if isinstance(value, (list, tuple)):
        items = [str(v) for v in value]
    else:
        items = re.split(r"[\s,;]+", str(value or ""))
    out: List[str] = []
    for raw in items:
        item = str(raw).strip()
        if not item:
            continue
        if item.startswith("https://t.me/") or item.startswith("http://t.me/"):
            item = "@" + item.rstrip("/").rsplit("/", 1)[1]
        if not _CHAT_RE.match(item):
            raise ValueError(
                "Chat IDs must be numeric IDs like -1001234567890 "
                "or public @channel names.")
        if item not in out:
            out.append(item)
    if len(out) > MAX_CHATS:
        raise ValueError(f"Use at most {MAX_CHATS} Telegram chats.")
    return out


def chat_ids(store) -> List[str]:
    try:
        return parse_chats(store.setting("telegram_chat_ids", ""))
    except ValueError:
        return []


def min_severity(store) -> str:
    value = str(store.setting("telegram_min_severity", "high") or "high").lower()
    return value if value in MIN_ALLOWED else "high"


def configured(store) -> bool:
    return bool(token(store) and chat_ids(store))


def should_alert(severity: str, minimum: str) -> bool:
    rank = SEVERITY_RANK.get(str(severity or "").lower(), 0)
    return rank >= MIN_ALLOWED.get(str(minimum or "high").lower(), 3)


# ---- severity & labels ------------------------------------------------

def effective_severity(event: Dict[str, Any]) -> str:
    """Best known severity for an event, never lower than the stored one."""
    stored = str(event.get("severity") or "").lower()
    best = stored if stored in SEVERITY_RANK else "low"
    code = str(event.get("attack_code") or "")
    source = str(event.get("source") or "").lower()
    try:
        from . import events as events_mod
        known = events_mod.ATTACK_BY_CODE.get(code)
        if known and SEVERITY_RANK.get(str(known[1]).lower(), 0) > SEVERITY_RANK.get(best, 0):
            best = str(known[1]).lower()
    except Exception:  # noqa: BLE001
        pass
    try:
        from ..rules import RULES
        key = code[:-4] if code.endswith("-001") else code
        for rule in RULES:
            rid = rule.id[:-4] if rule.id.endswith("-001") else rule.id
            if rid == key:
                sev = str(getattr(rule, "severity", "") or "").lower()
                if SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(best, 0):
                    best = sev
                break
    except Exception:  # noqa: BLE001
        pass
    if source == "modsecurity" or code.startswith("WAF-"):
        try:
            from .events import classify
            _c, _n, sev = classify(str(event.get("path") or ""), "",
                                   str(event.get("raw") or ""))
            sev = str(sev or "").lower()
            if SEVERITY_RANK.get(sev, 0) > SEVERITY_RANK.get(best, 0):
                best = sev
        except Exception:  # noqa: BLE001
            pass
    return best


def _mitre_text(code: str) -> Tuple[str, str]:
    """Return (tactic/technique text, reference URL) without network calls."""
    text = ""
    try:
        from ..sensors import taxonomy
        text = taxonomy.mitre_text(str(code or "")) or ""
    except Exception:  # noqa: BLE001
        text = ""
    url = ""
    match = re.search(r"\b(T\d{4}(?:\.\d{3})?)\b", text)
    if match:
        url = "https://attack.mitre.org/techniques/" + match.group(1).replace(".", "/") + "/"
    return text, url


def _fmt_time(epoch: Any) -> str:
    try:
        value = float(epoch)
    except (TypeError, ValueError):
        value = time.time()
    utc = datetime.fromtimestamp(value, timezone.utc)
    mm = utc.astimezone(timezone(timedelta(hours=6, minutes=30)))
    return f"{utc:%Y-%m-%d %H:%M:%S} UTC / {mm:%Y-%m-%d %H:%M:%S} Myanmar"


def _hostname() -> str:
    try:
        return socket.gethostname() or "Nitro server"
    except Exception:  # noqa: BLE001
        return "Nitro server"


def _attack_url(event: Dict[str, Any]) -> str:
    raw = str(event.get("raw") or "")
    found = re.search(r"https?://[^\s\"'<>]+", raw)
    if found:
        return found.group(0)[:500]
    path = str(event.get("path") or event.get("target") or "").strip()
    return path[:500] or "Not recorded in the log"


def _clip(text: str, limit: int) -> str:
    text = str(text or "").strip()
    if len(text) <= limit:
        return text
    return text[:limit - 20].rstrip() + "\n... [log cut]"


def _ip_seen_recently(ip: Any) -> bool:
    """True and refresh time when this source IP was alerted within the window."""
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


def _finish(lines: List[str]) -> str:
    text = "\n".join(lines)
    if len(text) > MAX_MESSAGE:
        text = text[:MAX_MESSAGE - 20].rstrip() + "\n... [message cut]"
    return text


def format_event(event: Dict[str, Any], action: str = "BLOCKED",
                 extra_lines: Optional[List[str]] = None) -> str:
    """Plain-language alert with date, source, destination, target,
    behavior, attack log, URL, MITRE method and evidence."""
    severity = effective_severity(event).upper()
    code = str(event.get("attack_code") or "UNKNOWN")
    attack = str(event.get("attack") or "Security rule match")
    ip = str(event.get("ip") or "unknown")
    geo = [str(v) for v in (event.get("country"), event.get("cc"),
                            event.get("city"), event.get("isp")) if v]
    geo_text = " (" + ", ".join(geo) + ")" if geo else ""
    target = str(event.get("target") or event.get("path") or "Not recorded")
    method = str(event.get("method") or "")
    status = event.get("status")
    method_text = " ".join(x for x in (method, str(status) if status else "")
                           if x)
    if method_text:
        target = f"{target} [{method_text}]"
    mitre, mitre_url = _mitre_text(code)
    behavior = f"{attack} was detected. The source was {action.lower()}."
    lines = [
        f"NITRO {severity} SECURITY ALERT",
        f"Action: {action}",
        f"Attack: {attack} ({code})",
        f"Time: {_fmt_time(event.get('epoch') or event.get('ts'))}",
        f"Source: {ip}{geo_text}",
        f"Destination: {_hostname()}",
        f"Target: {target}",
        f"Behavior: {behavior}",
        f"Attack URL: {_attack_url(event)}",
        f"MITRE ATT&CK: {mitre or 'No mapping for this code'}",
    ] + ([f"MITRE reference: {mitre_url}"] if mitre_url else [])
    if extra_lines:
        lines.extend(extra_lines)
    evidence = ["Evidence:"]
    source = str(event.get("source") or "unknown")
    evidence.append(f"- Log source: {source}")
    if event.get("rule_ref"):
        evidence.append(f"- Rule / signature: {event.get('rule_ref')}")
    if event.get("user_agent"):
        evidence.append(f"- User agent: {str(event.get('user_agent'))[:200]}")
    evidence.append(f"- Event ID: {event.get('id') or event.get('epoch') or 'n/a'}")
    lines.extend(evidence)
    raw = str(event.get("raw") or "").strip()
    lines.append("Attack log:")
    lines.append(_clip(raw, 1100) if raw else "No raw log was stored with this event.")
    return _finish(lines)


def format_decision(candidate: Dict[str, Any], decision: Dict[str, Any],
                    event: Optional[Dict[str, Any]]) -> str:
    action = "BANNED" if decision.get("action") in ("act", "act-fail2ban") else "BLOCKED"
    detail = decision.get("detail") if isinstance(decision.get("detail"), dict) else {}
    applied: List[str] = []
    result = detail.get("result")
    if isinstance(result, dict):
        for name, record in result.items():
            if isinstance(record, dict) and record.get("applied"):
                applied.append({"firewall": "Firewall",
                                "fail2ban": "Fail2ban",
                                "cloudflare": "Cloudflare"}.get(name, str(name)))
    extra = [f"Agent decision: score {decision.get('score', candidate.get('score', 0))} "
             f"({decision.get('band', candidate.get('band', ''))})"]
    if applied:
        extra.append("Response applied: " + ", ".join(applied))
    else:
        extra.append("Response: local block recorded by the Nitro agent")
    if event is None:
        event = {
            "epoch": time.time(), "ip": candidate.get("ip", ""),
            "attack": decision.get("reason") or "Attack detected",
            "attack_code": ", ".join(sorted((candidate.get("codes") or {}).keys()))
            or "NITRO-AGENT",
            "severity": "high", "source": "nitro",
            "target": "server", "raw": decision.get("reason") or "",
        }
    return format_event(event, action=action, extra_lines=extra)


# ---- transport --------------------------------------------------------

def _post(url: str, data: Dict[str, Any], timeout: int = 10) -> Dict[str, Any]:
    body = urllib.parse.urlencode(data).encode("utf-8")
    request = urllib.request.Request(url, data=body, method="POST")
    request.add_header("Content-Type", "application/x-www-form-urlencoded")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read().decode("utf-8", "replace")
    try:
        return json.loads(raw) if raw else {}
    except ValueError:
        return {}


def _wait_chat_slot(chat: str) -> None:
    """Keep one message per chat spaced out so Telegram does not rate limit."""
    with _LOCK:
        last = _CHAT_LAST_SENT.get(chat, 0.0)
    wait = CHAT_MIN_INTERVAL - (time.time() - last)
    if wait > 0:
        time.sleep(wait)


def _send_once(bot_token: str, chat: str, text: str,
               timeout: int = 10) -> Tuple[bool, str, float]:
    """Send one message. Returns (ok, error, retry_after_seconds)."""
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    try:
        reply = _post(url, {"chat_id": chat, "text": text,
                            "disable_web_page_preview": "true"}, timeout=timeout)
    except urllib.error.HTTPError as exc:
        description = ""
        retry_after = 0.0
        try:
            body = json.loads(exc.read().decode("utf-8", "replace"))
            if isinstance(body, dict):
                description = str(body.get("description", "") or "")
                params = body.get("parameters")
                if isinstance(params, dict):
                    retry_after = float(params.get("retry_after") or 0)
        except Exception:  # noqa: BLE001
            description = exc.reason or ""
        error = f"Telegram HTTP {exc.code}: {description or 'request failed'}"
        return False, error.replace(bot_token, "[bot-token]")[:300], retry_after
    except Exception as exc:  # noqa: BLE001
        error = f"{type(exc).__name__}: {exc}"
        return False, error.replace(bot_token, "[bot-token]")[:300], 0.0
    if not isinstance(reply, dict) or not reply.get("ok"):
        description = reply.get("description", "Telegram rejected the message."
                      ) if isinstance(reply, dict) else "Bad reply."
        return False, str(description).replace(bot_token, "[bot-token]")[:300], 0.0
    return True, "", 0.0


def send_message(bot_token: str, chat: str, text: str,
                 timeout: int = 10) -> Tuple[bool, str]:
    """Send one message now, with no retry (used by the Settings test)."""
    _wait_chat_slot(chat)
    ok, error, retry_after = _send_once(bot_token, chat, text, timeout=timeout)
    if ok:
        with _LOCK:
            _CHAT_LAST_SENT[chat] = time.time()
        return True, ""
    if retry_after > 0:
        error = f"{error} (retry after {int(retry_after)}s)"
    return False, error


def send_test(store) -> Dict[str, Any]:
    bot_token = token(store)
    chats = chat_ids(store)
    if not bot_token:
        return {"ok": False, "error": "Save a Telegram bot token first."}
    if not chats:
        return {"ok": False, "error": "Add at least one Telegram chat ID first."}
    text = ("Nitro test alert\n"
            f"Time: {_fmt_time(time.time())}\n"
            f"Destination: {_hostname()}\n"
            "If you see this message, high and critical attack block/ban alerts will arrive here.")
    sent = 0
    errors: List[str] = []
    for chat in chats:
        ok, error = send_message(bot_token, chat, text)
        if ok:
            sent += 1
        else:
            errors.append(f"{chat}: {error}")
    if errors:
        store.set_setting("telegram_last_error", " ".join(errors)[:300])
    if sent:
        store.set_setting("telegram_last_ok", str(int(time.time())))
        store.set_setting("telegram_last_error", "" if not errors else "; ".join(errors)[:300])
    message = (f"Test message sent to {sent} of {len(chats)} chat(s)."
               if sent == len(chats)
               else f"Sent to {sent} of {len(chats)} chat(s). " + "; ".join(errors))
    return {"ok": sent > 0 and not errors, "sent": sent, "total": len(chats),
            "message": message, "error": "; ".join(errors)}


# ---- queue ------------------------------------------------------------

def _mark_recent(key: str) -> bool:
    """False when this key was already queued or sent in this process."""
    if not key:
        return True
    global _RECENT
    with _LOCK:
        if key in _RECENT:
            return False
        if len(_RECENT) >= _MAX_RECENT:
            _RECENT = _RECENT[_MAX_RECENT // 2 :]
        _RECENT.append(key)
        return True


def _ensure_worker() -> None:
    global _WORKER
    with _LOCK:
        if _WORKER is None or not _WORKER.is_alive():
            _WORKER = threading.Thread(target=_worker, name="telegram-alerts", daemon=True)
            _WORKER.start()


def _ip_unmark(ip: Any) -> None:
    value = str(ip or "").strip()
    if not value:
        return
    with _LOCK:
        _IP_RECENT.pop(value, None)


def _enqueue(store, key: str, text: str, ip: Any = "") -> None:
    bot_token = token(store)
    chats = chat_ids(store)
    if not bot_token or not chats:
        return
    if _ip_seen_recently(ip):
        return
    if not _mark_recent(key):
        return
    job = {"token": bot_token, "chats": chats, "pending": chats,
           "text": text, "attempts": 0,
           "db": str(getattr(store, "path", "") or "")}
    _ensure_worker()
    try:
        _QUEUE.put_nowait(job)
    except queue.Full:
        _ip_unmark(ip)


def _record_result(db_path: str, sent: int, errors: List[str]) -> None:
    if not db_path:
        return
    try:
        from pathlib import Path
        from .store import Store
        with Store(Path(db_path)) as store:
            if sent:
                store.set_setting("telegram_last_ok", str(int(time.time())))
            if errors:
                store.set_setting("telegram_last_error", "; ".join(errors)[:300])
            elif sent:
                store.set_setting("telegram_last_error", "")
    except Exception:  # noqa: BLE001
        pass


def _worker() -> None:
    while not _shutdown.is_set():
        try:
            job = _QUEUE.get(timeout=1)
        except queue.Empty:
            continue
        except Exception:
            break
        sent = 0
        errors: List[str] = []
        retry: List[str] = []
        max_wait = 0.0
        try:
            wait = float(job.get("ready_at") or 0) - time.time()
            if wait > 0 and _shutdown.wait(wait):
                break
            for chat in job.get("pending") or job["chats"]:
                _wait_chat_slot(chat)
                ok, error, retry_after = _send_once(job["token"], chat, job["text"])
                if ok:
                    with _LOCK:
                        _CHAT_LAST_SENT[chat] = time.time()
                    sent += 1
                elif retry_after > 0 or "HTTP 429" in error:
                    retry.append(chat)
                    max_wait = max(max_wait, retry_after)
                else:
                    errors.append(f"{chat}: {error}")
            if retry:
                attempts = int(job.get("attempts") or 0) + 1
                if attempts <= MAX_429_RETRIES:
                    job["attempts"] = attempts
                    job["pending"] = retry
                    job["ready_at"] = time.time() + min(
                        max(max_wait, 1.0), MAX_RETRY_WAIT)
                    try:
                        _QUEUE.put_nowait(job)
                    except queue.Full:
                        errors.append("Telegram queue full; retry dropped")
                else:
                    errors.append(
                        f"Telegram HTTP 429: retry_after {int(max_wait)}s "
                        f"(gave up after {attempts} tries)")
            if sent or errors:
                _record_result(job.get("db", ""), sent, errors)
        except Exception:  # noqa: BLE001
            pass
        finally:
            _QUEUE.task_done()


# ---- triggers ---------------------------------------------------------

def event_added(store, event: Dict[str, Any]) -> None:
    """Called after a new event is stored. Sends only high/critical blocks."""
    try:
        if not enabled(store) or not configured(store):
            return
        enforcement = str(event.get("enforcement") or "").lower()
        if enforcement not in BLOCK_ACTIONS:
            return
        severity = effective_severity(event)
        if not should_alert(severity, min_severity(store)):
            return
        key = "event:" + str(event.get("raw_hash") or
                             f"{event.get('ip')}:{event.get('epoch')}:{event.get('attack_code')}")
        action = "BANNED" if enforcement == "ban" else "BLOCKED"
        _enqueue(store, key, format_event(event, action=action), event.get("ip"))
    except Exception:  # noqa: BLE001 - alert failure must never break ingestion
        pass


def _evidence_row(store, candidate: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    ip = str(candidate.get("ip") or "")
    if not ip:
        return None
    rows: List[Dict[str, Any]] = []
    ids = [i for i in (candidate.get("evidence_ids") or [])
           if isinstance(i, int) and not isinstance(i, bool)][:10]
    try:
        if ids:
            marks = ",".join("?" for _ in ids)
            rows = [dict(r) for r in store.db.execute(
                f"SELECT * FROM events WHERE ip=? AND id IN ({marks})",
                (ip, *ids)).fetchall()]
        if not rows:
            rows = [dict(r) for r in store.db.execute(
                "SELECT * FROM events WHERE ip=? ORDER BY epoch DESC LIMIT 50",
                (ip,)).fetchall()]
    except Exception:  # noqa: BLE001
        return None
    if not rows:
        return None
    rows.sort(key=lambda r: (SEVERITY_RANK.get(effective_severity(r), 0),
                             float(r.get("epoch") or 0)), reverse=True)
    return rows[0]


def agent_action(store, candidate: Dict[str, Any], decision: Dict[str, Any]) -> None:
    """Called after the Nitro agent applies a live block or ban."""
    try:
        if not enabled(store) or not configured(store):
            return
        if not decision.get("applied") or decision.get("dry_run"):
            return
        if decision.get("action") not in ("act", "act-fail2ban"):
            return
        row = _evidence_row(store, candidate)
        severity = effective_severity(row) if row else "high"
        if not should_alert(severity, min_severity(store)):
            return
        key = f"decision:{candidate.get('ip')}:{candidate.get('last_seen') or int(time.time())}:{decision.get('action')}"
        _enqueue(store, key, format_decision(candidate, decision, row),
                 candidate.get("ip"))
    except Exception:  # noqa: BLE001
        pass