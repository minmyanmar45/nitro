"""HTTP console for Nitro. Standard library only."""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import shutil
import ssl
import subprocess
import threading
import time
import traceback
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from .. import __version__, ai, nginx as nginx_mod
from ..config import load_config
from . import osactivity
from . import network_settings
from . import advisor, agent, auth, control, events, firewall, firewall_rules, honeypot, intel, mitre, patch, scanner, useraudit, monitor, cloudflare, webservers, telegram, wazuh
from .store import Store

STATIC = Path(__file__).parent / "static"
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; "
       "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'")
PUBLIC = {"/", "/static/app.css", "/static/layout.css", "/static/app.js", "/api/login", "/metrics"}
# A neutral cookie name, so the response does not name the software.
SESSION_COOKIE = "sid"
LOGIN_LIMIT = 60
LOGIN_WINDOW = 60
HONEYPOT_LIMIT = 20
HONEYPOT_WINDOW = 60
RATE_LIMIT_MAX_IPS = 10000

def _bound_rate_limit(bucket: Dict[str, List[float]], now: float,
                      window: int) -> None:
    # Drop expired timestamps and remove empty entries.
    for ip in list(bucket):
        bucket[ip] = [t for t in bucket[ip] if now - t < window]
        if not bucket[ip]:
            del bucket[ip]
    # Keep the table bounded under load.
    if len(bucket) > RATE_LIMIT_MAX_IPS:
        oldest = sorted(bucket.items(),
                        key=lambda item: max(item[1]) if item[1] else 0)
        for ip, _ in oldest[:len(bucket) - RATE_LIMIT_MAX_IPS]:
            del bucket[ip]
_LOGIN_LOCK = threading.Lock()
_LOGIN_ATTEMPTS: Dict[str, List[float]] = {}
_HONEYPOT_ATTEMPTS: Dict[str, List[float]] = {}
_HONEYPOT_LOCK = threading.Lock()

def _honeypot_allowed(ip: str) -> bool:
    now = time.time()
    with _HONEYPOT_LOCK:
        _bound_rate_limit(_HONEYPOT_ATTEMPTS, now, HONEYPOT_WINDOW)
        times = [t for t in _HONEYPOT_ATTEMPTS.get(ip, []) if now - t < HONEYPOT_WINDOW]
        if len(times) >= HONEYPOT_LIMIT:
            _HONEYPOT_ATTEMPTS[ip] = times
            return False
        times.append(now)
        _HONEYPOT_ATTEMPTS[ip] = times
        return True

def _login_allowed(ip: str) -> bool:
    now = time.time()
    with _LOGIN_LOCK:
        _bound_rate_limit(_LOGIN_ATTEMPTS, now, LOGIN_WINDOW)
        times = [t for t in _LOGIN_ATTEMPTS.get(ip, []) if now - t < LOGIN_WINDOW]
        if len(times) >= LOGIN_LIMIT:
            _LOGIN_ATTEMPTS[ip] = times
            return False
        times.append(now)
        _LOGIN_ATTEMPTS[ip] = times
        return True

CACHE_LOCK = threading.Lock()
POSTURE_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
POSTURE_TTL = 60
POSTURE_RUNNING = set()
POSTURE_GENERATION = 0


def cached_posture(store: Store) -> Dict[str, Any]:
    """Return last known audit immediately; one independent worker refreshes it."""
    key = str(store.path.resolve())
    with CACHE_LOCK:
        stamp, value = POSTURE_CACHE.get(key, (0.0, {}))
        if time.time() - stamp >= POSTURE_TTL and key not in POSTURE_RUNNING:
            POSTURE_RUNNING.add(key)
            generation = POSTURE_GENERATION
            def refresh_posture():
                try:
                    with Store(Path(key)) as background_store:
                        fresh = scanner.posture(background_store)
                    with CACHE_LOCK:
                        if generation == POSTURE_GENERATION:
                            POSTURE_CACHE[key] = (time.time(), fresh)
                except Exception:
                    # Retain the last successful audit and retry on a later poll.
                    pass
                finally:
                    with CACHE_LOCK:
                        POSTURE_RUNNING.discard(key)
            threading.Thread(target=refresh_posture, name="host-audit", daemon=True).start()
        return value


def clear_posture_cache() -> None:
    global POSTURE_GENERATION
    with CACHE_LOCK:
        POSTURE_GENERATION += 1
        POSTURE_CACHE.clear()


def ai_config(store: Store) -> Dict[str, Any]:
    cfg = load_config()
    key = store.setting("ai_api_key", "")
    if key:
        cfg["ai"]["api_key"] = key
        cfg["ai"]["enabled"] = True
    for field in ("ai_base_url", "ai_model"):
        value = store.setting(field, "")
        if value:
            cfg["ai"][field.replace("ai_", "")] = value
    return cfg


def flags(store: Store) -> Dict[str, Any]:
    return {"monitor_log_paths": store.setting("monitor_log_paths", ""),
        "dry_run": store.get_bool("dry_run", False),
        "auto_block": store.get_bool("auto_block", False),
        "ban_minutes": int(store.setting("ban_minutes", "129600") or 129600),
        "vt": bool(intel.vt_key(store)),
        "ai": ai.is_available(ai_config(store)),
        "demo": store.get_bool("demo_mode", False),
        "agent_mode": agent.mode(store),
        "telegram_enabled": telegram.enabled(store),
        "telegram_token": bool(telegram.token(store)),
        "telegram_chat_ids": "\n".join(telegram.chat_ids(store)),
        "telegram_min_severity": telegram.min_severity(store),
        "telegram_last_error": store.setting("telegram_last_error", ""),
        "telegram_last_ok": store.setting("telegram_last_ok", ""),
        "wazuh_enabled": wazuh.enabled(store),
        "wazuh_min_severity": wazuh.min_severity(store),
        "wazuh_events_file": wazuh.events_file(store),
        "wazuh_last_error": store.setting("wazuh_last_error", ""),
        "wazuh_last_ok": store.setting("wazuh_last_ok", ""),
        "wazuh_events_sent": store.setting("wazuh_events_sent", "0"),
        "wazuh_hostname": wazuh.hostname(),
        "wazuh_uptime": wazuh.uptime_text(),
    }


class ConsoleHTTPServer(ThreadingHTTPServer):
    """Do TLS handshakes in bounded handler threads, never in the accept loop."""
    daemon_threads = True
    request_queue_size = 128
    ssl_context = None

    def __init__(self, *args, **kwargs):
        self._connections = threading.BoundedSemaphore(64)
        super().__init__(*args, **kwargs)

    def get_request(self):
        sock, address = super().get_request()
        if self.ssl_context is not None:
            sock = self.ssl_context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
        return sock, address

    def process_request(self, request, client_address):
        if not self._connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connections.release()

    def handle_error(self, request, client_address):
        import sys
        if isinstance(sys.exc_info()[1], (ssl.SSLError, TimeoutError, ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # A remote caller must not learn the software name or its version from a
    # response header. Only the honeypot decoy sends a fake banner.
    server_version = "Defense console"
    sys_version = ""

    def send_header(self, keyword, value):
        if keyword.lower() == "server" and not getattr(self, "reveal_server", False):
            return
        super().send_header(keyword, value)

    def setup(self):
        if isinstance(self.request, ssl.SSLSocket):
            self.request.settimeout(10)
            self.request.do_handshake()
        super().setup()
        self.connection.settimeout(30)

    @property
    def client_ip(self) -> str:
        # Only a loopback reverse proxy may supply this header. nginx sets it
        # from its real-IP module, never directly from an untrusted visitor header.
        peer = self.client_address[0]
        try:
            if ipaddress.ip_address(peer).is_loopback:
                supplied = self.headers.get("X-Real-IP", "")
                if supplied:
                    return str(ipaddress.ip_address(supplied))
        except ValueError:
            pass
        return peer

    @property
    def secure_request(self) -> bool:
        if isinstance(self.connection, ssl.SSLSocket):
            return True
        return (ipaddress.ip_address(self.client_address[0]).is_loopback and
                self.headers.get("X-Forwarded-Proto", "") == "https")

    @property
    def cookie_path(self) -> str:
        if ipaddress.ip_address(self.client_address[0]).is_loopback and self.headers.get("X-Forwarded-Prefix", "") == "/nitro":
            return "/nitro/"
        return "/"

    # ---- plumbing -----------------------------------------------------
    @property
    def store(self) -> Store:
        return Store(self.server.db_path)          # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: Any) -> None:
        if os.environ.get("NITRO_HTTP_LOG"):
            super().log_message(fmt, *args)

    def _headers(self, code: int, content_type: str, length: int, extra: Optional[Dict[str, str]] = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy",
                         "geolocation=(), microphone=(), camera=(), payment=()")
        self.send_header("X-Permitted-Cross-Domain-Policies", "none")
        self.send_header("Content-Security-Policy", CSP)
        if isinstance(self.connection, ssl.SSLSocket):
            self.send_header("Strict-Transport-Security",
                             "max-age=31536000; includeSubDomains")
        if not extra or "Cache-Control" not in extra:
            self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()

    def send_bytes(self, body: bytes, content_type: str, code: int = 200,
                   extra: Optional[Dict[str, str]] = None) -> None:
        import gzip
        extra = dict(extra or {})
        encodings = (self.headers.get('Accept-Encoding') or '').lower()
        accepts_gzip = any(part.strip().split(';')[0] == 'gzip' and
            not re.search(r';\s*q=0(?:\.0*)?(?:\s|$)', part) for part in encodings.split(','))
        if len(body) >= 1024 and accepts_gzip and code == 200:
            body = gzip.compress(body, compresslevel=4, mtime=0)
            extra['Content-Encoding'] = 'gzip'
        extra['Vary'] = 'Accept-Encoding'
        self._headers(code, content_type, len(body), extra)
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, data: Any, code: int = 200,
                  extra: Optional[Dict[str, str]] = None) -> None:
        self.send_bytes(json.dumps(data, default=str).encode("utf-8"),
                        "application/json; charset=utf-8", code, extra)

    def body_json(self) -> Dict[str, Any]:
        # POST framing is consumed once before dispatch, even if authorization
        # or a no-body endpoint returns early on an HTTP/1.1 connection.
        return getattr(self, "_request_json", {})

    def query(self) -> Dict[str, str]:
        return {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}

    def cookie(self, name: str) -> str:
        raw = self.headers.get("Cookie") or ""
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:  # noqa: BLE001 - a broken cookie must not crash
            return ""
        return jar[name].value if name in jar else ""

    def current(self) -> Optional[Dict[str, Any]]:
        with self.store as store:
            return auth.session(store, self.cookie(SESSION_COOKIE))

    def require(self, admin: bool = False) -> Optional[Dict[str, Any]]:
        user = self.current()
        if not user:
            self.send_json({"error": "Login required."}, 401)
            return None
        if user["must_change"]:
            self.send_json({"error": "Change the password before you continue.",
                            "must_change": True}, 403)
            return None
        if admin and not user["admin"]:
            self.send_json({"error": "Admin rights are needed."}, 403)
            return None
        return user

    def check_csrf(self, user: Dict[str, Any]) -> bool:
        token = self.headers.get("X-CSRF-Token") or ""
        if not hmac.compare_digest(token, user["csrf"]):
            self.send_json({"error": "Bad CSRF token. Reload the page."}, 403)
            return False
        return True

    # ---- routing ------------------------------------------------------
    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        try:
            if path in ("/", "/index.html"):
                body = (STATIC / "index.html").read_bytes()
                return self.send_bytes(body, "text/html; charset=utf-8")
            if path.startswith("/static/"):
                name = path.rsplit("/", 1)[-1]
                if name not in ("app.css", "layout.css", "app.js", "firewall-workspace.js", "mark.svg"):
                    return self.send_json({"error": "Not found."}, 404)
                mime = {"app.css": "text/css", "layout.css": "text/css", "app.js": "text/javascript", "firewall-workspace.js": "text/javascript", "mark.svg": "image/svg+xml"}[name]
                body = (STATIC / name).read_bytes()
                etag = '"' + hashlib.sha256(body).hexdigest()[:24] + '"'
                extra = {'ETag': etag, 'Cache-Control': 'public, max-age=0, must-revalidate'}
                if self.headers.get('If-None-Match') == etag:
                    return self.send_bytes(b'', mime, 304, extra)
                return self.send_bytes(body, mime + "; charset=utf-8", extra=extra)
            route = GET_ROUTES.get(path)
            if route:
                return route(self)
            return self.send_json({"error": "Not found."}, 404)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError):
            # Navigation can cancel a read while its bounded query finishes.
            return
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            return self.send_json({"error": "Internal error. See the server log."}, 500)

    def do_POST(self) -> None:  # noqa: N802
        self._request_json = {}
        lengths = self.headers.get_all("Content-Length", [])
        try:
            if self.headers.get("Transfer-Encoding") or len(lengths) > 1:
                raise ValueError("Unsupported request framing")
            length = int(lengths[0]) if lengths else 0
            if not 0 <= length <= 1_000_000:
                raise ValueError("Invalid request length")
        except ValueError:
            self.close_connection = True
            return self.send_json({"error": "Invalid request framing."}, 400,
                                  extra={"Connection": "close"})
        raw = self.rfile.read(length) if length else b""
        if len(raw) != length:
            self.close_connection = True
            return self.send_json({"error": "Incomplete request body."}, 400,
                                  extra={"Connection": "close"})
        if raw:
            try:
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    return self.send_json({"error": "A JSON object is required."}, 400)
                self._request_json = data
            except (json.JSONDecodeError, UnicodeDecodeError):
                return self.send_json({"error": "Invalid JSON request body."}, 400)
        path = urlparse(self.path).path
        try:
            # A write can change what the next status poll should show.
            if path.startswith(("/api/agent", "/api/ban", "/api/settings")):
                with self.store as store:
                    agent.clear_evaluate_cache(store)
            route = POST_ROUTES.get(path)
            if route:
                try:
                    return route(self)
                finally:
                    from . import statuscache
                    statuscache.invalidate(self.server.db_path)
            return self.send_json({"error": "Not found."}, 404)
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            return self.send_json({"error": "Internal error. See the server log."}, 500)


# ---- GET endpoints ----------------------------------------------------

def api_me(handler: Handler) -> None:
    with handler.store as store:
        user = auth.session(store, handler.cookie(SESSION_COOKIE))
        if not user:
            return handler.send_json({"authenticated": False, "must_change": False}, 401)
        return handler.send_json({
            "authenticated": True, "must_change": user["must_change"],
            "user": {"username": user["username"], "admin": user["admin"]},
            "csrf": user["csrf"], "flags": flags(store), "version": __version__,
        })


def api_summary(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    query = handler.query()
    try:
        hours = max(1, min(24 * 30, int(query.get("hours", "24") or 24)))
    except (ValueError, TypeError):
        return handler.send_json({"error": "Hours must be an integer."}, 400)
    with handler.store as store:
        since = time.time() - hours * 3600
        state = cached_posture(store)
        summary = store.summary(since)
        return handler.send_json({
            "hours": hours,
            "summary": summary,
            "advice": advisor.advice(store, state) if state else [],
            "host_pending": not bool(state),
            "flags": flags(store),
            "feeds": store.list_feeds(),
            "feed_total": store.feed_total(),
            "bans": store.list_bans()[:200],
            "ban_counts": store.ban_counts(),
            "country_blocks": firewall.country_blocks(store),
            "host": {
                "os": (state.get("os") or {}).get("name", ""),
                "kernel": (state.get("os") or {}).get("kernel", ""),
                "pending": state.get("security_pending", 0),
                "ports": len(state.get("ports") or []),
                "services": len(state.get("services") or []),
                "tools": {k: state.get("tools", {}).get(k) for k in (
                    "ufw_active", "fail2ban_active", "modsecurity", "apparmor",
                    "unattended_upgrades", "reboot_required")},
                "cves": len(state.get("cves") or []),
            },
            "attacks": events.ATTACKS,
        })


def api_overview(handler: Handler) -> None:
    if not handler.require():
        return
    from . import dashboard
    try:
        result = dashboard.read(handler.server.db_path, handler.query().get('hours', '24'))
    except (ValueError, TypeError):
        return handler.send_json({'error': 'Hours must be a number.'}, 400)
    with handler.store as store:
        result['flags'] = flags(store)
    return handler.send_json(result)


def api_events(handler: Handler) -> None:
    if not handler.require():return
    from . import activity
    try:
        with handler.store as store:result=activity.events_page(store,handler.query())
        return handler.send_json(result)
    except (ValueError,TypeError) as exc:return handler.send_json({'error':str(exc)},400)


def api_event_detail(handler: Handler) -> None:
    if not handler.require(): return
    try:
        event_id = int(handler.query().get('id', '0'))
        if not 0 < event_id <= 9223372036854775807: raise ValueError()
    except ValueError:
        return handler.send_json({'error': 'Invalid event ID.'}, 400)
    with handler.store as store:
        row = store.db.execute('SELECT * FROM events WHERE id=?', (event_id,)).fetchone()
        if row is None: return handler.send_json({'error': 'Event not found.'}, 404)
        event = dict(row)
        from .evidence import describe
        event['explanation'] = describe(event)
        ban = store.db.execute('SELECT * FROM bans WHERE ip=? AND active=1 AND (expires IS NULL OR expires>?)',
                               (event['ip'], time.time())).fetchone()
        event['block_context'] = dict(ban) if ban else None
    return handler.send_json({'event': event})


def api_sources(handler: Handler) -> None:
    if not handler.require():return
    from . import activity
    try:
        with handler.store as store:result=activity.sources_page(store,handler.query())
        return handler.send_json(result)
    except (ValueError,TypeError) as exc:return handler.send_json({'error':str(exc)},400)


def api_cloudflare(handler: Handler) -> None:
    if not handler.require(admin=True):
        return
    with handler.store as store:
        rows = store.db.execute("SELECT * FROM events WHERE source='cloudflare' ORDER BY epoch DESC LIMIT 50").fetchall()
        return handler.send_json({"settings":cloudflare.settings(store), "events":[dict(row) for row in rows]})



def api_cloudflare_http3(handler: Handler) -> None:
    if not handler.require(admin=True): return
    try:
        with handler.store as store: result = cloudflare.http3_status(store)
        return handler.send_json(result)
    except cloudflare.CloudflareError as exc: return handler.send_json({'error': str(exc)}, 400)

def api_cloudflare_action(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    data=handler.body_json()
    action=str(data.get("action", ""))
    with handler.store as store:
        try:
            if action == "connect":
                loopback = ipaddress.ip_address(handler.client_address[0]).is_loopback
                forwarded = handler.headers.get("X-Forwarded-Proto", "")
                secure = handler.secure_request or (loopback and not forwarded)
                if not secure:
                    return handler.send_json({"error":"Use HTTPS or an SSH tunnel before submitting a Cloudflare API token."},400)
                result={"settings":cloudflare.connect(store,data,user["username"]),"ok":True}
            elif action == "disconnect":
                result={"settings":cloudflare.disconnect(store,user["username"]),"ok":True}
            elif action == "test":
                zone=cloudflare.request(store,"/zones/"+cloudflare.zone_id(store))["result"]
                result={"ok":True,"zone":zone.get("name", ""),"note":"Zone access verified. Sync events and refresh rules to test their separate permissions."}
            elif action == "sync":
                result=cloudflare.sync_events(store,user["username"])
            elif action == "blocks":
                result=cloudflare.list_blocks(store)
            elif action in ("block", "unblock"):
                try:
                    from . import banpolicy
                    minutes=banpolicy.minutes(store,data.get("minutes"))
                except (ValueError,TypeError):
                    return handler.send_json({"error":"Ban duration must be an integer."},400)
                result=cloudflare.change_ip(store,str(data.get("ip", "")).strip(),action=="unblock",user["username"],minutes)
                if action=="unblock" and result.get("ok") and not result.get("dry_run"):
                    from . import coordination
                    result["agent_hold_until"]=coordination.hold(store,str(data.get("ip", "")).strip(),user["username"])
            elif action == "http3":
                result=cloudflare.change_http3(store,data.get("value"),user["username"])
            elif action == "realip":
                result=cloudflare.install_realip(store,user["username"])
            else:
                return handler.send_json({"error":"Unknown Cloudflare action."},400)
            return handler.send_json(result)
        except cloudflare.CloudflareError as exc:
            # Provider bodies / API credentials are never included in this message.
            store.set_setting("cf_last_error",str(exc))
            return handler.send_json({"error":str(exc)},400)


def api_monitor(handler: Handler) -> None:
    if not handler.require():
        return
    query = handler.query()
    try:
        hours=int(query.get('hours','24'));page=int(query.get('page','1'))
        with handler.store as store:
            result=monitor.snapshot(store,hours=hours,page=page,source=query.get('source',''),search=query.get('search',''),period=query.get('period','recent'),date=query.get('date',''),snapshot_key=query.get('snapshot',''))
            if query.get('current')=='1':
                from .customips import enforcement_summary
                result['current_enforcement']=enforcement_summary(store, hours=hours)
        return handler.send_json(result)
    except (ValueError,TypeError) as exc:
        return handler.send_json({'error':str(exc)},400)


def api_web_logs(handler: Handler) -> None:
    """Detected nginx/Apache logs, read from the end with a fixed cap."""
    if not handler.require():
        return
    query = handler.query()
    try:
        limit = int(query.get("limit", "80"))
    except (TypeError, ValueError):
        return handler.send_json({"error": "Limit must be an integer."}, 400)
    try:
        result = webservers.live(limit=limit)
    except OSError as exc:
        return handler.send_json({"error": "Cannot read web logs: " + str(exc)[:200]}, 200)
    try:
        ips = set()
        for section in result.get("sections", []) or []:
            for row in (section.get("access") or []) + (section.get("errors") or []):
                if row.get("ip"):
                    ips.add(row["ip"])
        for row in (result.get("access") or []) + (result.get("errors") or []):
            if row.get("ip"):
                ips.add(row["ip"])
        with handler.store as store:
            result["banned_ips"] = [ip for ip in ips if store.applied_ban(ip)]
            result["ban_state_scope"] = "Nitro applied ban records only; use Sources to inspect every enforcement layer."
    except Exception:
        result.setdefault("banned_ips", [])
    return handler.send_json(result)


def api_bans(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    with handler.store as store:
        return handler.send_json({"bans": store.list_bans(), "counts": store.ban_counts(),
                                  "flags": flags(store)})


def api_feeds(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    with handler.store as store:
        return handler.send_json({"feeds": store.list_feeds(),
                                  "total": store.feed_total(),
                                  "catalog": intel.FEEDS})


def api_vuln(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    with handler.store as store:
        cves = store.list_cves()
        updated = store.setting("cves_updated", "0")
        return handler.send_json({
            "cves": cves, "count": len(cves),
            "updated": int(float(updated or 0)),
            "os": scanner.os_info(),
            "pending": scanner.pending_updates()[:60],
        })


def api_host(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    with handler.store as store:
        state = cached_posture(store)
        return handler.send_json({"host": state, "pending": not bool(state), "advice": advisor.advice(store, state) if state else []})


def api_users(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    with handler.store as store:
        return handler.send_json({"users": auth.list_users(store), "policy": auth.POLICY_TEXT,
                                  "audit": store.audit_list(60)})


def api_audit(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    with handler.store as store:
        return handler.send_json({"audit": store.audit_list(200)})


def api_activity(handler: Handler) -> None:
    if not handler.require(admin=True):return
    try:
        with handler.store as store:
            params=handler.query()
            if params.get('id'):
                osactivity.schema(store)
                row=store.db.execute('SELECT * FROM activity_records WHERE id=?',(int(params['id']),)).fetchone()
                return handler.send_json({'record':dict(row)} if row else {'error':'Record not found'},200 if row else 404)
            result=osactivity.query(store,params)
            result['logged_in']=useraudit.logged_in()
            result['history_protection']=useraudit.history_protection_status()
            return handler.send_json(result)
    except (ValueError,OSError,subprocess.SubprocessError) as exc:
        return handler.send_json({'error':str(exc)},400)


def api_activity_control(handler: Handler) -> None:
    user=handler.require(admin=True)
    if not user or not handler.check_csrf(user):return
    data=handler.body_json()
    try:
        with handler.store as store:
            action=data.get('action')
            if action in ('record-on','record-off'):
                result=osactivity.recording_set(store,action=='record-on',user['username'])
            elif action in ('protect-on','protect-off'):
                dry=store.get_bool('dry_run',True)
                result=useraudit.history_protection_set(store,'on' if action=='protect-on' else 'off',actor=user['username'],dry=dry)
                if result.get('ok') and not dry:
                    store.set_setting('activity_history_locked','1' if action=='protect-on' else '0')
                    store.audit(user['username'],'activity.archive.protection',action)
            else:raise ValueError('Unknown activity control action.')
            return handler.send_json(result)
    except (ValueError,OSError,subprocess.SubprocessError) as exc:
        return handler.send_json({'error':str(exc)},400)


def api_os_users(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    with handler.store as store:
        return handler.send_json({"os_users": useraudit.os_users(),
                                  "logged_in": useraudit.logged_in(),
                                  "protection": useraudit.history_protection_status()})


def api_login_history(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    q = handler.query()
    username = str(q.get("user", "") or "").strip()
    all_users = q.get("all", "") == "1"
    def _num(key):
        v = q.get(key, "")
        try:
            return int(v) if v else None
        except ValueError:
            return None
    day = _num("day"); month = _num("month"); year = _num("year")
    data = useraudit.login_history(username=username, day=day, month=month,
                                   year=year, all_users=all_users)
    return handler.send_json(data)


def api_command_history(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    q = handler.query()
    username = str(q.get("user", "") or "").strip()
    def _num(key):
        v = q.get(key, "")
        try:
            return int(v) if v else None
        except ValueError:
            return None
    day = _num("day"); month = _num("month"); year = _num("year")
    data = useraudit.command_history(username=username, day=day, month=month, year=year)
    return handler.send_json(data)


def api_history_protection(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    with handler.store as store:
        return handler.send_json(useraudit.history_protection_status())


def api_history_protection_set(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = useraudit.history_protection_set(
            store, str(data.get("action", "") or ""), actor=user["username"],
            dry=bool(data.get("dry", True)))
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_detection_rules(handler: Handler) -> None:
    if not handler.require():return
    from . import rulecatalog
    return handler.send_json(rulecatalog.catalog())

def api_mitre(handler: Handler) -> None:
    if not handler.require():
        return
    q = handler.query()
    code = str(q.get("code", "") or "").strip()
    technique = str(q.get("technique", "") or "").strip()
    if code:
        return handler.send_json(mitre.technique_for_code(code))
    if technique:
        return handler.send_json(mitre.fetch_technique(technique))
    # No param: list the technique ids we know about from the taxonomy.
    from ..sensors import taxonomy
    ids = set()
    for v in taxonomy.MITRE.values():
        tid = mitre.technique_id_from_text(v[0] if isinstance(v, tuple) else v)
        if tid:
            ids.add(tid)
    for v in taxonomy.NETWORK_SIDS.values():
        tid = mitre.technique_id_from_text(v[0] if isinstance(v, tuple) else v)
        if tid:
            ids.add(tid)
    return handler.send_json({"techniques": sorted(ids)})


def api_ban_policy(handler: Handler) -> None:
    user=handler.require(admin=True)
    if not user or not handler.check_csrf(user):return
    from . import banpolicy
    data=handler.body_json()
    try:
        duration=int(data["days"])*1440 if "days" in data else int(data["minutes"])
        if not 1<=duration<=banpolicy.MAX_MINUTES:raise ValueError()
        backend=str(data.get("backend","auto"))
        if backend not in ('auto','iptables','ufw','firewalld'):raise ValueError()
        available=firewall.detect()
        if backend=='firewalld' and not available.get('firewalld_active'):return handler.send_json({'error':'firewalld must already be active; Nitro will not enable a competing firewall.'},400)
        if backend=='ufw' and not available.get('ufw_active'):return handler.send_json({'error':'UFW must already be active.'},400)
        if backend=='iptables' and not available.get('iptables'):return handler.send_json({'error':'iptables is not available.'},400)
    except (ValueError,TypeError,KeyError):return handler.send_json({"error":"Choose 1–3650 days and a supported backend."},400)
    with handler.store as store:
        store.set_setting("ban_minutes",str(duration));store.set_setting("firewall_backend",backend)
        result=banpolicy.sync_fail2ban(store)
        store.audit(user["username"],"policy.duration",f"minutes={duration} backend={backend}")
        return handler.send_json({"ok":True,"policy":banpolicy.status(store),"fail2ban":result,"flags":flags(store)})


def api_defense_status(handler: Handler) -> None:
    if not handler.require(): return
    from . import coordination
    with handler.store as store:return handler.send_json(coordination.snapshot(store))


def api_defense_action(handler: Handler) -> None:
    user=handler.require(admin=True)
    if not user or not handler.check_csrf(user): return
    from . import coordination
    data=handler.body_json();action=data.get("action")
    with handler.store as store:
        if action=="pause":
            store.set_setting("agent_pause_until",str(time.time()+3600));store.set_setting("agent_pause_reason","Paused by administrator for 60 minutes")
        elif action=="resume":
            store.set_setting("agent_pause_until","0");store.set_setting("agent_failure_streak","0");store.set_setting("agent_pause_reason","")
        elif action=="clear-hold":
            try: ip=str(ipaddress.ip_address(str(data.get("ip",""))))
            except ValueError:return handler.send_json({"error":"Invalid IP"},400)
            store.set_setting("response_hold:"+ip,"0")
        else:return handler.send_json({"error":"Unknown action"},400)
        store.audit(user["username"],"defense."+action,str(data.get("ip", "")))
        return handler.send_json({"ok":True,"state":coordination.snapshot(store)})


def api_agent_status(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    with handler.store as store:
        return handler.send_json(agent.status(store))


def api_allowlist(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    from . import trusted
    with handler.store as store:
        result = trusted.status(store)
    result['can_edit'] = bool(user['admin'])
    return handler.send_json(result)


def api_allowlist_save(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    from . import trusted
    data = handler.body_json()
    entries = data.get('entries', data.get('ips', ''))
    revision = data.get('revision')
    try:
        with handler.store as store:
            result = trusted.apply(store, entries, user['username'],
                                   revision=revision if revision else None)
    except ValueError as exc:
        return handler.send_json({'ok': False, 'error': str(exc)}, 400)
    return handler.send_json(result, 200 if result.get('ok') else 400)


def api_agent_evaluate(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    with handler.store as store:
        rows = agent.evaluate(store)
        return handler.send_json({"candidates": rows[:50], "count": len(rows),
                                  "mode": agent.mode(store)})


def api_agent_sense(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    with handler.store as store:
        return handler.send_json({"sense": agent.sense(store)})


def api_agent_think(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    with handler.store as store:
        plan = agent.think(store)
        return handler.send_json({"plan": plan})


def api_agent_intelligent_run(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = agent.intelligent_cycle(store, actor=user["username"],
                                         force=bool(data.get("force")))
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_custom_ips(handler: Handler) -> None:
    if not handler.require(admin=True): return
    from . import customips
    try:
        with handler.store as store: result=customips.page(store,handler.query())
        return handler.send_json(result)
    except ValueError as exc: return handler.send_json({'error':str(exc)},400)


def api_custom_detail(handler: Handler) -> None:
    if not handler.require(admin=True): return
    from . import customips
    try:
        with handler.store as store: result=customips.detail(store,handler.query().get('ip',''),handler.query())
        return handler.send_json(result)
    except ValueError: return handler.send_json({'error':'Enter an exact IPv4 or IPv6 address.'},400)


def api_custom_action(handler: Handler) -> None:
    user=handler.require(admin=True)
    if not user or not handler.check_csrf(user): return
    from . import customips
    try:
        with handler.store as store: result=customips.action(store,handler.body_json(),user['username'])
        return handler.send_json(result,200 if result.get('ok') else 400)
    except ValueError as exc: return handler.send_json({'error':str(exc)},400)


def api_source_blocks(handler: Handler) -> None:
    if not handler.require(admin=True): return
    from . import sourceblocks
    try:
        with handler.store as store:
            return handler.send_json(sourceblocks.inventory(store, handler.query().get("ip", "").strip()))
    except ValueError:
        return handler.send_json({"error": "Enter a valid IPv4 or IPv6 address."}, 400)


def api_source_unblock(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user): return
    from . import sourceblocks
    data = handler.body_json()
    try:
        with handler.store as store:
            result = sourceblocks.unblock(store, str(data.get("ip", "")), str(data.get("id", "")), user["username"])
            return handler.send_json(result, 200 if result.get("ok") else 400)
    except ValueError:
        return handler.send_json({"error": "Invalid IP address."}, 400)


def api_countries(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    try:
        hours = max(1, min(720, int(handler.query().get("hours", "24") or 24)))
    except (ValueError, TypeError):
        return handler.send_json({"error": "Hours must be an integer."}, 400)
    from . import countryview
    try:
        with handler.store as store:
            return handler.send_json(countryview.overview(store, hours, handler.query().get("unknown_ip", "").strip()))
    except ValueError:
        return handler.send_json({"error": "Invalid IP address."}, 400)


def api_country_gate(handler: Handler) -> None:
    user=handler.require(admin=True)
    if not user or not handler.check_csrf(user):return
    from . import countrygate
    try:
        with handler.store as store:result=countrygate.action(store,handler.body_json(),user['username'],handler.client_ip)
        return handler.send_json(result)
    except (ValueError,RuntimeError,OSError,subprocess.SubprocessError,cloudflare.CloudflareError) as exc:
        return handler.send_json({'error':str(exc)},400)


def api_unknown_block(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user): return
    from . import countryview
    data = handler.body_json()
    try:
        hours = max(1,min(720,int(data.get("hours",24))))
        with handler.store as store:
            from . import banpolicy
            minutes=banpolicy.minutes(store,data.get("minutes"))
            result = countryview.block_unknown(store,data.get("ips"),hours,minutes,user["username"],handler.client_ip)
            return handler.send_json(result)
    except (ValueError,TypeError):
        return handler.send_json({"error": "Select valid IPs and a duration of 1–5256000 minutes."}, 400)


def api_export(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    q = handler.query()
    try:
        hours = max(1, min(720, int(q.get("hours", "24") or 24)))
    except (ValueError, TypeError):
        return handler.send_json({"error": "Hours must be an integer."}, 400)
    fmt = q.get("format", "json")
    with handler.store as store:
        rows = store.query_events(since=time.time() - hours * 3600, limit=5000)
    if fmt == "csv":
        buf = io.StringIO()
        fields = ["ts", "ip", "country", "cc", "city", "os", "device", "method", "path",
                  "status", "target", "attack", "attack_code", "severity", "source",
                  "user", "user_agent", "enforcement", "rule_ref", "time_inferred"]
        writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        return handler.send_bytes(buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8",
                                  extra={"Content-Disposition": "attachment; filename=events.csv"})
    return handler.send_bytes(json.dumps(rows, indent=1).encode("utf-8"),
                              "application/json; charset=utf-8",
                              extra={"Content-Disposition": "attachment; filename=events.json"})


def api_honeypot(handler: Handler) -> None:
    """Decoy admin page. Any hit is hostile; record it and return a fake page."""
    ip = handler.client_ip
    if not _honeypot_allowed(ip):
        return handler.send_json({"error": "Too many requests."}, 429)
    ua = handler.headers.get("User-Agent") or ""
    now = time.time()
    # collect request headers for spoofed-IP detection
    headers = {k: v for k, v in handler.headers.items()}
    info = honeypot.classify_hit(ua, handler.path, headers, ip)
    scan = info["scan"]
    spoofed = info["spoofed"]
    claimed = info["claimed_ip"]
    with handler.store as store:
        event = {
            "epoch": now, "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "ip": ip, "method": "GET", "path": "/admin-trap", "status": 200,
            "target": "/admin-trap",             "attack": "Honeypot decoy hit",
            "attack_code": "WEB-HONEYPOT-001", "severity": "high",
            "source": "honeypot", "user_agent": ua, "os": events.guess_os(ua),
            "device": "Remote host",
            "raw": f"{ip} - - /admin-trap (honeypot) {now}",
            "scan": 1 if scan else 0, "spoofed": 1 if spoofed else 0,
            "claimed_ip": claimed,
            "deception": "fake-ports, fake-services, fake-info",
        }
        store.add_event(event)
        store.commit()
        # The decoy contributes evidence; only the agent policy can auto-ban.
    body = honeypot.deception_body(ip, scan=scan, spoofed=spoofed,
                                   claimed_ip=claimed)
    extra = {k: v for k, v in honeypot.deception_headers().items()
            if k.lower() != "server"}
    # present a fake server banner on the decoy response
    handler.reveal_server = True
    handler.server_version = honeypot.FAKE_SERVER
    handler.sys_version = ""
    handler.version_string = lambda: honeypot.FAKE_SERVER
    return handler.send_bytes(body, "text/html; charset=utf-8", extra=extra)


# ---- POST endpoints ---------------------------------------------------

def api_login(handler: Handler) -> None:
    ip = handler.client_ip
    if not _login_allowed(ip):
        return handler.send_json({"error": "Too many login attempts. Try again later."}, 429)
    data = handler.body_json()
    with handler.store as store:
        session, error = auth.login(store, str(data.get("username", "")),
                                    str(data.get("password", "")), ip)
        if not session:
            return handler.send_json({"error": error}, 401)
        cookie = (f"{SESSION_COOKIE}={session['token']}; Path={handler.cookie_path}; HttpOnly; SameSite=Lax"
                  + ("; Secure" if handler.secure_request else ""))
        return handler.send_json({"ok": True, "must_change": session["must_change"]},
                                 extra={"Set-Cookie": cookie})


def api_logout(handler: Handler) -> None:
    with handler.store as store:
        auth.logout(store, handler.cookie(SESSION_COOKIE))
    return handler.send_json({"ok": True},
                             extra={"Set-Cookie": f"{SESSION_COOKIE}=; Path={handler.cookie_path}; Max-Age=0; HttpOnly; SameSite=Lax"})


def api_password(handler: Handler) -> None:
    user = handler.current()
    if not user:
        return handler.send_json({"error": "Login required."}, 401)
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        record = auth.get_user(store, user["username"])
        if not record or not auth.verify_password(str(data.get("current", "")),
                                                  record["pw_hash"]):
            return handler.send_json({"error": "The current password is wrong."}, 400)
        ok, message = auth.set_password(store, user["username"], str(data.get("new", "")))
        if not ok:
            return handler.send_json({"error": message, "policy": auth.POLICY_TEXT}, 400)
        return handler.send_json({"ok": True, "message": message})


def api_ban(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    ip = str(data.get("ip", "")).strip()
    try:
        minutes = int(data.get("minutes") or 0)
    except (TypeError, ValueError):
        minutes = 0
    with handler.store as store:
        if not minutes:
            minutes = int(store.setting("ban_minutes", "129600") or 129600)
        from . import banpolicy
        try: minutes=banpolicy.minutes(store,minutes)
        except ValueError as exc:return handler.send_json({"error":str(exc)},400)
        result = firewall.block(store, ip, str(data.get("reason") or "manual block"),
                                minutes, source="manual", actor=user["username"])
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_unban(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    ip = str(handler.body_json().get("ip", "")).strip()
    with handler.store as store:
        result = firewall.unblock(store, ip, actor=user["username"])
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_country_block(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    cc = str(data.get("cc", "")).upper()
    minutes = int(data.get("minutes") or 1440)
    catalog = json.loads((Path(__file__).parent / "countries.json").read_text())
    if cc not in {c["cc"] for c in catalog}:
        return handler.send_json({"error": "Invalid country code"}, 400)
    nets = intel.country_networks(cc)
    with handler.store as store:
        result = firewall.block_country(store, cc, nets, minutes, actor=user["username"])
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_feed_guard(handler: Handler) -> None:
    if not handler.require(admin=True): return
    from . import feedguard
    try:
        with handler.store as store:
            return handler.send_json(feedguard.status(store,handler.query().get("ip", "").strip()))
    except ValueError:
        return handler.send_json({"error":"Enter a valid IPv4 address."},400)


def api_feed_guard_action(handler: Handler) -> None:
    user=handler.require(admin=True)
    if not user or not handler.check_csrf(user): return
    from . import feedguard
    try:
        with handler.store as store:
            result=feedguard.action(store,handler.body_json(),user["username"])
            return handler.send_json(result,200 if result.get("ok") else 400)
    except ValueError:
        return handler.send_json({"error":"Invalid action or IPv4 address."},400)


def api_feed_sync(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    with handler.store as store:
        results = intel.sync_feeds(store)
        from . import feedguard
        feedguard.apply(store)
        return handler.send_json({"results": results, "feeds": store.list_feeds(),
                                  "total": store.feed_total()})


def api_feed_check(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    if not handler.check_csrf(user):
        return
    with handler.store as store:
        result = intel.check_blacklists(store)
        return handler.send_json(result)


def api_lookup(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    if not handler.check_csrf(user):
        return
    ip = str(handler.body_json().get("ip", "")).strip()
    with handler.store as store:
        geo = intel.lookup(store, ip)
        feed = intel.feed_hit(store, ip)
        row = store.db.execute(
            "SELECT COUNT(*) c, MAX(epoch) last FROM events WHERE ip=?", (ip,)).fetchone()
        banned = store.active_ban(ip)
        events_count = row["c"] if row else 0
        last_seen = row["last"] if row else None
        vt_available = bool(intel.vt_key(store))
        vt_result = intel.virustotal(store, ip) if vt_available else None
    answer = {"ip": ip, "geo": geo, "feed": feed, "events": events_count,
              "last_seen": last_seen, "banned": banned}
    if vt_result is not None:
        answer["virustotal"] = vt_result
    return handler.send_json(answer)


def api_vt(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        return handler.send_json(intel.virustotal(store, str(data.get("value", "")),
                                                 str(data.get("kind", "ip"))))


def _nginx_blocks():
    result = nginx_mod.audit(Path("/etc/nginx/sites-enabled"), Path("/etc/nginx/nginx.conf"))
    payload = nginx_mod.audit_payload(result)
    payload["certbot_installed"] = nginx_mod.certbot_installed()
    payload["certificates"] = nginx_mod.list_certificates()
    return payload


def api_nginx_modsecurity(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    try:
        index = int(data.get("index"))
    except (TypeError, ValueError):
        return handler.send_json({"error": "Server block index is invalid."}, 400)
    on = bool(data.get("on"))
    # Resolve the block file from the live audit; never trust a client path.
    try:
        payload = _nginx_blocks()
    except Exception as exc:  # noqa: BLE001
        return handler.send_json({"error": f"Cannot read the nginx config: {exc}"}, 500)
    blocks = payload.get("server_blocks") or []
    if index < 0 or index >= len(blocks):
        return handler.send_json({"error": "That server block does not exist."}, 400)
    target = blocks[index]
    try:
        result = nginx_mod.set_modsecurity(Path(str(target["file"])), int(target.get("file_index", target["index"])), on)
    except (IndexError, ValueError, FileNotFoundError) as exc:
        return handler.send_json({"error": str(exc)}, 400)
    except (PermissionError, RuntimeError) as exc:
        return handler.send_json({"error": str(exc)}, 500)
    with handler.store as store:
        store.audit(user["username"], "nginx.modsecurity",
                    f"{target['file']} #{index} server_name={target.get('name','')} -> {'on' if on else 'off'} changed={result.get('changed')}")
    clear_posture_cache()
    fresh = _nginx_blocks()
    return handler.send_json({"ok": True, "result": result,
                              "nginx": {"server_blocks": fresh.get("server_blocks", []),
                                        "module_loaded": fresh.get("module_loaded")},
                              "summary": fresh.get("summary", {})})


def api_nginx_nitroengine(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    try:
        index = int(data.get("index"))
    except (TypeError, ValueError):
        return handler.send_json({"error": "Server block index is invalid."}, 400)
    on = bool(data.get("on"))
    try:
        payload = _nginx_blocks()
    except Exception as exc:  # noqa: BLE001
        return handler.send_json({"error": f"Cannot read the nginx config: {exc}"}, 500)
    blocks = payload.get("server_blocks") or []
    if index < 0 or index >= len(blocks):
        return handler.send_json({"error": "That server block does not exist."}, 400)
    target = blocks[index]
    try:
        from .. import wafconfig
        wafconfig.prepare()
        result = wafconfig.apply_nginx(Path(str(target["file"])), int(target.get("file_index", target["index"])), on)
    except (IndexError, ValueError, FileNotFoundError) as exc:
        return handler.send_json({"error": str(exc)}, 400)
    except (PermissionError, RuntimeError) as exc:
        return handler.send_json({"error": str(exc)}, 500)
    with handler.store as store:
        store.audit(user["username"], "nginx.nitroengine",
                    f"{target['file']} #{index} server_name={target.get('name','')} -> {'on' if on else 'off'} changed={result.get('changed')}")
    clear_posture_cache()
    fresh = _nginx_blocks()
    return handler.send_json({"ok": True, "result": result,
                              "nginx": {"server_blocks": fresh.get("server_blocks", []),
                                        "module_loaded": fresh.get("module_loaded")},
                              "summary": fresh.get("summary", {})})


def api_nginx_security(handler: Handler) -> None:
    """Audit nginx and apply the missing security and rate-limit config."""
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    confirm = bool(data.get("confirm"))
    try:
        result = nginx_mod.audit(Path("/etc/nginx/sites-enabled"),
                                 Path("/etc/nginx/nginx.conf"))
    except Exception as exc:  # noqa: BLE001
        return handler.send_json({"error": f"Cannot read the nginx config: {exc}"}, 500)
    payload = nginx_mod.audit_payload(result)
    files = [str(p) for p in (result.get("files") or [])]
    checks = result.get("checks") or []
    with handler.store as store:
        dry_run = store.get_bool("dry_run", False)
    if dry_run or not confirm:
        return handler.send_json({
            "ok": True, "dry_run": dry_run, "preview": True,
            "nginx": payload,
            "messages": ["Dry run: no files changed. Turn dry run off and confirm to apply."],
        })
    # Make sure the rate-limit zone exists at http level before server blocks use it.
    ensured = nginx_mod.ensure_rate_limit_zone()
    if not ensured.get("ok"):
        return handler.send_json({"error": "; ".join(ensured.get("messages", []))}, 500)
    try:
        messages = nginx_mod.apply_snippet(
            files, include_path=nginx_mod.SNIPPET_PATH, confirmed=True,
            run_test=True, checks=checks,
            http_conf="/etc/nginx/nginx.conf")
    except (PermissionError, RuntimeError) as exc:
        return handler.send_json({"error": str(exc)}, 400)
    except Exception as exc:  # noqa: BLE001
        return handler.send_json({"error": str(exc)}, 500)
    reloaded = False
    if shutil.which("nginx"):
        proc = subprocess.run(["nginx", "-s", "reload"], capture_output=True,
                              text=True, timeout=60)
        reloaded = proc.returncode == 0
        if not reloaded:
            messages.append("nginx -s reload failed: " + (proc.stderr or proc.stdout or "").strip())
    with handler.store as store:
        store.audit(user["username"], "nginx.security",
                    f"applied security config to {len(files)} file(s); reloaded={reloaded}")
    clear_posture_cache()
    fresh = _nginx_blocks()
    return handler.send_json({
        "ok": True, "dry_run": False, "preview": False,
        "messages": messages, "reloaded": reloaded,
        "nginx": {"server_blocks": fresh.get("server_blocks", []),
                  "module_loaded": fresh.get("module_loaded"),
                  "summary": fresh.get("summary", {})},
    })


def api_nginx_ssl_status(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    try:
        blocks = _nginx_blocks()
    except Exception as exc:  # noqa: BLE001
        return handler.send_json({"error": f"Cannot read the nginx config: {exc}"}, 500)
    return handler.send_json({
        "ok": True,
        "certbot_installed": nginx_mod.certbot_installed(),
        "certificates": nginx_mod.list_certificates(),
        "server_blocks": blocks.get("server_blocks", []),
    })


def api_nginx_ssl_install(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    confirm = bool(data.get("confirm"))
    domains_raw = data.get("domains") or data.get("domain") or ""
    if isinstance(domains_raw, list):
        domains = [str(x).strip() for x in domains_raw if str(x).strip()]
    else:
        domains = [x.strip() for x in str(domains_raw).replace(",", " ").split() if x.strip()]
    email = str(data.get("email") or "").strip() or None
    webroot = str(data.get("webroot") or "").strip() or None
    with handler.store as store:
        dry_run = store.get_bool("dry_run", False)
    if dry_run or not confirm:
        return handler.send_json({
            "ok": True, "dry_run": dry_run, "preview": True,
            "messages": ["Dry run: no certificate will be issued. Turn dry run off and confirm to install."],
            "domains": domains, "email": email,
        })
    if not domains:
        return handler.send_json({"error": "At least one domain is required."}, 400)
    try:
        result = nginx_mod.issue_certificate(domains, email=email, webroot=webroot)
    except Exception as exc:  # noqa: BLE001
        return handler.send_json({"error": str(exc)}, 500)
    if not result.get("ok"):
        return handler.send_json({"error": "; ".join(result.get("messages", [])) or "SSL install failed.",
                                 "messages": result.get("messages", [])}, 400)
    reloaded = False
    if shutil.which("nginx"):
        proc = subprocess.run(["nginx", "-s", "reload"], capture_output=True,
                              text=True, timeout=60)
        reloaded = proc.returncode == 0
        if not reloaded:
            result.setdefault("messages", []).append(
                "nginx -s reload failed: " + (proc.stderr or proc.stdout or "").strip())
    with handler.store as store:
        store.audit(user["username"], "nginx.ssl.install",
                    f"issued certificate for {', '.join(domains)}; reloaded={reloaded}")
    clear_posture_cache()
    fresh = _nginx_blocks()
    return handler.send_json({
        "ok": True, "dry_run": False, "preview": False,
        "messages": result.get("messages", []), "reloaded": reloaded,
        "certificates": nginx_mod.list_certificates(),
        "nginx": {"server_blocks": fresh.get("server_blocks", []),
                  "module_loaded": fresh.get("module_loaded"),
                  "summary": fresh.get("summary", {})},
    })


def api_nginx_ssl_renew(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    confirm = bool(data.get("confirm", True))
    with handler.store as store:
        dry_run = store.get_bool("dry_run", False)
    dry_run = dry_run or not confirm
    try:
        result = nginx_mod.renew_certificates(dry_run=dry_run)
    except Exception as exc:  # noqa: BLE001
        return handler.send_json({"error": str(exc)}, 500)
    with handler.store as store:
        store.audit(user["username"], "nginx.ssl.renew",
                    f"renew dry_run={dry_run}")
    clear_posture_cache()
    return handler.send_json({
        "ok": bool(result.get("ok")), "dry_run": dry_run,
        "messages": result.get("messages", []),
        "certificates": nginx_mod.list_certificates(),
    })


def api_nginx_ssl_enable_renew(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    try:
        result = nginx_mod.enable_auto_renew()
    except Exception as exc:  # noqa: BLE001
        return handler.send_json({"error": str(exc)}, 500)
    if not result.get("ok"):
        return handler.send_json({"error": "; ".join(result.get("messages", []))}, 400)
    with handler.store as store:
        store.audit(user["username"], "nginx.ssl.auto_renew", "enabled")
    return handler.send_json({"ok": True, "messages": result.get("messages", [])})


def api_nginx_ssl_install_certbot(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    try:
        result = nginx_mod.install_certbot()
    except Exception as exc:  # noqa: BLE001
        return handler.send_json({"error": str(exc)}, 500)
    if not result.get("ok"):
        return handler.send_json({"error": "; ".join(result.get("messages", []))}, 400)
    return handler.send_json({"ok": True, "messages": result.get("messages", []),
                             "certbot_installed": nginx_mod.certbot_installed()})


def api_control_blocks(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    return handler.send_json(control.control_blocks())


def collect_control_status(db_path: Path) -> Dict[str, Any]:
    with Store(db_path) as store:
        try:
            from . import native_controls
            f2b = native_controls.nitroban_status(store)
        except Exception as exc:  # noqa: BLE001
            f2b = {"installed": False, "active": False, "jails": [], "raw": str(exc)}
        try:
            ufw = control.ufw_status()
        except Exception as exc:  # noqa: BLE001
            ufw = {"installed": False, "active": False, "raw": str(exc), "rules": []}
        try:
            ips = control.ipset_status()
        except Exception as exc:  # noqa: BLE001
            ips = {"installed": False, "sets": [], "raw": str(exc)}
        try:
            ipt = control.iptables_status()
        except Exception as exc:  # noqa: BLE001
            ipt = {"installed": False, "chain": firewall.CHAIN, "rules": [], "raw": str(exc)}
        engine = native_controls.nitrowaf_status()
        try:
            ssh = control.ssh_status()
        except Exception:  # noqa: BLE001
            ssh = {"installed": False, "running": False}
        try:
            apparmor = control.apparmor_status()
        except Exception:  # noqa: BLE001
            apparmor = {"installed": False, "active": False, "raw": ""}
        try:
            auto_upg = control.auto_upgrades_status()
        except Exception:  # noqa: BLE001
            auto_upg = {"installed": False, "enabled": False, "active": False}
        try:
            fwd = control.firewalld_status()
        except Exception as exc:  # noqa: BLE001
            fwd = {"installed": False, "active": False, "raw": str(exc)}
        pending = patch.security_packages()
        # One ufw listing and one fail2ban status serve every field below.
        ufw_rules = ufw.get("numbered") or {"blocked": [], "allowed": []}
        return {
            "dry_run": firewall.is_dry_run(store),
            "nitroban": f2b, "fail2ban": f2b, "ufw": ufw, "firewalld": fwd,
            "ipset": ips, "iptables": ipt,
            "nitrowaf": engine, "modsecurity_engine": engine, "ssh": ssh,
            "apparmor": apparmor, "unattended_upgrades": auto_upg,
            "country_blocks": firewall.country_blocks(store),
            "nitroban_blocked": f2b.get("blocked", []),
            "fail2ban_blocked": f2b.get("blocked", []),
            "ufw_blocked": ufw_rules.get("blocked", []),
            "ufw_allowed": ufw_rules.get("allowed", []),
            "firewalld_blocked": control.firewalld_blocked(fwd),
            "iptables_blocked": ipt.get("blocked", []),
            "iptables_allowed": ipt.get("allowed", []),
            "nitrowaf_blocked": native_controls.nitrowaf_blocks(store),
            "modsecurity_blocked": native_controls.nitrowaf_blocks(store),
            "pending_security": len(pending),
            "pending": pending[:20],
        }


def api_control_status(handler: Handler) -> None:
    if not handler.require():
        return
    from . import statuscache
    if handler.query().get('refresh') == '1':
        statuscache.invalidate(handler.server.db_path)
    result = statuscache.read(handler.server.db_path, collect_control_status)
    with handler.store as store:
        result['dry_run'] = firewall.is_dry_run(store)
    return handler.send_json(result)


def api_control_fail2ban(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        action = str(data.get("action", "") or "")
        jail = str(data.get("jail", "sshd") or "sshd")
        ip = str(data.get("ip", "") or "")
        if action in ("unban", "unbanip"):
            result = control.fail2ban_unban(store, jail, ip, actor=user["username"])
        else:
            result = control.fail2ban_action(store, action, jail, ip, actor=user["username"])
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_control_ufw(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = control.ufw_action(store, str(data.get("action", "")),
                                    actor=user["username"],
                                    port=str(data.get("port", "8787") or "8787"),
                                    source=str(data.get("source", "") or ""),
                                    ip=str(data.get("ip", "") or ""),
                                    reason=str(data.get("reason", "") or ""),
                                    rule_number=int(data.get("rule_number") or 0) if str(data.get("rule_number") or "").lstrip('-').isdigit() else 0)
        if data.get("action")=="unblock-ip" and result.get("ok") and not result.get("dry_run"):
            from . import coordination
            result["agent_hold_until"]=coordination.hold(store,str(data.get("ip", "")),user["username"])
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_control_ipset(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = control.ipset_action(store, str(data.get("action", "")),
                                      str(data.get("name", "") or ""),
                                      actor=user["username"])
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_control_iptables(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    action = str(data.get("action", "") or "")
    ip = str(data.get("ip", "") or "")
    with handler.store as store:
        if action in ("unblock", "unblock-ip"):
            result = control.iptables_unblock(store, ip, actor=user["username"])
        elif action in ("block", "block-ip"):
            result = firewall.block(store, ip, str(data.get("reason") or "manual block"),
                                    data.get("minutes") or None,
                                    source="manual", actor=user["username"])
        else:
            result = {"ok": False, "error": "Unknown iptables action."}
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_control_modsecurity_unblock(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    ip = str(data.get("ip", "") or "")
    with handler.store as store:
        result = control.modsecurity_unblock(store, ip, actor=user["username"])
        if result.get("ok") and not result.get("dry_run"):
            from . import coordination
            result["agent_hold_until"]=coordination.hold(store,ip,user["username"])
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_control_country_unblock(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = control.country_unblock(store, str(data.get("cc", "") or ""),
                                         actor=user["username"])
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_control_service(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    service = str(data.get("service", "") or "").strip()
    # The public page names this service neutrally; map back on the server.
    if service == "console":
        service = "nitro"
    with handler.store as store:
        result = control.service_action(store, service,
                                        str(data.get("action", "") or ""),
                                        actor=user["username"])
        clear_posture_cache()
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_control_modsec_engine(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        from . import native_controls
        result = native_controls.nitrowaf_set(store, str(data.get("engine", "") or ""),
                                           actor=user["username"])
        clear_posture_cache()
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_control_ssh(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = control.ssh_action(store, str(data.get("action", "")),
                                     actor=user["username"],
                                     value=str(data.get("value", "") or ""))
        clear_posture_cache()
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_control_apparmor(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = control.apparmor_action(store, str(data.get("action", "")),
                                         str(data.get("profile", "") or ""),
                                         actor=user["username"])
        clear_posture_cache()
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_control_auto(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = control.auto_upgrades_action(store, str(data.get("action", "")),
                                               actor=user["username"])
        clear_posture_cache()
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_control_service2(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = control.service_start_stop(store, str(data.get("service", "") or ""),
                                            str(data.get("action", "") or ""),
                                            actor=user["username"])
        clear_posture_cache()
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_patch_security(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = patch.patch_security(store, actor=user["username"],
                                      confirmed=bool(data.get("confirm")))
        clear_posture_cache()
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_patch_all(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = patch.patch_all(store, actor=user["username"],
                                 confirmed=bool(data.get("confirm")))
        clear_posture_cache()
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_update_package(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = patch.update_package(store, str(data.get("package", "") or ""),
                                      actor=user["username"],
                                      confirmed=bool(data.get("confirm")))
        clear_posture_cache()
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_vuln_scan_status(handler: Handler) -> None:
    if not handler.require():
        return
    from . import scanjobs
    return handler.send_json(scanjobs.status(handler.server.db_path))


def api_vuln_scan_start(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    from . import scanjobs
    with handler.store as store:
        store.audit(user["username"], "vuln.scan.start", "Read-only software check requested")
    result = scanjobs.start(handler.server.db_path, on_complete=clear_posture_cache)
    return handler.send_json(result, 202)


def api_vuln_scan(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    with handler.store as store:
        result = scanner.scan_cves(store, refresh=True)
        clear_posture_cache()
        return handler.send_json({**result, "cves": store.list_cves(),
                                  "pending": scanner.pending_updates()[:60]})


def api_ask(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    if not handler.check_csrf(user):
        return
    question = str(handler.body_json().get("question", "")).strip()
    if not question:
        return handler.send_json({"error": "Write a question first."}, 400)
    with handler.store as store:
        state = cached_posture(store)
        result = advisor.ask(store, question, state, ai_config(store))
        return handler.send_json(result)


def api_agent_run(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = agent.cycle(store, actor=user["username"],
                             force=bool(data.get("force")))
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_agent_settings(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    new_mode = str(data.get("agent_mode", "") or "").strip().lower()
    with handler.store as store:
        if new_mode:
            if new_mode not in agent.MODES:
                return handler.send_json(
                    {"error": "Use agent_mode off, detect or auto."}, 400)
            store.set_setting("agent_mode", new_mode)
        for key, low, high in (("agent_window_minutes", 5, 1440),
                               ("agent_max_actions", 1, 50),
                               ("agent_cooldown_minutes", 5, 10080)):
            if key in data:
                try:
                    store.set_setting(key, str(max(low, min(high, int(data[key])))))
                except (TypeError, ValueError):
                    return handler.send_json({"error": f"Bad value for {key}."}, 400)
        if "agent_modsec_escalate" in data:
            store.set_setting("agent_modsec_escalate",
                              "1" if data["agent_modsec_escalate"] else "0")
        if "agent_ai_reasoning" in data:
            store.set_setting("agent_ai_reasoning",
                              "1" if data["agent_ai_reasoning"] else "0")
        if "agent_intelligent" in data:
            store.set_setting("agent_intelligent",
                              "1" if data["agent_intelligent"] else "0")
        store.audit(user["username"], "agent.settings",
                    ", ".join(k for k in data))
        return handler.send_json({"ok": True, "flags": flags(store),
                                  "agent": agent.status(store)})


def api_quic_status(handler: Handler) -> None:
    if not handler.require(admin=True): return
    from . import quic
    with handler.store as store: return handler.send_json(quic.status(store))


def api_quic_change(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user): return
    return handler.send_json({'error': 'The legacy UDP/443 packet-block control is retired. Use the HTTP/3 origin protocol control.'}, 410)


def api_origin_http3(handler: Handler) -> None:
    if not handler.require(admin=True): return
    from . import http3
    with handler.store as store: return handler.send_json(http3.status(store))


def api_origin_http3_change(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user): return
    from . import http3
    try:
        with handler.store as store: result = http3.change(store, handler.body_json().get('value'), user['username'])
        return handler.send_json(result)
    except ValueError as exc: return handler.send_json({'error': str(exc)}, 400)


def api_settings(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        if "monitor_log_paths" in data:
            names = str(data["monitor_log_paths"] or "").splitlines()
            if len(names) > 20:
                return handler.send_json({"error": "Use at most 20 log paths."}, 400)
            for name in names:
                if not name.strip():
                    continue
                try:
                    path = Path(name.strip())
                    if not path.is_absolute():
                        raise ValueError()
                    path.resolve().relative_to("/var/log")
                except (ValueError, OSError):
                    return handler.send_json({"error": "Log paths must be inside /var/log."}, 400)
            store.set_setting("monitor_log_paths", "\n".join(n.strip() for n in names if n.strip()))
        if "dry_run" in data:
            store.set_setting("dry_run", "1" if data["dry_run"] else "0")
        if "auto_block" in data:
            store.set_setting("auto_block", "1" if data["auto_block"] else "0")
        if "agent_mode" in data:
            new_mode = str(data["agent_mode"] or "").strip().lower()
            if new_mode in agent.MODES:
                store.set_setting("agent_mode", new_mode)
        if "ban_minutes" in data:
            try:
                from . import banpolicy
                duration=banpolicy.minutes(store,data["ban_minutes"])
                store.set_setting("ban_minutes",str(duration))
                banpolicy.sync_fail2ban(store)
            except (TypeError, ValueError):
                return handler.send_json({"error":"Duration must be 1 minute–3650 days."},400)
        for key in ("vt_api_key", "ai_api_key"):
            value = str(data.get(key, "") or "")
            if value:
                store.set_setting(key, value)
            elif data.get(key + "_clear"):
                store.set_setting(key, "")
        for key in ("ai_base_url", "ai_model"):
            if key in data:
                store.set_setting(key, str(data[key]))
        if "telegram_enabled" in data:
            store.set_setting("telegram_enabled", "1" if data["telegram_enabled"] else "0")
        if "telegram_chat_ids" in data:
            try:
                chats = telegram.parse_chats(data.get("telegram_chat_ids"))
            except ValueError as exc:
                return handler.send_json({"error": str(exc)}, 400)
            store.set_setting("telegram_chat_ids", "\n".join(chats))
        if "telegram_min_severity" in data:
            value = str(data.get("telegram_min_severity") or "").strip().lower()
            if value in telegram.MIN_ALLOWED:
                store.set_setting("telegram_min_severity", value)
        if "telegram_bot_token" in data:
            value = str(data.get("telegram_bot_token") or "").strip()
            if value:
                store.set_setting("telegram_bot_token", value)
            elif data.get("telegram_bot_token_clear"):
                store.set_setting("telegram_bot_token", "")
        if "wazuh_min_severity" in data:
            value = str(data.get("wazuh_min_severity") or "").strip().lower()
            if value not in wazuh.MIN_ALLOWED:
                return handler.send_json({"error": "Wazuh minimum severity must be high or critical."}, 400)
            store.set_setting("wazuh_min_severity", value)
        if "wazuh_events_file" in data:
            try:
                path = wazuh.validate_events_file(data.get("wazuh_events_file"))
            except ValueError as exc:
                return handler.send_json({"error": str(exc)}, 400)
            store.set_setting("wazuh_events_file", path)
        if "wazuh_enabled" in data:
            store.set_setting("wazuh_enabled", "1" if data["wazuh_enabled"] else "0")
            if data["wazuh_enabled"]:
                try:
                    wazuh.validate_events_file(store.setting("wazuh_events_file", wazuh.DEFAULT_EVENTS_FILE))
                except ValueError:
                    store.set_setting("wazuh_events_file", wazuh.DEFAULT_EVENTS_FILE)
        store.audit(user["username"], "settings.update",
                    ",".join(k for k in data if not k.endswith("key")
                             and "token" not in k))
        clear_posture_cache()
        return handler.send_json({"ok": True, "flags": flags(store)})


def api_telegram_test(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    with handler.store as store:
        result = telegram.send_test(store)
        store.audit(user["username"], "telegram.test",
                    f"sent={result.get('sent', 0)}/{result.get('total', 0)}")
    return handler.send_json(result, 200 if result.get("ok") else 400)


def api_wazuh_test(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    with handler.store as store:
        result = wazuh.send_test(store)
        store.audit(user["username"], "wazuh.test", "ok" if result.get("ok") else "failed")
    return handler.send_json(result, 200 if result.get("ok") else 400)


def api_user_create(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        ok, message = auth.create_user(
            store, str(data.get("username", "")), str(data.get("password", "")),
            bool(data.get("is_admin")), bool(data.get("must_change", True)))
        return handler.send_json({"ok": ok, "message": message},
                                 200 if ok else 400)


def api_user_password(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        ok, message = auth.set_password(store, str(data.get("username", "")),
                                        str(data.get("password", "")),
                                        must_change=bool(data.get("must_change", True)),
                                        reason="reset by " + user["username"])
        return handler.send_json({"ok": ok, "message": message}, 200 if ok else 400)


def api_user_flags(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    data = handler.body_json()
    target = str(data.get("username", ""))
    if target == user["username"] and data.get("disabled"):
        return handler.send_json({"error": "You cannot disable your own account."}, 400)
    with handler.store as store:
        auth.set_flags(store, target,
                       is_admin=data.get("is_admin") if "is_admin" in data else None,
                       disabled=data.get("disabled") if "disabled" in data else None)
        store.audit(user["username"], "user.flags", target)
        return handler.send_json({"ok": True, "users": auth.list_users(store)})


def api_user_delete(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user:
        return
    if not handler.check_csrf(user):
        return
    target = str(handler.body_json().get("username", ""))
    if target == user["username"]:
        return handler.send_json({"error": "You cannot delete your own account."}, 400)
    with handler.store as store:
        ok = auth.delete_user(store, target)
        if ok:
            store.audit(user["username"], "user.delete", target)
        return handler.send_json({"ok": ok,
                                  "error": "" if ok else "Cannot delete the last admin."},
                                 200 if ok else 400)




def api_health(handler: Handler) -> None:
    """Cheap liveness probe for the local watchdog: no database, no auth.

    Only a loopback caller sees it, so the public port does not expose the
    version or a health signal.
    """
    try:
        local = ipaddress.ip_address(handler.client_address[0]).is_loopback
    except ValueError:
        local = False
    if not local:
        return handler.send_json({"error": "Not found."}, 404)
    return handler.send_json({"ok": True, "version": __version__})


def api_rule_updates(handler):
    if not handler.require(admin=True):return
    from .. import security_updates
    return handler.send_json(security_updates.status())


def api_rule_updates_run(handler):
    user=handler.require(admin=True)
    if not user or not handler.check_csrf(user):return
    with handler.store as store:
        if store.get_bool('dry_run',False):return handler.send_json({'ok':False,'error':'Turn off dry run before applying rule updates.'},400)
        store.audit(user['username'],'security-rules.update','Validated weekly pipeline requested')
    # systemd owns a single bounded job; HTTP never waits for downloads/reloads.
    result=subprocess.run(['systemctl','start','--no-block','nitro-security-update.service'],capture_output=True,text=True,timeout=10)
    return handler.send_json({'ok':result.returncode==0,'state':'queued' if result.returncode==0 else 'failed'},200 if result.returncode==0 else 400)


def api_metrics(handler: Handler) -> None:
    """Prometheus text-format metrics endpoint. Loopback only, or bearer token."""
    # Restrict to loopback unless a valid bearer token is supplied.
    peer = handler.client_address[0]
    loopback = False
    try:
        loopback = ipaddress.ip_address(peer).is_loopback
    except ValueError:
        loopback = False
    token_ok = False
    auth_hdr = handler.headers.get("Authorization", "")
    if auth_hdr.startswith("Bearer "):
        supplied = auth_hdr[7:].strip()
        expected = os.environ.get("NITRO_METRICS_TOKEN", "")
        if expected and supplied == expected:
            token_ok = True
    if not loopback and not token_ok:
        return handler.send_json({"error": "Metrics access denied."}, 403)
    lines = []
    def g(name, help_text, value, labels=None):
        lines.append(f"# HELP {name} {help_text}")
        lines.append(f"# TYPE {name} gauge")
        if labels:
            lbl = ",".join(f'{k}="{v}"' for k, v in labels.items())
            lines.append(f"{name}{{{lbl}}} {value}")
        else:
            lines.append(f"{name} {value}")
    try:
        with handler.store as store:
            summary = store.summary(time.time() - 3600)
            bans = store.ban_counts()
            g("nitro_events_total", "Events in the last hour", summary.get("total", 0))
            g("nitro_bans_active", "Active bans", bans.get("active", 0))
            g("nitro_feeds_total", "Threat feed entries", store.feed_total())
            g("nitro_events_high", "High severity events last hour", summary.get("high", 0))
    except Exception:
        pass
    # Suricata NFQUEUE kernel queue depth (from /proc)
    try:
        with open("/proc/net/netfilter/nfnetlink_queue") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 9:
                    qid = parts[0]
                    depth = parts[5]
                    dropped = parts[6]
                    user_dropped = parts[7]
                    g("nitro_nfq_queue_depth", "NFQUEUE current depth", depth, {"queue": qid})
                    g("nitro_nfq_queue_dropped_total", "NFQUEUE kernel drops", dropped, {"queue": qid})
                    g("nitro_nfq_user_dropped_total", "NFQUEUE userspace drops", user_dropped, {"queue": qid})
    except (OSError, IndexError, ValueError):
        pass
    # Suricata stats from eve.json (last stats entry)
    try:
        eve_path = "/var/log/nitro/suricata/eve.json"
        last_stats = None
        with open(eve_path) as f:
            # Read last 64KB to find most recent stats entry
            f.seek(0, 2)
            size = f.tell()
            read_size = min(size, 65536)
            f.seek(max(0, size - read_size))
            for line in f:
                try:
                    obj = json.loads(line)
                    if obj.get("event_type") == "stats":
                        last_stats = obj.get("stats", {})
                except (ValueError, KeyError):
                    pass
        if last_stats:
            ips = last_stats.get("ips", {})
            g("suricata_ips_accepted", "Suricata IPS accepted packets", ips.get("accepted", 0))
            g("suricata_ips_blocked", "Suricata IPS blocked packets", ips.get("blocked", 0))
            g("suricata_ips_rejected", "Suricata IPS rejected packets", ips.get("rejected", 0))
            drop_reason = ips.get("drop_reason", {})
            g("suricata_drop_nfq_error", "Suricata NFQ drop errors", drop_reason.get("nfq_error", 0))
            decoder = last_stats.get("decoder", {})
            g("suricata_decoder_pkts", "Suricata decoder packets", decoder.get("pkts", 0))
            g("suricata_decoder_bytes", "Suricata decoder bytes", decoder.get("bytes", 0))
            g("suricata_decoder_drops", "Suricata decoder drops", decoder.get("drops", 0))
            capture = last_stats.get("capture", {})
            g("suricata_capture_kernel_packets", "Suricata capture kernel packets", capture.get("kernel_packets", 0))
            g("suricata_capture_kernel_drops", "Suricata capture kernel drops", capture.get("kernel_drops", 0))
            flow = last_stats.get("flow", {})
            g("suricata_flow_active", "Suricata active flows", flow.get("active", 0))
            g("suricata_uptime_seconds", "Suricata uptime", last_stats.get("uptime", 0))
    except (OSError, ValueError, KeyError):
        pass
    body = "\n".join(lines) + "\n"
    handler.send_bytes(body.encode("utf-8"), "text/plain; version=0.0.4; charset=utf-8")


# ---- firewall policy (VM firewall) --------------------------------------

def api_network_settings(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user: return
    query = parse_qs(urlparse(handler.path).query)
    try:
        if query.get('change'):
            return handler.send_json({'ok': True, 'change': network_settings.public_status(query['change'][0])})
        name = query.get('interface', [''])[0]
        return handler.send_json({'ok': True, 'profile': network_settings.read_profile(name) if name else None, 'active': network_settings.active()})
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        return handler.send_json({'ok': False, 'error': str(exc)}, 400)


def api_network_update(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user): return
    data = handler.body_json()
    try:
        with handler.store as store:
            action = data.get('action', 'preview')
            if action == 'preview': result = {'ok': True, 'preview': network_settings.plan(data)}
            elif action == 'apply': result = network_settings.apply(data, store, user['username'])
            elif action in ('confirm', 'revert'): result = network_settings.signal_change(data.get('change'), action, store, user['username'])
            else: raise ValueError('Unknown network action.')
            return handler.send_json(result)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        return handler.send_json({'ok': False, 'error': str(exc)}, 400)



def api_firewall_workspace(handler: Handler) -> None:
    if not handler.require(admin=True): return
    from . import firewall_workspace
    with handler.store as store: return handler.send_json(firewall_workspace.snapshot(store))


def api_firewall_workspace_action(handler: Handler) -> None:
    user=handler.require(admin=True)
    if not user or not handler.check_csrf(user): return
    from . import firewall_workspace
    try:
        data=handler.body_json()
        if not isinstance(data,dict) or not isinstance(data.get('data',{}),dict):raise ValueError('A JSON object is required.')
        with handler.store as store: result=firewall_workspace.action(store,data,user['username'])
        return handler.send_json(result,200 if result.get('ok') else 400)
    except (ValueError,TypeError) as exc:return handler.send_json({'error':str(exc)},400)


def api_firewall_lookup(handler: Handler) -> None:
    user=handler.require(admin=True)
    if not user or not handler.check_csrf(user): return
    from . import firewall_workspace
    try:
        data=handler.body_json()
        if not isinstance(data,dict):raise ValueError('A JSON object is required.')
        with handler.store as store: result=firewall_workspace.lookup(store,data)
        return handler.send_json(result)
    except (ValueError,TypeError) as exc:return handler.send_json({'error':str(exc)},400)

def api_firewall_status(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    with handler.store as store:
        return handler.send_json(firewall_rules.status(store))


def api_firewall_rules(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    with handler.store as store:
        firewall_rules.ensure_schema(store)
        return handler.send_json({"rules": firewall_rules.list_filter_rules(store)})


def api_firewall_rules_add(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = firewall_rules.add_filter_rule(store, data, user["username"])
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_firewall_rules_delete(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    data = handler.body_json()
    try:
        rid = int(data.get("id"))
    except (TypeError, ValueError):
        return handler.send_json({"error": "Invalid rule id."}, 400)
    with handler.store as store:
        result = firewall_rules.delete_filter_rule(store, rid, user["username"])
        return handler.send_json(result)


def api_firewall_rules_toggle(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    data = handler.body_json()
    try:
        rid = int(data.get("id"))
    except (TypeError, ValueError):
        return handler.send_json({"error": "Invalid rule id."}, 400)
    enabled = bool(data.get("enabled", True))
    with handler.store as store:
        result = firewall_rules.toggle_filter_rule(store, rid, enabled, user["username"])
        return handler.send_json(result)


def api_firewall_nat(handler: Handler) -> None:
    user = handler.require()
    if not user:
        return
    with handler.store as store:
        firewall_rules.ensure_schema(store)
        return handler.send_json({"rules": firewall_rules.list_nat_rules(store)})


def api_firewall_nat_add(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = firewall_rules.add_nat_rule(store, data, user["username"])
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_firewall_nat_delete(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    data = handler.body_json()
    try:
        rid = int(data.get("id"))
    except (TypeError, ValueError):
        return handler.send_json({"error": "Invalid rule id."}, 400)
    with handler.store as store:
        result = firewall_rules.delete_nat_rule(store, rid, user["username"])
        return handler.send_json(result)


def api_firewall_nat_toggle(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    data = handler.body_json()
    try:
        rid = int(data.get("id"))
    except (TypeError, ValueError):
        return handler.send_json({"error": "Invalid rule id."}, 400)
    enabled = bool(data.get("enabled", True))
    with handler.store as store:
        result = firewall_rules.toggle_nat_rule(store, rid, enabled, user["username"])
        return handler.send_json(result)


def api_firewall_apply(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        default_dry = store.get_bool("dry_run", False)
        dry = default_dry or bool(data.get("dry", True))
        result = firewall_rules.apply_rules(store, dry, user["username"])
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_firewall_persist(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    with handler.store as store:
        result = firewall_rules.persist_rules(store)
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_firewall_policy(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    data = handler.body_json()
    with handler.store as store:
        result = firewall_rules.set_policy(store, data, user["username"])
        return handler.send_json(result, 200 if result.get("ok") else 400)


def api_firewall_hostile_update(handler: Handler) -> None:
    user = handler.require(admin=True)
    if not user or not handler.check_csrf(user):
        return
    with handler.store as store:
        result = firewall_rules.update_hostile_networks(store)
        return handler.send_json(result, 200 if result.get("ok") else 400)

GET_ROUTES: Dict[str, Callable[[Handler], None]] = {
    "/api/source-blocks": api_source_blocks,
    "/api/rules/updates": api_rule_updates,
    "/api/custom-ips": api_custom_ips,
    "/api/custom-ips/detail": api_custom_detail,
    "/healthz": api_health,
    "/metrics": api_metrics,
    "/admin-trap": api_honeypot,
    "/api/me": api_me,
    "/api/summary": api_summary,
    "/api/overview": api_overview,
    "/api/events": api_events,
    "/api/event": api_event_detail,
    "/api/sources": api_sources,
    "/api/monitor": api_monitor,
    "/api/web-logs": api_web_logs,
    "/api/cloudflare": api_cloudflare,
    "/api/cloudflare/http3": api_cloudflare_http3,
    "/api/settings/quic": api_quic_status,
    "/api/settings/http3": api_origin_http3,
    "/api/bans": api_bans,
    "/api/feeds": api_feeds,
    "/api/feeds/guard": api_feed_guard,
    "/api/vuln": api_vuln,
    "/api/patching": api_vuln,
    "/api/vuln/scan/status": api_vuln_scan_status,
    "/api/patching/scan/status": api_vuln_scan_status,
    "/api/host": api_host,
    "/api/control": api_control_status,
    "/api/control/blocks": api_control_blocks,
    "/api/advice": api_host,
    "/api/users": api_users,
    "/api/audit": api_audit,
    "/api/activity": api_activity,
    "/api/os-users": api_os_users,
    "/api/login-history": api_login_history,
    "/api/command-history": api_command_history,
    "/api/history-protection": api_history_protection,
    "/api/countries": api_countries,
    "/api/export": api_export,
    "/api/agent/status": api_agent_status,
    "/api/allowlist": api_allowlist,
    "/api/defense": api_defense_status,
    "/api/detection/rules": api_detection_rules,
    "/api/mitre": api_mitre,
    "/api/firewall/network": api_network_settings,
    "/api/firewall/status": api_firewall_status,
    "/api/firewall/workspace": api_firewall_workspace,
    "/api/firewall/rules": api_firewall_rules,
    "/api/firewall/nat": api_firewall_nat,
    "/api/agent/evaluate": api_agent_evaluate,
    "/api/agent/sense": api_agent_sense,
    "/api/agent/think": api_agent_think,
}

POST_ROUTES: Dict[str, Callable[[Handler], None]] = {
    "/api/source-unblock": api_source_unblock,
    "/api/rules/updates/run": api_rule_updates_run,
    "/api/custom-ips/action": api_custom_action,
    "/api/countries/unknown-block": api_unknown_block,
    "/api/cloudflare/action": api_cloudflare_action,
    "/api/login": api_login,
    "/api/logout": api_logout,
    "/api/password": api_password,
    "/api/ban": api_ban,
    "/api/unban": api_unban,
    "/api/country-block": api_country_block,
    "/api/country-gate": api_country_gate,
    "/api/feeds/sync": api_feed_sync,
    "/api/feeds/guard-action": api_feed_guard_action,
    "/api/feeds/check": api_feed_check,
    "/api/lookup": api_lookup,
    "/api/vt": api_vt,
    "/api/vuln/scan": api_vuln_scan,
    "/api/vuln/scan/start": api_vuln_scan_start,
    "/api/patching/scan": api_vuln_scan,
    "/api/patching/scan/start": api_vuln_scan_start,
    "/api/nginx/modsecurity": api_nginx_modsecurity,
    "/api/nginx/nitroengine": api_nginx_nitroengine,
    "/api/nginx/security": api_nginx_security,
    "/api/nginx/ssl/status": api_nginx_ssl_status,
    "/api/nginx/ssl/install": api_nginx_ssl_install,
    "/api/nginx/ssl/renew": api_nginx_ssl_renew,
    "/api/nginx/ssl/enable-renew": api_nginx_ssl_enable_renew,
    "/api/nginx/ssl/install-certbot": api_nginx_ssl_install_certbot,
    "/api/control/nitroban": api_control_fail2ban,
    "/api/control/fail2ban": api_control_fail2ban,
    "/api/control/ufw": api_control_ufw,
    "/api/control/iptables": api_control_iptables,
    "/api/control/modsecurity-unblock": api_control_modsecurity_unblock,
    "/api/control/ipset": api_control_ipset,
    "/api/control/country-unblock": api_control_country_unblock,
    "/api/control/service": api_control_service,
    "/api/control/nitrowaf-engine": api_control_modsec_engine,
    "/api/control/modsec-engine": api_control_modsec_engine,
    "/api/control/ssh": api_control_ssh,
    "/api/control/apparmor": api_control_apparmor,
    "/api/control/unattended-upgrades": api_control_auto,
    "/api/control/service-full": api_control_service2,
    "/api/patch/security": api_patch_security,
    "/api/patch/all": api_patch_all,
    "/api/patching/security": api_patch_security,
    "/api/patching/all": api_patch_all,
    "/api/update/package": api_update_package,
    "/api/ask": api_ask,
    "/api/agent/run": api_agent_run,
    "/api/defense/action": api_defense_action,
    "/api/ban-policy": api_ban_policy,
    "/api/agent/intelligent": api_agent_intelligent_run,
    "/api/agent/settings": api_agent_settings,
    "/api/allowlist": api_allowlist_save,
    "/api/settings": api_settings,
    "/api/settings/quic": api_quic_change,
    "/api/settings/http3": api_origin_http3_change,
    "/api/telegram/test": api_telegram_test,
    "/api/wazuh/test": api_wazuh_test,
    "/api/activity/control": api_activity_control,
    "/api/firewall/network": api_network_update,
    "/api/firewall/rules/add": api_firewall_rules_add,
    "/api/firewall/workspace/action": api_firewall_workspace_action,
    "/api/firewall/lookup": api_firewall_lookup,
    "/api/firewall/rules/delete": api_firewall_rules_delete,
    "/api/firewall/rules/toggle": api_firewall_rules_toggle,
    "/api/firewall/nat/add": api_firewall_nat_add,
    "/api/firewall/nat/delete": api_firewall_nat_delete,
    "/api/firewall/nat/toggle": api_firewall_nat_toggle,
    "/api/firewall/apply": api_firewall_apply,
    "/api/firewall/persist": api_firewall_persist,
    "/api/firewall/policy": api_firewall_policy,
    "/api/firewall/hostile-update": api_firewall_hostile_update,
    "/api/users/create": api_user_create,
    "/api/users/password": api_user_password,
    "/api/users/flags": api_user_flags,
    "/api/users/delete": api_user_delete,
    "/api/history-protection/set": api_history_protection_set,
}


# ---- background work --------------------------------------------------

# Wake response promptly after ingestion; coalescing prevents one task per log.
RESPONSE_WAKE = threading.Event()

def watch_loop(db_path: Path, interval: int = 3, demo: bool = False) -> None:
    """Collect logs independently of external providers and response commands."""
    while True:
        try:
            with Store(db_path) as store:
                if demo:
                    store.set_setting("demo_mode", "1")
                result = events.ingest(store)
                store.set_setting("monitor_last_ingest", str(time.time()))
                # Network enrichment / optional LLM calls run separately so a
                # slow provider cannot stop collection of enforcement evidence.
                # Reaction runs in a separate worker; collecting logs never waits for it.
                if result["added"]:
                    RESPONSE_WAKE.set()
                    print(f"[watch] +{result['added']} events, "
                          "events collected; response worker independent", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[watch] {type(exc).__name__}: {exc}", flush=True)
        time.sleep(interval)


def response_loop(db_path: Path, interval: int = 3) -> None:
    while True:
        more = False
        RESPONSE_WAKE.clear()
        try:
            with Store(db_path) as store:
                from . import jails
                try:
                    more = bool(jails.cycle(store).get('more'))
                except Exception as exc:
                    store.set_setting("jail_worker_error", type(exc).__name__)
                agent.cycle(store)
                store.set_setting("response_worker_at",str(time.time()))
                store.set_setting("response_worker_error", "")
        except Exception as exc:
            with Store(db_path) as store:store.set_setting("response_worker_error",type(exc).__name__)
        RESPONSE_WAKE.wait(.25 if more else interval)


def quic_policy_loop(db_path: Path, interval: int = 10) -> None:
    from . import quic
    while True:
        try:
            with Store(db_path) as store: quic.reconcile(store)
        except Exception:
            # Do not stop ingestion or the web console if the firewall is unavailable.
            print('[quic] protocol policy could not be reconciled', flush=True)
        time.sleep(interval)

def activity_loop(db_path: Path, interval: int = 5) -> None:
    while True:
        try:
            with Store(db_path) as store:osactivity.collect(store)
        except Exception as exc:
            print('[activity] '+type(exc).__name__,flush=True)
        time.sleep(interval)


def coordination_loop(db_path: Path, interval: int = 60) -> None:
    from . import coordination
    while True:
        try:
            with Store(db_path) as store:
                from . import banpolicy
                banpolicy.sync_fail2ban(store)
                from . import countrygate
                countrygate.reconcile(store)
                coordination.reconcile(store)
                coordination.collect(store)
                from . import trusted
                trusted.reconcile(store)
                store.set_setting("coordination_worker_error", "")
        except Exception as exc:
            with Store(db_path) as store:store.set_setting("coordination_worker_error",type(exc).__name__)
        time.sleep(interval)


def context_loop(db_path: Path, interval: int = 60) -> None:
    """Optional slow context, isolated from the log ingestion loop."""
    while True:
        try:
            with Store(db_path) as store:
                intel.enrich(store, 5)
                if (agent.mode(store) != "off" and
                        store.get_bool("agent_intelligent", True)):
                    context=agent.sense(store)
                    if store.get_bool("agent_ai_reasoning",False):plan=agent.think(store,context=context)
                    else:
                        plan=agent._heuristic_plan(store,context)
                        plan["source"]="offline"
                    store.set_setting("agent_last_ai_plan", json.dumps(plan))
                    store.set_setting("agent_last_ai_at", str(time.time()))
        except Exception as exc:
            print(f"[context] {type(exc).__name__}: {exc}", flush=True)
        time.sleep(interval)


def feed_guard_loop(db_path: Path, interval: int = 60) -> None:
    from . import feedguard
    while True:
        try:
            with Store(db_path) as store:
                feedguard.apply(store)
                if store.get_bool("feed_block_enabled", True):
                    updated=float(store.setting("feed_sync_at", "0") or 0)
                    if time.time()-updated>=21600:
                        intel.sync_feeds(store)
                        store.set_setting("feed_sync_at",str(time.time()))
                feedguard.apply(store)
        except Exception as exc:
            with Store(db_path) as store:
                store.set_setting("feed_block_error", str(exc))
        time.sleep(interval)


def cloudflare_loop(db_path: Path, interval: int = 60) -> None:
    while True:
        try:
            with Store(db_path) as store:
                cloudflare.expire_blocks(store)
                cloudflare.sync_events(store)
        except cloudflare.CloudflareError as exc:
            with Store(db_path) as store:
                store.set_setting("cf_last_error",str(exc))
        except Exception as exc:
            print(f"[cloudflare] {type(exc).__name__}",flush=True)
        time.sleep(interval)


def make_server(host: str, port: int, db_path: Path, cert: Optional[str] = None,
                key: Optional[str] = None) -> ThreadingHTTPServer:
    httpd = ConsoleHTTPServer((host, port), Handler)
    httpd.db_path = db_path                     # type: ignore[attr-defined]
    httpd.daemon_threads = True
    if cert and key:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        httpd.ssl_context = context
    return httpd


def _warm_caches(db_path: Optional[Path] = None) -> None:
    try:
        patch.security_packages()
        if db_path is not None:
            from . import statuscache
            statuscache.read(db_path, collect_control_status)
    except Exception:  # noqa: BLE001 - a slow check must not stop the console
        pass


def serve(host: str = "127.0.0.1", port: int = 8787, db_path: Optional[Path] = None,
          watch: bool = True, demo: bool = False, cert: Optional[str] = None,
          key: Optional[str] = None) -> None:
    db = Path(db_path) if db_path else None
    with Store(db) as store:
        created = auth.seed_admin(store)
        auth.prune(store)
        from . import jails
        jails.initialize(store)
        if not store.setting("dry_run"):
            store.set_setting("dry_run", "1")
        if demo:
            seeded = events.seed_demo(store)
            store.set_setting("demo_mode", "1")
            print(f"Demo mode: {seeded} synthetic attack events.")
    db_path = store.path
    if created:
        print(f"Admin user created: {auth.DEFAULT_ADMIN}. Temporary credentials: {db_path.parent / 'bootstrap-credentials.txt'} (password change is required).")
    httpd = make_server(host, port, db_path, cert, key)
    scheme = "https" if cert else "http"
    print(f"Nitro console: {scheme}://{host}:{port}/")
    print(f"Database: {db_path}")
    # The update check takes seconds; warm it so the first Control page is fast.
    threading.Thread(target=_warm_caches, args=(db_path,), name="warm-caches", daemon=True).start()
    if watch:
        threading.Thread(target=watch_loop, args=(db_path, 3, demo),
                         daemon=True).start()
        threading.Thread(target=context_loop, args=(db_path,), daemon=True).start()
        threading.Thread(target=response_loop, args=(db_path,), daemon=True).start()
        threading.Thread(target=coordination_loop, args=(db_path,), daemon=True).start()
        threading.Thread(target=activity_loop, args=(db_path,), daemon=True).start()
        threading.Thread(target=quic_policy_loop, args=(db_path,), daemon=True).start()
        threading.Thread(target=cloudflare_loop, args=(db_path,), daemon=True).start()
        threading.Thread(target=feed_guard_loop, args=(db_path,), daemon=True).start()
        threading.Thread(target=wazuh.heartbeat_loop, args=(db_path,), daemon=True).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        httpd.server_close()
