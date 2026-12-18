"""SQLite store: users, sessions, attack events, bans, feeds and CVEs."""
from __future__ import annotations

import hashlib
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    pw_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    must_change INTEGER NOT NULL DEFAULT 1,
    disabled INTEGER NOT NULL DEFAULT 0,
    created REAL,
    last_login REAL,
    force_change_reason TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    csrf TEXT NOT NULL,
    created REAL,
    expires REAL,
    ip TEXT
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch REAL,
    ts TEXT,
    ip TEXT,
    country TEXT,
    cc TEXT,
    city TEXT,
    isp TEXT,
    os TEXT,
    device TEXT,
    method TEXT,
    path TEXT,
    status INTEGER,
    target TEXT,
    attack TEXT,
    attack_code TEXT,
    severity TEXT,
    source TEXT,
    user TEXT,
    user_agent TEXT,
    raw TEXT,
    raw_hash TEXT UNIQUE,
    enforcement TEXT DEFAULT '',
    rule_ref TEXT DEFAULT '',
    time_inferred INTEGER DEFAULT 0,
    banned INTEGER DEFAULT 0,
    scan INTEGER DEFAULT 0,
    spoofed INTEGER DEFAULT 0,
    claimed_ip TEXT,
    deception TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_events_epoch ON events(epoch);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);

CREATE TABLE IF NOT EXISTS geo (
    ip TEXT PRIMARY KEY,
    country TEXT,
    cc TEXT,
    city TEXT,
    isp TEXT,
    updated REAL
);

CREATE TABLE IF NOT EXISTS bans (
    ip TEXT PRIMARY KEY,
    reason TEXT,
    source TEXT,
    created REAL,
    expires REAL,
    active INTEGER DEFAULT 1,
    applied INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS feeds (
    name TEXT PRIMARY KEY,
    url TEXT,
    updated REAL,
    count INTEGER DEFAULT 0,
    enabled INTEGER DEFAULT 1,
    error TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS feed_ips (
    feed TEXT,
    start INTEGER,
    end INTEGER,
    ip TEXT,
    PRIMARY KEY (feed, start, end)
);
CREATE INDEX IF NOT EXISTS idx_feed_start ON feed_ips(start);

CREATE TABLE IF NOT EXISTS cves (
    id TEXT PRIMARY KEY,
    package TEXT,
    installed TEXT,
    fixed TEXT,
    cve TEXT,
    usn TEXT,
    priority TEXT,
    published TEXT,
    summary TEXT
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT,
    username TEXT,
    action TEXT,
    detail TEXT
);

CREATE TABLE IF NOT EXISTS firewall_leases (ip TEXT PRIMARY KEY, backend TEXT, config TEXT, expires REAL, created REAL);

CREATE TABLE IF NOT EXISTS login_attempts (
    username TEXT,
    ip TEXT,
    ts REAL
);

"""


def default_db_path() -> Path:
    env = os.environ.get("NITRO_DB")
    if env:
        return Path(env)
    if os.geteuid() == 0:
        return Path("/var/lib/nitro/nitro.db")
    return Path("var/nitro.db")


# Schema and column migration run once per database file and process.
# The server opens a Store for every request; repeating the DDL there takes a
# write lock each time and can collide with the log watcher.
_SCHEMA_READY: set = set()
import threading
_SUMMARY_LOCK = threading.Lock()
_SUMMARY_CACHE: dict = {}


class Store:
    """One connection per instance. The web server makes a new one per request."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = Path(path) if path else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(self.path), timeout=60)
        self.db.row_factory = sqlite3.Row
        try:
            self.db.execute("PRAGMA busy_timeout=60000")
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.Error:
            pass
        for suffix in ("", "-wal", "-shm"):
            try:
                Path(str(self.path) + suffix).chmod(0o600)
            except OSError:
                pass
        key = str(self.path)
        if key not in _SCHEMA_READY:
            self.db.executescript(SCHEMA)
            # migrate older databases that lack the honeypot columns
            for col, decl in (("enforcement", "TEXT DEFAULT ''"),
                              ("rule_ref", "TEXT DEFAULT ''"),
                              ("time_inferred", "INTEGER DEFAULT 0"),
                              ("scan", "INTEGER DEFAULT 0"),
                              ("spoofed", "INTEGER DEFAULT 0"),
                              ("claimed_ip", "TEXT"),
                              ("deception", "TEXT DEFAULT ''")):
                try:
                    self.db.execute(f"ALTER TABLE events ADD COLUMN {col} {decl}")
                except sqlite3.OperationalError:
                    pass
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_enforcement_epoch ON events(epoch) WHERE enforcement<>''")
            self.db.execute("CREATE INDEX IF NOT EXISTS idx_events_ip_epoch ON events(ip, epoch DESC)")
            self.db.commit()
            _SCHEMA_READY.add(key)

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    # ---- settings -----------------------------------------------------
    def setting(self, key: str, default: Optional[str] = None) -> Optional[str]:
        row = self.db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def set_setting(self, key: str, value: str) -> None:
        self.write(
            "INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )
        self.commit()

    def get_bool(self, key: str, default: bool = False) -> bool:
        raw = self.setting(key)
        return default if raw is None else raw == "1"

    def audit(self, username: str, action: str, detail: str = "") -> None:
        self.write(
            "INSERT INTO audit(ts, username, action, detail) VALUES(?,?,?,?)",
            (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), username, action, detail[:500]),
        )
        self.db.commit()

    def audit_list(self, limit: int = 100) -> List[Dict[str, Any]]:
        rows = self.db.execute(
            "SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    # ---- events -------------------------------------------------------
    @staticmethod
    def raw_hash(raw: str) -> str:
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()

    def add_event(self, event: Dict[str, Any]) -> bool:
        event = dict(event)
        event.setdefault("raw_hash", self.raw_hash(str(event.get("raw", ""))))
        cols = ",".join(event)
        marks = ",".join("?" for _ in event)
        cur = self.write(
            f"INSERT OR IGNORE INTO events({cols}) VALUES({marks})",
            tuple(event.values()),
        )
        if cur.rowcount > 0:
            try:
                from . import telegram
                telegram.event_added(self, event)
            except Exception:  # noqa: BLE001 - alerts must never break ingestion
                pass
            try:
                from . import wazuh
                wazuh.event_added(self, event)
            except Exception:  # noqa: BLE001 - SIEM export must never break ingestion
                pass
        return cur.rowcount > 0

    def write(self, sql: str, args: Any = ()) -> sqlite3.Cursor:
        """Run one write statement. Retry on a busy database.

        SQLite can fail at once with 'database is locked' when a read
        snapshot upgrades while another thread writes. A rollback and a short
        wait clear that case, so a login or a settings save does not fail
        with a server error.
        """
        for attempt in range(5):
            try:
                return self.db.execute(sql, args)
            except sqlite3.OperationalError as exc:
                text = str(exc).lower()
                if attempt == 4 or ("locked" not in text and "busy" not in text):
                    raise
                try:
                    self.db.rollback()
                except sqlite3.Error:
                    pass
                time.sleep(0.2 * (attempt + 1))
        raise sqlite3.OperationalError("database is busy")

    def commit(self) -> None:
        for attempt in range(5):
            try:
                self.db.commit()
                return
            except sqlite3.OperationalError as exc:
                if attempt == 4 or "locked" not in str(exc).lower():
                    raise
                time.sleep(0.2 * (attempt + 1))

    def query_events(self, since: Optional[float] = None, attack: str = "",
                     cc: str = "", ip: str = "", min_severity: str = "",
                     limit: int = 200, offset: int = 0,
                     security_only: bool = False) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM events WHERE 1=1"
        args: List[Any] = []
        if security_only:
            sql += (" AND COALESCE(enforcement,'')='' "
                    "AND source NOT IN ('fail2ban','ufw','iptables','modsecurity','cloudflare') "
                    "AND attack_code NOT IN ('WEB-OTHER','WEB-ERROR')")
        if since is not None:
            sql += " AND epoch >= ?"
            args.append(since)
        if attack:
            sql += " AND attack_code = ?"
            args.append(attack)
        if cc:
            sql += " AND cc = ?"
            args.append(cc)
        if ip:
            sql += " AND ip = ?"
            args.append(ip)
        if min_severity:
            ranks = {"low": 1, "medium": 2, "high": 3, "critical": 4}
            allowed = [k for k, v in ranks.items() if v >= ranks.get(min_severity, 0)]
            sql += " AND severity IN (%s)" % ",".join("?" for _ in allowed)
            args.extend(allowed)
        sql += " ORDER BY epoch DESC LIMIT ? OFFSET ?"
        args.extend([limit, offset])
        return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def summary(self, since: float) -> Dict[str, Any]:
        # Share the expensive aggregate across simultaneous dashboard polls.
        import copy
        key = (str(self.path.resolve()), int(since // 30))
        with _SUMMARY_LOCK:
            cached = _SUMMARY_CACHE.get(key)
            if cached and time.monotonic() - cached[0] < 5:
                return copy.deepcopy(cached[1])
            result = self._summary(since)
            if len(_SUMMARY_CACHE) >= 64:
                _SUMMARY_CACHE.clear()
            _SUMMARY_CACHE[key] = (time.monotonic(), result)
            return copy.deepcopy(result)

    def _summary(self, since: float) -> Dict[str, Any]:
        db = self.db
        total = db.execute("SELECT COUNT(*) c FROM events WHERE epoch>=?", (since,)).fetchone()["c"]
        by_attack = [dict(r) for r in db.execute(
            "SELECT attack_code, attack, severity, COUNT(*) n FROM events "
            "WHERE epoch>=? GROUP BY attack_code ORDER BY n DESC", (since,))]
        by_country = [dict(r) for r in db.execute(
            "SELECT cc, country, COUNT(*) n FROM events WHERE epoch>=? AND cc IS NOT NULL "
            "GROUP BY cc ORDER BY n DESC LIMIT 25", (since,))]
        by_severity = {r["severity"]: r["n"] for r in db.execute(
            "SELECT severity, COUNT(*) n FROM events WHERE epoch>=? GROUP BY severity",
            (since,))}
        top_ips = [dict(r) for r in db.execute(
            "SELECT ip, cc, country, city, isp, COUNT(*) n, CASE MAX(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) WHEN 4 THEN 'critical' WHEN 3 THEN 'high' WHEN 2 THEN 'medium' WHEN 1 THEN 'low' ELSE 'info' END sev, "
            "MAX(epoch) last FROM events WHERE epoch>=? GROUP BY ip ORDER BY n DESC LIMIT 15",
            (since,))]
        buckets = [dict(r) for r in db.execute(
            "SELECT CAST(epoch/300 AS INTEGER)*300 AS t, COUNT(*) n, "
            "SUM(CASE WHEN severity IN ('high','critical') THEN 1 ELSE 0 END) h "
            "FROM events WHERE epoch>=? GROUP BY t ORDER BY t", (since,))]
        banned = db.execute(
            "SELECT COUNT(*) c FROM bans WHERE active=1 AND (expires IS NULL OR expires > ?)",
            (time.time(),)).fetchone()["c"]
        return {
            "total": total,
            "by_attack": by_attack,
            "by_country": by_country,
            "by_severity": by_severity,
            "top_ips": top_ips,
            "buckets": buckets,
            "banned": banned,
            "unique_ips": db.execute(
                "SELECT COUNT(DISTINCT ip) c FROM events WHERE epoch>=?", (since,)
            ).fetchone()["c"],
        }

    def event_counts(self) -> Dict[str, int]:
        rows = self.db.execute(
            "SELECT attack_code, COUNT(*) n FROM events GROUP BY attack_code").fetchall()
        return {r["attack_code"]: r["n"] for r in rows}

    # ---- geo cache ----------------------------------------------------
    def geo_get(self, ip: str) -> Optional[Dict[str, Any]]:
        row = self.db.execute("SELECT * FROM geo WHERE ip=?", (ip,)).fetchone()
        return dict(row) if row else None

    def geo_put(self, ip: str, country: str, cc: str, city: str, isp: str) -> None:
        self.db.execute(
            "INSERT INTO geo(ip, country, cc, city, isp, updated) VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET country=excluded.country, cc=excluded.cc, "
            "city=excluded.city, isp=excluded.isp, updated=excluded.updated",
            (ip, country, cc, city, isp, time.time()),
        )

    def geo_missing(self, limit: int = 100) -> List[str]:
        rows = self.db.execute(
            "SELECT DISTINCT ip FROM events WHERE ip IS NOT NULL AND ip NOT IN "
            "(SELECT ip FROM geo) LIMIT ?", (limit,)).fetchall()
        return [r["ip"] for r in rows]

    # ---- bans ---------------------------------------------------------
    def active_ban(self, ip: str) -> bool:
        row = self.db.execute("SELECT active, expires FROM bans WHERE ip=?", (ip,)).fetchone()
        if not row:
            return False
        if row["active"] and (row["expires"] is None or row["expires"] > time.time()):
            return True
        return False

    def applied_ban(self, ip: str) -> bool:
        row = self.db.execute("SELECT active, applied, expires FROM bans WHERE ip=?", (ip,)).fetchone()
        return bool(row and row['active'] and row['applied'] and
                    (row['expires'] is None or row['expires'] > time.time()))

    def add_ban(self, ip: str, reason: str, source: str, minutes: int,
                applied: bool = False) -> None:
        now = time.time()
        expires = now + minutes * 60 if minutes > 0 else None
        self.write(
            "INSERT INTO bans(ip, reason, source, created, expires, active, applied) "
            "VALUES(?,?,?,?,?,1,?) ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, "
            "source=excluded.source, created=excluded.created, expires=excluded.expires, "
            "active=1, applied=excluded.applied",
            (ip, reason, source, now, expires, 1 if applied else 0),
        )
        self.write(
            "UPDATE events SET banned=1 WHERE ip=? AND epoch>=?", (ip, now - 86400))
        self.commit()

    def remove_ban(self, ip: str) -> None:
        self.write("UPDATE bans SET active=0 WHERE ip=?", (ip,))
        self.commit()

    def list_bans(self) -> List[Dict[str, Any]]:
        rows = self.db.execute(
            "SELECT b.*, (SELECT COUNT(*) FROM events e WHERE e.ip=b.ip) hits, "
            "(SELECT cc FROM geo g WHERE g.ip=b.ip) cc "
            "FROM bans b WHERE b.active=1 ORDER BY b.created DESC").fetchall()
        return [dict(r) for r in rows]

    def ban_counts(self) -> Dict[str, int]:
        now = time.time()
        rows = self.db.execute(
            "SELECT COUNT(*) c, SUM(CASE WHEN expires IS NULL OR expires>? THEN 1 ELSE 0 END) live "
            "FROM bans WHERE active=1", (now,)).fetchone()
        return {"total": rows["c"] or 0, "live": rows["live"] or 0}

    # ---- blacklist feeds ----------------------------------------------
    def add_feed_range(self, feed: str, start: int, end: int, ip: str) -> None:
        self.db.execute(
            "INSERT OR IGNORE INTO feed_ips(feed, start, end, ip) VALUES(?,?,?,?)",
            (feed, start, end, ip))

    def feed_match(self, ip_int: int) -> Optional[str]:
        row = self.db.execute(
            "SELECT feed FROM feed_ips WHERE start<=? AND end>=? LIMIT 1",
            (ip_int, ip_int)).fetchone()
        return row["feed"] if row else None

    def feed_total(self) -> int:
        return int(self.db.execute("SELECT COUNT(*) c FROM feed_ips").fetchone()["c"])

    def list_feeds(self) -> List[Dict[str, Any]]:
        return [dict(r) for r in self.db.execute("SELECT * FROM feeds ORDER BY name")]

    def save_feed(self, name: str, url: str, count: int, error: str = "") -> None:
        self.db.execute(
            "INSERT INTO feeds(name, url, updated, count, enabled, error) VALUES(?,?,?,?,1,?) "
            "ON CONFLICT(name) DO UPDATE SET url=excluded.url, updated=excluded.updated, "
            "count=excluded.count, error=excluded.error",
            (name, url, time.time(), count, error),
        )
        self.db.commit()

    def clear_feed(self, name: str) -> None:
        self.db.execute("DELETE FROM feed_ips WHERE feed=?", (name,))
        self.db.commit()

    # ---- CVEs ---------------------------------------------------------
    def save_cves(self, rows: List[Dict[str, Any]]) -> None:
        self.db.executemany(
            "INSERT OR IGNORE INTO cves(id, package, installed, fixed, cve, usn, priority, "
            "published, summary) VALUES(:id,:package,:installed,:fixed,:cve,:usn,"
            ":priority,:published,:summary)", rows)
        self.db.commit()

    def list_cves(self) -> List[Dict[str, Any]]:
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM cves ORDER BY CASE priority WHEN 'critical' THEN 0 "
            "WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, package")]

    def clear_cves(self) -> None:
        self.db.execute("DELETE FROM cves")
        self.db.commit()
