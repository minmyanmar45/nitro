from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable, List, Optional

from .models import LogEntry
from .timestamps import log_epoch
from datetime import datetime, timezone

COMBINED = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)
JSON_WEB = re.compile(r'"remote_addr"\s*:\s*"(?P<ip>[^"]+)".*?"request"\s*:\s*"(?P<req>[^"]+)".*?"status"\s*:\s*(?P<status>\d{3})')

SSH_FAIL = re.compile(
    r"(?i)Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\w.:]+) port \d+"
)
SSH_INVALID = re.compile(r"(?i)Invalid user (?P<user>\S+) from (?P<ip>[\w.:]+)")
SSH_OK = re.compile(r"(?i)Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\w.:]+)")
MARIADB_DENIED = re.compile(r"Access denied for user '(?P<user>[^']*)'@'(?P<ip>[^']*)'", re.I)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _kind(name: str) -> Optional[str]:
    low = name.lower()
    if any(k in low for k in ("access", "nginx", "apache", "httpd", "web")):
        return "web"
    if any(k in low for k in ("auth", "secure", "sshd", "syslog")):
        return "auth"
    if any(k in low for k in ("mariadb", "mysql", "mariadb")):
        return "mariadb"
    if "mongo" in low:
        return "mongodb"
    return None


def _sniff(line: str) -> str:
    if COMBINED.search(line):
        return "web"
    if "sshd" in line or "Failed password" in line or "Invalid user" in line:
        return "auth"
    if "Access denied for user" in line:
        return "mariadb"
    if '"Authentication failed"' in line or '"Unauthorized"' in line:
        return "mongodb"
    return "web"


def _web_entry(line: str, source: str) -> Optional[LogEntry]:
    m = COMBINED.search(line)
    if m:
        return LogEntry(
            ts=m.group("ts"),
            source="web",
            ip=m.group("ip"),
            method=m.group("method"),
            path=m.group("path"),
            status=int(m.group("status")),
            user_agent=m.group("ua") or "",
            message=line,
            raw=line,
        )
    j = JSON_WEB.search(line)
    if j:
        req = j.group("req").split(" ", 1)
        method = req[0] if req else None
        path = req[1].split(" ", 1)[0] if len(req) > 1 else None
        return LogEntry(
            ts=_source_time(line),
            source="web",
            ip=j.group("ip"),
            method=method,
            path=path,
            status=int(j.group("status")),
            message=line,
            raw=line,
        )
    return None


def _source_time(line: str) -> str:
    epoch, inferred = log_epoch(line)
    return "" if inferred else datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def _auth_entry(line: str) -> Optional[LogEntry]:
    m = SSH_FAIL.search(line) or SSH_INVALID.search(line) or SSH_OK.search(line)
    ip = m.group("ip") if m else None
    user = m.group("user") if m else None
    if not ip:
        found = IPV4.search(line)
        ip = found.group(0) if found else None
    return LogEntry(
        ts=_source_time(line),
        source="auth",
        ip=ip,
        user=user,
        message=line,
        raw=line,
    )


def _db_entry(line: str, source: str) -> LogEntry:
    m = MARIADB_DENIED.search(line)
    ip = m.group("ip") if m else None
    user = m.group("user") if m else None
    if not ip:
        found = IPV4.search(line)
        ip = found.group(0) if found else None
    return LogEntry(ts=_source_time(line), source=source, ip=ip, user=user, message=line, raw=line)


def parse_line(line: str, source: Optional[str] = None) -> Optional[LogEntry]:
    line = line.strip()
    if not line:
        return None
    kind = source or _sniff(line)
    if kind == "web":
        return _web_entry(line, kind)
    if kind == "auth":
        return _auth_entry(line)
    if kind in ("mariadb", "mongodb"):
        return _db_entry(line, kind)
    return None


def parse_file(path: Path) -> List[LogEntry]:
    kind = _kind(path.name)
    entries: List[LogEntry] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                entry = parse_line(line, kind)
                if entry is not None:
                    entry.file = str(path)
                    entries.append(entry)
    except OSError:
        return []
    return entries


def parse_dir(directory: Path) -> List[LogEntry]:
    entries: List[LogEntry] = []
    for path in sorted(Path(directory).rglob("*")):
        if path.is_file():
            entries.extend(parse_file(path))
    return entries


def parse_lines(lines: Iterable[str]) -> List[LogEntry]:
    out = []
    for line in lines:
        entry = parse_line(line)
        if entry:
            out.append(entry)
    return out
