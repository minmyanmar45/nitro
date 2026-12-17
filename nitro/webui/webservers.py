"""Detect nginx and Apache log locations and show recent web traffic in plain
language.

Read-only and bounded: each log file is read from its end, never from the
start. This module never changes a web server configuration and never enables
logging.
"""
from __future__ import annotations

import copy
import ipaddress
import os
import re
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote

from . import events

MAX_BYTES = 262_144      # last 256 KiB of each log file
MAX_LINES = 400          # lines parsed per file
MAX_FILES = 8            # log files per server section
MAX_SECTIONS = 12
CACHE_SECONDS = 4
DETECT_SECONDS = 60

# A declared log path is read only when it resolves inside one of these roots.
LOG_ROOTS = ("/var/log", "/var/www", "/srv", "/opt", "/home", "/data", "/run/log")

CONFIG_CANDIDATES = {
    "nginx": (
        "/etc/nginx/nginx.conf",
        "/etc/nginx/conf.d/*.conf",
        "/etc/nginx/sites-enabled/*",
        "/usr/local/nginx/conf/nginx.conf",
        "/usr/local/etc/nginx/nginx.conf",
    ),
    "apache": (
        "/etc/apache2/apache2.conf",
        "/etc/apache2/sites-enabled/*.conf",
        "/etc/apache2/conf-enabled/*.conf",
        "/etc/httpd/conf/httpd.conf",
        "/etc/httpd/conf.d/*.conf",
        "/etc/httpd/conf-enabled/*.conf",
        "/etc/httpd/sites-enabled/*.conf",
        "/etc/httpd/conf/httpd.conf",
    ),
}

DEFAULT_LOGS = {
    "nginx": (
        "/var/log/nginx/access.log",
        "/var/log/nginx/error.log",
        "/var/log/nginx/*access*.log",
        "/var/log/nginx/*error*.log",
    ),
    "apache": (
        "/var/log/apache2/access.log",
        "/var/log/apache2/error.log",
        "/var/log/apache2/*access*.log",
        "/var/log/apache2/*error*.log",
        "/var/log/httpd/access_log",
        "/var/log/httpd/error_log",
        "/var/log/httpd/*access*.log",
    ),
}

ENV_DEFAULTS = {
    "APACHE_LOG_DIR": "/var/log/apache2",
    "APACHE_CONFDIR": "/etc/apache2",
    "APACHE_RUN_DIR": "/run/apache2",
    "SERVERROOT": "/etc/apache2",
}

ACCESS = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>[^"]*?)'
    r' HTTP/[^"]*" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)

NGINX_ERROR = re.compile(
    r'^(?P<date>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>[a-z]+)\] '
    r'(?P<pid>\d+)#\d+: (?P<msg>.*)$'
)
APACHE_ERROR = re.compile(
    r'^\[(?P<ts>[^\]]+)\] \[(?P<level>[\w:]+)\] '
    r'(?:\[pid \d+(?::tid \d+)?\] )?(?:\[client (?P<client>[^\]]+)\] )?(?P<msg>.*)$'
)

# code, plain label, severity, pattern on "path user-agent"
THREATS: List[Tuple[str, str, str, str]] = [
    ("WEB-TMP-EXEC", "Attempt to write and execute a file in /tmp", "critical",
     r"(?i)(/tmp/|%2ftmp%2f|/var/tmp/|/dev/shm/)"),
    ("WEB-TRAVERSAL-READ", "Path traversal/file read attempt", "high",
     r"(?i)(\.\./|%2e%2e|\.\.%2f|%252e%252e|\.\.\\)"),
    ("WEB-LFI", "File inclusion/read attempt (LFI/RFI)", "high",
     r"(?i)(php://|file://|expect://|data://|zip://|phar://|/etc/passwd|"
     r"/etc/shadow|/proc/self|/proc/version|/proc/environ|win\.ini|boot\.ini)"),
    ("WEB-RCE", "Command execution attempt (RCE)", "critical",
     r"(?i)(;\s*(wget|curl|bash|sh|nc|python)\b|\|\s*(bash|sh|nc)\b|/bin/sh|"
     r"cmd\.exe|powershell|\$\{jndi:|base64_decode\()"),
    ("WEB-SHELL", "Web shell probe", "high",
     r"(?i)(/(shell|cmd|c99|r57|wso|alfa|b374k|indoxploit)\.(php|jsp|aspx))"),
    ("WEB-UPLOAD-EXEC", "Upload and execution attempt", "high",
     r"(?i)(/upload|/uploads|file_upload|multipart/form-data|cmd=|exec=|shell=)"),
    ("WEB-SENSITIVE", "Sensitive/backup file probe", "high",
     r"(?i)(\.env\b|\.git/|\.svn/|wp-config\.php|/id_rsa|\.htpasswd|\.sql\b|"
     r"\.bak\b|\.old\b|/backup|/db\.php|\.DS_Store)"),
    ("WEB-SCAN", "File/path enumeration (scan)", "medium",
     r"(?i)(/wp-login|/wp-admin|/phpmyadmin|/adminer|/xmlrpc\.php|/server-status|"
     r"/actuator|\bnikto\b|\bnuclei\b|\bsqlmap\b|\bgobuster\b|\bdirb\b|"
     r"\bmasscan\b|\bzgrab\b|\bwpscan\b)"),
]

_LOCK = threading.Lock()
_DETECT: Dict[str, Any] = {"at": 0.0, "data": None}
_LIVE: Dict[str, Any] = {"at": 0.0, "data": None}


def clear_cache() -> None:
    with _LOCK:
        _DETECT["data"] = None
        _DETECT["at"] = 0.0
        _LIVE["data"] = None
        _LIVE["at"] = 0.0


# ---- config discovery -------------------------------------------------
def _expand(value: str, base: Path) -> str:
    text = value.strip().strip('"').strip("'").rstrip(";").strip()
    for key, replacement in ENV_DEFAULTS.items():
        text = text.replace("${%s}" % key, replacement)
    text = re.sub(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", "/var/log/apache2", text)
    if not text.startswith("/"):
        text = str(base / text)
    return text


def _allowed(path: Path) -> bool:
    try:
        real = path.resolve()
        if not real.is_file():
            return False
    except OSError:
        return False
    text = str(real)
    return any(text == root or text.startswith(root.rstrip("/") + "/") for root in LOG_ROOTS)


def _resolve_log(value: str, base: Path, server_dir: str) -> str:
    """Prefer a path that exists; Apache's relative 'logs/...' needs help."""
    candidate = Path(_expand(value, base))
    choices = [candidate]
    name = candidate.name
    if not candidate.is_absolute() or "logs/" in str(candidate):
        choices.append(Path(server_dir) / name)
    choices.append(Path("/var/log") / name)
    if "apache" in server_dir:
        choices.append(Path("/var/log/apache2") / name)
        choices.append(Path("/var/log/httpd") / name)
    for choice in choices:
        try:
            if choice.is_file():
                return str(choice)
        except OSError:
            continue
    return str(candidate)


def _config_files(kind: str) -> List[Path]:
    found: List[Path] = []
    seen = set()
    for pattern in CONFIG_CANDIDATES[kind]:
        try:
            matches = sorted(Path("/").glob(pattern.lstrip("/")))
        except (OSError, ValueError):
            continue
        for path in matches:
            try:
                if not path.is_file():
                    continue
                key = str(path.resolve())
            except OSError:
                continue
            if key in seen:
                continue
            seen.add(key)
            found.append(path)
            if len(found) >= 40:
                return found
    return found


def _directives(path: Path) -> List[List[str]]:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(400_000)
    except OSError:
        return []
    out: List[List[str]] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("}", "<")):
            continue
        parts = re.findall(r'"[^"]*"|\'[^\']*\'|\S+', line)
        out.append([part.strip('"\'') for part in parts])
    return out


def _scan_config(path: Path, kind: str) -> Tuple[List[str], List[str]]:
    base = path.parent
    server_dir = "/var/log/apache2" if "apache2" in str(path) else (
        "/var/log/httpd" if "httpd" in str(path) else "/var/log/apache2")
    access: List[str] = []
    errors: List[str] = []
    for parts in _directives(path):
        if not parts:
            continue
        key = parts[0].lower()
        if kind == "nginx":
            if key == "access_log" and len(parts) > 1:
                value = parts[1].rstrip(";").strip()
                if value in ("off", "stderr") or value.startswith(("syslog:", "/dev/stdout", "/dev/stderr")):
                    continue
                access.append(_resolve_log(value, base, server_dir))
            elif key == "error_log" and len(parts) > 1:
                value = parts[1].rstrip(";").strip()
                if value in ("stderr", "syslog:", "notice", "/dev/stderr", "off"):
                    continue
                errors.append(_resolve_log(value, base, server_dir))
        else:
            if key in ("customlog", "transferlog") and len(parts) > 1:
                value = parts[1].rstrip(";").strip()
                if value in ("off", "/dev/null") or value.lower().startswith("syslog"):
                    continue
                access.append(_resolve_log(value, base, server_dir))
            elif key == "errorlog" and len(parts) > 1:
                value = parts[1].rstrip(";").strip()
                if value in ("off", "/dev/null", "syslog", "stderr"):
                    continue
                errors.append(_resolve_log(value, base, server_dir))
    return _dedupe(access), _dedupe(errors)


def _dedupe(values: List[str]) -> List[str]:
    out: List[str] = []
    seen = set()
    for value in values:
        try:
            key = str(Path(value).resolve())
        except OSError:
            key = value
        if key in seen:
            continue
        seen.add(key)
        out.append(value)
    return out


def _default_logs(kind: str) -> Tuple[List[str], List[str]]:
    access: List[str] = []
    errors: List[str] = []
    for pattern in DEFAULT_LOGS[kind]:
        try:
            matches = sorted(Path("/").glob(pattern.lstrip("/")))
        except (OSError, ValueError):
            continue
        for path in matches:
            if not path.is_file():
                continue
            text = str(path)
            if "error" in path.name.lower():
                errors.append(text)
            else:
                access.append(text)
    return _dedupe(access), _dedupe(errors)


def _log_info(path: str) -> Dict[str, Any]:
    name = Path(path)
    info: Dict[str, Any] = {"path": path, "exists": False, "readable": False, "modified": None}
    try:
        info["exists"] = name.is_file()
        if info["exists"]:
            info["modified"] = name.stat().st_mtime
            info["readable"] = _allowed(name) and os.access(name, os.R_OK)
    except OSError:
        pass
    return info


def _server_running(kind: str) -> bool:
    """True when a process for this web server is actually running."""
    names = ("nginx",) if kind == "nginx" else ("apache2", "httpd", "apache")
    try:
        proc_root = Path("/proc")
        if not proc_root.is_dir():
            return True
        found_any = False
        for pid_dir in proc_root.iterdir():
            if not pid_dir.name.isdigit():
                continue
            try:
                data = (pid_dir / "cmdline").read_bytes()
            except OSError:
                continue
            found_any = True
            # Prefer the executable symlink, because nginx/apache rewrite their
            # process title (argv[0]) and would otherwise be missed.
            try:
                exe_path = os.readlink(str(pid_dir / "exe"))
                exe = exe_path.rsplit("/", 1)[-1].lower()
                if exe in names:
                    return True
                continue
            except OSError:
                pass
            if not data:
                continue
            text = data.replace(b"\x00", b" ").decode("utf-8", "replace").lower()
            if any(name in text for name in names):
                return True
        # If /proc is unreadable, keep old behaviour (show all).
        if not found_any:
            return True
    except OSError:
        return True
    return False


def detect(force: bool = False) -> Dict[str, Any]:
    """Return the web servers, their config files and their log files."""
    now = time.monotonic()
    with _LOCK:
        cached = _DETECT["data"]
        if cached and not force and now - _DETECT["at"] < DETECT_SECONDS:
            return copy.deepcopy(cached)

    sections: List[Dict[str, Any]] = []
    detected: List[str] = []
    notes: List[str] = []
    summary: List[Dict[str, Any]] = []
    any_running = _server_running("nginx") or _server_running("apache")
    for kind, label in (("nginx", "nginx"), ("apache", "Apache / httpd")):
        if any_running and not _server_running(kind):
            continue
        configs = []
        used: set = set()
        for path in _config_files(kind):
            access, errors = _scan_config(path, kind)
            # Each log path appears in one section only, so several config
            # files do not repeat the same file.
            def _fresh(values):
                out = []
                for value in values:
                    try:
                        key = str(Path(value).resolve())
                    except OSError:
                        key = value
                    if key in used:
                        continue
                    used.add(key)
                    out.append(value)
                return out
            access, errors = _fresh(access), _fresh(errors)
            if not access and not errors:
                continue
            configs.append({"path": str(path), "access": access, "error": errors})
        default_access, default_error = _default_logs(kind)
        for config in configs:
            sections.append({
                "server": kind,
                "label": label,
                "config": config["path"],
                "access": [_log_info(p) for p in config["access"][:MAX_FILES]],
                "error": [_log_info(p) for p in config["error"][:MAX_FILES]],
            })
        # Logs that exist but no readable config declares them.
        declared = {p for config in configs for p in config["access"] + config["error"]}
        declared_real = set()
        for value in declared:
            try:
                declared_real.add(str(Path(value).resolve()))
            except OSError:
                declared_real.add(value)
        extra_access = [p for p in default_access if str(Path(p).resolve()) not in declared_real]
        extra_error = [p for p in default_error if str(Path(p).resolve()) not in declared_real]
        if extra_access or extra_error:
            sections.append({
                "server": kind,
                "label": label,
                "config": "",
                "access": [_log_info(p) for p in extra_access[:MAX_FILES]],
                "error": [_log_info(p) for p in extra_error[:MAX_FILES]],
            })
        if configs or default_access or default_error:
            detected.append(kind)
        summary.append({
            "server": kind,
            "label": label,
            "configs": len(configs),
            "access_logs": len({p for c in configs for p in c["access"]} | set(default_access)),
            "error_logs": len({p for c in configs for p in c["error"]} | set(default_error)),
        })
    sections = sections[:MAX_SECTIONS]
    if not detected:
        notes.append("No nginx or Apache logs found. Configure access logging on your web server.")
    data = {"sections": sections, "servers": summary, "detected": detected,
            "notes": notes, "at": time.time()}
    with _LOCK:
        _DETECT.update({"at": now, "data": data})
    return copy.deepcopy(data)


# ---- line parsing -----------------------------------------------------
def status_text(code: Optional[int]) -> str:
    if code is None:
        return "Unknown"
    if code < 300:
        return "Successful response"
    if code < 400:
        return "Redirect"
    if code == 400:
        return "Bad request"
    if code == 401:
        return "Unauthorized"
    if code == 403:
        return "Forbidden / rejected"
    if code == 404:
        return "Not found"
    if code == 429:
        return "Too many requests"
    if code < 500:
        return "Other response"
    return "Server error"


def _epoch(local: str) -> float:
    text = local.strip()
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(text, fmt).timestamp()
        except ValueError:
            continue
    return time.time()


def _access_match(line: str):
    for text in (line, _strip_prefix(line)):
        match = ACCESS.search(text)
        if not match:
            continue
        try:
            ipaddress.ip_address(match.group("ip"))
        except ValueError:
            continue
        return match
    return None


def _strip_prefix(line: str) -> str:
    parts = line.split(" ", 1)
    if len(parts) != 2:
        return line
    try:
        ipaddress.ip_address(parts[0].split(":")[0])
        return line
    except ValueError:
        return parts[1]


def assess(path: str, user_agent: str) -> Optional[Dict[str, str]]:
    original = " ".join([path or "", user_agent or ""])[:8192]
    text = " ".join([original, unquote(original), original.replace("+", " ")])
    for code, label, severity, pattern in THREATS:
        if re.search(pattern, text):
            return {"code": code, "label": label, "severity": severity, "plain": _plain(code)}
    return None


def _plain(code: str) -> str:
    return {
        "WEB-TMP-EXEC": "A URL suggests writing and running a file in /tmp. Check the host for unexpected files.",
        "WEB-TRAVERSAL-READ": "A URL contains ../ sequences suggesting access outside an allowed directory.",
        "WEB-LFI": "Suspected abuse of file inclusion or file reading functions.",
        "WEB-RCE": "A URL contains indicators of server command execution.",
        "WEB-SHELL": "A request probes a possible existing web shell.",
        "WEB-UPLOAD-EXEC": "A request suggests uploading a file and executing it on the server.",
        "WEB-SENSITIVE": "A request probes sensitive or backup files such as .env, .git or .bak.",
        "WEB-SCAN": "Sequential file and path probing associated with a scanner.",
    }.get(code, "")


def parse_access_line(line: str, log: str = "") -> Optional[Dict[str, Any]]:
    match = _access_match(line.strip())
    if not match:
        return None
    user_agent = match.group("ua") or ""
    path = match.group("path") or ""
    status = int(match.group("status"))
    size = match.group("size")
    threat = assess(path + " " + (match.group("ref") or ""), user_agent)
    record = {
        "kind": "access",
        "time": _epoch(match.group("ts")),
        "ip": match.group("ip"),
        "method": match.group("method"),
        "target": path.split("?")[0][:300] or "/",
        "query": path.split("?", 1)[1][:300] if "?" in path else "",
        "status": status,
        "status_text": status_text(status),
        "bytes": int(size) if str(size).isdigit() else None,
        "user_agent": user_agent[:400],
        "browser": events.guess_browser(user_agent),
        "os": events.guess_os(user_agent),
        "device": events.guess_device(user_agent),
        "tool": events.guess_tool(user_agent),
        "threat": threat,
        "log": log,
        "line": line.strip()[:600],
    }
    record["plain"] = (
        f"{record['ip']}: {record['method']} {record['target']} requested "
        f"Server returned {status} ({record['status_text']}) returned.")
    return record


def parse_error_line(line: str, log: str = "") -> Optional[Dict[str, Any]]:
    text = line.strip()
    if not text:
        return None
    ip = ""
    request = ""
    level = ""
    message = ""
    stamp = time.time()
    nginx = NGINX_ERROR.match(text)
    if nginx:
        level = nginx.group("level")
        message = nginx.group("msg")
        try:
            stamp = datetime.strptime(nginx.group("date"), "%Y/%m/%d %H:%M:%S").timestamp()
        except ValueError:
            stamp = time.time()
        client = re.search(r"client:\s*([0-9a-fA-F:.]+)", message)
        ip = client.group(1) if client else ""
        req = re.search(r'request:\s*"([^"]*)"', message)
        request = req.group(1) if req else ""
    else:
        apache = APACHE_ERROR.match(text)
        if not apache:
            return None
        level = apache.group("level").split(":")[-1]
        message = apache.group("msg")
        client = apache.group("client") or ""
        ip = client.split(":")[0] if client else ""
        request = message if re.match(r"^[A-Z]+ \S+ HTTP/", message) else ""
        for fmt in ("%a %b %d %H:%M:%S.%f %Y", "%a %b %d %H:%M:%S %Y"):
            try:
                stamp = datetime.strptime(apache.group("ts").strip(), fmt).timestamp()
                break
            except ValueError:
                continue
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            ip = ""
    target = request.split(" ")[1] if " " in request else request
    threat = assess(target or message, "")
    return {
        "kind": "error",
        "time": stamp,
        "ip": ip,
        "level": level or "error",
        "level_text": {"crit": "Critical", "error": "Server error",
                       "warn": "Warning", "notice": "Notice"}.get(level, level or "Server error"),
        "target": (target or "")[:300],
        "request": request[:300],
        "message": message[:600],
        "threat": threat,
        "log": log,
        "line": text[:600],
        "plain": f"{ip or 'Unknown client'}: the server could not handle the request. {message[:200]}",
    }


# ---- bounded tail read ------------------------------------------------
def tail_lines(path: str, max_bytes: int = MAX_BYTES, max_lines: int = MAX_LINES) -> List[str]:
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - max_bytes))
            data = handle.read(max_bytes)
    except OSError:
        return []
    lines = data.decode("utf-8", "replace").splitlines()
    if size > max_bytes and lines:
        lines = lines[1:]  # first line is probably cut
    return lines[-max_lines:]


def _rotated_sibling(path: str) -> Optional[str]:
    """Return an uncompressed rotated sibling when the live log is empty."""
    for suffix in (".1", ".0"):
        candidate = path + suffix
        try:
            if _allowed(Path(candidate)) and os.access(candidate, os.R_OK):
                return candidate
        except OSError:
            continue
    return None


def _section_logs(paths: List[Dict[str, Any]], kind: str, limit: int) -> Tuple[List[Dict[str, Any]], List[str]]:
    records: List[Dict[str, Any]] = []
    missing: List[str] = []
    parser = parse_access_line if kind == "access" else parse_error_line
    for info in paths[:MAX_FILES]:
        path = info.get("path", "")
        if not info.get("readable"):
            missing.append(path)
            continue
        parsed: List[Dict[str, Any]] = []
        for line in tail_lines(path):
            record = parser(line, path)
            if record:
                parsed.append(record)
        # When the live file has no parseable records (common right after
        # log rotation), fall back to the most recent rotated sibling so
        # recent traffic and errors stay visible.
        if not parsed:
            sibling = _rotated_sibling(path)
            if sibling:
                for line in tail_lines(sibling):
                    record = parser(line, sibling)
                    if record:
                        parsed.append(record)
        records.extend(parsed)
    records.sort(key=lambda row: row.get("time") or 0, reverse=True)
    return records[:limit], missing


def live(limit: int = 80, sections: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Recent access and error log records, grouped by web config file."""
    limit = max(10, min(200, int(limit)))
    now = time.monotonic()
    with _LOCK:
        cached = _LIVE["data"]
        if cached and sections is None and _LIVE.get("limit") == limit and now - _LIVE["at"] < CACHE_SECONDS:
            return copy.deepcopy(cached)

    inventory = detect() if sections is None else {"servers": [], "notes": [], "detected": []}
    source_sections = sections if sections is not None else inventory["sections"]
    out: List[Dict[str, Any]] = []
    all_access: List[Dict[str, Any]] = []
    all_errors: List[Dict[str, Any]] = []
    for section in source_sections[:MAX_SECTIONS]:
        access, missing_access = _section_logs(section.get("access", []), "access", limit)
        errors, missing_error = _section_logs(section.get("error", []), "error", limit)
        out.append({
            "server": section.get("server", ""),
            "label": section.get("label", ""),
            "config": section.get("config", ""),
            "access": access,
            "errors": errors,
            "missing": missing_access + missing_error,
            "access_paths": section.get("access", []),
            "error_paths": section.get("error", []),
        })
        all_access.extend(access)
        all_errors.extend(errors)

    def _risky(rows):
        return [row for row in rows if row.get("threat")]

    data = {
        "at": time.time(),
        "sections": out,
        "servers": inventory.get("servers", []),
        "detected": inventory.get("detected", []),
        "notes": inventory.get("notes", []),
        "access": sorted(all_access, key=lambda r: r.get("time") or 0, reverse=True)[:limit * 2],
        "errors": sorted(all_errors, key=lambda r: r.get("time") or 0, reverse=True)[:limit],
        "totals": {
            "access": len(all_access),
            "errors": len(all_errors),
            "suspicious": len(_risky(all_access)),
            "blocked_ready": len({row.get("ip") for row in _risky(all_access) if row.get("ip")}),
        },
        "note": "Reads a bounded tail of access and error logs. This view does not enable logging or change server settings.",
    }
    if sections is None:
        with _LOCK:
            _LIVE.update({"at": now, "data": data, "limit": limit})
    return copy.deepcopy(data)
