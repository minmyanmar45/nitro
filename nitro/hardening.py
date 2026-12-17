from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Optional

from .models import HostCheck

RISKY_PORTS = {
    3306: "MariaDB/MySQL",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    5432: "PostgreSQL",
    11211: "Memcached",
    2375: "Docker API",
    5984: "CouchDB",
}
SSH_DROPIN = "/etc/ssh/sshd_config.d/*.conf"
SSH_MAIN = "/etc/ssh/sshd_config"


def _read(path: str) -> Optional[str]:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _run(cmd: List[str], timeout: int = 8) -> Optional[subprocess.CompletedProcess]:
    if not shutil.which(cmd[0]):
        return None
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None


def ssh_setting(key: str) -> Optional[str]:
    """First value for key that sshd reads. Drop-ins load at the Include
    line, so the main file is read first; lines inside a Match block do
    not count for global settings."""
    files = [SSH_MAIN] + sorted(glob.glob(SSH_DROPIN))
    for path in files:
        text = _read(path)
        if not text:
            continue
        # Stop at the first Match block: global keys after it are ignored.
        head = text
        hit = re.search(r"(?mi)^\s*match\s", text)
        if hit:
            head = text[:hit.start()]
        for line in head.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if parts and parts[0].lower() == key.lower():
                value = parts[1].strip().strip('"') if len(parts) > 1 else ""
                return value.split("#", 1)[0].strip()
    return None


def _sysctl(path: str) -> Optional[str]:
    text = _read(f"/proc/sys/{path.replace('.', '/')}")
    return text.strip() if text else None


def _check(checks: List[HostCheck], check_id: str, title: str, severity: str,
           status: str, detail: str, remediation: str, owasp: str) -> None:
    checks.append(HostCheck(check_id, title, severity, status, detail, remediation, owasp))


def check_ssh(checks: List[HostCheck]) -> None:
    root = ssh_setting("PermitRootLogin")
    if root is None:
        _check(checks, "SSH-ROOT", "SSH root login", "high", "warn",
               "PermitRootLogin is not set explicitly.", "Set 'PermitRootLogin no' in sshd_config.",
               "A07:2021")
    elif root.lower() in ("no", "prohibit-password", "forced-commands-only"):
        _check(checks, "SSH-ROOT", "SSH root login", "high", "pass",
               f"PermitRootLogin {root}.", "Keep this value.", "A07:2021")
    else:
        _check(checks, "SSH-ROOT", "SSH root login", "high", "fail",
               f"PermitRootLogin {root}.", "Set 'PermitRootLogin no' and reload sshd.", "A07:2021")

    pw = ssh_setting("PasswordAuthentication")
    if pw is None:
        _check(checks, "SSH-PASSWORD", "SSH password authentication", "high", "warn",
               "PasswordAuthentication is not set explicitly (default may be yes).",
               "Set 'PasswordAuthentication no' and use SSH keys.", "A07:2021")
    elif pw.lower() == "no":
        _check(checks, "SSH-PASSWORD", "SSH password authentication", "high", "pass",
               "Password login is disabled.", "Keep key-only access.", "A07:2021")
    else:
        _check(checks, "SSH-PASSWORD", "SSH password authentication", "high", "fail",
               f"PasswordAuthentication {pw}.", "Disable password login; use keys and fail2ban.",
               "A07:2021")

    tries = ssh_setting("MaxAuthTries")
    try:
        tries_n = int(tries) if tries else None
    except ValueError:
        tries_n = None
    if tries_n is None:
        _check(checks, "SSH-MAXTRIES", "SSH MaxAuthTries", "medium", "warn",
               "MaxAuthTries is not set (default 6).", "Set 'MaxAuthTries 3'.", "A07:2021")
    elif tries_n <= 4:
        _check(checks, "SSH-MAXTRIES", "SSH MaxAuthTries", "medium", "pass",
               f"MaxAuthTries {tries_n}.", "Keep this value.", "A07:2021")
    else:
        _check(checks, "SSH-MAXTRIES", "SSH MaxAuthTries", "medium", "fail",
               f"MaxAuthTries {tries_n}.", "Set 'MaxAuthTries 3'.", "A07:2021")

    empty = ssh_setting("PermitEmptyPasswords")
    if empty and empty.lower() == "yes":
        _check(checks, "SSH-EMPTY", "SSH empty passwords", "critical", "fail",
               "PermitEmptyPasswords yes.", "Set 'PermitEmptyPasswords no'.", "A07:2021")


def check_firewall(checks: List[HostCheck]) -> None:
    fwd = _run(["firewall-cmd", "--state"])
    if fwd is not None:
        active = fwd.returncode == 0 and "running" in (fwd.stdout or "").lower()
        _check(checks, "FW-FIREWALLD", "Host firewall (firewalld)", "high",
               "pass" if active else "fail",
               "firewalld is running." if active else "firewalld is installed but not running.",
               "Start firewalld: sudo systemctl enable --now firewalld", "A05:2021")
        return
    ufw = _run(["ufw", "status"])
    if ufw is not None:
        active = "Status: active" in (ufw.stdout or "")
        _check(checks, "FW-UFW", "Host firewall (ufw)", "high",
               "pass" if active else "fail",
               "ufw is active." if active else "ufw is installed but not active.",
               "Enable a default-deny inbound policy: sudo ufw default deny incoming",
               "A05:2021")
        return
    ipt = _run(["iptables", "-S", "INPUT"])
    if ipt is not None and ipt.returncode == 0:
        drop = "DROP" in (ipt.stdout or "") or "REJECT" in (ipt.stdout or "")
        _check(checks, "FW-IPTABLES", "Host firewall (iptables)", "high",
               "pass" if drop else "warn",
               "iptables has a drop policy." if drop else "iptables has no default drop policy.",
               "Apply the baseline in deploy/iptables-baseline.sh.", "A05:2021")
    else:
        _check(checks, "FW-IPTABLES", "Host firewall", "high", "skip",
               "No firewall command is readable without root.", "Check ufw or iptables manually.",
               "A05:2021")


def check_fail2ban(checks: List[HostCheck]) -> None:
    active = _run(["systemctl", "is-active", "fail2ban"])
    if active is None:
        _check(checks, "F2B", "fail2ban", "high", "skip", "systemctl is not available.",
               "Install fail2ban and the jails in deploy/fail2ban.", "A07:2021")
        return
    state = (active.stdout or "").strip()
    _check(checks, "F2B", "fail2ban", "high", "pass" if state == "active" else "fail",
           f"fail2ban is {state or 'unknown'}.",
           "Install fail2ban and the jails in deploy/fail2ban.", "A07:2021")


def check_unattended(checks: List[HostCheck]) -> None:
    exists = (os.path.exists("/etc/apt/apt.conf.d/20auto-upgrades")
              or os.path.exists("/etc/dnf/automatic.conf"))
    _check(checks, "PATCH", "Automatic security updates", "high",
           "pass" if exists else "warn",
           "Automatic security updates are configured." if exists else "No automatic upgrades file found.",
           "On Debian/Ubuntu install unattended-upgrades. On RHEL family enable dnf-automatic.",
           "A06:2021")


def check_sysctl(checks: List[HostCheck]) -> None:
    syncookies = _sysctl("net.ipv4.tcp_syncookies")
    if syncookies is not None:
        _check(checks, "SYSCTL-SYNCOOKIES", "TCP SYN cookies", "medium",
               "pass" if syncookies == "1" else "fail",
               f"tcp_syncookies={syncookies}.", "Set net.ipv4.tcp_syncookies=1.", "A05:2021")
    forward = _sysctl("net.ipv4.ip_forward")
    if forward is not None:
        _check(checks, "SYSCTL-FORWARD", "IP forwarding", "low",
               "pass" if forward == "0" else "warn",
               f"ip_forward={forward}.", "Set net.ipv4.ip_forward=0 unless the host routes traffic.",
               "A05:2021")
    rp = _sysctl("net.ipv4.conf.all.rp_filter")
    if rp is not None:
        _check(checks, "SYSCTL-RPFILTER", "Reverse path filter", "medium",
               "pass" if rp == "1" else "warn",
               f"rp_filter={rp}.", "Set net.ipv4.conf.all.rp_filter=1.", "A05:2021")


def check_listeners(checks: List[HostCheck]) -> None:
    ss = _run(["ss", "-tulpnH"])
    if ss is None or ss.returncode != 0:
        _check(checks, "PORTS", "Public database ports", "high", "skip",
               "ss is not available.", "Run 'ss -tulpn' and close database ports.", "A05:2021")
        return
    exposed: List[str] = []
    for line in (ss.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        local = parts[4]
        m = re.match(r"^(0\.0\.0\.0|\[::\]|\*)[:.](\d+)$", local)
        if not m:
            continue
        port = int(m.group(2))
        if port in RISKY_PORTS:
            exposed.append(f"{RISKY_PORTS[port]}:{port}")
    if exposed:
        _check(checks, "PORTS", "Public database ports", "high", "fail",
               "Listening on all interfaces: " + ", ".join(sorted(set(exposed))),
               "Bind services to 127.0.0.1 or a private network, then block the ports with iptables.",
               "A05:2021")
    else:
        _check(checks, "PORTS", "Public database ports", "high", "pass",
               "No database port listens on all interfaces.", "Keep this configuration.", "A05:2021")


def check_mysql(checks: List[HostCheck]) -> None:
    paths = glob.glob("/etc/mysql/**/*.cnf", recursive=True)
    if not paths:
        _check(checks, "DB-MYSQL", "MariaDB bind address", "high", "skip",
               "No /etc/mysql configuration found.", "Set bind-address=127.0.0.1 if MariaDB is used.",
               "A05:2021")
        return
    bind = None
    for path in sorted(paths):
        text = _read(path) or ""
        for line in text.splitlines():
            m = re.match(r"\s*(?:bind[-_]address)\s*=\s*(\S+)", line, re.I)
            if m:
                bind = m.group(1).strip()
    if bind in ("127.0.0.1", "localhost", "::1"):
        _check(checks, "DB-MYSQL", "MariaDB bind address", "high", "pass",
               f"bind-address={bind}.", "Keep local-only binding.", "A05:2021")
    else:
        _check(checks, "DB-MYSQL", "MariaDB bind address", "high", "fail",
               f"bind-address={bind or 'not set (may listen on all interfaces)'}.",
               "Set bind-address=127.0.0.1 and use an SSH tunnel or a private network.",
               "A05:2021")


def check_mongo(checks: List[HostCheck]) -> None:
    text = _read("/etc/mongod.conf")
    if not text:
        _check(checks, "DB-MONGO", "MongoDB exposure", "high", "skip",
               "No /etc/mongod.conf found.", "Set net.bindIp=127.0.0.1 and security.authorization=enabled.",
               "A05:2021")
        return
    bind = re.search(r"^\s*bindIp\s*:\s*(.+)$", text, re.M)
    auth = re.search(r"^\s*authorization\s*:\s*(\w+)", text, re.M)
    bind_val = bind.group(1).strip() if bind else "default (127.0.0.1)"
    auth_val = auth.group(1).strip() if auth else "disabled"
    unsafe_bind = "0.0.0.0" in bind_val or bind_val.strip() == "::"
    if unsafe_bind or auth_val != "enabled":
        _check(checks, "DB-MONGO", "MongoDB exposure", "high", "fail",
               f"bindIp={bind_val}, authorization={auth_val}.",
               "Set net.bindIp: 127.0.0.1 and security.authorization: enabled.", "A05:2021")
    else:
        _check(checks, "DB-MONGO", "MongoDB exposure", "high", "pass",
               f"bindIp={bind_val}, authorization={auth_val}.", "Keep this configuration.", "A05:2021")


def check_shadow(checks: List[HostCheck]) -> None:
    try:
        mode = os.stat("/etc/shadow").st_mode & 0o777
    except OSError:
        _check(checks, "SHADOW", "/etc/shadow permissions", "high", "skip",
               "/etc/shadow is not readable.", "Verify with 'stat -c %a /etc/shadow'.", "A02:2021")
        return
    ok = mode in (0o640, 0o600) or (mode & 0o077) == 0
    _check(checks, "SHADOW", "/etc/shadow permissions", "high",
           "pass" if ok else "fail", f"/etc/shadow mode {oct(mode)}.",
           "chmod 640 /etc/shadow && chown root:shadow /etc/shadow", "A02:2021")


def check_modsecurity(checks: List[HostCheck]) -> None:
    present = os.path.exists("/etc/modsecurity") or os.path.exists("/usr/lib/apache2/modules/mod_security2.so")
    _check(checks, "WAF", "ModSecurity WAF", "high",
           "pass" if present else "warn",
           "ModSecurity is installed." if present else "ModSecurity was not found.",
           "Install libapache2-mod-security2 or the nginx connector, then load the CRS rules.",
           "A05:2021")


def check_journal(checks: List[HostCheck]) -> None:
    present = os.path.exists("/var/log/auth.log") or os.path.exists("/var/log/secure")
    _check(checks, "LOGS", "Security log retention", "medium",
           "pass" if present else "warn",
           "Auth logs are present." if present else "No auth log found; journald may hold them.",
           "Enable persistent journald logs and ship them to a central store.", "A09:2021")


def run_checks() -> List[HostCheck]:
    checks: List[HostCheck] = []
    for fn in (check_ssh, check_firewall, check_fail2ban, check_unattended,
               check_sysctl, check_listeners, check_mysql, check_mongo,
               check_shadow, check_modsecurity, check_journal):
        try:
            fn(checks)
        except Exception as exc:  # keep the audit running on one bad check
            name = fn.__name__.replace("check_", "").upper()
            _check(checks, f"ERR-{name}", f"Check {name} failed", "low", "skip",
                   f"{type(exc).__name__}: {exc}", "Run this check manually.", "")
    return checks


def summarize(checks: List[HostCheck]) -> Dict[str, int]:
    out = {"total": len(checks), "pass": 0, "fail": 0, "warn": 0, "skip": 0}
    for c in checks:
        out[c.status] = out.get(c.status, 0) + 1
    return out
