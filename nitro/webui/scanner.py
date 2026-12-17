"""Host posture, running services and CVE lookup."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import firewall
from .store import Store

RELEASE = Path("/etc/os-release")
NOTICES = "https://ubuntu.com/security/notices.json?release={codename}&limit=100&offset={offset}"
CVE_CACHE_SECONDS = 6 * 3600


def _run(argv: List[str], timeout: int = 25) -> str:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout or ""


def os_info() -> Dict[str, str]:
    info = {"name": "Unknown", "version": "", "codename": "", "id": ""}
    try:
        for line in RELEASE.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            value = value.strip().strip('"')
            if key == "PRETTY_NAME":
                info["name"] = value
            elif key == "VERSION_ID":
                info["version"] = value
            elif key == "VERSION_CODENAME":
                info["codename"] = value
            elif key == "ID":
                info["id"] = value
    except OSError:
        pass
    try:
        info["kernel"] = Path("/proc/sys/kernel/osrelease").read_text().strip()
    except OSError:
        info["kernel"] = ""
    return info


def open_ports() -> List[Dict[str, Any]]:
    out = _run(["ss", "-lntup"], timeout=10) or _run(["ss", "-lnt"], timeout=10)
    ports: List[Dict[str, Any]] = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        proto = parts[0]
        local = parts[4] if parts[0] in ("tcp", "udp") else parts[4]
        addr, _, port = local.rpartition(":")
        proc = ""
        match = re.search(r'users:\(\("([^"]+)"', line)
        if match:
            proc = match.group(1)
        ports.append({
            "proto": proto.upper(),
            "addr": addr or "*",
            "port": int(port) if port.isdigit() else 0,
            "process": proc,
            "exposed": (addr in ("0.0.0.0", "::", "*", "[::]")),
        })
    ports.sort(key=lambda p: (p["port"], p["proto"]))
    return ports


def services() -> List[str]:
    out = _run(["systemctl", "list-units", "--type=service", "--state=running",
                "--no-legend", "--no-pager"], timeout=10)
    names = []
    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0].endswith(".service"):
            names.append(parts[0])
    return sorted(names)[:120]


def package_manager() -> str:
    """Return apt, dnf or yum. Empty when no supported manager is found."""
    for name, binary in (("apt", "apt-get"), ("dnf", "dnf"), ("yum", "yum")):
        if shutil.which(binary):
            return name
    return ""


def installed_packages() -> Dict[str, str]:
    packages: Dict[str, str] = {}
    if shutil.which("dpkg-query"):
        out = _run(["dpkg-query", "-W", "-f=${Package} ${Version}\n"], timeout=20)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                packages[parts[0]] = parts[1]
        return packages
    if shutil.which("rpm"):
        out = _run(["rpm", "-qa", "--qf", "%{NAME} %{VERSION}-%{RELEASE}\n"], timeout=30)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                packages[parts[0]] = parts[1]
    return packages


def _dnf_rows(security_only: bool = False) -> List[Dict[str, str]]:
    binary = shutil.which("dnf") or shutil.which("yum")
    if not binary:
        return []
    argv = [binary, "-q", "check-update"] + (["--security"] if security_only else [])
    out = _run(argv, timeout=60)
    rows: List[Dict[str, str]] = []
    for line in out.splitlines():
        line = line.strip()
        if not line or line.lower().startswith(("last metadata", "obsoleting", "security:")):
            continue
        parts = line.split()
        if len(parts) < 2 or "." not in parts[0]:
            continue
        name = parts[0].rsplit(".", 1)[0]
        rows.append({"package": name, "version": parts[1],
                     "origin": parts[2] if len(parts) > 2 else "", "security": security_only})
    return rows


def pending_updates() -> List[Dict[str, str]]:
    manager = package_manager()
    rows: List[Dict[str, str]] = []
    if manager == "apt":
        out = _run(["apt-get", "-s", "upgrade"], timeout=45)
        for line in out.splitlines():
            if not line.startswith("Inst "):
                continue
            match = re.match(r"Inst (\S+) (?:\[[^\]]*\] )?\(([^ ]+) ([^)]*)\)", line)
            if not match:
                continue
            origin = match.group(3)
            rows.append({
                "package": match.group(1),
                "version": match.group(2),
                "origin": origin,
                "security": "security" in origin.lower(),
            })
        return rows
    if manager in ("dnf", "yum"):
        security = {row["package"] for row in _dnf_rows(security_only=True)}
        for row in _dnf_rows(security_only=False):
            row["security"] = row["package"] in security
            rows.append(row)
    return rows


def _get_json(url: str, timeout: int = 20) -> Optional[Dict[str, Any]]:
    request = urllib.request.Request(url, headers={"User-Agent": "Nitro/0.2"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return None


def scan_cves(store: Store, refresh: bool = False, progress=None) -> Dict[str, Any]:
    """Match installed packages against Ubuntu security notices."""
    report = progress or (lambda percent, message: None)
    report(5, 'Identifying the operating system.')
    info = os_info()
    stamp = float(store.setting("cves_updated", "0") or 0)
    if not refresh and time.time() - stamp < CVE_CACHE_SECONDS and store.list_cves():
        return {"cached": True, "updated": stamp, "count": len(store.list_cves())}
    if not info["codename"] or info["id"] not in ("ubuntu", "debian", "kali"):
        # RHEL family: no USN API, so list pending security updates instead.
        report(20, 'Checking security updates offered by this operating system.')
        result = _scan_debian(store, info, note="CVE matching needs Ubuntu; pending security updates are listed for "
                                 + info["name"] + ".")
        report(95, 'Security update results saved.')
        return result
    if info["id"] != "ubuntu":
        report(20, 'Checking distribution security updates.')
        result = _scan_debian(store, info)
        report(95, 'Security update results saved.')
        return result
    report(15, 'Reading installed software versions.')
    packages = installed_packages()
    rows: Dict[str, Dict[str, Any]] = {}
    offline = False
    for page in range(3):
        report(25 + page * 20, 'Reading and comparing security notice batch '+str(page+1)+' of 3.')
        data = _get_json(NOTICES.format(codename=info["codename"], offset=page * 100))
        if not data:
            offline = True
            break
        notices = data.get("notices", [])
        if not notices:
            break
        for notice in notices:
            release_pkgs = (notice.get("release_packages") or {}).get(info["codename"]) or []
            seen = set()
            for entry in release_pkgs:
                name = entry.get("name", "")
                fixed = entry.get("version", "")
                if not name or name in seen:
                    continue
                seen.add(name)
                installed = packages.get(name)
                if not installed or installed == fixed:
                    continue
                cves = re.findall(r"CVE-\d{4}-\d{4,}", notice.get("description", ""))
                for cve in cves or [""]:
                    key = f"{name}:{cve or notice.get('id')}"
                    rows[key] = {
                        "id": key, "package": name, "installed": installed,
                        "fixed": fixed, "cve": cve, "usn": notice.get("id", ""),
                        "priority": "high" if entry.get("pocket") in (
                            "security", "esm-infra", "esm-apps") else "medium",
                        "published": (notice.get("published") or "")[:10],
                        "summary": (notice.get("title") or "")[:200],
                    }
    if offline and not rows:
        report(80, 'Security notice service unavailable. Checking local security updates instead.')
        result = _scan_debian(store, info, note="Ubuntu security API was not reachable. Distribution update fallback was used; this is not a complete CVE assessment.")
        report(95, 'Fallback results saved.')
        return result
    report(90, 'Saving the software findings.')
    store.clear_cves()
    store.save_cves(list(rows.values()))
    store.set_setting("cves_updated", str(time.time()))
    report(95, 'Results saved. Finalizing the check.')
    return {"cached": False, "updated": time.time(), "count": len(rows),
            "offline": offline}


def _scan_debian(store: Store, info: Dict[str, str], note: str = "") -> Dict[str, Any]:
    """No USN lookup here: list pending security upgrades as the CVE fallback."""
    store.clear_cves()
    rows = []
    for item in pending_updates():
        if not item["security"]:
            continue
        rows.append({
            "id": f"{item['package']}:pending", "package": item["package"],
            "installed": "", "fixed": item["version"], "cve": "",
            "usn": "", "priority": "medium", "published": "",
            "summary": "Security update available from the distribution.",
        })
    store.save_cves(rows)
    store.set_setting("cves_updated", str(time.time()))
    return {"cached": False, "updated": time.time(), "count": len(rows),
            "note": note or f"CVE matching needs Ubuntu; this host is {info['name']}."}


def ssh_tools() -> Dict[str, Any]:
    """SSH flags from the real values: sshd -T first, then the files in
    order. A flag is True only when the real value is the risky one.
    None means the value was not found, so the UI shows unknown."""
    from . import control
    try:
        status = control.ssh_status()
    except Exception:  # noqa: BLE001 - a bad read must not break the host page
        return {"ssh_password_auth": None, "ssh_root_login": None}
    password = status.get("password_auth")
    root = status.get("root_login")
    return {
        "ssh_password_auth": (True if str(password).lower() == "yes"
                              else (False if str(password).lower() == "no" else None)),
        "ssh_root_login": (False if str(root).lower() in ("no", "prohibit-password", "forced-commands-only")
                           else (True if str(root).lower() == "yes" else None)),
    }


def security_tools() -> Dict[str, Any]:
    tools = firewall.detect()
    tools["apparmor"] = Path("/sys/module/apparmor/parameters/enabled").exists() and _run(
        ["aa-status"], timeout=10).find("profiles are in enforce mode") > 0
    tools["unattended_upgrades"] = Path(
        "/etc/apt/apt.conf.d/20auto-upgrades").is_file()
    tools["auditd"] = bool(shutil.which("auditctl")) or Path("/etc/audit").is_dir()
    tools["reboot_required"] = Path("/var/run/reboot-required").is_file()
    tools.update(ssh_tools())
    return tools


def posture(store: Store) -> Dict[str, Any]:
    """Everything the dashboard shows on the host tab. Never raises."""
    from .. import hardening, nginx

    info = os_info()
    out: Dict[str, Any] = {
        "os": info,
        "load": "",
        "uptime": "",
        "ports": [],
        "services": [],
        "package_count": 0,
        "pending": [],
        "security_pending": 0,
        "tools": {},
        "hardening": {"summary": {}, "checks": []},
        "nginx": {"summary": {}, "checks": []},
        "cves": [],
        "country_blocks": firewall.country_blocks(store),
        "bans": store.list_bans(),
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    try:
        out["load"] = Path("/proc/loadavg").read_text().split()[0]
        uptime = float(Path("/proc/uptime").read_text().split()[0])
        out["uptime"] = f"{int(uptime // 86400)}d {int(uptime % 86400 // 3600)}h"
    except (OSError, IndexError, ValueError):
        pass
    try:
        out["ports"] = open_ports()
        out["services"] = services()
        out["package_count"] = len(installed_packages())
    except Exception:  # noqa: BLE001 - the dashboard must still render
        pass
    try:
        updates = pending_updates()
        out["pending"] = updates[:80]
        out["security_pending"] = sum(1 for u in updates if u["security"])
    except Exception:  # noqa: BLE001
        pass
    try:
        out["tools"] = security_tools()
    except Exception:  # noqa: BLE001
        pass
    try:
        checks = hardening.run_checks()
        out["hardening"] = {
            "summary": hardening.summarize(checks),
            "checks": [c.to_dict() for c in checks if c.status in ("fail", "warn")],
        }
    except Exception:  # noqa: BLE001
        pass
    try:
        result = nginx.audit(Path("/etc/nginx/sites-enabled"), Path("/etc/nginx/nginx.conf"))
        payload = nginx.audit_payload(result)
        out["nginx"] = {"summary": payload["summary"], "files": payload.get("files", []),
                        "module_loaded": payload.get("module_loaded"),
                        "server_blocks": payload.get("server_blocks", []),
                        "checks": [c for c in payload["checks"]
                                   if c["status"] in ("fail", "warn")],
                        "certbot_installed": nginx.certbot_installed(),
                        "certificates": nginx.list_certificates()}
    except Exception:  # noqa: BLE001
        pass
    out["cves"] = store.list_cves()[:100]
    return out
