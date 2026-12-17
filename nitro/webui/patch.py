"""Auto patch and service update. Dry run is the default.

- Security patch: apt-get update, then install only security-origin upgrades.
- Service update: apt-get install --only-upgrade <one package>.
Both write an audit row. A long apt run returns its last output lines.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import threading
import time
from typing import Any, Dict, List

from . import scanner
from .store import Store

LOCK = threading.Lock()
PACKAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+_.-]*$")

ALLOWED_PACKAGES = {
    "nginx", "fail2ban", "ufw", "iptables", "ipset", "python3",
    "openssl", "openssh-server", "modsecurity-crs",
    "libnginx-mod-http-modsecurity", "ca-certificates",
    "apparmor", "unattended-upgrades", "openssh-client", "sudo",
}


def pkg_manager() -> str:
    return scanner.package_manager()


def update_argv() -> List[str]:
    manager = pkg_manager()
    if manager == "apt":
        return ["apt-get", "update"]
    if manager == "dnf":
        return ["dnf", "-y", "makecache"]
    if manager == "yum":
        return ["yum", "-y", "makecache"]
    return []


def install_argv(names: List[str], security: bool = False) -> List[str]:
    manager = pkg_manager()
    if manager == "apt":
        return ["apt-get", "install", "-y"] + names
    if manager == "dnf":
        if security:
            return ["dnf", "-y", "upgrade", "--security"]
        return ["dnf", "-y", "upgrade"] + names
    if manager == "yum":
        if security:
            return ["yum", "-y", "update", "--security"]
        return ["yum", "-y", "update"] + names
    return []


def run_apt(store: Store, argv: List[str], actor: str, label: str,
            timeout: int = 1200) -> Dict[str, Any]:
    """Run one package command. The name is kept for older callers."""
    try:
        env = dict(os.environ)
        env["DEBIAN_FRONTEND"] = "noninteractive"
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)
        out = ((proc.stdout or "") + (proc.stderr or "")).strip()
        lines = out.splitlines()[-40:]
        rc = proc.returncode
    except (OSError, subprocess.SubprocessError) as exc:
        lines = [f"{type(exc).__name__}: {exc}"]
        rc = -1
    store.audit(actor, label, f"argv={' '.join(argv)} rc={rc}")
    clear_security_cache()
    return {"ok": rc == 0, "returncode": rc, "output_lines": lines,
            "output": "\n".join(lines), "argv": argv}


SECURITY_CACHE_SECONDS = 300
_SECURITY_LOCK = threading.Lock()
_SECURITY_CACHE: Dict[str, Any] = {"at": 0.0, "rows": [], "valid": False}


def clear_security_cache() -> None:
    """Drop the cached update list. Call it after a package command."""
    with _SECURITY_LOCK:
        _SECURITY_CACHE.update({"at": 0.0, "rows": [], "valid": False})


def security_packages(refresh: bool = False) -> List[Dict[str, str]]:
    """Pending security updates. The answer is cached for a few minutes.

    ``apt-get -s upgrade`` takes several seconds on a busy host, so the
    console must not run it on every page load.
    """
    now = time.time()
    with _SECURITY_LOCK:
        # An empty answer is cached too: a clean host must not re-run apt.
        if (not refresh and _SECURITY_CACHE["valid"]
                and now - _SECURITY_CACHE["at"] < SECURITY_CACHE_SECONDS):
            return list(_SECURITY_CACHE["rows"])
    rows = [p for p in scanner.pending_updates() if p.get("security")]
    with _SECURITY_LOCK:
        _SECURITY_CACHE.update({"at": now, "rows": rows, "valid": True})
    return list(rows)


def dry_run_default(store: Store) -> bool:
    return store.get_bool("dry_run", False)


def patch_security(store: Store, actor: str = "system", confirmed: bool = False) -> Dict[str, Any]:
    """Install security updates now. Needs confirm. Dry run blocks the run."""
    dry = dry_run_default(store)
    pkgs = security_packages()
    names = sorted({p["package"] for p in pkgs})
    if not names:
        return {"ok": True, "dry_run": dry, "changed": False,
                "packages": [], "count": 0,
                "message": "No security package is waiting."}
    if dry:
        return {"ok": True, "dry_run": True, "changed": False,
                "packages": names, "count": len(names),
                "commands": [update_argv(), install_argv(names, security=True)],
                "message": f"Dry run. {len(names)} security package(s) would be installed."}
    if not confirmed:
        return {"ok": False, "error": "Patch needs an explicit confirmation."}
    if os.geteuid() != 0:
        return {"ok": False, "error": "Not root. Run the console as root."}
    if not pkg_manager():
        return {"ok": False, "error": "No supported package manager (apt, dnf or yum) was found."}
    with LOCK:
        upd = run_apt(store, update_argv(), actor, "patch.update")
        if not upd["ok"]:
            return {"ok": False, "stage": "update", **upd}
        # Re-read after update; the list may change.
        names2 = sorted({p["package"] for p in security_packages(refresh=True)})
        if not names2:
            return {"ok": True, "dry_run": False, "changed": False, "packages": [],
                    "count": 0, "message": "No security package is waiting after the update."}
        inst = run_apt(store, install_argv(names2, security=True), actor, "patch.security")
        return {"ok": inst["ok"], "dry_run": False, "changed": inst["ok"],
                "packages": names2, "count": len(names2),
                "update": upd, "install": inst,
                "message": "Security packages installed." if inst["ok"] else "Install failed. See output."}


def _cve_packages(store: Store) -> List[str]:
    try:
        rows = store.list_cves()
    except Exception:  # noqa: BLE001 - no CVE table must not stop a patch
        return []
    return [str(r.get("package") or "") for r in rows if r.get("package")]


def _install_names(pending, cve_names):
    """Names to install, and CVE names apt did not offer as security.

    Only packages apt offers as a security upgrade go to apt-get
    install. A CVE package with no security upgrade is listed as
    skipped. One bad or held-back name then cannot fail the whole
    batch, and apt never gets a name that is not a real upgrade.
    """
    security = sorted({p["package"] for p in pending if p.get("security")})
    offered = set(security)
    install = sorted(offered | {n for n in cve_names if n in offered})
    skipped = sorted(set(cve_names) - offered)
    return {"install": install, "skipped": skipped, "security": security}


def _wait_for_dpkg_lock(timeout: int = 120) -> bool:
    """Wait until no dpkg frontend lock is held. True when free.

    apt holds /var/lib/dpkg/lock-frontend. If another apt or
    unattended-upgrades run holds it, our install would fail at
    once. Try to take the lock file with flock for a moment.
    """
    import time
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            import fcntl
            fh = open("/var/lib/dpkg/lock-frontend", "a+")
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fh.close()
                return True
            except OSError:
                fh.close()
        except (OSError, ImportError):
            return True
        time.sleep(5)
    return False


def patch_all(store: Store, actor: str = "system", confirmed: bool = False) -> Dict[str, Any]:
    """Fix everything shown on the Vulnerabilities tab in one run.

    Scope: every pending security update, plus CVE packages that apt
    also offers as a security upgrade. A CVE package with no security
    upgrade is reported as skipped, not sent to apt. It does not
    install ordinary non-security updates.
    Steps when live: apt-get update, wait for the dpkg lock, install
    those packages, then rescan.
    Dry run (the default) changes nothing and only lists what would run.
    """
    dry = dry_run_default(store)
    pending = scanner.pending_updates()
    cve_names = sorted(set(_cve_packages(store)))
    plan = _install_names(pending, cve_names)
    names = plan["install"]
    base = {"dry_run": dry, "packages": names, "count": len(names),
            "security_packages": plan["security"], "cve_packages": cve_names,
            "skipped_cve_packages": plan["skipped"],
            "pending_total": len(pending)}
    if not names:
        msg = "No security upgrade is waiting."
        if plan["skipped"]:
            msg += f" {len(plan['skipped'])} CVE package(s) have no security upgrade and were skipped."
        return {"ok": True, "changed": False, **base, "message": msg}
    if dry:
        return {"ok": True, "changed": False, **base,
                "commands": [update_argv(), install_argv(names),
                             ["rescan vulnerabilities"]],
                "message": (f"Dry run. {len(names)} package(s) would be "
                            "installed, then the host is rescanned.")}
    if not confirmed:
        return {"ok": False, "error": "Patch all needs an explicit confirmation.", **base}
    if os.geteuid() != 0:
        return {"ok": False, "error": "Not root. Run the console as root.", **base}
    if not pkg_manager():
        return {"ok": False, "error": "No supported package manager (apt, dnf or yum) was found.", **base}
    with LOCK:
        upd = run_apt(store, update_argv(), actor, "patch-all.update")
        if not upd["ok"]:
            return {"ok": False, "stage": "update", **base, **upd}
        # Re-read after update; the list may change. Only names apt
        # offers as security upgrades are installed.
        pending2 = scanner.pending_updates()
        plan2 = _install_names(pending2, cve_names)
        names2 = plan2["install"]
        if not names2:
            return {"ok": True, "dry_run": False, "changed": False, **base,
                    "packages": [], "count": 0,
                    "skipped_cve_packages": plan2["skipped"],
                    "message": "No security package is waiting after the update."}
        if pkg_manager() == "apt" and not _wait_for_dpkg_lock():
            store.audit(actor, "patch-all.lock-timeout", f"packages={len(names2)}")
            return {"ok": False, "stage": "lock", **base,
                    "packages": names2, "count": len(names2),
                    "skipped_cve_packages": plan2["skipped"],
                    "error": "apt is busy on this host. Wait a minute and try again.",
                    "message": "apt is busy on this host. Wait a minute and try again."}
        inst = run_apt(store, install_argv(names2), actor, "patch-all.install")
        if not inst["ok"]:
            # Rescan anyway so the page shows what is still bad.
            try:
                rescan = scanner.scan_cves(store, refresh=True)
                left = sorted({p["package"] for p in scanner.pending_updates() if p.get("security")})
            except Exception:  # noqa: BLE001 - the install error matters more
                rescan, left = {}, []
            store.audit(actor, "patch-all.failed",
                        f"stage=install packages={len(names2)} left={left}")
            return {"ok": False, "stage": "install", **base,
                    "packages": names2, "count": len(names2),
                    "skipped_cve_packages": plan2["skipped"],
                    "update": upd, "install": inst, "rescan": rescan,
                    "remaining_security": left,
                    "message": "Install failed. See output. Still waiting packages are listed."}
        rescan = scanner.scan_cves(store, refresh=True)
        remaining = scanner.pending_updates()
        left = sorted({p["package"] for p in remaining if p.get("security")})
        store.audit(actor, "patch-all.done",
                    f"packages={len(names2)} skipped={plan2['skipped']} rescan_count={rescan.get('count')} left={left}")
        return {"ok": True, "dry_run": False, "changed": True,
                "packages": names2, "count": len(names2),
                "security_packages": plan2["security"], "cve_packages": cve_names,
                "skipped_cve_packages": plan2["skipped"],
                "pending_total": len(pending),
                "update": upd, "install": inst, "rescan": rescan,
                "remaining_security": left, "reboot_needed": reboot_needed(),
                "message": ("All offered security packages were updated and "
                            "the host was rescanned.")}


def update_package(store: Store, package: str, actor: str = "system",
                   confirmed: bool = False) -> Dict[str, Any]:
    """Update one service package only. Needs confirm and root (dry run off)."""
    pkg = str(package or "").strip()
    if not PACKAGE_RE.match(pkg):
        return {"ok": False, "error": "Bad package name."}
    if pkg not in ALLOWED_PACKAGES:
        return {"ok": False, "error": "Only nginx, fail2ban, ufw, iptables, ipset, python3, openssl, openssh-server, modsecurity-crs, libnginx-mod-http-modsecurity and ca-certificates can be updated here."}
    dry = dry_run_default(store)
    pending = {p["package"]: p for p in scanner.pending_updates()}
    row = pending.get(pkg)
    if dry:
        manager = pkg_manager()
        upgrade = (["apt-get", "install", "-y", "--only-upgrade", pkg]
                   if manager == "apt" else
                   ["dnf", "-y", "upgrade", pkg] if manager == "dnf" else
                   ["yum", "-y", "update", pkg])
        return {"ok": True, "dry_run": True, "changed": False, "package": pkg,
                "pending": row, "commands": [upgrade],
                "message": "Dry run. No package is changed."}
    if not confirmed:
        return {"ok": False, "error": "Update needs an explicit confirmation."}
    if os.geteuid() != 0:
        return {"ok": False, "error": "Not root."}
    if not pkg_manager():
        return {"ok": False, "error": "No supported package manager (apt, dnf or yum) was found."}
    with LOCK:
        upd = run_apt(store, update_argv(), actor, "update.update")
        if not upd["ok"]:
            return {"ok": False, "stage": "update", **upd}
        inst = run_apt(store, install_argv([pkg]), actor, f"update.package:{pkg}")
        return {"ok": inst["ok"], "dry_run": False, "changed": inst["ok"],
                "package": pkg, "update": upd, "install": inst,
                "message": f"{pkg} updated." if inst["ok"] else f"{pkg} update failed."}


def reboot_needed() -> bool:
    return os.path.exists("/var/run/reboot-required")
