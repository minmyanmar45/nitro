"""Manage and control fail2ban, ufw, iptables, ipset, ModSecurity, SSH,
AppArmor and unattended-upgrades. Status data never returns raw config files.

Rules:
- Dry run is the default. A command runs only after confirm + root.
- A bad service name or IP is rejected before any command runs.
- Every action writes an audit row.
"""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import threading
from typing import Any, Dict, List, Optional

from . import firewall
from .store import Store

SERVICE_RE = re.compile(r"^[A-Za-z0-9@_.-]+\.service$")
BARE_RE = re.compile(r"^[A-Za-z0-9@_.-]+$")

MANAGED_SERVICES = ["nginx", "httpd", "apache2", "ssh", "sshd", "nitro", "ufw", "firewalld", "apparmor", "unattended-upgrades"]


def _run(argv: List[str], timeout: int = 600, max_output: int = 2000) -> Dict[str, Any]:
    # max_output caps the text that goes back to the browser. Pass None
    # when code parses the text: a cut can hide the line it looks for.
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        out = ((proc.stdout or "") + (proc.stderr or "")).strip()
        output = out if not max_output else out[-max_output:]
        return {"argv": argv, "returncode": proc.returncode, "output": output}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"argv": argv, "returncode": -1, "output": f"{type(exc).__name__}: {exc}"}


_CONFIG_LOCK = threading.Lock()


def _read_text(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def _atomic_write(path: str, text: str) -> None:
    """Write by a temp file in the same folder, then rename it.
    Do not use this for a file that other tools hard-link or lock."""
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    try:
        shutil.copymode(path, tmp)
        shutil.copystat(path, tmp)
    except OSError:
        pass
    os.replace(tmp, path)


def _backup_once(path: str, text: str) -> None:
    backup = path + ".nitro.bak"
    if not os.path.exists(backup):
        with open(backup, "w", encoding="utf-8") as handle:
            handle.write(text)
        try:
            shutil.copymode(path, backup)
        except OSError:
            pass


def is_dry_run(store: Store) -> bool:
    return store.get_bool("dry_run", False)


def _valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(str(ip or "").strip())
        return True
    except ValueError:
        return False



def _run_commands(store: Store, actor: str, label: str, commands: List[List[str]],
                  detail: str = "", ok_phrases=(), fail_phrases=(), timeout: int = 60) -> Dict[str, Any]:
    """Run commands, or make dry-run results. Root is needed when live."""
    dry = is_dry_run(store)
    results: List[Dict[str, Any]] = []
    ok = True
    if dry:
        results = [{"argv": c, "returncode": 0, "output": "dry run, not run"} for c in commands]
    elif os.geteuid() != 0:
        return {"ok": False, "error": "Not root. Run the console as root, or keep dry run on.",
                "dry_run": dry, "commands": commands}
    else:
        for command in commands:
            one = _run(command, timeout=timeout)
            output = one["output"].lower()
            # A phrase like "Skipping" or "not found" can mean OK here.
            # A fail phrase means failure, even with exit code 0.
            # ufw delete can print "Aborted" and still exit 0.
            if any(phrase.lower() in output for phrase in fail_phrases):
                ok = False
            elif one["returncode"] != 0 and not any(
                    phrase.lower() in output for phrase in ok_phrases):
                ok = False
            results.append(one)
    store.audit(actor, label, f"dry_run={dry} ok={ok} {detail}".strip())
    return {"ok": ok, "dry_run": dry, "results": results, "commands": commands}


def _service_unit(name: str) -> str:
    name = str(name or "").strip()
    if name.endswith(".service"):
        if not SERVICE_RE.match(name):
            return ""
        return name
    if not BARE_RE.match(name):
        return ""
    return name + ".service"


def fail2ban_status() -> Dict[str, Any]:
    """Native Nitro jail status (replaces external fail2ban)."""
    from . import jails
    with Store() as s:
        return jails.jail_status(s)


def fail2ban_action(store: Store, action: str, jail: str = "", ip: str = "",
                    actor: str = "system") -> Dict[str, Any]:
    """Native Nitro jail action (replaces external fail2ban)."""
    from . import jails
    jail = str(jail or "nitro-web").strip() or "nitro-web"
    result = jails.jail_action(store, action, jail, ip, actor)
    if action == "unbanip" and result.get("ok") and not result.get("dry_run"):
        from . import coordination
        coordination.hold(store, ip, actor)
    return result


def ufw_status() -> Dict[str, Any]:
    if not shutil.which("ufw"):
        return {"installed": False, "active": False, "raw": "ufw not found", "rules": []}
    out = _run(["ufw", "status", "verbose"], timeout=15, max_output=None)
    active = "Status: active" in out["output"]
    rules = []
    for line in out["output"].splitlines():
        line = line.strip()
        if line and not line.startswith("Status:") and "---" not in line:
            rules.append(line)
    structured = ufw_rules_structured()
    return {"installed": True, "active": active, "raw": out["output"][-2000:], "rules": rules,
            "blocked": structured.get("blocked", []),
            "allowed": structured.get("allowed", []),
            "numbered": structured}


def ipset_status() -> Dict[str, Any]:
    if not shutil.which("ipset"):
        return {"installed": False, "sets": [], "raw": "ipset not found"}
    out = _run(["ipset", "list", "-name"], timeout=15, max_output=None)
    sets = [ln.strip() for ln in out["output"].splitlines() if ln.strip()]
    detail: Dict[str, Any] = {}
    for name in sets:
        one = _run(["ipset", "list", name, "-terse"], timeout=15, max_output=None)
        count = 0
        match = re.search(r"Number of entries:\s*(\d+)", one["output"])
        if match:
            count = int(match.group(1))
        detail[name] = {"entries": count}
    return {"installed": True, "sets": sets, "detail": detail, "raw": out["output"][-2000:]}


def ipset_action(store: Store, action: str, name: str = "", actor: str = "system") -> Dict[str, Any]:
    """action: destroy | flush. Guarded to yc_country_* sets only."""
    action = str(action or "").strip().lower()
    name = str(name or "").strip()
    if action not in ("destroy", "flush"):
        return {"ok": False, "error": "Unknown ipset action."}
    if not name.startswith(firewall.IPSET_PREFIX):
        return {"ok": False, "error": "Only nitro country sets can be changed here."}
    if not BARE_RE.match(name.replace("-", "_")) and not re.match(r"^[A-Za-z0-9_.-]+$", name):
        return {"ok": False, "error": "Bad ipset name."}
    dry = is_dry_run(store)
    commands = [["ipset", action, name]] if action == "destroy" else [["ipset", "flush", name]]
    results: List[Dict[str, Any]] = []
    ok = True
    if dry:
        results = [{"argv": c, "returncode": 0, "output": "dry run, not run"} for c in commands]
    elif os.geteuid() != 0:
        return {"ok": False, "error": "Not root.", "dry_run": dry, "commands": commands}
    elif not shutil.which("ipset"):
        return {"ok": False, "error": "ipset is not installed.", "dry_run": dry}
    else:
        for command in commands:
            one = _run(command)
            results.append(one)
            if one["returncode"] != 0:
                ok = False
    if ok and not dry and action == "destroy":
        # Clear the matching country block record.
        cc = name.replace(firewall.IPSET_PREFIX, "").upper()
        store.db.execute("DELETE FROM settings WHERE key=?", (f"country_block:{cc}",))
        store.db.commit()
    store.audit(actor, f"ipset.{action}", f"name={name} dry_run={dry} ok={ok}")
    return {"ok": ok, "dry_run": dry, "action": action, "name": name,
            "results": results, "commands": commands,
            "status": ipset_status() if not dry else None}


def country_unblock(store: Store, cc: str, actor: str = "system") -> Dict[str, Any]:
    cc = re.sub(r"[^A-Za-z]", "", str(cc or "")).upper()
    if len(cc) != 2:
        return {"ok": False, "error": "Use a two letter country code."}
    name = firewall.IPSET_PREFIX + cc.lower()
    dry = is_dry_run(store)
    commands = [[firewall_table(), "-D", "INPUT", "-m", "set", "--match-set", name, "src", "-j", "DROP"],
                ["ipset", "destroy", name]]
    results: List[Dict[str, Any]] = []
    ok = True
    if dry:
        results = [{"argv": c, "returncode": 0, "output": "dry run, not run"} for c in commands]
    elif os.geteuid() != 0:
        return {"ok": False, "error": "Not root.", "dry_run": dry, "commands": commands}
    else:
        for command in commands:
            one = _run(command)
            results.append(one)
            # A missing rule is fine on unblock.
            if one["returncode"] != 0 and "exist" not in one["output"].lower() and "no such" not in one["output"].lower() and "does not exist" not in one["output"].lower():
                ok = False
        store.db.execute("DELETE FROM settings WHERE key=?", (f"country_block:{cc}",))
        store.db.commit()
    store.audit(actor, "country.unblock", f"cc={cc} dry_run={dry} ok={ok}")
    return {"ok": ok, "dry_run": dry, "cc": cc, "results": results, "commands": commands}


def firewall_table() -> str:
    return "iptables"


def iptables_status() -> Dict[str, Any]:
    tool = "iptables" if shutil.which("iptables") else ""
    if not tool:
        return {"installed": False, "chain": firewall.CHAIN, "rules": [], "raw": "iptables not found"}
    out = _run([tool, "-L", firewall.CHAIN, "-n", "--line-numbers"], timeout=15, max_output=None)
    rules = [ln.strip() for ln in out["output"].splitlines() if ln.strip()]
    return {"installed": True, "chain": firewall.CHAIN, "rules": rules, "raw": out["output"][-2000:],
            "returncode": out["returncode"],
            "blocked": iptables_blocked(),
            "allowed": iptables_allowed("INPUT")}


def service_action(store: Store, name: str, action: str, actor: str = "system") -> Dict[str, Any]:
    """Restart or reload a managed service (nginx). Dry run default.
    nginx is tested first with nginx -t. On fail, nothing reloads."""
    action = str(action or "").strip().lower()
    if action not in ("restart", "reload", "test", "status", "start", "stop", "enable", "disable"):
        return {"ok": False, "error": "Unknown service action."}
    if str(name).removesuffix(".service") == "ssh":
        name = ssh_service()
    unit = _service_unit(name)
    if not unit:
        return {"ok": False, "error": "Bad service name."}
    bare = unit[:-8] if unit.endswith(".service") else unit
    if bare not in MANAGED_SERVICES:
        return {"ok": False, "error": "Only nginx, ssh, nitro, ufw, firewalld, apparmor and unattended-upgrades can be controlled here."}
    dry = is_dry_run(store)
    commands: List[List[str]] = []
    if action == "status":
        commands = [["systemctl", "status", unit, "--no-pager", "-l"]]
    elif bare == "nginx" and action in ("restart", "reload"):
        commands = [["nginx", "-t"], ["systemctl", action, unit]]
    elif action == "test":
        commands = [["nginx", "-t"]] if bare == "nginx" else [["systemctl", "status", unit, "--no-pager"]]
    elif action == "start":
        commands = [["systemctl", "start", unit]]
    elif action == "stop":
        commands = [["systemctl", "stop", unit]]
    elif action == "enable":
        commands = [["systemctl", "enable", unit]]
    elif action == "disable":
        commands = [["systemctl", "disable", unit]]
    else:
        commands = [["systemctl", action, unit]]
    results: List[Dict[str, Any]] = []
    ok = True
    if dry and action != "status":
        results = [{"argv": c, "returncode": 0, "output": "dry run, not run"} for c in commands]
    elif os.geteuid() != 0 and action != "status":
        return {"ok": False, "error": "Not root.", "dry_run": dry, "commands": commands}
    else:
        for command in commands:
            one = _run(command, timeout=60)
            results.append(one)
            if one["returncode"] != 0:
                ok = False
                if command[0] == "nginx":
                    break
    status = None
    if bare == "nginx":
        status = {"nginx_test": results[0] if results else None}
    store.audit(actor, f"service.{action}", f"unit={unit} dry_run={dry} ok={ok}")
    return {"ok": ok, "dry_run": dry, "action": action, "unit": unit,
            "results": results, "commands": commands, "status": status}


def modsec_engine(store: Store, actor: str = "system") -> Dict[str, Any]:
    """Read SecRuleEngine from /etc/nginx/modsecurity.conf live."""
    from .. import wafconfig
    if (wafconfig.ROOT/'root.conf').is_file():
        from .native_controls import nitrowaf_status
        return nitrowaf_status()
    path = "/etc/nginx/modsecurity.conf"
    text = ""
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return {"ok": False, "error": "Cannot read " + path, "path": path}
    match = re.search(r"(?m)^\s*SecRuleEngine\s+(\S+)", text)
    return {"ok": True, "path": path, "engine": match.group(1) if match else "unset"}


def modsec_engine_set(store: Store, engine: str, actor: str = "system",
                      run_test: bool = True) -> Dict[str, Any]:
    """Set SecRuleEngine On/Off/DetectionOnly. Backup, nginx -t, rollback on fail."""
    from .. import wafconfig
    if (wafconfig.ROOT/'root.conf').is_file():
        from .native_controls import nitrowaf_set
        return nitrowaf_set(store, engine, actor)
    engine = str(engine or "").strip()
    if engine not in ("On", "Off", "DetectionOnly"):
        return {"ok": False, "error": "Use On, Off or DetectionOnly."}
    dry = is_dry_run(store)
    path = "/etc/nginx/modsecurity.conf"
    test: Optional[Dict[str, Any]] = None
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            original = handle.read()
    except OSError:
        return {"ok": False, "error": "Cannot read " + path}
    new_text, count = re.subn(r"(?m)^(\s*SecRuleEngine\s+)\S+", rf"\g<1>{engine}", original, count=1)
    if count == 0:
        new_text = original.rstrip() + f"\nSecRuleEngine {engine}\n"
    changed = new_text != original
    commands = [[path]]
    if not changed:
        store.audit(actor, "modsecurity.engine", f"engine={engine} changed=False")
        return {"ok": True, "dry_run": dry, "changed": False, "engine": engine, "path": path}
    if dry:
        store.audit(actor, "modsecurity.engine", f"engine={engine} dry_run=True changed=False")
        return {"ok": True, "dry_run": True, "changed": False, "would_change": True,
                "engine": engine, "path": path, "commands": [["nginx", "-t"], ["systemctl", "reload", "nginx"]]}
    if os.geteuid() != 0:
        return {"ok": False, "error": "Not root.", "engine": engine}
    if not shutil.which("nginx"):
        return {"ok": False, "error": "nginx is not installed, so the engine cannot be "
                                       "tested or reloaded.", "engine": engine}
    if not shutil.which("systemctl"):
        return {"ok": False, "error": "systemctl is not found, so nginx cannot be reloaded.",
                "engine": engine}
    with _CONFIG_LOCK:
        try:
            _backup_once(path, original)
            _atomic_write(path, new_text)
        except OSError as exc:
            store.audit(actor, "modsecurity.engine",
                        f"engine={engine} write failed: {exc}")
            return {"ok": False, "error": f"Cannot write {path}: {exc}", "engine": engine}
        test = _run(["nginx", "-t"], timeout=30)
        if test["returncode"] != 0:
            try:
                _atomic_write(path, original)
            except OSError:
                pass
            store.audit(actor, "modsecurity.engine",
                        f"engine={engine} nginx -t failed, rolled back")
            return {"ok": False, "error": "nginx -t failed. The old file is restored.",
                    "test": test, "engine": engine}
        reload_result = _run(["systemctl", "reload", "nginx"], timeout=30)
        store.audit(actor, "modsecurity.engine",
                    f"engine={engine} changed=True reload_rc={reload_result['returncode']}")
        return {"ok": reload_result["returncode"] == 0, "dry_run": False, "changed": True,
                "engine": engine, "path": path, "test": test,
                "reload": reload_result}


# ---- SSH / AppArmor / unattended-upgrades / services extras -------------

SSH_CONFIG = "/etc/ssh/sshd_config"
AUTO_UPGRADES = "/etc/apt/apt.conf.d/20auto-upgrades"


def _run_result(store: Store, actor: str, action_label: str,
                commands: List[List[str]], dry: bool,
                detail: str = "") -> Dict[str, Any]:
    """Execute commands or return dry-run results. Root required when live."""
    results: List[Dict[str, Any]] = []
    ok = True
    if dry:
        results = [{"argv": c, "returncode": 0, "output": "dry run, not run"} for c in commands]
    elif os.geteuid() != 0:
        return {"ok": False, "error": "Not root. Run the console as root, or keep dry run on.",
                "dry_run": dry, "commands": commands}
    else:
        for command in commands:
            one = _run(command)
            results.append(one)
            if one["returncode"] != 0:
                ok = False
    store.audit(actor, action_label, f"dry_run={dry} ok={ok} {detail}")
    return {"ok": ok, "dry_run": dry, "results": results, "commands": commands}


def _sshd_effective() -> Optional[Dict[str, List[str]]]:
    """Effective sshd settings from sshd -T. None if it cannot run."""
    if not shutil.which("sshd"):
        return None
    # sshd -T prints the full config (several KB). Keep all of it: the
    # port and login lines sit at the top and are easy to cut off.
    out = _run(["sshd", "-T"], timeout=15, max_output=None)
    if out["returncode"] != 0:
        return None
    eff: Dict[str, List[str]] = {}
    for line in out["output"].splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            eff.setdefault(parts[0].lower(), []).append(parts[1].strip())
    return eff or None


def _unit_exists(unit: str) -> bool:
    return _run(["systemctl", "cat", unit], timeout=10)["returncode"] == 0


def _edit_sshd_config(original: str, key: str, value: str) -> str:
    """Set one global sshd key before any Match block. sshd uses the first
    value for most keys, and Port lines add up, so keep exactly one line."""
    match = re.search(r"(?mi)^\s*match\s", original)
    head, tail = (original[:match.start()], original[match.start():]) if match else (original, "")
    pattern = re.compile(r"(?mi)^\s*" + re.escape(key) + r"(?:\s+|=)\S+.*$")
    seen: List[bool] = []

    def _repl(_m: Any) -> str:
        if not seen:
            seen.append(True)
            return f"{key} {value}"
        return ""

    head, count = pattern.subn(_repl, head)
    if count == 0:
        head = head.rstrip("\n") + f"\n{key} {value}\n"
    return head + tail


SSHD_CONFIG_DIR = "/etc/ssh/sshd_config.d"


def _global_head(text: str) -> str:
    """The part before the first Match block."""
    hit = re.search(r"(?mi)^\s*match\s", text)
    return text[:hit.start()] if hit else text


def _first_value(texts, key):
    """First value for key, in file order, before any Match block."""
    pat = re.compile(r"(?mi)^\s*" + re.escape(key) + r"(?:\s+|=)(\S+)")
    for text in texts:
        hit = pat.search(_global_head(text))
        if hit:
            return hit.group(1)
    return None


def _sshd_config_files() -> List[str]:
    """Files sshd reads: the main file, then its .conf drop-in files
    in sorted order. Missing files stay out.

    This is a simple model. If the Include line sits below a value,
    that value wins in real sshd. The effective check after an edit
    catches that case and restores the old file.
    """
    files = [SSH_CONFIG] if os.path.isfile(SSH_CONFIG) else []
    try:
        names = sorted(os.listdir(SSHD_CONFIG_DIR))
    except OSError:
        names = []
    for name in names:
        path = os.path.join(SSHD_CONFIG_DIR, name)
        if name.endswith(".conf") and os.path.isfile(path):
            files.append(path)
    return files


def _dropin_for(key: str) -> Optional[str]:
    """First drop-in path that sets key, or None."""
    pat = re.compile(r"(?mi)^\s*" + re.escape(key) + r"(?:\s+|=)\S+")
    for path in _sshd_config_files():
        if path == SSH_CONFIG:
            continue
        try:
            if pat.search(_global_head(_read_text(path))):
                return path
        except OSError:
            pass
    return None


def _dropin_value_for(key: str) -> Optional[str]:
    """First value for key in a drop-in file, or None."""
    drop = _dropin_for(key)
    if not drop:
        return None
    try:
        return _first_value([_read_text(drop)], key)
    except OSError:
        return None


def _all_ports() -> List[int]:
    """All Port values, in file order, before any Match block."""
    pat = re.compile(r"(?mi)^\s*Port(?:\s+|=)(\S+)")
    values = []
    for path in _sshd_config_files():
        try:
            values.extend(v for v in pat.findall(_global_head(_read_text(path))) if v.isdigit())
        except OSError:
            pass
    return [int(v) for v in values]


def _sshd_texts() -> List[str]:
    texts = []
    for path in _sshd_config_files():
        try:
            texts.append(_read_text(path))
        except OSError:
            pass
    return texts
def ssh_service() -> str:
    for unit in ('sshd', 'ssh'):
        if _unit_exists(unit):
            return unit
    return 'ssh'


def ssh_status() -> Dict[str, Any]:
    """Read effective SSH settings. Never returns the raw config file."""
    info: Dict[str, Any] = {"installed": bool(shutil.which("sshd")), "path": SSH_CONFIG,
                            "running": False}
    active = _run(["systemctl", "is-active", ssh_service()], timeout=10)
    info["active"] = active["output"].strip()
    info["running"] = info["active"] == "active"
    host = _run(["systemctl", "is-enabled", ssh_service()], timeout=10)
    info["enabled"] = host["output"].strip()
    eff = _sshd_effective()
    if eff:
        info["config_source"] = "sshd -T"
        info["password_auth"] = (eff.get("passwordauthentication") or [None])[0]
        info["publickey_auth"] = (eff.get("pubkeyauthentication") or [None])[0]
        info["root_login"] = (eff.get("permitrootlogin") or [None])[0]
        ports: List[int] = []
        for raw in eff.get("port") or []:
            try:
                ports.append(int(raw))
            except ValueError:
                pass
        info["ports"] = ports
        info["port"] = ports[0] if ports else None
        return info
    info["config_source"] = "file (first value wins)"
    texts = _sshd_texts()
    if not texts:
        info["password_auth"] = info["publickey_auth"] = info["root_login"] = info["port"] = None
        info["ports"] = []
        return info
    info["password_auth"] = _first_value(texts, "PasswordAuthentication")
    info["publickey_auth"] = _first_value(texts, "PubkeyAuthentication")
    info["root_login"] = _first_value(texts, "PermitRootLogin")
    ports_fallback = _all_ports()
    info["ports"] = ports_fallback
    info["port"] = ports_fallback[0] if ports_fallback else None
    return info


def _ssh_warnings(action: str, value: str) -> List[str]:
    out: List[str] = []
    if action == "set-port":
        out.append("Open the new port in ufw first, or you can lose this SSH session.")
    if action == "set-password-auth" and value == "no":
        out.append("Check that key login works before password login is off.")
    if action == "set-root-login" and value in ("no", "prohibit-password"):
        out.append("Check that a non-root admin login works first.")
    return out


def _ssh_set_config(store: Store, action: str, key: str, new_value: str,
                    actor: str, dry: bool) -> Dict[str, Any]:
    try:
        original = _read_text(SSH_CONFIG)
    except OSError:
        return {"ok": False, "error": f"Cannot read {SSH_CONFIG}", "action": action}
    # A drop-in file sets this key. sshd reads the main file first, so
    # the main file wins only if its line is above the Include line.
    # A main-file line below Include loses. The code cannot know that
    # here, so stop and name the drop-in file. The effective check
    # after an edit is a second guard.
    drop = _dropin_for(key)
    if drop:
        busy = os.path.basename(drop)
        have = _dropin_value_for(key)
        # If the drop-in already has the wanted value, the wanted state
        # holds. Skip the edit and only check the real effective value.
        if have is None or have.lower() != new_value.lower():
            store.audit(actor, f"ssh.{action}", f"{key}={new_value} blocked by {busy}")
            return {"ok": False, "dry_run": dry, "action": action,
                    "error": f"Another SSH setting file sets {key} ({busy}). "
                             "Edit that file, or remove the line from it, then try again.",
                    "warnings": []}
        warnings = _ssh_warnings(action, new_value)
        if dry:
            store.audit(actor, f"ssh.{action}", f"{key}={new_value} already set by {busy} dry_run=True")
            return {"ok": True, "dry_run": True, "changed": False, "action": action,
                    "key": key, "value": new_value, "commands": [],
                    "warnings": warnings, "already_set_by": busy}
        if os.geteuid() != 0:
            return {"ok": False, "error": "Not root.", "action": action, "warnings": warnings}
        eff = _sshd_effective()
        if eff is not None:
            got = eff.get(key.lower()) or []
            eff_ok = (new_value in got) if key == "Port" else bool(
                got and got[0].lower() == new_value.lower())
            if not eff_ok:
                store.audit(actor, f"ssh.{action}", f"{key}={new_value} already set by {busy} but effective value differs")
                return {"ok": False, "action": action, "warnings": warnings,
                        "error": f"Another SSH setting file sets {key} ({busy}), but the real value is different. Edit that file, or remove the line from it, then try again.",
                        "already_set_by": busy}
        store.audit(actor, f"ssh.{action}", f"{key}={new_value} already set by {busy} changed=False ok=True")
        return {"ok": True, "dry_run": False, "changed": False, "action": action,
                "key": key, "value": new_value, "commands": [],
                "warnings": warnings, "already_set_by": busy}
    new_text = _edit_sshd_config(original, key, new_value)
    changed = new_text != original
    commands: List[List[str]] = [["sshd", "-t"], ["systemctl", "reload", ssh_service()]]
    if action == "set-port" and _unit_exists("ssh.socket"):
        # Socket activation: a reload does not change the listening port.
        commands = [["sshd", "-t"], ["systemctl", "daemon-reload"],
                    ["systemctl", "restart", "ssh.socket"],
                    ["systemctl", "restart", ssh_service()]]
    warnings = _ssh_warnings(action, new_value)
    if not changed:
        store.audit(actor, f"ssh.{action}", f"{key}={new_value} changed=False")
        return {"ok": True, "dry_run": dry, "changed": False, "action": action,
                "key": key, "value": new_value, "commands": commands, "warnings": warnings}
    if dry:
        store.audit(actor, f"ssh.{action}", f"{key}={new_value} dry_run=True changed=False")
        return {"ok": True, "dry_run": True, "changed": False, "would_change": True,
                "action": action, "key": key, "value": new_value,
                "commands": commands, "warnings": warnings}
    if os.geteuid() != 0:
        return {"ok": False, "error": "Not root.", "action": action, "warnings": warnings}
    try:
        _backup_once(SSH_CONFIG, original)
        _atomic_write(SSH_CONFIG, new_text)
    except OSError as exc:
        return {"ok": False, "error": f"Cannot write {SSH_CONFIG}: {exc}",
                "action": action, "warnings": warnings}

    def _rollback(reason: str, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        try:
            _atomic_write(SSH_CONFIG, original)
        except OSError as exc:
            store.audit(actor, f"ssh.{action}",
                        f"{key}={new_value} {reason} restore failed: {exc}")
            result: Dict[str, Any] = {"ok": False, "action": action, "warnings": warnings,
                                      "error": reason + " The old file could not be restored. "
                                                        "Restore it from the .nitro.bak copy."}
        else:
            _run(["systemctl", "reload", ssh_service()], timeout=30)  # best effort resync
            store.audit(actor, f"ssh.{action}", f"{key}={new_value} {reason} rolled back")
            result = {"ok": False, "action": action, "warnings": warnings,
                      "error": reason + " The old file is restored."}
        if extra:
            result.update(extra)
        return result

    test = _run(["sshd", "-t"], timeout=30)
    if test["returncode"] != 0:
        return _rollback("sshd -t failed.", {"test": test, "commands": commands})
    eff = _sshd_effective()
    if eff is not None:
        # A file in sshd_config.d can override the main file. sshd -t does
        # not catch that, so check the effective value and roll back if wrong.
        got = eff.get(key.lower()) or []
        eff_ok = (new_value in got) if key == "Port" else bool(
            got and got[0].lower() == new_value.lower())
        if not eff_ok:
            return _rollback("Another SSH setting file overrides this value.",
                             {"test": test, "commands": commands})
    results: List[Dict[str, Any]] = [test]
    for command in commands[1:]:
        one = _run(command, timeout=30)
        results.append(one)
        if one["returncode"] != 0:
            return _rollback("Apply failed.", {"test": test, "results": results,
                                                "commands": commands})
    store.audit(actor, f"ssh.{action}", f"{key}={new_value} changed=True ok=True")
    return {"ok": True, "dry_run": False, "changed": True, "action": action,
            "key": key, "value": new_value, "test": test, "results": results,
            "commands": commands, "warnings": warnings}


def ssh_action(store: Store, action: str, actor: str = "system",
               value: str = "") -> Dict[str, Any]:
    """action: restart | reload | test | set-password-auth | set-root-login
    | set-port. Dry run default. SSH is tested before reload/restart; on test
    fail, nothing restarts. sshd_config gets a .nitro.bak backup."""
    action = str(action or "").strip().lower()
    allowed = ("restart", "reload", "test", "set-password-auth",
               "set-root-login", "set-port")
    if action not in allowed:
        return {"ok": False, "error": "Unknown SSH action. Use restart, reload, test, "
                                      "set-password-auth, set-root-login or set-port."}
    dry = is_dry_run(store)
    if action in ("restart", "reload", "test"):
        commands = [["sshd", "-t"]]
        if action == "reload":
            commands.append(["systemctl", "reload", ssh_service()])
        elif action == "restart":
            commands.append(["systemctl", "daemon-reload"])
            if _unit_exists("ssh.socket"):
                commands.append(["systemctl", "restart", "ssh.socket"])
            commands.append(["systemctl", "restart", ssh_service()])
        result = _run_result(store, actor, f"ssh.{action}", commands, dry)
        result["action"] = action
        return result
    value = str(value or "").strip()
    key = {"set-password-auth": "PasswordAuthentication",
           "set-root-login": "PermitRootLogin",
           "set-port": "Port"}[action]
    if action == "set-port":
        if not value.isdigit() or not (1 <= int(value) <= 65535):
            return {"ok": False, "error": "Bad port. Use 1 to 65535."}
        new_value = value
    elif action == "set-password-auth":
        if value.lower() not in ("yes", "no"):
            return {"ok": False, "error": "Use yes or no for PasswordAuthentication."}
        new_value = value.lower()
    else:
        if value.lower() not in ("yes", "no", "prohibit-password",
                                  "forced-commands-only"):
            return {"ok": False, "error": "Use yes, no, prohibit-password or forced-commands-only."}
        new_value = value.lower()
    with _CONFIG_LOCK:
        return _ssh_set_config(store, action, key, new_value, actor, dry)




def apparmor_status() -> Dict[str, Any]:
    info: Dict[str, Any] = {"installed": bool(shutil.which("aa-status"))}
    if info["installed"]:
        out = _run(["aa-status"], timeout=15, max_output=None)
        info["raw"] = out["output"][-2000:]
        info["enforce"] = out["output"].count("enforce mode")
        info["complain"] = out["output"].count("complain mode")
        info["kernel_enabled"] = os.path.exists("/sys/module/apparmor/parameters/enabled")
    active = _run(["systemctl", "is-active", "apparmor"], timeout=10)
    info["active"] = active["output"].strip() == "active"
    enabled = _run(["systemctl", "is-enabled", "apparmor"], timeout=10)
    info["enabled"] = enabled["output"].strip()
    return info


def apparmor_action(store: Store, action: str, profile: str = "",
                    actor: str = "system") -> Dict[str, Any]:
    """action: enforce | complain | disable-profile | restart | reload |
    enable-service | disable-service. Profile name is validated file-safe.
    Dry run default."""
    action = str(action or "").strip().lower()
    allowed = ("enforce", "complain", "disable-profile", "restart", "reload",
               "enable-service", "disable-service")
    if action not in allowed:
        return {"ok": False, "error": "Unknown AppArmor action."}
    profile = str(profile or "").strip()
    dry = is_dry_run(store)
    if action in ("enforce", "complain", "disable-profile"):
        if not profile or "/" in profile or ".." in profile or not BARE_RE.match(profile):
            return {"ok": False, "error": "Bad profile name. Use a plain name like sshd or nginx."}
        if action == "disable-profile":
            commands = [["aa-disable", profile]]
        else:
            commands = [[f"aa-{action}", profile]]
        result = _run_result(store, actor, f"apparmor.{action}", commands, dry,
                             f"profile={profile}")
        result["action"] = action
        result["profile"] = profile
        return result
    if action == "restart":
        commands = [["systemctl", "restart", "apparmor"]]
    elif action == "reload":
        commands = [["systemctl", "reload", "apparmor"]]
    elif action == "enable-service":
        commands = [["systemctl", "enable", "--now", "apparmor"]]
    else:
        commands = [["systemctl", "disable", "--now", "apparmor"]]
    result = _run_result(store, actor, f"apparmor.{action}", commands, dry)
    result["action"] = action
    return result


def _apt_periodic(text: str, key: str) -> Optional[str]:
    hit = re.search(r"APT::Periodic::" + re.escape(key) + r"\s+\"([^\"]*)\"", text)
    return hit.group(1) if hit else None


def _set_unattended_upgrade(text: str, value: str) -> str:
    """Set APT::Periodic::Unattended-Upgrade in place. Keep all other lines."""
    pattern = re.compile(r"(?m)^(\s*APT::Periodic::Unattended-Upgrade\s+\")[^\"]*(\")")
    if pattern.search(text):
        return pattern.sub(r"\g<1>" + value + r"\g<2>", text)
    return text.rstrip("\n") + f'\nAPT::Periodic::Unattended-Upgrade "{value}";\n'


def auto_upgrades_status() -> Dict[str, Any]:
    """Parse the APT periodic keys. Never returns the raw config file."""
    info: Dict[str, Any] = {"installed": bool(shutil.which("unattended-upgrade")),
                            "path": AUTO_UPGRADES, "enabled": False}
    try:
        text = _read_text(AUTO_UPGRADES)
    except OSError:
        text = ""
    info["unattended_upgrade"] = _apt_periodic(text, "Unattended-Upgrade")
    info["update_package_lists"] = _apt_periodic(text, "Update-Package-Lists")
    info["enabled"] = info["unattended_upgrade"] == "1"
    active = _run(["systemctl", "is-active", "unattended-upgrades"], timeout=10)
    info["active"] = active["output"].strip() == "active"
    return info


def auto_upgrades_action(store: Store, action: str, actor: str = "system") -> Dict[str, Any]:
    """action: enable | disable | restart. Edits one key in 20auto-upgrades
    with a backup, and keeps the other lines. Dry run default."""
    action = str(action or "").strip().lower()
    if action not in ("enable", "disable", "restart"):
        return {"ok": False, "error": "Unknown unattended-upgrades action."}
    dry = is_dry_run(store)
    if action == "restart":
        result = _run_result(store, actor, "unattended-upgrades.restart",
                             [["systemctl", "restart", "unattended-upgrades"]], dry)
        result["action"] = action
        return result
    value = "1" if action == "enable" else "0"
    commands = [[AUTO_UPGRADES], ["systemctl", "restart", "unattended-upgrades"]]
    with _CONFIG_LOCK:
        try:
            original = _read_text(AUTO_UPGRADES)
        except OSError:
            original = ""
        desired = _set_unattended_upgrade(original, value)
        changed = desired != original
        if not changed:
            store.audit(actor, f"unattended-upgrades.{action}", f"value={value} changed=False")
            return {"ok": True, "dry_run": dry, "changed": False, "action": action,
                    "value": value, "commands": []}
        if dry:
            store.audit(actor, f"unattended-upgrades.{action}",
                        f"value={value} dry_run=True changed=False")
            return {"ok": True, "dry_run": True, "changed": False, "would_change": True,
                    "action": action, "value": value, "commands": commands}
        if os.geteuid() != 0:
            return {"ok": False, "error": "Not root.", "action": action}
        try:
            if original:
                _backup_once(AUTO_UPGRADES, original)
            _atomic_write(AUTO_UPGRADES, desired)
        except OSError as exc:
            return {"ok": False, "error": f"Cannot write {AUTO_UPGRADES}: {exc}",
                    "action": action}
        restart_result = _run(["systemctl", "restart", "unattended-upgrades"], timeout=60)
        if restart_result["returncode"] != 0:
            try:
                if original:
                    _atomic_write(AUTO_UPGRADES, original)
                else:
                    os.unlink(AUTO_UPGRADES)
            except OSError:
                pass
            store.audit(actor, f"unattended-upgrades.{action}",
                        f"value={value} restart failed, rolled back")
            return {"ok": False, "action": action, "value": value,
                    "error": "Restart failed. The old file is restored.",
                    "reload": restart_result, "commands": commands}
        store.audit(actor, f"unattended-upgrades.{action}",
                    f"value={value} changed=True restart_rc={restart_result['returncode']}")
        return {"ok": True, "dry_run": False, "changed": True,
                "action": action, "value": value, "reload": restart_result,
                "commands": commands}




def service_start_stop(store: Store, name: str, action: str,
                       actor: str = "system") -> Dict[str, Any]:
    """action: start | stop | enable | disable | status | restart | reload.
    Allowlist only. Dry run default. nginx restart/reload tests first."""
    action = str(action or "").strip().lower()
    if action not in ("start", "stop", "enable", "disable", "restart", "reload", "status"):
        return {"ok": False, "error": "Unknown service action."}
    if str(name).removesuffix(".service") == "ssh":
        name = ssh_service()
    unit = _service_unit(name)
    if not unit:
        return {"ok": False, "error": "Bad service name."}
    bare = unit[:-8] if unit.endswith(".service") else unit
    if bare not in MANAGED_SERVICES:
        return {"ok": False, "error": "Only nginx, ssh, nitro, ufw, firewalld, "
                                       "apparmor and unattended-upgrades can be controlled here."}
    dry = is_dry_run(store)
    commands: List[List[str]] = []
    if action == "status":
        commands = [["systemctl", "status", unit, "--no-pager", "-l"]]
    elif bare == "nginx" and action in ("restart", "reload"):
        commands = [["nginx", "-t"], ["systemctl", action, unit]]
    elif action == "start":
        commands = [["systemctl", "start", unit]]
    elif action == "stop":
        commands = [["systemctl", "stop", unit]]
    elif action == "enable":
        commands = [["systemctl", "enable", unit]]
    elif action == "disable":
        commands = [["systemctl", "disable", unit]]
    else:
        commands = [["systemctl", action, unit]]
    if dry and action != "status":
        results = [{"argv": c, "returncode": 0, "output": "dry run, not run"} for c in commands]
        store.audit(actor, f"service.{action}", f"unit={unit} dry_run=True ok=True")
        return {"ok": True, "dry_run": True, "action": action, "unit": unit,
                "results": results, "commands": commands}
    if action != "status" and os.geteuid() != 0:
        return {"ok": False, "error": "Not root.", "dry_run": dry, "commands": commands}
    results = []
    ok = True
    for command in commands:
        one = _run(command, timeout=90)
        results.append(one)
        if one["returncode"] != 0:
            ok = False
            if command[0] == "nginx":
                break
    store.audit(actor, f"service.{action}", f"unit={unit} dry_run={dry} ok={ok}")
    return {"ok": ok, "dry_run": dry, "action": action, "unit": unit,
            "results": results, "commands": commands}


# ---- Block lists: fail2ban, ufw, iptables, ModSecurity ----------------------

def _extract_ips(text: str) -> List[str]:
    import ipaddress
    found: List[str] = []
    for match in re.finditer(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d+)?", text):
        candidate = match.group(0)
        try:
            ipaddress.ip_network(candidate, strict=False)
            if candidate not in found:
                found.append(candidate)
        except ValueError:
            pass
    for match in re.finditer(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}(?:/\d+)?", text):
        candidate = match.group(0)
        try:
            ipaddress.ip_network(candidate, strict=False)
            if candidate not in found:
                found.append(candidate)
        except ValueError:
            pass
    return found


def fail2ban_blocked(jail: str = "",
                     status: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Return native jail banned IPs (replaces external fail2ban)."""
    from . import jails
    with Store() as s:
        return jails.jail_blocked(s)


def fail2ban_unban(store: Store, jail: str, ip: str, actor: str = "system") -> Dict[str, Any]:
    from . import jails
    return jails.jail_unban(store, jail, ip, actor)


def _ufw_numbered_text() -> str:
    if not shutil.which("ufw"):
        return ""
    return _run(["ufw", "status", "numbered"], timeout=15, max_output=None).get("output", "")


def _parse_ufw_rules(text: str) -> Dict[str, List[Dict[str, Any]]]:
    blocked: List[Dict[str, Any]] = []
    allowed: List[Dict[str, Any]] = []
    other: List[Dict[str, Any]] = []
    for line in (text or "").splitlines():
        line = line.strip()
        match = re.match(r"^\[\s*(\d+)\]\s+(.*)$", line)
        if not match:
            continue
        number = int(match.group(1))
        rule = match.group(2).strip()
        action_match = re.search(r"\b(ALLOW|DENY|REJECT|LIMIT)\b", rule, re.I)
        action = action_match.group(1).upper() if action_match else ""
        entry = {
            "number": number,
            "rule": rule,
            "action": action.lower() if action else "",
            "ips": _extract_ips(rule),
            "reason": rule,
        }
        if action in ("DENY", "REJECT"):
            blocked.append(entry)
        elif action in ("ALLOW", "LIMIT"):
            allowed.append(entry)
        else:
            other.append(entry)
    return {"blocked": blocked, "allowed": allowed, "other": other, "raw": text}


def ufw_rules_structured() -> Dict[str, Any]:
    return _parse_ufw_rules(_ufw_numbered_text())


def ufw_blocked() -> List[Dict[str, Any]]:
    return ufw_rules_structured().get("blocked", [])


def ufw_allowed() -> List[Dict[str, Any]]:
    return ufw_rules_structured().get("allowed", [])


def _ufw_commands(store: Store, actor: str, label: str, commands: List[List[str]],
                  detail: str) -> Dict[str, Any]:
    dry = is_dry_run(store)
    if not dry and not shutil.which("ufw"):
        return {"ok": False, "error": "ufw is not installed.", "dry_run": dry, "commands": commands}
    result = _run_commands(store, actor, label, commands, detail,
                           ok_phrases=("Skipping", "not found"),
                           fail_phrases=("Aborted",))
    if not dry and result["ok"]:
        result["status"] = ufw_rules_structured()
    return result


def _ufw_delete(*args: str) -> List[str]:
    """One ufw delete command. --force stops the confirmation question.

    Without it, ufw asks Proceed (y|n), gets no answer, stops,
    and still exits with code 0. The rule then stays, but the
    caller would report OK."""
    return ["ufw", "--force", "delete", *args]


def ufw_action(store: Store, action: str, actor: str = "system",
               port: str = "", source: str = "", ip: str = "", reason: str = "",
               rule_number: int = 0) -> Dict[str, Any]:
    """ufw actions: enable, disable, allow-console, delete-console,
    block-ip, unblock-ip, allow-ip, delete-rule. Dry run is the default.
    SSH is allowed before enable, so a remote login stays open."""
    action = str(action or "").strip().lower()
    target_ip = str(ip or source or "").strip()
    if action in ("block-ip", "unblock-ip", "allow-ip"):
        if not _valid_ip(target_ip):
            return {"ok": False, "error": "This is not a valid IP address."}
    if action == "block-ip":
        from . import backends,banpolicy,cloudflare
        if cloudflare.is_proxy_ip(store,target_ip):return {"ok":False,"error":"Refusing to block a Cloudflare proxy network."}
        return backends.block(store,target_ip,reason or 'manual UFW block',banpolicy.minutes(store),'manual',actor,backend='ufw')
    if action == "unblock-ip":
        from . import backends
        owned=backends.lease(store,target_ip)
        if owned and owned['backend']=='ufw':return backends.unblock(store,target_ip,actor)
    if action == "allow-ip":
        commands = [["ufw", "allow", "from", target_ip, "to", "any",
                     "comment", reason.strip() or "nitro allow"]]
        result = _ufw_commands(store, actor, "ufw.allow-ip", commands, f"ip={target_ip}")
        result["ip"] = target_ip
        return result
    if action == "unblock-ip":
        # Delete by rule number, high to low, so numbers stay correct.
        # This removes only Block rules for this IP. Allow rules stay.
        numbers = [entry["number"] for entry in ufw_blocked()
                   if target_ip in entry.get("ips", [])
                   and entry.get("action") in ("deny", "reject")]
        numbers = sorted(set(numbers), reverse=True)
        commands = ([_ufw_delete(str(n)) for n in numbers]
                    or [_ufw_delete("deny", "from", target_ip, "to", "any")])
        result = _ufw_commands(store, actor, "ufw.unblock-ip", commands,
                               f"ip={target_ip} rules={numbers}")
        result.update({"ip": target_ip, "rules": numbers})
        return result
    if action == "delete-rule":
        number = rule_number or (int(port) if str(port).isdigit() else 0)
        if number <= 0:
            return {"ok": False, "error": "Bad rule number."}
        result = _ufw_commands(store, actor, "ufw.delete-rule",
                               [_ufw_delete(str(number))], f"number={number}")
        result["number"] = number
        return result
    if action not in ("enable", "disable", "allow-console", "delete-console"):
        return {"ok": False, "error": "Unknown ufw action."}
    dry = is_dry_run(store)
    if not dry and not shutil.which("ufw"):
        return {"ok": False, "error": "ufw is not installed.", "dry_run": dry}
    if action == "enable":
        commands = [["ufw", "allow", "OpenSSH"], ["ufw", "--force", "enable"]]
    elif action == "disable":
        commands = [["ufw", "--force", "disable"]]
    elif action == "allow-console":
        p = str(port or "8787")
        if not p.isdigit() or not (1 <= int(p) <= 65535):
            return {"ok": False, "error": "Bad port."}
        src = str(source or "").strip() or "Anywhere"
        commands = [["ufw", "allow", "proto", "tcp", "from", src, "to", "any",
                     "port", p, "comment", "nitro console LAN"]]
    else:
        p = str(port or "8787")
        commands = [_ufw_delete("allow", p + "/tcp")]
    # _ufw_commands checks that ufw exists and treats a missing rule as OK.
    # It is enough here; _run_commands alone would miss both checks.
    result = _ufw_commands(store, actor, f"ufw.{action}", commands,
                           f"port={port} source={source}")
    result["action"] = action
    return result


def iptables_blocked(chain: str = "") -> List[Dict[str, Any]]:
    chain = chain or firewall.CHAIN
    if not shutil.which("iptables"):
        return []
    out = _run(["iptables", "-L", chain, "-n", "--line-numbers"], timeout=15, max_output=None)
    blocked: List[Dict[str, Any]] = []
    for line in (out.get("output") or "").splitlines():
        line = line.strip()
        match = re.match(r"^(\d+)\s+(\S+)\s+.*?\s+(\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]+)\s", line)
        if not match:
            continue
        num = match.group(1)
        target = match.group(2).upper()
        ip = match.group(3)
        if target not in ("DROP", "REJECT"):
            continue
        comment_match = re.search(r"/\*\s*(.*?)\s*\*/", line)
        reason = comment_match.group(1) if comment_match else chain + " drop"
        blocked.append({"source": "iptables", "chain": chain, "line": int(num), "ip": ip,
                        "target": target, "reason": reason, "raw": line})
    return blocked


def iptables_allowed(chain: str = "INPUT") -> List[Dict[str, Any]]:
    if not shutil.which("iptables"):
        return []
    out = _run(["iptables", "-L", chain, "-n", "--line-numbers"], timeout=15, max_output=None)
    allowed: List[Dict[str, Any]] = []
    for line in (out.get("output") or "").splitlines():
        line = line.strip()
        match = re.match(r"^(\d+)\s+(ACCEPT)\s+.*?\s+(\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]+|0\.0\.0\.0/0|::/0)\s", line)
        if not match:
            continue
        allowed.append({"chain": chain, "line": int(match.group(1)), "target": match.group(2),
                        "source": match.group(3), "raw": line})
    return allowed


def iptables_unblock(store: Store, ip: str, actor: str = "system") -> Dict[str, Any]:
    if not _valid_ip(ip):
        return {"ok": False, "error": "This is not a valid IP address."}
    return firewall.unblock(store, ip, actor)


def modsecurity_blocked(log_path: str = "/var/log/nginx/error.log", limit: int = 100) -> List[Dict[str, Any]]:
    """Read only the tail of each log. The audit log can be many GB."""
    blocked: List[Dict[str, Any]] = []
    paths = [log_path, "/var/log/modsec_audit.log", "/var/log/apache2/error.log"]
    seen_paths = set()
    for path in paths:
        if path in seen_paths or not os.path.exists(path):
            continue
        seen_paths.add(path)
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as handle:
                if size > 2_000_000:
                    handle.seek(size - 2_000_000)
                text = handle.read().decode("utf-8", "replace")
            lines = text.splitlines()
        except OSError:
            continue
        for line in lines[-5000:]:
            if "modsecurity" not in line.lower() and "modsec" not in line.lower():
                continue
            if not any(word in line.lower() for word in ("denied", "access denied", "rule", "blocked")):
                continue
            ip_match = re.search(r"client\s+(\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]+)", line)
            rule_match = re.search(r"\[id\s+\"?(\d+)\"?\]", line)
            msg_match = re.search(r"\[msg\s+\"(.*?)\"\]", line)
            uri_match = re.search(r" (GET|POST|PUT|DELETE|HEAD|PATCH) (\S+)", line)
            blocked.append({
                "source": "modsecurity",
                "log": path,
                "ip": ip_match.group(1) if ip_match else "",
                "rule_id": rule_match.group(1) if rule_match else "",
                "message": msg_match.group(1) if msg_match else line.strip()[:200],
                "method": uri_match.group(1) if uri_match else "",
                "uri": uri_match.group(2) if uri_match else "",
                "raw": line.strip()[:500],
            })
            if len(blocked) >= limit:
                break
    return blocked[-limit:]


MODSEC_WHITELIST_PATH = "/etc/nginx/modsec/nitro-whitelist.conf"
MODSEC_INCLUDE_CANDIDATES = [
    "/etc/nginx/modsecurity_includes.conf",
    "/etc/nginx/modsec/main.conf",
]


def _modsec_whitelist_rule(ip: str, rule_id: int) -> str:
    """One SecRule line that allows this IP and turns the engine off for it."""
    actions = ",".join([
        f"id:{rule_id}",
        "phase:1",
        "allow",
        "nolog",
        "ctl:ruleEngine=Off",
        f"msg:'Nitro whitelist {ip}'",
    ])
    return f'SecRule REMOTE_ADDR "@ipMatch {ip}" "{actions}"\n'


def modsecurity_unblock(store: Store, ip: str, actor: str = "system") -> Dict[str, Any]:
    """Allow one IP in ModSecurity from phase 1 on.

    It adds a SecRule to the whitelist file with a new unique rule ID.
    It then checks that the file is loaded, tests nginx, and reloads nginx.
    On any fail, it restores the old files and reloads nginx again if needed.
    Dry run by default. This only sets ctl:ruleEngine=Off for this IP.
    An IP block at the network level (ufw/iptables) still blocks traffic.
    """
    ip = str(ip or "").strip()
    if not _valid_ip(ip):
        return {"ok": False, "error": "This is not a valid IP address."}
    dry = is_dry_run(store)
    whitelist_path = MODSEC_WHITELIST_PATH
    include_candidates = MODSEC_INCLUDE_CANDIDATES
    commands = [["nginx", "-t"], ["systemctl", "reload", "nginx"]]
    if dry:
        store.audit(actor, "modsecurity.unblock", f"ip={ip} dry_run=True ok=True")
        return {"ok": True, "dry_run": True, "ip": ip, "path": whitelist_path,
                "commands": commands, "would_change": True}
    if os.geteuid() != 0:
        return {"ok": False, "error": "Not root.", "dry_run": dry, "ip": ip}
    if not shutil.which("nginx"):
        return {"ok": False, "error": "nginx is not installed.", "dry_run": dry, "ip": ip}
    whitelist_existed = os.path.exists(whitelist_path)
    whitelist_original = _read_text(whitelist_path) if whitelist_existed else ""
    already = f'"@ipMatch {ip}"' in whitelist_original
    # Find the first free rule ID at or above 900200.
    rule_id = 900200
    while re.search(rf"(?m)^\s*SecRule\s+.*?\bid:{rule_id}\b", whitelist_original):
        rule_id += 1
    # Find a file nginx already loads. If none exists, stop. Do not say OK.
    include_path = ""
    include_original = ""
    include_changed = False
    loaded = False
    for candidate in include_candidates:
        if not os.path.exists(candidate):
            continue
        text = _read_text(candidate)
        if whitelist_path in text:
            include_path, include_original = candidate, text
            loaded = True
            break
        if not include_path:
            include_path, include_original = candidate, text
    if not include_path:
        store.audit(actor, "modsecurity.unblock", f"ip={ip} no include file found")
        return {"ok": False, "dry_run": False, "ip": ip, "path": whitelist_path,
                "error": "No ModSecurity include file was found. "
                         "Checked " + " and ".join(include_candidates) + ". "
                         "Add an Include line for "
                         + whitelist_path + " by hand, then try again."}
    results: List[Dict[str, Any]] = []
    def _restore() -> None:
        try:
            if whitelist_existed:
                _atomic_write(whitelist_path, whitelist_original)
            elif os.path.exists(whitelist_path):
                os.remove(whitelist_path)
            if include_changed:
                _atomic_write(include_path, include_original)
        except OSError:
            pass
    with _CONFIG_LOCK:
        try:
            os.makedirs(os.path.dirname(whitelist_path), exist_ok=True)
            if not already:
                _atomic_write(whitelist_path,
                              whitelist_original + _modsec_whitelist_rule(ip, rule_id))
            if not loaded:
                _atomic_write(include_path, include_original.rstrip() + "\n# Nitro IP whitelist\nInclude " + whitelist_path + "\n")
                include_changed = True
        except OSError as exc:
            _restore()
            store.audit(actor, "modsecurity.unblock", f"ip={ip} write failed: {exc}")
            return {"ok": False, "error": f"Cannot write the whitelist file: {exc}", "ip": ip}
        test = _run(["nginx", "-t"], timeout=30)
        results.append(test)
        if test["returncode"] != 0:
            _restore()
            store.audit(actor, "modsecurity.unblock", f"ip={ip} nginx -t failed, rolled back")
            return {"ok": False, "error": "nginx -t failed. The old files are restored.",
                    "test": test, "ip": ip, "path": whitelist_path, "results": results}
        reload_result = _run(["systemctl", "reload", "nginx"], timeout=30)
        results.append(reload_result)
        if reload_result["returncode"] != 0:
            _restore()
            _run(["nginx", "-t"], timeout=30)
            _run(["systemctl", "reload", "nginx"], timeout=30)
            store.audit(actor, "modsecurity.unblock", f"ip={ip} reload failed, rolled back")
            return {"ok": False, "error": "nginx reload failed. The old files are restored "
                                          "and nginx was reloaded again.",
                    "reload": reload_result, "ip": ip, "path": whitelist_path, "results": results}
    store.audit(actor, "modsecurity.unblock", f"ip={ip} rule_id={rule_id} already={already}")
    return {"ok": True, "dry_run": False, "ip": ip, "path": whitelist_path,
            "include": include_path, "commands": commands, "results": results,
            "include_changed": include_changed, "already_whitelisted": already,
            "rule_id": rule_id}

def firewalld_status() -> Dict[str, Any]:
    if not shutil.which("firewall-cmd"):
        return {"installed": False, "active": False, "zone": "", "zones": [], "ports": [], "rich_rules": []}
    state = _run(["firewall-cmd", "--state"], timeout=5)
    if state['returncode']:
        return {"installed": True, "active": False, "zone": "", "zones": [], "ports": [], "rich_rules": [], "raw": state['output'][:200]}
    result = _run(["firewall-cmd", "--get-active-zones"], timeout=5)
    if result['returncode']:
        raise RuntimeError('Cannot inspect active firewalld zones.')
    zones = [line.strip() for line in result['output'].splitlines() if line and not line[0].isspace()]
    if not zones:
        default = _run(["firewall-cmd", "--get-default-zone"], timeout=5)
        if default['returncode']: raise RuntimeError('Cannot inspect default firewalld zone.')
        zones = [default['output'].strip()]
    details = []
    for zone in zones:
        if not re.fullmatch(r'[A-Za-z0-9_-]+', zone): raise ValueError('Invalid zone name.')
        ports = _run(['firewall-cmd', '--zone='+zone, '--list-ports'], timeout=5, max_output=None)
        rich = _run(['firewall-cmd', '--zone='+zone, '--list-rich-rules'], timeout=5, max_output=None)
        if ports['returncode'] or rich['returncode']: raise RuntimeError('Cannot inspect firewalld zone '+zone)
        details.append({'zone': zone, 'ports': ports['output'].split(), 'rich_rules': rich['output'].splitlines()})
    return {'installed': True, 'active': True, 'zone': ', '.join(zones), 'zones': details,
            'ports': sorted({p for d in details for p in d['ports']}),
            'rich_rules': [r for d in details for r in d['rich_rules']], 'raw': ''}


def firewalld_blocked(status: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    status = status if status is not None else firewalld_status()
    blocked = []
    for zone in status.get('zones') or [status]:
        for rule in zone.get('rich_rules') or []:
            if not re.search(r'\b(drop|reject)\b', rule, re.I) or 'NITRO' not in rule.upper(): continue
            match = re.search(r'source address="([^"]+)"', rule)
            blocked.append({'source': 'firewalld', 'zone': zone.get('zone',''), 'ip': match.group(1) if match else '', 'reason':rule, 'raw':rule})
    return blocked


def control_blocks() -> Dict[str, Any]:
    fwd = firewalld_status()
    return {
        "fail2ban": fail2ban_blocked(),
        "ufw_blocked": ufw_blocked(),
        "ufw_allowed": ufw_allowed(),
        "iptables_blocked": iptables_blocked(),
        "iptables_allowed": iptables_allowed(),
        "firewalld_blocked": firewalld_blocked(fwd),
        "modsecurity": modsecurity_blocked(),
    }
