"""Detect the host firewall and apply IP or country blocks."""
from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import time
from typing import Any, Dict, List, Optional

from .store import Store

CHAIN = "NITRO"
CHAIN6 = "NITRO6"
IPSET_PREFIX = "yc_country_"


def _run(argv: List[str], timeout: int = 20) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def detect() -> Dict[str, Any]:
    info: Dict[str, Any] = {
        "ufw": bool(shutil.which("ufw")),
        "ufw_active": False,
        "iptables": bool(shutil.which("iptables")),
        "ip6tables": bool(shutil.which("ip6tables")),
        "nft": bool(shutil.which("nft")),
        "ipset": bool(shutil.which("ipset")),
        "fail2ban": bool(shutil.which("fail2ban-client")),
        "fail2ban_active": False,
        "modsecurity": False,
        "nginx": bool(shutil.which("nginx")),
        "root": os.geteuid() == 0,
        "firewalld":bool(shutil.which("firewall-cmd")),
        "firewalld_active":False,
    }
    if info["ufw"]:
        try:
            out = _run(["ufw", "status"], timeout=10).stdout.lower()
            info["ufw_active"] = "status: active" in out
        except (OSError, subprocess.SubprocessError):
            pass
    if info["fail2ban"]:
        try:
            info["fail2ban_active"] = _run(
                ["fail2ban-client", "status"], timeout=10).returncode == 0
        except (OSError, subprocess.SubprocessError):
            pass
    if info["firewalld"]:
        try:info["firewalld_active"]=_run(["firewall-cmd","--state"]).returncode==0
        except (OSError,subprocess.SubprocessError):pass
    info["modsecurity"] = bool(
        shutil.which("modsecurity") or
        os.path.exists("/usr/lib/nginx/modules/ngx_http_modsecurity_module.so") or
        os.path.exists("/etc/modsecurity"))
    info["engine"] = ("firewalld" if info["firewalld_active"] else
                      "ufw" if info["ufw_active"] else
                      "iptables" if info["iptables"] else
                      "nft" if info["nft"] else "none")
    return info


def block_enabled(store: Store) -> bool:
    return store.get_bool("auto_block", False)


def is_dry_run(store: Store) -> bool:
    return store.get_bool("dry_run", False)


def guard_reasons(store: Store, ip: str) -> List[str]:
    """Why this source must never be blocked automatically. Empty when safe.

    The same guards are used by the legacy auto block and by the agent, so a
    local address, a live console session or an allowlisted admin IP is never
    locked out by a mistake in scoring.
    """
    reasons: List[str] = []
    from .trust_policy import contains
    if contains(store,ip):reasons.append('permanent trusted IP allowlist')
    from . import cloudflare
    if cloudflare.is_proxy_ip(store, ip):
        reasons.append("Cloudflare proxy network")
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ["not a valid IP address"]
    if (addr.is_private or addr.is_loopback or addr.is_link_local
            or addr.is_multicast or addr.is_unspecified):
        reasons.append("private or special range")
    try:
        row = store.db.execute(
            "SELECT 1 FROM sessions WHERE ip=? AND expires > ?",
            (ip, time.time())).fetchone()
        if row:
            reasons.append("live console session")
    except Exception:  # noqa: BLE001 - a guard check must never raise
        pass
    from . import coordination
    until=coordination.hold_until(store,ip)
    if until>time.time():reasons.append("manual unblock hold until "+time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime(until)))
    return reasons


def ban_applied(store: Store, ip: str) -> bool:
    """True when this IP has a live ban that really wrote a firewall rule."""
    if not store.active_ban(ip):
        return False
    row = store.db.execute("SELECT applied FROM bans WHERE ip=?", (ip,)).fetchone()
    return bool(row and row["applied"])


def _shield_rules(ip: str, rule: str, action: str) -> List[List[str]]:
    """Return iptables argv lists. rule is start/stop for the jump."""
    v4 = ":" not in ip
    table = "iptables" if v4 else "ip6tables"
    chain = CHAIN if v4 else CHAIN6
    commands: List[List[str]] = []
    if rule == "start":
        commands.append([table, "-N", chain])
        commands.append([table, "-C", "INPUT", "-j", chain])
        commands.append([table, "-I", "INPUT", "1", "-j", chain])
        commands.append([table, "-A", chain, "-s", ip, "-j", action])
    elif rule == "stop":
        commands.append([table, "-D", chain, "-s", ip, "-j", action])
    return commands


def _ensure_chain(ip: str) -> None:
    v4 = ":" not in ip
    table = "iptables" if v4 else "ip6tables"
    chain = CHAIN if v4 else CHAIN6
    _run([table, "-N", chain])
    exists = _run([table, "-C", "INPUT", "-j", chain]).returncode == 0
    if not exists:
        _run([table, "-I", "INPUT", "1", "-j", chain])


def block(store: Store, ip: str, reason: str, minutes: Optional[int] = None,
          source: str = "manual", actor: str = "system") -> Dict[str, Any]:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {"ok": False, "error": "This is not a valid IP address."}
    from .trust_policy import contains
    if contains(store,ip):return {'ok':False,'applied':False,'error':'This IP is permanently trusted. Remove it from the Allowlist page before blocking.'}
    from . import cloudflare
    if cloudflare.is_proxy_ip(store,ip):
        return {"ok":False,"applied":False,"error":"Refusing to block a Cloudflare proxy network."}
    from . import banpolicy,backends
    try:minutes=banpolicy.minutes(store,minutes)
    except ValueError as exc:return {"ok":False,"error":str(exc)}
    if backends.selected(store) in ('ufw','firewalld'):return backends.block(store,ip,reason,minutes,source,actor)
    v4 = ":" not in ip
    dry = is_dry_run(store)
    commands = [f"iptables -C INPUT -j {CHAIN} || iptables -I INPUT 1 -j {CHAIN}",
                f"iptables -A {CHAIN} -s {ip} -j DROP"]
    if not v4:
        commands = [f"ip6tables -C INPUT -j {CHAIN6} || ip6tables -I INPUT 1 -j {CHAIN6}",
                    f"ip6tables -A {CHAIN6} -s {ip} -j DROP"]
    applied = False
    error = ""
    if not dry:
        table = "iptables" if v4 else "ip6tables"
        chain = CHAIN if v4 else CHAIN6
        if os.geteuid() != 0:
            error = "Not root. Run the console as root, or keep dry run on."
        elif not shutil.which(table):
            # Keep UFW blocks owned and timed when native iptables is unavailable.
            if shutil.which("ufw"):
                return backends.block(store,ip,reason,minutes,source,actor,backend='ufw')
            error = f"{table} is not installed."
        else:
            try:
                _ensure_chain(ip)
                if _run([table, "-C", chain, "-s", ip, "-j", "DROP"]).returncode != 0:
                    proc = _run([table, "-A", chain, "-s", ip, "-j", "DROP"])
                    error = proc.stderr.strip() if proc.returncode else ""
                applied = not error
                if applied:
                    verified=(_run([table,"-C",chain,"-s",ip,"-j","DROP"]).returncode==0 and
                              _run([table,"-C","INPUT","-j",chain]).returncode==0)
                    if not verified:applied=False;error="Kernel verification did not find the requested block and INPUT chain attachment."
            except (OSError, subprocess.SubprocessError) as exc:
                error = f"{type(exc).__name__}: {exc}"
    store.add_ban(ip, reason, source, minutes, applied=applied)
    store.audit(actor, "ip.block", f"{ip} reason={reason} applied={applied} dry_run={dry}")
    return {"ok": not error, "dry_run": dry, "applied": applied, "error": error,
            "commands": commands, "ip": ip, "minutes": minutes}


def unblock(store: Store, ip: str, actor: str = "system") -> Dict[str, Any]:
    try:
        ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return {"ok": False, "error": "This is not a valid IP address."}
    from . import backends
    if backends.lease(store,ip):return backends.unblock(store,ip,actor)
    v4 = ":" not in ip
    table = "iptables" if v4 else "ip6tables"
    chain = CHAIN if v4 else CHAIN6
    dry = is_dry_run(store)
    error = ""
    removed = False
    if not dry:
        if os.geteuid()!=0 or not shutil.which(table):
            error="Root and the firewall command are required."
        else:
            try:
                check=_run([table,"-C",chain,"-s",ip,"-j","DROP"])
                if check.returncode==0:
                    proc=_run([table,"-D",chain,"-s",ip,"-j","DROP"])
                    if proc.returncode:error=proc.stderr.strip() or "Removal failed"
                    else:removed=True
                elif _run([table,"-S"]).returncode:
                    error="Cannot inspect firewall rules."
                if not error:
                    store.remove_ban(ip)
                    if actor not in ("coordinator","expiry","allowlist"):
                        from . import coordination
                        coordination.hold(store,ip,actor)
            except (OSError,subprocess.SubprocessError) as exc:error=f"{type(exc).__name__}: {exc}"
    store.audit(actor, "ip.unblock", f"{ip} dry_run={dry}")
    return {"ok": not error, "dry_run": dry, "removed": removed, "error": error,
            "commands": [f"{table} -D {chain} -s {ip} -j DROP"]}


def block_country(store: Store, cc: str, nets: List[str], minutes: int = 1440,
                  actor: str = "system") -> Dict[str, Any]:
    cc = re.sub(r"[^A-Za-z]", "", cc).upper()
    if len(cc) != 2:
        return {"ok": False, "error": "Use a two letter country code."}
    dry = is_dry_run(store)
    name = IPSET_PREFIX + cc.lower()
    # Subtract protected administrator and Cloudflare proxy ranges before applying.
    import json
    from pathlib import Path
    protected = []
    from . import trust_policy
    values = [str(net) for net in trust_policy.networks(trust_policy.values(store))]
    values += [r["ip"] for r in store.db.execute("SELECT ip FROM sessions WHERE expires>?", (time.time(),))]
    ranges = json.loads((Path(__file__).parent / "cloudflare_ranges.json").read_text())
    values += ranges if isinstance(ranges, list) else ranges.get("ipv4", [])
    for value in values:
        try:
            net = ipaddress.ip_network(value, strict=False)
            if net.version == 4: protected.append(net)
        except (ValueError, TypeError): pass
    safe = []
    for value in nets:
        try:
            net = ipaddress.ip_network(value, strict=True)
        except ValueError:
            return {"ok": False, "error": "Invalid network in country feed."}
        if net.version != 4: continue
        parts = [net]
        for guard in protected:
            next_parts = []
            for part in parts:
                if part.subnet_of(guard): continue
                next_parts.extend(part.address_exclude(guard) if guard.subnet_of(part) else [part])
            parts = next_parts
        safe.extend(str(part) for part in parts)
    nets = sorted(set(safe))
    if not nets:
        return {"ok": False, "error": "No unprotected IPv4 ranges available."}
    stage = name + "_stage"
    commands = [f"ipset restore: stage {len(nets)} validated ranges", f"ipset swap {stage} {name}",
                f"iptables INPUT drop source set {name}"]
    error = ""
    applied = False
    if not dry:
        if os.geteuid() != 0 or not shutil.which("ipset") or not shutil.which("iptables"):
            error = "Root, ipset and iptables are required."
        else:
            try:
                script = f"create {name} hash:net family inet maxelem 131072 -exist\ncreate {stage} hash:net family inet maxelem 131072 -exist\nflush {stage}\n"
                script += "".join(f"add {stage} {net}\n" for net in nets)
                proc = subprocess.run(["ipset", "restore"], input=script, text=True, capture_output=True, timeout=60)
                if proc.returncode: raise RuntimeError(proc.stderr.strip())
                proc = _run(["ipset", "swap", stage, name])
                if proc.returncode: raise RuntimeError(proc.stderr.strip())
                rule = ["-m", "set", "--match-set", name, "src", "-j", "DROP"]
                if _run(["iptables", "-C", "INPUT"] + rule).returncode:
                    proc = _run(["iptables", "-I", "INPUT", "1"] + rule)
                    if proc.returncode: raise RuntimeError(proc.stderr.strip())
                _run(["ipset", "destroy", stage])
                applied = True
            except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                error = f"{type(exc).__name__}: {exc}"
    store.set_setting(f"country_block:{cc}", f"{len(nets)} ranges, applied={applied}, "
                                             f"dry_run={dry}")
    store.audit(actor, "country.block", f"{cc} ranges={len(nets)} applied={applied}")
    return {"ok": not error, "dry_run": dry, "applied": applied, "error": error,
            "cc": cc, "ranges": len(nets), "commands": commands[:6]}


def country_blocks(store: Store) -> List[Dict[str, str]]:
    rows = store.db.execute(
        "SELECT key, value FROM settings WHERE key LIKE 'country_block:%'").fetchall()
    return [{"cc": r["key"].split(":", 1)[1], "detail": r["value"]} for r in rows]


def auto_block(store: Store, minutes: int = 0) -> List[str]:
    """Compatibility entry point; all automation uses the agent policy."""
    from . import agent
    return agent.cycle(store).get("acted", [])
