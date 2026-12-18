"""VM firewall policy rules for Nitro.

Manages filter rules, NAT rules and port forwarding on top of the host's
native firewall (ufw / firewalld / iptables / nft). Rules are stored in
SQLite and applied to the OS firewall on demand.

Inspired by IPFire's firewall engine: stateful inspection, zones/chains,
default policies, time constraints, rate and connection limits, SYN flood
protection, MAC and ICMP matching, service presets, and hostile-network
blocklists.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
from pathlib import Path
import subprocess
import time
import urllib.request
from typing import Any, Dict, List, Optional

from . import firewall as fw_mod
from .store import Store

FILTER_CHAINS = {"input": "NITRO-IN", "forward": "NITRO-FWD", "output": "NITRO-OUT"}
ATTACH_CHAINS = {"input": "INPUT", "forward": "FORWARD", "output": "OUTPUT"}
NAT_CHAIN = "NITRO-NAT"
VALID_ACTIONS = ("allow", "deny", "drop", "reject")
VALID_PROTOCOLS = ("tcp", "udp", "icmp", "any")
VALID_NAT_TYPES = ("dnat", "snat", "masquerade", "redirect", "portforward")
VALID_CHAINS = ("input", "forward", "output")
VALID_DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
DAY_MAP = {"mon": "1", "tue": "2", "wed": "3", "thu": "4",
           "fri": "5", "sat": "6", "sun": "7"}

SERVICES: Dict[str, tuple] = {
    "http": ("tcp", "80"), "https": ("tcp", "443"), "ssh": ("tcp", "22"),
    "dns": ("udp", "53"), "smtp": ("tcp", "25"), "pop3": ("tcp", "110"),
    "imap": ("tcp", "143"), "ftp": ("tcp", "21"), "telnet": ("tcp", "23"),
    "ntp": ("udp", "123"), "snmp": ("udp", "161"), "rdp": ("tcp", "3389"),
    "vnc": ("tcp", "5900"), "mysql": ("tcp", "3306"), "postgres": ("tcp", "5432"),
    "ping": ("icmp", ""), "any": ("any", ""),
}

ICMP_TYPES = ("echo-request", "echo-reply", "destination-unreachable",
               "time-exceeded", "parameter-problem", "any")


def ensure_schema(store: Store) -> None:
    store.db.executescript("""
    CREATE TABLE IF NOT EXISTS firewall_filter_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_order INTEGER NOT NULL DEFAULT 0,
        chain TEXT NOT NULL DEFAULT 'input',
        action TEXT NOT NULL DEFAULT 'deny',
        protocol TEXT NOT NULL DEFAULT 'any',
        src_ip TEXT DEFAULT '',
        dst_ip TEXT DEFAULT '',
        src_port TEXT DEFAULT '',
        dst_port TEXT DEFAULT '',
        in_iface TEXT DEFAULT '',
        out_iface TEXT DEFAULT '',
        zone TEXT DEFAULT '',
        rate_limit TEXT DEFAULT '',
        log INTEGER NOT NULL DEFAULT 0,
        comment TEXT DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        created REAL NOT NULL,
        applied INTEGER NOT NULL DEFAULT 0,
        time_days TEXT DEFAULT '',
        time_start TEXT DEFAULT '',
        time_end TEXT DEFAULT '',
        conn_limit INTEGER NOT NULL DEFAULT 0,
        mac_src TEXT DEFAULT '',
        icmp_type TEXT DEFAULT '',
        service TEXT DEFAULT '',
        syn_flood INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS firewall_nat_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        nat_type TEXT NOT NULL DEFAULT 'dnat',
        protocol TEXT NOT NULL DEFAULT 'tcp',
        src_ip TEXT DEFAULT '',
        dst_ip TEXT DEFAULT '',
        src_port TEXT DEFAULT '',
        dst_port TEXT DEFAULT '',
        to_ip TEXT DEFAULT '',
        to_port TEXT DEFAULT '',
        comment TEXT DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        created REAL NOT NULL,
        applied INTEGER NOT NULL DEFAULT 0
    );
    """)
    store.db.commit()
    # Migrate older databases that predate the advanced rule fields.
    for col, ddl in (
        ("in_iface", "TEXT DEFAULT ''"),
        ("out_iface", "TEXT DEFAULT ''"),
        ("zone", "TEXT DEFAULT ''"),
        ("rate_limit", "TEXT DEFAULT ''"),
        ("log", "INTEGER NOT NULL DEFAULT 0"),
        ("chain", "TEXT NOT NULL DEFAULT 'input'"),
        ("time_days", "TEXT DEFAULT ''"),
        ("time_start", "TEXT DEFAULT ''"),
        ("time_end", "TEXT DEFAULT ''"),
        ("conn_limit", "INTEGER NOT NULL DEFAULT 0"),
        ("mac_src", "TEXT DEFAULT ''"),
        ("icmp_type", "TEXT DEFAULT ''"),
        ("service", "TEXT DEFAULT ''"),
        ("syn_flood", "INTEGER NOT NULL DEFAULT 0"),
    ):
        try:
            store.db.execute(f"ALTER TABLE firewall_filter_rules ADD COLUMN {col} {ddl}")
            store.db.commit()
        except Exception:
            pass

    if 'rule_order' not in {r[1] for r in store.db.execute('PRAGMA table_info(firewall_nat_rules)')}:
        store.db.execute('ALTER TABLE firewall_nat_rules ADD COLUMN rule_order INTEGER NOT NULL DEFAULT 0')
    for col in ("in_iface", "out_iface"):
        existing = {r[1] for r in store.db.execute("PRAGMA table_info(firewall_nat_rules)")}
        if col not in existing:
            store.db.execute(f"ALTER TABLE firewall_nat_rules ADD COLUMN {col} TEXT DEFAULT ''")
    store.db.commit()


def _valid_ip(v: str) -> bool:
    v = (v or "").strip()
    if not v or v == "any" or v == "0.0.0.0/0":
        return True
    try:
        if "/" in v:
            ipaddress.ip_network(v, strict=False)
        else:
            ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _valid_port(v: str) -> bool:
    v = (v or "").strip()
    if not v or v == "any":
        return True
    if sum(2 if ":" in part else 1 for part in v.split(",")) > 15:
        return False
    for part in v.split(","):
        part = part.strip()
        if ":" in part:
            a, b = part.split(":", 1)
            if not (a.isdigit() and b.isdigit()):
                return False
            if not (1 <= int(a) <= int(b) <= 65535):
                return False
        else:
            if not part.isdigit() or not (1 <= int(part) <= 65535):
                return False
    return True


def _valid_iface(v: str) -> bool:
    v = (v or "").strip()
    if not v or v.lower() in ("any", "all"):
        return True
    return bool(re.fullmatch(r"[A-Za-z0-9._:-]{1,32}", v))


def _valid_rate(v: str) -> bool:
    v = (v or "").strip()
    if not v:
        return True
    match = re.fullmatch(r"(\d+)/(second|minute|hour|day)", v)
    return bool(match and int(match.group(1)) > 0)


def _valid_mac(v: str) -> bool:
    v = (v or "").strip()
    if not v:
        return True
    return bool(re.fullmatch(r"([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", v))


def _valid_time(v: str) -> bool:
    v = (v or "").strip()
    if not v:
        return True
    return bool(re.fullmatch(r"(?:[01]?\d|2[0-3]):[0-5]\d", v))


def _valid_days(v: str) -> bool:
    v = (v or "").strip()
    if not v:
        return True
    names = {'mon','monday','tue','tuesday','wed','wednesday','thu','thursday',
             'fri','friday','sat','saturday','sun','sunday'}
    return all(part.strip().lower() in names for part in v.split(','))


def list_filter_rules(store: Store) -> List[Dict[str, Any]]:
    ensure_schema(store)
    rows = store.db.execute(
        "SELECT * FROM firewall_filter_rules ORDER BY chain ASC, rule_order ASC, id ASC").fetchall()
    return [dict(r) for r in rows]


def normalize_filter(data: Dict[str, Any]) -> Dict[str, Any]:
    chain = str(data.get("chain", "input") or "input").lower()
    if chain not in VALID_CHAINS:
        return {"ok": False, "error": "Unknown chain (use input, forward or output)."}
    action = str(data.get("action", "deny")).lower()
    if action not in VALID_ACTIONS:
        return {"ok": False, "error": "Unknown action."}
    protocol = str(data.get("protocol", "any")).lower()
    if protocol not in VALID_PROTOCOLS:
        return {"ok": False, "error": "Unknown protocol."}
    service = str(data.get("service", "") or "").strip().lower()
    if service and service not in SERVICES:
        return {"ok": False, "error": "Unknown service preset."}
    # Apply service preset defaults when protocol/port not given.
    if service in SERVICES:
        svc_proto, svc_port = SERVICES[service]
        if protocol in ("", "any") and svc_proto != "any":
            protocol = svc_proto
        if (not str(data.get("dst_port", "") or "").strip() or str(data.get("dst_port", "")).strip().lower() == "any") and svc_port:
            data = dict(data)
            data["dst_port"] = svc_port
    src_ip = str(data.get("src_ip", "") or "").strip() or "any"
    dst_ip = str(data.get("dst_ip", "") or "").strip() or "any"
    src_port = str(data.get("src_port", "") or "").strip() or "any"
    dst_port = str(data.get("dst_port", "") or "").strip() or "any"
    in_iface = str(data.get("in_iface", "") or "").strip()
    out_iface = str(data.get("out_iface", "") or "").strip()
    zone = str(data.get("zone", "") or "").strip()[:64]
    rate_limit = str(data.get("rate_limit", "") or "").strip()
    log = 1 if data.get("log") else 0
    if not (_valid_ip(src_ip) and _valid_ip(dst_ip)):
        return {"ok": False, "error": "Invalid IP or network."}
    if not (_valid_port(src_port) and _valid_port(dst_port)):
        return {"ok": False, "error": "Invalid port or range."}
    if not _valid_iface(in_iface) or not _valid_iface(out_iface):
        return {"ok": False, "error": "Invalid interface name."}
    if (chain == 'input' and out_iface.lower() not in ('', 'any', 'all')) or (chain == 'output' and in_iface.lower() not in ('', 'any', 'all')):
        return {"ok": False, "error": "Incoming rules cannot match an outgoing interface; outgoing rules cannot match an incoming interface."}
    if protocol == 'icmp' and any(v not in ('', 'any') for v in (src_port, dst_port)):
        return {"ok": False, "error": "ICMP has no TCP/UDP ports. Clear the port fields."}
    if rate_limit and not _valid_rate(rate_limit):
        return {"ok": False, "error": "Invalid rate limit (use 10/minute)."}
    time_days = str(data.get("time_days", "") or "").strip()
    time_start = str(data.get("time_start", "") or "").strip()
    time_end = str(data.get("time_end", "") or "").strip()
    if not _valid_days(time_days):
        return {"ok": False, "error": "Invalid days (use mon,tue,...)."}
    if not (_valid_time(time_start) and _valid_time(time_end)):
        return {"ok": False, "error": "Invalid time (use HH:MM)."}
    try:
        conn_limit = int(data.get("conn_limit", 0) or 0)
    except (TypeError, ValueError):
        return {"ok": False, "error": "Invalid connection limit."}
    if conn_limit < 0:
        return {"ok": False, "error": "Connection limit must be 0 or more."}
    mac_src = str(data.get("mac_src", "") or "").strip()
    if not _valid_mac(mac_src):
        return {"ok": False, "error": "Invalid MAC address."}
    icmp_type = str(data.get("icmp_type", "") or "").strip()
    if icmp_type and icmp_type not in ICMP_TYPES:
        return {"ok": False, "error": "Unknown ICMP type."}
    if icmp_type not in ('', 'any') and protocol != 'icmp':
        return {"ok": False, "error": "An ICMP type requires the ICMP protocol."}
    syn_flood = 1 if data.get("syn_flood") else 0
    comment = str(data.get("comment", "") or "").strip()[:255]
    enabled = 1 if data.get("enabled", True) else 0
    try: order = int(data.get("order", 0) or 0)
    except (ValueError, TypeError): return {"ok": False, "error": "Order must be an integer."}
    if not 0 <= order <= 1000000: return {"ok": False, "error": "Order must be from 0 to 1000000."}
    return {"ok": True, "rule": {'rule_order': order, 'chain': chain, 'action': action, 'protocol': protocol, 'src_ip': src_ip, 'dst_ip': dst_ip, 'src_port': src_port, 'dst_port': dst_port, 'in_iface': in_iface, 'out_iface': out_iface, 'zone': zone, 'rate_limit': rate_limit, 'log': log, 'comment': comment, 'enabled': enabled, 'time_days': time_days, 'time_start': time_start, 'time_end': time_end, 'conn_limit': conn_limit, 'mac_src': mac_src, 'icmp_type': icmp_type, 'service': service, 'syn_flood': syn_flood}}


def add_filter_rule(store: Store, data: Dict[str, Any], actor: str) -> Dict[str, Any]:
    ensure_schema(store)
    if 'order' not in data:
        data = {**data, 'order': min(1000000, store.db.execute('SELECT COALESCE(MAX(rule_order),0)+10 FROM firewall_filter_rules').fetchone()[0])}
    result = normalize_filter(data)
    if not result['ok']: return result
    rule = result['rule']; columns = list(rule) + ['created']
    values = list(rule.values()) + [time.time()]
    cursor = store.db.execute('INSERT INTO firewall_filter_rules (' + ','.join(columns) + ') VALUES (' + ','.join('?' for _ in columns) + ')', values)
    store.db.commit(); store.audit(actor, 'firewall.rule.add', f"id={cursor.lastrowid} chain={rule['chain']} action={rule['action']} proto={rule['protocol']} src={rule['src_ip']} dst={rule['dst_ip']} dport={rule['dst_port']}")
    return {'ok': True, 'id': cursor.lastrowid}


def delete_filter_rule(store: Store, rid: int, actor: str) -> Dict[str, Any]:
    ensure_schema(store)
    store.db.execute("DELETE FROM firewall_filter_rules WHERE id=?", (rid,))
    store.db.commit()
    store.audit(actor, "firewall.rule.delete", f"id={rid}")
    return {"ok": True}


def toggle_filter_rule(store: Store, rid: int, enabled: bool, actor: str) -> Dict[str, Any]:
    ensure_schema(store)
    store.db.execute("UPDATE firewall_filter_rules SET enabled=?,applied=0 WHERE id=?",
                     (1 if enabled else 0, rid))
    store.db.commit()
    store.audit(actor, "firewall.rule.toggle", f"id={rid} enabled={enabled}")
    return {"ok": True}


def list_nat_rules(store: Store) -> List[Dict[str, Any]]:
    ensure_schema(store)
    rows = store.db.execute(
        "SELECT * FROM firewall_nat_rules ORDER BY rule_order ASC, id ASC").fetchall()
    return [dict(r) for r in rows]


def normalize_nat(data: Dict[str, Any]) -> Dict[str, Any]:
    nat_type = str(data.get("nat_type", "dnat")).lower()
    if nat_type not in VALID_NAT_TYPES:
        return {"ok": False, "error": "Unknown NAT type."}
    protocol = str(data.get("protocol", "tcp")).lower()
    if protocol not in ("tcp", "udp", "any"):
        return {"ok": False, "error": "Unknown protocol."}
    src_ip = str(data.get("src_ip", "") or "").strip() or "any"
    dst_ip = str(data.get("dst_ip", "") or "").strip() or "any"
    src_port = str(data.get("src_port", "") or "").strip() or "any"
    dst_port = str(data.get("dst_port", "") or "").strip() or "any"
    to_ip = str(data.get("to_ip", "") or "").strip()
    to_port = str(data.get("to_port", "") or "").strip()
    if not (_valid_ip(src_ip) and _valid_ip(dst_ip)):
        return {"ok": False, "error": "Invalid IP or network."}
    for value in (src_ip, dst_ip):
        if value != "any" and ipaddress.ip_network(value, strict=False).version != 4:
            return {"ok": False, "error": "NAT currently supports IPv4 only."}
    if not (_valid_port(src_port) and _valid_port(dst_port)):
        return {"ok": False, "error": "Invalid source or destination port."}
    if any(v not in ("", "any") for v in (src_port, dst_port, to_port)) and protocol not in ("tcp", "udp"):
        return {"ok": False, "error": "Port matching requires TCP or UDP."}
    if to_ip:
        try:
            if ipaddress.ip_address(to_ip).version != 4:
                raise ValueError()
        except ValueError:
            return {"ok": False, "error": "Translation address must be one IPv4 host address."}
    if to_port and (not to_port.isdigit() or not 1 <= int(to_port) <= 65535):
        return {"ok": False, "error": "Translated port must be a single port from 1 to 65535."}
    if nat_type in ("dnat", "portforward", "snat") and not to_ip:
        return {"ok": False, "error": "This NAT type requires a translation IP address."}
    if nat_type == "redirect" and (not to_port or to_ip):
        return {"ok": False, "error": "Local redirect requires a target port and no target IP."}
    if nat_type == "masquerade" and (to_ip or to_port):
        return {"ok": False, "error": "Masquerade uses the outgoing interface address; leave translation fields empty."}
    in_iface = str(data.get("in_iface") or "").strip()
    out_iface = str(data.get("out_iface") or "").strip()
    if not _valid_iface(in_iface) or not _valid_iface(out_iface):
        return {"ok": False, "error": "Invalid interface name."}
    if nat_type in ("snat", "masquerade") and in_iface:
        return {"ok": False, "error": "Source NAT matches an outgoing interface, not an incoming interface."}
    if nat_type in ("dnat", "portforward", "redirect") and out_iface:
        return {"ok": False, "error": "Destination NAT matches an incoming interface, not an outgoing interface."}
    if nat_type == "masquerade" and (not out_iface or src_ip == "any"):
        return {"ok": False, "error": "Masquerade requires a source network and outgoing interface."}
    comment = str(data.get("comment", "") or "").strip()[:255]
    enabled = 1 if data.get("enabled", True) else 0
    return {"ok": True, "rule": {'nat_type': nat_type, 'protocol': protocol, 'src_ip': src_ip, 'dst_ip': dst_ip, 'src_port': src_port, 'dst_port': dst_port, 'to_ip': to_ip, 'to_port': to_port, 'comment': comment, 'enabled': enabled, 'in_iface': in_iface, 'out_iface': out_iface}}


def add_nat_rule(store: Store, data: Dict[str, Any], actor: str) -> Dict[str, Any]:
    ensure_schema(store)
    result = normalize_nat(data)
    if not result['ok']: return result
    rule = result['rule']; columns = list(rule) + ['created', 'rule_order']
    order = store.db.execute('SELECT COALESCE(MAX(rule_order),0)+10 FROM firewall_nat_rules').fetchone()[0]
    values = list(rule.values()) + [time.time(), order]
    cursor = store.db.execute('INSERT INTO firewall_nat_rules (' + ','.join(columns) + ') VALUES (' + ','.join('?' for _ in columns) + ')', values)
    store.db.commit(); store.audit(actor, 'firewall.nat.add', f"id={cursor.lastrowid} type={rule['nat_type']} proto={rule['protocol']} dst={rule['dst_ip']}:{rule['dst_port']} -> {rule['to_ip']}:{rule['to_port']}")
    return {'ok': True, 'id': cursor.lastrowid}


def delete_nat_rule(store: Store, rid: int, actor: str) -> Dict[str, Any]:
    ensure_schema(store)
    store.db.execute("DELETE FROM firewall_nat_rules WHERE id=?", (rid,))
    store.db.commit()
    store.audit(actor, "firewall.nat.delete", f"id={rid}")
    return {"ok": True}


def toggle_nat_rule(store: Store, rid: int, enabled: bool, actor: str) -> Dict[str, Any]:
    ensure_schema(store)
    store.db.execute("UPDATE firewall_nat_rules SET enabled=?,applied=0 WHERE id=?", (1 if enabled else 0, rid))
    store.db.commit()
    store.audit(actor, "firewall.nat.toggle", f"id={rid} enabled={enabled}")
    return {"ok": True}


def _iptables_available() -> bool:
    return bool(shutil.which("iptables"))


def _ip(v: str) -> str:
    v = (v or "").strip()
    if v in ("", "any", "0.0.0.0/0"):
        return ""
    return v


def _port(v: str) -> str:
    v = (v or "").strip()
    if v in ("", "any"):
        return ""
    return v


def _match_args(rule: Dict[str, Any], logging: bool = False) -> List[str]:
    args: List[str] = []
    in_iface = (rule.get("in_iface") or "").strip()
    if in_iface and in_iface.lower() not in ("any", "all", ""):
        args += ["-i", in_iface]
    out_iface = (rule.get("out_iface") or "").strip()
    if out_iface and out_iface.lower() not in ("any", "all", ""):
        args += ["-o", out_iface]

    service = str(rule.get("service") or "").strip().lower()
    svc = SERVICES.get(service)
    proto = str(rule.get("protocol", "any") or "any").lower()
    if svc and proto in ("", "any") and svc[0] != "any":
        proto = svc[0]
    if proto == "any" and any(_port(rule.get(key, "")) for key in ("src_port", "dst_port")):
        proto = "tcp"
    if proto and proto != "any":
        args += ["-p", proto]

    src = _ip(rule.get("src_ip", ""))
    if src:
        args += ["-s", src]
    dst = _ip(rule.get("dst_ip", ""))
    if dst:
        args += ["-d", dst]

    sp = _port(rule.get("src_port", ""))
    if sp:
        args += ["-m", "multiport", "--sports", sp]
    dp = _port(rule.get("dst_port", ""))
    if (not dp or dp == "") and svc and svc[1]:
        dp = svc[1]
    if dp:
        args += ["-m", "multiport", "--dports", dp]

    # MAC source matching.
    mac = str(rule.get("mac_src") or "").strip()
    if mac:
        args += ["-m", "mac", "--mac-source", mac]

    # ICMP type.
    icmp_type = str(rule.get("icmp_type") or "").strip()
    if proto == "icmp" and icmp_type and icmp_type != "any":
        args += ["--icmp-type", icmp_type]

    # Time constraints.
    days = str(rule.get("time_days") or "").strip()
    tstart = str(rule.get("time_start") or "").strip()
    tend = str(rule.get("time_end") or "").strip()
    if days or tstart or tend:
        args += ["-m", "time"]
        if days:
            dlist = []
            for part in days.split(","):
                part = part.strip().lower()[:3]
                if part in DAY_MAP:
                    dlist.append(DAY_MAP[part])
            if dlist:
                args += ["--weekdays", ",".join(dlist)]
        if tstart:
            args += ["--timestart", tstart]
        if tend:
            args += ["--timestop", tend]

    # Concurrent connection limit.
    try:
        cl = int(rule.get("conn_limit") or 0)
    except (TypeError, ValueError):
        cl = 0
    if cl > 0:
        args += ["-m", "connlimit", ("--connlimit-upto" if rule.get("action") == "allow" else "--connlimit-above"), str(cl), "--connlimit-mask", "32"]

    # Rate limit.
    rate = (rule.get("rate_limit") or "").strip()
    if rate:
        # Named hashlimit tables share token state. Isolate every policy and
        # its logging match so a LOG check cannot consume enforcement tokens.
        identity = {key:rule.get(key) for key in ('id','chain','protocol','src_ip','dst_ip',
                    'src_port','dst_port','in_iface','out_iface','rate_limit')}
        digest = hashlib.sha256(json.dumps(identity,sort_keys=True).encode()).hexdigest()[:10]
        name = ('nfl' if logging else 'nfr') + digest
        args += ["-m", "hashlimit", "--hashlimit", rate, "--hashlimit-burst", "5",
                "--hashlimit-mode", "srcip", "--hashlimit-name", name]
    return args


def _filter_cmd(rule: Dict[str, Any]) -> List[str]:
    cmd = ["iptables", "-A", FILTER_CHAINS.get((rule.get("chain") or "input").lower(), "NITRO-IN")] + _match_args(rule)
    action = str(rule.get("action", "deny")).lower()
    target = {"allow": "ACCEPT", "deny": "DROP", "drop": "DROP", "reject": "REJECT"}.get(action, "DROP")
    cmd += ["-j", target]
    comment = rule.get("comment", "")
    if comment:
        cmd += ["-m", "comment", "--comment", comment[:255]]
    return cmd


def _target_for(rule: Dict[str, Any]) -> str:
    action = str(rule.get("action", "deny")).lower()
    return {"allow": "ACCEPT", "deny": "DROP", "drop": "DROP", "reject": "REJECT"}.get(action, "DROP")


def _nat_cmds(rule: Dict[str, Any]) -> List[List[str]]:
    """Compile scoped IPv4 translation; filtering remains an explicit policy rule."""
    nt = rule.get("nat_type", "dnat")
    chain = "NITRO-POST" if nt in ("snat", "masquerade") else "NITRO-PRE"
    cmd = ["iptables", "-t", "nat", "-A", chain]
    for field, flag in (("in_iface", "-i"), ("out_iface", "-o")):
        if rule.get(field) and rule[field] not in ("any", "all"):
            cmd += [flag, rule[field]]
    proto = rule.get("protocol", "tcp")
    if proto != "any":
        cmd += ["-p", proto]
    for field, flag in (("src_ip", "-s"), ("dst_ip", "-d")):
        value = _ip(rule.get(field, ""))
        if value:
            cmd += [flag, value]
    for field, flag in (("src_port", "--sports"), ("dst_port", "--dports")):
        value = _port(rule.get(field, ""))
        if value:
            cmd += ["-m", "multiport", flag, value]
    to_ip = rule.get("to_ip") or ""
    to_port = rule.get("to_port") or ""
    if nt in ("dnat", "portforward", "snat"):
        target = "SNAT" if nt == "snat" else "DNAT"
        option = "--to-source" if nt == "snat" else "--to-destination"
        cmd += ["-j", target, option, to_ip + ((":" + to_port) if to_port else "")]
    elif nt == "masquerade":
        cmd += ["-j", "MASQUERADE"]
    elif nt == "redirect":
        cmd += ["-j", "REDIRECT", "--to-ports", to_port]
    if rule.get("comment"):
        cmd += ["-m", "comment", "--comment", rule["comment"][:255]]
    return [cmd]


def _ip_family(v: str) -> str:
    v = (v or "").strip()
    if ":" in v:
        return "ipv6"
    return "ipv4"


def _ufw_filter_cmd(rule: Dict[str, Any]) -> List[str]:
    action = str(rule.get("action", "deny")).lower()
    ufw_action = {"allow": "allow", "deny": "deny", "drop": "deny", "reject": "reject"}.get(action, "deny")
    cmd = ["ufw", ufw_action]
    proto = rule.get("protocol", "any")
    src = _ip(rule.get("src_ip", ""))
    dst = _ip(rule.get("dst_ip", ""))
    dp = _port(rule.get("dst_port", ""))
    if src and src not in ("any",):
        cmd += ["from", src]
    if dst and dst not in ("any",):
        cmd += ["to", dst]
    if dp and dp not in ("any",):
        cmd += ["port", dp]
        if proto and proto != "any":
            cmd += ["proto", proto]
    elif proto and proto != "any":
        cmd += [proto]
    mac = str(rule.get("mac_src") or "").strip()
    if mac:
        cmd += ["comment", f"mac:{mac}"]
    return cmd


def _firewalld_filter_cmd(rule: Dict[str, Any]) -> List[str]:
    action = str(rule.get("action", "deny")).lower()
    target = {"allow": "accept", "deny": "drop", "drop": "drop", "reject": "reject"}.get(action, "drop")
    src = _ip(rule.get("src_ip", ""))
    dst = _ip(rule.get("dst_ip", ""))
    proto = rule.get("protocol", "any")
    dp = _port(rule.get("dst_port", ""))
    family = _ip_family(src or dst or "")
    parts = [f'rule family="{family}"']
    if src and src not in ("any",):
        parts.append(f'source address="{src}"')
    mac = str(rule.get("mac_src") or "").strip()
    if mac:
        parts.append(f'source mac="{mac}"')
    if dst and dst not in ("any",):
        parts.append(f'destination address="{dst}"')
    if proto and proto != "any" and dp and dp not in ("any",):
        parts.append(f'port port="{dp}" protocol="{proto}"')
    elif proto and proto != "any":
        parts.append(f'protocol value="{proto}"')
    rate = (rule.get("rate_limit") or "").strip()
    if rate:
        parts.append(f'limit value="{rate}"')
    if rule.get("log"):
        parts.append('log prefix="NITRO-FW: " level="info"')
    parts.append(target)
    rich = " ".join(parts)
    return ["firewall-cmd", "--add-rich-rule=" + rich]


def _firewalld_nat_cmd(rule: Dict[str, Any]) -> Optional[List[str]]:
    nt = rule.get("nat_type", "dnat")
    proto = rule.get("protocol", "tcp")
    if proto == "any":
        proto = "tcp"
    dp = _port(rule.get("dst_port", ""))
    to_ip = (rule.get("to_ip") or "").strip()
    to_port = (rule.get("to_port") or "").strip()
    if nt == "masquerade":
        return ["firewall-cmd", "--add-masquerade"]
    if nt in ("dnat", "portforward"):
        ext = dp if dp and dp not in ("any",) else (to_port or "")
        if not ext:
            return None
        cmd = ["firewall-cmd", f"--add-forward-port=port={ext}:proto={proto}"]
        if to_ip:
            cmd[-1] += f":toaddr={to_ip}"
        if to_port:
            cmd[-1] += f":toport={to_port}"
        return cmd
    return None


def get_policy(store: Store) -> Dict[str, Any]:
    ensure_schema(store)
    return {
        "default_input": store.setting("firewall_default_input", "drop") or "drop",
        "default_forward": store.setting("firewall_default_forward", "drop") or "drop",
        "default_output": store.setting("firewall_default_output", "drop") or "drop",
        "conntrack_invalid": store.get_bool("firewall_conntrack_invalid", True),
        "hostile_networks": store.get_bool("firewall_hostile_networks", False),
        "hostile_count": store.setting("firewall_hostile_count", "0") or "0",
        "syncookies": store.get_bool("firewall_syncookies", False),
    }


def set_policy(store: Store, data: Dict[str, Any], actor: str) -> Dict[str, Any]:
    ensure_schema(store)
    for key in ("default_input", "default_forward", "default_output"):
        if key in data and str(data[key]).lower() not in ("drop", "reject", "accept"):
            return {"ok": False, "error": "Invalid default policy."}

    if "default_input" in data:
        v = str(data["default_input"]).lower()
        if v not in ("drop", "reject", "accept"):
            return {"ok": False, "error": "Invalid default policy."}
        store.set_setting("firewall_default_input", v)
    if "default_forward" in data:
        v = str(data["default_forward"]).lower()
        if v not in ("drop", "reject", "accept"):
            return {"ok": False, "error": "Invalid default policy."}
        store.set_setting("firewall_default_forward", v)
    if "default_output" in data:
        v = str(data["default_output"]).lower()
        if v not in ("drop", "reject", "accept"):
            return {"ok": False, "error": "Invalid default policy."}
        store.set_setting("firewall_default_output", v)
    if "conntrack_invalid" in data:
        store.set_setting("firewall_conntrack_invalid", "1" if data["conntrack_invalid"] else "0")
    if "hostile_networks" in data:
        store.set_setting("firewall_hostile_networks", "1" if data["hostile_networks"] else "0")
    if "syncookies" in data:
        store.set_setting("firewall_syncookies", "1" if data["syncookies"] else "0")
    store.audit(actor, "firewall.policy", "updated")
    return {"ok": True, "policy": get_policy(store)}


def update_hostile_networks(store: Store) -> Dict[str, Any]:
    ensure_schema(store)
    url = "https://www.spamhaus.org/drop/drop.txt"
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            text = resp.read().decode("utf-8", "replace")
    except Exception as exc:
        return {"ok": False, "error": f"Download failed: {exc}"}
    nets: List[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        parts = line.split()
        if not parts:
            continue
        net = parts[0]
        try:
            ipaddress.ip_network(net, strict=False)
            nets.append(net)
        except ValueError:
            continue
    nets = sorted(set(nets))
    # Create/refresh ipset (best effort).
    try:
        if shutil.which("ipset"):
            script = f"create nitro_hostile hash:net family inet maxelem 262144 -exist\nflush nitro_hostile\n"
            script += "".join(f"add nitro_hostile {n}\n" for n in nets)
            proc = subprocess.run(["ipset", "restore"], input=script, text=True,
                                  capture_output=True, timeout=120)
            if proc.returncode != 0:
                store.audit("system", "firewall.hostile",
                            f"ipset restore failed: {proc.stderr.strip()}")
    except (OSError, subprocess.SubprocessError) as exc:
        store.audit("system", "firewall.hostile", f"ipset error: {exc}")
    store.set_setting("firewall_hostile_networks", "1")
    store.set_setting("firewall_hostile_count", str(len(nets)))
    store.audit("system", "firewall.hostile", f"ranges={len(nets)}")
    return {"ok": True, "ranges": len(nets)}


def _apply_rules(store: Store, dry: bool, actor: str = "system") -> Dict[str, Any]:
    ensure_schema(store)
    info = fw_mod.detect()
    engine = info.get("engine", "none")
    backend = None
    try:
        from . import backends
        backend = backends.selected(store)
    except Exception:
        backend = engine if engine in ("ufw", "firewalld") else "iptables"
    if backend not in ("ufw", "firewalld"):
        backend = "iptables"

    filter_rules = [r for r in list_filter_rules(store) if r.get("enabled")]
    nat_rules = [r for r in list_nat_rules(store) if r.get("enabled")]

    pol = get_policy(store)
    conntrack_invalid = pol["conntrack_invalid"]
    hostile = pol["hostile_networks"] == "1" if isinstance(pol["hostile_networks"], str) else bool(pol["hostile_networks"])
    hostile = store.get_bool("firewall_hostile_networks", False)
    syncookies = store.get_bool("firewall_syncookies", False) or any(r.get("syn_flood") for r in filter_rules)

    from .trust_policy import values as trusted_values
    has_trusted_ips = bool(trusted_values(store))
    commands: List[List[str]] = []
    for direction in ("input", "forward", "output"):
        chain = FILTER_CHAINS[direction]
        attach = ATTACH_CHAINS[direction]
        commands.append(["iptables", "-N", chain])
        commands.append(["iptables", "-F", chain])
        commands.append(["iptables", "-D", attach, "-j", chain])
        commands.append(["iptables", "-A", chain, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"])
        if direction == "input":
            commands.append(["iptables", "-A", chain, "-i", "lo", "-j", "RETURN"])
        if conntrack_invalid:
            commands.append(["iptables", "-A", chain, "-m", "conntrack", "--ctstate", "INVALID", "-j", "DROP"])
        if hostile:
            commands.append(["ipset", "create", "nitro_hostile", "hash:net", "family", "inet", "maxelem", "262144", "-exist"])
            commands.append(["iptables", "-A", chain, "-m", "set", "--match-set", "nitro_hostile", "src", "-j", "DROP"])
        dir_rules = [r for r in filter_rules if (r.get("chain") or "input").lower() == direction]
        for r in sorted(dir_rules, key=lambda x: int(x.get("rule_order") or 0)):
            if r.get("log"):
                commands.append(["iptables", "-A", chain] + _match_args(r, logging=True) +
                                ["-m", "limit", "--limit", "10/second", "--limit-burst", "20", "-j", "LOG", "--log-prefix", "NITRO-FW: ", "--log-level", "4"])
            commands.append(["iptables", "-A", chain] + _match_args(r) + ["-j", "RETURN" if _target_for(r) == "ACCEPT" else _target_for(r)])
        default_pol = {"input": pol["default_input"], "forward": pol["default_forward"],
                       "output": pol["default_output"]}[direction]
        if default_pol == "drop":
            commands.append(["iptables", "-A", chain, "-j", "DROP"])
        elif default_pol == "reject":
            commands.append(["iptables", "-A", chain, "-j", "REJECT"])
        if syncookies and direction == "input":
            commands.append(["sysctl", "-w", "net.ipv4.tcp_syncookies=1"])
        commands.append(["iptables", "-I", attach, "2" if direction == "input" and has_trusted_ips else "1", "-j", chain])
    # Own only these chains. Repeated apply replaces translations, never appends
    # unowned rules directly to PREROUTING/POSTROUTING.
    for hook, chain in (("PREROUTING", "NITRO-PRE"), ("POSTROUTING", "NITRO-POST")):
        commands += [["iptables", "-t", "nat", "-N", chain],
                     ["iptables", "-t", "nat", "-F", chain],
                     ["iptables", "-t", "nat", "-C", hook, "-j", chain]]
    for r in nat_rules:
        commands.extend(_nat_cmds(r))

    applied = False
    snapshot = None
    errors: List[str] = []
    # Refuse unsupported matches rather than silently granting broader access.
    for rule in filter_rules:
        direction = rule.get("chain") or "input"
        if (direction == "input" and rule.get("out_iface")) or (direction == "output" and rule.get("in_iface")):
            errors.append(f"Network draft #{rule['id']}: incoming rules cannot match an outgoing interface; outgoing rules cannot match an incoming interface.")
        if rule.get("protocol") == "icmp" and any(_port(rule.get(key, "")) for key in ("src_port", "dst_port")):
            errors.append(f"Network draft #{rule['id']}: ICMP has no TCP/UDP ports.")
        if any(_ip_family(rule.get(key, "")) == "ipv6" for key in ("src_ip", "dst_ip")):
            errors.append("This policy compiler supports IPv4 only; use the host IPv6 policy separately.")
    for rule in nat_rules:
        try:
            for field in ("src_ip", "dst_ip"):
                value = _ip(rule.get(field, ""))
                if value and ipaddress.ip_network(value, strict=False).version != 4:
                    raise ValueError("IPv4 required")
            for field in ("src_port", "dst_port"):
                if not _valid_port(rule.get(field, "")):
                    raise ValueError("invalid port")
            if rule.get("protocol") == "any" and any(_port(rule.get(key, "")) for key in ("src_port", "dst_port", "to_port")):
                raise ValueError("ports require TCP or UDP")
            if rule["nat_type"] in ("dnat", "portforward", "snat") and ipaddress.ip_address(rule.get("to_ip", "")).version != 4:
                raise ValueError("single IPv4 target required")
        except ValueError as exc:
            errors.append(f"NAT draft #{rule['id']} must be corrected: {exc}")
    if nat_rules and not dry:
        try:
            with open("/proc/sys/net/ipv4/ip_forward") as forwarding_file:
                forwarding = forwarding_file.read().strip()
            if forwarding != "1" and any(r["nat_type"] != "redirect" for r in nat_rules):
                errors.append("Enable IPv4 forwarding and configure return routes before applying NAT.")
        except OSError:
            errors.append("Unable to verify host IPv4 forwarding.")

    if not dry:
        inventory = {r["name"] for r in network_interfaces()["items"]}
        for rule in filter_rules + nat_rules:
            for key in ("in_iface", "out_iface"):
                name = str(rule.get(key) or "").strip()
                if name and name.lower() not in ("any", "all") and name not in inventory:
                    errors.append(f"Interface {name!r} is no longer available. Refresh and update draft #{rule['id']}.")
        if os.geteuid() != 0:
            errors.append("Not root. Run the console as root, or keep dry run on.")
        else:
            if not _iptables_available():
                errors.append("iptables compatibility tools are required for the owned Netfilter policy overlay.")

            if not errors and has_trusted_ips:
                try:
                    check = subprocess.run(["iptables", "-C", "INPUT", "-m", "comment", "--comment", "nitro-trusted", "-j", "NITRO_TRUST4"], capture_output=True, text=True, timeout=10)
                    if check.returncode:
                        errors.append("Reconcile the allowlist before applying this policy; its priority hook is missing.")
                    else:
                        listing = subprocess.run(["iptables", "-S", "INPUT"], capture_output=True, text=True, timeout=10)
                        first = next((line for line in listing.stdout.splitlines() if line.startswith("-A INPUT ")), "")
                        if listing.returncode or not first.endswith("-j NITRO_TRUST4"):
                            errors.append("Reconcile the allowlist first; its INPUT hook must have first priority.")
                except (OSError, subprocess.SubprocessError) as exc:
                    errors.append(f"Unable to verify allowlist priority: {exc}")
            if not errors:
                try:
                    saved = subprocess.run(["iptables-save"], capture_output=True, text=True, timeout=30)
                    if saved.returncode != 0:
                        errors.append(saved.stderr or "Unable to snapshot firewall")
                    else:
                        snapshot = saved.stdout
                except (OSError, subprocess.SubprocessError) as exc:
                    errors.append(f"Unable to snapshot firewall: {exc}")
            if not errors:
                for cmd in commands:
                    if errors:
                        break
                    if not cmd or (cmd and str(cmd[0]).startswith("#")):
                        continue
                    try:
                        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                        if proc.returncode != 0:
                            stderr = (proc.stderr or "").strip()
                            low = stderr.lower()
                            if "-N" in cmd and "chain already exists" in low:
                                continue
                            if "-C" in cmd and cmd[0] == "iptables" and proc.returncode == 1:
                                attach = cmd.copy()
                                attach[attach.index("-C")] = "-A"
                                check = subprocess.run(attach, capture_output=True, text=True, timeout=30)
                                if check.returncode == 0:
                                    continue
                                stderr = check.stderr or "Unable to attach NAT chain"
                            if "-D" in cmd and ("bad rule" in low or "no chain/target/match" in low):
                                continue
                            errors.append(stderr or (proc.stdout or "").strip() or "command failed: " + " ".join(cmd))
                    except (OSError, subprocess.SubprocessError) as exc:
                        errors.append(f"{type(exc).__name__}: {exc}")
                applied = (len(errors) == 0)
                if errors and snapshot is not None:
                    try:
                        rollback = subprocess.run(["iptables-restore", "--wait", "10"], input=snapshot, capture_output=True, text=True, timeout=30)
                        if rollback.returncode:
                            errors.append("ROLLBACK FAILED: " + (rollback.stderr or "unknown error"))
                        else:
                            errors.append("Previous iptables state restored.")
                    except (OSError, subprocess.SubprocessError) as exc:
                        errors.append(f"ROLLBACK FAILED: {exc}")

            if applied:
                store.db.execute("UPDATE firewall_filter_rules SET applied=1 WHERE enabled=1")
                store.db.execute("UPDATE firewall_nat_rules SET applied=1 WHERE enabled=1")
                store.db.commit()
                try:
                    persist_rules(store)
                except Exception:
                    pass

    store.audit(actor, "firewall.apply",
                f"backend={backend} dry={dry} filter={len(filter_rules)} nat={len(nat_rules)} applied={applied} errors={len(errors)}")
    return {
        "ok": len(errors) == 0,
        "dry_run": dry,
        "applied": applied,
        "error": "; ".join(errors),
        "backend": backend,
        "policy_engine": "iptables owned-chain overlay",
        "engine": engine,
        "filter_count": len(filter_rules),
        "nat_count": len(nat_rules),
        "notes": ["IPv4 NAT only. Translation does not grant access: add an explicit forwarding/input allow rule. IP forwarding and return routes must be configured on the host. Existing connections retain their conntrack mapping. Native UFW/firewalld policies remain authoritative; allow traffic there too. Nitro allow rules return to the host firewall; they cannot override its security blocks."],
        "commands": [" ".join(c) for c in commands if not (c and str(c[0]).startswith("#"))],
    }


def network_interfaces() -> Dict[str, Any]:
    """Read kernel inventory without invoking a shell or changing networking."""
    errors = []
    try:
        names = {name for _, name in socket.if_nameindex()}
    except OSError as exc:
        names = set()
        errors.append(f"Kernel interface inventory unavailable: {exc}")
    addresses = []
    defaults = set()
    for args, target in ((["ip", "-j", "address", "show"], addresses),
                         (["ip", "-j", "-4", "route", "show", "default"], None),
                         (["ip", "-j", "-6", "route", "show", "default"], None)):
        try:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=2)
            if proc.returncode:
                raise ValueError("ip command failed")
            rows = json.loads(proc.stdout)
            if not isinstance(rows, list):
                raise ValueError("invalid ip command output")
            if target is not None:
                target.extend(rows)
            else:
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    if row.get("dev"):
                        defaults.add(str(row["dev"]))
                    for hop in row.get("nexthops", []):
                        if isinstance(hop, dict) and hop.get("dev"):
                            defaults.add(str(hop["dev"]))
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            errors.append(f"{' '.join(args[2:])}: {type(exc).__name__}")
    by_name = {str(row.get("ifname", "")): row for row in addresses if isinstance(row, dict)}
    # if_nameindex is authoritative: never offer an interface removed during collection.
    result = []
    for name in sorted(names, key=lambda n: (n not in defaults, n == "lo", n)):
        row = by_name.get(name, {})
        state = str(row.get("operstate") or "unknown").lower()
        if state == "unknown":
            try:
                state = (Path("/sys/class/net") / name / "operstate").read_text().strip()
            except OSError:
                pass
        ips = []
        for addr in row.get("addr_info", []):
            if not isinstance(addr, dict):
                continue
            try:
                address = ipaddress.ip_interface(f"{addr['local']}/{int(addr['prefixlen'])}")
                ips.append(str(address))
            except (KeyError, TypeError, ValueError):
                continue
        result.append({"name": name, "state": state, "addresses": ips,
                       "default_route": name in defaults,
                       "loopback": name == "lo" or row.get("link_type") == "loopback",
                       "admin_up": "UP" in row.get("flags", []),
                       "mtu": row.get("mtu")})
    return {"items": result, "partial": bool(errors),
            "note": "Some address or route details are unavailable; kernel interface names are still shown." if errors and result else ("Interface discovery failed. Refresh before choosing an interface." if not result else ""),
            "collected_at": time.time()}


def status(store: Store) -> Dict[str, Any]:
    ensure_schema(store)
    info = fw_mod.detect()
    pol = get_policy(store)
    return {
        "engine": info.get("engine", "none"),
        "available": info,
        "interfaces": network_interfaces(),
        "filter_rules": len(list_filter_rules(store)),
        "filter_enabled": sum(1 for r in list_filter_rules(store) if r.get("enabled")),
        "nat_rules": len(list_nat_rules(store)),
        "nat_enabled": sum(1 for r in list_nat_rules(store) if r.get("enabled")),
        "policy": pol,
    }


PERSIST_PATHS = (Path('/etc/iptables/rules.v4'), Path('/var/lib/nitro/firewall.rules'))


def _atomic_snapshot(path: Path, content: str) -> None:
    import tempfile
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.' + path.name + '-', delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content);stream.flush();os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:temporary.unlink(missing_ok=True)


def persist_rules(store: Store) -> Dict[str, Any]:
    """Atomically save one verified kernel snapshot; never truncate on failure."""
    saved = [];errors = [];boot_restore = False
    try:
        proc = subprocess.run(['iptables-save'], capture_output=True, text=True, timeout=30)
        if proc.returncode or not proc.stdout.strip():
            raise RuntimeError(proc.stderr.strip() or 'iptables-save returned an empty snapshot.')
        content = proc.stdout
        # No target is opened until the complete snapshot has been collected.
        for path in PERSIST_PATHS:
            try:
                _atomic_snapshot(path, content);saved.append(str(path))
            except OSError as exc:errors.append(str(exc))
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        errors.append(str(getattr(exc, 'stderr', '') or exc))
    if saved and Path('/usr/share/netfilter-persistent/plugins.d/15-ip4tables').is_file():
        try:
            result = subprocess.run(['systemctl','is-enabled','netfilter-persistent'], capture_output=True, text=True, timeout=5)
            boot_restore = result.returncode == 0 and result.stdout.strip() == 'enabled'
        except (OSError, subprocess.SubprocessError):pass
    note = ('Kernel snapshot saved; netfilter-persistent boot restore is enabled.' if boot_restore else
            'Kernel snapshot saved. Automatic boot restore was not verified; configure the host persistence service separately.')
    if errors:note = 'Snapshot could not be saved completely. Existing files are retained when a write fails.'
    store.audit('system', 'firewall.persist', f'saved={saved} errors={errors}')
    return {'ok':not errors, 'saved':saved, 'errors':errors, 'error':'; '.join(errors),
            'boot_restore':boot_restore, 'note':note}


def apply_rules(store: Store, dry: bool, actor: str = "system") -> Dict[str, Any]:
    """Serialize policy replacement so two administrators cannot interleave commands."""
    if dry:
        return _apply_rules(store, dry, actor)
    import fcntl
    database = store.db.execute("PRAGMA database_list").fetchone()[2]
    with open(database + ".firewall.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _apply_rules(store, dry, actor)
