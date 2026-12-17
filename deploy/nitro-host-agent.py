#!/usr/bin/env python3
"""Nitro lightweight host agent for other Linux hosts.

Standard library only. The agent sends host information (hostname, addresses,
OS, load, ports), sensor state and recent Suricata alerts to one Nitro center,
and runs commands queued by the center administrator: block/unblock an IP,
switch the local Suricata sensor between passive, inline (NFQUEUE fail-open)
and off, or update community rules.

Security model: the agent listens on no port. It only makes outbound HTTPS
requests to the configured center with the enrollment token. Every command is
validated; dry-run commands report the planned action without changing the host.
"""
from __future__ import annotations

import argparse
import grp
import hashlib
import ipaddress
import json
import os
import platform
import pwd
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

AGENT_VERSION = "0.6.1"
CONFIG_PATH = Path("/etc/nitro/agent.json")
STATE_DIR = Path("/var/lib/nitro-agent")
LEASE_FILE = STATE_DIR / "leases.json"
EVE_OFFSET_FILE = STATE_DIR / "eve_offset.json"
RULES_DIR = Path("/etc/nitro")
SENSOR_CONFIG = RULES_DIR / "sensor.yaml"
SENSOR_UNIT = Path("/etc/systemd/system/nitro-sensor.service")
INLINE_UNIT = Path("/etc/systemd/system/nitro-inline-fw.service")
INLINE_SCRIPT = Path("/usr/local/sbin/nitro-inline-fw")
EVE_PATH = Path("/var/log/nitro/suricata/eve.json")
CHAIN = "NITRO-AGENT"
DEFAULT_PORTS = "80,443,8080,8443"

# Loaded from the same root-owned directory as the executable.
import importlib.util
_spec=importlib.util.spec_from_file_location('nitro_agent_runtime',Path(__file__).with_name('nitro_agent_runtime.py'))
runtime=importlib.util.module_from_spec(_spec);_spec.loader.exec_module(runtime)
ACTIVE_CONFIG={}


def run(args, timeout=15):
    try:
        return subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return subprocess.CompletedProcess(args, 127, "", "")


def load_config(path=CONFIG_PATH):
    source=Path(path)
    if source.stat().st_mode & 0o077:raise ValueError('Agent config must be root-only (chmod 600).')
    data = json.loads(source.read_text())
    if not isinstance(data, dict):
        raise ValueError("Agent config must be a JSON object.")
    return runtime.validate_config(data)


def public_ip(value):
    """Validate an exact global IP address; raise ValueError otherwise."""
    addr = ipaddress.ip_address(str(value or "").strip())
    if not addr.is_global:
        raise ValueError("Only public IP addresses can be blocked.")
    return str(addr)


def host_id_for(config, machine_id=""):
    supplied = str(config.get("host_id") or "").strip()
    if re.fullmatch(r"[A-Za-z0-9_.:-]{3,64}", supplied):
        return supplied
    source = machine_id or socket.gethostname()
    return "h-" + hashlib.sha256(source.encode()).hexdigest()[:16]


def read_machine_id():
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            value = Path(path).read_text().strip()
            if value:
                return value
        except OSError:
            pass
    return ""


def post_json(config, path, payload, token):
    url = str(config.get("center_url") or "").rstrip("/") + path
    data = json.dumps(payload, default=str).encode("utf-8")
    request = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json", "User-Agent": "nitro-host-agent/" + AGENT_VERSION,
        "X-Nitro-Agent-Token": token})
    ca = str(config.get("ca") or "")
    if config.get("insecure"):
        context = ssl._create_unverified_context()
    elif ca:
        context = ssl.create_default_context(cafile=ca)
    else:
        context = ssl.create_default_context()
    with urllib.request.urlopen(request, timeout=20, context=context) as response:
        return json.loads(response.read().decode("utf-8"))


def _read_text(path, limit=200000):
    try:
        return Path(path).read_text(errors="replace")[:limit]
    except OSError:
        return ""


def os_name():
    for line in _read_text("/etc/os-release").splitlines():
        if line.startswith("PRETTY_NAME="):
            return line.split("=", 1)[1].strip().strip('"')
    return platform.platform()


def primary_interface():
    result = run(["ip", "-j", "route", "show", "default"])
    try:
        routes = json.loads(result.stdout or "[]")
        if routes and routes[0].get("dev"):
            return str(routes[0]["dev"]), str(routes[0].get("prefsrc") or "")
    except ValueError:
        pass
    return "", ""


def addresses():
    result = run(["ip", "-j", "address", "show"])
    out = []
    try:
        for iface in json.loads(result.stdout or "[]"):
            name = iface.get("ifname")
            for item in iface.get("addr_info", []):
                if item.get("local") and item.get("family") in ("inet", "inet6"):
                    out.append({"iface": name, "family": item.get("family"),
                                "address": item.get("local"),
                                "prefix": item.get("prefixlen")})
    except ValueError:
        pass
    return out


def listening_ports():
    ports = set()
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        lines = _read_text(path, 500000).splitlines()[1:]
        for line in lines:
            parts = line.split()
            if len(parts) > 3 and parts[3] == "0A":
                try:
                    ports.add(int(parts[1].split(":")[1], 16))
                except (IndexError, ValueError):
                    pass
    return sorted(ports)


def ssh_summary():
    values = {}
    for line in _read_text("/etc/ssh/sshd_config").splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        key = clean.split()[0].lower()
        if key in ("permitrootlogin", "passwordauthentication") and key not in values:
            values[key] = clean.split(None, 1)[1] if len(clean.split(None, 1)) > 1 else ""
    return values


def firewall_summary():
    if shutil.which("ufw"):
        status = run(["ufw", "status"])
        if status.returncode == 0 and "Status: active" in status.stdout:
            return "ufw active"
    if shutil.which("firewall-cmd"):
        if run(["firewall-cmd", "--state"]).stdout.strip() == "running":
            return "firewalld running"
    if shutil.which("iptables"):
        result = run(["iptables", "-S", "INPUT"])
        if result.returncode == 0 and ("-j DROP" in result.stdout or "-j REJECT" in result.stdout):
            return "iptables filtering"
    return "no host firewall detected"


def sensor_status():
    unit = _read_text(SENSOR_UNIT)
    config = _read_text(SENSOR_CONFIG)
    active = run(["systemctl", "is-active", "nitro-sensor"]).stdout.strip() == "active"
    if " -q " in unit and "nfq:" in config:
        mode = "inline"
    else:
        mode = "passive"
    fw_status = ""
    if INLINE_SCRIPT.exists():
        fw_status = run([str(INLINE_SCRIPT), "status"]).stdout
    inline_fw = "ipv4 inline queue active" in fw_status and "ipv6 inline queue active" in fw_status
    return {"mode": mode, "active": active, "inline_fw": inline_fw,
            "suricata": bool(shutil.which("suricata"))}


def collect_facts():
    iface, primary = primary_interface()
    addrs = addresses()
    if not primary:
        for row in addrs:
            if row["family"] == "inet" and not row["address"].startswith("127."):
                primary = row["address"]
                break
    uptime = 0.0
    try:
        uptime = float(_read_text("/proc/uptime").split()[0])
    except (IndexError, ValueError):
        pass
    return {
        "hostname": socket.gethostname(), "os": os_name(), "kernel": platform.release(),
        "arch": platform.machine(), "interface": iface, "addresses": addrs[:16],
        "ssh": ssh_summary(), "firewall": firewall_summary(),
    }, {
        "primary_ip": primary, "cpu_count": os.cpu_count(),
        "load": [round(v, 2) for v in os.getloadavg()],
        "uptime_seconds": int(uptime),
        "listening_ports": listening_ports()[:64],
    }, primary


def parse_eve_lines(text, host):
    events = []
    for line in text.splitlines():
        try:
            data = json.loads(line)
        except ValueError:
            continue
        if not isinstance(data, dict) or data.get("event_type") != "alert":
            continue
        alert = data.get("alert") or {}
        if not isinstance(alert, dict):
            continue
        stamp = time.time()
        raw_ts = str(data.get("timestamp") or "")
        try:
            from datetime import datetime
            stamp = datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).timestamp()
        except ValueError:
            pass
        sid = str(alert.get("signature_id") or "")
        http = data.get("http") or {}
        events.append({
            "epoch": stamp, "ts": raw_ts,
            "ip": str(data.get("src_ip") or ""),
            "attack": str(alert.get("signature") or "Sensor alert")[:200],
            "attack_code": ("NET-IPS-" if alert.get("action") in ("drop", "blocked", "reject")
                            else "NET-IDS-") + sid,
            "severity": {1: "critical", 2: "high"}.get(int(alert.get("severity") or 3), "medium"),
            "method": str(http.get("http_method") or ""),
            "path": str(http.get("url") or "")[:500],
            "enforcement": "block" if alert.get("action") in ("drop", "blocked", "reject") else "",
            "raw": line[:2000],
        })
    return events


def sensor_config_text(home, iface, inline):
    rules = ["nitro.rules", "nitro-ips.rules"]
    if (RULES_DIR / "nitro-crs.rules").exists():rules.append("nitro-crs.rules")
    if (RULES_DIR / "community.rules").exists():
        rules.append("community.rules")
    rule_block = "\n".join("  - " + name for name in rules)
    capture = ("""nfq:
  mode: accept
  repeat-mark: 1
  repeat-mask: 1
  bypass-mark: 1
  bypass-mask: 1
  route-queue: 2
""" if inline else f"""af-packet:
  - interface: {iface}
    cluster-id: 91
    cluster-type: cluster_flow
    defrag: yes
""")
    return f"""%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "{home}"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
    DC_SERVERS: "$HOME_NET"
    FTP_SERVERS: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "80,443,8080,8443,8000,8008,8888"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    FTP_PORTS: 21
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
mpm-algo: ac
spm-algo: bm
max-pending-packets: 4096
default-log-dir: /var/log/nitro/suricata
default-rule-path: /etc/nitro
rule-files:
{rule_block}
{capture}detect:
  profile: medium
stats:
  enabled: yes
  interval: 15
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - http:
            extended: yes
        - tls:
            extended: yes
        - stats:
            totals: yes
            threads: no
logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: yes
stream:
  memcap: 64mb
  midstream: false
  reassembly:
    memcap: 128mb
flow:
  memcap: 32mb
app-layer:
  protocols:
    http:
      enabled: yes
      libhtp:
        default-config:
          request-body-limit: 32kb
          response-body-limit: 0
    tls:
      enabled: yes
"""


def inline_fw_script(ports=DEFAULT_PORTS):
    return f"""#!/bin/sh
set -e
PORTS="{ports}"
RULE4="INPUT -p tcp -m multiport --dports $PORTS -j NFQUEUE --queue-num 0 --queue-bypass"
RULE6="INPUT -p tcp -m multiport --dports $PORTS -j NFQUEUE --queue-num 0 --queue-bypass"
case "$1" in
  apply)
    iptables -C $RULE4 2>/dev/null || iptables -I $RULE4
    ip6tables -C $RULE6 2>/dev/null || ip6tables -I $RULE6
    ;;
  remove)
    while iptables -C $RULE4 2>/dev/null; do iptables -D $RULE4; done
    while ip6tables -C $RULE6 2>/dev/null; do ip6tables -D $RULE6; done
    ;;
  status)
    iptables -C $RULE4 2>/dev/null && echo "ipv4 inline queue active"
    ip6tables -C $RULE6 2>/dev/null && echo "ipv6 inline queue active"
    ;;
esac
"""


INLINE_FW_UNIT_TEXT = """[Unit]
Description=Nitro inline NFQUEUE firewall hook
After=network-online.target nitro-sensor.service
Wants=network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/nitro-inline-fw apply
ExecStop=/usr/local/sbin/nitro-inline-fw remove
[Install]
WantedBy=multi-user.target
"""


def ensure_suricata_user():
    """Return the suricata uid/gid, creating the system user when it is missing."""
    try:
        user = pwd.getpwnam("suricata")
        return user.pw_uid, user.pw_gid
    except KeyError:
        pass
    try:
        grp.getgrnam("suricata")
    except KeyError:
        run(["groupadd", "--system", "suricata"])
    run(["useradd", "--system", "--no-create-home", "--shell", "/usr/sbin/nologin",
         "-g", "suricata", "suricata"])
    try:
        user = pwd.getpwnam("suricata")
        return user.pw_uid, user.pw_gid
    except KeyError:
        return None


def prepare_sensor_logs(ids):
    logs = Path("/var/log/nitro/suricata")
    logs.mkdir(parents=True, exist_ok=True)
    if not ids:
        return
    try:
        os.chown(logs, ids[0], ids[1])
        logs.chmod(0o750)
        eve = logs / "eve.json"
        eve.touch(exist_ok=True)
        os.chown(eve, ids[0], ids[1])
        eve.chmod(0o640)
    except OSError:
        pass


def set_sensor(mode, dry_run=False):
    if mode not in ("passive", "inline", "off"):
        raise ValueError("Sensor mode must be passive, inline or off.")
    if dry_run:
        return {"ok": True, "dry_run": True, "message": f"Dry run: would set sensor to {mode}."}
    if mode == "off":
        run(["systemctl", "disable", "--now", "nitro-inline-fw"])
        if INLINE_SCRIPT.exists():
            run([str(INLINE_SCRIPT), "remove"])
        run(["systemctl", "disable", "--now", "nitro-sensor"])
        return {"ok": True, "message": "Sensor stopped and set to off."}
    if not shutil.which("suricata"):
        return {"ok": False, "message": "Suricata is not installed on this host."}
    iface, _ = primary_interface()
    if not iface:
        return {"ok": False, "message": "Cannot determine the default interface."}
    addrs = addresses()
    home_nets = []
    for row in addrs:
        try:
            if row["family"] == "inet":
                net = ipaddress.ip_network(row["address"] + "/" + str(row["prefix"]), strict=False)
                home_nets.append(str(net))
            elif row["family"] == "inet6" and not row["address"].startswith("fe80"):
                net = ipaddress.ip_network(row["address"] + "/" + str(row["prefix"]), strict=False)
                home_nets.append(str(net))
        except ValueError:
            pass
    home = "[" + ",".join(home_nets) + "]" if home_nets else "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    ids = ensure_suricata_user()
    prepare_sensor_logs(ids)
    backup = SENSOR_CONFIG.read_text() if SENSOR_CONFIG.exists() else None
    SENSOR_CONFIG.write_text(sensor_config_text(home, iface, mode == "inline"))
    test = run(["suricata", "-T", "-c", str(SENSOR_CONFIG)], timeout=120)
    if test.returncode:
        if backup is None:
            SENSOR_CONFIG.unlink(missing_ok=True)
        else:
            SENSOR_CONFIG.write_text(backup)
        return {"ok": False, "message": "Suricata config test failed: " + (test.stderr or test.stdout)[-300:]}
    user_args = " --user=suricata --group=suricata" if ids else ""
    command = (f"/usr/bin/suricata -c /etc/nitro/sensor.yaml -q 0 --runmode=workers{user_args}"
               if mode == "inline" else
               f"/usr/bin/suricata -c /etc/nitro/sensor.yaml -i {iface} --runmode=single{user_args}")
    SENSOR_UNIT.write_text(
        "[Unit]\nDescription=Nitro network sensor\nAfter=network-online.target\n"
        "Wants=network-online.target\n[Service]\nType=simple\n"
        f"ExecStart={command}\nRestart=on-failure\nRestartSec=5\nNice=5\nMemoryMax=512M\n"
        "[Install]\nWantedBy=multi-user.target\n")
    if mode == "inline":
        INLINE_SCRIPT.write_text(inline_fw_script())
        INLINE_SCRIPT.chmod(0o755)
        INLINE_UNIT.write_text(INLINE_FW_UNIT_TEXT)
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", "nitro-inline-fw"])
        run(["systemctl", "restart", "nitro-sensor"])
        run(["systemctl", "restart", "nitro-inline-fw"])
    else:
        run(["systemctl", "disable", "--now", "nitro-inline-fw"])
        if INLINE_SCRIPT.exists():
            run([str(INLINE_SCRIPT), "remove"])
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "enable", "nitro-sensor"])
        run(["systemctl", "restart", "nitro-sensor"])
    status = sensor_status()
    if not status["active"]:
        return {"ok": False, "message": f"Sensor did not start in {mode} mode.", "sensor": status}
    return {"ok": True, "message": f"Sensor set to {mode}.", "sensor": status}


def run_command(command, host):
    action = str(command.get("action") or "")
    payload = command.get("payload") if isinstance(command.get("payload"), dict) else {}
    dry_run = bool(payload.get("dry_run",True))
    try:
        if action in ('cloudflare_sync','cloudflare_block','cloudflare_unblock'):
            if dry_run:return {'ok':True,'message':'Dry run: Cloudflare action planned.'}
            return runtime.cloudflare(ACTIVE_CONFIG,STATE_DIR,action.removeprefix('cloudflare_'),payload.get('ip'),max(1,min(5256000,int(payload.get('minutes') or 129600))))
        if action == "ping":
            return {"ok": True, "message": "pong"}
        if action == "block_ip":
            if dry_run:return {'ok':True,'message':'Dry run: native firewall change planned.'}
            ip=runtime.guard_ip(payload.get('ip'),ACTIVE_CONFIG)
            return runtime.firewall(ip,'block',ACTIVE_CONFIG,STATE_DIR,run,max(1,min(5256000,int(payload.get('minutes') or 129600))))
        if action == "unblock_ip":
            if dry_run:return {'ok':True,'message':'Dry run: native firewall removal planned.'}
            return runtime.firewall(payload.get('ip'),'unblock',ACTIVE_CONFIG,STATE_DIR,run)
        if action == "set_sensor":
            mode=str(payload.get('mode') or '');result=set_sensor(mode,dry_run)
            if result.get('ok') and not dry_run:runtime.atomic(STATE_DIR/'sensor-policy.json',{'mode':mode})
            return result
        if action == "update_rules":
            fetcher = Path("/opt/nitro-agent/fetch-community-rules.py")
            if dry_run:
                return {"ok": True, "dry_run": True,
                        "message": "Dry run: would fetch community rules and reload the sensor."}
            if not fetcher.exists():
                return {"ok": False, "message": "Rule updater is not installed on this host."}
            result = run([sys.executable, str(fetcher), "--restart"], timeout=180)
            if result.returncode != 0:
                return {"ok": False, "message": (result.stderr or result.stdout)[-300:]}
            return {"ok": True, "message": "Community rules updated and the sensor was reloaded."}
        return {"ok": False, "message": "Unknown command action."}
    except (ValueError, OSError, TypeError, RuntimeError) as exc:
        return {"ok": False, "message": str(exc)[:300]}


def cycle(config, token=None):
    global ACTIVE_CONFIG
    runtime.validate_config(config)
    ACTIVE_CONFIG=dict(config)
    # Never block this agent's administrator or its own interface addresses.
    from urllib.parse import urlparse
    manager=urlparse(config['center_url']).hostname
    protected=list(config.get('protected_ips',[]))
    try:protected.extend(a[4][0] for a in socket.getaddrinfo(manager,None))
    except OSError:pass
    facts,metrics,primary=collect_facts()
    protected.extend(a.get('address') for a in facts.get('addresses',[]) if a.get('address'))
    ACTIVE_CONFIG['protected_ips']=protected
    host_id=host_id_for(config,read_machine_id())
    identity=runtime.read(STATE_DIR/'identity.json')
    credential=identity.get('credential')
    if not credential:
        bootstrap=token or config.get('token') or config.get('enrollment_token')
        if config.get('enrollment_token_file'):bootstrap=Path(config['enrollment_token_file']).read_text().strip()
        if not bootstrap:raise RuntimeError('No unique credential or enrollment invitation is configured.')
        pending=runtime.read(STATE_DIR/'enrollment.json')
        proposed=pending.get('credential') or secrets.token_urlsafe(48)
        runtime.atomic(STATE_DIR/'enrollment.json',{'host_id':host_id,'credential':proposed})
        issued=post_json(config,'/api/center/enroll',{'host_id':host_id,'credential':proposed},bootstrap)
        credential=issued['credential'];runtime.atomic(STATE_DIR/'identity.json',{'host_id':host_id,'credential':credential})
    if identity and identity.get('host_id')!=host_id:raise RuntimeError('Stored credential belongs to a different host identity.')
    sensor=sensor_status()
    desired=runtime.read(STATE_DIR/'sensor-policy.json').get('mode',config.get('sensor_mode','inline') or 'inline')
    if desired in ('passive','inline','off') and (desired!=sensor['mode'] or desired in ('passive','inline') and not sensor['active']):
        outcome=set_sensor(desired);sensor=sensor_status()
        if not outcome.get('ok'):metrics['sensor_error']=outcome.get('message','Sensor policy did not apply')
    if not (STATE_DIR/'native-leases.json').exists() and LEASE_FILE.exists():
        legacy=runtime.read(LEASE_FILE)
        leases={}
        for ip,expiry in legacy.items():
            try:address=str(ipaddress.ip_address(ip));expires=float(expiry)
            except (ValueError,TypeError):continue
            leases[address]={'backend':'iptables','expires':expires,'zones':[],'rule':'','verified':False}
        runtime.atomic(STATE_DIR/'native-leases.json',leases)
    runtime.expire(ACTIVE_CONFIG,STATE_DIR,run)
    metrics['firewall_verification']=runtime.reconcile(ACTIVE_CONFIG,STATE_DIR,run)
    cf=config.get('cloudflare') or {};cf_state=runtime.read(STATE_DIR/'cloudflare.json')
    if cf.get('enabled') and time.time()-cf_state.get('last_attempt',0)>=60:
        cf_state['last_attempt']=time.time();runtime.atomic(STATE_DIR/'cloudflare.json',cf_state)
        try:runtime.cloudflare(config,STATE_DIR)
        except (OSError,RuntimeError,ValueError):
            cf_state=runtime.read(STATE_DIR/'cloudflare.json');cf_state['error']='Cloudflare sync failed; check local config, token permissions and plan access.';runtime.atomic(STATE_DIR/'cloudflare.json',cf_state)
    cf_state=runtime.read(STATE_DIR/'cloudflare.json')
    facts['cloudflare']={'enabled':bool(cf.get('enabled')),'manage':bool(cf.get('manage')),'zone_id':cf.get('zone_id',''),'last_sync':cf_state.get('last_sync'),'error':cf_state.get('error',''),'limited':cf_state.get('limited',False),'owned_blocks':len(cf_state.get('leases',{}))}
    facts['firewall_backend']=runtime.backend(config,run)
    facts['owned_blocks']=[{'ip':ip,'backend':v.get('backend'),'expires':v.get('expires'),'verified':v.get('verified',False)} for ip,v in runtime.read(STATE_DIR/'native-leases.json').items()][:100]
    # Collection offsets and pending evidence share one atomic durable file.
    outbox=runtime.collect(config,STATE_DIR,lambda text:parse_eve_lines(text,facts['hostname']))
    metrics.update(telemetry_backlog=len(outbox['events']),backpressure=outbox.get('backpressure',False),initial_log_bytes_skipped=outbox.get('initial_bytes_skipped',0))
    alerts=outbox['events'][:100]
    response=post_json(config,'/api/center/heartbeat',{'host_id':host_id,'hostname':facts['hostname'],'ip':primary,'agent_version':AGENT_VERSION,'facts':facts,'metrics':metrics,'sensor':sensor,'events':alerts},credential)
    runtime.acknowledge(STATE_DIR,len(alerts))
    journal=runtime.read(STATE_DIR/'command-results.json');replies=[]
    for command in response.get('commands') or []:
        key=str(command.get('id'))
        previous=journal.get(key)
        if previous and previous.get('_executing'):
            outcome={'ok':False,'message':'Interrupted action; inspect host state before reissuing.'}
        elif previous:outcome=previous
        else:
            journal[key]={'_executing':True};runtime.atomic(STATE_DIR/'command-results.json',journal)
            outcome=run_command(command,facts['hostname'])
            journal[key]=outcome;runtime.atomic(STATE_DIR/'command-results.json',journal)
        replies.append({'id':command.get('id'),**outcome})
    if replies:post_json(config,'/api/center/result',{'host_id':host_id,'sensor':sensor_status(),'results':replies},credential)
    return {'host_id':host_id,'hostname':facts['hostname'],'ip':primary,'sensor':sensor,'alerts_sent':len(alerts),'commands':replies}


def main():
    parser = argparse.ArgumentParser(description="Nitro lightweight host agent")
    parser.add_argument("--config", default=str(CONFIG_PATH))
    parser.add_argument("--once", action="store_true", help="Send one heartbeat, print the result and exit.")
    args = parser.parse_args()
    if args.once:
        print(json.dumps(cycle(load_config(args.config)), indent=2, default=str))
        return
    while True:
        try:
            config = load_config(args.config)
            cycle(config)
        except (OSError, ValueError, urllib.error.URLError, RuntimeError) as exc:
            print(f"[nitro-agent] {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        interval = 15
        try:
            interval = max(5, min(300, int(load_config(args.config).get("interval", 15))))
        except (OSError, ValueError):
            pass
        time.sleep(interval)


if __name__ == "__main__":
    main()
