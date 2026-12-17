#!/usr/bin/env python3
"""Install Nitro-owned Suricata configuration.

Default is inline IPS (NFQUEUE fail-open). Use --passive for passive IDS (af-packet copy, no traffic interception).
(--queue-bypass): only inbound TCP to the selected web ports is queued,
so SSH and other services are not put inline. Nitro-owned drop rules are
in config/sensors/nitro-ips.rules. Optional community rules already present
in /etc/nitro/community.rules (or --community-rules FILE) are loaded too.
"""
import argparse, ipaddress, json, os, pwd, re, shutil, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INLINE_PORTS = "80,443,8080,8443"


def run(args, **kw):
    return subprocess.run(args, text=True, capture_output=True, timeout=60, **kw)


def parse_ports(value):
    ports = []
    for token in str(value).split(","):
        token = token.strip()
        if not token:
            continue
        if not re.fullmatch(r"[0-9]{1,5}", token) or not 1 <= int(token) <= 65535:
            raise ValueError("Invalid port: " + token)
        ports.append(int(token))
    if not ports:
        raise ValueError("At least one inline port is required.")
    return sorted(set(ports))


def rule_files(base):
    files = ["nitro.rules", "nitro-ips.rules"]
    if (base / "nitro-crs.rules").exists():files.append("nitro-crs.rules")
    if (base / "community.rules").exists():
        files.append("community.rules")
    return files


def build_config(home, iface, inline=False, files=None):
    files = files or ["nitro.rules", "nitro-ips.rules"]
    rule_block = "\n".join("  - " + name for name in files)
    if inline:
        capture = """nfq:
  mode: accept
  fail-open: yes
  repeat-mark: 1
  repeat-mask: 1
  bypass-mark: 1
  bypass-mask: 1
  route-queue: 2
  batchcount: 1
"""

    else:
        capture = """af-packet:
  - interface: INTERFACE_PLACEHOLDER
    cluster-id: 91
    cluster-type: cluster_flow
    defrag: yes
""".replace("INTERFACE_PLACEHOLDER", iface)
    return """%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "HOME_PLACEHOLDER"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
    DC_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "80,443,8080,8443,8000,8008,8888"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    VXLAN_PORTS: 4789
    TEREDO_PORTS: 3544
max-pending-packets: 4096
default-log-dir: /var/log/nitro/suricata
default-rule-path: /etc/nitro
rule-files:
RULE_FILES_PLACEHOLDER
CAPTURE_PLACEHOLDERstats:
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
  inline: auto
  reassembly:
    memcap: 128mb
exception-policy: pass-flow
flow:
  memcap: 32mb
detect:
  profile: medium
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
""".replace("HOME_PLACEHOLDER", home).replace("RULE_FILES_PLACEHOLDER", rule_block).replace("CAPTURE_PLACEHOLDER", capture)


def build_unit(iface, inline=False, queues='0'):
    if inline:
        title = "Nitro inline network IPS sensor (NFQUEUE fail-open)"
        if ':' in str(queues):
            qarg = '-q ' + ' -q '.join(str(q) for q in range(int(queues.split(':')[0]), int(queues.split(':')[1])+1))
        else:
            qarg = f'-q {queues}'
        command = f"/usr/bin/suricata -c /etc/nitro/sensor.yaml {qarg} --runmode=workers --user=suricata --group=suricata"
    else:
        title = "Nitro passive network IDS sensor"
        command = f"/usr/bin/suricata -c /etc/nitro/sensor.yaml -i {iface} --runmode=single --user=suricata --group=suricata"
    return f""" [Unit]
Description={title}
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
ExecStart={command}
Restart=on-failure
RestartSec=5
Nice=5
MemoryMax=512M
[Install]
WantedBy=multi-user.target
""".lstrip()


def inline_fw_script(ports, queues='0'):
    port_list = ",".join(str(p) for p in ports)
    # Multi-queue: use queue-balance for flow-consistent hashing across queues.
    if ':' in str(queues):
        qspec = queues
        nfq_rule = f'-j NFQUEUE --queue-balance {qspec} --queue-bypass'
    else:
        nfq_rule = f'-j NFQUEUE --queue-num {queues} --queue-bypass'
    return f"""#!/bin/sh
# Nitro inline firewall hook: queue only inbound TCP to the web ports.
# --queue-bypass is fail-open: if Suricata stops, packets pass again.
set -e
PORTS="{port_list}"
RULE4="INPUT -p tcp -m multiport --dports $PORTS {nfq_rule}"
RULE6="INPUT -p tcp -m multiport --dports $PORTS {nfq_rule}"
case "$1" in
  apply)
    if command -v iptables >/dev/null 2>&1; then
      iptables -C $RULE4 2>/dev/null || iptables -A $RULE4
    fi
    if command -v ip6tables >/dev/null 2>&1; then
      ip6tables -C $RULE6 2>/dev/null || ip6tables -A $RULE6
    fi
    ;;
  remove)
    if command -v iptables >/dev/null 2>&1; then
      while iptables -C $RULE4 2>/dev/null; do iptables -D $RULE4; done
    fi
    if command -v ip6tables >/dev/null 2>&1; then
      while ip6tables -C $RULE6 2>/dev/null; do ip6tables -D $RULE6; done
    fi
    ;;
  status)
    iptables -C $RULE4 2>/dev/null && echo "ipv4 inline queue active"
    ip6tables -C $RULE6 2>/dev/null && echo "ipv6 inline queue active"
    ;;
  *) echo "usage: $0 apply|remove|status" >&2; exit 2 ;;
esac
"""


INLINE_FW_UNIT = """[Unit]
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--replace-vendor', action='store_true')
    parser.add_argument('--passive', action='store_true', help='Run Suricata as passive IDS (af-packet copy, no traffic interception). Default is inline IPS.')
    parser.add_argument('--inline-ports', default=DEFAULT_INLINE_PORTS)
    parser.add_argument('--queues', default='0', help='NFQUEUE queue spec: "0" single or "0:3" multi-queue range')
    parser.add_argument('--community-rules', default='', help='Optional community Suricata rules file to install as /etc/nitro/community.rules')
    args = parser.parse_args()
    ports = parse_ports(args.inline_ports)
    if os.geteuid() != 0 or not shutil.which('suricata'):
        raise RuntimeError('Install Suricata and run this installer as root.')
    if not args.passive and not (shutil.which('iptables') or shutil.which('nft')):
        raise RuntimeError('Inline mode needs iptables (NFQUEUE).')
    active = run(['systemctl', 'is-active', 'suricata']).returncode == 0
    if active and not args.replace_vendor:
        raise RuntimeError('Existing vendor sensor is active; reuse its EVE log or explicitly select --replace-vendor.')
    route = json.loads(run(['ip', '-j', 'route', 'show', 'default']).stdout)
    if not route:
        raise RuntimeError('Cannot determine capture interface')
    iface = route[0]['dev']
    if not re.fullmatch(r'[A-Za-z0-9_.:-]+', iface):
        raise RuntimeError('Invalid interface')
    addresses = json.loads(run(['ip', '-j', 'address', 'show', 'dev', iface]).stdout)
    ips = [str(ipaddress.ip_address(a['local'])) for item in addresses for a in item.get('addr_info', []) if a.get('scope') == 'global']
    if not ips:
        raise RuntimeError('No protected interface addresses')
    try:
        user = pwd.getpwnam('suricata')
    except KeyError:
        subprocess.run(['useradd', '--system', '--no-create-home', '--shell', '/usr/sbin/nologin', 'suricata'], check=True)
        user = pwd.getpwnam('suricata')
    base = Path('/etc/nitro')
    base.mkdir(exist_ok=True)
    logs = Path('/var/log/nitro/suricata')
    logs.mkdir(parents=True, exist_ok=True)
    os.chown(logs, user.pw_uid, user.pw_gid)
    logs.chmod(0o750)
    backup = Path('/root/nitro-sensor-backup-' + str(int(time.time())))
    backup.mkdir(mode=0o700)
    fw_script = Path('/usr/local/sbin/nitro-inline-fw')
    fw_unit = Path('/etc/systemd/system/nitro-inline-fw.service')
    paths = [base / 'sensor.yaml', base / 'nitro.rules', base / 'nitro-ips.rules',
             base / 'community.rules', Path('/etc/systemd/system/nitro-sensor.service'),
             fw_script, fw_unit]
    for path in paths:
        if path.exists():
            shutil.copy2(path, backup / path.name)
    shutil.copyfile(ROOT / 'config/sensors/nitro.rules', base / 'nitro.rules')
    shutil.copyfile(ROOT / 'config/sensors/nitro-ips.rules', base / 'nitro-ips.rules')
    shutil.copyfile(ROOT / 'config/sensors/nitro-crs.rules', base / 'nitro-crs.rules')
    if args.community_rules:
        shutil.copyfile(args.community_rules, base / 'community.rules')
    eve = logs / 'eve.json'
    eve.touch(exist_ok=True)
    os.chown(eve, user.pw_uid, user.pw_gid)
    eve.chmod(0o640)
    home = '[' + ','.join(ips) + ']'
    files = rule_files(base)
    (base / 'sensor.yaml').write_text(build_config(home, iface, not args.passive, files))
    fw_script.write_text(inline_fw_script(ports, args.queues))
    fw_script.chmod(0o755)
    fw_unit.write_text(INLINE_FW_UNIT)
    test = run(['suricata', '-T', '-c', str(base / 'sensor.yaml')])
    if test.returncode:
        for path in paths:
            saved = backup / path.name
            if saved.exists():
                shutil.copy2(saved, path)
            else:
                path.unlink(missing_ok=True)
        raise RuntimeError('Suricata validation failed: ' + test.stdout[-3000:] + test.stderr[-3000:])
    Path('/etc/systemd/system/nitro-sensor.service').write_text(build_unit(iface, not args.passive, args.queues))
    Path('/etc/logrotate.d/nitro-sensor').write_text('/var/log/nitro/suricata/*.json {\n daily\n maxsize 50M\n rotate 7\n compress\n delaycompress\n missingok\n notifempty\n copytruncate\n}\n')
    if args.replace_vendor:
        subprocess.run(['systemctl', 'disable', '--now', 'suricata'], check=True)
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    subprocess.run(['systemctl', 'enable', 'nitro-sensor'], check=True)
    if not args.passive:
        subprocess.run(['systemctl', 'enable', 'nitro-inline-fw'], check=True)
        subprocess.run(['systemctl', 'restart', 'nitro-sensor'], check=True)
        subprocess.run(['systemctl', 'restart', 'nitro-inline-fw'], check=True)
        mode = 'inline IPS on NFQUEUE (fail-open) for inbound tcp ports ' + ','.join(str(p) for p in ports)
    else:
        if fw_script.exists():
            run([str(fw_script), 'remove'])
        if fw_unit.exists():
            subprocess.run(['systemctl', 'disable', '--now', 'nitro-inline-fw'], check=False)
        subprocess.run(['systemctl', 'restart', 'nitro-sensor'], check=True)
        mode = 'passive IDS, no inline traffic interception'
    print(json.dumps({'interface': iface, 'home': ips, 'validated': True, 'mode': mode,
                      'rule_files': files, 'inline_ports': ports if not args.passive else [],
                      'backup': str(backup)}))


if __name__ == '__main__':
    main()
