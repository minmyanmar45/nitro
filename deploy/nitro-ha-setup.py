#!/usr/bin/env python3
"""Nitro enterprise HA helper: generate keepalived + conntrackd config for active/passive IPS pair.

Usage (primary node):
    python3 deploy/nitro-ha-setup.py --vip 10.0.0.100 --interface eth0 --peer 10.0.0.2

Usage (standby node):
    python3 deploy/nitro-ha-setup.py --vip 10.0.0.100 --interface eth0 --peer 10.0.0.1 --standby

Generates:
  - /etc/keepalived/keepalived.conf  (VRRP with health check on nitro-sensor)
  - /etc/conntrackd/conntrackd.conf    (state sync over dedicated link)
  - /usr/local/sbin/nitro-ha-notify.sh (promotion/demotion hooks)
"""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

KEEPALIVED_CONF = "/etc/keepalived/keepalived.conf"
CONNTRACKD_CONF = "/etc/conntrackd/conntrackd.conf"
NOTIFY_SCRIPT = "/usr/local/sbin/nitro-ha-notify.sh"


def build_keepalived(vip, iface, peer, standby, vrid=51, priority=100):
    state = "BACKUP" if standby else "MASTER"
    prio = 90 if standby else priority
    preempt = "nopreempt" if standby else ""
    return f"""# Nitro HA: VRRP for inline IPS pair
global_defs {{
    router_id nitro_{state.lower()}
    enable_script_security
    script_user root
}}

vrrp_script chk_nitro {{
    script "/usr/bin/systemctl is-active --quiet nitro-sensor"
    interval 2
    weight 20
    fall 3
    rise 2
}}

vrrp_instance VI_NITRO {{
    state {state}
    interface {iface}
    virtual_router_id {vrid}
    priority {prio}
    advert_int 1
    authentication {{
        auth_type PASS
        auth_pass nitroha1
    }}
    virtual_ipaddress {{
        {vip}
    }}
    track_script {{
        chk_nitro
    }}
    {preempt}
    notify_master "{NOTIFY_SCRIPT} master"
    notify_backup "{NOTIFY_SCRIPT} backup"
    notify_fault "{NOTIFY_SCRIPT} fault"
}}
"""


def build_conntrackd(iface, peer, standby, ip=""):
    role = "backup" if standby else "primary"
    return f"""# Nitro HA: conntrack state sync
General {{
    Nice -20
    HashSize 32768
    HashLimit 131072
    LogFile on
    Syslog on
    LockFile /var/lock/conntrack.lock
    UNIX {{
        Path /var/run/conntrackd.ctl
        Backlog 20
    }}
    NetlinkBufferSize 2097152
    NetlinkBufferSizeMaxGrowth 8388608
    Filter From Userspace {{
        Protocol Accept {{
            TCP
            SCTP
            DCCP
        }}
        Address Ignore {{
            IPv4_address 127.0.0.1
        }}
    }}
}}

Sync {{
    Mode FTFW {{
        DisableExternalCache Off
        CommitTimeout 180
        PurgeTimeout 5
    }}
    Multicast {{
        IPv4_address 225.0.0.50
        Group 3780
        IPv4_interface {ip or iface}
        Interface {iface}
        SndSocketBuffer 1249280
        RcvSocketBuffer 1249280
        Checksum on
    }}
}}
"""


def build_notify():
    return f"""#!/bin/sh
# Nitro HA promotion/demotion hook
case "$1" in
  master)
    systemctl start nitro-sensor
    systemctl start nitro-inline-fw
    logger -t nitro-ha "Promoted to MASTER - starting sensor"
    ;;
  backup)
    systemctl stop nitro-inline-fw
    systemctl stop nitro-sensor
    logger -t nitro-ha "Demoted to BACKUP - stopping sensor"
    ;;
  fault)
    systemctl stop nitro-inline-fw
    systemctl stop nitro-sensor
    logger -t nitro-ha "FAULT state - stopping sensor"
    ;;
esac
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vip", required=True)
    ap.add_argument("--interface", required=True)
    ap.add_argument("--peer", required=True)
    ap.add_argument("--standby", action="store_true")
    ap.add_argument("--vrid", type=int, default=51)
    ap.add_argument("--ip", default="", help="IPv4 address of the sync interface")
    ap.add_argument("--dry-run", action="store_true", help="Print config without writing files")
    args = ap.parse_args()

    kp = build_keepalived(args.vip, args.interface, args.peer, args.standby, args.vrid)
    cd = build_conntrackd(args.interface, args.peer, args.standby, args.ip)
    ns = build_notify()

    if args.dry_run:
        print("=== keepalived.conf ===")
        print(kp)
        print("=== conntrackd.conf ===")
        print(cd)
        print("=== nitro-ha-notify.sh ===")
        print(ns)
        print(f"Role: {'BACKUP' if args.standby else 'MASTER'}")
        print(f"VIP: {args.vip} on {args.interface}")
        print(f"Peer: {args.peer}")
        return

    if os.geteuid() != 0:
        print("Run as root.", file=sys.stderr)
        sys.exit(1)

    # Install packages
    for pkg in ("keepalived", "conntrackd"):
        if shutil.which(pkg) is None and shutil.which("apt-get"):
            subprocess.run(["apt-get", "install", "-y", pkg], check=False)

    Path("/etc/keepalived").mkdir(parents=True, exist_ok=True)
    Path("/etc/conntrackd").mkdir(parents=True, exist_ok=True)

    Path(KEEPALIVED_CONF).write_text(kp)
    Path(CONNTRACKD_CONF).write_text(cd)
    Path(NOTIFY_SCRIPT).write_text(ns)
    Path(NOTIFY_SCRIPT).chmod(0o755)

    subprocess.run(["systemctl", "enable", "keepalived"], check=False)
    subprocess.run(["systemctl", "enable", "conntrackd"], check=False)
    subprocess.run(["systemctl", "restart", "keepalived"], check=False)
    subprocess.run(["systemctl", "restart", "conntrackd"], check=False)

    print(f"HA config written. Role: {'BACKUP' if args.standby else 'MASTER'}")
    print(f"VIP: {args.vip} on {args.interface}")
    print(f"Peer: {args.peer}")


if __name__ == "__main__":
    main()
