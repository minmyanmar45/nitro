"""Find this host LAN IPv4 address and its network.

Used by both installers. The console bind stays 0.0.0.0.
The ufw rule opens port 8787 only to the network of this address.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
from typing import Any, Dict, List, Optional


def _run(argv: List[str], timeout: int = 10) -> str:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return ""
    return (proc.stdout or "") + (proc.stderr or "")


def _valid_ipv4(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.version == 4 and not ip.is_loopback and not ip.is_unspecified


def network_for(ip: str, prefix: int = 24) -> str:
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return str(net)


def detect_from_ip_output(text: str) -> Dict[str, Any]:
    candidates: List[str] = []
    for match in re.findall(r"inet (\d{1,3}(?:\.\d{1,3}){3})/(\d+)", text or ""):
        addr, prefix = match
        if _valid_ipv4(addr):
            candidates.append(addr)
    # Prefer a private LAN address. Skip a virtual bridge first if needed.
    private = [a for a in candidates if ipaddress.ip_address(a).is_private]
    pick = private[0] if private else (candidates[0] if candidates else "")
    if not pick:
        return {"ip": "", "network": "", "source": "none"}
    prefix = 24
    for match in re.findall(r"inet (\d{1,3}(?:\.\d{1,3}){3})/(\d+)", text or ""):
        if match[0] == pick:
            try:
                prefix = int(match[1])
            except ValueError:
                prefix = 24
            break
    # A very wide network is not safe for the console. Use /24 max.
    if prefix < 24:
        prefix = 24
    return {"ip": pick, "network": network_for(pick, prefix), "source": "ip"}


def detect_host_ip() -> str:
    env = os.environ.get("NITRO_HOST_IP", "").strip()
    if _valid_ipv4(env):
        return env
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2)
        sock.connect(("8.8.8.8", 80))
        addr = sock.getsockname()[0]
        sock.close()
        if _valid_ipv4(addr):
            return addr
    except OSError:
        pass
    out = _run(["ip", "-4", "addr", "show", "scope", "global"]) or _run(["hostname", "-I"])
    found = detect_from_ip_output(out)
    return found.get("ip", "") or ""


def detect_lan() -> Dict[str, Any]:
    """Return {'ip', 'network', 'networks', 'source'}.

    'networks' lists the /24 of every private IPv4 address on this host
    (deduped, sorted). A VM with NAT + host-only gets both networks, so
    either path can reach the console. Env override keeps one network.
    Never raises.
    """
    env_net = os.environ.get("NITRO_LAN_SOURCE", "").strip()
    env_ip = os.environ.get("NITRO_HOST_IP", "").strip()
    if env_net:
        try:
            net = ipaddress.ip_network(env_net, strict=False)
            if net.version == 4:
                return {"ip": env_ip if _valid_ipv4(env_ip) else "", "network": str(net),
                        "networks": [str(net)], "source": "env"}
        except ValueError:
            pass
    nets = detect_lan_networks()
    if not nets:
        return {"ip": "", "network": "", "networks": [], "source": "none"}
    ip = env_ip if _valid_ipv4(env_ip) else detect_host_ip()
    source = "env" if env_ip else ("socket" if _socket_ip() == ip and ip else "ip")
    primary = network_for(ip, 24) if ip else nets[0]
    if primary not in nets:
        nets = [primary] + nets
    return {"ip": ip, "network": primary, "networks": nets, "source": source}


def detect_lan_networks() -> List[str]:
    """/24 network of every private global IPv4 address on this host."""
    out = _run(["ip", "-4", "addr", "show", "scope", "global"]) or _run(["hostname", "-I"])
    found = set()
    for addr in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", out or ""):
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        if ip.version == 4 and ip.is_private and not ip.is_loopback and not ip.is_link_local:
            found.add(network_for(addr, 24))
    sock_ip = _socket_ip()
    if sock_ip:
        try:
            ip = ipaddress.ip_address(sock_ip)
            if ip.is_private and not ip.is_loopback:
                found.add(network_for(sock_ip, 24))
        except ValueError:
            pass
    return sorted(found)


def _socket_ip() -> str:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2)
        sock.connect(("8.8.8.8", 80))
        addr = sock.getsockname()[0]
        sock.close()
        return addr if _valid_ipv4(addr) else ""
    except OSError:
        return ""
