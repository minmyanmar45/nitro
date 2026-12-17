"""Canonical allowlist entries shared by NitroBan, NitroWAF and host firewalls.

One entry is an exact IPv4/IPv6 address, a CIDR block, or an inclusive
start-end range. Ranges are stored as the smallest set of CIDR blocks.
"""
import ipaddress
import json
import re

MAX_IPS = 128

_V4_MULTICAST = ipaddress.ip_network("224.0.0.0/4")
_V6_MULTICAST = ipaddress.ip_network("ff00::/8")


def _network(token, strict=False):
    try:
        net = ipaddress.ip_network(token, strict=strict)
    except ValueError:
        raise ValueError("Invalid IP address or range: " + str(token)[:80]) from None
    if net.version == 6 and net.prefixlen >= 96 and net.network_address.ipv4_mapped:
        mapped = net.network_address.ipv4_mapped
        net = ipaddress.ip_network(
            f"{mapped}/{net.prefixlen - 96}", strict=False)
    if net.prefixlen == 0:
        raise ValueError("An allowlist entry cannot cover the entire internet (/0).")
    if net.network_address.is_unspecified:
        raise ValueError("Unspecified addresses cannot be in the allowlist.")
    multicast = _V4_MULTICAST if net.version == 4 else _V6_MULTICAST
    if net.overlaps(multicast):
        raise ValueError("Multicast addresses cannot be in the allowlist.")
    if net.version == 4 and net.network_address == ipaddress.IPv4Address("255.255.255.255"):
        raise ValueError("The broadcast address cannot be in the allowlist.")
    return net


def _canonical(net):
    if net.prefixlen == net.max_prefixlen:
        return str(net.network_address)
    return str(net)


def _token_entries(token):
    text = str(token).strip()
    if not text:
        return []
    if "-" in text:
        left, right = text.split("-", 1)
        try:
            first = ipaddress.ip_address(left.strip())
            last = ipaddress.ip_address(right.strip())
        except ValueError:
            raise ValueError("Invalid address range: " + text[:80]) from None
        if first.version == 6 and first.ipv4_mapped:
            first = first.ipv4_mapped
        if last.version == 6 and last.ipv4_mapped:
            last = last.ipv4_mapped
        if first.version != last.version:
            raise ValueError("An address range must use one address family.")
        if int(first) > int(last):
            raise ValueError("The start of an address range must not be after its end.")
        if first == last:
            return [_canonical(_network(str(first) + "/" + str(first.max_prefixlen)))]
        networks = list(ipaddress.summarize_address_range(first, last))
        if len(networks) > MAX_IPS:
            raise ValueError("This range is too large. Use a smaller range or feed allowlist.")
        return [_canonical(_network(str(net))) for net in networks]
    return [_canonical(_network(text))]


def parse(raw):
    if isinstance(raw, list):
        raw = "\n".join(str(value) for value in raw)
    if raw is None:
        raw = ""
    if not isinstance(raw, str) or len(raw) > 16384:
        raise ValueError("Enter up to 128 IP addresses, CIDR blocks or ranges.")
    out = set()
    for token in re.split(r"[\s,;]+", raw.strip()):
        if not token:
            continue
        for entry in _token_entries(token):
            out.add(entry)
            if len(out) > MAX_IPS:
                raise ValueError("At most 128 allowlist entries are supported.")
    return sorted(out, key=lambda value: (
        ipaddress.ip_network(value, strict=False).version,
        int(ipaddress.ip_network(value, strict=False).network_address),
        ipaddress.ip_network(value, strict=False).prefixlen))


def _legacy_entries(store):
    raw = str(store.setting("agent_allowlist", "") or "")
    out = []
    for token in re.split(r"[\s,;]+", raw.strip()):
        if not token:
            continue
        try:
            out.extend(_token_entries(token))
        except ValueError:
            continue
    return out


def values(store):
    entries = parse(json.loads(store.setting("trusted_ips", "[]") or "[]"))
    legacy = _legacy_entries(store)
    if legacy:
        entries = parse(sorted(set(entries) | set(legacy)))
    return entries


def networks(entries):
    result = []
    for entry in entries or []:
        try:
            result.append(ipaddress.ip_network(str(entry), strict=False))
        except ValueError:
            continue
    return result


def contains(store, ip):
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except (ValueError, TypeError):
        return False
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    for net in networks(values(store)):
        if address.version == net.version and address in net:
            return True
    return False
