"""GeoIP, VirusTotal, blacklist feeds and country block data."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .store import Store

USER_AGENT = "Nitro/0.2 (+defensive security console)"
CACHE_SECONDS = 24 * 3600
TIMEOUT = 8

FEEDS: List[Dict[str, str]] = [
    {"name": "firehol_level1",
     "url": "https://iplists.firehol.org/files/firehol_level1.netset",
     "note": "FireHOL level 1: hostile networks"},
    {"name": "spamhaus_drop",
     "url": "https://www.spamhaus.org/drop/drop.txt",
     "note": "Spamhaus DROP list"},
    {"name": "binarydefense",
     "url": "https://www.binarydefense.com/banlist.txt",
     "note": "Binary Defense ban list"},
    {"name": "emerging_threats",
     "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
     "note": "Emerging Threats compromised hosts"},
]

COUNTRY_ZONES = [
    "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/{cc_lower}/ipv4-aggregated.txt",
    "https://raw.githubusercontent.com/ipverse/geo-ip-blocks/master/country/{cc_lower}/{cc_lower}-ipv4.txt",
    "https://www.ipdeny.com/ipblocks/data/countries/{cc_lower}.zone",
]


def _get(url: str, timeout: int = TIMEOUT, headers: Optional[Dict[str, str]] = None) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def _post_json(url: str, payload: Any, timeout: int = TIMEOUT) -> Any:
    body = json.dumps(payload).encode()
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def is_private(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast


def lookup(store: Store, ip: str) -> Dict[str, Any]:
    """Country and network owner for one IP. Cache first, then ip-api.com."""
    if is_private(ip):
        return {"ip": ip, "country": "Local network", "cc": "LAN", "city": "",
                "isp": "private range", "source": "local"}
    cached = store.geo_get(ip)
    if cached and time.time() - (cached.get("updated") or 0) < CACHE_SECONDS:
        return {**cached, "source": "cache"}
    url = f"http://ip-api.com/json/{urllib.parse.quote(ip)}?fields=status,country,countryCode,city,isp"
    try:
        data = json.loads(_get(url, timeout=5).decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return {"ip": ip, "country": "Unknown", "cc": "??", "city": "", "isp": "",
                "source": "offline"}
    if data.get("status") != "success":
        return {"ip": ip, "country": "Unknown", "cc": "??", "city": "", "isp": "",
                "source": "not-found"}
    store.geo_put(ip, data.get("country", "Unknown"), data.get("countryCode", "??"),
                  data.get("city", ""), data.get("isp", ""))
    store.commit()
    return {"ip": ip, "country": data.get("country", "Unknown"),
            "cc": data.get("countryCode", "??"), "city": data.get("city", ""),
            "isp": data.get("isp", ""), "source": "ip-api"}


def enrich(store: Store, limit: int = 100) -> Dict[str, Any]:
    """Fill country data for events that have none yet."""
    done = 0
    offline = 0
    for ip in store.geo_missing(limit):
        result = lookup(store, ip)
        count = store.write(
            "UPDATE events SET country=?, cc=?, city=?, isp=? WHERE ip=?",
            (result["country"], result["cc"], result["city"], result["isp"], ip)).rowcount
        # Commit each row: the next ip may need a slow network lookup, and a
        # console login must not wait behind an open write transaction.
        store.commit()
        done += 1
        if result["source"] in ("offline", "not-found"):
            offline += 1
        if count == 0 and result["source"] != "cache":
            break
    store.commit()
    return {"enriched": done, "offline": offline}


# ---- VirusTotal -------------------------------------------------------

def vt_key(store: Store) -> str:
    return os.environ.get("VIRUSTOTAL_API_KEY") or store.setting("vt_api_key", "") or ""


def virustotal(store: Store, value: str, kind: str = "ip") -> Dict[str, Any]:
    key = vt_key(store)
    if not key:
        return {"available": False, "error": "No VirusTotal API key. Add one in Settings."}
    path = {"ip": "ip_addresses", "domain": "domains", "file": "files"}.get(kind, "ip_addresses")
    url = f"https://www.virustotal.com/api/v3/{path}/{urllib.parse.quote(value)}"
    try:
        data = json.loads(_get(url, timeout=12, headers={"x-apikey": key}).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        message = {401: "API key rejected.", 404: "VirusTotal has no record of this value.",
                   429: "VirusTotal rate limit reached. Try again later."}.get(
                       exc.code, f"VirusTotal error {exc.code}.")
        return {"available": False, "error": message}
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return {"available": False, "error": f"VirusTotal unreachable ({type(exc).__name__})."}
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {
        "available": True,
        "value": value,
        "kind": kind,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "reputation": attrs.get("reputation"),
        "owner": attrs.get("as_owner") or attrs.get("registrar") or "",
        "country": attrs.get("country", ""),
        "tags": attrs.get("tags", [])[:10],
        "link": f"https://www.virustotal.com/gui/{'ip-address' if kind == 'ip' else kind}/{value}",
        "checked": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


# ---- blacklist feeds --------------------------------------------------

def sync_feeds(store: Store, names: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    results = []
    for feed in FEEDS:
        if names and feed["name"] not in names: continue
        try:
            body = _get(feed["url"], timeout=25).decode("utf-8", "replace")
            ranges = set()
            for line in body.splitlines():
                line = line.split("#", 1)[0].split(";", 1)[0].strip()
                if not line: continue
                try: net = ipaddress.ip_network(line.split()[0], strict=False)
                except ValueError: continue
                if net.version != 4: continue
                if net.prefixlen == 0: raise ValueError("Refusing an entire-internet /0 feed entry.")
                ranges.add((feed["name"], int(net.network_address), int(net.broadcast_address), str(net)))
            if not ranges: raise ValueError("No valid IPv4 ranges; retaining previous feed.")
            # Parse completely before replacing the previous snapshot atomically.
            with store.db:
                store.db.execute("DELETE FROM feed_ips WHERE feed=?", (feed["name"],))
                store.db.executemany("INSERT OR IGNORE INTO feed_ips(feed,start,end,ip) VALUES(?,?,?,?)", ranges)
            store.save_feed(feed["name"], feed["url"], len(ranges))
            results.append({"name": feed["name"], "count": len(ranges), "error": ""})
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            count = store.db.execute("SELECT COUNT(*) FROM feed_ips WHERE feed=?",(feed["name"],)).fetchone()[0]
            store.save_feed(feed["name"], feed["url"], count, f"{type(exc).__name__}: {exc}")
            results.append({"name": feed["name"], "count": count, "error": str(exc)[:160]})
    return results


def feed_hit(store: Store, ip: str) -> Optional[str]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 4:
        return None
    return store.feed_match(int(addr))


def check_blacklists(store: Store, limit: int = 5000) -> Dict[str, Any]:
    """Mark recent events whose IP is on a feed. Optionally ban them."""
    rows = store.db.execute(
        "SELECT DISTINCT ip FROM events WHERE epoch>=? LIMIT ?",
        (time.time() - 7 * 86400, limit)).fetchall()
    hits: List[Tuple[str, str]] = []
    for row in rows:
        feed = feed_hit(store, row["ip"])
        if feed:
            hits.append((row["ip"], feed))
    if hits:
        auto = store.get_bool("auto_block", False)
        for ip, feed in hits:
            store.db.execute(
                "UPDATE events SET attack_code='BLACKLIST-HIT', attack=?, severity='critical' "
                "WHERE ip=? AND attack_code!='BLACKLIST-HIT'",
                (f"Listed on {feed}", ip))
            if auto:
                store.add_ban(ip, f"blacklist feed {feed}", "feed", 1440)
        store.commit()
    return {"checked": len(rows), "hits": [{"ip": ip, "feed": feed} for ip, feed in hits]}


# ---- country block data ----------------------------------------------

def country_networks(cc: str, limit: int = 20000) -> List[str]:
    """IPv4 ranges for a country code from ipdeny.com, with fallback sources."""
    cc = re.sub(r"[^A-Za-z]", "", cc).upper()
    if len(cc) != 2:
        return []
    cc_lower = cc.lower()
    for template in COUNTRY_ZONES:
        url = template.format(cc=cc, cc_lower=cc_lower)
        try:
            body = _get(url, timeout=10).decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, OSError, Exception):
            continue
        nets = []
        for line in body.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            token = line.split()[0]
            try:
                net = ipaddress.ip_network(token, strict=False)
            except ValueError:
                continue
            if net.version != 4:
                continue
            nets.append(str(net))
            if len(nets) >= limit:
                break
        if nets:
            return nets
    return []
