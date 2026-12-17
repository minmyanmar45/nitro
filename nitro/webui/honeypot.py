"""Honeypot deception helpers.

The decoy endpoint (/admin-trap) uses these helpers to:
- spot nmap-style scans and spoofed client IPs
- answer with fake ports, services and host details so an attacker
  wastes time on data that is not real.
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional, Tuple


SCAN_TOKENS = (
    "nmap", "masscan", "zmap", "zgrab", "sqlmap", "nikto", "gobuster",
    "nuclei", "dirbuster", "hydra", "metasploit", "acunetix", "nessus",
    "wpscan", "wpscanner", "wphunter", "ffuf", "feroxbuster", "whatweb",
    "burpsuite", "burp", "owasp", "zap", "arachni", "skipfish", "w3af",
    "openvas", "nessus",
)

IP_HEADERS = (
    "X-Forwarded-For", "X-Real-IP", "X-Client-IP", "CF-Connecting-IP",
    "True-Client-IP", "X-Originating-IP",
)

FAKE_HOSTNAME = "prod-db-01"
FAKE_OS = "Ubuntu 22.04.4 LTS"
FAKE_KERNEL = "5.15.0-105-generic"
FAKE_SERVER = "nginx/1.18.0 (Ubuntu)"
FAKE_POWERED_BY = "PHP/7.4.3"

FAKE_PORTS: List[Dict[str, Any]] = [
    {"port": 22, "proto": "tcp", "service": "ssh", "state": "open",
     "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"},
    {"port": 80, "proto": "tcp", "service": "http", "state": "open",
     "banner": "nginx/1.18.0"},
    {"port": 443, "proto": "tcp", "service": "https", "state": "open",
     "banner": "nginx/1.18.0"},
    {"port": 3306, "proto": "tcp", "service": "mysql", "state": "open",
     "banner": "5.7.42-0ubuntu0.18.04.1"},
    {"port": 5432, "proto": "tcp", "service": "postgresql", "state": "open",
     "banner": "PostgreSQL 14.10"},
    {"port": 6379, "proto": "tcp", "service": "redis", "state": "open",
     "banner": "Redis 6.0.16"},
    {"port": 8080, "proto": "tcp", "service": "http-proxy", "state": "open",
     "banner": "Apache Tomcat/9.0.83"},
    {"port": 9200, "proto": "tcp", "service": "elasticsearch", "state": "open",
     "banner": "Elasticsearch 7.17.15"},
    {"port": 27017, "proto": "tcp", "service": "mongodb", "state": "open",
     "banner": "MongoDB 6.0.13"},
]

FAKE_SERVICES = [
    "sshd.service", "nginx.service", "mysql.service", "redis-server.service",
    "postgresql.service", "mongod.service", "tomcat9.service",
]

FAKE_INFO: Dict[str, Any] = {
    "hostname": FAKE_HOSTNAME,
    "os": FAKE_OS,
    "kernel": FAKE_KERNEL,
    "server": FAKE_SERVER,
    "uptime": "42 days, 7 hours",
    "load": "0.12 0.08 0.05",
    "users": ["root", "admin", "deploy", "postgres"],
    "databases": ["production", "customers", "logs", "analytics"],
    "cms": "WordPress 6.4.3",
    "plugins": ["woocommerce", "elementor", "contact-form-7", "yoast-seo"],
    "themes": ["twentytwentyfour", "astra"],
}


def is_scan(user_agent: str = "", path: str = "",
            headers: Optional[Dict[str, str]] = None) -> bool:
    parts = [user_agent or "", path or ""]
    if headers:
        parts.extend(str(value) for value in headers.values())
    text = " ".join(parts).lower()
    return any(token in text for token in SCAN_TOKENS)


def claimed_ip(headers: Any, client_ip: str) -> Tuple[Optional[str], bool]:
    """Return (claimed_ip, is_spoofed) from proxy headers."""
    claimed: Optional[str] = None
    if isinstance(headers, dict):
        lowered = {str(k).lower(): v for k, v in headers.items()}
        for name in IP_HEADERS:
            value = lowered.get(name.lower())
            if value:
                # X-Forwarded-For may be a list; take the first.
                first = str(value).split(",")[0].strip()
                if first:
                    claimed = first
                    break
    if claimed is None:
        return None, False
    try:
        addr = ipaddress.ip_address(claimed)
        client = ipaddress.ip_address(client_ip)
    except ValueError:
        return claimed, True
    return claimed, claimed != client_ip


def fake_ports() -> List[Dict[str, Any]]:
    return [dict(row) for row in FAKE_PORTS]


def fake_services() -> List[str]:
    return list(FAKE_SERVICES)


def fake_info() -> Dict[str, Any]:
    return dict(FAKE_INFO)


def deception_headers() -> Dict[str, str]:
    return {
        "Server": FAKE_SERVER,
        "X-Powered-By": FAKE_POWERED_BY,
        "X-Frame-Options": "SAMEORIGIN",
    }


def classify_hit(user_agent: str, path: str, headers: Any, client_ip: str) -> Dict[str, Any]:
    scan = is_scan(user_agent, path, headers if isinstance(headers, dict) else None)
    claimed, spoofed = claimed_ip(headers if isinstance(headers, dict) else {}, client_ip)
    return {
        "scan": scan,
        "spoofed": spoofed,
        "claimed_ip": claimed,
    }


def deception_body(client_ip: str = "", scan: bool = False, spoofed: bool = False,
                   claimed_ip: Optional[str] = None) -> bytes:
    info = fake_info()
    ports_html = "".join(
        f"<tr><td>{p['port']}/{p['proto']}</td><td>open</td>"
        f"<td>{p['service']}</td><td>{p['banner']}</td></tr>"
        for p in fake_ports()
    )
    services_html = "".join(f"<li>{s}</li>" for s in fake_services())
    flags = []
    if scan:
        flags.append("scan-detected")
    if spoofed:
        flags.append(f"spoofed-ip:{claimed_ip}")
    flag_text = " ".join(flags)
    body = (
        "<!DOCTYPE html><html><head><title>Admin Console</title>"
        "<style>table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px}</style>"
        "</head><body>"
        "<h1>Admin Console</h1>"
        "<p>Login required.</p>"
        "<!-- nitro honeypot decoy -->"
        f"<div id='system-status' data-flags='{flag_text}'>"
        f"<h2>System Status</h2>"
        f"<p>Host: {info['hostname']} | {info['os']} | {info['kernel']}</p>"
        f"<p>Uptime: {info['uptime']} | Load: {info['load']}</p>"
        "<h3>Open ports</h3>"
        "<table><tr><th>Port</th><th>State</th><th>Service</th><th>Banner</th></tr>"
        f"{ports_html}</table>"
        "<h3>Running services</h3><ul>" + services_html + "</ul>"
        f"<h3>Users</h3><p>{', '.join(info['users'])}</p>"
        f"<h3>Databases</h3><p>{', '.join(info['databases'])}</p>"
        f"<h3>CMS</h3><p>{info.get('cms', '')}</p>"
        f"<h3>Plugins</h3><p>{', '.join(info.get('plugins', []))}</p>"
        f"<h3>Themes</h3><p>{', '.join(info.get('themes', []))}</p>"
        "</div></body></html>"
    )
    return body.encode("utf-8")
