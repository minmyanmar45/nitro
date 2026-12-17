"""Coverage map for the bWAPP (Buggy Web Application) vulnerabilities.

Each module names the log rule that sees the attack, the ModSecurity rule
that blocks it at the web server, and the fix that the app must make.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple


@dataclass(frozen=True)
class Module:
    key: str
    name: str
    detection: Tuple[str, ...]
    waf: Tuple[int, ...]
    control: str


BWAPP_MODULES: List[Module] = [
    Module(
        "a1_injection", "A1 - Injection",
        ("WEB-SQLI-001", "WEB-NOSQLI-001", "WEB-CMDI-001", "WEB-XXE-001",
         "WEB-LFI-001"), (900401,),
        "Use parameterized queries and safe parsers; never build queries from user input.",
    ),
    Module(
        "a2_broken_auth", "A2 - Broken Authentication and Session Management",
        ("WEB-BRUTE-001", "API-JWT-NONE-001", "WEB-WEAK-SESSION-001"), (900402,),
        "Use strong passwords, MFA, signed JWTs, and random session IDs.",
    ),
    Module(
        "a3_xss", "A3 - Cross-Site Scripting (XSS)",
        ("WEB-XSS-001",), (900403,),
        "Encode output for the HTML context and send a strict CSP.",
    ),
    Module(
        "a4_idor", "A4 - Insecure Direct Object References",
        ("WEB-AUTHZ-001",), (900404,),
        "Check object ownership on the server for every request.",
    ),
    Module(
        "a5_misconfig", "A5 - Security Misconfiguration",
        ("WEB-SCANNER-001", "WEB-SENSITIVE-PATH-001"), (900405,),
        "Disable default accounts, debug interfaces, and verbose errors.",
    ),
    Module(
        "a6_sensitive_data", "A6 - Sensitive Data Exposure",
        ("WEB-SENSITIVE-PATH-001", "API-KEY-IN-URL-001"), (900406,),
        "Do not leak credentials, keys, or personal data in responses or URLs.",
    ),
    Module(
        "a7_missing_access_control", "A7 - Missing Function-Level Access Control",
        ("WEB-AUTHZ-001", "WEB-TRAVERSAL-001", "WEB-SSRF-001"), (900407,),
        "Enforce role checks on the server for every function.",
    ),
    Module(
        "a8_csrf", "A8 - Cross-Site Request Forgery (CSRF)",
        ("WEB-CSRF-001",), (900408,),
        "Require a per-session token on every state-changing request.",
    ),
    Module(
        "a9_vulnerable_components", "A9 - Using Components with Known Vulnerabilities",
        ("WEB-SCANNER-001",), (),
        "Keep dependencies patched and remove unused components.",
    ),
    Module(
        "a10_redirects", "A10 - Unvalidated Redirects and Forwards",
        ("WEB-REDIRECT-001",), (900409,),
        "Allow only relative paths or an allow-listed host as a redirect target.",
    ),
    Module(
        "other_bugs", "Other bugs",
        ("WEB-SENSITIVE-PATH-001", "WEB-HONEYPOT-001"), (),
        "Remove information disclosure and debug endpoints.",
    ),
    Module(
        "extras", "Extras",
        (), (),
        "Keep fuzzing and admin endpoints out of production.",
    ),
]

BWEB_MODULES = BWAPP_MODULES
BWAPP_WAF_FILE = "deploy/modsecurity/bwapp-rules.conf"
BWAPP_MODULES_ALIAS = BWAPP_MODULES
WAF_FILE = "deploy/modsecurity/bwapp-rules.conf"
