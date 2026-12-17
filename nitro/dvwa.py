"""Coverage map for the DVWA lab modules.

Each module names the log rule that sees the attack, the ModSecurity rule
that blocks it at the web server, and the fix that the app must make when
the request body or the URL fragment hides the payload from logs.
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


DVWA_MODULES: List[Module] = [
    Module(
        "brute_force", "Brute Force",
        ("WEB-BRUTE-001",), (),
        "Rate-limit the form, add a CAPTCHA, and lock the account. The log rule feeds the ban plan.",
    ),
    Module(
        "command_injection", "Command Injection",
        ("WEB-CMDI-001",), (900204,),
        "Pass an argument list, not a shell string, and validate the input.",
    ),
    Module(
        "csrf", "CSRF",
        ("WEB-CSRF-001",), (900210,),
        "Require a per-session token on every password or email change.",
    ),
    Module(
        "file_inclusion", "File Inclusion",
        ("WEB-TRAVERSAL-001", "WEB-LFI-001"), (900205,),
        "Serve files from an allow-list, and disable remote wrappers.",
    ),
    Module(
        "file_upload", "File Upload",
        ("WEB-WEBSHELL-001",), (900206,),
        "Allow only image types, rename the file, and keep uploads outside the web root.",
    ),
    Module(
        "insecure_captcha", "Insecure CAPTCHA",
        ("WEB-CAPTCHA-001",), (900211,),
        "Check the CAPTCHA token on the server for each step, and use it once.",
    ),
    Module(
        "sql_injection", "SQL Injection",
        ("WEB-SQLI-001",), (900201,),
        "Use parameterized queries, and hide database errors from the client.",
    ),
    Module(
        "sql_injection_blind", "SQL Injection (Blind)",
        ("WEB-SQLI-001",), (900202,),
        "Use parameterized queries, and rate-limit repeated probes.",
    ),
    Module(
        "weak_session_ids", "Weak Session IDs",
        ("WEB-WEAK-SESSION-001",), (900215,),
        "Use a long random session ID, and set HttpOnly, Secure and SameSite.",
    ),
    Module(
        "xss_dom", "XSS (DOM)",
        ("WEB-XSS-001",), (),
        "Encode output and send a strict CSP; the URL fragment never reaches the server.",
    ),
    Module(
        "xss_reflected", "XSS (Reflected)",
        ("WEB-XSS-001",), (900203,),
        "Encode output for the HTML context, and send a strict CSP.",
    ),
    Module(
        "xss_stored", "XSS (Stored)",
        ("WEB-XSS-001",), (900203,),
        "The payload arrives in the POST body; the WAF rule checks ARGS.",
    ),
    Module(
        "csp_bypass", "CSP Bypass",
        ("WEB-XSS-001",), (900203,),
        "Send a CSP without unsafe-inline or a weak nonce.",
    ),
    Module(
        "javascript_attacks", "JavaScript Attacks",
        (), (),
        "Decide the result on the server; the phrase in the URL is client data.",
    ),
    Module(
        "authorisation_bypass", "Authorisation Bypass",
        ("WEB-AUTHZ-001",), (900213,),
        "Check the role on the server for every user change, and deny by default.",
    ),
    Module(
        "open_http_redirect", "Open HTTP Redirect",
        ("WEB-REDIRECT-001",), (900212,),
        "Accept only relative paths, or an allow-listed host, as a redirect target.",
    ),
    Module(
        "cryptography", "Cryptography",
        (), (),
        "Hash and compare on the server; never trust the value the client sends.",
    ),
    Module(
        "api", "API (XXE)",
        ("WEB-XXE-001",), (900214,),
        "Disable DTDs and external entities in the XML parser.",
    ),
]

WAF_FILE = "deploy/modsecurity/dvwa-rules.conf"
