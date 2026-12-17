"""Coverage map for the OWASP Juice Shop challenges.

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


JUICE_MODULES: List[Module] = [
    Module(
        "broken_access_control", "Broken Access Control",
        ("WEB-AUTHZ-001", "WEB-TRAVERSAL-001"), (900301,),
        "Check the role on the server for every object access, and deny by default.",
    ),
    Module(
        "broken_anti_automation", "Broken Anti Automation",
        ("WEB-CAPTCHA-001", "WEB-BRUTE-001"), (900302,),
        "Validate the CAPTCHA token on the server for each step, and rate-limit repeated requests.",
    ),
    Module(
        "broken_authentication", "Broken Authentication",
        ("WEB-BRUTE-001", "API-JWT-NONE-001"), (900303,),
        "Use strong passwords, MFA, and signed JWTs with a strong secret.",
    ),
    Module(
        "cryptographic_issues", "Cryptographic Issues",
        ("WEB-WEAK-SESSION-001",), (),
        "Use strong, random keys and modern algorithms; never trust client-side crypto.",
    ),
    Module(
        "improper_input_validation", "Improper Input Validation",
        ("API-MASS-ASSIGNMENT-001", "WEB-NOSQLI-001"), (),
        "Validate and allow-list every field on the server.",
    ),
    Module(
        "injection", "Injection",
        ("WEB-SQLI-001", "WEB-NOSQLI-001", "WEB-CMDI-001", "WEB-XXE-001"),
        (900304,),
        "Use parameterized queries and safe parsers; never build queries from user input.",
    ),
    Module(
        "insecure_deserialization", "Insecure Deserialization",
        (), (),
        "Avoid native deserialization of untrusted data; use safe formats and strict schemas.",
    ),
    Module(
        "miscellaneous", "Miscellaneous",
        (), (),
        "Remove debug endpoints and keep challenge metadata out of production.",
    ),
    Module(
        "observability_failures", "Observability Failures",
        ("WEB-SENSITIVE-PATH-001",), (),
        "Keep logs and metrics behind authentication and out of the web root.",
    ),
    Module(
        "security_misconfiguration", "Security Misconfiguration",
        ("WEB-SCANNER-001", "WEB-SENSITIVE-PATH-001"), (900305,),
        "Disable default accounts, debug interfaces, and verbose errors.",
    ),
    Module(
        "security_through_obscurity", "Security through Obscurity",
        (), (),
        "Do not rely on hidden URLs or client-side secrets for protection.",
    ),
    Module(
        "sensitive_data_exposure", "Sensitive Data Exposure",
        ("WEB-SENSITIVE-PATH-001", "API-KEY-IN-URL-001"), (900306,),
        "Do not leak credentials, keys, or personal data in responses or URLs.",
    ),
    Module(
        "unvalidated_redirects", "Unvalidated Redirects",
        ("WEB-REDIRECT-001",), (900307,),
        "Allow only relative paths or an allow-listed host as a redirect target.",
    ),
    Module(
        "vulnerable_components", "Vulnerable Components",
        ("WEB-SCANNER-001",), (),
        "Keep dependencies patched and remove unused components.",
    ),
    Module(
        "xss", "XSS",
        ("WEB-XSS-001",), (900308,),
        "Encode output for the HTML context and send a strict CSP.",
    ),
    Module(
        "xxe", "XXE",
        ("WEB-XXE-001",), (900309,),
        "Disable DTDs and external entities in the XML parser.",
    ),
]

# Aliases for common names.
JUICESHOP_MODULES = JUICE_MODULES
JUICE_SHOP_MODULES = JUICE_MODULES

WAF_FILE = "deploy/modsecurity/juice-rules.conf"
JUICESHOP_WAF_FILE = WAF_FILE
JUICE_WAF_FILE = WAF_FILE
