"""Audit nginx site configs and build a security include snippet.

The audit is read-only. A snippet is only written to disk by the CLI when the
operator asks for it, and the live /etc/nginx files are only touched with
``--apply`` plus an explicit APPLY confirmation.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import HostCheck

SNIPPET_PATH = "/etc/nginx/snippets/nitro-security.conf"

RATE_LIMIT_ZONE_PATH = "/etc/nginx/conf.d/nitro-rate-limit.conf"
RATE_LIMIT_ZONE = "limit_req_zone $binary_remote_addr zone=nitro:10m rate=10r/s;\n"


def ensure_rate_limit_zone(path: Optional[Path] = None,
                          force: bool = False) -> Dict[str, object]:
    """Write the http-level zone used by the generated rate-limit directive."""
    target = Path(path) if path is not None else Path(RATE_LIMIT_ZONE_PATH)
    try:
        if target.is_file() and target.read_text(encoding="utf-8") == RATE_LIMIT_ZONE:
            return {"ok": True, "path": str(target), "changed": False,
                    "messages": [f"{target} already has the rate-limit zone."]}
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(RATE_LIMIT_ZONE, encoding="utf-8")
        return {"ok": True, "path": str(target), "changed": True,
                "messages": [f"wrote {target}"]}
    except OSError as exc:
        return {"ok": False, "path": str(target), "changed": False,
                "messages": [f"Cannot write the rate-limit zone: {exc}"]}

# Directives that make up the generated include. Each key is a check id.
FIXES: Dict[str, str] = {
    "NGX-HSTS": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
    "NGX-XFO": 'add_header X-Frame-Options "SAMEORIGIN" always;',
    "NGX-XCTO": 'add_header X-Content-Type-Options "nosniff" always;',
    "NGX-REFERRER": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
    "NGX-PERMISSIONS": 'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
    "NGX-CSP": ('add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; '
                'base-uri \'self\'; frame-ancestors \'self\'" always;'),
    "NGX-TOKENS": "server_tokens off;",
    "NGX-TLS": "ssl_protocols TLSv1.2 TLSv1.3;",
    "NGX-CIPHERS": ('ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:'
                    'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:'
                    'ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;'),
    "NGX-HIDDEN": ("location ~ /\\.(?!well-known) {\n"
                   "    deny all;\n    return 404;\n}"),
    "NGX-SENSITIVE": ("location ~* \\.(env|log|sql|bak|old|swp|key|pem|ini|sh|yml|yaml)$ {\n"
                      "    deny all;\n    return 404;\n}"),
    "NGX-APP-DIRS": ("location ~* ^/(vendor|node_modules|storage|bootstrap/cache)/ {\n"
                     "    deny all;\n    return 404;\n}"),
    "NGX-BUILD-FILES": ("location ~* /(composer\\.(json|lock)|package\\.json|"
                        "webpack\\.mix\\.js|vite\\.config\\.(js|ts)) {\n"
                        "    deny all;\n    return 404;\n}"),
    "NGX-METHODS": "limit_except GET POST HEAD {\n    deny all;\n}",
    "NGX-RATELIMIT": "limit_req zone=nitro burst=20 nodelay;",
    # NGX-UPLOAD has no auto fix: a second "location ^~ /uploads/" would make
    # "nginx -t" fail. Edit the existing upload location by hand.
}

# A server block is fine for a check when this pattern matches its own text
# (or the http block). The apply step uses the same table, so a directive that
# is already present is never added a second time.
SUBJECT_PATTERNS: Dict[str, str] = {
    "NGX-HSTS": r'(?mi)^\s*add_header\s+"?Strict-Transport-Security',
    "NGX-CSP": r'(?mi)^\s*add_header\s+"?Content-Security-Policy',
    "NGX-XFO": r'(?mi)^\s*add_header\s+"?X-Frame-Options',
    "NGX-XCTO": r'(?mi)^\s*add_header\s+"?X-Content-Type-Options',
    "NGX-REFERRER": r'(?mi)^\s*add_header\s+"?Referrer-Policy',
    "NGX-PERMISSIONS": r'(?mi)^\s*add_header\s+"?Permissions-Policy',
    "NGX-TOKENS": r"(?mi)^\s*server_tokens\s+off\s*;",
    "NGX-TLS": r"(?mi)^\s*ssl_protocols\s+(?!.*(?:TLSv1(?!\.)|SSLv[23]))[^;]+;",
    "NGX-CIPHERS": (r"(?mi)^\s*ssl_ciphers\s+"
                    r"(?!.*(?:RC4|3DES|NULL|EXPORT|MD5|AECDH|anon))[^;]+;"),
    "NGX-TICKETS": r"(?mi)^\s*ssl_session_tickets\s+off\s*;",
    "NGX-HIDDEN": r"\\\.\(\?!well-known",
    "NGX-SENSITIVE": r"\.\(env\|log\|sql\|bak",
    "NGX-APP-DIRS": r"(?i)location[^\n]*\b(vendor|node_modules)\b",
    "NGX-BUILD-FILES": r"(?i)location[^\n]*composer",
    "NGX-METHODS": r"(?mi)^\s*limit_except\s",
    "NGX-RATELIMIT": r"(?mi)^\s*limit_req\s+zone=",
}

HTTP_LEVEL = {"NGX-TOKENS", "NGX-TICKETS", "NGX-TIMEOUTS", "NGX-BODY",
              "NGX-AUTOINDEX", "NGX-MODSECURITY"}

MODSEC_MODULE = "/usr/lib/nginx/modules/ngx_http_modsecurity_module.so"
MODSEC_RULES = "/etc/nginx/modsecurity_includes.conf"
MODSEC_MARKER = "# Nitro ModSecurity (managed by web console)"
MODSEC_ON = re.compile(r"(?mi)^[ \t]*modsecurity[ \t]+on[ \t]*;")
MODSEC_OFF = re.compile(r"(?mi)^[ \t]*modsecurity[ \t]+off[ \t]*;")

# The ModSecurity-nginx connector only accepts native ModSecurity syntax.
# The Ubuntu modsecurity-crs package also ships an Apache file
# (/usr/share/modsecurity-crs/owasp-crs.load) with IncludeOptional lines;
# nginx rejects it. The native text lives in ONE place:
# deploy/modsecurity/modsecurity_includes.conf. Both installers copy that
# file verbatim to /etc/nginx/modsecurity_includes.conf. Do not duplicate
# the text here; modsec_includes_content() reads the single source.
MODSEC_INCLUDES_SOURCE = "deploy/modsecurity/modsecurity_includes.conf"

# The DVWA lab rules file that the includes above pull in. Both installers
# copy it to /etc/modsecurity/ before they write the includes, so nginx never
# points at a missing file.
DVWA_RULES_SOURCE = "deploy/modsecurity/dvwa-rules.conf"
DVWA_RULES = "/etc/modsecurity/dvwa-rules.conf"

# The OWASP Juice Shop rules file that the includes above pull in.
JUICE_RULES_SOURCE = "deploy/modsecurity/juice-rules.conf"
JUICE_RULES = "/etc/modsecurity/juice-rules.conf"

# The bWAPP (Buggy Web Application) rules file that the includes pull in.
BWAPP_RULES_SOURCE = "deploy/modsecurity/bwapp-rules.conf"
BWAPP_RULES = "/etc/modsecurity/bwapp-rules.conf"

# The OWASP WebGoat rules file that the includes above pull in.
WEBGOAT_RULES_SOURCE = "deploy/modsecurity/webgoat-rules.conf"
WEBGOAT_RULES = "/etc/modsecurity/webgoat-rules.conf"

# The Nitro DoS / DDoS rules file that the includes above pull in.
DOS_RULES_SOURCE = "deploy/modsecurity/dos-rules.conf"
DOS_RULES = "/etc/modsecurity/dos-rules.conf"

# Nitro's own complete WAF rules file (CRS + Nitro extras). Used by the
# nitroengine on/off toggle as a standalone rules include.
NITROENGINE_RULES_SOURCE = "deploy/modsecurity/nitro-rules.conf"
NITROENGINE_RULES = "/etc/modsecurity/nitro-rules.conf"
NITROENGINE_MARKER = "# Nitro Engine (managed by web console)"


def _modsec_includes_source_path() -> Path:
    # nitro/nginx.py -> package dir -> project root -> deploy/...
    return Path(__file__).resolve().parent.parent / MODSEC_INCLUDES_SOURCE


def modsec_includes_content() -> str:
    """Return the native CRS includes text from the single source file."""
    source = _modsec_includes_source_path()
    return source.read_text(encoding="utf-8")


def _dvwa_rules_source_path() -> Path:
    return Path(__file__).resolve().parent.parent / DVWA_RULES_SOURCE


def dvwa_rules_content() -> str:
    """Return the DVWA lab rules from the single source file."""
    return _dvwa_rules_source_path().read_text(encoding="utf-8")


def _juice_rules_source_path() -> Path:
    return Path(__file__).resolve().parent.parent / JUICE_RULES_SOURCE


def juice_rules_content() -> str:
    """Return the Juice Shop rules from the single source file."""
    return _juice_rules_source_path().read_text(encoding="utf-8")


def ensure_juice_rules(path: Optional[Path] = None,
                       force: bool = False) -> Dict[str, object]:
    """Install the Juice Shop rules next to the ModSecurity includes."""
    target = Path(path) if path is not None else Path(JUICE_RULES)
    try:
        content = juice_rules_content()
    except OSError as exc:
        return {"ok": False, "path": str(target), "changed": False,
                "messages": [f"Juice Shop rules source not found ({exc}); "
                             "nothing was written."]}
    return _write_managed(target, content, force, "Juice Shop rules")


def _bwapp_rules_source_path() -> Path:
    return Path(__file__).resolve().parent.parent / BWAPP_RULES_SOURCE


def bwapp_rules_content() -> str:
    """Return the bWAPP rules from the single source file."""
    return _bwapp_rules_source_path().read_text(encoding="utf-8")


def ensure_bwapp_rules(path: Optional[Path] = None,
                       force: bool = False) -> Dict[str, object]:
    """Install the bWAPP rules next to the ModSecurity includes."""
    target = Path(path) if path is not None else Path(BWAPP_RULES)
    try:
        content = bwapp_rules_content()
    except OSError as exc:
        return {"ok": False, "path": str(target), "changed": False,
                "messages": [f"bWAPP rules source not found ({exc}); "
                             "nothing was written."]}
    return _write_managed(target, content, force, "bWAPP rules")


def _webgoat_rules_source_path() -> Path:
    return Path(__file__).resolve().parent.parent / WEBGOAT_RULES_SOURCE


def webgoat_rules_content() -> str:
    """Return the WebGoat lab rules from the single source file."""
    return _webgoat_rules_source_path().read_text(encoding="utf-8")


def ensure_webgoat_rules(path: Optional[Path] = None,
                         force: bool = False) -> Dict[str, object]:
    """Install the WebGoat rules next to the ModSecurity includes."""
    target = Path(path) if path is not None else Path(WEBGOAT_RULES)
    try:
        content = webgoat_rules_content()
    except OSError as exc:
        return {"ok": False, "path": str(target), "changed": False,
                "messages": [f"WebGoat rules source not found ({exc}); "
                             "nothing was written."]}
    return _write_managed(target, content, force, "WebGoat rules")


def _dos_rules_source_path() -> Path:
    return Path(__file__).resolve().parent.parent / DOS_RULES_SOURCE


def dos_rules_content() -> str:
    """Return the DoS / DDoS rules from the single source file."""
    return _dos_rules_source_path().read_text(encoding="utf-8")


def ensure_dos_rules(path: Optional[Path] = None,
                     force: bool = False) -> Dict[str, object]:
    """Install the DoS / DDoS rules next to the ModSecurity includes."""
    target = Path(path) if path is not None else Path(DOS_RULES)
    try:
        content = dos_rules_content()
    except OSError as exc:
        return {"ok": False, "path": str(target), "changed": False,
                "messages": [f"DoS rules source not found ({exc}); "
                             "nothing was written."]}
    return _write_managed(target, content, force, "DoS rules")


def _nitroengine_rules_source_path() -> Path:
    return Path(__file__).resolve().parent.parent / NITROENGINE_RULES_SOURCE


def nitroengine_rules_content() -> str:
    """Return Nitro's own complete WAF rules from the single source file."""
    text = _nitroengine_rules_source_path().read_text(encoding="utf-8")
    for directory in (Path('/usr/share/modsecurity-crs/rules'), Path('/etc/modsecurity/crs/rules')):
        if directory.is_dir() and any(directory.glob('*.conf')):
            text = text.replace('Include /etc/modsecurity/crs/rules/*.conf', 'Include ' + str(directory) + '/*.conf')
            break
    return text


def ensure_nitroengine_rules(path: Optional[Path] = None,
                             force: bool = False) -> Dict[str, object]:
    """Install Nitro's own WAF rules next to the ModSecurity includes."""
    target = Path(path) if path is not None else Path(NITROENGINE_RULES)
    try:
        content = nitroengine_rules_content()
        # This is a complete rules root. Prepare its Nitro-owned dependencies
        # beside it, including WebGoat on hosts upgraded from older packages.
        for name in ('dvwa-rules.conf','juice-rules.conf','bwapp-rules.conf','webgoat-rules.conf','dos-rules.conf'):
            dependency = target.parent / name
            source = Path(__file__).resolve().parent.parent / 'deploy' / 'modsecurity' / name
            result = _write_managed(dependency, source.read_text(encoding='utf-8'), force, 'Nitro lab rules')
            if not result.get('ok'):
                return result
            content = content.replace('/etc/modsecurity/' + name, str(dependency.resolve()))
    except OSError as exc:
        return {"ok": False, "path": str(target), "changed": False,
                "messages": [f"Cannot prepare Nitro rules ({exc})."]}
    return _write_managed(target, content, force, "Nitro engine rules")


def _write_managed(target: Path, content: str, force: bool,
                   label: str) -> Dict[str, object]:
    """Write a managed file once. Keep an existing file unless force is set."""
    if target.is_file():
        if target.read_text(encoding="utf-8", errors="replace") == content:
            return {"ok": True, "path": str(target), "changed": False,
                    "messages": [f"{target} already has the {label}."]}
        if not force:
            return {"ok": True, "path": str(target), "changed": False,
                    "messages": [f"{target} exists; left unchanged "
                                 "(use force to replace it)."]}
        backup = target.with_name(target.name + ".nitro.bak")
        if not backup.exists():
            shutil.copy2(target, backup)
        note = f" (backup {backup.name})"
    else:
        note = ""
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return {"ok": True, "path": str(target), "changed": True,
            "messages": [f"wrote {target}{note}"]}


def ensure_dvwa_rules(path: Optional[Path] = None,
                      force: bool = False) -> Dict[str, object]:
    """Install the DVWA lab rules next to the ModSecurity includes."""
    target = Path(path) if path is not None else Path(DVWA_RULES)
    try:
        content = dvwa_rules_content()
    except OSError as exc:
        return {"ok": False, "path": str(target), "changed": False,
                "messages": [f"DVWA rules source not found ({exc}); "
                             "nothing was written."]}
    return _write_managed(target, content, force, "DVWA rules")


# Kept for callers and tests that read a module constant.
try:
    MODSEC_INCLUDES_CONTENT = modsec_includes_content()
except OSError:  # pragma: no cover - source missing in a partial install
    MODSEC_INCLUDES_CONTENT = ""


def modsec_includes_path() -> Path:
    return Path(MODSEC_RULES)


def ensure_modsec_includes(path: Optional[Path] = None,
                           force: bool = False,
                           dvwa_path: Optional[Path] = None,
                           juice_path: Optional[Path] = None,
                           bwapp_path: Optional[Path] = None,
                           webgoat_path: Optional[Path] = None,
                           dos_path: Optional[Path] = None) -> Dict[str, object]:
    """Write the native CRS includes file if rules are present.

    The host file (/etc/nginx/modsecurity_includes.conf) is created only
    when the CRS rules exist on this host, so a normal test run on a
    laptop writes nothing there. An explicit path (tests) is always
    written. An existing file is kept unless force is set; then a
    .nitro.bak backup is taken first.
    """
    target = Path(path) if path is not None else modsec_includes_path()
    try:
        content = modsec_includes_content()
    except OSError as exc:
        return {"ok": False, "path": str(target), "changed": False,
                "messages": [f"CRS includes source not found ({exc}); "
                             "nothing was written."]}
    if str(target) == MODSEC_RULES:
        rules_dir = Path("/usr/share/modsecurity-crs/rules")
        setup = Path("/etc/modsecurity/crs/crs-setup.conf")
        if not ((rules_dir.is_dir() and any(rules_dir.glob("*.conf")))
                or setup.is_file()):
            return {"ok": False, "path": str(target), "changed": False,
                    "messages": ["CRS rules not found on this host; "
                                 "nothing was written."]}
    # The includes pull in the DVWA rules, so write that file first when we
    # are on a real host (or an explicit path was given). If it cannot be
    # written, leave the includes alone and keep nginx valid.
    if str(target) == MODSEC_RULES or dvwa_path is not None:
        dvwa = ensure_dvwa_rules(dvwa_path)
        if not dvwa.get("ok"):
            return {"ok": False, "path": str(target), "changed": False,
                    "messages": ["DVWA rules not written; the includes were "
                                 "left unchanged."] + list(dvwa.get("messages", []))}
    # The includes also pull in the Juice Shop rules.
    if str(target) == MODSEC_RULES or juice_path is not None:
        juice = ensure_juice_rules(juice_path)
        if not juice.get("ok"):
            return {"ok": False, "path": str(target), "changed": False,
                    "messages": ["Juice Shop rules not written; the includes were "
                                 "left unchanged."] + list(juice.get("messages", []))}
    # The includes also pull in the bWAPP rules.
    if str(target) == MODSEC_RULES or bwapp_path is not None:
        bwapp = ensure_bwapp_rules(bwapp_path)
        if not bwapp.get("ok"):
            return {"ok": False, "path": str(target), "changed": False,
                    "messages": ["bWAPP rules not written; the includes were "
                                 "left unchanged."] + list(bwapp.get("messages", []))}
    # The includes also pull in the WebGoat rules.
    if str(target) == MODSEC_RULES or webgoat_path is not None:
        webgoat = ensure_webgoat_rules(webgoat_path)
        if not webgoat.get("ok"):
            return {"ok": False, "path": str(target), "changed": False,
                    "messages": ["WebGoat rules not written; the includes were "
                                 "left unchanged."] + list(webgoat.get("messages", []))}
    # The includes also pull in the DoS / DDoS rules.
    if str(target) == MODSEC_RULES or dos_path is not None:
        dos = ensure_dos_rules(dos_path)
        if not dos.get("ok"):
            return {"ok": False, "path": str(target), "changed": False,
                    "messages": ["DoS rules not written; the includes were "
                                 "left unchanged."] + list(dos.get("messages", []))}
    return _write_managed(target, content, force, "native CRS includes")

WEAK_TLS = re.compile(r"(?i)TLSv1(?![.][23])|TLSv1[.]1|SSLv[23]")
WEAK_CIPHER = re.compile(r"(?i)(RC4|3DES|\bDES\b|NULL|EXPORT|MD5|ADH|AECDH|anon)")


@dataclass
class ServerBlock:
    file: str
    name: str
    body: str
    has_ssl: bool = False
    locations: List[str] = field(default_factory=list)


def _strip_comments(text: str) -> str:
    lines = []
    for line in text.splitlines():
        quote = None
        cut = len(line)
        for idx, ch in enumerate(line):
            if quote:
                if ch == quote:
                    quote = None
            elif ch in "\"'":
                quote = ch
            elif ch == "#":
                cut = idx
                break
        lines.append(line[:cut])
    return "\n".join(lines)


def _brace_blocks(text: str, header: str) -> List[Tuple[str, str]]:
    """Return (header, body-with-braces) for top-level matching blocks."""
    out: List[Tuple[str, str]] = []
    # Braces in comments, quoted SecLang and strings are not nginx blocks.
    # Mask them without changing offsets, so editors preserve original text.
    masked=list(text);quote=None;comment=False;escaped=False
    for i,char in enumerate(text):
        if comment:
            if char=='\n':comment=False
            else:masked[i]=' '
            continue
        if escaped:
            masked[i]=' ' if char!='\n' else char;escaped=False;continue
        if char=='\\':
            masked[i]=' ';escaped=True;continue
        if quote:
            if char==quote:quote=None
            if char!='\n':masked[i]=' '
        elif char in ("'",'"'):quote=char;masked[i]=' '
        elif char=='#':comment=True;masked[i]=' '
    syntax=''.join(masked)
    pattern = re.compile(header, re.M)
    for match in pattern.finditer(syntax):
        start = syntax.find("{", match.end() - 1)
        if start == -1:
            continue
        depth = 0
        for pos in range(start, len(text)):
            if syntax[pos] == "{":
                depth += 1
            elif syntax[pos] == "}":
                depth -= 1
                if depth == 0:
                    out.append((match.group(0).replace("{", "").strip(), text[start:pos + 1]))
                    break
    return out


def _servers(text: str, file: str) -> List[ServerBlock]:
    blocks: List[ServerBlock] = []
    for _header, body in _brace_blocks(text, r"^\s*server\s*\{"):
        name = "default"
        m = re.search(r"(?mi)^\s*server_name\s+([^;]+);", body)
        if m:
            name = " ".join(m.group(1).split())
        has_ssl = bool(re.search(r"(?m)^\s*listen\s+[^;]*\b443\b", body)) or "ssl_certificate" in body
        locations = [b for _h, b in _brace_blocks(body, r"^\s*location\b[^{]*\{")]
        blocks.append(ServerBlock(file, name, body, has_ssl, locations))
    return blocks


def _any(text: str, pattern: str) -> bool:
    return bool(re.search(pattern, text, re.M | re.I))


def _directive(text: str, name: str) -> Optional[str]:
    m = re.search(rf"(?mi)^\s*{name}\s+([^;]+);", text)
    return m.group(1).strip() if m else None


def load_servers(path: Path, http_conf: Optional[Path] = None) -> Tuple[List[ServerBlock], str, List[str]]:
    files: List[Path] = []
    if path.is_dir():
        files = [p for p in sorted(path.iterdir()) if p.is_file() or p.is_symlink()]
    elif path.is_file():
        files = [path]
    servers: List[ServerBlock] = []
    http_parts: List[str] = []
    names: List[str] = []
    if http_conf and http_conf.is_file():
        http_text = _strip_comments(http_conf.read_text(encoding="utf-8", errors="replace"))
        http_parts.append(http_text)
        # Ubuntu loads modules with include /etc/nginx/modules-enabled/*.conf;
        # at the top of nginx.conf, outside the http block. Only when the
        # http_conf itself asks for them, read those files too, so a loaded
        # ModSecurity module is seen by the NGX-MODSECURITY check. This keeps
        # audits of fixture configs isolated from the host.
        if "modules-enabled" in http_text:
            for module_file in sorted(Path("/etc/nginx/modules-enabled").glob("*.conf")):
                try:
                    http_parts.append(_strip_comments(module_file.read_text(encoding="utf-8", errors="replace")))
                except OSError:
                    continue
    for item in files:
        try:
            text = _strip_comments(item.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        names.append(str(item))
        http_parts.append(text)
        servers.extend(_servers(text, str(item)))
    return servers, "\n".join(http_parts), names


def _add(out: List[HostCheck], check_id: str, title: str, severity: str,
         status: str, detail: str, remediation: str, owasp: str = "A05:2021") -> None:
    out.append(HostCheck(check_id, title, severity, status, detail, remediation, owasp))


def audit(path: Path, http_conf: Optional[Path] = None) -> Dict[str, object]:
    servers, http_text, files = load_servers(path, http_conf)
    checks: List[HostCheck] = []
    tls_servers = [s for s in servers if s.has_ssl]

    if not files:
        _add(checks, "NGX-FILES", "nginx config found", "info", "skip",
             f"No config file in {path}.",
             "Pass --path /etc/nginx/sites-enabled (as root) to audit the live sites.", "")
        return {"files": files, "servers": [], "checks": checks, "snippet": ""}

    site_text = "\n".join(s.body for s in servers)
    app_text = site_text + "\n" + http_text

    # ---- exposure of unknown hosts -------------------------------------
    catch_all = any("default_server" in s.body and
                    (re.search(r"(?mi)^\s*server_name\s+_\s*;", s.body) is not None)
                    and _any(s.body, r"^\s*return\s+(444|404|421)\s*;")
                    for s in servers)
    _add(checks, "NGX-CATCHALL", "Default catch-all server block", "high",
         "pass" if catch_all else "fail",
         "A default_server returns 444/404 for unknown hosts." if catch_all
         else "A direct-IP or unknown Host request lands on a real site.",
         "Add a default_server that returns 444, and validate $host in each site.")

    host_check = _any(site_text, r"\$host\s*!~") or _any(site_text, r"\$http_host\s*!~")
    _add(checks, "NGX-HOSTCHECK", "Host header validation", "medium",
         "pass" if host_check else "warn",
         "$host is validated in the server block." if host_check
         else "No $host check; a spoofed Host can poison cache or password-reset links.",
         "Reject requests whose $host is not in your domain list.")

    tokens = _directive(app_text, "server_tokens")
    _add(checks, "NGX-TOKENS", "Server version disclosure", "low",
         "pass" if tokens and tokens.lower() == "off" else "fail",
         f"server_tokens {tokens}." if tokens else "server_tokens is not set; nginx sends its version.",
         "Set 'server_tokens off;' in the http block.")

    # ---- TLS -----------------------------------------------------------
    protocols = _directive(site_text, "ssl_protocols")
    if not tls_servers:
        _add(checks, "NGX-TLS", "TLS protocol version", "info", "skip",
             "No TLS server block in these files.", "Audit the file that holds the 443 server.", "")
    elif protocols is None:
        _add(checks, "NGX-TLS", "TLS protocol version", "medium", "warn",
             "ssl_protocols is not set; older nginx builds also enable TLSv1 and TLSv1.1.",
             "Set 'ssl_protocols TLSv1.2 TLSv1.3;'.", "A02:2021")
    elif WEAK_TLS.search(protocols):
        _add(checks, "NGX-TLS", "TLS protocol version", "high", "fail",
             f"ssl_protocols {protocols} enables a weak protocol.",
             "Keep only TLSv1.2 and TLSv1.3.", "A02:2021")
    else:
        _add(checks, "NGX-TLS", "TLS protocol version", "high", "pass",
             f"ssl_protocols {protocols}.", "Keep TLSv1.2 and TLSv1.3 only.", "A02:2021")

    ciphers = _directive(site_text, "ssl_ciphers")
    if tls_servers:
        if ciphers and WEAK_CIPHER.search(ciphers):
            _add(checks, "NGX-CIPHERS", "TLS cipher suites", "high", "fail",
                 f"Weak cipher token in ssl_ciphers: {ciphers[:80]}",
                 "Use an ECDHE AEAD only list, or the Mozilla intermediate list.", "A02:2021")
        elif ciphers:
            _add(checks, "NGX-CIPHERS", "TLS cipher suites", "medium", "pass",
                 "An explicit cipher list is set.", "Review it when Mozilla updates its list.", "A02:2021")
        else:
            _add(checks, "NGX-CIPHERS", "TLS cipher suites", "medium", "warn",
                 "ssl_ciphers is not set; the nginx default list changes between versions.",
                 "Set an explicit ECDHE AEAD list.", "A02:2021")

    tickets = _directive(app_text, "ssl_session_tickets")
    _add(checks, "NGX-TICKETS", "TLS session tickets", "low",
         "pass" if tickets and tickets.lower() == "off" else "warn",
         f"ssl_session_tickets {tickets}." if tickets else "Session tickets are on by default.",
         "Set 'ssl_session_tickets off;' unless you need ticket resumption.", "A02:2021")

    # ---- security headers ----------------------------------------------
    def header(name: str) -> Optional[str]:
        m = re.search(rf'(?mi)^\s*add_header\s+"?{name}"?\s+"([^"]*)"', site_text)
        return m.group(1) if m else None

    hsts = header("Strict-Transport-Security")
    if hsts is None:
        _add(checks, "NGX-HSTS", "HSTS header", "high", "fail",
             "Strict-Transport-Security is missing; the first request can go over HTTP.",
             "Send HSTS with a long max-age after HTTPS works on all subdomains.")
    else:
        age = re.search(r"max-age=(\d+)", hsts)
        long_enough = bool(age) and int(age.group(1)) >= 15552000
        _add(checks, "NGX-HSTS", "HSTS header", "high",
             "pass" if long_enough and "includesubdomains" in hsts.lower() else "warn",
             f"HSTS: {hsts}",
             "Use max-age 31536000 plus includeSubDomains after every subdomain has TLS.")

    csp = header("Content-Security-Policy")
    if csp is None:
        _add(checks, "NGX-CSP", "Content Security Policy", "medium", "fail",
             "No Content-Security-Policy; an XSS bug can run any injected script.",
             "Add a policy for your own origins. Test it with Content-Security-Policy-Report-Only first.")
    elif "unsafe-eval" in csp.lower():
        _add(checks, "NGX-CSP", "Content Security Policy", "medium", "warn",
             "CSP allows 'unsafe-eval'.", "Remove 'unsafe-eval' if no library needs eval().")
    else:
        _add(checks, "NGX-CSP", "Content Security Policy", "medium", "pass",
             "A CSP is set.", "Keep object-src 'none' and frame-ancestors 'self'.")

    for check_id, name, sev in (
        ("NGX-XFO", "X-Frame-Options", "medium"),
        ("NGX-XCTO", "X-Content-Type-Options", "low"),
        ("NGX-REFERRER", "Referrer-Policy", "low"),
        ("NGX-PERMISSIONS", "Permissions-Policy", "low"),
    ):
        value = header(name)
        _add(checks, check_id, name, sev, "pass" if value else "fail",
             f"{name}: {value}" if value else f"{name} is missing.",
             f"Add '{name}' with the 'always' flag.")

    xss = header("X-XSS-Protection")
    _add(checks, "NGX-XSSP", "X-XSS-Protection header", "info",
         "warn" if xss and xss.strip() != "0" else "pass",
         f"X-XSS-Protection: {xss}" if xss else "X-XSS-Protection is not set.",
         "Modern guidance is 'X-XSS-Protection: 0'; the old IE auditor could create XSS. "
         "Keep a strong CSP instead.")

    nested_header = [loc for loc in (l for s in servers for l in s.locations)
                     if _any(loc, r"^\s*add_header\s")]
    if nested_header:
        _add(checks, "NGX-HEADER-RESET", "Security headers inside location blocks", "medium", "warn",
             f"{len(nested_header)} location block(s) set add_header, which drops the inherited headers.",
             "Repeat the security headers in those locations, or move them to an include file.")

    # ---- request filtering ---------------------------------------------
    methods = _any(site_text, r"^\s*limit_except\s") or _any(site_text, r"\$request_method\s*!~")
    _add(checks, "NGX-METHODS", "HTTP method restriction", "medium",
         "pass" if methods else "fail",
         "Only the methods you allow reach the app." if methods else "Every method reaches the app.",
         "Use 'limit_except GET POST HEAD { deny all; }' in the server block.")
    if _any(site_text, r"^\s*limit_except[^;{]*\bPUT\b"):
        _add(checks, "NGX-METHODS-WRITE", "Write methods allowed", "info", "warn",
             "limit_except permits PUT, PATCH, DELETE or OPTIONS.",
             "Allow those methods only where the app needs them.")

    hidden = _any(site_text, r"location[^\{]*~[^\{\n]*\\\.\(\?!well-known")
    _add(checks, "NGX-HIDDEN", "Dotfile access", "high", "pass" if hidden else "fail",
         "Dotfiles are denied except .well-known." if hidden else "No rule blocks /.git, /.env and other dotfiles.",
         "Deny paths that start with a dot, but keep /.well-known reachable.")

    sensitive = _any(site_text, r"location[^\{\n]*\.\(env\|log\|sql\|bak")
    if sensitive:
        _add(checks, "NGX-SENSITIVE", "Backup and secret file access", "high", "pass",
             "A deny rule covers env, log, sql and backup files.",
             "Add old, swp, key and pem to the list.")
    else:
        _add(checks, "NGX-SENSITIVE", "Backup and secret file access", "high", "fail",
             "No rule blocks .env, .sql, .bak or key files in the web root.",
             "Deny these extensions in a location block.")

    app_dirs = _any(site_text, r"vendor\|node_modules\|storage")
    _add(checks, "NGX-APP-DIRS", "Framework folders in the web root", "high",
         "pass" if app_dirs else "fail",
         "vendor, node_modules and storage are denied." if app_dirs
         else "Framework folders under the web root are reachable.",
         "Deny /vendor, /node_modules, /storage and /bootstrap/cache.")

    build_files = _any(site_text, r"composer|package\.json")
    _add(checks, "NGX-BUILD-FILES", "Build and dependency files", "medium",
         "pass" if build_files else "fail",
         "composer and package files are denied." if build_files
         else "composer.json, package.json or build configs are reachable.",
         "Deny composer.*, package.json, webpack.mix.js and vite.config.*.")

    uploads = _any(site_text, r"location[^\{\n]*(uploads|storage/uploads)")
    upload_php = bool(re.search(r"(?is)location[^{]*uploads[^{]*\{(?:(?!\}\s*\}).)*?\.php", site_text))
    if uploads and upload_php:
        _add(checks, "NGX-UPLOAD", "Upload folder PHP execution", "critical", "pass",
             "PHP files under the upload path are denied.", "Keep uploads outside the app root if possible.")
    else:
        _add(checks, "NGX-UPLOAD", "Upload folder PHP execution", "critical",
             "warn" if uploads else "skip",
             "An upload path is served but PHP execution there is not blocked." if uploads
             else "No upload location found.",
             "Deny *.php under the upload path so a dropped file cannot run.")

    zones = re.findall(r"(?mi)^\s*limit_req_zone\s+\S+\s+zone=(\w+)", http_text)
    reqs = re.findall(r"(?mi)^\s*limit_req\s+zone=(\w+)", site_text)
    if reqs:
        undefined = sorted({z for z in reqs if zones and z not in zones})
        _add(checks, "NGX-RATELIMIT", "Request rate limit", "medium",
             "warn" if undefined else "pass",
             ("limit_req uses a zone that is not defined in the http block: " + ", ".join(undefined))
             if undefined else f"Rate limit active for zones: {', '.join(sorted(set(reqs)))}.",
             "Define limit_req_zone in the http block and keep a lower rate for /login.", "A04:2021")
    else:
        _add(checks, "NGX-RATELIMIT", "Request rate limit", "medium", "fail",
             "No limit_req; a client can flood the app and PHP workers.",
             "Add limit_req_zone in http and limit_req in the server or location.", "A04:2021")

    body = _directive(app_text, "client_max_body_size")
    if body in (None, "0", "0m"):
        _add(checks, "NGX-BODY", "Request body limit", "medium", "fail",
             f"client_max_body_size: {body or 'default 1m'}",
             "Set a limit per location and keep it as small as the upload needs.")
    else:
        _add(checks, "NGX-BODY", "Request body limit", "medium", "pass",
             f"client_max_body_size {body}.", "Review the value; large limits widen DoS exposure.")

    timeouts = {name: _directive(app_text, name)
                for name in ("client_header_timeout", "client_body_timeout", "send_timeout")}
    slow = [f"{k}={v}" for k, v in timeouts.items() if v and _seconds(v) > 60]
    if slow:
        _add(checks, "NGX-TIMEOUTS", "Slow request timeouts", "medium", "warn",
             "Timeouts above 60s: " + ", ".join(slow),
             "Long timeouts help slow clients but also hold workers; keep them near 30-60s "
             "and cap the body size.")
    else:
        _add(checks, "NGX-TIMEOUTS", "Slow request timeouts", "medium", "pass",
             "Slow request timeouts are at or below 60s.", "Keep a low header timeout.")

    # ---- ModSecurity ---------------------------------------------------
    module_loaded = _any(http_text, r"^\s*load_module\s+\S*modsecurity")
    modsec_on = _any(site_text, r"^\s*modsecurity\s+on\s*;")
    engine = _directive(site_text + "\n" + http_text, "SecRuleEngine")
    rules_file = _any(site_text, r"^\s*modsecurity_rules_file\s") or _any(
        http_text, r"^\s*modsecurity_rules_file\s")
    if engine and engine.lower().strip() == "off":
        _add(checks, "NGX-MODSECURITY", "ModSecurity installed and on", "high", "fail",
             f"SecRuleEngine is {engine}; the WAF inspects nothing.",
             "Set 'SecRuleEngine On;' and load the CRS rules.")
    elif not module_loaded and not modsec_on:
        _add(checks, "NGX-MODSECURITY", "ModSecurity installed and on", "high", "fail",
             "No load_module for ngx_http_modsecurity_module.so and no 'modsecurity on;'. "
             "This nginx has no WAF.",
             "Install libnginx-mod-http-modsecurity and the ModSecurity CRS, then load the "
             "module and turn 'modsecurity on;' in the server blocks.")
    elif module_loaded and not modsec_on:
        _add(checks, "NGX-MODSECURITY", "ModSecurity installed and on", "high", "warn",
             "The ModSecurity module is loaded but no server block turns it on.",
             "Add 'modsecurity on;' and 'modsecurity_rules_file' to each site server block.")
    elif not rules_file:
        _add(checks, "NGX-MODSECURITY", "ModSecurity installed and on", "high", "warn",
             "'modsecurity on;' is set but no modsecurity_rules_file is set. "
             "No rule set is loaded, so nothing is inspected yet.",
             "Set 'modsecurity_rules_file /etc/nginx/modsecurity_includes.conf;' "
             "in each server block that turns ModSecurity on.")
    else:
        _add(checks, "NGX-MODSECURITY", "ModSecurity installed and on", "high", "pass",
             "ModSecurity is on and a rules file is loaded.",
             "Keep the CRS rules updated and check the audit log.")

    waf_off = [loc for loc in (l for s in servers for l in s.locations)
               if re.search(r"(?mi)^\s*modsecurity\s+off\s*;", loc)]
    engine_off = re.findall(r"(?mi)SecRule\s+REQUEST_URI\s+\"[^\"]*\"\s+\"([^\"]*)\"", site_text)
    bypass = [r for r in engine_off if "ruleEngine=Off" in r or "nolog,allow" in r]
    if bypass or waf_off:
        detail = []
        if waf_off:
            detail.append(f"{len(waf_off)} location block(s) turn ModSecurity off")
        if bypass:
            detail.append("a SecRule allow-lists whole path prefixes: " + "; ".join(b[:100] for b in bypass))
        _add(checks, "NGX-WAF-BYPASS", "WAF bypass rules", "high", "fail",
             ". ".join(detail) + ".",
             "A path prefix allow-list also skips auth, upload and injection checks. "
             "Remove it, or limit it to a few static paths.")
    elif "modsecurity on" in site_text.lower():
        _add(checks, "NGX-WAF-BYPASS", "WAF bypass rules", "high", "pass",
             "ModSecurity is on and no path allow-list is present.",
             "Keep the CRS rules updated and review SecRuleUpdateTargetById.")

    # ---- misc ----------------------------------------------------------
    autoindex = _directive(app_text, "autoindex")
    _add(checks, "NGX-AUTOINDEX", "Directory listing", "medium",
         "fail" if autoindex and autoindex.lower() == "on" else "pass",
         f"autoindex {autoindex}." if autoindex else "Directory listing is off (default).",
         "Keep autoindex off.")

    if_in_location = [loc for loc in (l for s in servers for l in s.locations)
                      if re.search(r"(?mi)^\s*if\s*\(", loc)]
    if if_in_location:
        _add(checks, "NGX-IF", "if inside location", "low", "warn",
             f"{len(if_in_location)} location block(s) use 'if', which has known edge cases.",
             "Use map, return at server level, or a dedicated location instead.")

    if tls_servers and "ssl_certificate" not in site_text:
        _add(checks, "NGX-CERT", "TLS certificate path", "medium", "warn",
             "No ssl_certificate in this file.", "Check the certificate in the 443 server block.", "A02:2021")

    http_label = (f"{http_conf} (http block)" if http_conf and http_conf.is_file()
                  else "no --http-conf file given (defaults)")
    for check in checks:
        check.source = _locate(check, servers, http_text, http_label)

    snippet = build_snippet(checks)
    return {"files": files, "servers": [s.name for s in servers],
            "server_blocks": server_blocks(servers),
            "module_loaded": module_loaded, "checks": checks, "snippet": snippet}


def server_blocks(servers: List[ServerBlock]) -> List[Dict[str, object]]:
    """One row per server block, for the console. Never returns config text."""
    out: List[Dict[str, object]] = []
    per_file: Dict[str, int] = {}
    for index, server in enumerate(servers):
        file_index = per_file.get(server.file, 0)
        per_file[server.file] = file_index + 1
        listens = [m.group(1).strip() for m in
                   re.finditer(r"(?mi)^[ \t]*listen[ \t]+([^;]+);", server.body)]
        on = bool(MODSEC_ON.search(server.body)) or bool(re.search(r"include\s+[^;\n]*/waf/nginx/[^;\n]*\.on\.conf\s*;",server.body))
        off = bool(MODSEC_OFF.search(server.body)) or bool(re.search(r"include\s+[^;\n]*/waf/nginx/[^;\n]*\.off\.conf\s*;",server.body))
        nitroengine_on = bool(re.search(
            r"(?mi)^[ \t]*(?:include|modsecurity_rules_file)[ \t]+[^\n]*" + re.escape("nitro-rules.conf") + r"[^\n]*;", server.body))
        nitroengine_on = nitroengine_on or bool(re.search(r"include\s+[^;\n]*/waf/nginx/[^;\n]*\.on\.conf\s*;",server.body))
        out.append({
            "index": index,
            "file_index": file_index,
            "file": server.file,
            "name": server.name,
            "listen": ", ".join(listens),
            "ssl": server.has_ssl,
            "modsecurity": "on" if on else ("off" if off else "unset"),
            "modsecurity_on": on,
            "has_rules_file": bool(re.search(
                r"(?mi)^[ \t]*modsecurity_rules_file[ \t]+", server.body)),
            "nitroengine_on": nitroengine_on,
            "root": _directive(server.body, "root") or "",
        })
    return out


def _labels(servers: List[ServerBlock], limit: int = 3) -> str:
    labels: List[str] = []
    for server in servers:
        label = f"{server.file} :: server_name {server.name}"
        if label not in labels:
            labels.append(label)
    if not labels:
        return ""
    if len(labels) > limit:
        return "; ".join(labels[:limit]) + f"; +{len(labels) - limit} more"
    return "; ".join(labels)


def set_modsecurity(path, index, on, run_test=True, reload_nginx=True):
    """Turn ModSecurity on or off for one server block.

    Backup to .nitro.bak, run nginx -t, roll back on failure,
    reload nginx only after the test passes.
    """
    real = Path(path).resolve()
    if not real.is_file():
        raise FileNotFoundError(f"config file not found: {path}")
    text = real.read_text(encoding="utf-8", errors="replace")
    servers = _servers(text, str(real))
    if not (0 <= index < len(servers)):
        raise IndexError("server block index out of range")
    body = servers[index].body
    state = "on" if on else "off"

    cleaned = re.sub(r"(?m)^[ \t]*# Nitro ModSecurity \(managed by web console\)[^\n]*\n", "", body)

    def repl(m):
        return m.group(1) + "modsecurity " + state + ";"

    new_body, n_state = re.subn(r"(?mi)^([ \t]*)modsecurity[ \t]+(?:on|off)[ \t]*;", repl, cleaned, count=1)
    if n_state:
        def _mark(m):
            return MODSEC_MARKER + "\n" + m.group(1) + " "
        new_body = re.sub(r"(?m)^([ \t]*modsecurity) ", _mark, new_body, count=1)
    else:
        block = MODSEC_MARKER + "\n    modsecurity " + state + ";"
        if on:
            block += "\n    modsecurity_rules_file " + MODSEC_RULES + ";"
        block += "\n"
        lm = re.search(r"(?m)^[ \t]*listen[^\n;]*;", cleaned)
        at = lm.end() if lm else cleaned.find("{") + 1
        new_body = cleaned[:at] + "\n" + block + cleaned[at:]
    if on and "modsecurity_rules_file" not in new_body:
        new_body = new_body.replace(
            "modsecurity on;", "modsecurity on;\n    modsecurity_rules_file " + MODSEC_RULES + ";", 1)
    if not on:
        new_body = re.sub(r"(?m)^[ \t]*modsecurity_rules_file[ \t]+[^;\n]*;[^\n]*\n", "", new_body)
    new_text = text.replace(body, new_body, 1)
    if new_text == text:
        blocks = server_blocks(_servers(_strip_comments(new_text), str(real)))
        return {"ok": True, "changed": False, "on": on, "file": str(real),
                "block": blocks[index] if index < len(blocks) else {},
                "messages": ["Already in that state. Nothing changed."]}
    backup = real.with_name(real.name + ".nitro.bak")
    pre_existed = backup.exists()
    includes_note = ""
    if on:
        try:
            ensured = ensure_modsec_includes()
            if ensured.get("changed"):
                includes_note = f"wrote native CRS includes {MODSEC_RULES}"
            elif not ensured.get("ok"):
                includes_note = ("note: native CRS includes not present "
                                 f"({MODSEC_RULES}); nginx -t will show "
                                 "whether the rules file loads")
        except OSError:
            includes_note = f"note: could not write {MODSEC_RULES}"
    try:
        if not pre_existed:
            shutil.copy2(real, backup)
        real.write_text(new_text, encoding="utf-8")
    except OSError as exc:
        raise PermissionError(f"cannot write nginx config: {exc}") from exc
    messages = [f"patched {real} (backup {backup.name})", "nginx -t passed"]
    if includes_note:
        messages.append(includes_note)
    if run_test and shutil.which("nginx"):
        proc = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=60)
        output = ((proc.stdout or "") + (proc.stderr or "")).strip()
        if proc.returncode != 0:
            shutil.copy2(backup, real)
            raise RuntimeError("nginx -t failed; changes were rolled back.\n" + output)
    elif run_test:
        shutil.copy2(backup, real)
        raise RuntimeError("nginx binary not found; changes were rolled back.")
    reloaded = False
    if reload_nginx and shutil.which("nginx"):
        proc = subprocess.run(["nginx", "-s", "reload"], capture_output=True, text=True, timeout=60)
        reloaded = proc.returncode == 0
        messages.append("nginx reload requested" if reloaded
                        else "nginx -s reload failed: " + (proc.stderr or proc.stdout or "").strip())
    blocks = server_blocks(_servers(_strip_comments(new_text), str(real)))
    return {"ok": True, "changed": True, "on": on, "file": str(real),
            "block": blocks[index] if index < len(blocks) else {},
            "reloaded": reloaded, "messages": messages}


def set_nitroengine(path, index, on, run_test=True, reload_nginx=True,
                    rules_path=None):
    """Turn Nitro's own WAF engine on or off for one server block.

    Manages a marked include of Nitro's rules file (a complete,
    ModSecurity-compatible rule set). Backup, nginx -t validation and
    rollback follow the same rules as set_modsecurity.
    """
    rules = rules_path or NITROENGINE_RULES
    real = Path(path).resolve()
    if not real.is_file():
        raise FileNotFoundError(f"config file not found: {path}")
    text = real.read_text(encoding="utf-8", errors="replace")
    servers = _servers(text, str(real))
    if not (0 <= index < len(servers)):
        raise IndexError("server block index out of range")
    body = servers[index].body

    if on and NITROENGINE_MARKER in body and re.search(r"(?m)^\s*modsecurity_rules_file\s+" + re.escape(rules) + r"\s*;", body) and MODSEC_ON.search(body):
        blocks = server_blocks(_servers(_strip_comments(text), str(real)))
        return {"ok": True, "changed": False, "on": True, "file": str(real), "block": blocks[index]}
    # Remove only the marked managed fragment, including legacy invalid includes.
    pattern = (r"(?m)^[ \t]*" + re.escape(NITROENGINE_MARKER) + r"[^\n]*\n"
               r"(?:[ \t]*(?:include|modsecurity|modsecurity_rules_file)[^\n;]*;[^\n]*\n)*")
    cleaned = re.sub(pattern, "", body)
    includes_note = ""
    if on:
        # A server may have just one rules root: loading CRS twice duplicates IDs.
        if re.search(r"(?mi)^[ \t]*modsecurity_rules_file[ \t]+", cleaned):
            raise ValueError("This server already has a ModSecurity rules file. Use its existing rules configuration instead of loading a second CRS.")
        cleaned = re.sub(r"(?mi)^[ \t]*modsecurity[ \t]+(?:on|off)[ \t]*;[^\n]*\n?", "", cleaned)
        ensured = ensure_nitroengine_rules(Path(rules))
        if not ensured.get("ok"):
            raise RuntimeError("Cannot prepare Nitro rules: " + str(ensured.get("messages")))
        block = NITROENGINE_MARKER + "\n    modsecurity on;\n    modsecurity_rules_file " + rules + ";\n"
        lm = re.search(r"(?m)^[ \t]*listen[^\n;]*;", cleaned)
        at = lm.end() if lm else cleaned.find("{") + 1
        new_body = cleaned[:at] + "\n" + block + cleaned[at:]
    else:
        new_body = cleaned

    new_text = text.replace(body, new_body, 1)
    if new_text == text:
        blocks = server_blocks(_servers(_strip_comments(new_text), str(real)))
        return {"ok": True, "changed": False, "on": on, "file": str(real),
                "block": blocks[index] if index < len(blocks) else {},
                "messages": ["Already in that state. Nothing changed."]}
    backup = real.with_name(real.name + ".nitro.bak")
    pre_existed = backup.exists()
    try:
        if not pre_existed:
            shutil.copy2(real, backup)
        real.write_text(new_text, encoding="utf-8")
    except OSError as exc:
        raise PermissionError(f"cannot write nginx config: {exc}") from exc
    messages = [f"patched {real} (backup {backup.name})", "nginx -t passed"]
    if includes_note:
        messages.append(includes_note)
    if run_test and shutil.which("nginx"):
        proc = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=60)
        output = ((proc.stdout or "") + (proc.stderr or "")).strip()
        if proc.returncode != 0:
            real.write_text(text, encoding="utf-8")
            raise RuntimeError("nginx -t failed; changes were rolled back.\n" + output)
    elif run_test:
        real.write_text(text, encoding="utf-8")
        raise RuntimeError("nginx binary not found; changes were rolled back.")
    reloaded = False
    if reload_nginx and shutil.which("nginx"):
        proc = subprocess.run(["nginx", "-s", "reload"], capture_output=True, text=True, timeout=60)
        reloaded = proc.returncode == 0
        if not reloaded:
            real.write_text(text, encoding="utf-8")
            raise RuntimeError("nginx reload failed; configuration restored. " + (proc.stderr or proc.stdout or "").strip())
        messages.append("nginx reload requested" if reloaded
                        else "nginx -s reload failed: " + (proc.stderr or proc.stdout or "").strip())
    blocks = server_blocks(_servers(_strip_comments(new_text), str(real)))
    return {"ok": True, "changed": True, "on": on, "file": str(real),
            "block": blocks[index] if index < len(blocks) else {},
            "reloaded": reloaded, "messages": messages}


def _locate(check: HostCheck, servers: List[ServerBlock], http_text: str,
            http_label: str) -> str:
    """Name the file and server block(s) that a failed or warned check came from."""
    if check.status not in ("fail", "warn"):
        return ""
    cid = check.check_id

    def block_hit(pattern: str) -> str:
        hits = [s for s in servers if re.search(pattern, s.body)]
        return _labels(hits) or http_label

    if cid == "NGX-FILES":
        return ""
    if cid == "NGX-CATCHALL":
        return "all audited files (no default_server block found)"
    if cid == "NGX-WAF-BYPASS":
        return block_hit(r"(?mi)^\s*modsecurity\s+off\s*;|"
                         r"^\s*SecRule\s+REQUEST_URI[^\n]*ruleEngine=Off")
    if cid == "NGX-METHODS-WRITE":
        return block_hit(r"(?mi)^\s*limit_except[^;{]*\b(PUT|PATCH|DELETE|OPTIONS)\b")
    if cid == "NGX-XSSP":
        return block_hit(r'(?mi)^\s*add_header\s+"?X-XSS-Protection"?\s+"(?!0")[^"]*"')
    if cid in ("NGX-HEADER-RESET", "NGX-IF"):
        pattern = r"(?mi)^\s*add_header\s" if cid == "NGX-HEADER-RESET" else r"(?mi)^\s*if\s*\("
        hits = [s for s in servers
                if any(re.search(pattern, loc) for loc in s.locations)]
        return _labels(hits) or http_label
    if cid in HTTP_LEVEL:
        return http_label
    pattern = SUBJECT_PATTERNS.get(cid)
    if cid in ("NGX-TLS", "NGX-CIPHERS", "NGX-TICKETS", "NGX-CERT"):
        tls_only = [s for s in servers if s.has_ssl] or servers
        hits = [s for s in tls_only
                if not pattern or not re.search(pattern, s.body + "\n" + http_text)]
        return _labels(hits or tls_only) or http_label
    if pattern:
        hits = [s for s in servers
                if not re.search(pattern, s.body + "\n" + http_text)]
        return _labels(hits) or http_label
    return _labels(servers)


def _seconds(value: str) -> int:
    m = re.match(r"^(\d+)([smhd]?)$", value.strip())
    if not m:
        return 0
    scale = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}.get(m.group(2), 1)
    return int(m.group(1)) * scale


def build_snippet(checks: List[HostCheck]) -> str:
    directives = [(c.check_id, FIXES[c.check_id], c.title) for c in checks
                  if c.status in ("fail", "warn") and c.check_id in FIXES]
    if not directives:
        return "# No missing directive was found. Nothing to add.\n"
    text = _snippet_text(
        directives,
        "preview only; --apply writes one include per server block and skips "
        "a directive that the block already has")
    return text + "\n# Each server block needs: include " + SNIPPET_PATH + ";\n"


def _needed_fixes(check_ids: set, titles: Dict[str, str], body: str,
                  http_text: str) -> List[Tuple[str, str, str]]:
    """Return the fixes a block still needs. A present directive is skipped."""
    out: List[Tuple[str, str, str]] = []
    for check_id, fix in FIXES.items():
        if check_id not in check_ids:
            continue
        pattern = SUBJECT_PATTERNS.get(check_id)
        if pattern and re.search(pattern, _strip_comments(body) + "\n" + http_text):
            continue
        out.append((check_id, fix, titles.get(check_id, check_id)))
    return out


def _snippet_text(directives: List[Tuple[str, str, str]], scope: str) -> str:
    lines = [
        "# Nitro nginx security include (review before use).",
        f"# Scope: {scope}",
        "# Only directives the including server blocks did not already have.",
        "",
    ]
    for check_id, fix, title in directives:
        lines += [f"# {check_id}: {title}", fix, ""]
    return "\n".join(lines)


def apply_snippet(files: List[str], include_path: str = SNIPPET_PATH,
                  confirmed: bool = False, run_test: bool = True,
                  checks: Optional[List[HostCheck]] = None,
                  http_conf: Optional[str] = None) -> List[str]:
    """Add a per-block include that holds only the directives the block lacks."""
    if not confirmed:
        raise PermissionError("apply needs an explicit confirmation")
    checks = checks or []
    wanted = {c.check_id for c in checks if c.status in ("fail", "warn")}
    titles = {c.check_id: c.title for c in checks}
    http_text = ""
    if http_conf:
        source_conf = Path(http_conf)
        if source_conf.is_file():
            http_text = _strip_comments(
                source_conf.read_text(encoding="utf-8", errors="replace"))

    messages: List[str] = []
    snippet_dir = Path(include_path).parent
    stem = Path(include_path).stem
    by_key: Dict[Tuple[str, ...], Path] = {}
    written: List[Path] = []

    def snippet_for(directives: List[Tuple[str, str, str]]) -> Path:
        key = tuple(check_id for check_id, _fix, _title in directives)
        if key in by_key:
            return by_key[key]
        content = _snippet_text(directives, "every server block that includes this file")
        index = len(by_key) + 1
        while True:
            candidate = snippet_dir / f"{stem}{'' if index == 1 else f'-{index}'}.conf"
            if not candidate.exists() or candidate.read_text(encoding="utf-8", errors="replace") == content:
                break
            index += 1
        candidate.write_text(content, encoding="utf-8")
        written.append(candidate)
        by_key[key] = candidate
        return candidate

    changed: List[Path] = []
    backups: Dict[Path, Optional[str]] = {}
    try:
        snippet_dir.mkdir(parents=True, exist_ok=True)
        for name in files:
            path = Path(name)
            original = path.read_text(encoding="utf-8", errors="replace")
            edits: List[Tuple[int, Path]] = []
            offset = 0
            for server in _servers(original, str(path)):
                body = server.body
                # Rate limiting is useful on plain HTTP blocks too; the other
                # fixes are only added where TLS is in use.
                server_wanted = wanted if server.has_ssl else (wanted & {"NGX-RATELIMIT"})
                if not server_wanted:
                    continue
                start = original.find(body, offset)
                if start == -1:
                    continue
                offset = start + len(body)
                if re.search(r"(?i)include\s+\S*nitro-security[^;]*;", body):
                    messages.append(f"{path}: include already present in server_name {server.name}")
                    continue
                directives = _needed_fixes(server_wanted, titles, body, http_text)
                if not directives:
                    continue
                target = snippet_for(directives)
                listen = re.search(r"(?m)^[ \t]*listen[^\n;]*;", body)
                insert_at = start + (listen.end() if listen else body.find("{") + 1)
                edits.append((insert_at, target))
            if not edits:
                continue
            text = original
            for insert_at, target in sorted(edits, reverse=True):
                text = text[:insert_at] + f"\n    include {target};" + text[insert_at:]
            backup = path.with_name(path.name + ".nitro.bak")
            if not backup.exists():
                shutil.copy2(path, backup)
            backups[path] = str(backup)
            path.write_text(text, encoding="utf-8")
            changed.append(path)
            messages.append(f"patched {path} (backup {backup.name})")
    except OSError as exc:
        _restore(backups)
        for item in written:
            item.unlink(missing_ok=True)
        raise PermissionError(f"cannot write nginx config: {exc}") from exc

    for item in written:
        messages.append(f"wrote {item}")

    if changed and run_test and shutil.which("nginx"):
        proc = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=50)
        output = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0:
            _restore(backups)
            for item in written:
                item.unlink(missing_ok=True)
            raise RuntimeError("nginx -t failed; changes were rolled back.\n" + output.strip())
        messages.append("nginx -t passed")
    elif changed:
        messages.append("nginx was not found; run 'nginx -t' before reload")
    if changed:
        messages.append("reload with: nginx -s reload")
    return messages


def _restore(backups: Dict[Path, Optional[str]]) -> None:
    for path, backup in backups.items():
        if backup and Path(backup).exists():
            shutil.copy2(backup, path)


def audit_payload(result: Dict[str, object]) -> Dict[str, object]:
    checks = result["checks"]  # type: ignore[index]
    summary = {"total": len(checks), "pass": 0, "fail": 0, "warn": 0, "skip": 0}
    for check in checks:  # type: ignore[union-attr]
        summary[check.status] = summary.get(check.status, 0) + 1
    return {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "files": result["files"],
        "servers": result["servers"],
        "server_blocks": result.get("server_blocks", []),
        "module_loaded": result.get("module_loaded"),
        "summary": summary,
        "snippet": result["snippet"],
        "checks": [c.to_dict() for c in checks],  # type: ignore[union-attr]
    }


def certbot_installed() -> bool:
    return shutil.which("certbot") is not None


_DOMAIN_RE = re.compile(r"^(?:\*\.)?(?:(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)\.)+[A-Za-z]{2,63}$")


def certbot_nginx_plugin_available() -> bool:
    if not certbot_installed():
        return False
    try:
        proc = subprocess.run(["certbot", "plugins"], capture_output=True,
                              text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return False
    text = ((proc.stdout or "") + (proc.stderr or "")).lower()
    return "nginx" in text


def _valid_domain(domain: str) -> bool:
    domain = domain.strip()
    return bool(domain) and _DOMAIN_RE.fullmatch(domain) is not None


_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def _valid_email(email: Optional[str]) -> bool:
    if email is None:
        return True
    email = email.strip()
    return not email or _EMAIL_RE.fullmatch(email) is not None


def install_certbot() -> Dict[str, object]:
    messages: List[str] = []
    if certbot_installed() and certbot_nginx_plugin_available():
        return {"ok": True, "changed": False,
                "messages": ["certbot and its nginx plugin are already installed."]}
    if not shutil.which("apt-get"):
        return {"ok": False, "changed": False,
                "messages": ["apt-get was not found; install certbot by hand."]}
    try:
        proc = subprocess.run(["apt-get", "update"], capture_output=True, text=True, timeout=300)
        messages.append((proc.stdout or proc.stderr or "").strip()[:500])
        if proc.returncode != 0:
            return {"ok": False, "changed": False,
                    "messages": messages + ["apt-get update failed."]}
        proc = subprocess.run(
            ["apt-get", "install", "-y", "certbot", "python3-certbot-nginx"],
            capture_output=True, text=True, timeout=600)
        messages.append((proc.stdout or proc.stderr or "").strip()[:1000])
        if proc.returncode != 0:
            return {"ok": False, "changed": False,
                    "messages": messages + ["certbot install failed."]}
        return {"ok": True, "changed": True,
                "messages": messages + ["certbot installed."]}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "changed": False, "messages": [f"certbot install failed: {exc}"]}


def list_certificates() -> List[Dict[str, str]]:
    if not certbot_installed():
        return []
    try:
        proc = subprocess.run(["certbot", "certificates"], capture_output=True,
                              text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return []
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    certs: List[Dict[str, str]] = []
    current: Optional[Dict[str, str]] = None
    for line in text.splitlines():
        stripped = line.strip()
        m = re.match(r"Certificate Name:\s*(.+)", stripped)
        if m:
            if current:
                certs.append(current)
            current = {"name": m.group(1).strip()}
            continue
        if current is None:
            continue
        for key, pattern in (("domains", r"Domains:\s*(.+)"),
                             ("expiry", r"Expiry Date:\s*(.+)"),
                             ("certificate", r"Certificate Path:\s*(.+)"),
                             ("private_key", r"Private Key Path:\s*(.+)")):
            m = re.match(pattern, stripped)
            if m:
                current[key] = m.group(1).strip()
    if current:
        certs.append(current)
    return certs


def issue_certificate(domains: List[str], email: Optional[str] = None,
                     webroot: Optional[str] = None,
                     staging: bool = False) -> Dict[str, object]:
    domains = [d.strip() for d in (domains or []) if d.strip()]
    if not domains:
        return {"ok": False, "changed": False, "messages": ["No domain was given."]}
    bad = [d for d in domains if not _valid_domain(d)]
    if bad:
        return {"ok": False, "changed": False,
                "messages": [f"Invalid domain: {', '.join(bad)}"]}
    if not _valid_email(email):
        return {"ok": False, "changed": False,
                "messages": ["Invalid email address."]}
    if not certbot_installed() or (shutil.which("nginx") and not certbot_nginx_plugin_available()):
        result = install_certbot()
        if not result.get("ok"):
            return result
    if shutil.which("certbot") is None:
        return {"ok": False, "changed": False,
                "messages": ["certbot executable is not available."]}
    cmd = ["certbot"]
    use_nginx = shutil.which("nginx") is not None and certbot_nginx_plugin_available() and not webroot
    if use_nginx:
        cmd += ["--nginx"]
    else:
        root = webroot or "/var/www/html"
        if webroot and not Path(root).is_absolute():
            return {"ok": False, "changed": False,
                    "messages": ["Webroot must be an absolute path."]}
        try:
            Path(root).mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            return {"ok": False, "changed": False,
                    "messages": [f"Cannot create webroot {root}: {exc}"]}
        if not Path(root).is_dir():
            return {"ok": False, "changed": False,
                    "messages": [f"Webroot is not a directory: {root}"]}
        cmd += ["certonly", "--webroot"]
        cmd += ["-w", root]
    for domain in domains:
        cmd += ["-d", domain]
    cmd += ["--non-interactive", "--agree-tos"]
    if email:
        cmd += ["-m", email]
    else:
        cmd += ["--register-unsafely-without-email"]
    if staging:
        cmd += ["--staging"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "changed": False, "messages": [f"certbot failed: {exc}"]}
    messages = [(proc.stdout or "")[-2000:], (proc.stderr or "")[-2000:]]
    messages = [m for m in messages if m.strip()]
    if proc.returncode != 0:
        return {"ok": False, "changed": False, "messages": messages or ["certbot failed."]}
    return {"ok": True, "changed": True, "messages": messages or ["Certificate issued."]}


def renew_certificates(dry_run: bool = False) -> Dict[str, object]:
    if not certbot_installed():
        return {"ok": False, "changed": False, "messages": ["certbot is not installed."]}
    cmd = ["certbot", "renew"]
    if dry_run:
        cmd.append("--dry-run")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "changed": False, "messages": [f"renew failed: {exc}"]}
    messages = [(proc.stdout or "")[-2000:], (proc.stderr or "")[-2000:]]
    messages = [m for m in messages if m.strip()]
    return {"ok": proc.returncode == 0, "changed": proc.returncode == 0,
            "messages": messages or ["renew finished."]}


def enable_auto_renew() -> Dict[str, object]:
    messages: List[str] = []
    if shutil.which("systemctl"):
        try:
            proc = subprocess.run(["systemctl", "enable", "--now", "certbot.timer"],
                                  capture_output=True, text=True, timeout=120)
            messages.append((proc.stdout or proc.stderr or "").strip()[:1000])
            if proc.returncode == 0:
                return {"ok": True, "changed": True, "messages": messages or ["certbot.timer enabled."]}
        except (OSError, subprocess.TimeoutExpired) as exc:
            messages.append(f"systemctl failed: {exc}")
    # Fallback: drop a daily cron job.
    cron = Path("/etc/cron.d/nitro-certbot")
    try:
        cron.write_text("0 3 * * * root certbot renew --quiet\n", encoding="utf-8")
        return {"ok": True, "changed": True,
                "messages": messages + [f"wrote {cron}"]}
    except OSError as exc:
        return {"ok": False, "changed": False,
                "messages": messages + [f"Cannot enable auto-renew: {exc}"]}
