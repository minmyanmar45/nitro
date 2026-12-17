from __future__ import annotations

import shlex
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .models import Incident

FAMILY_MODSEC = {
    "sqli": ("ARGS", r"(?i)(union\s+select|or\s+1=1|sleep\(|information_schema)"),
    "nosqli": ("ARGS", r"(?i)\$(?:ne|gt|where|regex)"),
    "xss": ("ARGS", r"(?i)(<script|javascript:|onerror\s*=)"),
    "traversal": ("REQUEST_URI", r"(?i)(\.\./|%2e%2e)"),
    "lfi": ("ARGS", r"(?i)(php|data|expect|phar)://"),
    "cmdi": ("ARGS", r"(?i)(;|\||&&)\s*(wget|curl|bash|sh|nc)\b"),
    "ssrf": ("ARGS", r"(?i)(169\.254\.169\.254|metadata\.google\.internal)"),
    "webshell": ("REQUEST_URI", r"(?i)(shell|cmd|c99|r57)\.(php|jsp|aspx)"),
    "scanner": ("REQUEST_HEADERS:User-Agent", r"(?i)(sqlmap|nikto|nmap|gobuster|nuclei)"),
    "mass_assignment": ("ARGS", r"(?i)(is_admin|isadmin|is_verified)=(true|1)"),
    "jwt_abuse": ("REQUEST_HEADERS:Authorization", r"(?i)eyJhbGciOiJub25lIn0"),
    "func_level": ("REQUEST_URI", r"(?i)/api/(v\d+/)?(admin|internal|manage|staff)/"),
    "api_debug": ("ARGS", r"(?i)(debug|trace|verbose)=(1|true|on)"),
    "deprecated_api": ("REQUEST_URI", r"(?i)/api/(v0|beta|legacy|old|test|internal|staging)/"),
    "third_party_url": ("ARGS", r"(?i)(callback|webhook|redirect|url|fetch)=https?://"),
    "resource_abuse": ("ARGS", r"(?i)(limit|per_page|page_size|size)=[1-9]\d{3,}"),
    "business_flow": ("REQUEST_URI", r"(?i)/(checkout|purchase|otp|redeem|reserve)\b"),
    "csrf": ("ARGS", r"(?i)(password_new|password_conf|new_password)="),
    "captcha_bypass": ("ARGS", r"(?i)(step=2|g-recaptcha-response=(x|1|test))\b"),
    "authz_bypass": ("REQUEST_URI", r"(?i)/(authbypass|change_user_details)"),
    "open_redirect": ("REQUEST_URI", r"(?i)[?&](redirect|next|return|dest|url)=(https?:)?//"),
    "weak_session": ("REQUEST_HEADERS:Cookie", r"(?i)(dvwasession|phpsessid)=[0-9]{1,8}\b"),
    "honeypot": ("REQUEST_URI", r"(?i)/admin-trap\b"),
}

FAMILY_FAIL2BAN = {
    "sqli": r"union\s+select|or\s+1=1",
    "xss": r"<script|javascript:",
    "traversal": r"\.\./",
    "cmdi": r";\s*(wget|curl|bash)",
    "scanner": r"(sqlmap|nikto|nmap|gobuster|nuclei)",
    "webshell": r"(shell|cmd|c99|r57)\.(php|jsp)",
}


def _stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def build_plan(incidents: List[Incident], cfg: Dict[str, Any]) -> Dict[str, Any]:
    threshold = int(cfg["thresholds"].get("ban_score", 55))
    limit = int(cfg["response"].get("max_bans_per_run", 25))
    ban_seconds = int(cfg["response"].get("ban_seconds", 3600))
    jail = str(cfg["response"].get("fail2ban_jail", "nitro-manual"))

    targets = [i for i in incidents if i.score >= threshold][:limit]
    families: Dict[str, List[str]] = {}
    for incident in incidents:
        for finding in incident.findings:
            families.setdefault(finding.family, []).append(finding.rule_id)

    iptables: List[str] = []
    rollback: List[str] = []
    for incident in targets:
        comment = f"nitro ip={incident.ip} score={incident.score} {_stamp()}"[:240]
        for table in ("iptables", "ip6tables"):
            if table == "ip6tables" and ":" not in incident.ip:
                continue
            if table == "iptables" and ":" in incident.ip:
                continue
            iptables.append(
                f"{table} -I INPUT -s {shlex.quote(incident.ip)} -j DROP "
                f'-m comment --comment {shlex.quote(comment)}'
            )
            rollback.append(
                f"{table} -D INPUT -s {shlex.quote(incident.ip)} -j DROP "
                f'-m comment --comment {shlex.quote(comment)}'
            )

    fail2ban_lines = [
        "[Definition]",
        'datepattern = {^LN-BEG}',
        "failregex = ^<HOST> .*(union select|or 1=1|<script|\\.\\./)",
        '            ^<HOST> .*"POST [^"]*/(brute|login|signin|sign-in|auth|session|token)(/|\\.php|\\?|")',
        "ignoreregex =",
    ]
    fail2ban_jail = [
        f"[{jail}]",
        "enabled = true",
        "filter = nitro-web",
        "logpath = /var/log/nginx/access.log",
        f"maxretry = 1",
        f"bantime = {ban_seconds}",
        "findtime = 600",
        "action = iptables-multiport[name=nitro, port=\"http,https\", protocol=tcp]",
        "",
    ]

    modsec_rules = [
        "# Nitro generated rules - review before enabling.",
        "# Requires the OWASP Core Rule Set (CRS) for full coverage.",
        'SecRuleEngine On',
        'SecRequestBodyAccess On',
        'Include /etc/modsecurity/crs/crs-setup.conf',
        'Include /etc/modsecurity/crs/rules/*.conf',
        "",
    ]
    rid = 910000
    if targets:
        ips = " ".join(i.ip for i in targets if ":" not in i.ip)
        if ips:
            modsec_rules.append(
                f'SecRule REMOTE_ADDR "@ipMatch {ips}" '
                f'"id:{rid},phase:1,deny,status:403,log,msg:\'Nitro blocked source IP\'"'
            )
            rid += 1
    for family, rule_ids in sorted(families.items()):
        spec = FAMILY_MODSEC.get(family)
        if not spec:
            continue
        target, rx = spec
        modsec_rules.append(
            f'SecRule {target} "@rx {rx}" '
            f'"id:{rid},phase:2,deny,status:403,log,'
            f"msg:'Nitro {family} signature',tag:'nitro/{family}'\""
        )
        rid += 1

    f2b_script = [f"# Ban detected sources in fail2ban jail {jail}"]
    for incident in targets:
        f2b_script.append(f"fail2ban-client set {jail} banip {shlex.quote(incident.ip)}")

    return {
        "generated_at": _stamp(),
        "threshold": threshold,
        "targets": [{"ip": i.ip, "score": i.score, "severity": i.severity} for i in targets],
        "families": {k: sorted(set(v)) for k, v in families.items()},
        "iptables": iptables,
        "rollback": rollback,
        "fail2ban_filter": "\n".join(fail2ban_lines) + "\n",
        "fail2ban_jail": "\n".join(fail2ban_jail),
        "fail2ban_script": "\n".join(f2b_script) + "\n",
        "modsecurity": "\n".join(modsec_rules) + "\n",
        "ban_seconds": ban_seconds,
    }


def write_plan(out_dir: Path, plan: Dict[str, Any]) -> List[str]:
    resp = out_dir / "response"
    resp.mkdir(parents=True, exist_ok=True)
    header = (
        "#!/usr/bin/env bash\n"
        "# DRY RUN OUTPUT - generated by Nitro. Review before you run it.\n"
        f"# Generated: {plan['generated_at']}\n"
        "# Apply with: sudo bash iptables.sh   (rollback: sudo bash iptables-rollback.sh)\n"
        "set -euo pipefail\n\n"
    )
    files: List[str] = []

    def _write(name: str, body: str, executable: bool = False) -> None:
        path = resp / name
        path.write_text(body, encoding="utf-8")
        if executable:
            path.chmod(0o755)
        files.append(str(path))

    _write("iptables.sh", header + "\n".join(plan["iptables"]) + "\n", True)
    _write("iptables-rollback.sh", header + "\n".join(plan["rollback"]) + "\n", True)
    _write("fail2ban-nitro.conf", plan["fail2ban_jail"], False)
    _write("fail2ban-filter.conf", plan["fail2ban_filter"], False)
    _write("fail2ban-ban.sh",
           "#!/usr/bin/env bash\nset -euo pipefail\n\n" + plan["fail2ban_script"], True)
    _write("modsecurity-nitro.conf",
           f"# Generated {plan['generated_at']}\n" + plan["modsecurity"], False)
    return files


def apply_iptables(commands: List[str], confirmed: bool = False) -> List[str]:
    """Run iptables commands only when the operator confirmed and is root."""
    import os

    if not confirmed:
        raise PermissionError("apply requires explicit confirmation")
    if os.geteuid() != 0:
        raise PermissionError("apply requires root")
    if not shutil.which("iptables"):
        raise RuntimeError("iptables not found")
    results: List[str] = []
    for cmd in commands:
        argv = cmd.split()
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=20)
        results.append(f"{cmd} -> exit {proc.returncode}")
        if proc.returncode != 0:
            results.append(proc.stderr.strip())
    return results
