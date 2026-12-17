"""MITRE ATT&CK and lab coverage metadata for detected attack codes.

Maps Nitro live attack codes and passive network signature IDs to a MITRE
ATT&CK tactic/technique and the DVWA, OWASP Juice Shop, bWAPP and OWASP
WebGoat modules that describe the same attack class. Detection is signature
based; this metadata explains the category, it does not prove exploitation.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

# live attack code -> (MITRE ATT&CK tactic/technique, OWASP/CWE tag)
MITRE: Dict[str, Tuple[str, str]] = {
    "WEB-SQLI": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP A03 Injection · CWE-89"),
    "WEB-XSS": ("TA0002 Execution · T1059.007 JavaScript", "OWASP A03 Injection · CWE-79"),
    "WEB-TRAVERSAL": ("TA0006 Credential Access · T1003 OS Credential Dumping path", "OWASP A01 Broken Access Control · CWE-22"),
    "WEB-LFI": ("TA0006 Credential Access · T1003 OS Credential Dumping path", "OWASP A01 Broken Access Control · CWE-98"),
    "WEB-SSRF": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP A10 SSRF · CWE-918"),
    "WEB-SSRF-METADATA": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP A10 SSRF · CWE-918"),
    "WEB-CMDI": ("TA0002 Execution · T1059 Command and Scripting Interpreter", "OWASP A03 Injection · CWE-78"),
    "WEB-RCE": ("TA0002 Execution · T1059 Command and Scripting Interpreter", "OWASP A03 Injection · CWE-78"),
    "WEB-SCANNER": ("TA0043 Reconnaissance · T1595.002 Active Scanning: Vulnerability Scanning", "OWASP A05 Security Misconfiguration (probe)"),
    "WEB-XSS-SCANNER": ("TA0043 Reconnaissance · T1595 Active Scanning", "OWASP A05 Security Misconfiguration (probe)"),
    "WEB-SENSITIVE": ("TA0009 Collection · T1005 Data from Local System", "OWASP A01 Broken Access Control · CWE-200"),
    "WEB-SENSITIVE-PATH": ("TA0009 Collection · T1005 Data from Local System", "OWASP A01 Broken Access Control · CWE-538"),
    "WEB-XXE": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP A05 Security Misconfiguration · CWE-611"),
    "WEB-WEBSHELL": ("TA0003 Persistence · T1505.003 Web Shell", "OWASP A08 Software Integrity · CWE-434"),
    "WEB-SHELL": ("TA0003 Persistence · T1505.003 Web Shell", "OWASP A08 Software Integrity · CWE-434"),
    "WEB-NOSQLI": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP A03 Injection · CWE-943"),
    "WEB-SSTI": ("TA0002 Execution · T1059 Command and Scripting Interpreter", "OWASP A03 Injection · CWE-1336"),
    "WEB-DESERIAL": ("TA0002 Execution · T1059 Command and Scripting Interpreter", "OWASP A08 Integrity Failures · CWE-502"),
    "WEB-JAVA-EXEC": ("TA0002 Execution · T1059 Command and Scripting Interpreter", "OWASP A08 Integrity Failures · CWE-502"),
    "WEB-HTTP-POLLUTION": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP A01 Broken Access Control · CWE-235"),
    "WEB-PROMPT-INJECTION": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP LLM01 Prompt Injection"),
    "WEB-CSRF": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP A01 Broken Access Control · CWE-352"),
    "WEB-CAPTCHA": ("TA0040 Impact · T1499 Endpoint Denial of Service", "OWASP A07 Identification & Authentication Failures · CWE-804"),
    "WEB-AUTHZ": ("TA0005 Defense Evasion · T1078 Valid Accounts", "OWASP A01 Broken Access Control · CWE-639"),
    "WEB-REDIRECT": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP A01 Broken Access Control · CWE-601"),
    "WEB-WEAK-SESSION": ("TA0006 Credential Access · T1539 Steal Web Session Cookie", "OWASP A07 Identification & Authentication Failures · CWE-384"),
    "WEB-HONEYPOT": ("TA0043 Reconnaissance · T1595 Active Scanning", "Honeypot decoy interaction"),
    "WEB-BRUTE": ("TA0006 Credential Access · T1110.001 Brute Force: Password Guessing", "OWASP A07 Identification & Authentication Failures · CWE-307"),
    "WEB-ADMIN": ("TA0043 Reconnaissance · T1595 Active Scanning", "OWASP A07 Identification & Authentication Failures"),
    "WEB-OTHER": ("TA0043 Reconnaissance · T1595 Active Scanning", "OWASP A05 Security Misconfiguration (probe)"),
    "API-MASS-ASSIGNMENT": ("TA0005 Defense Evasion · T1562 Impair Defenses", "OWASP API6:2023 Unrestricted Access to Sensitive Business Flows"),
    "API-JWT-NONE": ("TA0005 Defense Evasion · T1550.001 Use Alternate Authentication Material: Application Access Token", "OWASP API2:2023 Broken Authentication"),
    "API-KEY-IN-URL": ("TA0006 Credential Access · T1552 Unsecured Credentials", "OWASP API2:2023 Broken Authentication"),
    "API-GRAPHQL": ("TA0043 Reconnaissance · T1595.002 Active Scanning", "OWASP API4:2023 Unrestricted Resource Consumption"),
    "API-PROP-JSON": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP API8:2023 Security Misconfiguration"),
    "API-FUNC-PROBE": ("TA0007 Discovery · T1087 Account Discovery", "OWASP API5:2023 Broken Function Level Authorization"),
    "API-RESOURCE": ("TA0007 Discovery · T1087 Account Discovery", "OWASP API1:2023 Broken Object Level Authorization"),
    "API-BOLA-PROBE": ("TA0005 Defense Evasion · T1078 Valid Accounts", "OWASP API1:2023 Broken Object Level Authorization"),
    "API-BOLA-ENUM": ("TA0007 Discovery · T1087 Account Discovery", "OWASP API1:2023 Broken Object Level Authorization"),
    "API-AUTH-BRUTE": ("TA0006 Credential Access · T1110.001 Brute Force: Password Guessing", "OWASP API2:2023 Broken Authentication"),
    "API-RATE-ABUSE": ("TA0040 Impact · T1499 Endpoint Denial of Service", "OWASP API4:2023 Unrestricted Resource Consumption"),
    "API-FUNC-BRUTE": ("TA0006 Credential Access · T1110 Brute Force", "OWASP API5:2023 Broken Function Level Authorization"),
    "API-FLOW-ABUSE": ("TA0005 Defense Evasion · T1562 Impair Defenses", "OWASP API6:2023 Unrestricted Access to Sensitive Business Flows"),
    "API-DEBUG": ("TA0009 Collection · T1005 Data from Local System", "OWASP API8:2023 Security Misconfiguration"),
    "API-METHOD": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP API8:2023 Security Misconfiguration"),
    "API-VERSION": ("TA0043 Reconnaissance · T1595.002 Active Scanning", "OWASP API9:2023 Improper Inventory Management"),
    "API-THIRDPARTY": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP API10:2023 Unsafe Consumption of APIs"),
    "AUTH-SSH-FAIL": ("TA0006 Credential Access · T1110.001 Brute Force: Password Guessing", "OWASP A07 Identification & Authentication Failures"),
    "AUTH-SSH-OK": ("TA0001 Initial Access · T1133 External Remote Services", "OWASP A07 Identification & Authentication Failures"),
    "AUTH-SSH-ROOT": ("TA0006 Credential Access · T1110 Brute Force", "OWASP A07 Identification & Authentication Failures"),
    "AUTH-SSH-INVALID": ("TA0006 Credential Access · T1110.001 Brute Force: Password Guessing", "OWASP A07 Identification & Authentication Failures"),
    "AUTH-SUDO": ("TA0004 Privilege Escalation · T1548 Abuse Elevation Control Mechanism", "OWASP A07 Identification & Authentication Failures"),
    "AUTH-PAM": ("TA0006 Credential Access · T1110 Brute Force", "OWASP A07 Identification & Authentication Failures"),
    "DB-MARIADB-AUTH": ("TA0006 Credential Access · T1110 Brute Force", "OWASP A07 Identification & Authentication Failures"),
    "DB-SQL-ERROR": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "OWASP A03 Injection"),
    "DB-MONGO-AUTH": ("TA0006 Credential Access · T1110 Brute Force", "OWASP A07 Identification & Authentication Failures"),
    "DB-MONGO-EXPOSED": ("TA0009 Collection · T1005 Data from Local System", "OWASP A05 Security Misconfiguration"),
    "F2B-BAN": ("TA0006 Credential Access · T1110 (already banned by fail2ban)", "OWASP A07 Identification & Authentication Failures"),
    "F2B-UNBAN": ("TA0006 Credential Access · T1110 (fail2ban removal)", "OWASP A07 Identification & Authentication Failures"),
    "BLACKLIST-HIT": ("TA0001 Initial Access · T1190 (threat-feed listed source)", "OWASP feed-listed hostile network"),
    "NITRO-BAN": ("TA0005 Defense Evasion · T1562 Impair Defenses (defensive block record)", "Nitro firewall block record"),
    "NET-SENSOR": ("TA0043 Reconnaissance · T1595 Active Scanning", "Passive network sensor observation"),
}

# Passive Suricata signature IDs (Nitro owned) -> (MITRE, short meaning)
NETWORK_SIDS: Dict[str, Tuple[str, str]] = {
    "9901001": ("TA0043 Reconnaissance · T1595.001 Active Scanning: IP Blocks", "TCP NULL flag scan"),
    "9901002": ("TA0043 Reconnaissance · T1595.001 Active Scanning: IP Blocks", "TCP XMAS flag scan"),
    "9901003": ("TA0043 Reconnaissance · T1595.001 Active Scanning: IP Blocks", "TCP SYN burst (possible scan)"),
    "9901004": ("TA0043 Reconnaissance · T1595.001 Active Scanning: IP Blocks", "TCP FIN scan"),
    "9901005": ("TA0043 Reconnaissance · T1595.001 Active Scanning: IP Blocks", "TCP ACK scan"),
    "9901101": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "SQL union-select URI indicator"),
    "9901102": ("TA0002 Execution · T1059.004 Unix Shell", "Shell invocation URI indicator"),
    "9901103": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "XML external file entity indicator"),
    "9901104": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "NoSQL $where sleep indicator"),
    "9901105": ("TA0002 Execution · T1059 Command and Scripting Interpreter", "Template arithmetic URI indicator"),
    "9901110": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "Cloud metadata SSRF URL indicator"),
    "9901111": ("TA0002 Execution · T1059.001 PowerShell / Java exec marker", "Java ProcessBuilder execution body indicator"),
    "9901112": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "XXE external HTTP entity indicator"),
    "9901201": ("TA0043 Reconnaissance · T1046 Network Service Discovery", "Database service inbound probe"),
    "9901202": ("TA0003 Persistence · T1505.003 Web Shell", "Web shell path probe"),
    "9901203": ("TA0043 Reconnaissance · T1595.002 Active Scanning: Vulnerability Scanning", "Vulnerability scanner user agent"),
    "9901204": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "Log4Shell JNDI lookup in URI"),
    "9901205": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "Log4Shell JNDI lookup in body"),
    "9901206": ("TA0002 Execution · T1059.004 Unix Shell", "Shellshock function definition header"),
    "9901207": ("TA0006 Credential Access · T1003 OS Credential Dumping path", "Path traversal URI indicator"),
    "9901208": ("TA0002 Execution · T1059.007 JavaScript", "Script tag in URI indicator"),
    "9901209": ("TA0002 Execution · T1059 Command and Scripting Interpreter", "Command injection URI indicator"),
    "9901210": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "SSRF internal or metadata target URL"),
    "9901211": ("TA0043 Reconnaissance · T1595.002 Active Scanning", "HTTP TRACE method probe"),
    "9901212": ("TA0043 Reconnaissance · T1046 Network Service Discovery", "Remote administration or file share probe"),
    # Inline IPS drop signatures (also alert-only in passive mode).
    "9902101": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "IPS drop: SQL union-select injection"),
    "9902102": ("TA0002 Execution · T1059.004 Unix Shell", "IPS drop: shell invocation in URI"),
    "9902103": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "IPS drop: XXE file entity"),
    "9902104": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "IPS drop: NoSQL where sleep injection"),
    "9902105": ("TA0002 Execution · T1059 Command and Scripting Interpreter", "IPS drop: template arithmetic injection"),
    "9902110": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "IPS drop: SSRF cloud metadata URL"),
    "9902111": ("TA0002 Execution · T1059.001 PowerShell / Java exec marker", "IPS drop: Java ProcessBuilder execution"),
    "9902112": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "IPS drop: XXE HTTP entity"),
    "9902201": ("TA0043 Reconnaissance · T1595.002 Active Scanning", "IPS drop: HTTP TRACE method"),
    "9902202": ("TA0003 Persistence · T1505.003 Web Shell", "IPS drop: web shell path probe"),
    "9902203": ("TA0043 Reconnaissance · T1595.002 Active Scanning: Vulnerability Scanning", "IPS drop: vulnerability scanner user agent"),
    "9902204": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "IPS drop: Log4Shell JNDI lookup in URI"),
    "9902205": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "IPS drop: Log4Shell JNDI lookup in body"),
    "9902206": ("TA0002 Execution · T1059.004 Unix Shell", "IPS drop: Shellshock function header"),
    "9902207": ("TA0006 Credential Access · T1003 OS Credential Dumping path", "IPS drop: path traversal URI"),
    "9902208": ("TA0002 Execution · T1059.007 JavaScript", "IPS drop: script tag in URI"),
    "9902209": ("TA0002 Execution · T1059 Command and Scripting Interpreter", "IPS drop: command injection URI"),
    "9902210": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "IPS drop: SSRF internal or metadata URL"),
    "9902211": ("TA0006 Credential Access · T1552 Unsecured Credentials", "IPS drop: environment or VCS metadata path probe"),
    "9902212": ("TA0006 Credential Access · T1552.001 Credentials In Files", "IPS drop: exposed backup or config dump probe"),
    "9902213": ("TA0043 Reconnaissance · T1595.002 Active Scanning", "IPS drop: exposed actuator or server status probe"),
    "9902214": ("TA0001 Initial Access · T1190 Exploit Public-Facing Application", "IPS drop: known RCE framework path probe"),
    "9902215": ("TA0043 Reconnaissance · T1595.002 Active Scanning", "IPS drop: phpMyAdmin, adminer or phpinfo path probe"),
    "9903001": ("TA0040 Impact · T1498.001 Network Denial of Service: Direct Network Flood", "IPS drop: SYN flood rate"),
    "9903002": ("TA0040 Impact · T1499.002 Endpoint Denial of Service: Service Exhaustion Flood", "IPS drop: HTTP request flood rate"),
    "9903003": ("TA0040 Impact · T1498.001 Network Denial of Service: Direct Network Flood", "IPS drop: UDP flood rate"),
    "9903004": ("TA0040 Impact · T1498.001 Network Denial of Service: Direct Network Flood", "IPS drop: ICMP echo flood rate"),
    "9903005": ("TA0040 Impact · T1499.002 Endpoint Denial of Service: Service Exhaustion Flood", "IPS drop: slow HTTP connection flood"),
}

# Signatures whose packet-only evidence can be spoofed: visible, never auto-scored.
OBSERVATION_SIDS = {9901001, 9901002, 9901003, 9901004, 9901005, 9901201, 9901211, 9901212}

_LABS = None


def _norm(code: str) -> str:
    code = str(code or "").strip()
    if code.endswith("-001"):
        code = code[:-4]
    return code


def _lab_map() -> Dict[str, List[str]]:
    global _LABS
    if _LABS is None:
        from ..dvwa import DVWA_MODULES
        from ..juice import JUICE_MODULES
        from ..bwapp import BWAPP_MODULES
        from ..webgoat import WEBGOAT_MODULES
        mapping: Dict[str, List[str]] = {}
        for lab, modules in (("DVWA", DVWA_MODULES), ("OWASP Juice Shop", JUICE_MODULES),
                             ("bWAPP", BWAPP_MODULES), ("OWASP WebGoat", WEBGOAT_MODULES)):
            for module in modules:
                for code in module.detection:
                    key = _norm(code)
                    label = f"{lab}: {module.name}"
                    rows = mapping.setdefault(key, [])
                    if label not in rows:
                        rows.append(label)
        _LABS = mapping
    return _LABS


def mitre_pair(code: str) -> Tuple[str, str]:
    """Return (MITRE tactic/technique, OWASP tag) for a live code or network ID."""
    text = str(code or "").strip()
    upper = text.upper()
    for prefix in ("NET-IDS-", "NET-OBSERVE-"):
        if upper.startswith(prefix):
            sid = upper[len(prefix):]
            hit = NETWORK_SIDS.get(sid)
            if hit:
                return hit[0], hit[1]
            if prefix == "NET-OBSERVE-":
                return "TA0043 Reconnaissance · T1595 Active Scanning", "Passive network sensor observation (spoofable packet evidence)"
            return "TA0001 Initial Access · T1190 Exploit Public-Facing Application", "Passive network IDS signature"
    key = _norm(upper)
    hit = MITRE.get(upper) or MITRE.get(key)
    if hit:
        return hit
    return "", ""


def mitre_text(code: str) -> str:
    return mitre_pair(code)[0]


def labs_for(code: str) -> List[str]:
    text = str(code or "").strip().upper()
    for prefix in ("NET-IDS-", "NET-OBSERVE-"):
        if text.startswith(prefix):
            sid = text[len(prefix):]
            hit = NETWORK_SIDS.get(sid)
            return [hit[1]] if hit else []
    return list(_lab_map().get(_norm(text), []))


def describe(code: str) -> Dict[str, object]:
    attack, tag = mitre_pair(code)
    return {"mitre": attack, "owasp": tag, "labs": labs_for(code)}
