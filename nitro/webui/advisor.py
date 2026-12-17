"""Advice engine and the security AI assistant."""
from __future__ import annotations

import json
import re
import time
import urllib.error
from typing import Any, Dict, List

from .. import ai
from ..config import load_config
from .store import Store

SYSTEM_PROMPT = (
    "You are Nitro, a defensive cyber security adviser for a small Ubuntu host "
    "with nginx, PHP, MariaDB and a web application. You get the live host state and "
    "attack summary. Answer in the user's language. Give short, practical steps. Use "
    "OWASP Top 10 (2021), OWASP API Top 10 (2023) and the kill chain when they fit. "
    "Never suggest attacking a third party. If you are not sure, say so."
)

KNOWLEDGE: List[Dict[str, Any]] = [
    {"keys": ["ssh", "brute", "password login"],
     "title": "Hardening SSH",
     "text": ("1. Use keys only: set PasswordAuthentication no and PermitRootLogin no in "
              "/etc/ssh/sshd_config.\n2. Allow only your admin IP in the firewall.\n"
              "3. Keep fail2ban on the sshd jail.\n4. Check 'lastb' for failed logins.")},
    {"keys": ["fail2ban", "ban", "block"],
     "title": "Blocking an attacker",
     "text": ("1. Open the Sources tab and press Block on the IP. The block goes into the "
              "NITRO iptables chain.\n2. Keep dry run off for real blocks.\n"
              "3. Set a long duration for repeat sources.\n4. Sync the blacklist feeds so "
              "known bad IPs are blocked before they attack.")},
    {"keys": ["backup", "ransomware", "restore"],
     "title": "Backups against ransomware",
     "text": ("1. Keep 3 copies, on 2 media, with 1 off site.\n2. Keep one copy offline or "
              "immutable. Ransomware encrypts mounted backups too.\n3. Test a restore every "
              "month.\n4. Keep the database dump encrypted.")},
    {"keys": ["sql", "injection", "sqli"],
     "title": "SQL injection",
     "text": ("1. Use prepared statements for every query.\n2. Validate input types.\n"
              "3. Give the app database user only the rights it needs.\n4. Keep ModSecurity "
              "with the CRS on, and watch the blocked events in this console.")},
    {"keys": ["xss", "content security", "csp"],
     "title": "Cross-site scripting",
     "text": ("1. Escape output by context.\n2. Send a strict Content-Security-Policy "
              "header.\n3. Use HttpOnly and Secure cookies.\n4. Keep X-Content-Type-Options: "
              "nosniff.")},
    {"keys": ["cve", "patch", "update", "vulnerab"],
     "title": "Patching known vulnerabilities",
     "text": ("1. Run the Vulnerabilities tab scan.\n2. Patch nginx, OpenSSL, OpenSSH and "
              "the database first.\n3. Turn on unattended-upgrades for the security pocket.\n"
              "4. Reboot when the kernel changes, then rescan.")},
    {"keys": ["mfa", "2fa", "login", "admin"],
     "title": "Protecting the admin account",
     "text": ("1. Use a long unique password for each admin.\n2. Add MFA on the login "
              "route when the app supports it.\n3. Limit the login page to known IPs if you "
              "can.\n4. Keep one admin per person, never a shared login.")},
    {"keys": ["ddos", "flood", "traffic"],
     "title": "Flood and denial of service",
     "text": ("1. Set limit_req and limit_conn in nginx.\n2. Cap client_max_body_size.\n"
              "3. Block a country or a network in this console when the flood has one "
              "source region.\n4. Ask the provider for upstream filtering for big floods.")},
    {"keys": ["log", "detect", "monitor"],
     "title": "Watching the logs",
     "text": ("1. The Attacks tab reads the nginx, auth and fail2ban logs every few "
              "seconds.\n2. Sort by severity and look at new source countries.\n"
              "3. Export a finding from the report job for the weekly review.")},
    {"keys": ["phishing", "email"],
     "title": "Phishing",
     "text": ("1. Check the sender address, not the display name.\n2. Do not open links "
              "from unexpected mail; type the site name yourself.\n3. Report the mail, then "
              "reset the password from a clean device if you clicked.\n4. Turn on MFA.")},
    {"keys": ["waf", "modsecurity"],
     "title": "Web application firewall",
     "text": ("1. Install libnginx-mod-http-modsecurity and the CRS rules.\n2. Load the "
              "module in nginx.conf and set modsecurity on in each server block.\n"
              "3. Start in DetectionOnly, fix false positives, then set On.\n"
              "4. Read the audit log for blocked requests.")},
]

AREA_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def advice(store: Store, state: Dict[str, Any]) -> List[Dict[str, str]]:
    """Turn live state into a short, ordered action list."""
    tips: List[Dict[str, str]] = []

    def add(area: str, severity: str, title: str, why: str, action: str) -> None:
        tips.append({"area": area, "severity": severity, "title": title,
                     "why": why, "action": action})

    tools = state.get("tools") or {}
    if not tools.get("ufw_active") and not tools.get("iptables"):
        add("firewall", "critical", "No host firewall is active",
            "Every port that listens is reachable from the internet.",
            "Enable ufw: sudo ufw allow OpenSSH && sudo ufw enable")
    # Fail2ban is now a native Nitro capability; no external daemon is required.
    if not tools.get("modsecurity"):
        add("waf", "medium", "No ModSecurity module (optional)",
            "Nitro's native detection and firewall banning still protect the host. "
            "ModSecurity adds an inline WAF layer if installed.",
            "Optional: install libnginx-mod-http-modsecurity and the CRS, then set modsecurity on.")
    security_pending = int(state.get("security_pending") or 0)
    if security_pending:
        add("patching", "high", f"{security_pending} security update(s) pending",
            "Known flaws stay open until the packages are updated.",
            "Run: sudo apt-get update && sudo apt-get upgrade")
    if tools.get("reboot_required"):
        add("patching", "medium", "A reboot is required",
            "The running kernel or library is still the old one.",
            "Schedule a reboot, then rescan the vulnerabilities.")
    if tools.get("ssh_password_auth"):
        add("ssh", "high", "SSH accepts passwords",
            "A stolen or guessed password is enough to log in.",
            "Set PasswordAuthentication no, then reload sshd.")
    if tools.get("ssh_root_login"):
        add("ssh", "medium", "SSH root login is allowed",
            "A brute-force on root can succeed.",
            "Set PermitRootLogin no and use a normal user with sudo.")
    if not tools.get("apparmor"):
        add("host", "medium", "AppArmor is not enforcing",
            "A compromised service can read more of the host.",
            "Enable AppArmor and enforce the profiles for nginx and the database.")
    agent_mode = str(store.setting("agent_mode", "auto") or "auto").lower()
    if agent_mode == "off":
        add("response", "medium", "Agent automatic response is off",
            "Critical attacks are scored and logged, but the agent writes no rule.",
            "Open AI agent and select detect, then auto, after you check the dry-run log.")
    elif agent_mode == "detect":
        add("response", "low", "Agent is in detect mode",
            "Decisions are recorded, but no firewall rule is written.",
            "Review recent decisions, then select auto when the scores look right.")
    if not store.get_bool("dry_run", False):
        add("response", "low", "Live blocking is on",
            "Blocks now change the host firewall.",
            "Check the ban list each day and keep a rollback path.")
    if not store.list_feeds():
        add("intel", "medium", "No blacklist feed was synced",
            "Known bad IPs are not blocked before they attack.",
            "Open Blacklists and press Sync.")

    hardening = (state.get("hardening") or {}).get("checks") or []
    for check in hardening[:4]:
        if check.get("status") == "fail":
            add("hardening", check.get("severity", "medium"), check.get("title", "Host check"),
                check.get("detail", ""), check.get("remediation", ""))

    nginx_checks = (state.get("nginx") or {}).get("checks") or []
    for check in nginx_checks[:3]:
        add("nginx", check.get("severity", "medium"), "nginx: " + check.get("title", "check"),
            check.get("detail", ""), check.get("remediation", ""))

    cves = state.get("cves") or []
    critical = [c for c in cves if c.get("priority") == "high"][:3]
    for cve in critical:
        add("patching", "high", f"{cve['package']} has a security fix available",
            f"{cve.get('cve') or 'Security notice'} {cve.get('summary', '')}".strip(),
            "Run: sudo apt-get install " + cve["package"])

    if not cves and not security_pending:
        add("patching", "info", "No pending security fix was found",
            "The package list had no security update at the last scan.",
            "Rescan after 'apt update', and keep the interval under one week.")

    tips.sort(key=lambda t: AREA_ORDER.get(t["severity"], 9))
    return tips


def _live_context(store: Store, state: Dict[str, Any]) -> Dict[str, Any]:
    summary = store.summary(time.time() - 3600 * 24)
    return {
        "host": (state.get("os") or {}).get("name", ""),
        "open_ports": [f"{p['proto']}/{p['port']} {p['process']}" for p in
                       (state.get("ports") or [])[:15]],
        "tools": {k: v for k, v in (state.get("tools") or {}).items()
                  if k in ("ufw_active", "fail2ban_active", "modsecurity",
                           "ssh_password_auth", "ssh_root_login", "reboot_required")},
        "attacks_24h": summary["by_attack"][:8],
        "countries_24h": summary["by_country"][:8],
        "banned_now": [b["ip"] for b in store.list_bans()[:15]],
        "pending_security_updates": state.get("security_pending", 0),
        "cves": [f"{c['package']} {c.get('cve') or 'security update'}"
                 for c in (state.get("cves") or [])[:10]],
        "hardening_failures": [c["title"] for c in
                               (state.get("hardening") or {}).get("checks", [])
                               if c.get("status") == "fail"][:8],
        "priorities": [{"severity": t["severity"], "title": t["title"],
                        "action": t["action"]} for t in advice(store, state)[:6]],
    }


def offline_answer(question: str, context: Dict[str, Any]) -> str:
    low = question.lower()
    hits = [item for item in KNOWLEDGE if any(k in low for k in item["keys"])]
    lines: List[str] = []
    if hits:
        for item in hits[:2]:
            lines.append(f"## {item['title']}")
            lines.append(item["text"])
            lines.append("")
    priorities = context.get("priorities") or []
    if any(k in low for k in ("fix", "first", "priority", "should", "recommend",
                              "what to", "action")):
        lines.append("## Fix first")
        if priorities:
            for item in priorities[:6]:
                lines.append(f"- [{item['severity']}] {item['title']}: {item['action']}")
        else:
            lines.append("No urgent action was found. Keep watching the console.")
        lines.append("")
    attacks = context.get("attacks_24h") or []
    if any(k in low for k in ("attack", "activity", "log", "what happened", "status")):
        lines.append("## Live state")
        if attacks:
            lines.append("Top attacks in the last 24 hours: " + ", ".join(
                f"{a['attack']} ({a['n']})" for a in attacks[:5]) + ".")
        else:
            lines.append("No attack was recorded in the last 24 hours.")
        if context.get("banned_now"):
            lines.append("Blocked now: " + ", ".join(context["banned_now"]) + ".")
        lines.append("")
    if not lines:
        lines.append("## General advice")
        lines.append("1. Patch the security updates first. Run: sudo apt-get update && "
                     "sudo apt-get upgrade")
        lines.append("2. Keep the firewall on and allow only the ports you need.")
        lines.append("3. Keep fail2ban and ModSecurity on, and watch this console each day.")
        lines.append("4. Keep one offline backup and test a restore each month.")
        lines.append("")
        lines.append("Ask about SSH, backups, patches, SQL injection, XSS, phishing, "
                     "the WAF or a blocked IP for more detail. Add an AI key in Settings "
                     "for free-form answers.")
    return "\n".join(lines).strip()


def ask(store: Store, question: str, state: Dict[str, Any],
        cfg: Dict[str, Any]) -> Dict[str, Any]:
    context = _live_context(store, state)
    if ai.is_available(cfg):
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "Host state:\n" + json.dumps(context, indent=2) +
                                        "\n\nQuestion:\n" + question[:4000]},
        ]
        try:
            return {"source": "llm", "answer": ai._post(messages, cfg)}
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
                KeyError, json.JSONDecodeError, OSError) as exc:
            return {"source": "offline",
                    "answer": f"AI call failed ({type(exc).__name__}).\n\n" +
                              offline_answer(question, context)}
    return {"source": "offline", "answer": offline_answer(question, context)}


def config() -> Dict[str, Any]:
    return load_config()
