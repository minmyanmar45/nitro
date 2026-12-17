from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .models import KILL_CHAIN, HostCheck, Incident
from .rules import API_TOP10, API_RULE_MAP


def _esc(text: str, limit: int = 120) -> str:
    clean = str(text).replace("|", "\\|").replace("\n", " ")
    return clean if len(clean) <= limit else clean[: limit - 1] + "…"


def _incident_table(incidents: List[Incident]) -> List[str]:
    lines = [
        "| Source IP | Score | Severity | Kill-chain stages | Findings | Recommended action |",
        "|---|---|---|---|---|---|",
    ]
    for inc in incidents:
        lines.append(
            f"| {inc.ip} | {inc.score} | {inc.severity} | "
            f"{', '.join(inc.stages) or '-'} | {len(inc.findings)} | {_esc(inc.recommended_action, 80)} |"
        )
    return lines


def _findings_section(incidents: List[Incident]) -> List[str]:
    lines: List[str] = []
    for inc in incidents:
        lines.append(f"### {inc.ip} - score {inc.score} ({inc.severity})")
        lines.append("")
        for finding in inc.findings:
            label = finding.owasp + (f" / {finding.api_owasp}" if finding.api_owasp else "")
            lines.append(
                f"- **{finding.title}** (`{finding.rule_id}`, {finding.severity}, "
                f"x{finding.count}, {finding.killchain}) - {label}"
            )
            if finding.evidence:
                lines.append(f"  - evidence: `{_esc(finding.evidence[0], 160)}`")
            lines.append(f"  - fix: {finding.mitigation}")
        lines.append("")
    return lines


def _killchain_section(incidents: List[Incident]) -> List[str]:
    counts: Dict[str, int] = defaultdict(int)
    rules: Dict[str, set] = defaultdict(set)
    for inc in incidents:
        for finding in inc.findings:
            counts[finding.killchain] += finding.count
            rules[finding.killchain].add(finding.rule_id)
    lines = ["| Stage | Matches | Rules |", "|---|---|---|"]
    for stage in KILL_CHAIN:
        lines.append(f"| {stage} | {counts.get(stage, 0)} | {', '.join(sorted(rules.get(stage, []))) or '-'} |")
    return lines


def _owasp_section(coverage: Dict[str, List[str]]) -> List[str]:
    if not coverage:
        return ["No OWASP-mapped findings."]
    lines = ["| OWASP item | Rules that fired |", "|---|---|"]
    for label in sorted(coverage):
        lines.append(f"| {label} | {', '.join(coverage[label])} |")
    return lines


def _coverage_from(detections: List[Any]) -> Dict[str, List[str]]:
    seen: Dict[str, List[str]] = defaultdict(list)
    for det in detections:
        for label in (det.owasp, det.api_owasp):
            if label and det.rule_id not in seen[label]:
                seen[label].append(det.rule_id)
    return dict(seen)


def _api_top10_section(coverage: Dict[str, List[str]]) -> List[str]:
    lines = [
        "Each item below is checked by signature rules or behaviour rules. ",
        "`detected` means a rule fired in this run; `covered, no hits` means a rule",
        " exists but saw nothing; `no rule` means the gap is still open.",
        "",
        "| API Top 10 (2023) item | Status | Rules |",
        "|---|---|---|",
    ]
    for item, title, _why in API_TOP10:
        label = f"{item} {title}"
        rules = API_RULE_MAP.get(label, [])
        hits = coverage.get(label, [])
        if hits:
            status = "detected"
            shown = ", ".join(sorted(hits))
        elif rules:
            status = "covered, no hits"
            shown = ", ".join(rules)
        else:
            status = "no rule"
            shown = "-"
        lines.append(f"| {label} | {status} | {shown} |")
    return lines


def _hardening_section(checks: List[HostCheck]) -> List[str]:
    if not checks:
        return ["Host hardening was not run. Run `nitro harden` to add it to the next report."]
    order = {"fail": 0, "warn": 1, "skip": 2, "pass": 3}
    lines = ["| Status | Check | Severity | Detail | Fix |", "|---|---|---|---|---|"]
    for check in sorted(checks, key=lambda c: order.get(c.status, 9)):
        lines.append(
            f"| {check.status} | {_esc(check.title, 40)} | {check.severity} | "
            f"{_esc(check.detail, 70)} | {_esc(check.remediation, 80)} |"
        )
    return lines


def _nginx_section(checks: List[HostCheck]) -> List[str]:
    if not checks:
        return ["The nginx config was not audited. Run `nitro nginx` to add it to the next report."]
    order = {"fail": 0, "warn": 1, "skip": 2, "pass": 3}
    lines = ["| Status | Check | Severity | Source | Detail | Fix |",
             "|---|---|---|---|---|---|"]
    for check in sorted(checks, key=lambda c: (order.get(c.status, 9), c.check_id)):
        lines.append(
            f"| {check.status} | {check.check_id} - {_esc(check.title, 40)} | {check.severity} | "
            f"{_esc(check.source, 60)} | {_esc(check.detail, 70)} | {_esc(check.remediation, 80)} |"
        )
    return lines


def render(analysis: Dict[str, Any], plan: Dict[str, Any],
           hardening: List[HostCheck], ai_text: str,
           meta: Dict[str, Any], nginx_checks: Optional[List[HostCheck]] = None) -> str:
    incidents: List[Incident] = analysis["incidents"]
    stats = analysis["stats"]
    coverage = analysis.get("coverage") or _coverage_from(analysis.get("detections", []))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    severity = Counter(inc.severity for inc in incidents)

    lines = [
        "# Nitro security report",
        "",
        f"Generated: {now}  ",
        f"Log source: `{meta.get('logs_dir', '-')}` ({meta.get('log_files', 0)} files)  ",
        f"Alert score: {meta.get('alert_score')} | Ban score: {meta.get('ban_score')} | "
        f"AI: {meta.get('ai_source', 'offline')}",
        "",
        "## Executive summary",
        "",
        f"- Log entries parsed: **{stats.get('entries', 0)}** "
        f"({', '.join(f'{k}={v}' for k, v in stats.get('entries_by_source', {}).items()) or 'none'})",
        f"- Detections: **{stats.get('detections', 0)}**",
        f"- Source IPs with findings: **{stats.get('incidents', 0)}**",
        "- Incidents by severity: " + (", ".join(f"{k}={v}" for k, v in severity.items())
                                      if severity else "none"),
        f"- Highest incident score: **{stats.get('top_score', 0)}**",
        f"- Response targets (score >= ban threshold): **{len(plan.get('targets', []))}**",
        "",
        "## Incidents",
        "",
    ]
    lines += _incident_table(incidents) if incidents else ["No incidents were correlated."]
    lines += ["", "## Findings", ""]
    lines += _findings_section(incidents) if incidents else ["No findings."]
    lines += ["## Cyber kill chain coverage", ""] + _killchain_section(incidents)
    lines += ["", "## OWASP coverage", ""] + _owasp_section(coverage)
    lines += ["", "## OWASP API Top 10 (2023) coverage", ""] + _api_top10_section(coverage)
    lines += ["", "## Host hardening", ""] + _hardening_section(hardening)
    lines += ["", "## Nginx configuration", ""] + _nginx_section(nginx_checks or [])
    lines += ["", "## Response plan (dry run by default)", ""]
    if plan.get("targets"):
        lines.append("Blocked candidates: " + ", ".join(f"{t['ip']} ({t['score']})" for t in plan["targets"]))
        lines.append("")
        lines.append("```bash")
        lines += plan.get("iptables", [])[:25]
        lines.append("```")
        lines.append("")
        lines.append("Generated files: `out/response/iptables.sh`, `iptables-rollback.sh`, "
                     "`fail2ban-nitro.conf`, `fail2ban-ban.sh`, `modsecurity-nitro.conf`.")
    else:
        lines.append("No source IP reached the ban threshold. No firewall change is proposed.")
    lines += ["", "## AI analysis", "", ai_text.strip(), ""]
    lines += [
        "## Notes and limits",
        "",
        "- Detections come from log patterns and behaviour. A match is an indicator, not proof of compromise.",
        "- The agent reads logs only. It does not change iptables, fail2ban or ModSecurity unless you apply the generated files.",
        "- Keep the OWASP CRS rules updated and ship logs to a central store so an attacker cannot delete them locally.",
        "",
    ]
    return "\n".join(lines) + "\n"
