from __future__ import annotations

import re
from datetime import datetime, timezone
from collections import defaultdict
from typing import Any, DefaultDict, Dict, List, Optional
from urllib.parse import unquote, unquote_plus

from .models import (
    KILL_CHAIN,
    SEVERITY_RANK,
    SEVERITY_SCORE,
    Detection,
    Incident,
    LogEntry,
)
from .rules import COMPILED, RULES, Rule
from .risk import evidence_score

SSH_FAIL_LINE = re.compile(r"(?i)(?:Failed password|Invalid user)\b")
LOGIN_PATH = re.compile(r"(?i)/(?:login|signin|auth|token|session|oauth)")
PRIV_PATH = re.compile(r"(?i)/api/(?:v\d+/)?(?:admin|internal|manage|management|superuser|staff)(?:/|\?|$)")
FLOW_PATH = re.compile(
    r"(?i)/(?:checkout|purchase|buy|tickets?|reserve|redeem|coupon|otp|verify|signup|"
    r"register|password-reset|reset-password)(?:/|\?|$)"
)
OBJ_PATH = re.compile(r"(?i)^(/api/[^?\s]*?)/(?:me|\d{1,9})$")
# Login and brute-force forms answer 200 on a failed try, so match the path.
BRUTE_PATH = re.compile(r"(?i)/(?:brute|login|signin|sign-in|auth|session|token)(?:/|\.php|\?|$)")


def _longest_run(values) -> int:
    """Longest run of consecutive integers, for ID enumeration detection."""
    nums = sorted(set(values))
    best = cur = 0
    prev = None
    for n in nums:
        cur = cur + 1 if prev is not None and n == prev + 1 else 1
        best = max(best, cur)
        prev = n
    return best


def haystack(entry: LogEntry) -> str:
    parts: List[str] = []
    if entry.path:
        decoded = unquote(entry.path)
        parts.extend([entry.path, decoded, unquote(decoded), unquote_plus(entry.path)])
    if entry.user_agent:
        parts.append(entry.user_agent)
    if entry.method:
        parts.append(entry.method)
    parts.append(entry.message)
    return " ".join(parts)


def _merge(target: Dict[Any, Detection], key: Any, entry: LogEntry,
           rule: Rule, match: str) -> None:
    ev = match[:180]
    det = target.get(key)
    if det is None:
        target[key] = Detection(
            rule_id=rule.id,
            title=rule.title,
            family=rule.family,
            severity=rule.severity,
            owasp=rule.owasp,
            api_owasp=rule.api_owasp,
            killchain=rule.killchain,
            source_ip=entry.ip,
            first_seen=entry.ts or None,
            last_seen=entry.ts or None,
            evidence=[ev],
            count=1,
            mitigation=rule.mitigation,
        )
        return
    det.count += 1
    det.last_seen = entry.ts or det.last_seen
    if ev not in det.evidence and len(det.evidence) < 4:
        det.evidence.append(ev)


def match_rules(entries: List[LogEntry]) -> List[Detection]:
    found: Dict[Any, Detection] = {}
    for entry in entries:
        text = haystack(entry)
        for rule in RULES:
            if entry.source not in rule.sources:
                continue
            for pattern in COMPILED[rule.id]:
                m = pattern.search(text)
                if m:
                    _merge(found, (rule.id, entry.ip), entry, rule, m.group(0))
                    break
    return list(found.values())


def _custom(rule_id: str, title: str, family: str, severity: str, owasp: str,
            api: str, stage: str, ip: Optional[str], count: int,
            evidence: List[str], mitigation: str,
            first: Optional[str] = None, last: Optional[str] = None) -> Detection:
    return Detection(
        rule_id=rule_id,
        title=title,
        family=family,
        severity=severity,
        owasp=owasp,
        api_owasp=api,
        killchain=stage,
        source_ip=ip,
        first_seen=first,
        last_seen=last,
        evidence=evidence[:4],
        count=count,
        mitigation=mitigation,
    )


def _event_epoch(value: str) -> Optional[float]:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            dt = datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            return None
    return dt.replace(tzinfo=dt.tzinfo or timezone.utc).timestamp()


def behavioral(entries: List[LogEntry], cfg: Dict[str, Any]) -> List[Detection]:
    # Time limits apply independently to each IP. Historical reports remain
    # reproducible: their clock is log time, not the machine's current clock.
    seconds = max(1, int(cfg.get("detection", {}).get("window_minutes", 60))) * 60
    timed = [(entry, _event_epoch(entry.ts)) for entry in entries]
    latest: Dict[str, float] = {}
    for entry, epoch in timed:
        if entry.ip and epoch is not None:
            latest[entry.ip] = max(latest.get(entry.ip, epoch), epoch)
    entries = [entry for entry, epoch in timed if epoch is not None and
               (not entry.ip or epoch >= latest.get(entry.ip, epoch) - seconds)]
    entries.sort(key=lambda entry: _event_epoch(entry.ts) or 0)
    return _behavioral_window(entries, cfg)


def _behavioral_window(entries: List[LogEntry], cfg: Dict[str, Any]) -> List[Detection]:
    limits = cfg.get("detection", {})
    ssh_threshold = int(limits.get("ssh_fail_threshold", 5))
    api_auth = int(limits.get("api_auth_fail_threshold", 10))
    api_429 = int(limits.get("api_429_threshold", 40))
    enum_404 = int(limits.get("enum_404_threshold", 25))
    obj_enum = int(limits.get("object_enum_threshold", 6))
    func_probe = int(limits.get("func_probe_threshold", 5))
    flow_abuse = int(limits.get("sensitive_flow_threshold", 15))
    brute_tries = int(limits.get("brute_threshold", 8))

    out: List[Detection] = []
    ssh_fail: DefaultDict[str, List[LogEntry]] = defaultdict(list)
    auth_401: DefaultDict[str, List[LogEntry]] = defaultdict(list)
    login_fail: DefaultDict[str, List[LogEntry]] = defaultdict(list)
    rate_429: DefaultDict[str, int] = defaultdict(int)
    not_found: DefaultDict[str, set] = defaultdict(set)
    priv_denied: DefaultDict[str, List[LogEntry]] = defaultdict(list)
    flow_hits: DefaultDict[str, List[LogEntry]] = defaultdict(list)
    obj_ids: DefaultDict[str, DefaultDict[str, set]] = defaultdict(
        lambda: defaultdict(set))
    brute_hits: DefaultDict[Any, List[LogEntry]] = defaultdict(list)

    for entry in entries:
        if entry.source == "auth" and entry.ip and SSH_FAIL_LINE.search(entry.message):
            ssh_fail[entry.ip].append(entry)
        if entry.source == "web" and entry.ip:
            if entry.status == 429:
                rate_429[entry.ip] += 1
            if entry.status == 404 and entry.path:
                not_found[entry.ip].add(entry.path.split("?")[0])
            if entry.status in (401, 403) and entry.path:
                auth_401[entry.ip].append(entry)
                if LOGIN_PATH.search(entry.path):
                    login_fail[entry.ip].append(entry)
                if PRIV_PATH.search(entry.path):
                    priv_denied[entry.ip].append(entry)
            if (entry.path and FLOW_PATH.search(entry.path)
                    and (entry.method or "").upper() in ("POST", "PUT", "PATCH")):
                flow_hits[entry.ip].append(entry)
            if (entry.path and (entry.method or "").upper() in ("POST", "PUT")
                    and BRUTE_PATH.search(entry.path) and entry.status != 404):
                brute_hits[(entry.ip, entry.path.split("?")[0])].append(entry)
            if entry.path:
                clean = entry.path.split("?")[0]
                obj = OBJ_PATH.match(clean)
                if obj and clean.rsplit("/", 1)[-1].isdigit():
                    obj_ids[entry.ip][obj.group(1)].add(int(clean.rsplit("/", 1)[-1]))

    for ip, items in ssh_fail.items():
        if len(items) >= ssh_threshold:
            users = sorted({e.user for e in items if e.user})[:5]
            out.append(_custom(
                "AUTH-SSH-BRUTE-001",
                "SSH brute-force from single source",
                "ssh_brute",
                "high",
                "A07:2021 Identification and Authentication Failures",
                "",
                "Exploitation",
                ip,
                len(items),
                [f"{len(items)} failed SSH logins; users: {', '.join(users) or 'unknown'}"],
                "Block the IP, disable password auth, and require keys or a VPN.",
                items[0].ts or None,
                items[-1].ts or None,
            ))

    for (ip, path), items in brute_hits.items():
        if len(items) >= brute_tries:
            out.append(_custom(
                "WEB-BRUTE-001",
                "Repeated login or brute-force form posts",
                "auth_brute",
                "high",
                "A07:2021 Identification and Authentication Failures",
                "API2:2023 Broken Authentication",
                "Exploitation",
                ip,
                len(items),
                [f"{len(items)} POSTs to {path}"],
                "Rate-limit the form, add a CAPTCHA and lock the account, then block the source.",
                items[0].ts or None,
                items[-1].ts or None,
            ))

    for ip, items in login_fail.items():
        if len(items) >= max(5, api_auth // 2):
            out.append(_custom(
                "API-AUTH-BRUTE-001",
                "Credential stuffing against login endpoint",
                "auth_brute",
                "high",
                "A07:2021 Identification and Authentication Failures",
                "API2:2023 Broken Authentication",
                "Exploitation",
                ip,
                len(items),
                [f"{len(items)} rejected logins on {items[0].path}"],
                "Rate-limit the login route, add MFA, and block the source after repeated failures.",
                items[0].ts or None,
                items[-1].ts or None,
            ))

    for ip, items in auth_401.items():
        distinct = {e.path.split("?")[0] for e in items if e.path}
        non_login = [e for e in items if e.path and not LOGIN_PATH.search(e.path)]
        if len(non_login) >= api_auth and len(distinct) >= 5:
            out.append(_custom(
                "API-BOLA-PROBE-001",
                "Object-level authorization probing",
                "bola_probe",
                "high",
                "A01:2021 Broken Access Control",
                "API1:2023 Broken Object Level Authorization",
                "Reconnaissance",
                ip,
                len(non_login),
                [f"{len(non_login)} requests got 401/403 over {len(distinct)} paths"],
                "Enforce per-object authorization checks, add rate limits, and log object IDs.",
                non_login[0].ts or None,
                non_login[-1].ts or None,
            ))

    for ip, count in rate_429.items():
        if count >= api_429:
            out.append(_custom(
                "API-RATE-ABUSE-001",
                "Sustained rate-limit abuse",
                "rate_abuse",
                "medium",
                "A04:2021 Insecure Design",
                "API4:2023 Unrestricted Resource Consumption",
                "Exploitation",
                ip,
                count,
                [f"{count} responses with HTTP 429"],
                "Lower per-IP quotas, add quotas per account, and block the source at the edge.",
            ))

    for ip, paths in not_found.items():
        if len(paths) >= enum_404:
            out.append(_custom(
                "RECON-ENUM-001",
                "Path or asset enumeration",
                "enumeration",
                "low",
                "A05:2021 Security Misconfiguration",
                "API9:2023 Improper Inventory Management",
                "Reconnaissance",
                ip,
                len(paths),
                [f"{len(paths)} distinct paths returned 404"],
                "Serve a uniform 404 page, rate-limit unknown paths, and block persistent scanners.",
            ))

    for ip, items in priv_denied.items():
        if len(items) >= func_probe:
            routes = sorted({e.path.split("?")[0] for e in items if e.path})[:4]
            out.append(_custom(
                "API-FUNC-BRUTE-001",
                "Repeated denied calls to privileged functions",
                "func_level",
                "high",
                "A01:2021 Broken Access Control",
                "API5:2023 Broken Function Level Authorization",
                "Exploitation",
                ip,
                len(items),
                [f"{len(items)} denied calls to {', '.join(routes)}"],
                "Check the role on every route and deny by default. A 403 means the check works; keep it that way.",
                items[0].ts or None,
                items[-1].ts or None,
            ))

    for ip, items in flow_hits.items():
        if len(items) >= flow_abuse:
            routes = sorted({e.path.split("?")[0] for e in items if e.path})[:4]
            out.append(_custom(
                "API-FLOW-ABUSE-001",
                "Automated abuse of a sensitive business flow",
                "business_flow",
                "medium",
                "A04:2021 Insecure Design",
                "API6:2023 Unrestricted Access to Sensitive Business Flows",
                "Exploitation",
                ip,
                len(items),
                [f"{len(items)} writes to {', '.join(routes)}"],
                "Add per-account quotas, bot checks and a queue for limited flows such as tickets, coupons and OTP.",
                items[0].ts or None,
                items[-1].ts or None,
            ))

    for ip, routes in obj_ids.items():
        for route, ids in routes.items():
            run = _longest_run(ids)
            if run >= obj_enum:
                out.append(_custom(
                    "API-BOLA-ENUM-001",
                    "Sequential object ID walk",
                    "bola_enum",
                    "high",
                    "A01:2021 Broken Access Control",
                    "API1:2023 Broken Object Level Authorization",
                    "Reconnaissance",
                    ip,
                    len(ids),
                    [f"{len(ids)} object IDs seen on {route}, longest consecutive run {run}"],
                    "Check ownership on every object read and write, and use unguessable IDs.",
                ))

    return out


def correlate(detections: List[Detection], cfg: Dict[str, Any]) -> List[Incident]:
    by_ip: DefaultDict[str, List[Detection]] = defaultdict(list)
    for det in detections:
        if det.source_ip:
            by_ip[det.source_ip].append(det)

    incidents: List[Incident] = []
    for ip, items in by_ip.items():
        items.sort(key=lambda d: -d.score)
        stages = [s for s in KILL_CHAIN if any(d.killchain == s for d in items)]
        score = evidence_score((d.rule_id, d.severity, d.count) for d in items)
        if score >= 100:
            severity = "critical"
        elif score >= cfg["thresholds"].get("ban_score", 55):
            severity = "high"
        elif score >= cfg["thresholds"].get("alert_score", 20):
            severity = "medium"
        else:
            severity = "low"

        titles = ", ".join(d.title for d in items[:4])
        summary = (f"{len(items)} finding(s) across {len(stages)} kill-chain stage(s): {titles}")
        if severity in ("critical", "high"):
            action = "Block the source IP now, then review the affected endpoints and credentials."
        elif severity == "medium":
            action = "Rate-limit the source IP and review the flagged requests."
        else:
            action = "Monitor the source IP and keep the WAF rules current."
        incidents.append(Incident(
            ip=ip,
            score=score,
            severity=severity,
            stages=stages,
            findings=items,
            summary=summary,
            recommended_action=action,
        ))

    incidents.sort(key=lambda i: -i.score)
    return incidents


def stats(entries: List[LogEntry], detections: List[Detection],
          incidents: List[Incident]) -> Dict[str, Any]:
    by_source: Dict[str, int] = defaultdict(int)
    for e in entries:
        by_source[e.source] += 1
    sev: Dict[str, int] = defaultdict(int)
    for d in detections:
        sev[d.severity] += 1
    return {
        "entries": len(entries),
        "entries_by_source": dict(by_source),
        "unique_ips": len({e.ip for e in entries if e.ip}),
        "detections": len(detections),
        "detections_by_severity": dict(sev),
        "incidents": len(incidents),
        "top_score": incidents[0].score if incidents else 0,
    }


def analyze(entries: List[LogEntry], cfg: Dict[str, Any]) -> Dict[str, Any]:
    detections = match_rules(entries) + behavioral(entries, cfg)
    detections.sort(key=lambda d: (-d.score, d.rule_id))
    incidents = correlate(detections, cfg)
    return {
        "detections": detections,
        "incidents": incidents,
        "stats": stats(entries, detections, incidents),
    }


def coverage(detections: List[Detection]) -> Dict[str, List[str]]:
    """Map each OWASP item to the rule IDs that saw it."""
    seen: Dict[str, List[str]] = defaultdict(list)
    for det in detections:
        for label in (det.owasp, det.api_owasp):
            if label and det.rule_id not in seen[label]:
                seen[label].append(det.rule_id)
    return dict(seen)
