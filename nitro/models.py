from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

SEVERITY_SCORE = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 1}
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

KILL_CHAIN = [
    "Reconnaissance",
    "Weaponization",
    "Delivery",
    "Exploitation",
    "Installation",
    "Command & Control",
    "Actions on Objective",
]


@dataclass
class LogEntry:
    ts: str
    source: str          # web | auth | mariadb | mongodb
    message: str
    raw: str
    ip: Optional[str] = None
    method: Optional[str] = None
    path: Optional[str] = None
    status: Optional[int] = None
    user_agent: Optional[str] = None
    user: Optional[str] = None
    file: str = ""


@dataclass
class Detection:
    rule_id: str
    title: str
    family: str
    severity: str
    owasp: str
    api_owasp: str
    killchain: str
    source_ip: Optional[str]
    first_seen: Optional[str]
    last_seen: Optional[str]
    evidence: List[str] = field(default_factory=list)
    count: int = 1
    mitigation: str = ""
    details: Dict[str, Any] = field(default_factory=dict)

    @property
    def score(self) -> int:
        base = SEVERITY_SCORE.get(self.severity, 1)
        weight = min(3.0, 1.0 + 0.5 * (self.count - 1))
        return int(round(base * weight))

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["score"] = self.score
        return data


@dataclass
class Incident:
    ip: str
    score: int
    severity: str
    stages: List[str]
    findings: List[Detection]
    summary: str
    recommended_action: str

    @property
    def stage_count(self) -> int:
        return len(self.stages)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip": self.ip,
            "score": self.score,
            "severity": self.severity,
            "stages": self.stages,
            "stage_count": self.stage_count,
            "summary": self.summary,
            "recommended_action": self.recommended_action,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class HostCheck:
    check_id: str
    title: str
    severity: str
    status: str          # pass | fail | warn | skip
    detail: str
    remediation: str
    owasp: str = ""
    source: str = ""          # file and server block a check came from

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
