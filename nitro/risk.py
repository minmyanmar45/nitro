"""One bounded, explainable scoring policy shared by CLI and live response.
Scores are heuristic evidence weights, not probabilities of compromise.
"""
from typing import Dict, Iterable, Tuple
from .models import SEVERITY_SCORE

ACT_SCORE = 55
RECOMMEND_SCORE = 20
WATCH_SCORE = 10


def evidence_score(groups: Iterable[Tuple[str, str, int]]) -> int:
    merged: Dict[str, Tuple[str, int]] = {}
    for code, severity, count in groups:
        if severity not in SEVERITY_SCORE or severity == "info" or count <= 0:
            continue
        old_sev, old_count = merged.get(code, (severity, 0))
        strongest = max((old_sev, severity), key=lambda s: SEVERITY_SCORE[s])
        merged[code] = (strongest, old_count + count)
    score = sum(round(SEVERITY_SCORE[sev] * min(3, 1 + .5 * (count - 1)))
                for sev, count in merged.values())
    return min(100, int(score + 8 * max(0, len(merged) - 1)))
