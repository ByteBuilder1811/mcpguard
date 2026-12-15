"""Core data models: findings, severity handling and risk scoring."""
from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITIES = ["critical", "high", "medium", "low", "info"]
WEIGHT = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    description: str
    location: str
    evidence: str = ""
    owasp: str = ""
    fix: str = ""

    def key(self):
        return (self.rule_id, self.location, self.evidence)

    def to_dict(self):
        return asdict(self)


def dedupe(findings):
    seen, out = set(), []
    for f in findings:
        if f.key() in seen:
            continue
        seen.add(f.key())
        out.append(f)
    return out


def sort_findings(findings):
    return sorted(findings, key=lambda f: (SEVERITIES.index(f.severity), f.rule_id, f.location))


def risk_score(findings) -> int:
    return min(100, sum(WEIGHT[f.severity] for f in findings))


def grade(score: int) -> str:
    if score == 0:
        return "A"
    if score < 15:
        return "B"
    if score < 40:
        return "C"
    if score < 70:
        return "D"
    return "F"


def at_least(severity: str, threshold: str) -> bool:
    """True if `severity` is as severe as, or more severe than, `threshold`."""
    if threshold == "none":
        return False
    return SEVERITIES.index(severity) <= SEVERITIES.index(threshold)
