"""Finding model and severity ordering."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    category: str
    evidence: str
    fix: str
    check: str = ""

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "evidence": self.evidence,
            "fix": self.fix,
            "check": self.check,
        }


@dataclass
class Report:
    target: str
    started: str
    profile: str
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)
    requests_used: int = 0
    budget: int = 0
    duration: float = 0.0

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def note(self, text: str) -> None:
        self.notes.append(text)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (RANK.get(f.severity, 9), f.id))

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def worst(self) -> str | None:
        ranked = [f for f in self.findings if f.severity in RANK]
        if not ranked:
            return None
        return min(ranked, key=lambda f: RANK[f.severity]).severity

    def as_dict(self) -> dict:
        return {
            "tool": "vulnscan",
            "version": "0.1.0",
            "target": self.target,
            "started": self.started,
            "profile": self.profile,
            "duration_seconds": round(self.duration, 2),
            "requests_used": self.requests_used,
            "request_budget": self.budget,
            "checks": self.checks,
            "counts": self.counts(),
            "findings": [f.as_dict() for f in self.sorted_findings()],
            "notes": self.notes,
        }
