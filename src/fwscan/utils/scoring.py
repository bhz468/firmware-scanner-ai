"""Risk scoring engine — CVSS-inspired composite scoring."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Severity levels, ordered from worst to least."""
    CRITICAL = 0
    HIGH = 1
    MEDIUM = 2
    LOW = 3
    INFO = 4
    UNKNOWN = 5


# Base score for each severity level
SEVERITY_SCORES = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 5.0,
    Severity.LOW: 2.5,
    Severity.INFO: 0.5,
    Severity.UNKNOWN: 1.0,
}


@dataclass
class Finding:
    """A single vulnerability finding."""

    finding_type: str       # "credential", "cve", "binary_hardening", "entropy", "config"
    title: str              # Short summary, e.g. "Hardcoded password in uhttpd.conf"
    description: str        # Full explanation
    severity: Severity      # How bad it is
    file_path: str = ""     # Where it was found
    confidence: float = 1.0 # 0.0–1.0, ML-adjusted later
    cve_id: str = ""        # e.g. "CVE-2023-1234"
    cvss_score: float = 0.0 # Original CVSS if from NVD
    remediation: str = ""   # How to fix it
    metadata: dict = field(default_factory=dict)  # Extra data per finding type

    @property
    def risk_score(self) -> float:
        """Composite risk = base severity score * confidence."""
        base = SEVERITY_SCORES.get(self.severity, 1.0)
        return round(base * self.confidence, 2)

    def to_dict(self) -> dict:
        """Convert to dictionary for JSON serialization."""
        return {
            "finding_type": self.finding_type,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.name,
            "risk_score": self.risk_score,
            "confidence": self.confidence,
            "file_path": self.file_path,
            "cve_id": self.cve_id,
            "cvss_score": self.cvss_score,
            "remediation": self.remediation,
            "metadata": self.metadata,
        }


def score_and_sort(findings: list[Finding]) -> list[Finding]:
    """Sort findings by risk score descending, then by severity."""
    return sorted(findings, key=lambda f: (-f.risk_score, f.severity))


def summarize(findings: list[Finding]) -> dict:
    """Count findings by severity and compute total risk."""
    summary: dict[str, int] = {}
    for f in findings:
        key = f.severity.name
        summary[key] = summary.get(key, 0) + 1
    summary["total"] = len(findings)
    summary["total_risk"] = round(sum(f.risk_score for f in findings), 1)
    return summary
