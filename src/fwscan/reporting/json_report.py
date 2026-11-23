"""JSON report generator — machine-readable structured output."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from fwscan import __version__
from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding, Severity, summarize

log = get_logger("json_report")


async def generate_json(
    findings: list[Finding],
    output_path: Path,
    firmware_name: str = "unknown",
    scan_duration: float = 0.0,
) -> Path:
    """Generate a structured JSON report."""
    summary = summarize(findings)
    now = datetime.now(timezone.utc).isoformat()

    report = {
        "tool": {
            "name": "fwscan",
            "version": __version__,
            "url": "https://github.com/bhz468/firmware-scanner-ai",
        },
        "scan": {
            "firmware": firmware_name,
            "timestamp": now,
            "duration_seconds": round(scan_duration, 2),
        },
        "summary": summary,
        "findings": [
            _finding_to_dict(f)
            for f in sorted(findings, key=lambda x: x.risk_score, reverse=True)
        ],
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2, default=str)

    log.info("json_report_generated", path=str(output_path), findings=len(findings))
    return output_path


def _finding_to_dict(finding: Finding) -> dict:
    """Convert a Finding dataclass to a JSON-serializable dict."""
    result: dict = {
        "type": finding.finding_type,
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity.name,
        "severity_value": finding.severity.value,
        "file_path": finding.file_path,
        "confidence": finding.confidence,
        "risk_score": round(finding.risk_score, 3),
    }

    if finding.cve_id:
        result["cve_id"] = finding.cve_id
    if finding.cvss_score is not None:
        result["cvss_score"] = finding.cvss_score
    if finding.remediation:
        result["remediation"] = finding.remediation
    if finding.metadata:
        result["metadata"] = finding.metadata

    return result
