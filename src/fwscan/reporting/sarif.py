"""SARIF report generator — outputs findings in GitHub Security-compatible format."""

from __future__ import annotations

import json
from pathlib import Path

from fwscan import __version__
from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding, Severity

log = get_logger("sarif")

# SARIF severity mapping
SARIF_LEVELS = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
    Severity.UNKNOWN: "none",
}


async def generate_sarif(
    findings: list[Finding],
    output_path: Path,
    firmware_name: str = "unknown",
) -> Path:
    """
    Generate a SARIF 2.1.0 file from findings.
    Compatible with GitHub code scanning upload.
    """
    # Collect unique rules from findings
    rules_map: dict[str, dict] = {}
    results: list[dict] = []

    for idx, finding in enumerate(findings):
        rule_id = _make_rule_id(finding)

        # Register the rule if not seen yet
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": _rule_name(finding),
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "helpUri": "https://github.com/bhz468/firmware-scanner-ai",
                "properties": {
                    "tags": [finding.finding_type, "security", "firmware"],
                },
            }

        # Build the result entry
        result: dict = {
            "ruleId": rule_id,
            "level": SARIF_LEVELS.get(finding.severity, "warning"),
            "message": {
                "text": finding.description,
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": finding.file_path,
                        },
                    },
                },
            ],
            "properties": {
                "confidence": finding.confidence,
                "severity": finding.severity.name,
            },
        }

        # Add line number if available
        if finding.metadata and "line" in finding.metadata:
            result["locations"][0]["physicalLocation"]["region"] = {
                "startLine": finding.metadata["line"],
            }

        # Add CVE info if available
        if finding.cve_id:
            result["properties"]["cve_id"] = finding.cve_id
        if finding.cvss_score is not None:
            result["properties"]["cvss_score"] = finding.cvss_score

        # Add remediation as help text
        if finding.remediation:
            result["fixes"] = [
                {
                    "description": {"text": finding.remediation},
                },
            ]

        results.append(result)

    # Assemble the full SARIF document
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "fwscan",
                        "semanticVersion": __version__,
                        "informationUri": "https://github.com/bhz468/firmware-scanner-ai",
                        "rules": list(rules_map.values()),
                    },
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "firmware": firmware_name,
                            "findingsCount": len(findings),
                        },
                    },
                ],
            },
        ],
    }

    # Write to file
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w") as f:
        json.dump(sarif, f, indent=2)

    log.info("sarif_generated", path=str(output_path), findings=len(findings))
    return output_path


def _make_rule_id(finding: Finding) -> str:
    """Generate a stable rule ID from finding type and title."""
    # e.g. "hardening/nx-disabled", "credential/hardcoded-password"
    slug = finding.title.lower()
    slug = slug.replace(" ", "-").replace(":", "").replace("—", "-")
    # Keep only alphanumeric and hyphens
    slug = "".join(c for c in slug if c.isalnum() or c == "-")
    # Remove double hyphens
    while "--" in slug:
        slug = slug.replace("--", "-")
    return f"{finding.finding_type}/{slug[:50]}"


def _rule_name(finding: Finding) -> str:
    """PascalCase rule name for SARIF display."""
    words = finding.title.split()
    return "".join(w.capitalize() for w in words[:5])
