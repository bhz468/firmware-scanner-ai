"""CVE matcher — extracts software versions from firmware, queries NVD API v2."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from pathlib import Path

import httpx

from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding, Severity

log = get_logger("cve")

# NVD API v2 base URL
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Delay between NVD requests (no API key = 5 requests per 30s)
NVD_DELAY = 6.5  # seconds — stay safely under the limit

# Common IoT/embedded software and their regex patterns
# Each tuple: (display_name, vendor, product, regex_pattern)
SOFTWARE_PATTERNS: list[tuple[str, str, str, re.Pattern]] = [
    (
        "BusyBox",
        "busybox",
        "busybox",
        re.compile(r"BusyBox\s+v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE),
    ),
    (
        "OpenSSL",
        "openssl",
        "openssl",
        re.compile(r"OpenSSL\s+(\d+\.\d+\.\d+[a-z]*)", re.IGNORECASE),
    ),
    (
        "Dropbear SSH",
        "matt_johnston",
        "dropbear_ssh",
        re.compile(r"dropbear[_\s]?v?(\d{4}\.\d+)", re.IGNORECASE),
    ),
    (
        "lighttpd",
        "lighttpd",
        "lighttpd",
        re.compile(r"lighttpd[/\s]+v?(\d+\.\d+\.\d+)", re.IGNORECASE),
    ),
    (
        "dnsmasq",
        "thekelleys",
        "dnsmasq",
        re.compile(r"dnsmasq[/\s-]+v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE),
    ),
    (
        "OpenWrt",
        "openwrt",
        "openwrt",
        re.compile(r"OpenWrt\s+(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE),
    ),
    (
        "Linux kernel",
        "linux",
        "linux_kernel",
        re.compile(r"Linux\s+version\s+(\d+\.\d+\.\d+)", re.IGNORECASE),
    ),
    (
        "uClibc",
        "uclibc",
        "uclibc",
        re.compile(r"uClibc[_\s-]+v?(\d+\.\d+\.\d+)", re.IGNORECASE),
    ),
    (
        "nginx",
        "f5",
        "nginx",
        re.compile(r"nginx[/\s]+v?(\d+\.\d+\.\d+)", re.IGNORECASE),
    ),
    (
        "curl",
        "haxx",
        "curl",
        re.compile(r"curl[/\s]+v?(\d+\.\d+\.\d+)", re.IGNORECASE),
    ),
    (
        "MiniUPnPd",
        "miniupnp_project",
        "miniupnpd",
        re.compile(r"MiniUPnPd[/\s]+v?(\d+\.\d+)", re.IGNORECASE),
    ),
    (
        "UBoot",
        "denx",
        "u-boot",
        re.compile(r"U-Boot\s+(\d{4}\.\d+(?:-\S+)?)", re.IGNORECASE),
    ),
]


@dataclass
class SoftwareMatch:
    """A software component found in the firmware with its version."""

    name: str
    vendor: str
    product: str
    version: str
    source_file: str

    @property
    def cpe(self) -> str:
        """Build a CPE 2.3 string for NVD lookup."""
        return f"cpe:2.3:a:{self.vendor}:{self.product}:{self.version}:*:*:*:*:*:*:*"


async def analyze_cves(
    text_files: list[Path],
    elf_paths: list[Path],
) -> list[Finding]:
    """
    1. Extract software versions from text files and ELF binaries.
    2. Query NVD for each unique component.
    3. Return a Finding per CVE found.
    """
    # Step 1: find software versions
    matches = _extract_versions(text_files, elf_paths)
    if not matches:
        log.info("no_software_versions_found")
        return []

    log.info("software_found", components=len(matches), names=[m.name + " " + m.version for m in matches])

    # Step 2: query NVD for each component
    findings: list[Finding] = []
    async with httpx.AsyncClient(timeout=30.0) as client:
        for match in matches:
            try:
                cve_findings = await _query_nvd(client, match)
                findings.extend(cve_findings)
            except Exception as exc:
                log.warning("nvd_query_error", component=match.name, error=str(exc))
            # Respect NVD rate limit
            await asyncio.sleep(NVD_DELAY)

    log.info("cve_scan_done", components=len(matches), cves_found=len(findings))
    return findings


def _extract_versions(
    text_files: list[Path],
    elf_paths: list[Path],
) -> list[SoftwareMatch]:
    """
    Scan files for known software version strings.
    Returns deduplicated list (one entry per software name).
    """
    seen: dict[str, SoftwareMatch] = {}  # keyed by "vendor:product"

    all_files = list(text_files) + list(elf_paths)

    for path in all_files:
        try:
            # Read first 64 KB — version strings are near the top
            with open(path, "rb") as f:
                raw = f.read(64 * 1024)
            content = raw.decode("utf-8", errors="ignore")
        except OSError:
            continue

        for display_name, vendor, product, pattern in SOFTWARE_PATTERNS:
            key = f"{vendor}:{product}"
            if key in seen:
                continue  # already found this software

            m = pattern.search(content)
            if m:
                seen[key] = SoftwareMatch(
                    name=display_name,
                    vendor=vendor,
                    product=product,
                    version=m.group(1),
                    source_file=str(path),
                )

    return list(seen.values())


async def _query_nvd(
    client: httpx.AsyncClient,
    match: SoftwareMatch,
) -> list[Finding]:
    """Query NVD API v2 by CPE name and return Findings for each CVE."""
    findings: list[Finding] = []

    params = {
        "cpeName": match.cpe,
        "resultsPerPage": 50,
    }

    log.debug("nvd_query", component=match.name, cpe=match.cpe)

    resp = await client.get(NVD_API, params=params)
    if resp.status_code == 403:
        log.warning("nvd_rate_limited", component=match.name)
        await asyncio.sleep(30)  # back off and retry once
        resp = await client.get(NVD_API, params=params)

    if resp.status_code != 200:
        log.warning("nvd_http_error", status=resp.status_code, component=match.name)
        return findings

    data = resp.json()
    vulnerabilities = data.get("vulnerabilities", [])

    for vuln in vulnerabilities:
        cve_data = vuln.get("cve", {})
        cve_id = cve_data.get("id", "UNKNOWN")

        # Extract CVSS score (prefer v3.1, fallback to v3.0, then v2)
        cvss_score, severity = _extract_cvss(cve_data)

        # Extract description (English)
        description = _extract_description(cve_data)

        findings.append(
            Finding(
                finding_type="cve",
                title=f"{cve_id} — {match.name} {match.version}",
                description=description,
                severity=severity,
                file_path=match.source_file,
                confidence=0.85,  # CPE match is strong but version ranges can be tricky
                cve_id=cve_id,
                cvss_score=cvss_score,
                remediation=f"Update {match.name} to the latest patched version.",
                metadata={
                    "component": match.name,
                    "version": match.version,
                    "cpe": match.cpe,
                },
            )
        )

    return findings


def _extract_cvss(cve_data: dict) -> tuple[float | None, Severity]:
    """Extract the best available CVSS score and map it to our Severity enum."""
    metrics = cve_data.get("metrics", {})

    # Try CVSS v3.1 first, then v3.0, then v2
    for key in ("cvssMetricV31", "cvssMetricV30"):
        metric_list = metrics.get(key, [])
        if metric_list:
            score = metric_list[0].get("cvssData", {}).get("baseScore")
            if score is not None:
                return score, _cvss_to_severity(score)

    # Fallback to CVSS v2
    v2_list = metrics.get("cvssMetricV2", [])
    if v2_list:
        score = v2_list[0].get("cvssData", {}).get("baseScore")
        if score is not None:
            return score, _cvss_to_severity(score)

    return None, Severity.UNKNOWN


def _cvss_to_severity(score: float) -> Severity:
    """Map CVSS score to our Severity enum."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score >= 0.1:
        return Severity.LOW
    return Severity.INFO


def _extract_description(cve_data: dict) -> str:
    """Get the English description of a CVE."""
    descriptions = cve_data.get("descriptions", [])
    for desc in descriptions:
        if desc.get("lang") == "en":
            return desc.get("value", "No description available.")
    if descriptions:
        return descriptions[0].get("value", "No description available.")
    return "No description available."
