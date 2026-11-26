"""Orchestrator — async pipeline that coordinates extraction, analysis, AI, and reporting."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from pathlib import Path

from fwscan.ai.anomaly import detect_anomalies
from fwscan.ai.classifier import classify_findings
from fwscan.ai.embeddings import build_firmware_context, rerank_cve_findings
from fwscan.analyzers.binary import analyze_binaries
from fwscan.analyzers.config import analyze_configs
from fwscan.analyzers.credentials import analyze_credentials
from fwscan.analyzers.crypto import analyze_crypto
from fwscan.analyzers.cve import analyze_cves
from fwscan.analyzers.entropy import analyze_entropy
from fwscan.extractors.filesystem import index_filesystem
from fwscan.extractors.firmware import extract_firmware
from fwscan.reporting.html import generate_html
from fwscan.reporting.json_report import generate_json
from fwscan.reporting.sarif import generate_sarif
from fwscan.utils.cache import cache_get, cache_set, file_sha256
from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding, score_and_sort, summarize

log = get_logger("orchestrator")


@dataclass
class ScanResult:
    """Final result of a firmware scan."""

    firmware_path: Path
    firmware_sha256: str
    findings: list[Finding]
    summary: dict
    report_paths: dict[str, Path]
    duration: float
    cached: bool = False


async def scan_firmware(
    firmware_path: Path,
    output_dir: Path,
    skip_ai: bool = False,
    skip_cve: bool = False,
) -> ScanResult:
    """
    Run the full firmware analysis pipeline.

    Args:
        firmware_path: Path to the firmware image file
        output_dir: Directory for reports
        skip_ai: Skip AI modules (faster, no model download)
        skip_cve: Skip NVD API queries (offline mode)
    """
    start_time = time.monotonic()
    firmware_name = firmware_path.name

    log.info("scan_start", firmware=firmware_name)

    # --- Step 1: Hash and check cache ---
    sha256 = file_sha256(firmware_path)
    log.info("firmware_hash", sha256=sha256[:16] + "...")

    cached = cache_get(sha256)
    if cached is not None:
        log.info("cache_hit", findings=len(cached))
        duration = time.monotonic() - start_time
        report_paths = await _generate_reports(
            cached,
            output_dir,
            firmware_name,
            duration,
        )
        return ScanResult(
            firmware_path=firmware_path,
            firmware_sha256=sha256,
            findings=cached,
            summary=summarize(cached),
            report_paths=report_paths,
            duration=duration,
            cached=True,
        )

    # --- Step 2: Extract firmware ---
    log.info("extracting_firmware")
    extraction = await extract_firmware(firmware_path)

    if not extraction.success or extraction.rootfs_path is None:
        log.error("extraction_failed", errors=extraction.errors)
        duration = time.monotonic() - start_time
        return ScanResult(
            firmware_path=firmware_path,
            firmware_sha256=sha256,
            findings=[],
            summary=summarize([]),
            report_paths={},
            duration=duration,
        )

    # --- Step 3: Index filesystem ---
    log.info("indexing_filesystem")
    idx = await index_filesystem(extraction.rootfs_path)

    if idx.file_count == 0:
        log.warning("empty_filesystem")
        duration = time.monotonic() - start_time
        return ScanResult(
            firmware_path=firmware_path,
            firmware_sha256=sha256,
            findings=[],
            summary=summarize([]),
            report_paths={},
            duration=duration,
        )

    # --- Step 4: Run analyzers in parallel ---
    log.info("running_analyzers", files=idx.file_count)

    analyzer_tasks = [
        analyze_binaries(idx.elf_binaries),
        analyze_credentials(idx.text_files, idx.config_files),
        analyze_entropy(idx.all_files, idx.text_files, idx.elf_binaries),
        analyze_configs(idx.config_files),
        analyze_crypto(idx.text_files, idx.config_files, idx.elf_binaries),
    ]

    if not skip_cve:
        analyzer_tasks.append(analyze_cves(idx.text_files, idx.elf_binaries))

    results = await asyncio.gather(*analyzer_tasks, return_exceptions=True)

    # Collect all findings, log any exceptions
    all_findings: list[Finding] = []
    for result in results:
        if isinstance(result, Exception):
            log.error("analyzer_exception", error=str(result))
        elif isinstance(result, list):
            all_findings.extend(result)

    log.info("analyzers_done", raw_findings=len(all_findings))

    # --- Step 5: AI enhancement ---
    if not skip_ai:
        log.info("running_ai_pipeline")

        # 5a: Semantic CVE re-ranking
        context = build_firmware_context(
            idx.text_files,
            idx.elf_binaries,
            idx.config_files,
        )
        all_findings = await rerank_cve_findings(all_findings, context)

        # 5b: Anomaly detection
        anomaly_findings = await detect_anomalies(idx.all_files)
        all_findings.extend(anomaly_findings)

        # 5c: Confidence classification
        all_findings = await classify_findings(all_findings)

    # --- Step 6: Score and sort ---
    all_findings = score_and_sort(all_findings)

    log.info("findings_scored", total=len(all_findings))

    # --- Step 7: Cache results ---
    cache_set(sha256, all_findings)

    # --- Step 8: Generate reports ---
    duration = time.monotonic() - start_time
    report_paths = await _generate_reports(
        all_findings,
        output_dir,
        firmware_name,
        duration,
    )

    summary = summarize(all_findings)
    log.info(
        "scan_complete",
        firmware=firmware_name,
        duration=f"{duration:.1f}s",
        **summary,
    )

    return ScanResult(
        firmware_path=firmware_path,
        firmware_sha256=sha256,
        findings=all_findings,
        summary=summary,
        report_paths=report_paths,
        duration=duration,
    )


async def _generate_reports(
    findings: list[Finding],
    output_dir: Path,
    firmware_name: str,
    duration: float,
) -> dict[str, Path]:
    """Generate all report formats in parallel."""
    output_dir.mkdir(parents=True, exist_ok=True)

    sarif_path, html_path, json_path = await asyncio.gather(
        generate_sarif(findings, output_dir / "report.sarif", firmware_name),
        generate_html(findings, output_dir / "report.html", firmware_name, duration),
        generate_json(findings, output_dir / "report.json", firmware_name, duration),
    )

    return {
        "sarif": sarif_path,
        "html": html_path,
        "json": json_path,
    }
