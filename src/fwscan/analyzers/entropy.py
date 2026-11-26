"""Entropy analyzer — detects encrypted blobs, hidden payloads, and suspicious high-entropy regions."""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path

from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding, Severity

log = get_logger("entropy")

# Block size for per-block entropy analysis
BLOCK_SIZE = 256

# Maximum file size to analyze (skip huge firmware images)
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB

# --- Thresholds ---
# Global entropy thresholds by file type
THRESHOLD_GENERIC = 7.5  # any file above this is suspicious
THRESHOLD_TEXT = 6.0  # text/config files above this are suspicious
THRESHOLD_SMALL_FILE = 7.0  # small files (< 4 KB) — lower bar, could be a key

# Block-level: flag blocks with entropy above this inside a low-entropy file
BLOCK_HIGH_ENTROPY = 6.5
# Minimum percentage of high-entropy blocks to flag a file
BLOCK_HIGH_RATIO = 0.3  # 30% of blocks are high-entropy


async def analyze_entropy(
    all_files: list[Path],
    text_files: list[Path],
    elf_binaries: list[Path],
) -> list[Finding]:
    """
    Calculate Shannon entropy per file (global + per-block).
    Flag files that are suspiciously random for their type.
    """
    findings: list[Finding] = []
    text_set = frozenset(text_files)
    elf_set = frozenset(elf_binaries)

    for path in all_files:
        try:
            size = path.stat().st_size
        except OSError:
            continue

        if size == 0 or size > MAX_FILE_SIZE:
            continue

        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            continue

        # Calculate global entropy
        global_entropy = _shannon_entropy(data)

        is_text = path in text_set
        is_elf = path in elf_set

        # --- Rule 1: High global entropy for text/config files ---
        if is_text and global_entropy > THRESHOLD_TEXT:
            findings.append(
                Finding(
                    finding_type="entropy",
                    title="High entropy in text file",
                    description=(
                        f"Text file '{path.name}' has entropy {global_entropy:.2f}/8.0. "
                        "This is unusual for text and may indicate base64-encoded data, "
                        "obfuscated content, or embedded encrypted payloads."
                    ),
                    severity=Severity.MEDIUM,
                    file_path=str(path),
                    confidence=min(0.5 + (global_entropy - THRESHOLD_TEXT) * 0.2, 0.95),
                    remediation="Inspect the file for base64 blobs or encoded payloads.",
                    metadata={"entropy": round(global_entropy, 3), "size": size},
                )
            )

        # --- Rule 2: Small high-entropy file (possible key or cert) ---
        elif not is_elf and size < 4096 and global_entropy > THRESHOLD_SMALL_FILE:
            findings.append(
                Finding(
                    finding_type="entropy",
                    title="Small high-entropy file (possible key)",
                    description=(
                        f"Small file '{path.name}' ({size} bytes) has entropy "
                        f"{global_entropy:.2f}/8.0. Small files with near-random content "
                        "are often cryptographic keys, certificates, or encrypted data."
                    ),
                    severity=Severity.HIGH,
                    file_path=str(path),
                    confidence=0.7,
                    remediation="Check if this is a private key or sensitive cryptographic material.",
                    metadata={"entropy": round(global_entropy, 3), "size": size},
                )
            )

        # --- Rule 3: Very high global entropy on any non-ELF file ---
        elif not is_elf and global_entropy > THRESHOLD_GENERIC:
            findings.append(
                Finding(
                    finding_type="entropy",
                    title="Very high entropy file",
                    description=(
                        f"File '{path.name}' has entropy {global_entropy:.2f}/8.0. "
                        "This suggests encrypted, compressed, or packed content. "
                        "In firmware, this can hide backdoors or obfuscated payloads."
                    ),
                    severity=Severity.MEDIUM,
                    file_path=str(path),
                    confidence=min(0.4 + (global_entropy - THRESHOLD_GENERIC) * 0.3, 0.9),
                    remediation="Investigate whether the file is legitimately compressed or potentially malicious.",
                    metadata={"entropy": round(global_entropy, 3), "size": size},
                )
            )

        # --- Rule 4: Block analysis — high-entropy regions inside normal files ---
        if is_text and global_entropy < THRESHOLD_TEXT and size > BLOCK_SIZE * 4:
            block_finding = _check_blocks(path, data, global_entropy)
            if block_finding:
                findings.append(block_finding)

    log.info("entropy_analysis_done", files_analyzed=len(all_files), findings=len(findings))
    return findings


def _shannon_entropy(data: bytes) -> float:
    """
    Calculate Shannon entropy of a byte sequence.
    Returns a value between 0.0 (all same byte) and 8.0 (perfectly random).
    """
    if not data:
        return 0.0

    length = len(data)
    counts = Counter(data)
    entropy = 0.0

    for count in counts.values():
        if count == 0:
            continue
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy


def _check_blocks(
    path: Path,
    data: bytes,
    global_entropy: float,
) -> Finding | None:
    """
    Split file into blocks and check for high-entropy regions.
    Catches embedded encrypted/encoded blobs inside normal text files.
    """
    total_blocks = len(data) // BLOCK_SIZE
    if total_blocks < 4:
        return None

    high_blocks = 0
    max_block_entropy = 0.0

    for i in range(total_blocks):
        block = data[i * BLOCK_SIZE : (i + 1) * BLOCK_SIZE]
        block_ent = _shannon_entropy(block)
        max_block_entropy = max(max_block_entropy, block_ent)
        if block_ent > BLOCK_HIGH_ENTROPY:
            high_blocks += 1

    ratio = high_blocks / total_blocks

    if ratio > BLOCK_HIGH_RATIO:
        return Finding(
            finding_type="entropy",
            title="High-entropy blocks in text file",
            description=(
                f"File '{path.name}' has global entropy {global_entropy:.2f} but "
                f"{high_blocks}/{total_blocks} blocks ({ratio:.0%}) exceed {BLOCK_HIGH_ENTROPY}. "
                f"Peak block entropy: {max_block_entropy:.2f}. "
                "This pattern suggests embedded encoded or encrypted data inside normal text."
            ),
            severity=Severity.MEDIUM,
            file_path=str(path),
            confidence=min(0.5 + ratio * 0.4, 0.9),
            remediation="Look for base64 or hex-encoded blobs within this file.",
            metadata={
                "global_entropy": round(global_entropy, 3),
                "high_blocks": high_blocks,
                "total_blocks": total_blocks,
                "peak_block_entropy": round(max_block_entropy, 3),
            },
        )

    return None
