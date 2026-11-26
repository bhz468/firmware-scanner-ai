"""Semantic CVE re-ranking using sentence-transformers embeddings."""

from __future__ import annotations

from pathlib import Path

import numpy as np

from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding

log = get_logger("embeddings")

# Model name — small, fast, works offline once downloaded (~80 MB)
MODEL_NAME = "all-MiniLM-L6-v2"

# Lazy-loaded model (heavy import, only load when needed)
_model = None


def _get_model():
    """Lazy-load the sentence-transformer model on first use."""
    global _model
    if _model is None:
        try:
            from sentence_transformers import SentenceTransformer

            log.info("loading_model", model=MODEL_NAME)
            _model = SentenceTransformer(MODEL_NAME)
            log.info("model_loaded", model=MODEL_NAME)
        except ImportError:
            log.warning("sentence_transformers_not_installed")
            return None
        except Exception as exc:
            log.warning("model_load_error", error=str(exc))
            return None
    return _model


def build_firmware_context(
    text_files: list[Path],
    elf_binaries: list[Path],
    config_files: list[Path],
) -> str:
    """
    Build a text summary of what this firmware contains.
    Used as the 'query' to compare against CVE descriptions.
    """
    parts: list[str] = []

    # Add binary names (most useful — these are the actual services)
    binary_names = sorted({p.name for p in elf_binaries})
    if binary_names:
        parts.append("Binaries: " + " ".join(binary_names[:100]))

    # Add config file names (indicate which services are configured)
    config_names = sorted({p.name for p in config_files})
    if config_names:
        parts.append("Configs: " + " ".join(config_names[:50]))

    # Add directory names from text files (etc, www, cgi-bin give context)
    dir_names: set[str] = set()
    for p in text_files[:200]:
        for part in p.parts:
            if part not in {".", "..", "/"} and len(part) > 2:
                dir_names.add(part)
    if dir_names:
        parts.append("Paths: " + " ".join(sorted(dir_names)[:50]))

    return " | ".join(parts) if parts else "embedded firmware"


async def rerank_cve_findings(
    findings: list[Finding],
    firmware_context: str,
) -> list[Finding]:
    """
    Re-rank CVE findings by semantic similarity to the firmware context.
    Adjusts confidence scores based on how relevant each CVE is.

    If sentence-transformers is not installed, returns findings unchanged.
    """
    if not findings:
        return findings

    model = _get_model()
    if model is None:
        log.info("skipping_rerank", reason="model unavailable")
        return findings

    # Separate CVE findings from other types
    cve_findings = [f for f in findings if f.finding_type == "cve"]
    other_findings = [f for f in findings if f.finding_type != "cve"]

    if not cve_findings:
        return findings

    log.info("reranking_cves", count=len(cve_findings))

    try:
        # Encode the firmware context
        context_embedding = model.encode(firmware_context, normalize_embeddings=True)

        # Encode all CVE descriptions
        cve_texts = [f"{f.title}. {f.description}" for f in cve_findings]
        cve_embeddings = model.encode(cve_texts, normalize_embeddings=True)

        # Calculate cosine similarity (embeddings are already normalized)
        similarities = np.dot(cve_embeddings, context_embedding)

        # Adjust confidence based on similarity
        reranked: list[Finding] = []
        for finding, similarity in zip(cve_findings, similarities):
            sim_score = float(similarity)

            # Map similarity to confidence adjustment
            # High similarity (> 0.4) → boost confidence
            # Low similarity (< 0.2) → reduce confidence
            if sim_score > 0.4:
                adjusted_confidence = min(finding.confidence + 0.1, 1.0)
            elif sim_score > 0.2:
                adjusted_confidence = finding.confidence  # no change
            else:
                adjusted_confidence = max(finding.confidence - 0.2, 0.3)

            reranked.append(
                Finding(
                    finding_type=finding.finding_type,
                    title=finding.title,
                    description=finding.description,
                    severity=finding.severity,
                    file_path=finding.file_path,
                    confidence=adjusted_confidence,
                    cve_id=finding.cve_id,
                    cvss_score=finding.cvss_score,
                    remediation=finding.remediation,
                    metadata={
                        **(finding.metadata or {}),
                        "semantic_similarity": round(sim_score, 3),
                        "original_confidence": finding.confidence,
                    },
                )
            )

        log.info(
            "rerank_done",
            boosted=sum(1 for f, s in zip(cve_findings, similarities) if s > 0.4),
            reduced=sum(1 for f, s in zip(cve_findings, similarities) if s < 0.2),
        )

        return other_findings + reranked

    except Exception as exc:
        log.warning("rerank_error", error=str(exc))
        return findings
