"""Confidence classifier — Random Forest to reduce false positives across all findings."""

from __future__ import annotations

import numpy as np

from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding, Severity

log = get_logger("classifier")

# Minimum findings needed to train a useful model
MIN_FINDINGS = 15

# Finding type to numeric mapping
TYPE_MAP: dict[str, int] = {
    "hardening": 0,
    "credential": 1,
    "cve": 2,
    "entropy": 3,
    "config": 4,
    "crypto": 5,
    "anomaly": 6,
}


async def classify_findings(findings: list[Finding]) -> list[Finding]:
    """
    Train a Random Forest on heuristic labels, then adjust confidence
    scores to reduce false positives.

    If scikit-learn is not available or too few findings, returns unchanged.
    """
    if len(findings) < MIN_FINDINGS:
        log.info("too_few_findings_for_classifier", count=len(findings))
        return findings

    try:
        from sklearn.ensemble import RandomForestClassifier
    except ImportError:
        log.warning("scikit_learn_not_installed")
        return findings

    # Step 1: extract features
    X = np.array([_extract_features(f, findings) for f in findings])

    # Step 2: generate heuristic labels (1 = likely true positive, 0 = likely false)
    y = np.array([_heuristic_label(f) for f in findings])

    # Need both classes to train
    if len(set(y)) < 2:
        log.info("single_class_labels", label=int(y[0]))
        return findings

    # Step 3: train Random Forest
    log.info("training_classifier", samples=len(X), positive=int(y.sum()))
    clf = RandomForestClassifier(
        n_estimators=50,
        max_depth=5,
        random_state=42,
    )
    clf.fit(X, y)

    # Step 4: predict probabilities
    probabilities = clf.predict_proba(X)
    # Index of the positive class (1 = true positive)
    pos_idx = list(clf.classes_).index(1)

    # Step 5: adjust confidence scores
    adjusted: list[Finding] = []
    boosted = 0
    reduced = 0

    for finding, prob in zip(findings, probabilities):
        new_confidence = float(prob[pos_idx])

        # Blend: 60% model prediction, 40% original confidence
        # This prevents the model from completely overriding domain knowledge
        blended = 0.6 * new_confidence + 0.4 * finding.confidence
        blended = max(0.1, min(blended, 1.0))

        if blended > finding.confidence:
            boosted += 1
        elif blended < finding.confidence:
            reduced += 1

        adjusted.append(
            Finding(
                finding_type=finding.finding_type,
                title=finding.title,
                description=finding.description,
                severity=finding.severity,
                file_path=finding.file_path,
                confidence=round(blended, 3),
                cve_id=finding.cve_id,
                cvss_score=finding.cvss_score,
                remediation=finding.remediation,
                metadata={
                    **(finding.metadata or {}),
                    "classifier_raw": round(new_confidence, 3),
                    "original_confidence": finding.confidence,
                },
            )
        )

    log.info("classifier_done", boosted=boosted, reduced=reduced)
    return adjusted


def _extract_features(finding: Finding, all_findings: list[Finding]) -> list[float]:
    """
    Build a feature vector for one finding.
    7 features that capture cross-signal context.
    """
    # Feature 1: severity as number (0=CRITICAL to 5=UNKNOWN)
    severity_num = finding.severity.value / 5.0

    # Feature 2: original confidence
    confidence = finding.confidence

    # Feature 3: finding type (one-hot would be better but keeping it simple)
    type_num = TYPE_MAP.get(finding.finding_type, 7) / 7.0

    # Feature 4: is the file in /etc/ (configs are higher value targets)
    in_etc = 1.0 if "/etc/" in finding.file_path else 0.0

    # Feature 5: has a CVE ID (more concrete than heuristic findings)
    has_cve = 1.0 if finding.cve_id else 0.0

    # Feature 6: has CVSS score
    has_cvss = 1.0 if finding.cvss_score and finding.cvss_score > 0 else 0.0

    # Feature 7: how many other findings share the same file
    # Files with multiple findings are more likely truly problematic
    same_file_count = sum(1 for f in all_findings if f.file_path == finding.file_path)
    # Normalize (cap at 10)
    file_density = min(same_file_count, 10) / 10.0

    return [
        severity_num,
        confidence,
        type_num,
        in_etc,
        has_cve,
        has_cvss,
        file_density,
    ]


def _heuristic_label(finding: Finding) -> int:
    """
    Generate a training label using hand-crafted rules.
    1 = likely true positive, 0 = likely false positive.

    These rules encode domain expertise about firmware security.
    The Random Forest learns to generalize beyond these rules.
    """
    # High-confidence structural findings (private keys, shadow hashes)
    if finding.confidence >= 0.95:
        return 1

    # CVE with CVSS score — concrete vulnerability
    if finding.finding_type == "cve" and finding.cvss_score and finding.cvss_score >= 7.0:
        return 1

    # Critical severity with decent confidence
    if finding.severity == Severity.CRITICAL and finding.confidence >= 0.7:
        return 1

    # Hardening issues are almost always real (pyelftools is precise)
    if finding.finding_type == "hardening" and finding.confidence >= 0.8:
        return 1

    # Config findings in /etc/ are usually real
    if finding.finding_type == "config" and "/etc/" in finding.file_path:
        return 1

    # Low confidence findings are more likely false positives
    if finding.confidence < 0.5:
        return 0

    # Entropy findings without other supporting evidence
    if finding.finding_type == "entropy" and finding.confidence < 0.7:
        return 0

    # Crypto mentions in non-config files (might be comments)
    if finding.finding_type == "crypto" and "/etc/" not in finding.file_path:
        if finding.confidence < 0.7:
            return 0

    # Default: trust the original confidence
    return 1 if finding.confidence >= 0.6 else 0
