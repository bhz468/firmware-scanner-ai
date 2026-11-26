"""Anomaly detection on file entropy profiles using Isolation Forest."""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path

import numpy as np

from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding, Severity

log = get_logger("anomaly")

# Block size for per-block entropy features
BLOCK_SIZE = 256

# Minimum files needed to train a meaningful model
MIN_FILES_FOR_MODEL = 20

# Isolation Forest contamination — expected fraction of anomalies
CONTAMINATION = 0.05  # 5%


async def detect_anomalies(all_files: list[Path]) -> list[Finding]:
    """
    Build entropy feature vectors for all files, train an Isolation Forest,
    and flag files that the model considers anomalous.
    """
    if len(all_files) < MIN_FILES_FOR_MODEL:
        log.info("too_few_files_for_anomaly_detection", count=len(all_files))
        return []

    try:
        from sklearn.ensemble import IsolationForest
    except ImportError:
        log.warning("scikit_learn_not_installed")
        return []

    # Step 1: compute features for every file
    paths: list[Path] = []
    features: list[list[float]] = []

    for path in all_files:
        try:
            feat = _compute_features(path)
            if feat is not None:
                paths.append(path)
                features.append(feat)
        except Exception:
            continue

    if len(features) < MIN_FILES_FOR_MODEL:
        log.info("too_few_valid_files", count=len(features))
        return []

    X = np.array(features)

    # Step 2: train Isolation Forest on this firmware's files
    log.info("training_isolation_forest", samples=len(X))
    model = IsolationForest(
        n_estimators=100,
        contamination=CONTAMINATION,
        random_state=42,
    )
    model.fit(X)

    # Step 3: predict — returns -1 for anomalies, 1 for normal
    predictions = model.predict(X)
    # decision_function gives anomaly score (more negative = more anomalous)
    scores = model.decision_function(X)

    # Step 4: build findings for anomalies
    findings: list[Finding] = []
    for i, (pred, score) in enumerate(zip(predictions, scores)):
        if pred == -1:  # anomaly
            path = paths[i]
            feat = features[i]
            entropy_val = feat[0]
            size_log = feat[1]
            max_block = feat[2]
            high_ratio = feat[3]

            # More negative score = stronger anomaly = higher confidence
            confidence = min(0.5 + abs(float(score)) * 0.5, 0.95)

            findings.append(
                Finding(
                    finding_type="anomaly",
                    title=f"Anomalous entropy profile: {path.name}",
                    description=(
                        f"File '{path.name}' has an unusual entropy profile compared to "
                        f"other files in this firmware. "
                        f"Global entropy: {entropy_val:.2f}, "
                        f"peak block entropy: {max_block:.2f}, "
                        f"high-entropy block ratio: {high_ratio:.0%}. "
                        "This could indicate hidden encrypted data, obfuscated code, "
                        "or a packed payload."
                    ),
                    severity=Severity.MEDIUM,
                    file_path=str(path),
                    confidence=confidence,
                    remediation="Manually inspect this file for obfuscated or encrypted content.",
                    metadata={
                        "anomaly_score": round(float(score), 4),
                        "entropy": round(entropy_val, 3),
                        "size_log": round(size_log, 2),
                        "max_block_entropy": round(max_block, 3),
                        "high_block_ratio": round(high_ratio, 3),
                    },
                )
            )

    log.info("anomaly_detection_done", total_files=len(X), anomalies=len(findings))
    return findings


def _compute_features(path: Path) -> list[float] | None:
    """
    Compute 4 features for one file:
    [global_entropy, log_size, max_block_entropy, high_block_ratio]
    """
    try:
        size = path.stat().st_size
    except OSError:
        return None

    if size == 0 or size > 50 * 1024 * 1024:
        return None

    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None

    # Feature 1: global entropy
    global_entropy = _shannon_entropy(data)

    # Feature 2: log of file size (normalizes the huge range of file sizes)
    log_size = math.log2(size + 1)

    # Feature 3 & 4: block-level stats
    max_block_entropy = 0.0
    high_blocks = 0
    total_blocks = max(len(data) // BLOCK_SIZE, 1)

    for i in range(total_blocks):
        block = data[i * BLOCK_SIZE : (i + 1) * BLOCK_SIZE]
        if len(block) < 16:
            continue
        block_ent = _shannon_entropy(block)
        max_block_entropy = max(max_block_entropy, block_ent)
        if block_ent > 6.5:
            high_blocks += 1

    high_ratio = high_blocks / total_blocks

    return [global_entropy, log_size, max_block_entropy, high_ratio]


def _shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy (0.0 to 8.0)."""
    if not data:
        return 0.0

    length = len(data)
    counts = Counter(data)
    entropy = 0.0

    for count in counts.values():
        if count == 0:
            continue
        p = count / length
        entropy -= p * math.log2(p)

    return entropy
