"""Credential hunter — finds hardcoded passwords, keys, and tokens in firmware files."""

from __future__ import annotations

import re
from pathlib import Path

from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding, Severity

log = get_logger("credentials")

# Maximum bytes to read per file (credentials are near the top, no need to read huge files)
MAX_READ_BYTES = 512 * 1024  # 512 KB

# --- High confidence patterns (key=value or key: value format) ---
# These match actual assignments, not just mentions of the word "password"
ASSIGNMENT_PATTERNS: list[tuple[re.Pattern, str, float]] = [
    # password = "value" or password: value (in configs)
    (
        re.compile(
            r"""(?i)(?:password|passwd|pass|pwd)[\s]*[=:]\s*['"]?([^\s'"]{3,})['"]?""",
        ),
        "Hardcoded password",
        0.85,
    ),
    # api_key, secret_key, access_key, auth_token etc.
    (
        re.compile(
            r"""(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?key|auth[_-]?token|api[_-]?secret)[\s]*[=:]\s*['"]?([^\s'"]{8,})['"]?""",
        ),
        "Hardcoded API key or token",
        0.9,
    ),
    # AWS-style keys (AKIA...)
    (
        re.compile(r"""(?:AKIA[0-9A-Z]{16})"""),
        "AWS access key ID",
        0.95,
    ),
    # Generic token assignment
    (
        re.compile(
            r"""(?i)(?:token|bearer)[\s]*[=:]\s*['"]?([A-Za-z0-9_\-\.]{20,})['"]?""",
        ),
        "Hardcoded token",
        0.7,
    ),
    # Connection strings (mysql://, postgres://, mongodb://)
    (
        re.compile(
            r"""(?:mysql|postgres(?:ql)?|mongodb|redis|amqp)://[^\s'"]{10,}""",
        ),
        "Database connection string with credentials",
        0.9,
    ),
]

# --- Very high confidence patterns (structural, not keyword-based) ---
STRUCTURAL_PATTERNS: list[tuple[re.Pattern, str, Severity, float]] = [
    # Private keys (RSA, DSA, EC, OpenSSH)
    (
        re.compile(r"""-----BEGIN (?:RSA |DSA |EC )?PRIVATE KEY-----"""),
        "Private key embedded in firmware",
        Severity.CRITICAL,
        1.0,
    ),
    # /etc/shadow with password hashes ($1$, $5$, $6$, $y$)
    (
        re.compile(r"""^[a-z_][a-z0-9_-]*:\$(?:1|5|6|y)\$[^\s:]+""", re.MULTILINE),
        "Password hash in shadow file",
        Severity.CRITICAL,
        1.0,
    ),
    # Default root with no password in passwd/shadow (root::0:0 or root:::)
    (
        re.compile(r"""^root::0:0:""", re.MULTILINE),
        "Root account with empty password",
        Severity.CRITICAL,
        1.0,
    ),
]

# --- Lower confidence: just mentions (might be comments or docs) ---
MENTION_PATTERNS: list[tuple[re.Pattern, str, float]] = [
    (
        re.compile(r"""(?i)default[\s_-]*password"""),
        "Reference to default password",
        0.5,
    ),
    (
        re.compile(r"""(?i)admin[\s]*[:/]\s*admin"""),
        "Possible default admin:admin credentials",
        0.7,
    ),
]


async def analyze_credentials(
    text_files: list[Path],
    config_files: list[Path],
) -> list[Finding]:
    """
    Scan text and config files for hardcoded credentials.
    Config files get a confidence boost because credentials there
    are more likely real (not comments or docs).
    """
    findings: list[Finding] = []
    config_set = frozenset(config_files)

    for path in text_files:
        try:
            content = _read_limited(path)
            if not content:
                continue

            is_config = path in config_set
            file_findings = _scan_content(path, content, is_config)
            findings.extend(file_findings)

        except Exception as exc:
            log.warning("credential_scan_error", path=str(path), error=str(exc))

    log.info("credential_scan_done", files_scanned=len(text_files), findings=len(findings))
    return findings


def _read_limited(path: Path) -> str:
    """Read up to MAX_READ_BYTES of a file as text. Return empty string on failure."""
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_READ_BYTES)
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def _scan_content(path: Path, content: str, is_config: bool) -> list[Finding]:
    """Run all pattern groups against one file's content."""
    findings: list[Finding] = []
    # Track which lines already matched to avoid duplicate findings
    matched_lines: set[int] = set()

    # 1. Structural patterns (highest confidence — private keys, shadow hashes)
    for pattern, title, severity, confidence in STRUCTURAL_PATTERNS:
        for match in pattern.finditer(content):
            line_no = content[: match.start()].count("\n") + 1
            if line_no in matched_lines:
                continue
            matched_lines.add(line_no)

            findings.append(
                Finding(
                    finding_type="credential",
                    title=title,
                    description=f"Found at line {line_no} in {path.name}",
                    severity=severity,
                    file_path=str(path),
                    confidence=confidence,
                    remediation="Remove hardcoded credential and use environment variables or a secrets manager.",
                    metadata={"line": line_no, "match_preview": _safe_preview(match.group())},
                )
            )

    # 2. Assignment patterns (password=value, api_key=value)
    for pattern, title, base_confidence in ASSIGNMENT_PATTERNS:
        for match in pattern.finditer(content):
            line_no = content[: match.start()].count("\n") + 1
            if line_no in matched_lines:
                continue
            matched_lines.add(line_no)

            # Config files get a confidence boost
            confidence = min(base_confidence + (0.1 if is_config else 0.0), 1.0)

            # Skip obvious placeholders
            value = match.group(1) if match.lastindex else match.group()
            if _is_placeholder(value):
                continue

            findings.append(
                Finding(
                    finding_type="credential",
                    title=title,
                    description=f"Found at line {line_no} in {path.name}",
                    severity=Severity.HIGH,
                    file_path=str(path),
                    confidence=confidence,
                    remediation="Remove hardcoded credential and use environment variables or a secrets manager.",
                    metadata={"line": line_no, "match_preview": _safe_preview(match.group())},
                )
            )

    # 3. Mention patterns (lower confidence)
    for pattern, title, base_confidence in MENTION_PATTERNS:
        for match in pattern.finditer(content):
            line_no = content[: match.start()].count("\n") + 1
            if line_no in matched_lines:
                continue
            matched_lines.add(line_no)

            confidence = min(base_confidence + (0.1 if is_config else 0.0), 1.0)

            findings.append(
                Finding(
                    finding_type="credential",
                    title=title,
                    description=f"Found at line {line_no} in {path.name}",
                    severity=Severity.MEDIUM,
                    file_path=str(path),
                    confidence=confidence,
                    remediation="Verify this is not an active credential. Remove or rotate if it is.",
                    metadata={"line": line_no},
                )
            )

    return findings


def _is_placeholder(value: str) -> bool:
    """Filter out obvious placeholder values to reduce false positives."""
    placeholders = {
        "xxx",
        "yyy",
        "zzz",
        "changeme",
        "placeholder",
        "example",
        "your_password",
        "your_key",
        "insert_here",
        "todo",
        "fixme",
        "none",
        "null",
        "empty",
        "test",
        "default",
        "password",
    }
    return value.lower().strip("'\"") in placeholders


def _safe_preview(text: str, max_len: int = 60) -> str:
    """Truncate match preview to avoid leaking full credentials in logs."""
    if len(text) <= max_len:
        return text
    return text[:max_len] + "..."
