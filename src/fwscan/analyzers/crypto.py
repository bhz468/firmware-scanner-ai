"""Crypto weakness detector — finds deprecated algorithms and weak TLS in firmware."""

from __future__ import annotations

import re
from pathlib import Path

from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding, Severity

log = get_logger("crypto")

MAX_READ_BYTES = 256 * 1024  # 256 KB


# --- Weak hash algorithms ---
WEAK_HASH_PATTERN = re.compile(
    r"""(?i)\b(?:"""
    r"md5(?:_?sum|_?hash|_?digest|_?crypt|_?ctx|init|update|final)?"
    r"|sha1(?:_?sum|_?hash|_?digest|_?ctx|init|update|final)?"
    r""")\b""",
)

# --- Weak ciphers ---
WEAK_CIPHER_PATTERN = re.compile(
    r"""(?i)\b(?:"""
    r"des[_-]?(?:cbc|ecb|cfb|ede)?"
    r"|rc4"
    r"|blowfish"
    r"|3des|triple[_-]?des"
    r"|des[_-]?ede3"
    r""")\b""",
)

# --- Obsolete TLS/SSL versions ---
WEAK_TLS_PATTERN = re.compile(
    r"""(?i)(?:"""
    r"ssl[_\s]?v?[23]"
    r"|tls[_\s]?v?1[._]?0"
    r"|TLSv1(?:\.0)?"
    r"|SSLv[23]_method"
    r"|SSL_CTX_new\s*\(\s*(?:SSLv2|SSLv3|TLSv1)_"
    r""")\b""",
)

# --- Short RSA key sizes ---
SHORT_KEY_PATTERN = re.compile(
    r"""(?i)(?:rsa|key[_-]?(?:size|length|bits))\s*[=:]\s*(512|768|1024)\b""",
)

# Context patterns that reduce confidence (comments, docs, variable names)
COMMENT_CONTEXT = re.compile(
    r"""(?:^[\s]*#|^[\s]*/\*|^[\s]*//|^[\s]*\*|TODO|FIXME|deprecated|obsolete|do\s+not\s+use)""",
    re.IGNORECASE,
)


async def analyze_crypto(
    text_files: list[Path],
    config_files: list[Path],
    elf_binaries: list[Path],
) -> list[Finding]:
    """
    Scan text files, configs, and ELF binaries for weak cryptographic usage.
    """
    findings: list[Finding] = []
    config_set = frozenset(config_files)

    # Scan text and config files
    for path in text_files:
        try:
            content = _read_file(path)
            if not content:
                continue

            is_config = path in config_set
            findings.extend(_scan_text(path, content, is_config))
        except Exception as exc:
            log.warning("crypto_scan_error", path=str(path), error=str(exc))

    # Scan ELF binaries (extract printable strings from first 64 KB)
    for path in elf_binaries:
        try:
            content = _read_binary_strings(path)
            if content:
                findings.extend(_scan_text(path, content, is_config=False))
        except Exception as exc:
            log.warning("crypto_elf_scan_error", path=str(path), error=str(exc))

    log.info(
        "crypto_analysis_done",
        text_files=len(text_files),
        elf_files=len(elf_binaries),
        findings=len(findings),
    )
    return findings


def _read_file(path: Path) -> str:
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_READ_BYTES)
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def _read_binary_strings(path: Path, min_len: int = 6) -> str:
    """
    Extract printable ASCII strings from a binary file.
    Similar to the `strings` command but in pure Python — no subprocess.
    Only reads the first 64 KB (crypto references are in symbol/string tables early on).
    """
    try:
        with open(path, "rb") as f:
            raw = f.read(64 * 1024)
    except OSError:
        return ""

    # Extract runs of printable ASCII characters
    strings: list[str] = []
    current: list[str] = []

    for byte in raw:
        if 32 <= byte < 127:  # printable ASCII
            current.append(chr(byte))
        else:
            if len(current) >= min_len:
                strings.append("".join(current))
            current = []

    if len(current) >= min_len:
        strings.append("".join(current))

    return "\n".join(strings)


def _scan_text(path: Path, content: str, is_config: bool) -> list[Finding]:
    """Run all crypto checks on one file's content."""
    findings: list[Finding] = []
    lines = content.splitlines()

    # Track which lines already matched
    matched_lines: set[int] = set()

    for line_no, line in enumerate(lines, start=1):
        if line_no in matched_lines:
            continue

        # Lower confidence if the line looks like a comment
        is_comment = bool(COMMENT_CONTEXT.search(line))

        # --- Weak hashes ---
        if WEAK_HASH_PATTERN.search(line):
            matched_lines.add(line_no)
            algo = "MD5" if re.search(r"(?i)md5", line) else "SHA-1"

            findings.append(
                Finding(
                    finding_type="crypto",
                    title=f"Weak hash algorithm: {algo}",
                    description=(
                        f"File '{path.name}' line {line_no} references {algo}. "
                        f"{algo} has known collision attacks and should not be used "
                        "for integrity verification or password storage."
                    ),
                    severity=Severity.MEDIUM if algo == "SHA-1" else Severity.HIGH,
                    file_path=str(path),
                    confidence=_compute_confidence(is_config, is_comment),
                    remediation=f"Replace {algo} with SHA-256 or SHA-3.",
                    metadata={"line": line_no, "algorithm": algo},
                )
            )

        # --- Weak ciphers ---
        if WEAK_CIPHER_PATTERN.search(line):
            matched_lines.add(line_no)
            match = WEAK_CIPHER_PATTERN.search(line)
            cipher = match.group().upper() if match else "unknown"

            findings.append(
                Finding(
                    finding_type="crypto",
                    title=f"Weak cipher: {cipher}",
                    description=(
                        f"File '{path.name}' line {line_no} references {cipher}. "
                        "This cipher is broken or deprecated and offers insufficient security."
                    ),
                    severity=Severity.HIGH,
                    file_path=str(path),
                    confidence=_compute_confidence(is_config, is_comment),
                    remediation="Use AES-256-GCM or ChaCha20-Poly1305 instead.",
                    metadata={"line": line_no, "cipher": cipher},
                )
            )

        # --- Weak TLS/SSL ---
        if WEAK_TLS_PATTERN.search(line):
            matched_lines.add(line_no)

            findings.append(
                Finding(
                    finding_type="crypto",
                    title="Obsolete TLS/SSL version",
                    description=(
                        f"File '{path.name}' line {line_no} references an obsolete "
                        "SSL/TLS version. SSLv2, SSLv3, and TLS 1.0 have known "
                        "vulnerabilities (POODLE, BEAST, etc.)."
                    ),
                    severity=Severity.HIGH,
                    file_path=str(path),
                    confidence=_compute_confidence(is_config, is_comment),
                    remediation="Use TLS 1.2 as minimum, prefer TLS 1.3.",
                    metadata={"line": line_no},
                )
            )

        # --- Short RSA keys ---
        key_match = SHORT_KEY_PATTERN.search(line)
        if key_match:
            matched_lines.add(line_no)
            key_size = key_match.group(1)

            findings.append(
                Finding(
                    finding_type="crypto",
                    title=f"Short RSA key: {key_size} bits",
                    description=(
                        f"File '{path.name}' line {line_no} specifies a {key_size}-bit "
                        "RSA key. Keys under 2048 bits are considered breakable."
                    ),
                    severity=Severity.CRITICAL if key_size == "512" else Severity.HIGH,
                    file_path=str(path),
                    confidence=_compute_confidence(is_config, is_comment),
                    remediation="Use RSA 2048-bit minimum, prefer 4096-bit or switch to Ed25519.",
                    metadata={"line": line_no, "key_size": int(key_size)},
                )
            )

    return findings


def _compute_confidence(is_config: bool, is_comment: bool) -> float:
    """
    Config files get higher confidence (active usage).
    Comments get lower confidence (might be docs, not active code).
    """
    base = 0.8
    if is_config:
        base += 0.1
    if is_comment:
        base -= 0.3
    return max(0.3, min(base, 1.0))
