"""Configuration auditor — checks firmware service configs for insecure settings."""

from __future__ import annotations

import re
from pathlib import Path

from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding, Severity

log = get_logger("config")

MAX_READ_BYTES = 256 * 1024  # 256 KB per file


async def analyze_configs(config_files: list[Path]) -> list[Finding]:
    """
    Scan configuration files for insecure service settings.
    Each checker returns findings for one category of misconfiguration.
    """
    findings: list[Finding] = []

    for path in config_files:
        try:
            content = _read_config(path)
            if not content:
                continue

            name = path.name.lower()
            parts = {p.lower() for p in path.parts}

            # SSH checks
            if name in ("sshd_config", "ssh_config", "dropbear", "dropbear.conf"):
                findings.extend(_check_ssh(path, content))

            # Telnet / insecure services in init scripts
            if "init.d" in parts or "rc.d" in parts or name.endswith(".sh"):
                findings.extend(_check_services(path, content))

            # Firewall rules
            if name in ("firewall", "firewall.conf", "iptables.rules", "nftables.conf"):
                findings.extend(_check_firewall(path, content))

            # Web server configs
            if name in ("httpd.conf", "lighttpd.conf", "nginx.conf", "uhttpd", "uhttpd.conf", "mini_httpd.conf"):
                findings.extend(_check_webserver(path, content))

            # Debug flags (any config file)
            findings.extend(_check_debug(path, content))

        except Exception as exc:
            log.warning("config_scan_error", path=str(path), error=str(exc))

    log.info("config_audit_done", files_scanned=len(config_files), findings=len(findings))
    return findings


def _read_config(path: Path) -> str:
    """Read a config file as text, up to MAX_READ_BYTES."""
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_READ_BYTES)
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------


def _check_ssh(path: Path, content: str) -> list[Finding]:
    findings: list[Finding] = []

    # PermitRootLogin yes
    if re.search(r"(?i)^\s*PermitRootLogin\s+yes", content, re.MULTILINE):
        findings.append(
            Finding(
                finding_type="config",
                title="SSH allows root login",
                description=(
                    f"'{path.name}' has PermitRootLogin set to yes. "
                    "Direct root SSH access lets an attacker with the password "
                    "gain full control immediately."
                ),
                severity=Severity.HIGH,
                file_path=str(path),
                confidence=0.95,
                remediation="Set PermitRootLogin to 'no' or 'prohibit-password'.",
            )
        )

    # PasswordAuthentication yes (brute-force risk)
    if re.search(r"(?i)^\s*PasswordAuthentication\s+yes", content, re.MULTILINE):
        findings.append(
            Finding(
                finding_type="config",
                title="SSH password authentication enabled",
                description=(
                    f"'{path.name}' allows password-based SSH login. "
                    "Without rate limiting, this enables brute-force attacks."
                ),
                severity=Severity.MEDIUM,
                file_path=str(path),
                confidence=0.85,
                remediation="Use key-based authentication. Set PasswordAuthentication to 'no'.",
            )
        )

    # Empty password permitted
    if re.search(r"(?i)^\s*PermitEmptyPasswords\s+yes", content, re.MULTILINE):
        findings.append(
            Finding(
                finding_type="config",
                title="SSH permits empty passwords",
                description=(
                    f"'{path.name}' allows login with empty passwords. "
                    "Any account without a password is accessible via SSH."
                ),
                severity=Severity.CRITICAL,
                file_path=str(path),
                confidence=1.0,
                remediation="Set PermitEmptyPasswords to 'no'.",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Dangerous services in init scripts
# ---------------------------------------------------------------------------


def _check_services(path: Path, content: str) -> list[Finding]:
    findings: list[Finding] = []

    # Telnet daemon
    if re.search(r"(?i)\btelnetd\b", content):
        findings.append(
            Finding(
                finding_type="config",
                title="Telnet service enabled",
                description=(
                    f"Init script '{path.name}' starts telnetd. "
                    "Telnet transmits credentials in cleartext — any network observer "
                    "can capture passwords."
                ),
                severity=Severity.CRITICAL,
                file_path=str(path),
                confidence=0.9,
                remediation="Disable telnetd and use SSH (dropbear) instead.",
            )
        )

    # FTP daemon (vsftpd, proftpd, bftpd, pure-ftpd)
    if re.search(r"(?i)\b(?:vsftpd|proftpd|bftpd|pure-ftpd|ftpd)\b", content):
        findings.append(
            Finding(
                finding_type="config",
                title="FTP service enabled",
                description=(
                    f"Init script '{path.name}' starts an FTP daemon. FTP sends credentials in cleartext, like telnet."
                ),
                severity=Severity.HIGH,
                file_path=str(path),
                confidence=0.85,
                remediation="Use SFTP (over SSH) or disable FTP entirely.",
            )
        )

    # UART / serial console shell without auth
    if re.search(r"(?i)(?:ttyS\d|console|ttyAMA).*(?:\/bin\/sh|\/bin\/ash|login)", content):
        findings.append(
            Finding(
                finding_type="config",
                title="Serial console may give shell access",
                description=(
                    f"Script '{path.name}' binds a shell to a serial console. "
                    "Physical access to UART pins could give unauthenticated root shell."
                ),
                severity=Severity.MEDIUM,
                file_path=str(path),
                confidence=0.6,
                remediation="Require authentication on serial consoles (use getty with login).",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Firewall
# ---------------------------------------------------------------------------


def _check_firewall(path: Path, content: str) -> list[Finding]:
    findings: list[Finding] = []

    # All-accept firewall (no real filtering)
    # Count ACCEPT vs DROP/REJECT rules
    accepts = len(re.findall(r"(?i)\b(?:ACCEPT|accept)\b", content))
    drops = len(re.findall(r"(?i)\b(?:DROP|REJECT|drop|reject)\b", content))

    if accepts > 0 and drops == 0:
        findings.append(
            Finding(
                finding_type="config",
                title="Firewall accepts all traffic",
                description=(
                    f"Firewall config '{path.name}' has {accepts} ACCEPT rules "
                    "but zero DROP/REJECT rules. This is effectively no firewall."
                ),
                severity=Severity.HIGH,
                file_path=str(path),
                confidence=0.8,
                remediation="Add DROP rules for unused ports. Use a default-deny policy.",
            )
        )

    # Empty firewall file
    stripped = content.strip()
    if len(stripped) < 10:
        findings.append(
            Finding(
                finding_type="config",
                title="Firewall config is empty",
                description=f"Firewall config '{path.name}' is empty or near-empty.",
                severity=Severity.HIGH,
                file_path=str(path),
                confidence=0.9,
                remediation="Configure firewall rules with a default-deny policy.",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Web server
# ---------------------------------------------------------------------------


def _check_webserver(path: Path, content: str) -> list[Finding]:
    findings: list[Finding] = []

    # Listening on 0.0.0.0 (all interfaces — exposed to WAN)
    if re.search(r"(?:listen|bind)[\s:=]+0\.0\.0\.0", content, re.IGNORECASE):
        findings.append(
            Finding(
                finding_type="config",
                title="Web server listens on all interfaces",
                description=(
                    f"Web server config '{path.name}' binds to 0.0.0.0. "
                    "The admin interface may be exposed to the WAN/internet."
                ),
                severity=Severity.HIGH,
                file_path=str(path),
                confidence=0.75,
                remediation="Bind the web server to the LAN interface only (e.g. 192.168.1.1).",
            )
        )

    # Directory listing enabled
    if re.search(r"(?i)(?:dir[_-]?listing|autoindex)\s+(?:on|enable|yes|true)", content):
        findings.append(
            Finding(
                finding_type="config",
                title="Directory listing enabled",
                description=(
                    f"Web config '{path.name}' enables directory listing. "
                    "Attackers can browse the entire file structure of the web server."
                ),
                severity=Severity.MEDIUM,
                file_path=str(path),
                confidence=0.85,
                remediation="Disable directory listing (autoindex off).",
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Debug flags
# ---------------------------------------------------------------------------

_DEBUG_PATTERNS = re.compile(
    r"(?i)(?:"
    r"^\s*(?:DEBUG|debug_mode|enable_debug|VERBOSE_DEBUG)\s*[=:]\s*(?:true|yes|1|on)"
    r"|"
    r"^\s*(?:LOG_LEVEL|log_level)\s*[=:]\s*(?:DEBUG|TRACE)"
    r")",
    re.MULTILINE,
)


def _check_debug(path: Path, content: str) -> list[Finding]:
    findings: list[Finding] = []

    matches = _DEBUG_PATTERNS.findall(content)
    if matches:
        findings.append(
            Finding(
                finding_type="config",
                title="Debug mode enabled in production",
                description=(
                    f"Config file '{path.name}' has debug flags active. "
                    "Debug modes often expose verbose error messages, internal paths, "
                    "or even debug consoles that aid attackers."
                ),
                severity=Severity.MEDIUM,
                file_path=str(path),
                confidence=0.7,
                remediation="Disable debug mode for production firmware builds.",
                metadata={"matches": len(matches)},
            )
        )

    return findings
