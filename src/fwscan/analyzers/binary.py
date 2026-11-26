"""ELF binary hardening analyzer — checks NX, RELRO, canary, PIE using pyelftools."""

from __future__ import annotations

from pathlib import Path

from elftools.elf.constants import P_FLAGS
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

from fwscan.utils.logging import get_logger
from fwscan.utils.scoring import Finding, Severity

log = get_logger("binary")


async def analyze_binaries(elf_paths: list[Path]) -> list[Finding]:
    """
    Check every ELF binary for NX, RELRO, stack canary, and PIE.
    Returns a Finding for each missing protection.
    """
    findings: list[Finding] = []

    for path in elf_paths:
        try:
            file_findings = _check_single_elf(path)
            findings.extend(file_findings)
        except Exception as exc:
            log.warning("elf_parse_error", path=str(path), error=str(exc))

    log.info("binary_analysis_done", total_binaries=len(elf_paths), findings=len(findings))
    return findings


def _check_single_elf(path: Path) -> list[Finding]:
    """Open one ELF file and run all 4 hardening checks."""
    findings: list[Finding] = []

    with open(path, "rb") as f:
        elf = ELFFile(f)

        # --- 1. NX (No-eXecute) ---
        nx_enabled = _check_nx(elf)
        if not nx_enabled:
            findings.append(
                Finding(
                    finding_type="hardening",
                    title="NX disabled",
                    description=(
                        f"Binary '{path.name}' has an executable stack. "
                        "An attacker can inject and run shellcode directly on the stack."
                    ),
                    severity=Severity.HIGH,
                    file_path=str(path),
                    confidence=1.0,
                    remediation="Recompile with NX enabled (gcc default, do not pass -z execstack).",
                )
            )

        # --- 2. RELRO ---
        relro = _check_relro(elf)
        if relro == "none":
            findings.append(
                Finding(
                    finding_type="hardening",
                    title="No RELRO",
                    description=(
                        f"Binary '{path.name}' has no RELRO protection. "
                        "The GOT (Global Offset Table) is writable, allowing function-pointer hijacking."
                    ),
                    severity=Severity.HIGH,
                    file_path=str(path),
                    confidence=1.0,
                    remediation="Recompile with full RELRO: gcc -Wl,-z,relro,-z,now",
                )
            )
        elif relro == "partial":
            findings.append(
                Finding(
                    finding_type="hardening",
                    title="Partial RELRO only",
                    description=(
                        f"Binary '{path.name}' has partial RELRO. Some GOT entries remain writable after loading."
                    ),
                    severity=Severity.MEDIUM,
                    file_path=str(path),
                    confidence=1.0,
                    remediation="Upgrade to full RELRO: gcc -Wl,-z,relro,-z,now",
                )
            )

        # --- 3. Stack canary ---
        has_canary = _check_canary(elf)
        if not has_canary:
            findings.append(
                Finding(
                    finding_type="hardening",
                    title="No stack canary",
                    description=(
                        f"Binary '{path.name}' was compiled without stack canaries. "
                        "Buffer overflows can silently overwrite the return address."
                    ),
                    severity=Severity.HIGH,
                    file_path=str(path),
                    confidence=0.9,  # symbol might be stripped
                    remediation="Recompile with -fstack-protector-strong or -fstack-protector-all.",
                )
            )

        # --- 4. PIE (Position Independent Executable) ---
        is_pie = _check_pie(elf)
        if not is_pie:
            findings.append(
                Finding(
                    finding_type="hardening",
                    title="Not PIE — no ASLR",
                    description=(
                        f"Binary '{path.name}' is not position-independent. "
                        "It loads at a fixed address, making exploits easier to write."
                    ),
                    severity=Severity.MEDIUM,
                    file_path=str(path),
                    confidence=1.0,
                    remediation="Recompile as PIE: gcc -fPIE -pie",
                )
            )

    return findings


def _check_nx(elf: ELFFile) -> bool:
    """
    NX is enabled if the PT_GNU_STACK segment exists and does NOT
    have the execute flag (PF_X) set.
    """
    for segment in elf.iter_segments():
        if segment.header.p_type == "PT_GNU_STACK":
            # PF_X = 0x1 — if this flag is set, the stack is executable (bad)
            return not (segment.header.p_flags & P_FLAGS.PF_X)
    # No PT_GNU_STACK segment = architecture default (usually executable = bad)
    return False


def _check_relro(elf: ELFFile) -> str:
    """
    Returns 'full', 'partial', or 'none'.
    - PT_GNU_RELRO segment present = at least partial
    - PT_GNU_RELRO + BIND_NOW flag in dynamic section = full
    """
    has_relro_segment = False
    for segment in elf.iter_segments():
        if segment.header.p_type == "PT_GNU_RELRO":
            has_relro_segment = True
            break

    if not has_relro_segment:
        return "none"

    # Check for BIND_NOW in the dynamic section (required for full RELRO)
    for section in elf.iter_sections():
        if isinstance(section, DynamicSection):
            for tag in section.iter_tags():
                if tag.entry.d_tag == "DT_BIND_NOW":
                    return "full"
                # DT_FLAGS with DF_BIND_NOW (0x8) also counts
                if tag.entry.d_tag == "DT_FLAGS" and (tag.entry.d_val & 0x8):
                    return "full"

    return "partial"


def _check_canary(elf: ELFFile) -> bool:
    """
    Stack canary is detected by looking for __stack_chk_fail or
    __stack_chk_guard in the symbol table.
    Confidence is 0.9 because stripped binaries lose symbol names.
    """
    canary_symbols = {"__stack_chk_fail", "__stack_chk_guard"}

    for section in elf.iter_sections():
        if section.header.sh_type in ("SHT_SYMTAB", "SHT_DYNSYM"):
            for symbol in section.iter_symbols():
                if symbol.name in canary_symbols:
                    return True
    return False


def _check_pie(elf: ELFFile) -> bool:
    """
    PIE binaries have ELF type ET_DYN (shared object).
    Non-PIE executables have ET_EXEC (fixed address).
    """
    return elf.header.e_type == "ET_DYN"
