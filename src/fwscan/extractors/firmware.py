"""Firmware extraction — binwalk + sasquatch with proper error handling."""

from __future__ import annotations

import asyncio
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from fwscan.utils.logging import get_logger

log = get_logger("extractor")


@dataclass
class ExtractionResult:
    """What the extraction produced — success or failure with details."""
    success: bool
    rootfs_path: Path | None
    extraction_dir: Path
    errors: list[str]
    filesystems_found: int = 0


async def _run(cmd: list[str], cwd: Path | None = None) -> tuple[int, str, str]:
    """Run a subprocess asynchronously (doesn't block the event loop)."""
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=cwd,
    )
    stdout, stderr = await proc.communicate()
    return proc.returncode or 0, stdout.decode(errors="replace"), stderr.decode(errors="replace")


async def extract_firmware(firmware_path: Path, output_dir: Path | None = None) -> ExtractionResult:
    """
    Extract firmware image and locate the root filesystem.

    1. Run binwalk --extract to unpack the image
    2. Search for squashfs-root in the output
    3. If not found, try sasquatch on SquashFS offsets as fallback
    """
    errors: list[str] = []

    # Create a temp directory if none provided
    if output_dir is None:
        output_dir = Path(tempfile.mkdtemp(prefix="fwscan_"))
    else:
        output_dir.mkdir(parents=True, exist_ok=True)

    extract_dir = output_dir / "extracted"
    if extract_dir.exists():
        shutil.rmtree(extract_dir)
    extract_dir.mkdir()

    log.info("extracting_firmware", path=str(firmware_path), dest=str(extract_dir))

    # Step 1: check that binwalk is installed
    if not shutil.which("binwalk"):
        errors.append("binwalk not found in PATH")
        return ExtractionResult(
            success=False, rootfs_path=None, extraction_dir=extract_dir, errors=errors
        )

    # Step 2: run binwalk extraction
    rc, stdout, stderr = await _run(
        ["binwalk", "--extract", "--directory", str(extract_dir), str(firmware_path)]
    )
    if rc != 0:
        log.warning("binwalk_nonzero_exit", rc=rc, stderr=stderr[:500])
        errors.append(f"binwalk exited with code {rc}")

    # Step 3: find root filesystem in extracted output
    rootfs = _find_rootfs(extract_dir)

    # Step 4: if not found, try sasquatch fallback
    if rootfs is None:
        log.info("trying_sasquatch_fallback")
        rootfs = await _try_sasquatch(firmware_path, extract_dir, errors)

    if rootfs is None:
        errors.append("No root filesystem found after extraction")
        log.error("no_rootfs_found", extract_dir=str(extract_dir))

    log.info(
        "extraction_complete",
        success=rootfs is not None,
        rootfs=str(rootfs) if rootfs else None,
        error_count=len(errors),
    )

    return ExtractionResult(
        success=rootfs is not None,
        rootfs_path=rootfs,
        extraction_dir=extract_dir,
        errors=errors,
        filesystems_found=1 if rootfs else 0,
    )


def _find_rootfs(base: Path) -> Path | None:
    """
    Walk extraction tree and find the root filesystem.
    Priority 1: a directory named squashfs-root
    Priority 2: any directory containing /etc, /bin, /usr (rootfs markers)
    """
    # Priority 1: explicit squashfs-root
    for p in base.rglob("squashfs-root"):
        if p.is_dir():
            log.info("found_squashfs_root", path=str(p))
            return p

    # Priority 2: directory with the most rootfs markers
    markers = {"etc", "bin", "lib", "usr", "var", "sbin"}
    best: Path | None = None
    best_score = 0

    for p in base.iterdir():
        if not p.is_dir():
            continue
        children = {c.name for c in p.iterdir() if c.is_dir()}
        score = len(children & markers)
        if score > best_score:
            best_score = score
            best = p

    if best and best_score >= 2:
        log.info("inferred_rootfs", path=str(best), markers_found=best_score)
        return best

    return None


async def _try_sasquatch(
    firmware_path: Path, extract_dir: Path, errors: list[str]
) -> Path | None:
    """
    Fallback: search for SquashFS magic bytes in the firmware,
    then try sasquatch to extract vendor-modified filesystems.
    """
    if not shutil.which("sasquatch"):
        log.debug("sasquatch_not_available")
        return None

    # Read firmware and search for SquashFS magic bytes
    try:
        data = firmware_path.read_bytes()
    except OSError as e:
        errors.append(f"Cannot read firmware: {e}")
        return None

    # SquashFS can use different byte orders
    sqfs_magic = [b"hsqs", b"sqsh", b"shsq", b"qshs"]
    offsets: list[int] = []
    for magic in sqfs_magic:
        idx = 0
        while True:
            idx = data.find(magic, idx)
            if idx == -1:
                break
            offsets.append(idx)
            idx += 4

    if not offsets:
        return None

    log.info("squashfs_offsets_found", count=len(offsets))

    # Try extracting from each offset until one works
    for offset in offsets:
        dest = extract_dir / f"squashfs-root-{offset}"
        dest.mkdir(exist_ok=True)

        rc, _, stderr = await _run(
            ["sasquatch", "-f", "-d", str(dest), "-o", str(offset), str(firmware_path)]
        )
        if rc == 0 and any(dest.iterdir()):
            log.info("sasquatch_success", offset=offset)
            return dest
        else:
            log.debug("sasquatch_failed_offset", offset=offset, stderr=stderr[:200])
            if dest.exists():
                shutil.rmtree(dest, ignore_errors=True)

    return None
