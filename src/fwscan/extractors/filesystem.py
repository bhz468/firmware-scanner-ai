"""Filesystem indexing — fast single walk with byte-level classification."""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass, field
from pathlib import Path

from fwscan.utils.logging import get_logger

log = get_logger("filesystem")

# Skip these extensions (binary/media/style files — useless for security analysis)
SKIP_EXTENSIONS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".svg",
        ".webp",
        ".mp3",
        ".mp4",
        ".wav",
        ".avi",
        ".mkv",
        ".flv",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".otf",
        ".pyc",
        ".pyo",
        ".class",
        ".o",
        ".ko",
        ".gz",
        ".bz2",
        ".xz",
        ".zip",
        ".tar",
        ".rar",
        ".7z",
        ".css",
        ".min.js",
        ".map",
    }
)

# Directories to skip entirely (no security value)
SKIP_DIRS = frozenset(
    {
        "__pycache__",
        "node_modules",
        ".git",
        "locale",
        "locales",
        "i18n",
        "l10n",
        "fonts",
        "icons",
        "images",
    }
)

# ELF magic bytes — first 4 bytes of every ELF binary
ELF_MAGIC = b"\x7fELF"

# Config file extensions
CONFIG_EXTENSIONS = frozenset(
    {
        ".conf",
        ".cfg",
        ".ini",
        ".yaml",
        ".yml",
        ".json",
        ".xml",
        ".properties",
        ".env",
        ".toml",
    }
)

# Known config filenames in firmware (router/IoT specific)
CONFIG_NAMES = frozenset(
    {
        "passwd",
        "shadow",
        "hosts",
        "resolv.conf",
        "httpd.conf",
        "nginx.conf",
        "sshd_config",
        "ssh_config",
        "lighttpd.conf",
        "wireless",
        "network",
        "firewall",
        "dhcp",
        "dropbear",
        "uhttpd",
        "miniupnpd.conf",
        "smb.conf",
        "vsftpd.conf",
    }
)

# Text file extensions
TEXT_EXTENSIONS = frozenset(
    {
        ".txt",
        ".sh",
        ".py",
        ".pl",
        ".rb",
        ".lua",
        ".awk",
        ".sed",
        ".html",
        ".htm",
        ".md",
        ".log",
    }
)


@dataclass
class FileIndex:
    """Index of all files in the extracted filesystem, classified by type."""

    rootfs: Path
    text_files: list[Path] = field(default_factory=list)
    elf_binaries: list[Path] = field(default_factory=list)
    config_files: list[Path] = field(default_factory=list)
    all_files: list[Path] = field(default_factory=list)
    total_size: int = 0

    @property
    def file_count(self) -> int:
        return len(self.all_files)


async def index_filesystem(rootfs: Path) -> FileIndex:
    """
    Walk the rootfs once and classify every file by reading its first 4 bytes.
    Runs the synchronous walk in a thread executor to avoid blocking async code.
    """
    idx = FileIndex(rootfs=rootfs)

    # Run the blocking walk in a thread so it doesn't freeze the event loop
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, _walk_sync, rootfs, idx)

    log.info(
        "filesystem_indexed",
        total=idx.file_count,
        text=len(idx.text_files),
        elf=len(idx.elf_binaries),
        config=len(idx.config_files),
        size_mb=round(idx.total_size / (1024 * 1024), 1),
    )
    return idx


def _walk_sync(rootfs: Path, idx: FileIndex) -> None:
    """Synchronous walk — classifies each file by its first 4 bytes."""
    for dirpath, dirnames, filenames in os.walk(rootfs):
        # Remove skippable directories so os.walk doesn't enter them
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for fname in filenames:
            fpath = Path(dirpath) / fname

            # Skip symlinks pointing outside rootfs (potential symlink attacks)
            if fpath.is_symlink():
                try:
                    resolved = fpath.resolve()
                    if not str(resolved).startswith(str(rootfs)):
                        continue
                except (OSError, ValueError):
                    continue

            if not fpath.is_file():
                continue

            # Skip empty files and files > 100 MB
            try:
                size = fpath.stat().st_size
            except OSError:
                continue

            if size == 0 or size > 100 * 1024 * 1024:
                continue

            idx.all_files.append(fpath)
            idx.total_size += size

            # Skip known useless extensions
            suffix = fpath.suffix.lower()
            if suffix in SKIP_EXTENSIONS:
                continue

            # Read first 4 bytes to classify
            try:
                with open(fpath, "rb") as f:
                    header = f.read(4)
            except OSError:
                continue

            # Classification
            if header == ELF_MAGIC:
                idx.elf_binaries.append(fpath)
            elif _is_config(fpath):
                idx.config_files.append(fpath)
                idx.text_files.append(fpath)  # configs are also searchable as text
            elif _is_likely_text(header, fpath, size):
                idx.text_files.append(fpath)


def _is_config(path: Path) -> bool:
    """Check if a file is likely a configuration file."""
    if path.suffix.lower() in CONFIG_EXTENSIONS:
        return True
    if path.name in CONFIG_NAMES:
        return True
    # Files under /etc/ are almost always configs in firmware
    if "etc" in path.parts:
        return True
    return False


def _is_likely_text(header: bytes, path: Path, size: int) -> bool:
    """
    Heuristic: is this file likely text?
    Instead of running `file` command (slow subprocess), we check:
    1. No null bytes in the header (binary files almost always have them)
    2. Known text extension
    3. Files in /bin, /sbin, /etc with no extension (often shell scripts)
    """
    if size > 10 * 1024 * 1024:  # skip > 10 MB for text analysis
        return False

    # Null bytes in header = binary file
    if b"\x00" in header:
        return False

    # Known text extensions
    if path.suffix.lower() in TEXT_EXTENSIONS:
        return True

    # Files with no extension in script directories are often shell scripts
    if not path.suffix:
        script_dirs = {"etc", "bin", "sbin", "init.d", "rc.d"}
        if script_dirs & {p.lower() for p in path.parts}:
            return True

    return False
