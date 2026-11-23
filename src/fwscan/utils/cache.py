"""Scan result caching with full-file SHA-256 hashing."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

from fwscan.utils.logging import get_logger

log = get_logger("cache")

DEFAULT_DB = Path("/tmp/fwscan_cache.db")
HASH_CHUNK = 8192


def file_sha256(path: Path) -> str:
    """Compute SHA-256 of the entire file, reading in 8KB chunks."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(HASH_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _connect(db_path: Path) -> sqlite3.Connection:
    """Open or create the cache database."""
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE IF NOT EXISTS scan_cache "
        "(sha256 TEXT PRIMARY KEY, findings TEXT, scanned_at TEXT)"
    )
    conn.commit()
    return conn


def cache_get(sha256: str, db_path: Path = DEFAULT_DB) -> list | None:
    """Return cached findings or None if not found."""
    try:
        conn = _connect(db_path)
        row = conn.execute(
            "SELECT findings FROM scan_cache WHERE sha256 = ?", (sha256,)
        ).fetchone()
        conn.close()
        if row:
            log.info("cache_hit", sha256=sha256[:12])
            return json.loads(row[0])
    except Exception:
        log.warning("cache_read_failed", sha256=sha256[:12], exc_info=True)
    return None


def cache_set(sha256: str, findings: list, db_path: Path = DEFAULT_DB) -> None:
    """Store findings in cache."""
    try:
        conn = _connect(db_path)
        conn.execute(
            "INSERT OR REPLACE INTO scan_cache (sha256, findings, scanned_at) "
            "VALUES (?, ?, datetime('now'))",
            (sha256, json.dumps(findings)),
        )
        conn.commit()
        conn.close()
        log.info("cache_stored", sha256=sha256[:12], count=len(findings))
    except Exception:
        log.warning("cache_write_failed", sha256=sha256[:12], exc_info=True)
