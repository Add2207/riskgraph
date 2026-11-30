"""
RiskGraph - Extract

Reads WALLRUS's SQLite sink (logs/wallrus.db: tables `scans` and `matches`).
Extraction is incremental: only scans with id > watermark are pulled, and the
matches for exactly those request_ids are joined in.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, List

SCAN_COLS = ("id", "request_id", "timestamp", "verdict", "risk_score",
             "scan_time_ms", "anomaly_score", "method", "host", "path", "query")
MATCH_COLS = ("request_id", "rule_id", "rule_name", "owasp", "severity",
              "target", "matched")


@dataclass
class RawBatch:
    scans: List[dict] = field(default_factory=list)
    matches: List[dict] = field(default_factory=list)

    @property
    def max_id(self) -> int:
        return max((s["id"] for s in self.scans), default=0)


class SourceError(RuntimeError):
    pass


def _connect(db_path: Path) -> sqlite3.Connection:
    if not Path(db_path).exists():
        raise SourceError(f"WALLRUS database not found: {db_path}")
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)  # read-only
    conn.row_factory = sqlite3.Row
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    missing = {"scans", "matches"} - tables
    if missing:
        conn.close()
        raise SourceError(f"Source schema missing tables: {sorted(missing)}")
    return conn


def count_scans(db_path: Path, up_to_id: int | None = None) -> int:
    with _connect(db_path) as conn:
        if up_to_id is None:
            return conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        return conn.execute("SELECT COUNT(*) FROM scans WHERE id <= ?",
                            (up_to_id,)).fetchone()[0]


def extract(db_path: Path, since_id: int = 0, batch_size: int = 500) -> Iterator[RawBatch]:
    """Yield batches of new scans (id > since_id) with their matches."""
    conn = _connect(db_path)
    try:
        last = since_id
        while True:
            rows = conn.execute(
                f"SELECT {', '.join(SCAN_COLS)} FROM scans "
                "WHERE id > ? ORDER BY id LIMIT ?", (last, batch_size)
            ).fetchall()
            if not rows:
                break
            scans = [dict(r) for r in rows]
            ids = [s["request_id"] for s in scans]
            placeholders = ",".join("?" * len(ids))
            matches = [dict(r) for r in conn.execute(
                f"SELECT {', '.join(MATCH_COLS)} FROM matches "
                f"WHERE request_id IN ({placeholders})", ids)]
            batch = RawBatch(scans, matches)
            last = batch.max_id
            yield batch
    finally:
        conn.close()
