"""
Generate realistic WALLRUS scan data by running the real WALLRUS engine + logger
over the attack/clean samples in WALLRUS/data/raw/sample_requests.txt, replayed
against a few hosts and spread over the last N days.

  python scripts/seed_wallrus.py --wallrus ../WALLRUS --count 600 --days 7

Writes to <wallrus>/logs/wallrus.db (+ the JSON sink) exactly as `wallrus scan` would.
"""

from __future__ import annotations

import argparse
import random
import re
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HOSTS = ["shop.example.com", "api.example.com", "admin.example.com", "auth.example.com"]


def load_samples(path: Path) -> list[str]:
    text = path.read_text()
    blocks = re.split(r"^###\s+\S+\s*$", text, flags=re.M)[1:]
    samples = []
    for b in blocks:
        lines = [ln for ln in b.strip().splitlines() if not ln.startswith("# ──")]
        raw = "\n".join(lines).strip()
        if raw:
            samples.append(raw)
    return samples


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wallrus", type=Path, default=Path("../WALLRUS"))
    ap.add_argument("--count", type=int, default=600)
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--clean-ratio", type=float, default=0.6,
                    help="share of traffic that is benign")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    sys.path.insert(0, str(args.wallrus / "src"))
    from wallrus.core.engine import DetectionPipeline
    from wallrus.core.parser import parse_http_request
    from wallrus.utils.logger import WAFLogger

    rng = random.Random(args.seed)
    samples = load_samples(args.wallrus / "data" / "raw" / "sample_requests.txt")
    pipeline, logger = DetectionPipeline(), WAFLogger(args.wallrus / "logs")

    parsed = []
    for raw in samples:
        try:
            req = parse_http_request(raw)
        except Exception:  # noqa: BLE001 - skip samples the parser rejects
            continue
        parsed.append((raw, pipeline.analyze(req).verdict))
    clean = [r for r, v in parsed if v == "CLEAN"] or [parsed[0][0]]
    attacks = [r for r, v in parsed if v != "CLEAN"]
    print(f"{len(parsed)} samples parsed: {len(clean)} clean, {len(attacks)} attack")

    db = args.wallrus / "logs" / "wallrus.db"
    start_id = sqlite3.connect(db).execute("SELECT COALESCE(MAX(id),0) FROM scans").fetchone()[0]

    for _ in range(args.count):
        raw = rng.choice(clean if rng.random() < args.clean_ratio else attacks)
        host = rng.choice(HOSTS)
        raw = re.sub(r"^Host:.*$", f"Host: {host}", raw, count=1, flags=re.M | re.I)
        req = parse_http_request(raw)
        logger.log(req, pipeline.analyze(req))

    # WALLRUS stamps "now"; spread the new rows over the last N days for realistic history
    now = datetime.now(timezone.utc)
    conn = sqlite3.connect(db)
    rows = conn.execute("SELECT id FROM scans WHERE id > ?", (start_id,)).fetchall()
    for (rid,) in rows:
        ts = now - timedelta(seconds=rng.randint(0, args.days * 86400))
        conn.execute("UPDATE scans SET timestamp=? WHERE id=?",
                     (ts.strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z", rid))
    conn.commit()
    total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    conn.close()
    print(f"logged {len(rows)} scans -> {db} (total {total})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
