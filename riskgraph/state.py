"""RiskGraph - run state (watermark for incremental loads + last-run metadata)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def read(path: Path) -> dict:
    if path.exists():
        return json.loads(path.read_text())
    return {"watermark": 0, "runs": []}


def record_run(path: Path, watermark: int, stats: dict, keep: int = 20, **fields) -> dict:
    state = read(path)
    state.update(fields)
    state["watermark"] = watermark
    state["last_run"] = datetime.now(timezone.utc).isoformat()
    state["runs"] = (state.get("runs", []) + [{"at": state["last_run"], **stats}])[-keep:]
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2))
    tmp.replace(path)  # atomic swap so a crash never leaves half-written state
    return state
