"""RiskGraph - configuration (environment variables, with local-dev defaults)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    source_db: Path
    state_file: Path
    out_dir: Path
    neo4j_uri: str
    neo4j_user: str
    neo4j_password: str
    batch_size: int


def load_settings() -> Settings:
    return Settings(
        source_db=Path(os.getenv("WALLRUS_DB", "../WALLRUS/logs/wallrus.db")),
        state_file=Path(os.getenv("RISKGRAPH_STATE", ".riskgraph_state.json")),
        out_dir=Path(os.getenv("RISKGRAPH_OUT", "out")),
        neo4j_uri=os.getenv("NEO4J_URI", "bolt://localhost:7687"),
        neo4j_user=os.getenv("NEO4J_USER", "neo4j"),
        neo4j_password=os.getenv("NEO4J_PASSWORD", "riskgraph123"),
        batch_size=int(os.getenv("RISKGRAPH_BATCH", "500")),
    )
