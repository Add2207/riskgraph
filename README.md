# RiskGraph

Turns [WALLRUS](https://github.com/Add2207/WALLRUS) web-attack scan logs into a **cyber-risk knowledge graph** in Neo4j, linking every finding to its OWASP Top 10 category and MITRE CWE weakness, with the same graph exported as RDF/Turtle.

```
WALLRUS SQLite (scans, matches)
        │  extract   - incremental, read-only, watermark on scans.id
        ▼
  transform          - validate, de-duplicate, normalise host/path,
        │              parse OWASP labels, map rules -> CWE
        ├──────────► Neo4j      (MERGE-only, idempotent, batched UNWIND)
        └──────────► RDF/Turtle (ontology.ttl + riskgraph.ttl)
                         │
     health checks ◄─────┤  report: Cypher risk queries -> CSV
```

## Graph model (ontology)

| Node | Key | Linked by |
|---|---|---|
| `Host` | `name` | `(Endpoint)-[:ON_HOST]->(Host)` |
| `Endpoint` | `key` = host+path | `(Request)-[:TARGETED]->(Endpoint)` |
| `Request` | `request_id` | `(Request)-[:TRIGGERED {field, matched}]->(Rule)` |
| `Rule` | `rule_id` | `(Rule)-[:IN_CATEGORY]->(OwaspCategory)`, `(Rule)-[:MAPS_TO]->(Weakness)` |
| `OwaspCategory` | `key` e.g. `A03:2021` | |
| `Weakness` | `cwe_id` e.g. `CWE-89` | `url` → MITRE definition |

All 31 WALLRUS rules map to an OWASP category and a CWE (see `riskgraph/ontology.py`).

## Runbook

### 1. Setup (once)
```bash
git clone https://github.com/Add2207/WALLRUS.git
git clone <this repo> riskgraph && cd riskgraph
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
docker compose up -d                                   # Neo4j on :7474 (browser) / :7687 (bolt)
```

### 2. Generate scan data with WALLRUS
```bash
python scripts/seed_wallrus.py --wallrus ../WALLRUS --count 600 --days 7
```
This runs WALLRUS's real engine + logger over its sample requests, replayed across 4 hosts, and writes `../WALLRUS/logs/wallrus.db`.

### 3. Load and verify
```bash
python -m riskgraph dry-run      # validate without touching Neo4j
python -m riskgraph run          # incremental load (re-run any time; only new scans load)
python -m riskgraph health       # PASS/FAIL checks, exit code 1 on any FAIL
python -m riskgraph report       # risk queries -> out/reports/*.csv
python -m riskgraph export-rdf   # out/ontology.ttl, out/riskgraph.ttl
```
Open http://localhost:7474 (neo4j / riskgraph123) and paste queries from `queries/risk_queries.cypher`.

### Configuration (env vars)
| Var | Default |
|---|---|
| `WALLRUS_DB` | `../WALLRUS/logs/wallrus.db` |
| `NEO4J_URI` / `NEO4J_USER` / `NEO4J_PASSWORD` | `bolt://localhost:7687` / `neo4j` / `riskgraph123` |
| `RISKGRAPH_BATCH` | `500` |
| `RISKGRAPH_STATE` | `.riskgraph_state.json` |

### Scheduling (cron, every 15 min)
```
*/15 * * * * cd /path/riskgraph && .venv/bin/python -m riskgraph run && .venv/bin/python -m riskgraph health || echo "riskgraph health FAILED" | logger
```

## Health checks
| Check | Fails when |
|---|---|
| source reachable | `wallrus.db` missing or `scans`/`matches` tables absent |
| neo4j reachable | driver can't connect |
| source vs graph reconciliation | graph requests + rejected rows < source rows up to the watermark |
| requests without endpoint | a `Request` has no `TARGETED` edge |
| rules without category / CWE | ontology mapping gap (new WALLRUS rule not mapped) |
| flagged without hits | BLOCKED/FLAGGED request with no `TRIGGERED` edge |
| last successful run | pipeline has never completed |

## Data-quality rules (transform)
Rows are rejected (and counted by reason) for: missing `request_id`, duplicate `request_id`, unparseable timestamp, unknown verdict, unknown severity, matches whose scan was rejected.

## Troubleshooting
| Symptom | Fix |
|---|---|
| `ServiceUnavailable` | `docker compose ps`; wait for the healthcheck, then retry |
| `AuthError` | password in `NEO4J_PASSWORD` must match `NEO4J_AUTH` in compose |
| reconciliation FAIL after a crash | `python -m riskgraph run` resumes from the last checkpointed batch |
| need a clean rebuild | `MATCH (n) DETACH DELETE n` in Browser, then `python -m riskgraph run --full` |

## Tests
```bash
pytest -q
```
Covers OWASP parsing, CWE mapping, normalisation, validation/dedup, incremental extraction, loader ordering/chunking, MERGE-only Cypher and RDF CWE links. CI runs them on every push.

## Graph view
![RiskGraph in Neo4j](docs/graph.png)
