"""
RiskGraph - Load (Neo4j)

Idempotent loader: every write is a MERGE inside UNWIND batches, so re-running
a batch never creates duplicates. Uniqueness constraints are created first.
"""

from __future__ import annotations

from riskgraph.transform import GraphBatch

CONSTRAINTS = [
    "CREATE CONSTRAINT host_name IF NOT EXISTS FOR (n:Host) REQUIRE n.name IS UNIQUE",
    "CREATE CONSTRAINT endpoint_key IF NOT EXISTS FOR (n:Endpoint) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT request_id IF NOT EXISTS FOR (n:Request) REQUIRE n.request_id IS UNIQUE",
    "CREATE CONSTRAINT rule_id IF NOT EXISTS FOR (n:Rule) REQUIRE n.rule_id IS UNIQUE",
    "CREATE CONSTRAINT owasp_key IF NOT EXISTS FOR (n:OwaspCategory) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT cwe_id IF NOT EXISTS FOR (n:Weakness) REQUIRE n.cwe_id IS UNIQUE",
    "CREATE INDEX request_ts IF NOT EXISTS FOR (n:Request) ON (n.ts)",
]

UPSERT_RULES = """
UNWIND $rows AS r
MERGE (rule:Rule {rule_id: r.rule_id})
  SET rule.name = r.name, rule.severity = r.severity, rule.family = r.family
FOREACH (_ IN CASE WHEN r.owasp_key IS NULL THEN [] ELSE [1] END |
  MERGE (c:OwaspCategory {key: r.owasp_key})
    SET c.code = r.owasp_code, c.name = r.owasp_name
  MERGE (rule)-[ic:IN_CATEGORY]->(c)
    SET ic.subtype = r.owasp_subtype
)
FOREACH (_ IN CASE WHEN r.cwe_id IS NULL THEN [] ELSE [1] END |
  MERGE (w:Weakness {cwe_id: r.cwe_id})
    SET w.name = r.cwe_name, w.url = r.cwe_url
  MERGE (rule)-[:MAPS_TO]->(w)
)
"""

UPSERT_REQUESTS = """
UNWIND $rows AS r
MERGE (h:Host {name: r.host})
MERGE (e:Endpoint {key: r.endpoint_key})
  SET e.path = r.path
MERGE (e)-[:ON_HOST]->(h)
MERGE (q:Request {request_id: r.request_id})
  SET q.ts = datetime(r.ts), q.verdict = r.verdict, q.risk_score = r.risk_score,
      q.method = r.method, q.scan_time_ms = r.scan_time_ms
MERGE (q)-[:TARGETED]->(e)
"""

UPSERT_HITS = """
UNWIND $rows AS r
MATCH (q:Request {request_id: r.request_id})
MATCH (rule:Rule {rule_id: r.rule_id})
MERGE (q)-[t:TRIGGERED]->(rule)
  SET t.field = r.field, t.matched = r.matched
"""


def ensure_schema(session) -> None:
    for stmt in CONSTRAINTS:
        session.run(stmt).consume()


def _chunks(rows, size):
    for i in range(0, len(rows), size):
        yield rows[i:i + size]


def load(session, batch: GraphBatch, chunk: int = 500) -> dict:
    """Write one transformed batch. Order matters: rules and requests before edges."""
    for query, rows in ((UPSERT_RULES, batch.rules),
                        (UPSERT_REQUESTS, batch.requests),
                        (UPSERT_HITS, batch.hits)):
        for part in _chunks(rows, chunk):
            session.execute_write(lambda tx, q=query, p=part: tx.run(q, rows=p).consume())
    return {"rules": len(batch.rules), "requests": len(batch.requests),
            "hits": len(batch.hits)}
