"""
RiskGraph - Cypher risk queries (also used by the report and health commands).
Kept in one place so queries/risk_queries.cypher can be pasted into Neo4j Browser.
"""

REPORTS = {
    "top_risky_endpoints": """
        MATCH (q:Request)-[:TARGETED]->(e:Endpoint)-[:ON_HOST]->(h:Host)
        WHERE q.verdict <> 'CLEAN'
        WITH h, e, count(q) AS malicious_requests, sum(q.risk_score) AS total_risk
        OPTIONAL MATCH (e)<-[:TARGETED]-(:Request)-[:TRIGGERED]->(:Rule)
                       -[:IN_CATEGORY]->(c:OwaspCategory)
        RETURN h.name AS host, e.path AS endpoint, malicious_requests, total_risk,
               count(DISTINCT c) AS owasp_categories
        ORDER BY total_risk DESC LIMIT 10
    """,
    "owasp_breakdown": """
        MATCH (q:Request)-[:TRIGGERED]->(r:Rule)-[:IN_CATEGORY]->(c:OwaspCategory)
        RETURN c.code AS code, c.name AS category,
               count(*) AS hits,
               sum(CASE WHEN r.severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_hits,
               count(DISTINCT q) AS requests
        ORDER BY hits DESC
    """,
    "multi_vector_endpoints": """
        MATCH (e:Endpoint)<-[:TARGETED]-(:Request)-[:TRIGGERED]->(:Rule)
              -[:IN_CATEGORY]->(c:OwaspCategory)
        WITH e, collect(DISTINCT c.code) AS categories
        WHERE size(categories) >= 2
        MATCH (e)-[:ON_HOST]->(h:Host)
        RETURN h.name AS host, e.path AS endpoint, categories
        ORDER BY size(categories) DESC
    """,
    "rule_cooccurrence": """
        MATCH (a:Rule)<-[:TRIGGERED]-(q:Request)-[:TRIGGERED]->(b:Rule)
        WHERE a.rule_id < b.rule_id
        RETURN a.rule_id AS rule_a, b.rule_id AS rule_b, count(q) AS together
        ORDER BY together DESC LIMIT 10
    """,
    "weakness_exposure_by_host": """
        MATCH (h:Host)<-[:ON_HOST]-(:Endpoint)<-[:TARGETED]-(q:Request)
              -[:TRIGGERED]->(:Rule)-[:MAPS_TO]->(w:Weakness)
        RETURN h.name AS host, w.cwe_id AS cwe, w.name AS weakness,
               count(DISTINCT q) AS requests
        ORDER BY host, requests DESC
    """,
    "critical_last_24h": """
        MATCH (q:Request)-[:TRIGGERED]->(r:Rule {severity: 'CRITICAL'}),
              (q)-[:TARGETED]->(e:Endpoint)-[:ON_HOST]->(h:Host)
        WHERE q.ts >= datetime() - duration('P1D')
        RETURN toString(q.ts) AS time, h.name AS host, e.path AS endpoint,
               r.rule_id AS rule, q.risk_score AS risk
        ORDER BY q.ts DESC LIMIT 25
    """,
}

HEALTH = {
    "request_count": "MATCH (q:Request) RETURN count(q) AS n",
    "requests_without_endpoint":
        "MATCH (q:Request) WHERE NOT (q)-[:TARGETED]->(:Endpoint) RETURN count(q) AS n",
    "rules_without_category":
        "MATCH (r:Rule) WHERE NOT (r)-[:IN_CATEGORY]->() RETURN count(r) AS n",
    "rules_without_cwe":
        "MATCH (r:Rule) WHERE NOT (r)-[:MAPS_TO]->() RETURN count(r) AS n",
    "flagged_without_hits":
        "MATCH (q:Request) WHERE q.verdict <> 'CLEAN' AND NOT (q)-[:TRIGGERED]->() "
        "RETURN count(q) AS n",
}
