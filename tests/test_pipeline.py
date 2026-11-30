import sqlite3

import pytest

from riskgraph import ontology as onto
from riskgraph.export_rdf import add_batch, schema_graph
from riskgraph.extract import SourceError, count_scans, extract
from riskgraph.load_neo4j import UPSERT_HITS, UPSERT_REQUESTS, UPSERT_RULES, load
from riskgraph.transform import normalise_host, normalise_path, transform

SCHEMA = """
CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL,
  timestamp TEXT NOT NULL, verdict TEXT NOT NULL, risk_score INTEGER, scan_time_ms REAL,
  anomaly_score REAL, method TEXT, host TEXT, path TEXT, query TEXT, body TEXT);
CREATE TABLE matches (id INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL,
  rule_id TEXT, rule_name TEXT, owasp TEXT, severity TEXT, target TEXT, matched TEXT);
"""


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "wallrus.db"
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    scans = [
        ("r1", "2026-11-30T05:00:00.000000Z", "BLOCKED", 65, "Shop.Example.com", "/login/"),
        ("r2", "2026-11-30T05:01:00Z", "CLEAN", 0, "shop.example.com", "/products?x=1"),
        ("r3", "not-a-time", "BLOCKED", 40, "api.example.com", "/fetch"),
        ("r1", "2026-11-30T05:02:00Z", "BLOCKED", 65, "shop.example.com", "/login"),  # dup
        ("r4", "2026-11-30T05:03:00Z", "WEIRD", 10, "api.example.com", "/x"),
    ]
    conn.executemany(
        "INSERT INTO scans (request_id,timestamp,verdict,risk_score,scan_time_ms,"
        "anomaly_score,method,host,path,query,body) VALUES (?,?,?,?,1.2,NULL,'GET',?,?,'','')",
        scans)
    conn.executemany(
        "INSERT INTO matches (request_id,rule_id,rule_name,owasp,severity,target,matched) "
        "VALUES (?,?,?,?,?,?,?)", [
            ("r1", "SQLI-001", "SQL Tautology", "A03:2021 - Injection", "CRITICAL", "query", "' or 1=1"),
            ("r1", "XSS-001", "Script Tag", "A03:2021 - Injection (XSS)", "CRITICAL", "query", "<script>"),
            ("r3", "SSRF-002", "Cloud Metadata", "A10:2021 - SSRF", "CRITICAL", "query", "169.254"),
            ("ghost", "PT-001", "Traversal", "A01:2021 - Broken Access Control", "HIGH", "url", "../"),
        ])
    conn.commit()
    conn.close()
    return path


def _all(db, **kw):
    return [transform(b) for b in extract(db, **kw)]


def test_owasp_parsing_and_cwe_mapping():
    ref = onto.parse_owasp("A03:2021 - Injection (XSS)")
    assert (ref.code, ref.name, ref.subtype, ref.key) == ("A03", "Injection", "XSS", "A03:2021")
    assert onto.parse_owasp("A10:2021 - SSRF").name == "Server-Side Request Forgery"
    assert onto.parse_owasp("garbage") is None
    assert onto.cwe_for_rule("SQLI-004") == "CWE-89"
    assert onto.cwe_for_rule("PT-003") == "CWE-158"  # per-rule override beats prefix
    assert onto.cwe_for_rule("NOPE-1") is None


def test_every_wallrus_prefix_has_a_cwe():
    for prefix, cwe in onto.PREFIX_TO_CWE.items():
        assert cwe in onto.CWE_NAMES, prefix


def test_normalisation():
    assert normalise_host("HTTPS://Shop.Example.com/path") == "shop.example.com"
    assert normalise_host(None) == "unknown-host"
    assert normalise_path("/login/?a=1") == "/login"
    assert normalise_path("") == "/"


def test_transform_validates_and_dedupes(db):
    (gb,) = _all(db)
    ids = [r["request_id"] for r in gb.requests]
    assert ids == ["r1", "r2"]
    assert gb.rejected == {"bad_timestamp": 1, "duplicate_request_id": 1,
                           "unknown_verdict": 1, "orphan_match": 1}  # r3 rejected; "ghost" never extracted
    assert gb.requests[0]["endpoint_key"] == "shop.example.com/login"
    assert {h["rule_id"] for h in gb.hits} == {"SQLI-001", "XSS-001"}
    xss = next(r for r in gb.rules if r["rule_id"] == "XSS-001")
    assert xss["owasp_subtype"] == "XSS" and xss["cwe_id"] == "CWE-79"


def test_incremental_extract_respects_watermark(db):
    batches = list(extract(db, since_id=3, batch_size=1))
    assert [b.scans[0]["id"] for b in batches] == [4, 5]
    assert count_scans(db) == 5 and count_scans(db, up_to_id=2) == 2


def test_missing_source_raises(tmp_path):
    with pytest.raises(SourceError):
        list(extract(tmp_path / "nope.db"))


class FakeTx:
    def __init__(self, log):
        self.log = log

    def run(self, query, **params):
        self.log.append((query, params["rows"]))
        return self

    def consume(self):
        return None


class FakeSession:
    def __init__(self):
        self.log = []

    def execute_write(self, fn):
        return fn(FakeTx(self.log))


def test_loader_writes_nodes_before_edges_in_chunks(db):
    (gb,) = _all(db)
    session = FakeSession()
    stats = load(session, gb, chunk=1)
    order = [q for q, _ in session.log]
    assert order.index(UPSERT_RULES) < order.index(UPSERT_REQUESTS) < order.index(UPSERT_HITS)
    assert all(len(rows) == 1 for _, rows in session.log)  # chunking honoured
    assert stats == {"rules": 2, "requests": 2, "hits": 2}


def test_cypher_is_idempotent_merge_only():
    for q in (UPSERT_RULES, UPSERT_REQUESTS, UPSERT_HITS):
        assert "CREATE " not in q and "MERGE" in q


def test_rdf_export_links_cwe(db):
    (gb,) = _all(db)
    g = schema_graph()
    add_batch(g, gb)
    ttl = g.serialize(format="turtle")
    assert "cwe.mitre.org/data/definitions/89.html" in ttl
    assert "rg:triggered" in ttl
