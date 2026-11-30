"""
RiskGraph - RDF export

Writes the same graph as RDF (Turtle) so it can be loaded into RDF
knowledge-graph platforms and SPARQL stores. CWE weaknesses are linked to
their MITRE definition pages via rdfs:seeAlso (semantic linking).

  ontology.ttl  - classes and properties only (the schema)
  riskgraph.ttl - schema + instance data
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import quote

from rdflib import RDF, RDFS, XSD, Graph, Literal, Namespace, URIRef
from rdflib.namespace import OWL

from riskgraph import ontology as onto
from riskgraph.transform import GraphBatch

RG = Namespace("https://github.com/Add2207/riskgraph/ontology#")
ID = Namespace("https://github.com/Add2207/riskgraph/id/")

_CLASSES = {
    onto.HOST: "A web host seen in WALLRUS traffic",
    onto.ENDPOINT: "A host + path that received requests",
    onto.REQUEST: "One HTTP request scanned by WALLRUS",
    onto.RULE: "A WALLRUS detection rule",
    onto.CATEGORY: "An OWASP Top 10 (2021) category",
    onto.WEAKNESS: "A MITRE CWE weakness",
}
_OBJECT_PROPS = {  # name: (domain, range)
    "onHost": (onto.ENDPOINT, onto.HOST),
    "targeted": (onto.REQUEST, onto.ENDPOINT),
    "triggered": (onto.REQUEST, onto.RULE),
    "inCategory": (onto.RULE, onto.CATEGORY),
    "mapsTo": (onto.RULE, onto.WEAKNESS),
}
_DATA_PROPS = ["verdict", "riskScore", "timestamp", "method", "severity",
               "family", "path", "code", "cweId"]


def _iri(kind: str, key: str) -> URIRef:
    return ID[f"{kind.lower()}/{quote(key, safe='')}"]


def schema_graph() -> Graph:
    g = Graph()
    g.bind("rg", RG)
    g.bind("owl", OWL)
    for cls, comment in _CLASSES.items():
        g.add((RG[cls], RDF.type, OWL.Class))
        g.add((RG[cls], RDFS.label, Literal(cls)))
        g.add((RG[cls], RDFS.comment, Literal(comment)))
    for prop, (dom, rng) in _OBJECT_PROPS.items():
        g.add((RG[prop], RDF.type, OWL.ObjectProperty))
        g.add((RG[prop], RDFS.domain, RG[dom]))
        g.add((RG[prop], RDFS.range, RG[rng]))
    for prop in _DATA_PROPS:
        g.add((RG[prop], RDF.type, OWL.DatatypeProperty))
    return g


def add_batch(g: Graph, batch: GraphBatch) -> None:
    g.bind("rgid", ID)
    for r in batch.rules:
        rule = _iri("rule", r["rule_id"])
        g.add((rule, RDF.type, RG[onto.RULE]))
        g.add((rule, RDFS.label, Literal(r["name"])))
        g.add((rule, RG.severity, Literal(r["severity"])))
        g.add((rule, RG.family, Literal(r["family"])))
        if r["owasp_key"]:
            cat = _iri("owasp", r["owasp_key"])
            g.add((cat, RDF.type, RG[onto.CATEGORY]))
            g.add((cat, RDFS.label, Literal(r["owasp_name"])))
            g.add((cat, RG.code, Literal(r["owasp_code"])))
            g.add((rule, RG.inCategory, cat))
        if r["cwe_id"]:
            w = _iri("cwe", r["cwe_id"])
            g.add((w, RDF.type, RG[onto.WEAKNESS]))
            g.add((w, RDFS.label, Literal(r["cwe_name"] or r["cwe_id"])))
            g.add((w, RG.cweId, Literal(r["cwe_id"])))
            g.add((w, RDFS.seeAlso, URIRef(r["cwe_url"])))
            g.add((rule, RG.mapsTo, w))

    for q in batch.requests:
        host, ep, req = (_iri("host", q["host"]), _iri("endpoint", q["endpoint_key"]),
                         _iri("request", q["request_id"]))
        g.add((host, RDF.type, RG[onto.HOST]))
        g.add((host, RDFS.label, Literal(q["host"])))
        g.add((ep, RDF.type, RG[onto.ENDPOINT]))
        g.add((ep, RG.path, Literal(q["path"])))
        g.add((ep, RG.onHost, host))
        g.add((req, RDF.type, RG[onto.REQUEST]))
        g.add((req, RG.targeted, ep))
        g.add((req, RG.verdict, Literal(q["verdict"])))
        g.add((req, RG.riskScore, Literal(q["risk_score"], datatype=XSD.integer)))
        g.add((req, RG.method, Literal(q["method"])))
        g.add((req, RG.timestamp, Literal(q["ts"], datatype=XSD.dateTime)))

    for h in batch.hits:
        g.add((_iri("request", h["request_id"]), RG.triggered, _iri("rule", h["rule_id"])))


def write(out_dir: Path, batches) -> tuple[Path, Path, int]:
    out_dir.mkdir(parents=True, exist_ok=True)
    schema_path = out_dir / "ontology.ttl"
    schema_graph().serialize(schema_path, format="turtle")
    g = schema_graph()
    for b in batches:
        add_batch(g, b)
    data_path = out_dir / "riskgraph.ttl"
    g.serialize(data_path, format="turtle")
    return schema_path, data_path, len(g)
