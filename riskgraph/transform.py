"""
RiskGraph - Transform

Validates and normalises raw WALLRUS rows into graph-ready records:
  * drops rows that fail validation (with a reason, for the data-quality report)
  * de-duplicates by request_id
  * normalises host/path, parses OWASP labels, attaches CWE ids
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import List

from riskgraph import ontology as onto
from riskgraph.extract import RawBatch


@dataclass
class GraphBatch:
    requests: List[dict] = field(default_factory=list)   # one per scan
    hits: List[dict] = field(default_factory=list)       # Request -> Rule edges
    rules: List[dict] = field(default_factory=list)      # reference data
    rejected: Counter = field(default_factory=Counter)   # reason -> count


def _parse_ts(ts: str) -> str | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.isoformat()


def normalise_host(host: str | None) -> str:
    h = (host or "").strip().lower()
    if h.startswith(("http://", "https://")):
        h = h.split("://", 1)[1]
    return h.split("/")[0] or "unknown-host"


def normalise_path(path: str | None) -> str:
    p = (path or "/").split("?", 1)[0].strip() or "/"
    if not p.startswith("/"):
        p = "/" + p
    return p.rstrip("/") or "/"


def transform(raw: RawBatch) -> GraphBatch:
    out = GraphBatch()
    seen: set[str] = set()
    valid_ids: set[str] = set()

    for s in raw.scans:
        rid = s.get("request_id")
        if not rid:
            out.rejected["missing_request_id"] += 1
            continue
        if rid in seen:
            out.rejected["duplicate_request_id"] += 1
            continue
        seen.add(rid)

        ts = _parse_ts(s.get("timestamp"))
        if ts is None:
            out.rejected["bad_timestamp"] += 1
            continue
        verdict = (s.get("verdict") or "").upper()
        if verdict not in onto.VERDICTS:
            out.rejected["unknown_verdict"] += 1
            continue

        score = s.get("risk_score")
        score = max(0, min(int(score), 100)) if score is not None else 0
        host, path = normalise_host(s.get("host")), normalise_path(s.get("path"))

        out.requests.append({
            "request_id": rid,
            "ts": ts,
            "verdict": verdict,
            "risk_score": score,
            "method": (s.get("method") or "GET").upper(),
            "scan_time_ms": float(s.get("scan_time_ms") or 0.0),
            "host": host,
            "path": path,
            "endpoint_key": f"{host}{path}",
        })
        valid_ids.add(rid)

    rules: dict[str, dict] = {}
    for m in raw.matches:
        rid, rule_id = m.get("request_id"), m.get("rule_id")
        if rid not in valid_ids:
            out.rejected["orphan_match"] += 1
            continue
        if not rule_id:
            out.rejected["match_missing_rule"] += 1
            continue
        sev = (m.get("severity") or "").upper()
        if sev not in onto.SEVERITIES:
            out.rejected["unknown_severity"] += 1
            continue

        out.hits.append({
            "request_id": rid,
            "rule_id": rule_id,
            "field": m.get("target") or "unknown",
            "matched": (m.get("matched") or "")[:200],
        })

        if rule_id not in rules:
            ref = onto.parse_owasp(m.get("owasp") or "")
            cwe = onto.cwe_for_rule(rule_id)
            rules[rule_id] = {
                "rule_id": rule_id,
                "name": m.get("rule_name") or rule_id,
                "severity": sev,
                "family": onto.rule_family(rule_id),
                "owasp_key": ref.key if ref else None,
                "owasp_code": ref.code if ref else None,
                "owasp_name": ref.name if ref else None,
                "owasp_subtype": ref.subtype if ref else None,
                "cwe_id": cwe,
                "cwe_name": onto.CWE_NAMES.get(cwe) if cwe else None,
                "cwe_url": onto.cwe_url(cwe) if cwe else None,
            }

    out.rules = list(rules.values())
    return out
