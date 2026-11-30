"""
RiskGraph - Ontology

The vocabulary the graph is built on. Every WALLRUS finding is linked to:
  * an OWASP Top 10 (2021) category   -> (:OwaspCategory)
  * a MITRE CWE weakness              -> (:Weakness)
  * an attack family (SQLI, XSS, ...) -> Rule.family

Graph model (Neo4j):

  (:Host {name})
  (:Endpoint {key, path})-[:ON_HOST]->(:Host)
  (:Request {request_id, ts, verdict, risk_score, method, scan_time_ms})
        -[:TARGETED]->(:Endpoint)
  (:Request)-[:TRIGGERED {field, matched}]->(:Rule {rule_id, name, severity, family})
  (:Rule)-[:IN_CATEGORY]->(:OwaspCategory {code, name, subtype})
  (:Rule)-[:MAPS_TO]->(:Weakness {cwe_id, name, url})
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

# ── Node labels / relationship types (single source of truth) ────────────────
HOST, ENDPOINT, REQUEST, RULE, CATEGORY, WEAKNESS = (
    "Host", "Endpoint", "Request", "Rule", "OwaspCategory", "Weakness",
)
ON_HOST, TARGETED, TRIGGERED, IN_CATEGORY, MAPS_TO = (
    "ON_HOST", "TARGETED", "TRIGGERED", "IN_CATEGORY", "MAPS_TO",
)

VERDICTS = {"BLOCKED", "FLAGGED", "CLEAN"}
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}

# ── OWASP Top 10 (2021) ───────────────────────────────────────────────────────
OWASP_2021 = {
    "A01": "Broken Access Control",
    "A02": "Cryptographic Failures",
    "A03": "Injection",
    "A04": "Insecure Design",
    "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components",
    "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures",
    "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}

# ── CWE mapping: rule-ID prefix -> CWE (with per-rule overrides) ──────────────
CWE_NAMES = {
    "CWE-20":   "Improper Input Validation",
    "CWE-22":   "Path Traversal",
    "CWE-36":   "Absolute Path Traversal",
    "CWE-78":   "OS Command Injection",
    "CWE-79":   "Cross-site Scripting",
    "CWE-89":   "SQL Injection",
    "CWE-90":   "LDAP Injection",
    "CWE-113":  "HTTP Response Splitting (CRLF)",
    "CWE-158":  "Null Byte Injection",
    "CWE-307":  "Excessive Authentication Attempts",
    "CWE-502":  "Deserialization of Untrusted Data",
    "CWE-598":  "Sensitive Data in GET Query String",
    "CWE-601":  "Open Redirect",
    "CWE-611":  "XML External Entity (XXE)",
    "CWE-918":  "Server-Side Request Forgery",
    "CWE-1336": "Server-Side Template Injection",
}

PREFIX_TO_CWE = {
    "SQLI": "CWE-89", "XSS": "CWE-79", "PT": "CWE-22", "CMDI": "CWE-78",
    "LDAPI": "CWE-90", "XXE": "CWE-611", "SSRF": "CWE-918", "SDE": "CWE-598",
    "AUTH": "CWE-307", "SSTI": "CWE-1336", "DESER": "CWE-502", "OR": "CWE-601",
    "HI": "CWE-113",
}
RULE_TO_CWE = {  # more specific than the prefix default
    "PT-002": "CWE-36",
    "PT-003": "CWE-158",
    "HI-002": "CWE-20",
}

_OWASP_RE = re.compile(r"^\s*(A\d{2}):(\d{4})\s*-\s*([^(]+?)\s*(?:\(([^)]+)\))?\s*$")


@dataclass(frozen=True)
class OwaspRef:
    code: str               # "A03"
    year: str               # "2021"
    name: str               # canonical OWASP name
    subtype: Optional[str]  # "XSS", "Command", ... (WALLRUS adds these in brackets)

    @property
    def key(self) -> str:
        return f"{self.code}:{self.year}"


def parse_owasp(raw: str) -> Optional[OwaspRef]:
    """'A03:2021 - Injection (XSS)' -> OwaspRef('A03', '2021', 'Injection', 'XSS')."""
    if not raw:
        return None
    m = _OWASP_RE.match(raw)
    if not m:
        return None
    code, year, label, subtype = m.groups()
    name = OWASP_2021.get(code, label.split("/")[0].strip())
    return OwaspRef(code, year, name, subtype.strip() if subtype else None)


def rule_family(rule_id: str) -> str:
    return rule_id.split("-", 1)[0].upper() if rule_id else "UNKNOWN"


def cwe_for_rule(rule_id: str) -> Optional[str]:
    return RULE_TO_CWE.get(rule_id) or PREFIX_TO_CWE.get(rule_family(rule_id))


def cwe_url(cwe_id: str) -> str:
    return f"https://cwe.mitre.org/data/definitions/{cwe_id.split('-')[1]}.html"
