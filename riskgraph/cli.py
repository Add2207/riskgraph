"""
RiskGraph - command line

  python -m riskgraph run [--full]   incremental ETL: WALLRUS SQLite -> Neo4j
  python -m riskgraph health          data-quality + reconciliation checks (exit 1 on failure)
  python -m riskgraph report          run risk queries, print + save CSVs
  python -m riskgraph export-rdf      write ontology.ttl + riskgraph.ttl (no Neo4j needed)
  python -m riskgraph dry-run         extract + transform only, print what would load
"""

from __future__ import annotations

import argparse
import csv
import logging
import sys
from collections import Counter

from riskgraph import export_rdf, extract, queries, state
from riskgraph.config import load_settings
from riskgraph.transform import transform

log = logging.getLogger("riskgraph")


def _driver(cfg):
    from neo4j import GraphDatabase
    driver = GraphDatabase.driver(cfg.neo4j_uri, auth=(cfg.neo4j_user, cfg.neo4j_password))
    driver.verify_connectivity()
    return driver


def _batches(cfg, since: int):
    for raw in extract.extract(cfg.source_db, since_id=since, batch_size=cfg.batch_size):
        yield raw, transform(raw)


def cmd_run(cfg, args) -> int:
    from riskgraph.load_neo4j import ensure_schema, load

    prior = state.read(cfg.state_file)
    since = 0 if args.full else prior["watermark"]
    log.info("extracting scans with id > %s from %s", since, cfg.source_db)
    totals, rejected, watermark = Counter(), Counter(), since

    with _driver(cfg) as driver, driver.session() as session:
        ensure_schema(session)
        for raw, gb in _batches(cfg, since):
            totals.update(load(session, gb))
            rejected.update(gb.rejected)
            watermark = raw.max_id
            # checkpoint after every batch: a failure resumes from here, not from zero
            state.record_run(cfg.state_file, watermark, {"partial": True, **totals})

    stats = {**totals, "rejected": dict(rejected), "watermark": watermark}
    rejected_total = (0 if args.full else prior.get("rejected_total", 0)) + sum(rejected.values())
    state.record_run(cfg.state_file, watermark, stats, rejected_total=rejected_total)
    log.info("loaded %s | rejected %s | watermark %s", dict(totals), dict(rejected), watermark)
    return 0


def cmd_dry_run(cfg, args) -> int:
    totals, rejected, rules = Counter(), Counter(), set()
    for _, gb in _batches(cfg, 0):
        totals.update(requests=len(gb.requests), hits=len(gb.hits))
        rules.update(r["rule_id"] for r in gb.rules)
        rejected.update(gb.rejected)
    print(f"would load: {dict(totals, rules=len(rules))}")
    print(f"rejected:   {dict(rejected) or 'none'}")
    return 0


def cmd_health(cfg, args) -> int:
    st = state.read(cfg.state_file)
    checks, ok = [], True
    try:
        src = extract.count_scans(cfg.source_db, up_to_id=st["watermark"])
        checks.append(("source reachable", True, f"{src} scans up to watermark {st['watermark']}"))
    except extract.SourceError as e:
        checks.append(("source reachable", False, str(e)))
        src = None

    try:
        with _driver(cfg) as driver, driver.session() as session:
            got = {k: session.run(q).single()["n"] for k, q in queries.HEALTH.items()}
        checks.append(("neo4j reachable", True, cfg.neo4j_uri))
        if src is not None:
            # graph may hold fewer: rows rejected by validation are not loaded
            rejected = st.get("rejected_total", 0)
            match = got["request_count"] + rejected >= src
            checks.append(("source vs graph reconciliation", match,
                           f"source={src} graph={got['request_count']} rejected={rejected}"))
        for k in ("requests_without_endpoint", "rules_without_category",
                  "rules_without_cwe", "flagged_without_hits"):
            checks.append((k.replace("_", " "), got[k] == 0, f"{got[k]} found"))
    except Exception as e:  # noqa: BLE001 - health must report, not crash
        checks.append(("neo4j reachable", False, f"{type(e).__name__}: {e}"))

    checks.append(("last successful run", "last_run" in st, st.get("last_run", "never")))
    for name, passed, detail in checks:
        ok &= passed
        print(f"[{'PASS' if passed else 'FAIL'}] {name:<34} {detail}")
    return 0 if ok else 1


def cmd_report(cfg, args) -> int:
    out = cfg.out_dir / "reports"
    out.mkdir(parents=True, exist_ok=True)
    with _driver(cfg) as driver, driver.session() as session:
        for name, q in queries.REPORTS.items():
            rows = [r.data() for r in session.run(q)]
            path = out / f"{name}.csv"
            with path.open("w", newline="") as f:
                if rows:
                    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
                    w.writeheader()
                    w.writerows(rows)
            print(f"\n== {name} ({len(rows)} rows) -> {path}")
            for r in rows[:5]:
                print("  ", r)
    return 0


def cmd_export_rdf(cfg, args) -> int:
    schema, data, triples = export_rdf.write(cfg.out_dir, (gb for _, gb in _batches(cfg, 0)))
    print(f"wrote {schema} and {data} ({triples} triples)")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="riskgraph", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run")
    run.add_argument("--full", action="store_true", help="ignore watermark, reload everything")
    for name in ("health", "report", "export-rdf", "dry-run"):
        sub.add_parser(name)
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = load_settings()
    handler = {"run": cmd_run, "health": cmd_health, "report": cmd_report,
               "export-rdf": cmd_export_rdf, "dry-run": cmd_dry_run}[args.cmd]
    try:
        return handler(cfg, args)
    except extract.SourceError as e:
        log.error("%s", e)
        return 2


if __name__ == "__main__":
    sys.exit(main())
