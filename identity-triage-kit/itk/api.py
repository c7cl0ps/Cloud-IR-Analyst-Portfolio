"""The two calls the Logic App makes, as plain functions (no Azure SDK, fully unit-testable).

  plan()        "Given this alert and what this tenant ingests, which KQL should I run?"
                Returns rendered queries (parameters already substituted) plus the skip list.
  score_alert() "Here are the results. How risky, how sure, what do I show the analyst?"
                Returns score, card and recommended steps.

The Logic App only does plumbing: run each planned query, hand the rows back. All the judgement
lives here, in tested code: the same code `itk.triage` runs locally.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .detections import DETECTIONS, build_card
from .runner import load_enrichments
from .scoring import recommendations, score


def available_sources(probe_tables, risk_populated: bool, kql_results: dict, graph_sp) -> set[str]:
    """What we could actually see for this alert: ingested tables, plus derived capabilities."""
    avail = set(probe_tables)
    if risk_populated and "SigninLogs" in avail:
        avail.add("IdentityProtection")   # P2: risk fields populated, not just the table present
    if graph_sp:
        avail.add("graph")
    if "cross_tenant_prevalence" in kql_results:
        avail.add("mssp")
    return avail


def plan(detection: str, alert: dict, probe_tables, source_refs: list[str]) -> dict:
    """source_refs: table prefixes for cross-tenant queries, e.g. ['workspace("<id>")', ...] in
    Sentinel or ['database("tenant_a")', ...] locally."""
    d = DETECTIONS[detection]
    values = d["params"](alert)
    queries, skipped = [], []
    for e in load_enrichments(detection):
        if e.scope != "mssp":
            missing = [t for t in e.requires if t not in probe_tables]
            if missing:
                skipped.append({"enrichment": e.name, "missing": missing})
                continue
        kql = e.render(values, source_refs)
        # kqlPacked returns ONE row with ONE JSON column, so the Logic App can json() it without
        # indexing columns: a bag for summary queries, a list of bags for table queries.
        body = kql.rstrip().rstrip(";")
        packed = body + ("\n| summarize Row = make_list(pack_all())" if e.returns == "rows"
                         else "\n| project Row = pack_all()")
        queries.append({"name": e.name, "scope": e.scope, "returns": e.returns, "kql": kql, "kqlPacked": packed})
    return {"queries": queries, "skipped": skipped}


def score_alert(detection: str, alert: dict, kql_results: dict, probe_tables, risk_populated: bool = False,
                graph_sp: dict | None = None, skipped: list[dict] | None = None, allow_auto_contain: bool = False,
                tenant_display: str = "", incident: str = "", now: str | None = None) -> dict:
    d = DETECTIONS[detection]
    skipped = list(skipped or [])
    if d["uses_graph"] and not graph_sp:
        # Every tenant running this detection is meant to have the lookup, so no result is a failure.
        skipped.append({"enrichment": "graph_service_principal", "missing": ["graph"], "error": "no result"})
    failed = {x["enrichment"] for x in skipped if "error" in x}   # the key, not its text, marks a failure
    avail = available_sources(probe_tables, risk_populated, kql_results, graph_sp)
    facts = {"alert": alert, "graph": {"sp": graph_sp}, "kql": kql_results,
             "now": now or datetime.now(timezone.utc).isoformat()}
    sr = score(d["model"], facts, avail, allow_auto_contain and d["can_contain"], failed)
    # Anything we meant to check and couldn't (failed lookup or query, untriaged alert) caps the
    # outcome: never auto-benign, never auto-contain.
    if failed:
        if sr.verdict == "likely_benign":
            sr.verdict = "review_low_visibility"
        sr.auto_contain_eligible = False
    s = sr.to_dict()
    recs = recommendations(d["model"], sr, alert)
    table = kql_results.get(d["table"]) if d.get("table") else None
    if table is not None and d.get("table_recs"):
        recs = d["table_recs"](table) + recs   # who-to-do-what first, tenant-level steps after
    return {"detection": detection, "score": s, "recommendations": recs, "skipped": skipped,
            "available": sorted(avail), "can_contain": d["can_contain"],
            "card": build_card(detection, alert, s, skipped, recs, tenant_display, incident, graph_sp, table),
            "table": table,
            "facts": facts}
