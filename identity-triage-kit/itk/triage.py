"""Local stand-in for the triage Logic App. It does the same plumbing in the same order, and
calls the same itk.api functions the Azure Function exposes.

    python -m itk.triage oauth                          # triage every tenant, write cards
    python -m itk.triage spray                          # password spray (recommend-only)
    python -m itk.triage travel                         # impossible travel (recommend-only)
    python -m itk.triage oauth --tenant tenant_b
    python -m itk.triage oauth --decision contain       # plan containment (dry run) for contain-recommended
    python -m itk.triage oauth --decision contain --execute   # apply to the MOCK Graph

Per tenant: TenantConfig -> capability probe -> tuned rule -> [Graph SP lookup] -> api.plan ->
run planned KQL -> api.score_alert -> card -> (decision) -> evidence + containment.
"""
from __future__ import annotations

import argparse
import csv
import json
from dataclasses import dataclass, field

from . import ROOT
from .api import plan, score_alert
from .contain import contain_oauth
from .detections import CLI_NAMES, DETECTIONS
from .graph_mock import MockGraph
from .kusto import Kusto
from .runner import Rule, capabilities, local_refs, run_rule

OUT = ROOT / "out"


def tenant_config() -> list[dict]:
    with (ROOT / "watchlists" / "tenant_config.csv").open(newline="") as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        for b in ("ContainmentAppConsented", "AllowAutoContain"):
            r[b] = r[b].strip().lower() == "true"
    return rows


@dataclass
class Triage:
    tenant: str
    alert: dict
    score: dict
    skipped: list[dict]
    card_path: str
    incident: str
    facts: dict = field(default_factory=dict)
    title: str = ""
    recs: list[str] = field(default_factory=list)


def triage(k: Kusto, cfg: dict, detection: str, all_dbs: list[str], graph: MockGraph | None,
           lookback: str = "8d") -> list[Triage] | str:
    d = DETECTIONS[detection]
    db = cfg["TenantKey"]
    caps = capabilities(k, db)
    rule = Rule.load(d["rule"])
    alerts = run_rule(k, db, rule, caps, lookback)
    if alerts is None:
        missing = [t for t in rule.required_tables if t not in caps]
        return f"rule not supported: tenant doesn't ingest {', '.join(missing)} (no visibility, not 'no attacks')"
    now = k.query(db, "print now = now()")[0]["now"]
    tables = caps - {"IdentityProtection"}
    short = next(c for c, n in CLI_NAMES.items() if n == detection)
    results = []
    for i, a in enumerate(alerts, 1):
        sp = graph.get_service_principal(a["SpObjectId"]) if d["uses_graph"] and graph else None
        p = plan(detection, a, tables, local_refs(all_dbs))
        kql = {}
        for q in p["queries"]:
            rows = k.query(db, q["kql"])   # locally the MSSP and tenant "workspaces" share one engine
            kql[q["name"]] = rows if q["returns"] == "rows" else (rows[0] if rows else {})
        incident = f"{db}-{short}-{i:03d}"
        r = score_alert(detection, a, kql, tables, "IdentityProtection" in caps, sp, p["skipped"],
                        cfg["AllowAutoContain"], cfg["DisplayName"], incident, now)
        (OUT / "cards").mkdir(parents=True, exist_ok=True)
        card_path = OUT / "cards" / f"{incident}.json"
        card_path.write_text(json.dumps(r["card"], indent=2))
        results.append(Triage(db, a, r["score"], r["skipped"], str(card_path), incident, r["facts"],
                              d["title"](a), r["recommendations"]))
    return results


def _print(t: Triage, show_recs: bool):
    s = t.score
    print(f"\n  [{t.incident}] {t.title}" + (f"  user={t.alert['UserPrincipalName']}" if "OAuth" in t.title else ""))
    print(f"    risk={s['risk']}  confidence={int(s['confidence'] * 100)}%  verdict={s['verdict']}"
          + ("  (auto-contain eligible)" if s["auto_contain_eligible"] else ""))
    for f in s["fired"]:
        print(f"      {f['weight']:+d}  {f['why']}")
    if t.skipped:
        print("    couldn't check: " + ", ".join(f"{x['enrichment']} (no {'/'.join(x['missing'])})" for x in t.skipped))
    if show_recs:
        for r in t.recs:
            print(f"    -> {r}")
    print(f"    card -> {t.card_path}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="itk.triage")
    ap.add_argument("detection", choices=list(CLI_NAMES))
    ap.add_argument("--tenant")
    ap.add_argument("--lookback", default="8d")
    ap.add_argument("--decision", choices=["none", "contain"], default="none",
                    help="contain = act on every contain_recommended alert (as if an analyst clicked Contain)")
    ap.add_argument("--execute", action="store_true", help="apply containment to the mock Graph (default: dry run)")
    args = ap.parse_args(argv)

    detection = CLI_NAMES[args.detection]
    k = Kusto()
    cfgs = tenant_config()
    all_dbs = [c["TenantKey"] for c in cfgs]
    for cfg in cfgs:
        if args.tenant and cfg["TenantKey"] != args.tenant:
            continue
        print(f"\n=== {cfg['DisplayName']} ===")
        graph = MockGraph(cfg["TenantKey"]) if DETECTIONS[detection]["uses_graph"] else None
        res = triage(k, cfg, detection, all_dbs, graph, args.lookback)
        if isinstance(res, str):
            print("  " + res)
            continue
        if not res:
            print("  no alerts")
        for t in res:
            _print(t, show_recs=not DETECTIONS[detection]["can_contain"])
            if (args.decision == "contain" and DETECTIONS[detection]["can_contain"]
                    and t.score["verdict"] == "contain_recommended"):
                if not cfg["ContainmentAppConsented"]:
                    print("    ! containment app not consented in this tenant: recommend-only. "
                          "Hand the planned steps to the customer's admin.")
                rep = contain_oauth(graph, t.alert["SpObjectId"], [], {"alert": t.alert, "facts": t.facts,
                                    "score": t.score}, t.incident,
                                    dry_run=not (args.execute and cfg["ContainmentAppConsented"]))
                print(f"    evidence -> {rep.evidence_dir}")
                for p in rep.planned:
                    print(f"      {'done' if p in rep.executed else 'plan'}: {p}")
                for h in rep.needs_human:
                    print(f"      HUMAN: {h}")
        if graph and graph.calls:
            print(f"  mock Graph write calls: {len(graph.calls)}")


if __name__ == "__main__":
    main()
