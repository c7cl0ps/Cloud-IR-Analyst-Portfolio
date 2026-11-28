"""Local stand-in for the OAuthConsent-Triage Logic App.

    python -m itk.triage oauth                          # triage every tenant, write cards
    python -m itk.triage oauth --tenant tenant_c
    python -m itk.triage oauth --decision contain       # plan containment (dry run) for contain-recommended
    python -m itk.triage oauth --decision contain --execute   # apply to the MOCK Graph

Flow per tenant: TenantConfig -> capability probe -> tuned rule -> enrichments (skip what's not
ingested) -> Graph lookup -> score -> card -> (decision) -> evidence + containment.
"""
from __future__ import annotations

import argparse
import csv
import json
from dataclasses import dataclass, field

from . import ROOT
from .cards import oauth_card
from .contain import contain_oauth
from .graph_mock import MockGraph
from .kusto import Kusto
from .runner import Rule, capabilities, run_enrichments, run_rule
from .scoring import parse_dt, score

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


def triage_oauth(k: Kusto, cfg: dict, all_dbs: list[str], graph: MockGraph, lookback: str = "8d") -> list[Triage] | str:
    db = cfg["TenantKey"]
    caps = capabilities(k, db)
    alerts = run_rule(k, db, Rule.load("detections/oauth_consent/tuned.yaml"), caps, lookback)
    if alerts is None:
        return "rule not supported: tenant doesn't ingest AuditLogs"
    now = k.query(db, "print now = now()")[0]["now"]
    results = []
    for i, a in enumerate(alerts, 1):
        values = {"p_AppId": a["AppId"], "p_Upn": a["UserPrincipalName"],
                  "p_ConsentTime": parse_dt(a["TimeGenerated"])}
        kql, skipped = run_enrichments(k, db, "oauth_consent", values, caps, all_dbs)
        sp = graph.get_service_principal(a["SpObjectId"])
        available = set(caps) | ({"graph"} if sp else set()) | ({"mssp"} if "cross_tenant_prevalence" in kql else set())
        if not sp:
            skipped.append({"enrichment": "graph_service_principal", "missing": ["graph"]})
        facts = {"alert": a, "graph": {"sp": sp}, "kql": kql, "now": now}
        s = score("oauth_consent", facts, available, cfg["AllowAutoContain"]).to_dict()
        incident = f"{db}-oauth-{i:03d}"
        card = oauth_card(cfg["DisplayName"], a, sp, s, skipped, incident)
        (OUT / "cards").mkdir(parents=True, exist_ok=True)
        card_path = OUT / "cards" / f"{incident}.json"
        card_path.write_text(json.dumps(card, indent=2))
        results.append(Triage(db, a, s, skipped, str(card_path), incident, facts))
    return results


def _print(t: Triage):
    s = t.score
    print(f"\n  [{t.incident}] {t.alert['AppDisplayName']}  user={t.alert['UserPrincipalName']}")
    print(f"    risk={s['risk']}  confidence={int(s['confidence'] * 100)}%  verdict={s['verdict']}"
          + ("  (auto-contain eligible)" if s["auto_contain_eligible"] else ""))
    for f in s["fired"]:
        print(f"      {f['weight']:+d}  {f['why']}")
    if t.skipped:
        print("    couldn't check: " + ", ".join(f"{x['enrichment']} (no {'/'.join(x['missing'])})" for x in t.skipped))
    print(f"    card -> {t.card_path}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="itk.triage")
    ap.add_argument("detection", choices=["oauth"])
    ap.add_argument("--tenant")
    ap.add_argument("--lookback", default="8d")
    ap.add_argument("--decision", choices=["none", "contain"], default="none",
                    help="contain = act on every contain_recommended alert (as if an analyst clicked Contain)")
    ap.add_argument("--execute", action="store_true", help="apply containment to the mock Graph (default: dry run)")
    args = ap.parse_args(argv)

    k = Kusto()
    cfgs = tenant_config()
    all_dbs = [c["TenantKey"] for c in cfgs]
    for cfg in cfgs:
        if args.tenant and cfg["TenantKey"] != args.tenant:
            continue
        print(f"\n=== {cfg['DisplayName']} ===")
        graph = MockGraph(cfg["TenantKey"])
        res = triage_oauth(k, cfg, all_dbs, graph, args.lookback)
        if isinstance(res, str):
            print("  " + res)
            continue
        if not res:
            print("  no alerts")
        for t in res:
            _print(t)
            if args.decision == "contain" and t.score["verdict"] == "contain_recommended":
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
        if graph.calls:
            print(f"  mock Graph write calls: {len(graph.calls)}")


if __name__ == "__main__":
    main()
