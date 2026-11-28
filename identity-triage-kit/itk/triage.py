"""Local stand-in for the triage Logic Apps.

    python -m itk.triage oauth                          # triage every tenant, write cards
    python -m itk.triage spray                          # password spray (recommend-only)
    python -m itk.triage travel                         # impossible travel (recommend-only)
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
from .cards import oauth_card, recommend_card
from .contain import contain_oauth
from .graph_mock import MockGraph
from .kusto import Kusto
from .runner import Rule, capabilities, run_enrichments, run_rule
from .scoring import parse_dt, recommendations, score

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


# --- recommend-only detections (spray, travel) ---------------------------------------------
# Each entry: rule, enrichment params from the alert row, card title, card facts.
RECOMMEND = {
    "spray": dict(
        model="password_spray", rule="detections/password_spray/tuned.yaml",
        params=lambda a: {"p_Candidates": a.get("PasswordAcceptedUsers") or [],
                          "p_FirstSeen": parse_dt(a["FirstSeen"])},
        title=lambda a: f"Password spray from {a['SourceKey']}: {a['DistinctUsersFailed']} users",
        facts=lambda a: [("Source", f"{a['SourceKey']} ({a.get('NetworkType') or 'unknown'}, {a['DistinctIps']} IPs)"),
                         ("Password accepted", ", ".join(a.get("PasswordAcceptedUsers") or []) or "none"),
                         ("Legacy-auth successes", str(a.get("LegacyAuthSuccesses"))),
                         ("Clients", ", ".join(a.get("ClientApps") or []))]),
    "travel": dict(
        model="impossible_travel", rule="detections/impossible_travel/tuned.yaml",
        params=lambda a: {"p_Upn": a["UserPrincipalName"], "p_Time": parse_dt(a["TimeGenerated"]),
                          "p_Country": a.get("Country") or "", "p_Asn": a.get("AutonomousSystemNumber") or 0,
                          "p_Ip": a["IPAddress"]},
        title=lambda a: f"Impossible travel: {a['UserPrincipalName']} {a['PrevCountry']} -> {a['Country']}",
        facts=lambda a: [("Legs", f"{a['PrevIp']} -> {a['IPAddress']}"),
                         ("Distance / speed", f"{int(a['Km'])} km at {int(a['Kmh'])} km/h"),
                         ("Network", f"{a.get('NetworkType') or 'unknown'} (AS{a.get('AutonomousSystemNumber')})"),
                         ("Session replay", str(a.get("SessionReplay"))),
                         ("Client", str(a.get("ClientAppUsed")))]),
}


def triage_recommend(k: Kusto, cfg: dict, name: str, lookback: str = "8d") -> list[Triage] | str:
    spec = RECOMMEND[name]
    db = cfg["TenantKey"]
    caps = capabilities(k, db)
    alerts = run_rule(k, db, Rule.load(spec["rule"]), caps, lookback)
    if alerts is None:
        return "rule not supported: tenant doesn't ingest SigninLogs (no visibility, not 'no attacks')"
    results = []
    for i, a in enumerate(alerts, 1):
        kql, skipped = run_enrichments(k, db, spec["model"], spec["params"](a), caps, [])
        facts = {"alert": a, "kql": kql}
        sr = score(spec["model"], facts, caps)
        s = sr.to_dict()
        recs = recommendations(spec["model"], sr, a)
        incident = f"{db}-{name}-{i:03d}"
        card = recommend_card(spec["title"](a), cfg["DisplayName"], spec["facts"](a), s, recs, incident)
        (OUT / "cards").mkdir(parents=True, exist_ok=True)
        card_path = OUT / "cards" / f"{incident}.json"
        card_path.write_text(json.dumps(card, indent=2))
        t = Triage(db, a, s, skipped, str(card_path), incident, facts)
        t.title, t.recs = spec["title"](a), recs
        results.append(t)
    return results


def _print(t: Triage):
    s = t.score
    title = getattr(t, "title", None) or f"{t.alert['AppDisplayName']}  user={t.alert['UserPrincipalName']}"
    print(f"\n  [{t.incident}] {title}")
    print(f"    risk={s['risk']}  confidence={int(s['confidence'] * 100)}%  verdict={s['verdict']}"
          + ("  (auto-contain eligible)" if s["auto_contain_eligible"] else ""))
    for f in s["fired"]:
        print(f"      {f['weight']:+d}  {f['why']}")
    if t.skipped:
        print("    couldn't check: " + ", ".join(f"{x['enrichment']} (no {'/'.join(x['missing'])})" for x in t.skipped))
    for r in getattr(t, "recs", []):
        print(f"    -> {r}")
    print(f"    card -> {t.card_path}")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="itk.triage")
    ap.add_argument("detection", choices=["oauth", "spray", "travel"])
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
        if args.detection != "oauth":
            res = triage_recommend(k, cfg, args.detection, args.lookback)
            if isinstance(res, str):
                print("  " + res)
            elif not res:
                print("  no alerts")
            for t in ([] if isinstance(res, str) else res):
                _print(t)
            continue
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
