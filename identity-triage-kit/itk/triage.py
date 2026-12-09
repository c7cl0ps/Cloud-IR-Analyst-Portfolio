"""Local stand-in for the triage Logic App. It does the same plumbing in the same order, and
calls the same itk.api functions the Azure Function exposes.

    python -m itk.triage oauth                          # triage the org's workspace, write cards
    python -m itk.triage spray                          # password spray (recommend-only)
    python -m itk.triage travel                         # impossible travel (recommend-only)
    python -m itk.triage oauth --profile baseline       # same week, optional log sources switched off
    python -m itk.triage oauth --decision contain       # plan containment (dry run) for contain-recommended
    python -m itk.triage oauth --decision contain --execute   # apply to the MOCK Graph

Steps: capability probe -> tuned rule -> [Graph SP lookup] -> api.plan -> run planned KQL ->
api.score_alert -> card -> (decision) -> evidence + containment.
"""
from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field

import yaml

from . import ROOT
from .api import plan, score_alert
from .contain import contain_oauth
from .detections import CLI_NAMES, DETECTIONS
from .graph_mock import MockGraph
from .kusto import Kusto
from .runner import Rule, capabilities, run_rule

OUT = ROOT / "out"


def org_config() -> dict:
    """The org's response settings (config/org.yaml). In Sentinel: playbook parameters."""
    return yaml.safe_load((ROOT / "config" / "org.yaml").read_text())


def profiles() -> dict[str, str]:
    """Kusto database -> ingestion profile ("full" | "baseline"), from synthetic/tenants.yaml."""
    return yaml.safe_load((ROOT / "synthetic" / "tenants.yaml").read_text())["profiles"]


def profile_db(cfg: dict, profile: str) -> str:
    return next(db for db, kind in profiles().items() if kind == profile and db.startswith(cfg["workspace"]))


@dataclass
class Triage:
    db: str
    alert: dict
    score: dict
    skipped: list[dict]
    card_path: str
    incident: str
    facts: dict = field(default_factory=dict)
    title: str = ""
    recs: list[str] = field(default_factory=list)


def triage(k: Kusto, cfg: dict, detection: str, graph: MockGraph | None, lookback: str = "8d",
           db: str | None = None) -> list[Triage] | str:
    d = DETECTIONS[detection]
    db = db or cfg["workspace"]
    caps = capabilities(k, db)
    rule = Rule.load(d["rule"])
    alerts = run_rule(k, db, rule, caps, lookback)
    if alerts is None:
        missing = [t for t in rule.required_tables if t not in caps]
        return f"rule not supported: the workspace doesn't ingest {', '.join(missing)} (no visibility, not 'no attacks')"
    now = k.query(db, "print now = now()")[0]["now"]
    tables = caps - {"IdentityProtection"}
    short = next(c for c, n in CLI_NAMES.items() if n == detection)
    suffix = "" if db == cfg["workspace"] else "-" + db.removeprefix(cfg["workspace"]).strip("_")
    results = []
    for i, a in enumerate(alerts, 1):
        sp = graph.get_service_principal(a["SpObjectId"]) if d["uses_graph"] and graph else None
        p = plan(detection, a, tables)
        kql = {}
        for q in p["queries"]:
            rows = k.query(db, q["kql"])
            kql[q["name"]] = rows if q["returns"] == "rows" else (rows[0] if rows else {})
        incident = f"{short}-{i:03d}{suffix}"
        r = score_alert(detection, a, kql, tables, "IdentityProtection" in caps, sp, p["skipped"],
                        cfg["allow_auto_contain"], cfg["display"], incident, now)
        (OUT / "cards").mkdir(parents=True, exist_ok=True)
        card_path = OUT / "cards" / f"{incident}.json"
        card_path.write_text(json.dumps(r["card"], indent=2), encoding="utf-8", newline="\n")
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
    ap.add_argument("--profile", choices=["full", "baseline"], default="full",
                    help="baseline = the same week with the optional log sources switched off")
    ap.add_argument("--lookback", default="8d")
    ap.add_argument("--decision", choices=["none", "contain"], default="none",
                    help="contain = act on every contain_recommended alert (as if an analyst clicked Contain)")
    ap.add_argument("--execute", action="store_true", help="apply containment to the mock Graph (default: dry run)")
    args = ap.parse_args(argv)

    detection = CLI_NAMES[args.detection]
    k = Kusto()
    cfg = org_config()
    db = profile_db(cfg, args.profile)
    print(f"\n=== {cfg['display']} ({args.profile} ingestion: database {db}) ===")
    graph = MockGraph(cfg["workspace"]) if DETECTIONS[detection]["uses_graph"] else None
    res = triage(k, cfg, detection, graph, args.lookback, db)
    if isinstance(res, str):
        print("  " + res)
        return
    if not res:
        print("  no alerts")
    for t in res:
        _print(t, show_recs=not DETECTIONS[detection]["can_contain"])
        if (args.decision == "contain" and DETECTIONS[detection]["can_contain"]
                and t.score["verdict"] == "contain_recommended"):
            if not cfg["containment_enabled"]:
                print("    ! containment_enabled is false: recommend-only. Hand the planned steps to an Entra admin.")
            rep = contain_oauth(graph, t.alert["SpObjectId"], [], {"alert": t.alert, "facts": t.facts,
                                "score": t.score}, t.incident,
                                dry_run=not (args.execute and cfg["containment_enabled"]))
            print(f"    evidence -> {rep.evidence_dir}")
            for p in rep.planned:
                print(f"      {'done' if p in rep.executed else 'plan'}: {p}")
            for h in rep.needs_human:
                print(f"      HUMAN: {h}")
    if graph and graph.calls:
        print(f"  mock Graph write calls: {len(graph.calls)}")


if __name__ == "__main__":
    main()
