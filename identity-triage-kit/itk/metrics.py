"""Naive vs tuned, measured against ground truth.

    python -m itk.metrics             # table to stdout
    python -m itk.metrics --markdown  # paste into docs/metrics.md

Matching: an alert row matches a scenario if, for any alternative in `match_any`, every field
equals the scenario's value (or is in its list). Alerts matching no scenario count as FPs.
"""
from __future__ import annotations

import argparse
import json

from . import ROOT
from .kusto import Kusto
from .runner import Rule, capabilities, run_rule
from .triage import org_config

DETECTIONS = {
    "oauth_consent": ("detections/oauth_consent/naive.yaml", "detections/oauth_consent/tuned.yaml"),
    "password_spray": ("detections/password_spray/naive.yaml", "detections/password_spray/tuned.yaml"),
    "impossible_travel": ("detections/impossible_travel/naive.yaml", "detections/impossible_travel/tuned.yaml"),
}

# ASSUMPTIONS, not measurements. Replace with your own timed dry-runs (portal-only vs with the
# playbook's card) during the live trial, and say so when you quote them.
MINUTES_PER_ALERT = {"oauth_consent": {"manual": 20, "with_playbook": 5},
                     "password_spray": {"manual": 25, "with_playbook": 8},
                     "impossible_travel": {"manual": 15, "with_playbook": 5}}


def _matches(alert: dict, scenario: dict) -> bool:
    for alt in scenario["match_any"]:
        ok = True
        for k, v in alt.items():
            got = alert.get(k)
            if isinstance(v, list):
                ok &= got in v
            else:
                ok &= str(got) == str(v)
        if ok:
            return True
    return False


def evaluate(alerts: list[dict], scenarios: list[dict]) -> dict:
    tp_ids, fp = set(), 0
    for a in alerts:
        hit = next((s for s in scenarios if _matches(a, s)), None)
        if hit and hit["label"] == "malicious":
            tp_ids.add(hit["id"])
        else:
            fp += 1
    mal = [s for s in scenarios if s["label"] == "malicious"]
    tp_alerts = len(alerts) - fp
    return {"alerts": len(alerts), "tp_alerts": tp_alerts, "fp_alerts": fp,
            "attacks": len(mal), "attacks_caught": len(tp_ids),
            "missed": sorted(s["id"] for s in mal if s["id"] not in tp_ids)}


def run(k: Kusto, db: str | None = None) -> list[dict]:
    """One row per detection, naive vs tuned, over the org's workspace. The rules only need the
    baseline tables, so the baseline profile gives the same alerts (tests check that)."""
    truth = json.loads((ROOT / "synthetic" / "output" / "ground_truth.json").read_text())["scenarios"]
    db = db or org_config()["workspace"]
    caps = capabilities(k, db)
    rows = []
    for det, (naive_p, tuned_p) in DETECTIONS.items():
        naive, tuned = Rule.load(naive_p), Rule.load(tuned_p)
        sc = [s for s in truth if s["detection"] == det]
        row = {"detection": det, "db": db}
        for label, rule in (("naive", naive), ("tuned", tuned)):
            alerts = run_rule(k, db, rule, caps)
            row[label] = evaluate(alerts, sc) if alerts is not None else None
        rows.append(row)
    return rows


def render(rows: list[dict], markdown: bool) -> str:
    head = ["Detection", "Naive alerts (FP)", "Tuned alerts (FP)", "Attacks caught (naive)",
            "Attacks caught (tuned)", "Est. analyst min: naive -> tuned+playbook"]
    out = []
    if markdown:
        out += ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    for r in rows:
        n, t = r["naive"], r["tuned"]
        if n is None:
            cells = [r["detection"], "n/a: required table not ingested", "", "", "", ""]
        else:
            m = MINUTES_PER_ALERT[r["detection"]]
            cells = [r["detection"], f"{n['alerts']} ({n['fp_alerts']})", f"{t['alerts']} ({t['fp_alerts']})",
                     f"{n['attacks_caught']}/{n['attacks']}", f"{t['attacks_caught']}/{t['attacks']}",
                     f"{n['alerts'] * m['manual']} -> {t['alerts'] * m['with_playbook']}"]
        out.append("| " + " | ".join(cells) + " |" if markdown else "  ".join(f"{c:<22}" for c in cells))
    missed = [(r["detection"], m) for r in rows if r["naive"] for m in r["naive"]["missed"]]
    if missed:
        out.append(("\n" if markdown else "") + "Missed by the naive rules: "
                   + ", ".join(f"{m} ({d})" for d, m in missed))
    if markdown:
        out.append("\n*Minutes are assumptions (see `MINUTES_PER_ALERT` in `itk/metrics.py`), not measurements.*")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="itk.metrics")
    ap.add_argument("--markdown", action="store_true")
    args = ap.parse_args(argv)
    print(render(run(Kusto()), args.markdown))


if __name__ == "__main__":
    main()
