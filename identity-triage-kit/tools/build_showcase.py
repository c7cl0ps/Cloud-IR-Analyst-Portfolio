"""Build the Identity Triage Kit showcase page (identity-triage-kit/index.html, served by GitHub Pages).

Everything on the page is captured from a REAL run of the kit against the Kusto emulator:
the KQL is read from the repo, every result row comes from executing it, and every score,
card and recommendation comes from itk.api. Nothing on the page is typed in by hand.

    docker compose -f kusto/docker-compose.yml up -d
    python -m itk.load
    python tools/build_showcase.py        # -> index.html
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from itk.api import plan  # noqa: E402
from itk.cards import blind_spots  # noqa: E402
from itk.detections import DETECTIONS  # noqa: E402
from itk.graph_mock import MockGraph  # noqa: E402
from itk.kusto import Kusto  # noqa: E402
from itk.metrics import _matches, run as metrics_run  # noqa: E402
from itk.runner import Rule, capabilities, load_enrichments, run_rule  # noqa: E402
from itk.triage import org_config, profile_db, triage  # noqa: E402

TEMPLATE = ROOT / "tools" / "showcase_template.html"
OUT = ROOT / "index.html"
LOOKBACK = "8d"

TITLES = {"oauth_consent": "OAuth consent", "password_spray": "Password spray", "impossible_travel": "Impossible travel"}

# Columns worth showing per rule (the rest stay in the repo).
COLUMNS = {
    ("oauth_consent", "naive"): ["TimeGenerated", "UserPrincipalName", "AppDisplayName"],
    ("oauth_consent", "tuned"): ["TimeGenerated", "UserPrincipalName", "AppDisplayName", "GrantType", "IsAdminConsent", "HighRiskScopesGranted", "UnapprovedScopes"],
    ("password_spray", "naive"): ["TimeGenerated", "IPAddress", "Failures", "Users"],
    ("password_spray", "tuned"): ["SourceKey", "SourceKind", "DistinctUsersFailed", "DistinctIps", "PasswordAcceptedUsers", "LegacyAuthSuccesses"],
    ("impossible_travel", "naive"): ["TimeGenerated", "UserPrincipalName", "IPAddress", "Km", "Kmh"],
    ("impossible_travel", "tuned"): ["TimeGenerated", "UserPrincipalName", "PrevCountry", "Country", "NetworkType", "Kmh", "SessionReplay"],
}


def rule_notes(path: Path) -> list[str]:
    """The numbered '#' comment block at the top of a tuned rule explains each tuning change."""
    items: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.startswith("#"):
            break
        numbered = re.match(r"#\s+\d\.\s+(.*)", line)
        if numbered:                                    # "#  1. Count DISTINCT USERS..."
            items.append(numbered.group(1).strip())
        elif items and re.match(r"#\s{4,}\S", line):    # indented continuation of the item
            items[-1] += " " + line.lstrip("# ").strip()
        elif items:                                     # first un-indented line ends the list
            break
    return [f"{i}. {t}" for i, t in enumerate(items, 1)]


def label_rows(rows, scenarios):
    out = []
    for r in rows:
        hit = next((s for s in scenarios if _matches(r, s)), None)
        out.append({"row": r, "label": hit["label"] if hit else "noise", "note": hit["note"] if hit else "Matches no labelled scenario"})
    return out


def alert_key(t) -> tuple:
    """Same alert on both ingestion profiles (rows can come back in any order)."""
    a = t.alert
    return t.title, a.get("UserPrincipalName") or a.get("SourceKey"), str(a.get("TimeGenerated") or a.get("FirstSeen"))


PROFILE_TEXT = {
    "full": ("As configured", "Baseline plus the optional sources: what the organisation ingests today."),
    "baseline": ("Baseline only (what-if)", "The same week with the optional sources switched off: what any "
                 "Microsoft 365 organisation can send to Sentinel without extra licences or ingestion."),
}


def main():
    k = Kusto()
    if not k.ping():
        sys.exit("Kusto emulator not running: docker compose -f kusto/docker-compose.yml up -d && python -m itk.load")
    truth = json.loads((ROOT / "synthetic" / "output" / "ground_truth.json").read_text())["scenarios"]
    cfg = org_config()
    db, base_db = profile_db(cfg, "full"), profile_db(cfg, "baseline")
    caps = {x: capabilities(k, x) for x in (db, base_db)}
    profiles = [{"key": kind, "title": PROFILE_TEXT[kind][0], "note": PROFILE_TEXT[kind][1],
                 "tables": sorted(caps[x] - {"IdentityProtection"}), "p2": "IdentityProtection" in caps[x]}
                for kind, x in (("full", db), ("baseline", base_db))]

    detections = []
    for det, d in DETECTIONS.items():
        tuned_path = ROOT / d["rule"]
        naive_path = tuned_path.with_name("naive.yaml")
        naive, tuned = Rule.load(naive_path), Rule.load(tuned_path)
        tuned_doc = yaml.safe_load(tuned_path.read_text(encoding="utf-8"))
        sc = [s for s in truth if s["detection"] == det]
        entry = {"display": cfg["display"]}
        for label, rule in (("naive", naive), ("tuned", tuned)):
            rows = run_rule(k, db, rule, caps[db], LOOKBACK)
            if rows is None:
                entry[label] = None
                entry["missing"] = [t for t in rule.required_tables if t not in caps[db]]
            else:
                cols = COLUMNS[(det, label)]
                entry[label] = [{"cells": {col: x["row"].get(col) for col in cols}, "label": x["label"], "note": x["note"]}
                                for x in label_rows(rows, sc)]

        def run_triage(x):
            graph = MockGraph(cfg["workspace"]) if d["uses_graph"] else None
            res = triage(k, cfg, det, graph, LOOKBACK, x)
            return [] if isinstance(res, str) else res

        baseline = {alert_key(t): t for t in run_triage(base_db)}
        alerts = []
        for t in run_triage(db):
            p = plan(det, t.alert, caps[db] - {"IdentityProtection"})
            hit = next((s for s in sc if _matches(t.alert, s)), None)
            b = baseline.get(alert_key(t))
            alerts.append({
                "incident": t.incident, "title": t.title,
                "subject": t.alert.get("UserPrincipalName") or t.alert.get("SourceKind") or "",
                "truth": hit["label"] if hit else "noise", "truthNote": hit["note"] if hit else "",
                "score": t.score, "recs": t.recs, "skipped": t.skipped,
                "baseline": ({"risk": b.score["risk"], "confidence": b.score["confidence"], "verdict": b.score["verdict"],
                              "blind": [x for x in blind_spots(b.score, b.skipped) if x != "none"]} if b else None),
                "card": json.loads(Path(t.card_path).read_text()),
                "enrichments": [{"name": q["name"], "requires": next(e.requires for e in load_enrichments(det) if e.name == q["name"]),
                                 "kql": q["kql"], "result": t.facts["kql"].get(q["name"])} for q in p["queries"]],
            })

        detections.append({
            "key": det, "title": TITLES[det],
            "naiveName": naive.name, "tunedName": tuned.name,
            "naiveKql": naive.query.rstrip(), "tunedKql": tuned.query.rstrip(),
            "description": tuned_doc.get("description", "").strip(),
            "notes": rule_notes(tuned_path),
            "frequency": tuned_doc["queryFrequency"], "period": tuned_doc["queryPeriod"],
            "techniques": tuned_doc.get("relevantTechniques", []),
            "canContain": d["can_contain"],
            "enrichmentFiles": [{"name": e.name, "requires": e.requires} for e in load_enrichments(det)],
            "runs": [entry], "alerts": alerts,
        })

    data = {
        "generated": datetime.now(timezone.utc).strftime("%d %b %Y %H:%M UTC"),
        "lookback": LOOKBACK,
        "org": cfg["display"],
        "metrics": metrics_run(k, db),
        "profiles": profiles,
        "detections": detections,
    }
    blob = json.dumps(data, default=str).replace("</", "<\\/")   # safe inside <script>
    html = TEMPLATE.read_text(encoding="utf-8").replace("__DATA__", blob)
    OUT.write_text(html, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(html) // 1024} KB, "
          f"{sum(len(d['alerts']) for d in detections)} triaged alerts)")


if __name__ == "__main__":
    main()
