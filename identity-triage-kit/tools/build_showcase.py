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
from itk.detections import DETECTIONS  # noqa: E402
from itk.graph_mock import MockGraph  # noqa: E402
from itk.kusto import Kusto  # noqa: E402
from itk.metrics import _matches, run as metrics_run  # noqa: E402
from itk.runner import Rule, capabilities, load_enrichments, local_refs, run_rule  # noqa: E402
from itk.triage import tenant_config, triage  # noqa: E402

TEMPLATE = ROOT / "tools" / "showcase_template.html"
OUT = ROOT / "index.html"
LOOKBACK = "8d"

TITLES = {"oauth_consent": "OAuth consent", "password_spray": "Password spray", "impossible_travel": "Impossible travel"}

# Columns worth showing per rule (the rest stay in the repo).
COLUMNS = {
    ("oauth_consent", "naive"): ["TimeGenerated", "UserPrincipalName", "AppDisplayName"],
    ("oauth_consent", "tuned"): ["TimeGenerated", "UserPrincipalName", "AppDisplayName", "IsAdminConsent", "HighRiskScopesGranted"],
    ("password_spray", "naive"): ["TimeGenerated", "IPAddress", "Failures", "Users"],
    ("password_spray", "tuned"): ["SourceKey", "NetworkType", "DistinctUsersFailed", "DistinctIps", "PasswordAcceptedUsers", "LegacyAuthSuccesses"],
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


def main():
    k = Kusto()
    if not k.ping():
        sys.exit("Kusto emulator not running: docker compose -f kusto/docker-compose.yml up -d && python -m itk.load")
    truth = json.loads((ROOT / "synthetic" / "output" / "ground_truth.json").read_text())["scenarios"]
    cfgs = tenant_config()
    all_dbs = [c["TenantKey"] for c in cfgs]
    caps = {c["TenantKey"]: capabilities(k, c["TenantKey"]) for c in cfgs}

    tenants = [{"key": c["TenantKey"], "display": c["DisplayName"],
                "tables": sorted(caps[c["TenantKey"]] - {"IdentityProtection"}),
                "p2": "IdentityProtection" in caps[c["TenantKey"]],
                "containment": c["ContainmentAppConsented"]} for c in cfgs]

    detections = []
    for det, d in DETECTIONS.items():
        tuned_path = ROOT / d["rule"]
        naive_path = tuned_path.with_name("naive.yaml")
        naive, tuned = Rule.load(naive_path), Rule.load(tuned_path)
        tuned_doc = yaml.safe_load(tuned_path.read_text(encoding="utf-8"))
        runs = []
        for c in cfgs:
            db = c["TenantKey"]
            sc = [s for s in truth if s["detection"] == det and s["tenant"] == db]
            entry = {"tenant": db, "display": c["DisplayName"]}
            for label, rule in (("naive", naive), ("tuned", tuned)):
                rows = run_rule(k, db, rule, caps[db], LOOKBACK)
                if rows is None:
                    entry[label] = None
                    entry["missing"] = [t for t in rule.required_tables if t not in caps[db]]
                else:
                    cols = COLUMNS[(det, label)]
                    entry[label] = [{"cells": {col: x["row"].get(col) for col in cols}, "label": x["label"], "note": x["note"]}
                                    for x in label_rows(rows, sc)]
            runs.append(entry)

        alerts = []
        for c in cfgs:
            graph = MockGraph(c["TenantKey"]) if d["uses_graph"] else None
            res = triage(k, c, det, all_dbs, graph, LOOKBACK)
            if isinstance(res, str):
                continue
            tables = caps[c["TenantKey"]] - {"IdentityProtection"}
            for t in res:
                p = plan(det, t.alert, tables, local_refs(all_dbs))
                hit = next((s for s in truth if s["detection"] == det and s["tenant"] == t.tenant and _matches(t.alert, s)), None)
                alerts.append({
                    "incident": t.incident, "tenant": c["DisplayName"], "title": t.title,
                    "truth": hit["label"] if hit else "noise", "truthNote": hit["note"] if hit else "",
                    "score": t.score, "recs": t.recs, "skipped": t.skipped,
                    "card": json.loads(Path(t.card_path).read_text()),
                    "enrichments": [{"name": q["name"], "scope": q["scope"], "kql": q["kql"],
                                     "result": t.facts["kql"].get(q["name"])} for q in p["queries"]],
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
            "enrichmentFiles": [{"name": e.name, "requires": e.requires, "scope": e.scope} for e in load_enrichments(det)],
            "runs": runs, "alerts": alerts,
        })

    data = {
        "generated": datetime.now(timezone.utc).strftime("%d %b %Y %H:%M UTC"),
        "lookback": LOOKBACK,
        "metrics": metrics_run(k),
        "tenants": tenants,
        "detections": detections,
    }
    blob = json.dumps(data, default=str).replace("</", "<\\/")   # safe inside <script>
    html = TEMPLATE.read_text(encoding="utf-8").replace("__DATA__", blob)
    OUT.write_text(html, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(html) // 1024} KB, "
          f"{sum(len(d['alerts']) for d in detections)} triaged alerts)")


if __name__ == "__main__":
    main()
