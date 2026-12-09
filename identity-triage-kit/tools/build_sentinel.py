"""Generate the deployable Sentinel artefacts from the repo's single sources of truth.

  detections/*/tuned.yaml           -> infra/generated/analytic_rules.json  (Bicep loadJsonContent)
  synthetic/generate.py ASN_TYPES   -> watchlists/network_classification.csv
  synthetic/generate.py APPS        -> watchlists/approved_apps.csv  (the lab's one approved app)
  docs/attack-mapping.md table      -> docs/attack-navigator-layer.json     (ATT&CK Navigator)

Run after editing any rule:  python tools/build_sentinel.py
tests/test_build.py fails if a generated file is stale, so the deployed rule can't silently
differ from the one the tests ran.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from synthetic.generate import APPS, ASN_TYPES  # noqa: E402

GEN = ROOT / "infra" / "generated"

OPERATORS = {"gt": "GreaterThan", "lt": "LessThan", "eq": "Equal", "ne": "NotEqual"}


def iso_duration(s: str) -> str:
    """'1h' -> 'PT1H', '1d' -> 'P1D', '30m' -> 'PT30M' (ARM wants ISO 8601)."""
    n, unit = re.fullmatch(r"(\d+)([mhd])", s).groups()
    return f"P{n}D" if unit == "d" else f"PT{n}{unit.upper()}"


def rule_to_arm(doc: dict, detection: str) -> dict:
    techniques = sorted({t.split(".")[0] for t in doc.get("relevantTechniques", [])})
    inc = doc.get("incidentConfiguration", {"createIncident": True})
    grp = dict(inc.get("groupingConfiguration", {"enabled": False}))
    if "lookbackDuration" in grp:
        grp["lookbackDuration"] = iso_duration(grp["lookbackDuration"])
    grp.setdefault("groupByEntities", [])
    grp.setdefault("groupByAlertDetails", [])
    grp.setdefault("groupByCustomDetails", [])
    props = {
        "displayName": doc["name"],
        "description": doc["description"].strip(),
        "severity": doc["severity"],
        "enabled": True,
        "query": doc["query"],
        "queryFrequency": iso_duration(doc["queryFrequency"]),
        "queryPeriod": iso_duration(doc["queryPeriod"]),
        "triggerOperator": OPERATORS[doc["triggerOperator"]],
        "triggerThreshold": doc["triggerThreshold"],
        "suppressionEnabled": False,
        "suppressionDuration": "PT5H",
        "tactics": doc.get("tactics", []),
        "techniques": techniques,           # parent IDs; sub-techniques are listed in the YAML
        "entityMappings": doc.get("entityMappings", []),
        "customDetails": doc.get("customDetails", {}),
        "alertDetailsOverride": doc.get("alertDetailsOverride"),
        "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},  # one alert per row
        "incidentConfiguration": {"createIncident": inc.get("createIncident", True), "groupingConfiguration": grp},
    }
    return {"id": doc["id"], "detection": detection, "kind": "Scheduled",
            "properties": {k: v for k, v in props.items() if v is not None}}


def build_rules() -> list[dict]:
    return [rule_to_arm(yaml.safe_load(p.read_text()), p.parent.name)
            for p in sorted(ROOT.glob("detections/*/tuned.yaml"))]


def build_network_csv() -> str:
    return "ASN,NetworkType\n" + "".join(f"{a},{t}\n" for a, t in sorted(ASN_TYPES.items()))


def build_approved_csv() -> str:
    """ApprovedApps: an app is excluded from the tuned OAuth rule only for the scopes listed here
    (space-separated). Replace the row with the org's own sign-offs before deploying."""
    a = APPS["expensesnap"]
    return ("AppId,AppName,ApprovedScopes,ApprovedBy\n"
            f"{a['appId']},{a['name']},{a['scopes']},change-ticket (fictional)\n")


def build_navigator() -> dict:
    text = (ROOT / "docs" / "attack-mapping.md").read_text()
    techs: dict[str, dict] = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 5 or not re.search(r"T\d{4}", cells[2]):
            continue
        covered = any(k in cells[4] for k in ("detections/", "enrichment/", "tuned", ".kql"))
        for tid in re.findall(r"T\d{4}(?:\.\d{3})?", cells[2]):
            t = techs.setdefault(tid, {"techniqueID": tid, "score": 0, "comment": []})
            t["score"] = max(t["score"], 1 if covered else 0)
            t["comment"].append(f"{cells[0]}: {cells[4]}")
    items = [{"techniqueID": t["techniqueID"], "score": t["score"], "enabled": True,
              "comment": " | ".join(dict.fromkeys(t["comment"])),
              "color": "#2e7d32" if t["score"] else "#bdbdbd"} for t in sorted(techs.values(), key=lambda x: x["techniqueID"])]
    return {"name": "Identity Triage Kit coverage", "domain": "enterprise-attack",
            "description": "Generated from docs/attack-mapping.md. Green = detected/enriched; grey = mapped, out of scope.",
            "versions": {"layer": "4.5", "navigator": "5.1.0"},
            "techniques": items, "showTacticRowBackground": True,
            "legendItems": [{"label": "Covered", "color": "#2e7d32"}, {"label": "Mapped only", "color": "#bdbdbd"}]}


def build_kql_copies() -> dict[Path, str]:
    """Readable .kql next to each rule YAML (GitHub shows these directly). Generated, never edited."""
    out = {}
    for p in sorted(ROOT.glob("detections/*/*.yaml")):
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        header = (f"// {doc['name']}\n"
                  f"// GENERATED from {p.name} by tools/build_sentinel.py. Edit the YAML, not this file.\n"
                  f"// Runs every {doc['queryFrequency']} over the last {doc['queryPeriod']} in Sentinel.\n"
                  f"// MITRE: {', '.join(doc.get('relevantTechniques', []))}\n\n")
        out[p.with_suffix(".kql")] = header + doc["query"].rstrip() + "\n"
    return out


def outputs() -> dict[Path, str]:
    return {
        GEN / "analytic_rules.json": json.dumps(build_rules(), indent=2) + "\n",
        ROOT / "watchlists" / "network_classification.csv": build_network_csv(),
        ROOT / "watchlists" / "approved_apps.csv": build_approved_csv(),
        ROOT / "docs" / "attack-navigator-layer.json": json.dumps(build_navigator(), indent=2) + "\n",
        **build_kql_copies(),
    }


if __name__ == "__main__":
    for path, content in outputs().items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        print("wrote", path.relative_to(ROOT))
