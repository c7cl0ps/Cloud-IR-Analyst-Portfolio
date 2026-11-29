"""Request handling for the triage Function: pure Python, no azure-functions import, so it's
unit-tested offline. function_app.py is only the HTTP binding.

POST /api/plan
  {"detection": "oauth_consent", "customDetails": {...from the Sentinel alert...},
   "probeTables": ["AuditLogs", ...], "workspaceIds": ["<mssp-visible workspace ids>"]}
  -> {"alert": {...normalised...}, "queries": [{"name","scope","kql"}], "skipped": [...]}

POST /api/score
  {"detection", "alert" (from /plan), "kqlResults": {"<name>": {row}}, "probeTables",
   "riskPopulated", "graphSp", "graphGrants", "graphAppRoles", "skipped", "allowAutoContain",
   "tenantDisplay", "incident", "alertCount"}
  -> {"score", "card", "cardJson", "recommendations", "skipped", "available", "canContain", "containPlan"}
"""
from __future__ import annotations

import json
import re

import yaml

from itk import ROOT
from itk.api import plan, score_alert
from itk.cards import blind_spots
from itk.detections import DETECTIONS, table_html


class BadRequest(ValueError):
    pass


def _rule_detail_map(detection: str) -> dict[str, str]:
    """customDetails key -> column, read from the rule YAML (single source of truth)."""
    doc = yaml.safe_load((ROOT / DETECTIONS[detection]["rule"]).read_text())
    return doc.get("customDetails", {})


def _coerce(v):
    """Sentinel hands custom details back as lists of strings. Undo that."""
    if isinstance(v, list) and len(v) == 1:
        v = v[0]
    if not isinstance(v, str):
        return v
    s = v.strip()
    if s[:1] in "[{":
        try:
            return json.loads(s)
        except ValueError:
            return v
    if s.lower() in ("true", "false"):
        return s.lower() == "true"
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s):
        return float(s)
    return v


def normalize_alert(detection: str, custom_details: dict | str) -> dict:
    if isinstance(custom_details, str):
        custom_details = json.loads(custom_details)
    mapping = _rule_detail_map(detection)
    missing = [k for k in mapping if k not in custom_details]
    if missing:
        raise BadRequest(f"custom details missing {missing}; is the deployed rule out of date?")
    return {col: _coerce(custom_details[key]) for key, col in mapping.items()}


def _need(body: dict, *keys):
    for k in keys:
        if k not in body:
            raise BadRequest(f"missing field: {k}")
    if body["detection"] not in DETECTIONS:
        raise BadRequest(f"unknown detection: {body['detection']}")


def handle_plan(body: dict) -> dict:
    _need(body, "detection", "customDetails", "probeTables")
    alert = normalize_alert(body["detection"], body["customDetails"])
    refs = [f'workspace("{w}")' for w in body.get("workspaceIds", [])]
    p = plan(body["detection"], alert, body["probeTables"], refs)
    return {"alert": alert, **p}


def contain_plan(detection: str, alert: dict, graph_grants: list[dict] | None,
                 app_roles: list[dict] | None = None) -> list[dict]:
    """The Graph calls the playbook should make on Contain, in order (evidence step is the
    playbook's own first action). Returned as data so the Logic App just loops over it."""
    if not DETECTIONS[detection]["can_contain"]:
        return []
    sp = alert["SpObjectId"]
    steps = [{"method": "PATCH", "uri": f"/v1.0/servicePrincipals/{sp}", "body": {"accountEnabled": False}}]
    users = set()
    for g in graph_grants or []:
        steps.append({"method": "DELETE", "uri": f"/v1.0/oauth2PermissionGrants/{g['id']}", "body": None})
        if g.get("principalId"):
            users.add(g["principalId"])
    steps += [{"method": "DELETE", "uri": f"/v1.0/servicePrincipals/{sp}/appRoleAssignments/{a['id']}", "body": None}
              for a in app_roles or []]
    steps += [{"method": "POST", "uri": f"/v1.0/users/{u}/revokeSignInSessions", "body": None} for u in sorted(users)]
    return steps


def handle_score(body: dict) -> dict:
    _need(body, "detection", "alert", "kqlResults", "probeTables")
    skipped = list(body.get("skipped") or [])
    others = int(body.get("alertCount") or 1) - 1
    if others > 0:   # the playbook triages one alert per run: say so, and let the cap apply
        skipped.append({"enrichment": f"{others} other alert(s) in this incident", "missing": [],
                        "error": "not triaged"})
    r = score_alert(body["detection"], body["alert"], body["kqlResults"], body["probeTables"],
                    bool(body.get("riskPopulated")), body.get("graphSp"), skipped,
                    bool(body.get("allowAutoContain")), body.get("tenantDisplay", ""), body.get("incident", ""))
    r.pop("facts", None)
    d = DETECTIONS[body["detection"]]
    r["triageTableHtml"] = table_html(d["table"], r["table"] or []) if d.get("table") else ""
    r["canContain"] = r.pop("can_contain")   # HTTP API is camelCase throughout (caught by tests/test_playbook.py)
    r["cardJson"] = json.dumps(r["card"])   # Teams connector wants the card as a string
    r["blindSpots"] = blind_spots(r["score"], r["skipped"])
    r["containPlan"] = contain_plan(body["detection"], body["alert"], body.get("graphGrants"),
                                    body.get("graphAppRoles"))
    return r
