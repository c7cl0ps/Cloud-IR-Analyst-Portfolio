"""OAuth consent containment. Order matters, and every step has a reason:

  0. Evidence snapshot FIRST: SP object, grants, role assignments, alert, facts, score,
     written and SHA-256 hashed before anything destructive happens.
  1. Disable the service principal (accountEnabled=false). Disable, don't delete: deleting
     loses the evidence, and a fresh consent would just recreate it. Disabled blocks new tokens.
  2. Delete the delegated grants (oauth2PermissionGrants) for this app.
  3. Delete app-role assignments (application permissions), if any.
  4. Revoke the consenting users' sign-in sessions. This invalidates refresh tokens, including
     the one the app holds for that user. Access tokens already issued live until expiry
     (~60-90 min), so record that window in the incident.
  Org-wide (AllPrincipals) grants are removed, but sessions for *every* user are NOT
  revoked automatically. That's flagged for a human, and so is an app with application
  permissions: it needed no user, so session revocation doesn't bound what it read.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import ROOT

EVIDENCE_ROOT = ROOT / "out" / "evidence"


@dataclass
class ContainReport:
    incident: str
    evidence_dir: str
    planned: list[str] = field(default_factory=list)
    executed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    needs_human: list[str] = field(default_factory=list)


def snapshot(graph, sp_id: str, context: dict, incident: str, root: Path = EVIDENCE_ROOT) -> Path:
    d = Path(root) / incident
    d.mkdir(parents=True, exist_ok=True)
    files = {
        "service_principal.json": graph.get_service_principal(sp_id),
        "oauth2_permission_grants.json": graph.list_grants(sp_id),
        "app_role_assignments.json": graph.list_app_role_grants(sp_id),
        "triage_context.json": context,
    }
    manifest = {"incident": incident, "captured_utc": datetime.now(timezone.utc).isoformat(), "files": {}}
    for name, obj in files.items():
        data = json.dumps(obj, indent=2, sort_keys=True, default=str).encode()
        (d / name).write_bytes(data)
        manifest["files"][name] = hashlib.sha256(data).hexdigest()
    (d / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return d


def contain_oauth(graph, sp_id: str, consenting_user_ids: list[str], context: dict, incident: str,
                  dry_run: bool = True, evidence_root: Path = EVIDENCE_ROOT) -> ContainReport:
    ev = snapshot(graph, sp_id, context, incident, evidence_root)  # always, even on a dry run
    rep = ContainReport(incident, str(ev))
    grants = graph.list_grants(sp_id)
    roles = graph.list_app_role_grants(sp_id)
    users = set(consenting_user_ids) | {g["principalId"] for g in grants if g.get("principalId")}

    steps = [(f"disable service principal {sp_id}", lambda: graph.disable_sp(sp_id))]
    steps += [(f"delete grant {g['id']} ({g['consentType']}: {g['scope']})", lambda g=g: graph.delete_grant(g["id"]))
              for g in grants]
    steps += [(f"delete app role assignment {a['id']}", lambda a=a: graph.delete_app_role_grant(sp_id, a["id"]))
              for a in roles]
    steps += [(f"revoke sessions for user {u}", lambda u=u: graph.revoke_sessions(u)) for u in sorted(users)]
    if any(g["consentType"] == "AllPrincipals" for g in grants):
        rep.needs_human.append("Admin (tenant-wide) consent: decide whether to revoke sessions for all users.")
    if roles:
        rep.needs_human.append("Application permissions: the app needed no user, so revoking sessions doesn't "
                               "scope the damage. Search MailItemsAccessed / Graph activity for this AppId "
                               "across all mailboxes, and find who granted the role (the initiator may be compromised).")

    for desc, fn in steps:
        rep.planned.append(desc)
        if dry_run:
            continue
        try:
            fn()
            rep.executed.append(desc)
        except Exception as e:  # keep going: a partial containment beats none; report it all
            rep.errors.append(f"{desc}: {e}")
    (ev / "containment_report.json").write_text(json.dumps(rep.__dict__, indent=2))
    return rep
