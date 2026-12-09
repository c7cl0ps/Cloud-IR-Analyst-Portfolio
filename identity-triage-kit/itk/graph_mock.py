"""Mock Microsoft Graph for the org's tenant, backed by synthetic/output/graph_fixtures.json.

The method names map 1:1 to the Graph calls the Logic App makes, so the containment logic
can be tested without a tenant. Every write is recorded in `calls`, in order.

  get_service_principal  GET    /servicePrincipals/{id}
  list_grants            GET    /oauth2PermissionGrants?$filter=clientId eq '{id}'
  list_app_role_grants   GET    /servicePrincipals/{id}/appRoleAssignments
  disable_sp             PATCH  /servicePrincipals/{id}  {"accountEnabled": false}
  delete_grant           DELETE /oauth2PermissionGrants/{id}
  delete_app_role_grant  DELETE /servicePrincipals/{id}/appRoleAssignments/{assignmentId}
  revoke_sessions        POST   /users/{id}/revokeSignInSessions
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

from . import ROOT

FIXTURES = ROOT / "synthetic" / "output" / "graph_fixtures.json"


class MockGraph:
    def __init__(self, tenant_key: str, fixtures: dict | None = None):
        data = fixtures if fixtures is not None else json.loads(Path(FIXTURES).read_text())
        self.state = copy.deepcopy(data.get(tenant_key, {"servicePrincipals": {}, "oauth2PermissionGrants": []}))
        self.state.setdefault("appRoleAssignments", [])
        self.calls: list[tuple[str, str, dict | None]] = []

    # reads
    def get_service_principal(self, sp_id: str) -> dict | None:
        return copy.deepcopy(self.state["servicePrincipals"].get(sp_id))

    def list_grants(self, sp_id: str) -> list[dict]:
        return [copy.deepcopy(g) for g in self.state["oauth2PermissionGrants"] if g["clientId"] == sp_id]

    def list_app_role_grants(self, sp_id: str) -> list[dict]:
        return [copy.deepcopy(a) for a in self.state["appRoleAssignments"] if a.get("principalId") == sp_id]

    # writes (idempotent, like the real API calls should be treated)
    def disable_sp(self, sp_id: str) -> None:
        self.calls.append(("PATCH", f"/servicePrincipals/{sp_id}", {"accountEnabled": False}))
        if sp_id in self.state["servicePrincipals"]:
            self.state["servicePrincipals"][sp_id]["accountEnabled"] = False

    def delete_grant(self, grant_id: str) -> None:
        self.calls.append(("DELETE", f"/oauth2PermissionGrants/{grant_id}", None))
        self.state["oauth2PermissionGrants"] = [g for g in self.state["oauth2PermissionGrants"] if g["id"] != grant_id]

    def delete_app_role_grant(self, sp_id: str, assignment_id: str) -> None:
        self.calls.append(("DELETE", f"/servicePrincipals/{sp_id}/appRoleAssignments/{assignment_id}", None))
        self.state["appRoleAssignments"] = [a for a in self.state["appRoleAssignments"] if a["id"] != assignment_id]

    def revoke_sessions(self, user_id: str) -> None:
        self.calls.append(("POST", f"/users/{user_id}/revokeSignInSessions", None))
