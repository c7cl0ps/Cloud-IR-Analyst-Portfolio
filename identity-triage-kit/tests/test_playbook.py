"""Static lint for the Logic App definition. We can't deploy offline, so catch the most common
first-deploy failures: dangling runAfter, references to actions that don't exist, undeclared
parameters, and Function response fields the playbook expects but the handler doesn't return."""
import json
import re
import unittest

from itk import ROOT

WF = json.loads((ROOT / "playbooks" / "ITK-Triage" / "workflow.json").read_text())


def walk_actions(actions, out):
    for name, a in actions.items():
        out[name] = a
        for key in ("actions",):
            if key in a:
                walk_actions(a[key], out)
        if "else" in a:
            walk_actions(a["else"].get("actions", {}), out)
        for case in a.get("cases", {}).values():
            walk_actions(case.get("actions", {}), out)
        if "default" in a:
            walk_actions(a["default"].get("actions", {}), out)
    return out


def scopes(actions):
    """Yield each dict of sibling actions (runAfter only references siblings)."""
    yield actions
    for a in actions.values():
        for sub in (a.get("actions"), a.get("else", {}).get("actions"), a.get("default", {}).get("actions")):
            if sub:
                yield from scopes(sub)
        for case in a.get("cases", {}).values():
            yield from scopes(case.get("actions", {}))


class Playbook(unittest.TestCase):
    ALL = walk_actions(WF["actions"], {})
    TEXT = json.dumps(WF)

    def test_run_after_points_at_siblings(self):
        for sib in scopes(WF["actions"]):
            for name, a in sib.items():
                for dep in a.get("runAfter", {}):
                    self.assertIn(dep, sib, f"{name} runs after missing sibling {dep}")

    def test_action_references_exist(self):
        for fn in ("body", "outputs", "actions", "items"):
            for ref in re.findall(fn + r"\('([^']+)'\)", self.TEXT):
                self.assertIn(ref, self.ALL, f"{fn}('{ref}') refers to no action")

    def test_parameters_declared(self):
        declared = set(WF["parameters"])
        for ref in re.findall(r"parameters\('([^']+)'\)", self.TEXT):
            self.assertIn(ref, declared, ref)

    def test_score_fields_used_by_playbook_are_returned(self):
        from functions.handlers import handle_score, normalize_alert
        from tests.test_function import OAUTH_DETAILS
        out = handle_score({"detection": "oauth_consent", "alert": normalize_alert("oauth_consent", OAUTH_DETAILS),
                            "probeTables": ["AuditLogs"], "kqlResults": {}})
        for field in set(re.findall(r"body\('Score'\)\?\['(\w+)'\]", self.TEXT)):
            self.assertIn(field, out, f"playbook reads Score.{field}, handler doesn't return it")
        for field in set(re.findall(r"body\('Score'\)\?\['score'\]\?\['(\w+)'\]", self.TEXT)):
            self.assertIn(field, out["score"], field)

    def test_evidence_is_written_before_any_graph_write(self):
        contain = self.ALL["If_can_contain"]["actions"]
        self.assertEqual(contain["Run_contain_plan"]["runAfter"], {"Evidence_snapshot": ["Succeeded"]})

    def test_graph_uses_managed_identities_reads_and_writes_apart(self):
        # Single org: no app registration, certificate or Key Vault. Reads use the playbook's own
        # system-assigned identity; only the containment calls use the write identity.
        graph = {n: x for n, x in self.ALL.items() if "graph.microsoft.com" in json.dumps(x.get("inputs", {}))}
        self.assertEqual(set(graph), {"Get_service_principal", "Get_grants", "Get_app_roles", "Graph_call"})
        for name, x in graph.items():
            auth = x["inputs"]["authentication"]
            self.assertEqual(auth["type"], "ManagedServiceIdentity", name)
            if name == "Graph_call":
                self.assertEqual(auth["identity"], "@parameters('containIdentityId')")
            else:
                self.assertNotIn("identity", auth, name)

    def test_no_multi_tenant_plumbing(self):
        for word in ("TenantConfig", "Get_tenant_config", "outputs('Cfg')", "keyVaultName", "vault.azure.net",
                     "msspWorkspaceId", "workspaceIds", "pfx"):
            self.assertNotIn(word, self.TEXT, word)

    def test_recommend_only_fallback_is_a_parameter(self):
        cond = json.dumps(self.ALL["If_can_contain"]["expression"])
        self.assertIn("parameters('containmentEnabled')", cond)
        self.assertEqual(WF["parameters"]["containmentEnabled"]["type"], "Bool")
        self.assertIn("Comment_recommend_only", self.ALL["If_can_contain"]["else"]["actions"])


if __name__ == "__main__":
    unittest.main()
