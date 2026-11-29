"""What happens when a lookup or query FAILS, an incident holds several alerts, or the playbook
itself breaks. "We couldn't look" must never read as "we looked and found nothing"."""
import unittest

from functions.handlers import contain_plan, handle_score
from itk.api import score_alert
from itk.graph_mock import MockGraph
from itk.runner import load_enrichments
from itk.scoring import REGISTRY, load_model
from tests.test_playbook import WF, walk_actions

BENIGN_APP = {"AppDisplayName": "Calendar Helper", "UserPrincipalName": "u@x", "Scopes": ["User.Read"],
              "HighRiskScopesGranted": [], "IsAdminConsent": False, "SpObjectId": "sp-1"}
EVERYTHING = ["AuditLogs", "SigninLogs", "AADServicePrincipalSignInLogs", "MicrosoftGraphActivityLogs"]
SIGNIN = ["SigninLogs", "AuditLogs"]
VERIFIED_SP = {"replyUrls": [], "verifiedPublisher": {"verifiedPublisherId": "x"}}
ACTIONS = walk_actions(WF["actions"], {})


def failed(name):
    return {"enrichment": name, "missing": [], "error": "HTTP 429"}


def signals(result, key):
    return [s if isinstance(s, str) else s["signal"] for s in result["score"][key]]


class FailedGraphLookup(unittest.TestCase):
    def test_missing_service_principal_is_an_error_not_a_clean_result(self):
        r = score_alert("oauth_consent", BENIGN_APP,
                        {"cross_tenant_prevalence": {"MsspTenantsWithApp": 1}}, EVERYTHING, graph_sp=None)
        self.assertNotEqual(r["score"]["verdict"], "likely_benign")
        self.assertTrue(any("error" in s and "graph" in s["missing"] for s in r["skipped"]))

    def test_playbook_records_a_failed_graph_lookup_before_planning(self):
        rec = ACTIONS["Record_graph_failure"]
        self.assertEqual(rec["runAfter"], {"If_graph_lookup": ["Failed", "TimedOut"]})
        self.assertTrue(rec["inputs"]["value"]["error"].startswith("HTTP "))   # never an empty string
        self.assertEqual(ACTIONS["Plan"]["runAfter"]["Record_graph_failure"], ["Succeeded", "Skipped"])

    def test_service_principal_survives_a_failed_grants_lookup(self):
        self.assertEqual(ACTIONS["Set_graphSp"]["runAfter"], {"Get_service_principal": ["Succeeded"]})


class FailedEnrichment(unittest.TestCase):
    def check(self, detection, alert, enrichment, signal_ids, **kw):
        ok = score_alert(detection, alert, {}, kw.pop("tables"), **kw)
        bad = score_alert(detection, alert, {}, ok["available"], skipped=[failed(enrichment)], **kw)
        for sid in signal_ids:
            self.assertIn(sid, signals(bad, "unavailable"), sid)
            self.assertNotIn(sid, signals(bad, "not_fired"), sid)
        self.assertLess(bad["score"]["confidence"], ok["score"]["confidence"])

    def test_oauth(self):
        self.check("oauth_consent", BENIGN_APP, "graph_activity", ["graph_mail_harvest", "graph_bulk_send"],
                   tables=EVERYTHING, graph_sp=VERIFIED_SP)

    def test_spray(self):
        alert = {"SourceKey": "AS1", "PasswordAcceptedUsers": [], "FirstSeen": "t", "DistinctUsersFailed": 12,
                 "DistinctIps": 1}
        self.check("password_spray", alert, "per_account_triage", ["targeted_account_follow_on"], tables=SIGNIN)

    def test_travel(self):
        alert = {"UserPrincipalName": "u@x", "IPAddress": "198.51.100.1", "PrevIp": "203.0.113.1", "Km": 9000,
                 "Kmh": 5000, "Country": "SG", "PrevCountry": "NZ"}
        self.check("impossible_travel", alert, "post_login_persistence", ["mfa_registered_after"], tables=SIGNIN)

    def test_positive_evidence_from_the_other_source_still_counts(self):
        # widely_used_verified reads two queries: one failing doesn't erase what the other found.
        r = score_alert("oauth_consent", BENIGN_APP, {"cross_tenant_prevalence": {"MsspTenantsWithApp": 5}},
                        EVERYTHING, graph_sp=VERIFIED_SP, skipped=[failed("tenant_prevalence")])
        self.assertIn("widely_used_verified", signals(r, "fired"))

    def test_empty_error_text_is_still_a_failure(self):
        r = score_alert("oauth_consent", BENIGN_APP, {"cross_tenant_prevalence": {"MsspTenantsWithApp": 5}},
                        EVERYTHING, graph_sp=VERIFIED_SP,
                        skipped=[{"enrichment": "graph_activity", "missing": [], "error": ""}])
        self.assertNotEqual(r["score"]["verdict"], "likely_benign")
        self.assertIn("graph_mail_harvest", signals(r, "unavailable"))

    def test_declared_queries_exist(self):
        for det in REGISTRY:
            names = {e.name for e in load_enrichments(det)}
            used = {q for spec in load_model(det)["signals"].values() for q in spec.get("queries", [])}
            self.assertTrue(used, det)
            self.assertEqual(used - names, set(), det)

    def test_every_signal_reading_query_results_declares_which(self):
        # A new signal that reads facts["kql"] without `queries:` would silently reintroduce the bug.
        class Spy(dict):
            def __init__(self):
                super().__init__()
                self.read = set()

            def get(self, key, default=None):
                self.read.add(key)
                return default

        for det, fns in REGISTRY.items():
            model = load_model(det)
            for sid, fn in fns.items():
                spy = Spy()
                fn({"alert": {}, "graph": {"sp": VERIFIED_SP}, "kql": spy, "now": "2026-11-28T00:00:00Z"}, model)
                self.assertLessEqual(spy.read, set(model["signals"][sid].get("queries", [])), f"{det}.{sid}")

    def test_playbook_records_any_failure_inside_the_query_loop(self):
        rec = ACTIONS["Record_failure"]
        self.assertEqual(rec["runAfter"], {"Set_kqlResults": ["Failed", "Skipped", "TimedOut"]})
        self.assertTrue(rec["inputs"]["value"]["error"].startswith("HTTP "))


class GroupedIncident(unittest.TestCase):
    BODY = {"detection": "oauth_consent", "alert": BENIGN_APP, "probeTables": EVERYTHING,
            "graphSp": VERIFIED_SP, "allowAutoContain": True,
            "kqlResults": {"cross_tenant_prevalence": {"MsspTenantsWithApp": 5}}}

    def test_untriaged_alerts_cap_the_verdict_and_are_shown(self):
        self.assertEqual(handle_score(self.BODY)["score"]["verdict"], "likely_benign")
        out = handle_score({**self.BODY, "alertCount": 3})
        self.assertEqual(out["score"]["verdict"], "review_low_visibility")
        self.assertIn("2 other alert(s) in this incident (not triaged)", out["blindSpots"])
        self.assertIn("2 other alert(s)", out["cardJson"])

    def test_playbook_passes_the_count_and_will_not_close_untriaged_alerts(self):
        self.assertIn("Alerts", ACTIONS["Score"]["inputs"]["body"]["alertCount"])
        guard = ACTIONS["If_single_alert"]
        self.assertIn("Close_benign", guard["actions"])
        self.assertNotIn("Close_benign", guard["else"]["actions"])


class PlaybookFailure(unittest.TestCase):
    def test_any_failure_up_to_scoring_leaves_a_comment_and_fails_the_run(self):
        # Probe / Plan failures skip everything downstream, so "Score failed or skipped" covers them all.
        note = ACTIONS["Comment_failure"]
        self.assertEqual(note["runAfter"], {"Score": ["Failed", "Skipped", "TimedOut"]})
        self.assertIn("Comment_failure", WF["actions"])
        self.assertEqual(note["inputs"]["path"], "/Incidents/Comment")
        self.assertEqual(ACTIONS["Mark_run_failed"]["type"], "Terminate")


class AppRoles(unittest.TestCase):
    def test_contain_plan_removes_app_roles_between_grants_and_sessions(self):
        plan = contain_plan("oauth_consent", {"SpObjectId": "sp-1"}, [{"id": "g1", "principalId": "u1"}],
                            [{"id": "a1"}])
        self.assertEqual([s["uri"] for s in plan], [
            "/v1.0/servicePrincipals/sp-1", "/v1.0/oauth2PermissionGrants/g1",
            "/v1.0/servicePrincipals/sp-1/appRoleAssignments/a1", "/v1.0/users/u1/revokeSignInSessions"])

    def test_score_passes_app_roles_through(self):
        out = handle_score({**GroupedIncident.BODY, "graphAppRoles": [{"id": "a1"}]})
        self.assertIn("/v1.0/servicePrincipals/sp-1/appRoleAssignments/a1", [s["uri"] for s in out["containPlan"]])

    def test_mock_graph_records_the_same_endpoint(self):
        g = MockGraph("t", {"t": {"servicePrincipals": {}, "oauth2PermissionGrants": [],
                                  "appRoleAssignments": [{"id": "a1", "principalId": "sp-1"}]}})
        g.delete_app_role_grant("sp-1", "a1")
        self.assertEqual(g.calls[0][1], "/servicePrincipals/sp-1/appRoleAssignments/a1")
        self.assertEqual(g.list_app_role_grants("sp-1"), [])

    def test_playbook_reads_snapshots_and_plans_app_roles(self):
        self.assertIn("/appRoleAssignments", ACTIONS["Get_app_roles"]["inputs"]["uri"])
        self.assertIn("graphAppRoles", ACTIONS["Score"]["inputs"]["body"])
        self.assertIn("appRoleAssignments", ACTIONS["Evidence_snapshot"]["inputs"]["body"])


if __name__ == "__main__":
    unittest.main()
