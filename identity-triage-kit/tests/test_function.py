"""Function handler tests (offline). The handlers are what the Logic App calls in Sentinel."""
import json
import unittest

from functions.handlers import BadRequest, contain_plan, handle_plan, handle_score, normalize_alert

OAUTH_DETAILS = {  # shaped like Sentinel's "Custom Details": every value a list of strings
    "ConsentTime": ["2026-11-28T00:00:00Z"], "User": ["u033@harbourline.example"], "AppName": ["Doc Viewer Secure"],
    "AppId": ["11111111-2222-4333-8444-555555555555"], "SpObjectId": ["sp-1"], "GrantType": ["delegated"],
    "IsAdminConsent": ["false"], "Scopes": ['["openid","offline_access","Mail.Read","Mail.Send"]'],
    "HighRiskScopes": ['["Mail.Read","Mail.Send"]'], "ApprovedApp": ["false"],
    "UnapprovedScopes": ['["mail.read","mail.send"]'],
}


class Handlers(unittest.TestCase):
    def test_normalize_undoes_sentinel_stringification(self):
        a = normalize_alert("oauth_consent", OAUTH_DETAILS)
        self.assertEqual(a["UserPrincipalName"], "u033@harbourline.example")   # key renamed back to column
        self.assertIs(a["IsAdminConsent"], False)
        self.assertEqual(a["HighRiskScopesGranted"], ["Mail.Read", "Mail.Send"])

    def test_normalize_accepts_json_string_and_numbers(self):
        d = {"SignInTime": ["2026-11-28T00:00:00Z"], "User": ["u@x"], "IPAddress": ["198.51.100.77"],
             "PrevIp": ["203.0.113.108"], "Country": ["US"], "PrevCountry": ["NZ"], "Asn": ["64603"],
             "NetworkType": ["hosting"], "Km": ["13850.0"], "Kmh": ["83101.0"], "SessionReplay": ["True"],
             "UnmanagedDevice": ["true"], "LegacyAuth": ["false"], "ClientApp": ["Browser"], "RiskLevel": ["medium"]}
        a = normalize_alert("impossible_travel", json.dumps(d))
        self.assertEqual(a["AutonomousSystemNumber"], 64603)
        self.assertEqual(a["IPAddress"], "198.51.100.77")   # not mistaken for a number
        self.assertIs(a["SessionReplay"], True)

    def test_missing_custom_detail_is_a_clear_400(self):
        with self.assertRaises(BadRequest) as cm:
            normalize_alert("oauth_consent", {"AppId": ["x"]})
        self.assertIn("out of date", str(cm.exception))

    def test_plan_skips_by_ingestion_and_queries_one_workspace(self):
        out = handle_plan({"detection": "oauth_consent", "customDetails": OAUTH_DETAILS,
                           "probeTables": ["AuditLogs", "SigninLogs", "OfficeActivity"]})
        names = {q["name"] for q in out["queries"]}
        self.assertEqual(names, {"org_prevalence", "mailbox_activity", "user_signin_context"})
        self.assertIn("MicrosoftGraphActivityLogs", {m for s in out["skipped"] for m in s["missing"]})
        for q in out["queries"]:   # no cross-workspace query: the playbook runs everything in its own workspace
            self.assertNotIn("workspace(", q["kql"])
            self.assertEqual(set(q), {"name", "returns", "kql", "kqlPacked"})

    def test_score_returns_card_string_and_contain_plan_in_order(self):
        alert = normalize_alert("oauth_consent", OAUTH_DETAILS)
        out = handle_score({"detection": "oauth_consent", "alert": alert, "probeTables": ["AuditLogs"],
                            "kqlResults": {}, "graphSp": {"replyUrls": [], "verifiedPublisher": {}},
                            "graphGrants": [{"id": "g1", "principalId": "u1"}]})
        self.assertEqual(json.loads(out["cardJson"])["type"], "AdaptiveCard")
        self.assertEqual([s["method"] for s in out["containPlan"]], ["PATCH", "DELETE", "POST"])

    def test_failed_enrichment_can_never_auto_benign(self):
        alert = normalize_alert("oauth_consent", {**OAUTH_DETAILS, "Scopes": ['["User.Read"]'],
                                                  "HighRiskScopes": ["[]"]})
        sp = {"replyUrls": [], "verifiedPublisher": {"verifiedPublisherId": "x"}}
        base = {"detection": "oauth_consent", "alert": alert, "probeTables": ["AuditLogs"], "graphSp": sp,
                "kqlResults": {"org_prevalence": {"OrgConsentingUsers": 5}}}
        ok = handle_score(base)["score"]["verdict"]
        failed = handle_score({**base, "skipped": [{"enrichment": "user_signin_context", "missing": [],
                                                    "error": "HTTP 429"}]})["score"]["verdict"]
        self.assertNotEqual(failed, "likely_benign")
        self.assertEqual(failed, "review_low_visibility" if ok == "likely_benign" else ok)

    def test_recommend_only_detections_never_get_a_contain_plan(self):
        self.assertEqual(contain_plan("password_spray", {}, [{"id": "g"}]), [])

    def test_unknown_detection_rejected(self):
        with self.assertRaises(BadRequest):
            handle_plan({"detection": "nope", "customDetails": {}, "probeTables": []})


if __name__ == "__main__":
    unittest.main()
