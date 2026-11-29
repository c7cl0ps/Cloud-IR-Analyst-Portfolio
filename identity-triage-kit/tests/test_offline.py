"""Offline tests: no Kusto, no Azure.  Run from identity-triage-kit/:
    python -m unittest discover -s tests -t .
"""
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path

from itk import ROOT
from itk.cards import oauth_card
from itk.contain import contain_oauth
from itk.graph_mock import MockGraph
from itk.runner import Rule, load_enrichments
from itk.scoring import recommendations, score
from synthetic.generate import APPS, OUT, generate

NOW = "2026-11-28T00:00:00Z"
ALL = {"AuditLogs", "SigninLogs", "AADServicePrincipalSignInLogs", "MicrosoftGraphActivityLogs", "graph", "mssp"}
HIGH = {"Mail.Read", "Mail.Send", "Mail.ReadWrite", "Files.ReadWrite.All"}
CAMPAIGN = {"cross_tenant_prevalence": {"MsspTenantsWithApp": 3, "MsspFirstSeen": "2026-11-27T20:00:00Z"},
            "sp_signins": {"SpSignIns": 3}, "graph_activity": {"MailReads": 180, "MailSends": 12}}


def facts(app_key, kql=None, admin=False):
    a = APPS[app_key]
    scopes = a["scopes"].split()
    sp = {"replyUrls": a["reply"],
          "verifiedPublisher": {"displayName": a["verified"], "verifiedPublisherId": "x"} if a["verified"] else {}}
    return {"alert": {"Scopes": scopes, "HighRiskScopesGranted": [s for s in scopes if s in HIGH],
                      "IsAdminConsent": admin},
            "graph": {"sp": sp}, "kql": kql or {}, "now": NOW}


class Generator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        generate()

    def test_ingestion_differs_per_tenant(self):
        self.assertTrue((OUT / "tenant_a" / "MicrosoftGraphActivityLogs.jsonl").exists())
        self.assertFalse((OUT / "tenant_b" / "MicrosoftGraphActivityLogs.jsonl").exists())
        for t in ("tenant_a", "tenant_b"):   # baseline: every tenant ingests at least these
            self.assertTrue((OUT / t / "SigninLogs.jsonl").exists(), t)
            self.assertTrue((OUT / t / "AuditLogs.jsonl").exists(), t)

    def test_only_documentation_ips(self):
        doc = [ipaddress.ip_network(n) for n in
               ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
        for f in OUT.glob("*/SigninLogs.jsonl"):
            for line in f.read_text(encoding="utf-8").splitlines():
                ip = ipaddress.ip_address(json.loads(line)["IPAddress"])
                self.assertTrue(any(ip in n for n in doc if n.version == ip.version), ip)

    def test_every_detection_has_attack_and_lookalike(self):
        truth = json.loads((OUT / "ground_truth.json").read_text())["scenarios"]
        for det in ("oauth_consent", "password_spray", "impossible_travel"):
            self.assertEqual({s["label"] for s in truth if s["detection"] == det}, {"malicious", "benign"}, det)


class Scoring(unittest.TestCase):
    def test_campaign_app_full_visibility_is_contain(self):
        r = score("oauth_consent", facts("docviewer", CAMPAIGN), ALL)
        self.assertEqual(r.verdict, "contain_recommended")
        self.assertEqual(r.confidence, 1.0)

    def test_missing_tables_lower_confidence_not_risk(self):
        kql = {"cross_tenant_prevalence": CAMPAIGN["cross_tenant_prevalence"]}
        r = score("oauth_consent", facts("docviewer", kql), {"AuditLogs", "graph", "mssp"})
        self.assertEqual(r.verdict, "contain_recommended")
        self.assertLess(r.confidence, 0.8)
        self.assertIn("MicrosoftGraphActivityLogs", {m for u in r.unavailable for m in u["missing"]})

    def test_verified_high_scope_app_goes_to_human(self):
        kql = {"cross_tenant_prevalence": {"MsspTenantsWithApp": 1, "MsspFirstSeen": "2026-11-26T23:00:00Z"},
               "graph_activity": {"MailReads": 20, "MailSends": 4}, "sp_signins": {"SpSignIns": 3}}
        self.assertEqual(score("oauth_consent", facts("mailmerge", kql), ALL).verdict, "review")

    def test_low_risk_low_visibility_is_never_auto_benign(self):
        self.assertEqual(score("oauth_consent", facts("taskyboard"), {"AuditLogs"}).verdict, "review_low_visibility")

    def test_auto_contain_needs_opt_in(self):
        self.assertFalse(score("oauth_consent", facts("docviewer", CAMPAIGN), ALL).auto_contain_eligible)
        self.assertTrue(score("oauth_consent", facts("docviewer", CAMPAIGN), ALL,
                              allow_auto_contain=True).auto_contain_eligible)


class SprayAndTravel(unittest.TestCase):
    SIGNIN = {"SigninLogs", "AuditLogs"}

    def test_spray_without_accepted_password_is_review_not_contain(self):
        a = {"DistinctUsersFailed": 30, "NetworkType": "hosting", "DistinctIps": 1, "PasswordAcceptedUsers": []}
        r = score("password_spray", {"alert": a, "kql": {}}, self.SIGNIN)
        self.assertEqual(r.verdict, "review")

    def test_spray_with_legacy_success_is_contain_and_says_block_legacy(self):
        a = {"DistinctUsersFailed": 21, "NetworkType": "hosting", "DistinctIps": 6,
             "PasswordAcceptedUsers": ["u@x"], "LegacyAuthSuccesses": 1, "SourceKey": "AS1", "FirstSeen": "t"}
        r = score("password_spray", {"alert": a, "kql": {}}, self.SIGNIN)
        self.assertEqual(r.verdict, "contain_recommended")
        self.assertTrue(any("legacy" in x.lower() for x in recommendations("password_spray", r, a)))

    def test_session_replay_alone_outweighs_a_clean_network(self):
        a = {"SessionReplay": True, "NetworkType": "isp", "UserPrincipalName": "u@x", "Kmh": 5000}
        r = score("impossible_travel", {"alert": a, "kql": {}}, self.SIGNIN)
        self.assertGreaterEqual(r.risk, 55)
        self.assertIn("session_replay", [s["signal"] for s in r.fired])

    def test_no_p2_means_risk_signal_unavailable_not_clean(self):
        r = score("impossible_travel", {"alert": {"RiskLevelDuringSignIn": "hidden"}, "kql": {}}, self.SIGNIN)
        self.assertIn("risky_signin", [u["signal"] for u in r.unavailable])
        self.assertLess(r.confidence, 1.0)

    def test_dynamic_and_int_params_render_as_kql_literals(self):
        e = next(x for x in load_enrichments("password_spray") if x.name == "candidate_persistence")
        q = e.render({"p_Candidates": ["a@x", "b@x"], "p_FirstSeen": "2026-11-28T00:00:00Z"})
        self.assertIn('let p_Candidates = dynamic(["a@x", "b@x"]);', q)
        e = next(x for x in load_enrichments("impossible_travel") if x.name == "user_history")
        q = e.render({"p_Upn": "u", "p_Time": "2026-11-28T00:00:00Z", "p_Country": "SG", "p_Asn": 64602})
        self.assertIn("let p_Asn = 64602;", q)


class Containment(unittest.TestCase):
    def setUp(self):
        self.g = MockGraph("t", {"t": {
            "servicePrincipals": {"sp1": {"id": "sp1", "accountEnabled": True}},
            "oauth2PermissionGrants": [
                {"id": "g1", "clientId": "sp1", "consentType": "Principal", "principalId": "u1", "scope": "Mail.Read"},
                {"id": "g2", "clientId": "other", "consentType": "Principal", "principalId": "u2", "scope": "User.Read"}]}})
        self.tmp = Path(tempfile.mkdtemp())

    def test_dry_run_writes_evidence_but_changes_nothing(self):
        rep = contain_oauth(self.g, "sp1", [], {"x": 1}, "inc1", dry_run=True, evidence_root=self.tmp)
        self.assertEqual(self.g.calls, [])
        self.assertTrue((self.tmp / "inc1" / "manifest.json").exists())
        self.assertEqual(len(rep.planned), 3)  # disable SP, delete 1 grant, revoke 1 user

    def test_order_disable_then_grants_then_sessions(self):
        contain_oauth(self.g, "sp1", [], {}, "inc2", dry_run=False, evidence_root=self.tmp)
        self.assertEqual([c[0] for c in self.g.calls], ["PATCH", "DELETE", "POST"])
        self.assertFalse(self.g.get_service_principal("sp1")["accountEnabled"])
        self.assertEqual([g["id"] for g in self.g.state["oauth2PermissionGrants"]], ["g2"])  # other app untouched

    def test_evidence_is_captured_before_destruction(self):
        contain_oauth(self.g, "sp1", [], {}, "inc3", dry_run=False, evidence_root=self.tmp)
        snap = json.loads((self.tmp / "inc3" / "service_principal.json").read_text())
        self.assertTrue(snap["accountEnabled"])  # snapshot shows the pre-containment state


class Packaging(unittest.TestCase):
    def test_rules_have_overridable_lookback(self):
        for p in (ROOT / "detections").glob("*/*.yaml"):
            self.assertIn("let lookback = 3d;", Rule.load(p).with_lookback("3d"))

    def test_enrichments_declare_requirements(self):
        for e in load_enrichments("oauth_consent"):
            self.assertTrue(e.requires, e.name)

    def test_cross_tenant_expansion(self):
        e = next(x for x in load_enrichments("oauth_consent") if x.name == "cross_tenant_prevalence")
        q = e.render({"p_AppId": "abc"}, ['database("tenant_a")', 'database("tenant_b")'])
        self.assertIn('database("tenant_b").AuditLogs', q)
        self.assertIn('let p_AppId = "abc";', q)

    def test_card_has_three_decisions(self):
        s = score("oauth_consent", facts("taskyboard"), {"AuditLogs"}).to_dict()
        card = oauth_card("T", {"AppDisplayName": "x"}, None, s, [], "inc")
        self.assertEqual([a["data"]["decision"] for a in card["actions"]], ["contain", "benign", "escalate"])


if __name__ == "__main__":
    unittest.main()
