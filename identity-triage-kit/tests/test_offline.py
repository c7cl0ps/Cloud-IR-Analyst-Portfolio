"""Offline tests: no Kusto, no Azure.  Run from identity-triage-kit/:
    python -m unittest discover -s tests -t .
"""
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path

import yaml

from itk import ROOT
from itk.cards import oauth_card
from itk.contain import contain_oauth
from itk.graph_mock import MockGraph
from itk.runner import Rule, load_enrichments
from itk.scoring import recommendations, score
from synthetic.generate import APPS, OUT, generate

NOW = "2026-11-28T00:00:00Z"
BASELINE = {"AuditLogs", "SigninLogs", "OfficeActivity"}
ALL = BASELINE | {"AADServicePrincipalSignInLogs", "MicrosoftGraphActivityLogs", "graph"}
HIGH = {"Mail.Read", "Mail.Send", "Mail.ReadWrite", "Files.ReadWrite.All"}
CAMPAIGN = {"org_prevalence": {"OrgConsentingUsers": 2, "FirstSeenInOrg": "2026-11-27T20:00:00Z"},
            "sp_signins": {"SpSignIns": 3}, "graph_activity": {"MailReads": 180, "MailSends": 12},
            "mailbox_activity": {"MailItemsAccessed": 180, "MailSends": 12}}


def facts(app_key, kql=None, admin=False, **alert):
    a = APPS[app_key]
    scopes = a["scopes"].split()
    sp = {"replyUrls": a["reply"],
          "verifiedPublisher": {"displayName": a["verified"], "verifiedPublisherId": "x"} if a["verified"] else {}}
    return {"alert": {"Scopes": scopes, "HighRiskScopesGranted": [s for s in scopes if s in HIGH],
                      "IsAdminConsent": admin, "GrantType": "delegated", **alert},
            "graph": {"sp": sp}, "kql": kql or {}, "now": NOW}


class Generator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        generate()
        cls.cfg = yaml.safe_load((ROOT / "synthetic" / "tenants.yaml").read_text())
        cls.truth = json.loads((OUT / "ground_truth.json").read_text())

    def test_one_tenant_two_ingestion_profiles(self):
        self.assertIsInstance(self.cfg["tenant"], dict)               # one org, not a list of tenants
        self.assertEqual(self.truth["tenant"], "harbourline")
        self.assertEqual(set(self.truth["profiles"].values()), {"full", "baseline"})
        self.assertEqual({s["tenant"] for s in self.truth["scenarios"]}, {"harbourline"})

    def test_baseline_profile_drops_only_the_optional_sources(self):
        full, base = OUT / "harbourline", OUT / "harbourline_baseline"
        for t in self.cfg["tenant"]["baseline_tables"]:   # baseline: both profiles ingest these
            self.assertTrue((full / f"{t}.jsonl").exists(), t)
            self.assertTrue((base / f"{t}.jsonl").exists(), t)
        for t in self.cfg["tenant"]["optional_tables"]:
            self.assertTrue((full / f"{t}.jsonl").exists(), t)
            self.assertFalse((base / f"{t}.jsonl").exists(), t)
        # Same week, same attacks: the baseline sign-ins are identical except for P2 risk fields.
        risk = {json.loads(x)["RiskLevelDuringSignIn"] for x in (base / "SigninLogs.jsonl").read_text().splitlines()}
        self.assertEqual(risk, {"hidden"})
        self.assertEqual(len((full / "SigninLogs.jsonl").read_text().splitlines()),
                         len((base / "SigninLogs.jsonl").read_text().splitlines()))

    def test_only_documentation_ips(self):
        doc = [ipaddress.ip_network(n) for n in
               ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
        for f in OUT.glob("*/SigninLogs.jsonl"):
            for line in f.read_text(encoding="utf-8").splitlines():
                ip = ipaddress.ip_address(json.loads(line)["IPAddress"])
                self.assertTrue(any(ip in n for n in doc if n.version == ip.version), ip)

    def test_every_detection_has_attack_and_lookalike(self):
        for det in ("oauth_consent", "password_spray", "impossible_travel"):
            self.assertEqual({s["label"] for s in self.truth["scenarios"] if s["detection"] == det},
                             {"malicious", "benign"}, det)

    def test_gap_scenarios_exist(self):
        ids = {s["id"] for s in self.truth["scenarios"]}
        for sid in ("approle-payrollexport", "oauth-expensesnap-creep", "spray-residential", "replay-interleaved",
                    "expiredpw", "approle-expensesnap"):
            self.assertIn(sid, ids)


class Scoring(unittest.TestCase):
    def test_campaign_app_full_visibility_is_contain(self):
        r = score("oauth_consent", facts("docviewer", CAMPAIGN), ALL)
        self.assertEqual(r.verdict, "contain_recommended")
        self.assertEqual(r.confidence, 1.0)

    def test_missing_tables_lower_confidence_not_risk(self):
        kql = {"org_prevalence": CAMPAIGN["org_prevalence"]}
        r = score("oauth_consent", facts("docviewer", kql), {"AuditLogs", "graph"})
        self.assertEqual(r.verdict, "contain_recommended")
        self.assertLess(r.confidence, 0.8)
        self.assertIn("AADServicePrincipalSignInLogs", {m for u in r.unavailable for m in u["missing"]})

    def test_mailbox_audit_stands_in_for_graph_activity_logs(self):
        # Baseline ingestion: no MicrosoftGraphActivityLogs, but OfficeActivity sees the same harvest.
        kql = {"org_prevalence": CAMPAIGN["org_prevalence"], "mailbox_activity": CAMPAIGN["mailbox_activity"]}
        r = score("oauth_consent", facts("docviewer", kql), BASELINE | {"graph"})
        fired = [s["signal"] for s in r.fired]
        self.assertIn("mail_harvest", fired)
        self.assertIn("bulk_send", fired)
        self.assertNotIn("mail_harvest", [u["signal"] for u in r.unavailable])

    def test_verified_high_scope_app_goes_to_human(self):
        kql = {"org_prevalence": {"OrgConsentingUsers": 1, "FirstSeenInOrg": "2026-11-26T23:00:00Z"},
               "graph_activity": {"MailReads": 20, "MailSends": 4}, "sp_signins": {"SpSignIns": 3}}
        self.assertEqual(score("oauth_consent", facts("mailmerge", kql), ALL).verdict, "review")

    def test_approved_app_scope_creep_is_never_benign(self):
        # Verified publisher, on the allow-list, but now holding a scope nobody approved.
        f = facts("expensesnap", {"org_prevalence": {"OrgConsentingUsers": 1}}, admin=True,
                  Scopes=["User.Read", "Mail.ReadWrite"], HighRiskScopesGranted=["Mail.ReadWrite"],
                  ApprovedApp=True, UnapprovedScopes=["mail.readwrite"])
        r = score("oauth_consent", f, ALL)
        self.assertIn("approved_scope_creep", [s["signal"] for s in r.fired])
        self.assertEqual(r.verdict, "review")

    def test_application_permission_scores_its_own_signal(self):
        f = facts("payrollexport", {"mailbox_activity": {"MailItemsAccessed": 120}}, admin=True,
                  Scopes=["Mail.ReadWrite"], HighRiskScopesGranted=["Mail.ReadWrite"], GrantType="application")
        r = score("oauth_consent", f, ALL)
        fired = [s["signal"] for s in r.fired]
        self.assertIn("application_permission", fired)
        self.assertIn("mail_harvest", fired)
        self.assertEqual(r.verdict, "contain_recommended")

    def test_scope_names_are_case_insensitive(self):
        f = facts("taskyboard", Scopes=["mail.send"], HighRiskScopesGranted=["mail.send"])
        self.assertIn("mail_send_scope", [s["signal"] for s in score("oauth_consent", f, ALL).fired])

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

    def test_forwarding_rule_after_spray_fires_with_office_activity(self):
        a = {"DistinctUsersFailed": 12, "DistinctIps": 1, "PasswordAcceptedUsers": ["u@x"], "SourceKey": "x"}
        kql = {"candidate_mailbox_rules": {"InboxRules": 1, "Forwarding": 1}}
        r = score("password_spray", {"alert": a, "kql": kql}, self.SIGNIN | {"OfficeActivity"})
        self.assertIn("candidate_inbox_rule", [s["signal"] for s in r.fired])
        r = score("password_spray", {"alert": a, "kql": {}}, self.SIGNIN)
        self.assertIn("candidate_inbox_rule", [u["signal"] for u in r.unavailable])

    def test_session_replay_alone_outweighs_a_clean_network(self):
        a = {"SessionReplay": True, "NetworkType": "isp", "UserPrincipalName": "u@x", "Kmh": 5000}
        r = score("impossible_travel", {"alert": a, "kql": {}}, self.SIGNIN)
        self.assertGreaterEqual(r.risk, 55)
        self.assertIn("session_replay", [s["signal"] for s in r.fired])

    def test_hosting_leg_uses_the_lower_speed_bar(self):
        fired = lambda a: [s["signal"] for s in score("impossible_travel", {"alert": a, "kql": {}}, self.SIGNIN).fired]
        self.assertIn("impossible_speed", fired({"Kmh": 763, "NetworkType": "hosting"}))
        self.assertNotIn("impossible_speed", fired({"Kmh": 763, "NetworkType": "isp"}))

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

    def test_application_permission_flags_a_human_for_scoping(self):
        self.g.state["appRoleAssignments"] = [{"id": "a1", "principalId": "sp1"}]
        rep = contain_oauth(self.g, "sp1", [], {}, "inc4", dry_run=True, evidence_root=self.tmp)
        self.assertTrue(any("Application permissions" in h for h in rep.needs_human))


class Packaging(unittest.TestCase):
    def test_rules_have_overridable_lookback(self):
        for p in (ROOT / "detections").glob("*/*.yaml"):
            self.assertIn("let lookback = 3d;", Rule.load(p).with_lookback("3d"))

    def test_enrichments_declare_requirements(self):
        for det in ("oauth_consent", "password_spray", "impossible_travel"):
            for e in load_enrichments(det):
                self.assertTrue(e.requires, e.name)

    def test_no_cross_tenant_machinery_left(self):
        # Single org: no workspace() unions, no MSSP scope, no TenantConfig lookups.
        for p in list((ROOT / "enrichment").rglob("*.kql")) + list((ROOT / "detections").rglob("*.yaml")):
            text = p.read_text(encoding="utf-8")
            for word in ("workspace(", "__ALL_TENANTS_", "scope: mssp", "TenantConfig"):
                self.assertNotIn(word, text, p.name)

    def test_org_prevalence_renders(self):
        e = next(x for x in load_enrichments("oauth_consent") if x.name == "org_prevalence")
        self.assertIn('let p_AppId = "abc";', e.render({"p_AppId": "abc"}))

    def test_card_has_three_decisions(self):
        s = score("oauth_consent", facts("taskyboard"), {"AuditLogs"}).to_dict()
        card = oauth_card("T", {"AppDisplayName": "x"}, None, s, [], "inc")
        self.assertEqual([a["data"]["decision"] for a in card["actions"]], ["contain", "benign", "escalate"])

    def test_card_names_the_grant_type(self):
        s = score("oauth_consent", facts("taskyboard"), {"AuditLogs"}).to_dict()
        card = oauth_card("T", {"AppDisplayName": "x", "GrantType": "application"}, None, s, [], "inc")
        self.assertIn("application permission", card["body"][0]["text"])


if __name__ == "__main__":
    unittest.main()
