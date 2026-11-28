"""Per-account password-spray triage: the table a human reads instead of opening every user."""
import unittest

from itk.api import plan
from itk.cards import accounts_section
from itk.detections import spray_table_recs, table_html
from itk.kusto import Kusto

ROWS = [
    {"Priority": 4, "UserPrincipalName": "z@x", "Outcome": "Failed only"},
    {"Priority": 1, "UserPrincipalName": "a@x", "Outcome": "Signed in (compromised)", "MfaRegisteredAfter": 1,
     "SuspiciousSignInsDetail": ["198.51.100.150 (SG)"]},
    {"Priority": 1, "UserPrincipalName": "b@x", "Outcome": "Failed only", "SuspiciousSignInsDetail": ["198.51.100.77 (US)"]},
    {"Priority": 2, "UserPrincipalName": "c@x", "Outcome": "Password valid, MFA held"},
    {"Priority": 3, "UserPrincipalName": "d@x", "Outcome": "Locked out"},
]


class Offline(unittest.TestCase):
    def test_recs_group_accounts_worst_first(self):
        recs = spray_table_recs(ROWS)
        self.assertEqual(len(recs), 5)
        self.assertIn("a@x", recs[0]); self.assertTrue(recs[0].startswith("Signed in"))
        self.assertIn("b@x", recs[1]); self.assertIn("another way", recs[1])
        self.assertIn("c@x", recs[2]); self.assertIn("d@x", recs[3])
        self.assertIn("1 accounts", recs[4])   # failed-only accounts are counted, not listed

    def test_comment_table_is_sorted_and_escaped(self):
        rows = ROWS + [{"Priority": 4, "UserPrincipalName": "<script>@x", "Outcome": "Failed only"}]
        out = table_html("per_account_triage", rows)
        self.assertLess(out.index("a@x"), out.index("c@x"))
        self.assertLess(out.index("c@x"), out.index("z@x"))
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;script&gt;", out)

    def test_card_shows_only_accounts_needing_action_capped(self):
        many = [{"Priority": 2, "UserPrincipalName": f"u{i:02d}@x", "Outcome": "Password valid, MFA held"} for i in range(13)]
        sec = accounts_section(many + [{"Priority": 4, "UserPrincipalName": "f@x", "Outcome": "Failed only"}])
        self.assertIn("13 need action, 1 failed only", sec[0]["text"])
        self.assertEqual(sum(1 for b in sec if b["type"] == "ColumnSet"), 10)
        self.assertIn("+3 more", sec[-1]["text"])

    def test_table_query_packs_into_one_list(self):
        alert = {"PasswordAcceptedUsers": [], "SourceIps": ["198.51.100.23"], "IPAddress": "198.51.100.23",
                 "FirstSeen": "2026-11-28T00:00:00Z", "LastSeen": "2026-11-28T01:00:00Z"}
        q = next(x for x in plan("password_spray", alert, ["SigninLogs", "AuditLogs"], [])["queries"]
                 if x["name"] == "per_account_triage")
        self.assertEqual(q["returns"], "rows")
        self.assertTrue(q["kqlPacked"].rstrip().endswith("| summarize Row = make_list(pack_all())"))
        self.assertIn('let p_SourceIps = dynamic(["198.51.100.23"]);', q["kql"])


K = Kusto()


@unittest.skipUnless(K.ping(), "Kusto emulator not running")
class AgainstEmulator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from itk.triage import tenant_config, triage
        cls.res = {}
        for cfg in tenant_config():
            r = triage(K, cfg, "password_spray", [c["TenantKey"] for c in tenant_config()], None, "8d")
            cls.res[cfg["TenantKey"]] = {row["UserPrincipalName"]: row for row in r[0].facts["kql"]["per_account_triage"]}

    def test_tenant_a_outcomes(self):
        a = self.res["tenant_a"]
        self.assertEqual(len(a), 45)
        self.assertEqual((a["u017@tenant-a.example"]["Priority"], a["u017@tenant-a.example"]["Outcome"]),
                         (2, "Password valid, MFA held"))
        for n in (40, 41, 42):
            self.assertEqual(a[f"u0{n}@tenant-a.example"]["Outcome"], "Locked out")
        # failed the spray, but compromised another way (AiTM): must surface at the top
        self.assertEqual(a["u008@tenant-a.example"]["Priority"], 1)
        self.assertEqual(sum(1 for r in a.values() if r["Priority"] == 4), 40)

    def test_tenant_b_compromise_and_follow_on(self):
        b = self.res["tenant_b"]
        u15 = b["u015@tenant-b.example"]
        self.assertEqual((u15["Priority"], u15["Outcome"]), (1, "Signed in (compromised)"))
        self.assertTrue(u15["LegacyAuth"])
        self.assertEqual(u15["MfaRegisteredAfter"], 1)
        self.assertIn("198.51.100.150 (SG)", u15["SuspiciousSignInsDetail"])

    def test_normal_new_ip_is_not_flagged(self):
        # u005 signs in from a new mobile-carrier IP in their home country after the spray: normal.
        self.assertEqual(self.res["tenant_b"]["u005@tenant-b.example"]["Priority"], 4)


if __name__ == "__main__":
    unittest.main()
