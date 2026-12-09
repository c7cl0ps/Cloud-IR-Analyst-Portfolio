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
        q = next(x for x in plan("password_spray", alert, ["SigninLogs", "AuditLogs"])["queries"]
                 if x["name"] == "per_account_triage")
        self.assertEqual(q["returns"], "rows")
        self.assertTrue(q["kqlPacked"].rstrip().endswith("| summarize Row = make_list(pack_all())"))
        self.assertIn('let p_SourceIps = dynamic(["198.51.100.23"]);', q["kql"])


K = Kusto()


@unittest.skipUnless(K.ping(), "Kusto emulator not running")
class AgainstEmulator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from itk.triage import org_config, triage
        cls.res = {t.alert["SourceKey"]: {row["UserPrincipalName"]: row for row in t.facts["kql"]["per_account_triage"]}
                   for t in triage(K, org_config(), "password_spray", None, "8d")}

    @staticmethod
    def u(n):
        return f"u{n:03d}@harbourline.example"

    def test_single_ip_spray_outcomes(self):
        a = self.res["AS64600"]
        self.assertEqual(len(a), 45)
        self.assertEqual((a[self.u(17)]["Priority"], a[self.u(17)]["Outcome"]), (2, "Password valid, MFA held"))
        for n in (40, 41, 42):
            self.assertEqual(a[self.u(n)]["Outcome"], "Locked out")
        # failed the spray, but compromised another way (AiTM): must surface at the top
        self.assertEqual(a[self.u(8)]["Priority"], 1)
        self.assertEqual(sum(1 for r in a.values() if r["Priority"] == 4), 40)

    def test_imap_spray_compromise_and_follow_on(self):
        b = self.res["AS64601"]
        u75 = b[self.u(75)]
        self.assertEqual((u75["Priority"], u75["Outcome"]), (1, "Signed in (compromised)"))
        self.assertTrue(u75["LegacyAuth"])
        self.assertEqual(u75["MfaRegisteredAfter"], 1)
        self.assertIn("198.51.100.150 (SG)", u75["SuspiciousSignInsDetail"])

    def test_residential_spray_table(self):
        r = next(v for k, v in self.res.items() if k.startswith("UA:"))
        self.assertEqual(len(r), 14)
        self.assertEqual((r[self.u(88)]["Priority"], r[self.u(88)]["Outcome"]), (2, "Password valid, MFA held"))
        self.assertEqual(sum(1 for x in r.values() if x["Priority"] == 4), 13)

    def test_normal_new_ip_is_not_flagged(self):
        # u065 signs in from a new mobile-carrier IP in their home country after the spray: normal.
        self.assertEqual(self.res["AS64601"][self.u(65)]["Priority"], 4)

    def test_81_targeted_accounts_become_8_that_need_a_human(self):
        rows = [r for t in self.res.values() for r in t.values()]
        self.assertEqual((len(rows), sum(1 for r in rows if r["Priority"] < 4)), (81, 8))


if __name__ == "__main__":
    unittest.main()
