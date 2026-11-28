"""Integration tests against the Kusto emulator. Skipped unless it's running and loaded:
    docker compose -f kusto/docker-compose.yml up -d
    python -m itk.load
"""
import unittest

from itk.kusto import Kusto
from itk.metrics import run

K = Kusto()


@unittest.skipUnless(K.ping(), "Kusto emulator not running")
class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = run(K)

    def test_tuned_rules_catch_every_attack(self):
        for r in self.rows:
            if r["tuned"] is not None:
                self.assertEqual(r["tuned"]["attacks_caught"], r["tuned"]["attacks"], r)

    def test_tuned_rules_are_quieter_per_detection(self):
        for det in {r["detection"] for r in self.rows}:
            rs = [r for r in self.rows if r["detection"] == det and r["tuned"] is not None]
            self.assertLess(sum(r["tuned"]["fp_alerts"] for r in rs), sum(r["naive"]["fp_alerts"] for r in rs), det)

    def test_low_and_slow_spray_is_the_recall_win(self):
        b = next(r for r in self.rows if r["detection"] == "password_spray" and r["tenant"] == "tenant_b")
        self.assertEqual(b["naive"]["attacks_caught"], 0)   # per-IP threshold misses the rotation
        self.assertEqual(b["tuned"]["attacks_caught"], 1)

    def test_audit_only_tenant_reports_no_visibility(self):
        c = [r for r in self.rows if r["tenant"] == "tenant_c" and r["detection"] != "oauth_consent"]
        self.assertTrue(c and all(r["tuned"] is None for r in c))


if __name__ == "__main__":
    unittest.main()
