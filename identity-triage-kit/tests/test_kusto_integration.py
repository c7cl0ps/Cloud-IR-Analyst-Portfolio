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
    def test_tuned_oauth_keeps_recall_and_cuts_noise(self):
        rows = [r for r in run(K) if r["detection"] == "oauth_consent"]
        for r in rows:
            self.assertEqual(r["tuned"]["attacks_caught"], r["tuned"]["attacks"], r)
            self.assertLessEqual(r["tuned"]["alerts"], r["naive"]["alerts"], r)
        self.assertLess(sum(r["tuned"]["fp_alerts"] for r in rows), sum(r["naive"]["fp_alerts"] for r in rows))


if __name__ == "__main__":
    unittest.main()
