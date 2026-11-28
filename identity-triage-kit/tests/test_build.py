"""Generated Sentinel artefacts must match their sources (run tools/build_sentinel.py to fix)."""
import json
import unittest

from tools.build_sentinel import iso_duration, outputs


class Build(unittest.TestCase):
    def test_generated_files_are_up_to_date(self):
        for path, content in outputs().items():
            self.assertTrue(path.exists(), f"{path.name} missing: run python tools/build_sentinel.py")
            self.assertEqual(path.read_text(encoding="utf-8"), content,
                             f"{path.name} is stale: run python tools/build_sentinel.py")

    def test_iso_durations(self):
        self.assertEqual([iso_duration(x) for x in ("1h", "1d", "30m")], ["PT1H", "P1D", "PT30M"])

    def test_every_rule_creates_one_alert_per_row(self):
        rules = json.loads(next(c for p, c in outputs().items() if p.name == "analytic_rules.json"))
        self.assertEqual(len(rules), 3)
        for r in rules:
            self.assertEqual(r["properties"]["eventGroupingSettings"]["aggregationKind"], "AlertPerResult")
            self.assertTrue(all(len(k) <= 20 for k in r["properties"]["customDetails"]), r["id"])


if __name__ == "__main__":
    unittest.main()
