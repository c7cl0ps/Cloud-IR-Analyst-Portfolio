"""Integration tests against the Kusto emulator. Skipped unless it's running and loaded:
    docker compose -f kusto/docker-compose.yml up -d
    python -m itk.load
"""
import json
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

    def test_every_rule_runs_in_every_tenant(self):
        # Baseline: every tenant ingests at least SigninLogs + AuditLogs, so no rule may be "n/a".
        self.assertTrue(self.rows)
        for r in self.rows:
            self.assertIsNotNone(r["tuned"], (r["detection"], r["tenant"]))


@unittest.skipUnless(K.ping(), "Kusto emulator not running")
class SentinelRoundTrip(unittest.TestCase):
    """The playbook only sees custom details. Prove that's enough: wrap real alert rows the way
    Sentinel does, push them through the Function handlers, and get the CLI's verdict back."""

    def test_custom_details_carry_everything_triage_needs(self):
        import json as _json

        import yaml

        from functions.handlers import handle_plan, handle_score
        from itk import ROOT
        from itk.api import plan, score_alert
        from itk.detections import DETECTIONS
        from itk.runner import Rule, capabilities, local_refs, run_rule

        checked = 0
        for det, d in DETECTIONS.items():
            mapping = yaml.safe_load((ROOT / d["rule"]).read_text())["customDetails"]
            for db in ("tenant_a", "tenant_b"):
                caps = capabilities(K, db)
                tables = sorted(caps - {"IdentityProtection"})
                risk = "IdentityProtection" in caps
                refs = local_refs(["tenant_a", "tenant_b"])

                def run(queries):
                    out = {}
                    for q in queries:
                        rows = K.query(db, q["kql"])
                        out[q["name"]] = rows if q.get("returns") == "rows" else (rows[0] if rows else {})
                    return out

                for row in run_rule(K, db, Rule.load(d["rule"]), caps, "8d") or []:
                    # Path 1: the CLI, with the full rule row.
                    p1 = plan(det, row, tables, refs)
                    direct = score_alert(det, row, run(p1["queries"]), tables, risk, skipped=p1["skipped"])
                    # Path 2: the playbook, with only Sentinel-stringified custom details.
                    wrapped = {k: [_json.dumps(row[c]) if isinstance(row[c], (list, dict)) else str(row[c])]
                               for k, c in mapping.items()}
                    p2 = handle_plan({"detection": det, "customDetails": wrapped, "probeTables": tables})
                    for q in p2["queries"]:   # handler builds workspace(...) refs; swap to the emulator's
                        if q["scope"] == "mssp":
                            q["kql"] = next(x["kql"] for x in p1["queries"] if x["name"] == q["name"])
                    via = handle_score({"detection": det, "alert": p2["alert"], "kqlResults": run(p2["queries"]),
                                        "probeTables": tables, "riskPopulated": risk, "skipped": p2["skipped"]})
                    self.assertEqual((via["score"]["risk"], via["score"]["verdict"]),
                                     (direct["score"]["risk"], direct["score"]["verdict"]), (det, db, row))
                    checked += 1
        self.assertEqual(checked, 8)   # tenants A+B: oauth 3, spray 2, travel 3


@unittest.skipUnless(K.ping(), "Kusto emulator not running")
class PackedQueries(unittest.TestCase):
    """The Logic App runs kqlPacked (one JSON column). It must return the same data as kql."""

    def test_packed_equals_plain(self):
        import re

        from itk.api import plan
        from itk.detections import DETECTIONS
        from itk.runner import Rule, capabilities, local_refs, run_rule

        def norm(row):  # pack_all() writes 7 fractional digits; compare timestamps by value
            return {k: re.sub(r"(\.\d+)?Z$", "Z", v) if isinstance(v, str) else v for k, v in row.items()}

        caps = capabilities(K, "tenant_a")
        for det, d in DETECTIONS.items():
            row = run_rule(K, "tenant_a", Rule.load(d["rule"]), caps, "8d")[0]
            for q in plan(det, row, caps, local_refs(["tenant_a", "tenant_b"]))["queries"]:
                a, b = K.query("tenant_a", q["kql"]), K.query("tenant_a", q["kqlPacked"])
                self.assertEqual(len(b), 1, (det, q["name"]))           # always exactly one packed row
                if q["returns"] == "rows":                               # table: same rows, any order
                    key = lambda r: json.dumps(norm(r), sort_keys=True, default=str)
                    self.assertEqual(sorted(map(key, a)), sorted(map(key, b[0]["Row"])), (det, q["name"]))
                else:
                    self.assertEqual(norm(a[0]) if a else {}, norm(b[0]["Row"]) if b else {}, (det, q["name"]))


if __name__ == "__main__":
    unittest.main()
