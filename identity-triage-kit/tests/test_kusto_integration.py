"""Integration tests against the Kusto emulator. Skipped unless it's running and loaded:
    docker compose -f kusto/docker-compose.yml up -d
    python -m itk.load
"""
import json
import unittest

from itk.kusto import Kusto
from itk.metrics import run

K = Kusto()
FULL, BASELINE = "harbourline", "harbourline_baseline"


@unittest.skipUnless(K.ping(), "Kusto emulator not running")
class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {r["detection"]: r for r in run(K)}

    def test_tuned_rules_catch_every_attack(self):
        for det, r in self.rows.items():
            self.assertEqual(r["tuned"]["attacks_caught"], r["tuned"]["attacks"], r)

    def test_tuned_rules_are_quieter_per_detection(self):
        for det, r in self.rows.items():
            self.assertLess(r["tuned"]["fp_alerts"], r["naive"]["fp_alerts"], det)

    def test_the_recall_wins(self):
        # Attacks the naive rules miss and the tuned rules catch: the gaps this kit closes.
        missed = {(d, m) for d, r in self.rows.items() for m in r["naive"]["missed"]}
        self.assertEqual(missed, {("password_spray", "spray-imap"),          # per-IP threshold vs IP rotation
                                  ("password_spray", "spray-residential"),   # one IP per user
                                  ("oauth_consent", "approle-payrollexport"),  # no consent event at all
                                  ("impossible_travel", "replay-interleaved")})  # slow, not consecutive

    def test_every_rule_runs_on_baseline_ingestion(self):
        # The rules only need baseline tables, so switching the optional sources off changes
        # what triage can see, never which alerts fire.
        base = {r["detection"]: r for r in run(K, BASELINE)}
        for det, r in self.rows.items():
            self.assertIsNotNone(base[det]["tuned"], det)
            self.assertEqual(base[det]["tuned"]["alerts"], r["tuned"]["alerts"], det)


@unittest.skipUnless(K.ping(), "Kusto emulator not running")
class IngestionProfiles(unittest.TestCase):
    """Same alerts, two levels of visibility: optional sources off lowers confidence, never risk
    silently, and never turns an attack into 'likely benign'."""

    @classmethod
    def setUpClass(cls):
        from itk.detections import DETECTIONS
        from itk.graph_mock import MockGraph
        from itk.triage import org_config, triage
        cfg = org_config()
        cls.out = {}
        for det, d in DETECTIONS.items():
            for db in (FULL, BASELINE):
                g = MockGraph(cfg["workspace"]) if d["uses_graph"] else None
                cls.out[(det, db)] = triage(K, cfg, det, g, "8d", db)

    @staticmethod
    def key(t):
        a = t.alert
        return t.title, a.get("UserPrincipalName") or a.get("SourceKey"), str(a.get("TimeGenerated") or a.get("FirstSeen"))

    def test_baseline_never_raises_confidence(self):
        for (det, db), res in self.out.items():
            if db != BASELINE:
                continue
            full = {self.key(t): t for t in self.out[(det, FULL)]}
            self.assertEqual(set(full), {self.key(t) for t in res}, det)   # same alerts on both profiles
            for base in res:
                self.assertLessEqual(base.score["confidence"], full[self.key(base)].score["confidence"], base.title)

    def test_optional_sources_show_as_blind_spots(self):
        oauth = self.out[("oauth_consent", BASELINE)]
        missing = {m for t in oauth for u in t.score["unavailable"] for m in u["missing"]}
        self.assertIn("AADServicePrincipalSignInLogs", missing)
        skipped = {s["enrichment"] for t in oauth for s in t.skipped}
        self.assertTrue({"graph_activity", "sp_signins"} <= skipped)

    def test_mailbox_audit_keeps_the_harvest_visible_without_graph_logs(self):
        payroll = next(t for t in self.out[("oauth_consent", BASELINE)] if "Payroll" in t.title)
        self.assertIn("mail_harvest", [s["signal"] for s in payroll.score["fired"]])
        self.assertEqual(payroll.score["verdict"], "contain_recommended")

    def test_attacks_stay_out_of_likely_benign_on_baseline(self):
        for (det, db), res in self.out.items():
            for t in res:
                self.assertNotEqual(t.score["verdict"], "likely_benign", (det, db, t.title))


@unittest.skipUnless(K.ping(), "Kusto emulator not running")
class SentinelRoundTrip(unittest.TestCase):
    """The playbook only sees custom details. Prove that's enough: wrap real alert rows the way
    Sentinel does, push them through the Function handlers, and get the CLI's verdict back."""

    def test_custom_details_carry_everything_triage_needs(self):
        import yaml

        from functions.handlers import handle_plan, handle_score
        from itk import ROOT
        from itk.api import plan, score_alert
        from itk.detections import DETECTIONS
        from itk.runner import Rule, capabilities, run_rule

        checked = 0
        for det, d in DETECTIONS.items():
            mapping = yaml.safe_load((ROOT / d["rule"]).read_text())["customDetails"]
            for db in (FULL, BASELINE):
                caps = capabilities(K, db)
                tables = sorted(caps - {"IdentityProtection"})
                risk = "IdentityProtection" in caps

                def run_q(queries):
                    out = {}
                    for q in queries:
                        rows = K.query(db, q["kql"])
                        out[q["name"]] = rows if q.get("returns") == "rows" else (rows[0] if rows else {})
                    return out

                for row in run_rule(K, db, Rule.load(d["rule"]), caps, "8d") or []:
                    # Path 1: the CLI, with the full rule row.
                    p1 = plan(det, row, tables)
                    direct = score_alert(det, row, run_q(p1["queries"]), tables, risk, skipped=p1["skipped"])
                    # Path 2: the playbook, with only Sentinel-stringified custom details.
                    wrapped = {k: [json.dumps(row[c]) if isinstance(row[c], (list, dict)) else str(row[c])]
                               for k, c in mapping.items()}
                    p2 = handle_plan({"detection": det, "customDetails": wrapped, "probeTables": tables})
                    via = handle_score({"detection": det, "alert": p2["alert"], "kqlResults": run_q(p2["queries"]),
                                        "probeTables": tables, "riskPopulated": risk, "skipped": p2["skipped"]})
                    self.assertEqual((via["score"]["risk"], via["score"]["verdict"]),
                                     (direct["score"]["risk"], direct["score"]["verdict"]), (det, db, row))
                    checked += 1
        self.assertEqual(checked, 24)   # oauth 5, spray 3, travel 4; on both ingestion profiles


@unittest.skipUnless(K.ping(), "Kusto emulator not running")
class PackedQueries(unittest.TestCase):
    """The Logic App runs kqlPacked (one JSON column). It must return the same data as kql."""

    def test_packed_equals_plain(self):
        import re

        from itk.api import plan
        from itk.detections import DETECTIONS
        from itk.runner import Rule, capabilities, run_rule

        def norm(row):  # pack_all() writes 7 fractional digits; compare timestamps by value
            return {k: re.sub(r"(\.\d+)?Z$", "Z", v) if isinstance(v, str) else v for k, v in row.items()}

        caps = capabilities(K, FULL)
        for det, d in DETECTIONS.items():
            row = run_rule(K, FULL, Rule.load(d["rule"]), caps, "8d")[0]
            for q in plan(det, row, caps)["queries"]:
                a, b = K.query(FULL, q["kql"]), K.query(FULL, q["kqlPacked"])
                self.assertEqual(len(b), 1, (det, q["name"]))           # always exactly one packed row
                if q["returns"] == "rows":                               # table: same rows, any order
                    key = lambda r: json.dumps(norm(r), sort_keys=True, default=str)
                    self.assertEqual(sorted(map(key, a)), sorted(map(key, b[0]["Row"])), (det, q["name"]))
                else:
                    self.assertEqual(norm(a[0]) if a else {}, norm(b[0]["Row"]) if b else {}, (det, q["name"]))


if __name__ == "__main__":
    unittest.main()
