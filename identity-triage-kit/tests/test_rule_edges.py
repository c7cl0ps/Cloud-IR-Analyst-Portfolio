"""Edge cases for the tuned rules: the real rule KQL, run on the emulator over a few inline rows
(a `let SigninLogs = datatable(...)` shadows the table). Skipped unless the emulator is loaded."""
import json
import unittest
from datetime import datetime, timedelta, timezone

from itk.kusto import Kusto
from itk.runner import Rule
from itk.scoring import score

K = Kusto()

COLUMNS = ("TimeGenerated:datetime, UserPrincipalName:string, IPAddress:string, ResultType:string, "
           "AutonomousSystemNumber:int, LocationDetails:dynamic, DeviceDetail:dynamic, SessionId:string, "
           "ClientAppUsed:string, UserAgent:string, RiskLevelDuringSignIn:string, NetworkLocationDetails:dynamic")
AUCKLAND = (-36.85, 174.76, "NZ")
SINGAPORE = (1.35, 103.82, "SG")


def row(hours_ago, upn="u@x", ip="203.0.113.1", result="0", place=AUCKLAND, device=None, session="s",
        named=False):
    t = (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lat, lon, country = place
    loc = {"countryOrRegion": country, "geoCoordinates": {"latitude": lat, "longitude": lon}}
    dev = {"deviceId": device, "isCompliant": True} if device else {}
    net = [{"networkType": "namedNetwork"}] if named else []
    cells = [f"datetime({t})", json.dumps(upn), json.dumps(ip), json.dumps(result), "int(64999)",
             f"dynamic({json.dumps(loc)})", f"dynamic({json.dumps(dev)})", json.dumps(session),
             '"Browser"', '"ua"', '"none"', f"dynamic({json.dumps(net)})"]
    return ", ".join(cells)


def run(detection, rows):
    query = Rule.load(f"detections/{detection}/tuned.yaml").query
    return K.query("tenant_a", f"let SigninLogs = datatable({COLUMNS})[{', '.join(rows)}];\n{query}")


@unittest.skipUnless(K.ping(), "Kusto emulator not running")
class ImpossibleTravel(unittest.TestCase):
    def test_slow_session_replay_still_alerts(self):
        # ~8,400 km in 20 h is a believable flight speed, but one SessionId can't be in both places.
        out = run("impossible_travel", [row(21, session="same"), row(1, place=SINGAPORE, session="same")])
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0]["SessionReplay"])
        self.assertLess(out[0]["Kmh"], 900)

    def test_slow_travel_with_new_session_is_quiet(self):
        self.assertEqual(run("impossible_travel", [row(21, session="a"), row(1, place=SINGAPORE, session="b")]), [])

    def test_same_place_session_reuse_is_quiet(self):
        self.assertEqual(run("impossible_travel", [row(2, session="same"), row(1, session="same")]), [])

    def test_compliant_later_leg_is_dropped(self):
        for first_device in ("laptop", None):   # same device both legs, or return leg
            self.assertEqual(run("impossible_travel", [
                row(2, device=first_device, session="a"),
                row(1, place=SINGAPORE, device="laptop", session="b")]), [], first_device)


@unittest.skipUnless(K.ping(), "Kusto emulator not running")
class PasswordSpray(unittest.TestCase):
    def spray(self, successes):
        rows = [row(3, upn=f"u{i}@x", result="50126", named=True) for i in range(12)]
        rows += [row(2, upn=f"ok{i}@x", named=True) for i in range(successes)]
        return run("password_spray", rows)

    def test_trusted_network_alert_keeps_the_accepted_accounts(self):
        out = self.spray(1)   # success ratio 0.08: a spray from inside the named location
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["PasswordAcceptedUsers"], ["ok0@x"])

    def test_healthy_trusted_egress_is_still_excluded(self):
        self.assertEqual(self.spray(30), [])

    def test_trusted_user_on_compliant_device_is_not_an_accepted_account(self):
        # Internal spray behind the office egress: a colleague signing in normally on a managed
        # laptop is the user; the unmanaged success is the attacker.
        rows = [row(3, upn=f"u{i}@x", result="50126", named=True) for i in range(12)]
        rows += [row(2, upn="colleague@x", named=True, device="laptop"), row(2, upn="victim@x", named=True)]
        out = run("password_spray", rows)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["PasswordAcceptedUsers"], ["victim@x"])

    def test_external_source_ignores_device_compliance(self):
        # Off the trusted network, any accepted password counts, managed device or not.
        rows = [row(3, upn=f"u{i}@x", result="50126") for i in range(12)]
        rows += [row(2, upn="victim@x", device="laptop")]
        self.assertEqual(run("password_spray", rows)[0]["PasswordAcceptedUsers"], ["victim@x"])


@unittest.skipUnless(K.ping(), "Kusto emulator not running")
class PerAccountTriageTrustedNetwork(unittest.TestCase):
    """The per-account table must not list everyone who signed in normally through the same egress."""

    def test_internal_spray_table_lists_targets_not_bystanders(self):
        from itk.runner import load_enrichments
        rows = [row(3, upn=f"u{i}@x", result="50126", named=True) for i in range(12)]
        rows += [row(2, upn="colleague@x", named=True, device="laptop"),   # bystander on a managed laptop
                 row(2, upn="victim@x", named=True)]                        # attacker got in, unmanaged
        e = next(x for x in load_enrichments("password_spray") if x.name == "per_account_triage")
        now = datetime.now(timezone.utc)
        q = e.render({"p_SourceIps": ["203.0.113.1"], "p_FirstSeen": now - timedelta(hours=4), "p_LastSeen": now})
        shadow = (f"let SigninLogs = datatable({COLUMNS})[{', '.join(rows)}];\n"
                  "let AuditLogs = datatable(TimeGenerated:datetime, OperationName:string, InitiatedBy:dynamic)[];\n")
        out = {r["UserPrincipalName"]: r for r in K.query("tenant_a", shadow + q)}
        self.assertNotIn("colleague@x", out)
        self.assertEqual((out["victim@x"]["Priority"], out["victim@x"]["Outcome"]), (1, "Signed in (compromised)"))
        self.assertEqual(sum(1 for r in out.values() if r["Outcome"] == "Failed only"), 12)


class SlowReplayScoring(unittest.TestCase):
    def test_slow_replay_is_reviewed_and_not_called_impossible_speed(self):
        a = {"SessionReplay": True, "NetworkType": "isp", "Kmh": 420}
        r = score("impossible_travel", {"alert": a, "kql": {}}, {"SigninLogs", "AuditLogs"})
        self.assertNotIn("impossible_speed", [s["signal"] for s in r.fired])
        self.assertIn(r.verdict, ("review", "contain_recommended"))


if __name__ == "__main__":
    unittest.main()
