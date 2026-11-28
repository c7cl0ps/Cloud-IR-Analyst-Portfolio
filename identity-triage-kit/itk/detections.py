"""Per-detection wiring: one place that says, for each detection, which rule and scoring model
it uses, how an alert row becomes enrichment parameters, and how its card looks.

Both the local CLI (itk.triage) and the Azure Function (functions/function_app.py) read this,
so the cloud and the laptop can't drift apart.
"""
from __future__ import annotations

from .cards import oauth_card, recommend_card
from .scoring import parse_dt

DETECTIONS: dict[str, dict] = {
    "oauth_consent": dict(
        rule="detections/oauth_consent/tuned.yaml",
        model="oauth_consent",
        uses_graph=True,
        can_contain=True,
        params=lambda a: {"p_AppId": a["AppId"], "p_Upn": a["UserPrincipalName"],
                          "p_ConsentTime": parse_dt(a["TimeGenerated"])},
        title=lambda a: f"OAuth consent: {a.get('AppDisplayName')}",
    ),
    "password_spray": dict(
        rule="detections/password_spray/tuned.yaml",
        model="password_spray",
        uses_graph=False,
        can_contain=False,
        params=lambda a: {"p_Candidates": a.get("PasswordAcceptedUsers") or [],
                          "p_FirstSeen": parse_dt(a["FirstSeen"])},
        title=lambda a: f"Password spray from {a['SourceKey']}: {a['DistinctUsersFailed']} users",
        facts=lambda a: [("Source", f"{a['SourceKey']} ({a.get('NetworkType') or 'unknown'}, {a['DistinctIps']} IPs)"),
                         ("Password accepted", ", ".join(a.get("PasswordAcceptedUsers") or []) or "none"),
                         ("Legacy-auth successes", str(a.get("LegacyAuthSuccesses"))),
                         ("Clients", ", ".join(a.get("ClientApps") or []))],
    ),
    "impossible_travel": dict(
        rule="detections/impossible_travel/tuned.yaml",
        model="impossible_travel",
        uses_graph=False,
        can_contain=False,
        params=lambda a: {"p_Upn": a["UserPrincipalName"], "p_Time": parse_dt(a["TimeGenerated"]),
                          "p_Country": a.get("Country") or "", "p_Asn": a.get("AutonomousSystemNumber") or 0,
                          "p_Ip": a["IPAddress"]},
        title=lambda a: f"Impossible travel: {a['UserPrincipalName']} {a['PrevCountry']} -> {a['Country']}",
        facts=lambda a: [("Legs", f"{a['PrevIp']} -> {a['IPAddress']}"),
                         ("Distance / speed", f"{int(a['Km'])} km at {int(a['Kmh'])} km/h"),
                         ("Network", f"{a.get('NetworkType') or 'unknown'} (AS{a.get('AutonomousSystemNumber')})"),
                         ("Session replay", str(a.get("SessionReplay"))),
                         ("Client", str(a.get("ClientAppUsed")))],
    ),
}

CLI_NAMES = {"oauth": "oauth_consent", "spray": "password_spray", "travel": "impossible_travel"}


def build_card(detection: str, alert: dict, score: dict, skipped: list[dict], recs: list[str],
               tenant_display: str, incident: str, sp: dict | None = None) -> dict:
    d = DETECTIONS[detection]
    if detection == "oauth_consent":
        return oauth_card(tenant_display, alert, sp, score, skipped, incident)
    return recommend_card(d["title"](alert), tenant_display, d["facts"](alert), score, recs, incident)
