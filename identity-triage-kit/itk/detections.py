"""Per-detection wiring: one place that says, for each detection, which rule and scoring model
it uses, how an alert row becomes enrichment parameters, and how its card looks.

Both the local CLI (itk.triage) and the Azure Function (functions/function_app.py) read this,
so the cloud and the laptop can't drift apart.
"""
from __future__ import annotations

import html

from .cards import oauth_card, oauth_title, recommend_card
from .scoring import parse_dt


def _names(rows):
    return ", ".join(r["UserPrincipalName"] for r in rows)


def spray_table_recs(rows: list[dict]) -> list[str]:
    """Turn the per-account table into who-to-do-what steps, worst first."""
    signed_in = [r for r in rows if r.get("Outcome", "").startswith("Signed in")]
    follow_on = [r for r in rows if r.get("Priority") == 1 and r not in signed_in]
    pw_valid = [r for r in rows if r.get("Priority") == 2]
    locked = [r for r in rows if r.get("Priority") == 3]
    failed = [r for r in rows if r.get("Priority") == 4]
    recs = []
    if signed_in:
        recs.append("Signed in (compromised): reset password, revoke sessions, remove MFA methods added "
                    f"after the spray, check mailbox rules and recent sign-ins: {_names(signed_in)}")
    if follow_on:
        recs.append("Spray failed, but a suspicious sign-in or new MFA method followed, so treat as "
                    f"compromised another way and investigate first: {_names(follow_on)}")
    if pw_valid:
        recs.append("Password valid, MFA held: reset the password now and watch for MFA-fatigue prompts: "
                    f"{_names(pw_valid)}")
    if locked:
        recs.append(f"Locked out: tell the user why, and unlock once confirmed it is them: {_names(locked)}")
    if failed:
        recs.append(f"Failed only ({len(failed)} accounts): no per-account action; blocking the source covers "
                    "them (full list in the incident comment)")
    return recs


TABLE_COLUMNS = {  # column -> header, for the incident-comment table
    "per_account_triage": [("Priority", "P"), ("UserPrincipalName", "Account"), ("Outcome", "Outcome"),
                           ("Attempts", "Attempts"), ("ResultCodes", "Result codes"), ("ClientApps", "Clients"),
                           ("SuspiciousSignInsDetail", "Suspicious sign-ins after"),
                           ("MfaRegisteredAfter", "MFA added after")],
}


def table_html(name: str, rows: list[dict], cap: int = 200) -> str:
    """HTML table for a Sentinel incident comment (comments render HTML)."""
    cols = TABLE_COLUMNS.get(name)
    if not cols or not rows:
        return ""

    def cell(v):
        if isinstance(v, list):
            v = ", ".join(map(str, v)) or "-"
        return html.escape(str(v))

    ordered = sorted(rows, key=lambda r: (r.get("Priority", 9), r.get("UserPrincipalName", "")))
    head = "".join(f"<th>{h}</th>" for _, h in cols)
    body = "".join("<tr>" + "".join(f"<td>{cell(r.get(c, ''))}</td>" for c, _ in cols) + "</tr>"
                   for r in ordered[:cap])
    more = f"<p>{len(rows) - cap} more rows not shown.</p>" if len(rows) > cap else ""
    return f"<p><b>Per-account triage ({len(rows)} accounts)</b></p><table><tr>{head}</tr>{body}</table>{more}"


DETECTIONS: dict[str, dict] = {
    "oauth_consent": dict(
        rule="detections/oauth_consent/tuned.yaml",
        model="oauth_consent",
        uses_graph=True,
        can_contain=True,
        params=lambda a: {"p_AppId": a["AppId"], "p_Upn": a["UserPrincipalName"],
                          "p_ConsentTime": parse_dt(a["TimeGenerated"])},
        title=oauth_title,
    ),
    "password_spray": dict(
        rule="detections/password_spray/tuned.yaml",
        model="password_spray",
        uses_graph=False,
        can_contain=False,
        params=lambda a: {"p_Candidates": a.get("PasswordAcceptedUsers") or [],
                          "p_SourceIps": a.get("SourceIps") or [a["IPAddress"]],
                          "p_FirstSeen": parse_dt(a["FirstSeen"]),
                          "p_LastSeen": parse_dt(a.get("LastSeen") or a["FirstSeen"])},
        # Human-triage table: one row per targeted account (enrichment returns rows).
        table="per_account_triage",
        table_recs=spray_table_recs,
        title=lambda a: f"Password spray from {a['SourceKey']}: {a['DistinctUsersFailed']} users",
        facts=lambda a: [("Source", f"{a['SourceKey']}: {a.get('SourceKind') or 'source'} "
                                    f"({a.get('NetworkType') or 'unknown'}, {a['DistinctIps']} IPs)"),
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
               org_display: str, incident: str, sp: dict | None = None,
               table: list[dict] | None = None) -> dict:
    d = DETECTIONS[detection]
    if detection == "oauth_consent":
        return oauth_card(org_display, alert, sp, score, skipped, incident)
    return recommend_card(d["title"](alert), org_display, d["facts"](alert), score, recs, incident, table, skipped)
