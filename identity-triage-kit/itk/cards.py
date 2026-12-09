"""Teams Adaptive Card (schema 1.4) for analyst approval.

In Sentinel the Logic App posts this via "Post adaptive card and wait for a response", and the
button's `data.decision` comes back as the response. Preview any generated card by pasting it
into the Adaptive Cards Designer.
"""
from __future__ import annotations

VERDICT_LABEL = {
    "contain_recommended": "🔴 Contain recommended",
    "review": "🟠 Review",
    "likely_benign": "🟢 Likely benign",
    "review_low_visibility": "⚪ Review: low visibility",
}


GRANT_LABEL = {"delegated": "Delegated (acts as the user)",
               "application": "Application permission (no user needed)"}


def oauth_title(alert: dict) -> str:
    kind = "application permission" if alert.get("GrantType") == "application" else "consent"
    return f"OAuth {kind}: {alert.get('AppDisplayName')}"


def blind_spots(score: dict, skipped: list[dict] | None = None) -> list[str]:
    """Everything we couldn't check: missing sources, failed lookups/queries, untriaged alerts."""
    spots = {m for u in score["unavailable"] for m in u["missing"]}
    spots |= {f"{s['enrichment']} ({'not triaged' if s['error'] == 'not triaged' else 'failed'})"
              for s in skipped or [] if "error" in s}
    return sorted(spots) or ["none"]


def oauth_card(org_display: str, alert: dict, sp: dict | None, score: dict, skipped: list[dict],
               incident_ref: str) -> dict:
    publisher = (sp or {}).get("verifiedPublisher", {}).get("displayName") or "Unverified"
    reasons = [{"type": "TextBlock", "wrap": True, "spacing": "None",
                "text": f"+{s['weight']}  {s['why']}" if s["weight"] > 0 else f"{s['weight']}  {s['why']}"}
               for s in score["fired"]] or [{"type": "TextBlock", "text": "No risk signals fired.", "wrap": True}]
    blind = blind_spots(score, skipped)
    return {
        "type": "AdaptiveCard", "version": "1.4",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "body": [
            {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True,
             "text": oauth_title(alert)},
            {"type": "TextBlock", "wrap": True, "spacing": "None", "isSubtle": True,
             "text": f"{org_display} · {incident_ref}"},
            {"type": "ColumnSet", "columns": [
                {"type": "Column", "items": [{"type": "TextBlock", "text": "Risk", "isSubtle": True},
                                             {"type": "TextBlock", "size": "ExtraLarge", "text": str(score["risk"])}]},
                {"type": "Column", "items": [{"type": "TextBlock", "text": "Confidence", "isSubtle": True},
                                             {"type": "TextBlock", "size": "ExtraLarge",
                                              "text": f"{int(score['confidence'] * 100)}%"}]},
                {"type": "Column", "width": "stretch", "items": [
                    {"type": "TextBlock", "text": "Verdict", "isSubtle": True},
                    {"type": "TextBlock", "weight": "Bolder", "wrap": True,
                     "text": VERDICT_LABEL.get(score["verdict"], score["verdict"])}]}]},
            {"type": "FactSet", "facts": [
                {"title": "Granted by", "value": str(alert.get("UserPrincipalName"))},
                {"title": "Grant", "value": GRANT_LABEL.get(alert.get("GrantType"), str(alert.get("GrantType")))},
                {"title": "Publisher", "value": publisher},
                {"title": "High-risk scopes", "value": ", ".join(alert.get("HighRiskScopesGranted") or []) or "none"},
                {"title": "Admin consent", "value": str(bool(alert.get("IsAdminConsent")))},
                *([{"title": "Beyond approval", "value": ", ".join(alert.get("UnapprovedScopes") or [])}]
                  if alert.get("ApprovedApp") else []),
                {"title": "Reply URL", "value": ", ".join((sp or {}).get("replyUrls", [])) or "unknown"},
                {"title": "Couldn't see", "value": ", ".join(blind)},
            ]},
            {"type": "TextBlock", "text": "Why", "weight": "Bolder", "spacing": "Medium"},
            *reasons,
        ],
        "actions": [
            {"type": "Action.Submit", "title": "Contain", "style": "destructive",
             "data": {"decision": "contain", "incident": incident_ref}},
            {"type": "Action.Submit", "title": "Benign: close",
             "data": {"decision": "benign", "incident": incident_ref}},
            {"type": "Action.Submit", "title": "Escalate to IR",
             "data": {"decision": "escalate", "incident": incident_ref}},
        ],
    }


def accounts_section(rows: list[dict], show: int = 10) -> list[dict]:
    """Worst-first slice of a per-account table as Adaptive Card rows. The full table goes in the
    incident comment; the card shows only what needs a human."""
    rows = sorted(rows, key=lambda r: (r.get("Priority", 9), r.get("UserPrincipalName", "")))
    needs = [r for r in rows if r.get("Priority", 9) < 4]
    out = [{"type": "TextBlock", "weight": "Bolder", "spacing": "Medium", "wrap": True,
            "text": f"Affected accounts: {len(needs)} need action, {len(rows) - len(needs)} failed only"}]
    for r in needs[:show]:
        after = ", ".join(r.get("SuspiciousSignInsDetail") or [])
        if r.get("MfaRegisteredAfter"):
            after = (after + "; " if after else "") + "new MFA method"
        out.append({"type": "ColumnSet", "spacing": "Small", "columns": [
            {"type": "Column", "width": "stretch", "items": [
                {"type": "TextBlock", "text": r["UserPrincipalName"], "wrap": True, "weight": "Bolder"}]},
            {"type": "Column", "width": "stretch", "items": [
                {"type": "TextBlock", "text": r.get("Outcome", ""), "wrap": True}]},
            {"type": "Column", "width": "stretch", "items": [
                {"type": "TextBlock", "text": after or "-", "wrap": True, "isSubtle": True}]}]})
    if len(needs) > show:
        out.append({"type": "TextBlock", "isSubtle": True, "wrap": True,
                    "text": f"+{len(needs) - show} more needing action (see incident comment)"})
    return out


def recommend_card(title: str, org_display: str, facts: list[tuple[str, str]], score: dict,
                   recs: list[str], incident_ref: str, table: list[dict] | None = None,
                   skipped: list[dict] | None = None) -> dict:
    """Card for recommend-only detections (spray, travel): the analyst runs the response steps,
    or approves them for an L2/IR playbook. Same layout as the OAuth card, so analysts learn one shape."""
    blind = blind_spots(score, skipped)
    why = [{"type": "TextBlock", "wrap": True, "spacing": "None", "text": f"{s['weight']:+d}  {s['why']}"}
           for s in score["fired"]]
    steps = [{"type": "TextBlock", "wrap": True, "spacing": "None", "text": f"{i}. {r}"}
             for i, r in enumerate(recs, 1)] or [{"type": "TextBlock", "text": "No action suggested.", "wrap": True}]
    return {
        "type": "AdaptiveCard", "version": "1.4",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "body": [
            {"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": True, "text": title},
            {"type": "TextBlock", "wrap": True, "spacing": "None", "isSubtle": True,
             "text": f"{org_display} · {incident_ref}"},
            {"type": "FactSet", "facts": [
                {"title": "Risk", "value": str(score["risk"])},
                {"title": "Confidence", "value": f"{int(score['confidence'] * 100)}%"},
                {"title": "Verdict", "value": VERDICT_LABEL.get(score["verdict"], score["verdict"])},
                *({"title": k, "value": v} for k, v in facts),
                {"title": "Couldn't see", "value": ", ".join(blind)},
            ]},
            *(accounts_section(table) if table else []),
            {"type": "TextBlock", "text": "Why", "weight": "Bolder", "spacing": "Medium"}, *why,
            {"type": "TextBlock", "text": "Recommended response", "weight": "Bolder", "spacing": "Medium"}, *steps,
        ],
        "actions": [
            {"type": "Action.Submit", "title": "Approve response", "style": "positive",
             "data": {"decision": "approve", "incident": incident_ref}},
            {"type": "Action.Submit", "title": "Benign: close", "data": {"decision": "benign", "incident": incident_ref}},
            {"type": "Action.Submit", "title": "Escalate to IR", "data": {"decision": "escalate", "incident": incident_ref}},
        ],
    }
