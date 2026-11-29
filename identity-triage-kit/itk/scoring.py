"""Risk + confidence scoring. The same code runs locally and, in Sentinel, behind an Azure
Function that the Logic App calls with the gathered facts.

Facts shape (what the playbook or local runner collects):
    {"alert": {...rule output row...},
     "graph": {"sp": {...servicePrincipal...}} | None,
     "kql":   {"<enrichment name>": {...single summary row...}},
     "now":   ISO-8601 string}
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from urllib.parse import urlparse

import yaml

from . import ROOT


def parse_dt(value) -> datetime | None:
    """Kusto returns up to 7 fractional digits; Python wants at most 6."""
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    s = str(value).replace("Z", "+00:00")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@lru_cache
def load_model(name: str) -> dict:
    return yaml.safe_load((ROOT / "scoring" / f"{name}.yaml").read_text())


@dataclass
class ScoreResult:
    model: str
    risk: int
    confidence: float
    verdict: str
    auto_contain_eligible: bool
    fired: list[dict] = field(default_factory=list)       # signals that contributed
    not_fired: list[str] = field(default_factory=list)    # evaluated, didn't fire
    unavailable: list[dict] = field(default_factory=list)  # couldn't evaluate, and why

    def to_dict(self) -> dict:
        return asdict(self)


# --- OAuth consent signals ----------------------------------------------------------------
# Each takes (facts, model) and returns True/False. Only called if its `requires` are met.

def _sp(f):
    return (f.get("graph") or {}).get("sp") or {}


def _verified(f):
    return bool(_sp(f).get("verifiedPublisher", {}).get("verifiedPublisherId"))


def _cross(f):
    return f["kql"].get("cross_tenant_prevalence") or {}


def _reply_url_suspicious(url: str, domains: list[str]) -> bool:
    u = urlparse(url)
    host = (u.hostname or "").lower()
    if u.scheme == "http" and host not in ("localhost", "127.0.0.1"):
        return True
    if re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", host):
        return True  # IP literal
    return any(host == d or host.endswith("." + d) for d in domains)


OAUTH_SIGNALS = {
    "unverified_publisher": lambda f, m: not _verified(f),
    "verified_publisher": lambda f, m: _verified(f),
    "high_risk_scopes": lambda f, m: len(f["alert"].get("HighRiskScopesGranted") or []) > 0,
    "mail_send_scope": lambda f, m: "Mail.Send" in (f["alert"].get("Scopes") or []),
    "offline_access_with_risk": lambda f, m: ("offline_access" in (f["alert"].get("Scopes") or [])
                                              and len(f["alert"].get("HighRiskScopesGranted") or []) > 0),
    "admin_consent": lambda f, m: bool(f["alert"].get("IsAdminConsent")),
    "suspicious_reply_url": lambda f, m: any(_reply_url_suspicious(u, m["suspicious_reply_domains"])
                                             for u in _sp(f).get("replyUrls", [])),
    "new_to_mssp": lambda f, m: (parse_dt(_cross(f).get("MsspFirstSeen")) is not None and
                                 (parse_dt(f["now"]) - parse_dt(_cross(f)["MsspFirstSeen"])).days
                                 < m["thresholds"]["new_to_mssp_days"]),
    "unverified_multi_tenant": lambda f, m: (not _verified(f) and
                                             (_cross(f).get("MsspTenantsWithApp") or 0) >= m["thresholds"]["multi_tenant_min"]),
    "widely_used_verified": lambda f, m: _verified(f) and (
        (_cross(f).get("MsspTenantsWithApp") or 0) >= m["thresholds"]["widely_used_tenants"]
        or (f["kql"].get("tenant_prevalence", {}).get("TenantConsentingUsers") or 0) >= m["thresholds"]["widely_used_users"]),
    "sp_signed_in": lambda f, m: (f["kql"].get("sp_signins", {}).get("SpSignIns") or 0) > 0,
    "graph_mail_harvest": lambda f, m: (f["kql"].get("graph_activity", {}).get("MailReads") or 0)
                                       >= m["thresholds"]["mail_harvest_reads"],
    "graph_bulk_send": lambda f, m: (f["kql"].get("graph_activity", {}).get("MailSends") or 0)
                                    >= m["thresholds"]["bulk_send_calls"],
    "consenting_user_risky": lambda f, m: ((f["kql"].get("user_signin_context", {}).get("RiskySignIns") or 0) > 0
                                           or (f["kql"].get("user_signin_context", {}).get("HostingAsnSignIns") or 0) > 0),
}

# --- Password spray -----------------------------------------------------------------------

def _rows(f, name) -> list[dict]:
    """A table-shaped enrichment result; anything malformed reads as 'no rows', never a crash."""
    v = f["kql"].get(name)
    return [r for r in v if isinstance(r, dict)] if isinstance(v, list) else []


def _a(f, key, default=None):
    return f["alert"].get(key, default)


SPRAY_SIGNALS = {
    "spray_pattern": lambda f, m: True,  # the tuned rule only returns spray-shaped sources
    "many_targets": lambda f, m: (_a(f, "DistinctUsersFailed", 0) or 0) >= m["thresholds"]["many_targets"],
    "hosting_source": lambda f, m: _a(f, "NetworkType") == "hosting",
    "distributed_sources": lambda f, m: (_a(f, "DistinctIps", 0) or 0) >= m["thresholds"]["distributed_ips"],
    "password_accepted": lambda f, m: len(_a(f, "PasswordAcceptedUsers") or []) > 0,
    "legacy_auth_success": lambda f, m: (_a(f, "LegacyAuthSuccesses", 0) or 0) > 0,
    "candidate_mfa_registered": lambda f, m: (f["kql"].get("candidate_persistence", {}).get("MfaRegistrations") or 0) > 0,
    "targeted_account_follow_on": lambda f, m: any((r.get("SuspiciousSignInsAfter") or 0) > 0 or (r.get("MfaRegisteredAfter") or 0) > 0
                                                   for r in _rows(f, "per_account_triage")),
}

# --- Impossible travel --------------------------------------------------------------------

TRAVEL_SIGNALS = {
    # The rule also returns slower pairs when the session was replayed, so check the speed here.
    "impossible_speed": lambda f, m: (_a(f, "Kmh") or 0) > m["thresholds"]["impossible_kmh"],
    "session_replay": lambda f, m: bool(_a(f, "SessionReplay")),
    "hosting_asn": lambda f, m: _a(f, "NetworkType") == "hosting",
    "unmanaged_device": lambda f, m: bool(_a(f, "UnmanagedDevice")),
    "legacy_auth": lambda f, m: bool(_a(f, "LegacyAuth")),
    "new_country": lambda f, m: (f["kql"].get("user_history", {}).get("PriorSignIns") or 0) > 0
                                and not f["kql"]["user_history"].get("CountrySeenBefore"),
    "mfa_registered_after": lambda f, m: (f["kql"].get("post_login_persistence", {}).get("MfaRegistrations") or 0) > 0,
    "risky_signin": lambda f, m: _a(f, "RiskLevelDuringSignIn") in ("medium", "high"),
}

REGISTRY = {"oauth_consent": OAUTH_SIGNALS, "password_spray": SPRAY_SIGNALS, "impossible_travel": TRAVEL_SIGNALS}


def recommendations(model_name: str, result: "ScoreResult", alert: dict) -> list[str]:
    """Turn fired signals into concrete response steps for the card (recommend-only models)."""
    model = load_model(model_name)
    templates = model.get("recommendations", {})
    fmt = {k: (", ".join(map(str, v)) if isinstance(v, list) else v) for k, v in alert.items()}
    chosen = [model.get("recommendations_by_verdict", {}).get(result.verdict)]
    chosen += [templates.get(s["signal"]) for s in result.fired]
    out = []
    for t in filter(None, chosen):
        try:
            out.append(t.format(**fmt))
        except KeyError:
            out.append(t)
    return out


def score(model_name: str, facts: dict, available: set[str], allow_auto_contain: bool = False,
          failed_queries: set[str] = frozenset()) -> ScoreResult:
    """`available` = data sources we could actually query for this alert (tables + graph/mssp).
    `failed_queries` = enrichments that errored. A signal that reads one (`queries:` in the model)
    is unavailable, unless what DID come back already fires it."""
    model = load_model(model_name)
    fns = REGISTRY[model_name]
    risk = 0
    pos_total = pos_seen = 0
    res = ScoreResult(model_name, 0, 0.0, "", False)
    for sid, spec in model["signals"].items():
        w = spec["weight"]
        if w > 0:
            pos_total += w
        missing = [r for r in spec["requires"] if r not in available]
        if missing:
            res.unavailable.append({"signal": sid, "missing": missing, "why": spec["why"]})
            continue
        hit = fns[sid](facts, model)
        broken = [q for q in spec.get("queries", []) if q in failed_queries]
        if broken and not hit:
            res.unavailable.append({"signal": sid, "missing": [f"{q} (failed)" for q in broken], "why": spec["why"]})
            continue
        if w > 0:
            pos_seen += w
        if hit:
            risk += w
            res.fired.append({"signal": sid, "weight": w, "why": spec["why"]})
        else:
            res.not_fired.append(sid)
    res.risk = max(0, min(100, risk))
    res.confidence = round(pos_seen / pos_total, 2) if pos_total else 0.0
    for v in model["verdicts"]:
        if res.risk >= v["min_risk"] and res.confidence >= v.get("min_confidence", 0):
            res.verdict = v["name"]
            break
    ac = model.get("auto_contain", {})
    res.auto_contain_eligible = bool(allow_auto_contain and res.risk >= ac.get("min_risk", 101)
                                     and res.confidence >= ac.get("min_confidence", 1.1))
    return res
