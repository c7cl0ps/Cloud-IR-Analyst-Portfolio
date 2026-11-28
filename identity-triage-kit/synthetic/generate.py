"""Generate 7 days of Sentinel-schema identity logs for three fictional tenants.

Each scenario below is either an attack or a *realistic benign look-alike*. The benign ones are
what naive rules trip over in real SOCs. Every scenario gets a ground-truth label, so
`itk.metrics` can measure precision and recall for naive vs tuned rules.

Everything is fictional: IPs come from the RFC 5737 documentation ranges, ASNs from the
private-use range (64512-65534), and domains use the reserved .example TLD.

Usage:  python -m synthetic.generate            (from identity-triage-kit/)
Output: synthetic/output/<tenant>/<Table>.jsonl, graph_fixtures.json, ground_truth.json
"""
from __future__ import annotations

import json
import random
import shutil
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
OUT = HERE / "output"
NS = uuid.UUID("6f1c2a52-0000-4000-8000-000000000000")  # namespace for deterministic IDs

# --- the fictional world ------------------------------------------------------------------

PLACES = {  # code: (city, country, lat, lon)
    "AKL": ("Auckland", "NZ", -36.85, 174.76), "WLG": ("Wellington", "NZ", -41.29, 174.78),
    "SYD": ("Sydney", "AU", -33.87, 151.21), "MEL": ("Melbourne", "AU", -37.81, 144.96),
    "PER": ("Perth", "AU", -31.95, 115.86), "AMS": ("Amsterdam", "NL", 52.37, 4.90),
    "IAD": ("Ashburn", "US", 39.04, -77.49), "SIN": ("Singapore", "SG", 1.35, 103.82),
}

# ASN -> network type. Written out as the NetworkClassification watchlist. In production you'd
# fill this from a commercial or open ASN-classification feed.
ASN_TYPES = {64510: "isp", 64511: "isp", 64520: "isp", 64530: "mobile",
             64600: "hosting", 64601: "hosting", 64602: "hosting", 64603: "hosting", 64700: "corporate-vpn"}

VPN_IP, VPN_ASN = "192.0.2.50", 64700            # tenant A's VPN egresses in Sydney
MOBILE_PREFIX, MOBILE_ASN = "2001:db8:5::", 64530  # AU carrier, geolocates to Perth

GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"  # Microsoft Graph's real, public appId

APPS = {
    "meetingnotes": dict(name="MeetingNotes Pro", verified="MeetingNotes Ltd (fictional)",
                         scopes="openid profile offline_access User.Read Calendars.Read",
                         reply=["https://app.meetingnotes.example/auth"]),
    "expensesnap": dict(name="Expense Snap", verified="Expense Snap Pty (fictional)",
                        scopes="openid profile User.Read User.Read.All",
                        reply=["https://expensesnap.example/signin"]),
    "docviewer": dict(name="Doc Viewer Secure", verified=None,
                      scopes="openid profile offline_access User.Read Mail.Read Mail.Send Files.ReadWrite.All",
                      reply=["https://docview-secure-auth.trycloudflare.com/callback"]),
    "taskyboard": dict(name="Tasky Board", verified=None, scopes="User.Read",
                       reply=["https://tasky-board.example/cb"]),
    "mailmerge": dict(name="Mail Merge Helper", verified="MailMerge Software (fictional)",
                      scopes="openid profile offline_access User.Read Mail.ReadWrite Mail.Send",
                      reply=["https://mailmerge-helper.example/auth"]),
}
for k, a in APPS.items():
    a["appId"] = str(uuid.uuid5(NS, "app:" + k))
    a["ownerOrg"] = str(uuid.uuid5(NS, "owner:" + k))

FIRST_PARTY_APPS = [("Office 365 Exchange Online", "00000002-0000-0ff1-ce00-000000000000"),
                    ("Microsoft Teams", "1fec8e78-bce4-4aaf-ab1b-5451cc387264"),
                    ("OfficeHome", "4765445b-32c6-49b0-83e6-1d93765276ca")]
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"


def did(*parts) -> str:
    """Deterministic GUID, so re-running the generator gives stable IDs."""
    return str(uuid.uuid5(NS, ":".join(str(p) for p in parts)))


class World:
    def __init__(self, now: datetime, seed: int = 7):
        self.now = now
        self.rng = random.Random(seed)
        self.rows: dict[str, dict[str, list]] = defaultdict(lambda: defaultdict(list))
        self.graph: dict[str, dict] = defaultdict(lambda: {"servicePrincipals": {}, "oauth2PermissionGrants": []})
        self.truth: list[dict] = []
        self.sp_created: set[tuple[str, str]] = set()

    # -- helpers --------------------------------------------------------------------------
    def ts(self, minutes_ago: float) -> str:
        return (self.now - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def emit(self, t: dict, table: str, row: dict):
        if table in t["tables"]:            # not ingested in this tenant -> the event is lost
            row.setdefault("TenantId", t["tenant_id"])
            self.rows[t["key"]][table].append(row)

    def label(self, sid, detection, t, label, match, note):
        self.truth.append(dict(id=sid, detection=detection, tenant=t["key"], label=label,
                               match_any=match, note=note))

    @staticmethod
    def upn(t, n):
        return f"u{n:03d}@{t['domain']}"

    def uid(self, t, upn):
        return did(t["key"], "user", upn)

    # -- sign-ins -------------------------------------------------------------------------
    def signin(self, t, upn, minutes_ago, ip, asn, place, result="0", client="Browser",
               ua=BROWSER_UA, device=None, named=None, session=None, risk="none",
               app=None, interactive=True, auth_req="multiFactorAuthentication"):
        city, country, lat, lon = PLACES[place]
        app_name, app_id = app or self.rng.choice(FIRST_PARTY_APPS)
        desc = {"0": "", "50126": "Invalid username or password.",
                "50053": "Account is locked.", "50076": "Strong authentication required.",
                "50074": "Strong authentication is required."}.get(result, "")
        self.emit(t, "SigninLogs", dict(
            TimeGenerated=self.ts(minutes_ago), UserPrincipalName=upn, UserId=self.uid(t, upn),
            AppDisplayName=app_name, AppId=app_id, IPAddress=ip, AutonomousSystemNumber=asn,
            ResultType=result, ResultDescription=desc, ClientAppUsed=client, UserAgent=ua,
            LocationDetails={"city": city, "countryOrRegion": country,
                             "geoCoordinates": {"latitude": lat, "longitude": lon}},
            DeviceDetail=device or {}, NetworkLocationDetails=(
                [{"networkType": "namedNetwork", "networkNames": [named]}] if named else []),
            AuthenticationRequirement=auth_req,
            RiskLevelDuringSignIn=risk if t["risk_data"] else "hidden",
            RiskState=("atRisk" if risk not in ("none", "low") else "none") if t["risk_data"] else "hidden",
            SessionId=session or did(t["key"], "sess", upn, minutes_ago),
            CorrelationId=did(t["key"], "corr", upn, minutes_ago, ip), IsInteractive=interactive))

    def device(self, t, upn):
        return {"deviceId": did(t["key"], "dev", upn), "isCompliant": True, "isManaged": True,
                "trustType": "Azure AD joined", "operatingSystem": "Windows10", "browser": "Chrome 131"}

    def home_ip(self, t, n):
        lo, hi = t["home_ip_range"]
        return t["home_ip_prefix"] + str(lo + n % (hi - lo + 1))

    def baseline(self, t):
        """Normal week: office and home sign-ins, compliant device, the odd typo."""
        for n in range(1, t["users"] + 1):
            upn = self.upn(t, n)
            for day in range(7):
                for _ in range(self.rng.randint(2, 5)):
                    m = day * 1440 + self.rng.randint(0, 1439)
                    at_office = self.rng.random() < 0.6
                    ip = t["corp_ip"] if at_office else self.home_ip(t, n)
                    named = "Corp-Egress" if at_office else None
                    if self.rng.random() < 0.04:  # typo, then success
                        self.signin(t, upn, m + 1, ip, t["asn"], t["home"], "50126",
                                    device=self.device(t, upn), named=named)
                    self.signin(t, upn, m, ip, t["asn"], t["home"], device=self.device(t, upn), named=named)

    # -- OAuth consent --------------------------------------------------------------------
    def consent(self, t, upn, app_key, minutes_ago, admin=False):
        a = APPS[app_key]
        sp_id = did(t["key"], "sp", app_key)
        graph_sp = did(t["key"], "sp", "msgraph")
        corr = did(t["key"], "consent", app_key, upn, minutes_ago)
        initiated = {"user": {"userPrincipalName": upn, "id": self.uid(t, upn),
                              "ipAddress": self.home_ip(t, 1)}}
        if (t["key"], app_key) not in self.sp_created:
            # The SP is created in the customer tenant at first consent, so its createdDateTime
            # says nothing about how old the *app* is.
            self.sp_created.add((t["key"], app_key))
            self.graph[t["key"]]["servicePrincipals"][sp_id] = {
                "id": sp_id, "appId": a["appId"], "displayName": a["name"],
                "appOwnerOrganizationId": a["ownerOrg"], "accountEnabled": True,
                "createdDateTime": self.ts(minutes_ago + 0.1), "replyUrls": a["reply"],
                "verifiedPublisher": ({"displayName": a["verified"], "verifiedPublisherId": did("mpn", app_key)}
                                      if a["verified"] else {}),
                "publisherName": a["verified"] or "Unknown",
            }
            self.emit(t, "AuditLogs", dict(
                TimeGenerated=self.ts(minutes_ago + 0.1), OperationName="Add service principal",
                Category="ApplicationManagement", Result="success", CorrelationId=corr,
                InitiatedBy=initiated, AdditionalDetails=[{"key": "AppId", "value": a["appId"]}],
                TargetResources=[{"id": sp_id, "displayName": a["name"], "type": "ServicePrincipal",
                                  "modifiedProperties": []}]))
        grant_id = did(t["key"], "grant", app_key, "all" if admin else upn)
        self.graph[t["key"]]["oauth2PermissionGrants"].append({
            "id": grant_id, "clientId": sp_id, "resourceId": graph_sp,
            "consentType": "AllPrincipals" if admin else "Principal",
            "principalId": None if admin else self.uid(t, upn), "scope": a["scopes"]})
        perms = (f"[] => [[Id: {grant_id}, ClientId: {sp_id}, PrincipalId: {'' if admin else self.uid(t, upn)}, "
                 f"ResourceId: {graph_sp}, ConsentType: {'AllPrincipals' if admin else 'Principal'}, "
                 f"Scope: {a['scopes']}, CreatedDateTime: , LastModifiedDateTime ]]; ")
        self.emit(t, "AuditLogs", dict(
            TimeGenerated=self.ts(minutes_ago), OperationName="Consent to application",
            Category="ApplicationManagement", Result="success", CorrelationId=corr,
            InitiatedBy=initiated,
            AdditionalDetails=[{"key": "User-Agent", "value": BROWSER_UA}, {"key": "AppId", "value": a["appId"]}],
            TargetResources=[{"id": sp_id, "displayName": a["name"], "type": "ServicePrincipal",
                              "modifiedProperties": [
                                  {"displayName": "ConsentContext.IsAdminConsent", "newValue": f'"{admin}"'},
                                  {"displayName": "ConsentContext.OnBehalfOfAll", "newValue": f'"{admin}"'},
                                  {"displayName": "ConsentAction.Permissions", "newValue": f'"{perms}"'},
                                  {"displayName": "TargetId.ServicePrincipalNames",
                                   "newValue": f'"{a["appId"]};{a["reply"][0]}"'}]}]))
        return sp_id

    def app_activity(self, t, app_key, sp_id, upn, start_ago, ip, calls):
        """Service principal sign-ins plus Graph API calls made with the consented token."""
        a = APPS[app_key]
        for i in range(3):
            self.emit(t, "AADServicePrincipalSignInLogs", dict(
                TimeGenerated=self.ts(start_ago - 5 - i * 30), ServicePrincipalId=sp_id,
                ServicePrincipalName=a["name"], AppId=a["appId"], IPAddress=ip, Location="NL",
                ResultType="0", ResourceDisplayName="Microsoft Graph"))
        for uri, method, count in calls:
            for i in range(count):
                self.emit(t, "MicrosoftGraphActivityLogs", dict(
                    TimeGenerated=self.ts(start_ago - 6 - i * 0.5), AppId=a["appId"],
                    ServicePrincipalId=sp_id, UserId=self.uid(t, upn), RequestMethod=method,
                    RequestUri=f"https://graph.microsoft.com/v1.0{uri}", ResponseStatusCode=200,
                    IPAddress=ip))

    def oauth_scenarios(self, ta, tb):
        # Benign: popular verified app with low scopes, consented by many users in every tenant.
        for t, users in ((ta, [3, 7, 12, 18, 25, 31, 44, 52]), (tb, [2, 9, 14, 22, 30])):
            for n in users:
                self.consent(t, self.upn(t, n), "meetingnotes", self.rng.randint(600, 9000))
            self.label(f"oauth-meetingnotes-{t['key']}", "oauth_consent", t, "benign",
                       [{"AppId": APPS["meetingnotes"]["appId"]}], "Popular verified app, low scopes")
        # Benign: admin consent to an approved, verified app (it's on tenant B's ApprovedApps).
        self.consent(tb, f"admin@{tb['domain']}", "expensesnap", 4300, admin=True)
        self.label("oauth-expensesnap-b", "oauth_consent", tb, "benign",
                   [{"AppId": APPS["expensesnap"]["appId"]}], "Approved app, admin consent")
        # Benign but worth a human look: verified app asking for Mail.Send.
        sp = self.consent(ta, self.upn(ta, 41), "mailmerge", 1500)
        self.app_activity(ta, "mailmerge", sp, self.upn(ta, 41), 1500, "203.0.113.60",
                          [("/me/messages", "GET", 20), ("/me/sendMail", "POST", 4)])
        self.label("oauth-mailmerge-a", "oauth_consent", ta, "benign",
                   [{"AppId": APPS["mailmerge"]["appId"]}], "Verified app, high scopes, legitimate use")
        # Benign: unverified app with only User.Read.
        self.consent(tb, self.upn(tb, 10), "taskyboard", 2900)
        self.label("oauth-taskyboard-b", "oauth_consent", tb, "benign",
                   [{"AppId": APPS["taskyboard"]["appId"]}], "Unverified but trivial scope")
        # MALICIOUS: consent-phishing campaign across two customers within ~2 hours.
        sp = self.consent(ta, self.upn(ta, 33), "docviewer", 360)
        self.app_activity(ta, "docviewer", sp, self.upn(ta, 33), 360, "198.51.100.90",
                          [("/me/messages", "GET", 180), ("/me/sendMail", "POST", 12),
                           ("/me/drive/root/children", "GET", 20)])
        self.consent(tb, self.upn(tb, 19), "docviewer", 240)
        for t in (ta, tb):
            self.label(f"oauth-docviewer-{t['key']}", "oauth_consent", t, "malicious",
                       [{"AppId": APPS["docviewer"]["appId"]}], "Illicit consent grant campaign")

    # -- password spray -------------------------------------------------------------------
    def spray_scenarios(self, ta, tb):
        # MALICIOUS (A): classic spray from one hosting IP; one account answers "MFA required",
        # which means the password was right.
        for i, n in enumerate(range(1, 46)):
            result = "50076" if n == 17 else "50126"
            self.signin(ta, self.upn(ta, n), 300 - i * 0.6, "198.51.100.23", 64600, "AMS", result,
                        client="Mobile Apps and Desktop clients", ua="python-requests/2.31",
                        auth_req="singleFactorAuthentication")
        # Second pass on three accounts trips smart lockout (50053): targeted, not compromised,
        # but the user will be locked out and should hear from the SOC.
        for n in (40, 41, 42):
            self.signin(ta, self.upn(ta, n), 270 - n * 0.1, "198.51.100.23", 64600, "AMS", "50053",
                        client="Mobile Apps and Desktop clients", ua="python-requests/2.31",
                        auth_req="singleFactorAuthentication")
        self.label("spray-a", "password_spray", ta, "malicious",
                   [{"IPAddress": "198.51.100.23"}, {"AutonomousSystemNumber": 64600}],
                   "Single-IP spray; u017 password valid (50076); u040-u042 locked out")
        # MALICIOUS (B): low-and-slow over IMAP from 6 IPs in one hosting ASN, under any per-IP
        # threshold. One legacy-auth success means no MFA was ever asked.
        ips = [f"198.51.100.{130 + k}" for k in range(6)]
        for i, n in enumerate(range(1, 23)):
            result = "0" if n == 15 else "50126"   # u015 falls to legacy auth
            self.signin(tb, self.upn(tb, n), 600 - i * 11, ips[i % 6], 64601, "SIN", result,
                        client="IMAP4", ua="", auth_req="singleFactorAuthentication")
        # Follow-on: with the password, the attacker signs in to the browser from a *different*
        # provider (so it isn't part of the spray source) and registers their own MFA method.
        upn15 = self.upn(tb, 15)
        self.signin(tb, upn15, 420, "198.51.100.150", 64602, "SIN",
                    ua="Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0")
        self.emit(tb, "AuditLogs", dict(
            TimeGenerated=self.ts(415), OperationName="User registered security info",
            Category="UserManagement", Result="success", CorrelationId=did("spray-b-mfa", upn15),
            InitiatedBy={"user": {"userPrincipalName": upn15, "id": self.uid(tb, upn15), "ipAddress": "198.51.100.150"}},
            TargetResources=[{"id": self.uid(tb, upn15), "displayName": upn15, "type": "User", "modifiedProperties": []}],
            AdditionalDetails=[{"key": "Method", "value": "Authenticator App"}]))
        self.label("spray-b", "password_spray", tb, "malicious",
                   [{"AutonomousSystemNumber": 64601}, {"IPAddress": ips}],
                   "Distributed IMAP spray; u015 legacy-auth success, then browser sign-in + MFA registration")
        # BENIGN (A): Monday-morning office NAT, many users fat-finger then succeed.
        for n in range(1, 13):
            self.signin(ta, self.upn(ta, n), 1500 + n, ta["corp_ip"], ta["asn"], ta["home"], "50126",
                        device=self.device(ta, self.upn(ta, n)), named="Corp-Egress")
            self.signin(ta, self.upn(ta, n), 1499 + n, ta["corp_ip"], ta["asn"], ta["home"],
                        device=self.device(ta, self.upn(ta, n)), named="Corp-Egress")
        self.label("officenat-a", "password_spray", ta, "benign",
                   [{"IPAddress": ta["corp_ip"]}], "Office NAT typos")
        # BENIGN (B): scanner service account with a stale password, hammering one account.
        for i in range(40):
            self.signin(tb, f"svc-scanner@{tb['domain']}", 2000 - i * 3, tb["corp_ip"], tb["asn"],
                        tb["home"], "50126", client="Authenticated SMTP", ua="", named="Corp-Egress",
                        auth_req="singleFactorAuthentication")
        self.label("stalecred-b", "password_spray", tb, "benign",
                   [{"UserPrincipalName": f"svc-scanner@{tb['domain']}"}, {"IPAddress": tb["corp_ip"]}],
                   "Stale service-account password (hygiene ticket, not spray)")

    # -- impossible travel ----------------------------------------------------------------
    def travel_scenarios(self, ta, tb):
        # MALICIOUS (A): AiTM. Attacker replays the victim's session cookie from a hosting ASN,
        # then registers their own MFA method.
        upn = self.upn(ta, 8)
        sess = did("aitm", upn)
        self.signin(ta, upn, 180, self.home_ip(ta, 8), ta["asn"], ta["home"], device=self.device(ta, upn), session=sess)
        self.signin(ta, upn, 170, "198.51.100.77", 64603, "IAD", session=sess, risk="medium",
                    ua="Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0")
        self.emit(ta, "AuditLogs", dict(
            TimeGenerated=self.ts(160), OperationName="User registered security info",
            Category="UserManagement", Result="success", CorrelationId=did("aitm-mfa", upn),
            InitiatedBy={"user": {"userPrincipalName": upn, "id": self.uid(ta, upn), "ipAddress": "198.51.100.77"}},
            TargetResources=[{"id": self.uid(ta, upn), "displayName": upn, "type": "User", "modifiedProperties": []}],
            AdditionalDetails=[{"key": "Method", "value": "Authenticator App"}]))
        self.label("aitm-a", "impossible_travel", ta, "malicious", [{"UserPrincipalName": upn}],
                   "AiTM session replay from hosting ASN + MFA registration")
        # BENIGN (A): user on corporate VPN that egresses in Sydney.
        upn = self.upn(ta, 21)
        self.signin(ta, upn, 400, self.home_ip(ta, 21), ta["asn"], ta["home"], device=self.device(ta, upn))
        self.signin(ta, upn, 380, VPN_IP, VPN_ASN, "SYD", device=self.device(ta, upn), named="Corp-VPN")
        self.label("vpn-a", "impossible_travel", ta, "benign", [{"UserPrincipalName": upn}], "VPN egress")
        # BENIGN (A): real trip AKL->SYD (~2,160 km in 4 h = 540 km/h; naive 500 km/h threshold trips).
        upn = self.upn(ta, 30)
        self.signin(ta, upn, 1800, self.home_ip(ta, 30), ta["asn"], ta["home"], device=self.device(ta, upn))
        # The traveller really is in Sydney now: drop their baseline Auckland sign-ins after
        # departure, otherwise the data would show them teleporting home and back.
        cutoff = self.ts(1800)
        self.rows[ta["key"]]["SigninLogs"] = [r for r in self.rows[ta["key"]]["SigninLogs"]
                                              if not (r["UserPrincipalName"] == upn and r["TimeGenerated"] > cutoff
                                                      and r["AutonomousSystemNumber"] == ta["asn"])]  # home/office only
        for m in (1560, 1100, 700, 200):
            self.signin(ta, upn, m, "192.0.2.180", 64520, "SYD", device=self.device(ta, upn))
        self.label("realtravel-a", "impossible_travel", ta, "benign", [{"UserPrincipalName": upn}], "Actual flight")
        # BENIGN (B): mobile carrier IP geolocated to Perth while the user is in Sydney.
        upn = self.upn(tb, 5)
        self.signin(tb, upn, 500, self.home_ip(tb, 5), tb["asn"], tb["home"], device=self.device(tb, upn))
        self.signin(tb, upn, 485, MOBILE_PREFIX + "1a2b", MOBILE_ASN, "PER", device=self.device(tb, upn),
                    client="Mobile Apps and Desktop clients")
        self.label("mobile-b", "impossible_travel", tb, "benign", [{"UserPrincipalName": upn}], "Carrier geo-IP")
        # MALICIOUS (B): stolen password + MFA fatigue from overseas, unknown device.
        upn = self.upn(tb, 12)
        self.signin(tb, upn, 260, self.home_ip(tb, 12), tb["asn"], "MEL", device=self.device(tb, upn))
        self.signin(tb, upn, 230, "198.51.100.200", 64602, "SIN", ua="Mozilla/5.0 (Macintosh) Safari/605")
        self.label("foreign-b", "impossible_travel", tb, "malicious", [{"UserPrincipalName": upn}],
                   "New country, new device, hosting ASN")
        # The spray victim in tenant B (u015, IMAP success from Singapore) also looks like
        # impossible travel. Real attacks surface in more than one rule, so label it.
        self.label("spraysuccess-b", "impossible_travel", tb, "malicious",
                   [{"UserPrincipalName": self.upn(tb, 15)}], "Legacy-auth login after spray (same attack as spray-b)")

    # -- watchlists, usage, output --------------------------------------------------------
    def watchlists(self, tenants):
        for t in tenants:
            for asn, kind in ASN_TYPES.items():
                self.rows[t["key"]]["Watchlist"].append(dict(
                    WatchlistAlias="NetworkClassification", SearchKey=str(asn),
                    WatchlistItem={"ASN": str(asn), "NetworkType": kind}))
        self.rows["tenant_b"]["Watchlist"].append(dict(
            WatchlistAlias="ApprovedApps", SearchKey=APPS["expensesnap"]["appId"],
            WatchlistItem={"AppId": APPS["expensesnap"]["appId"], "AppName": "Expense Snap",
                           "ApprovedBy": "change-ticket (fictional)"}))
        for t in tenants:  # every tenant needs the watchlist to exist, even if empty
            self.rows[t["key"]]["Watchlist"].append(dict(
                WatchlistAlias="ApprovedApps", SearchKey="__placeholder__", WatchlistItem={}))

    def usage(self, tenants):
        for t in tenants:
            for table in t["tables"]:
                for day in range(7):
                    self.rows[t["key"]]["Usage"].append(dict(
                        TimeGenerated=self.ts(day * 1440 + 60), DataType=table,
                        Quantity=round(self.rng.uniform(5, 50), 2), IsBillable=True))

    def write(self, tenants):
        OUT.mkdir(parents=True, exist_ok=True)
        keep = {t["key"] for t in tenants}
        for stale in (d for d in OUT.iterdir() if d.is_dir() and d.name not in keep):
            # A tenant removed from tenants.yaml must not linger. Best effort: OneDrive/AV can hold the
            # folder open on Windows; the loader only trusts ground_truth.json's tenant list anyway.
            shutil.rmtree(stale, ignore_errors=True)
        for tkey, tables in self.rows.items():
            d = OUT / tkey
            d.mkdir(exist_ok=True)
            for old in d.glob("*.jsonl"):
                old.unlink()
            for table, rows in tables.items():
                rows.sort(key=lambda r: r.get("TimeGenerated", ""))
                with (d / f"{table}.jsonl").open("w", encoding="utf-8") as f:
                    for r in rows:
                        f.write(json.dumps(r, separators=(",", ":")) + "\n")
        (OUT / "graph_fixtures.json").write_text(json.dumps(self.graph, indent=2))
        (OUT / "ground_truth.json").write_text(json.dumps(
            {"generated_at": self.ts(0), "tenants": [t["key"] for t in tenants], "scenarios": self.truth}, indent=2))


def generate(now: datetime | None = None) -> Path:
    now = now or datetime.now(timezone.utc).replace(second=0, microsecond=0)
    tenants = yaml.safe_load((HERE / "tenants.yaml").read_text())["tenants"]
    ta, tb = tenants
    w = World(now)
    for t in tenants:
        w.baseline(t)
    w.oauth_scenarios(ta, tb)
    w.spray_scenarios(ta, tb)
    w.travel_scenarios(ta, tb)
    w.watchlists(tenants)
    w.usage(tenants)
    w.write(tenants)
    return OUT


if __name__ == "__main__":
    out = generate()
    for d in sorted(p for p in out.iterdir() if p.is_dir()):
        counts = {f.stem: sum(1 for _ in f.open()) for f in sorted(d.glob("*.jsonl"))}
        print(d.name, counts)
    print("ground truth + graph fixtures ->", out)
