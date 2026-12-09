"""Generate 7 days of Sentinel-schema identity logs for one fictional organisation.

Each scenario below is either an attack or a *realistic benign look-alike*. The benign ones are
what naive rules trip over in a real SOC. Every scenario gets a ground-truth label, so
`itk.metrics` can measure precision and recall for naive vs tuned rules.

The same week is written twice (see `profiles` in tenants.yaml): once as the org ingests it
(baseline + optional sources + P2 risk data), once with the optional sources switched off. The
attacks are identical; only what the SOC can see differs.

Everything is fictional: IPs come from the RFC 5737 documentation ranges, ASNs from the
private-use range (64512-65534, plus 64496-64511 reserved for documentation), and domains use
the reserved .example TLD.

Usage:  python -m synthetic.generate            (from identity-triage-kit/)
Output: synthetic/output/<profile>/<Table>.jsonl, graph_fixtures.json, ground_truth.json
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
ASN_TYPES = {64510: "isp", 64511: "isp", 64512: "isp", 64513: "isp", 64520: "isp", 64530: "mobile",
             64600: "hosting", 64601: "hosting", 64602: "hosting", 64603: "hosting", 64700: "corporate-vpn"}

VPN_IP, VPN_ASN = "192.0.2.50", 64700            # the org's VPN egresses in Sydney
MOBILE_PREFIX, MOBILE_ASN = "2001:db8:5::", 64530  # AU carrier, geolocates to Perth

GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"   # Microsoft Graph's real, public appId
OUTLOOK_APP_ID = "d3590ed6-52b3-4102-aeff-aad2292ab01c"  # Microsoft Office's real, public appId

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
    # The org's own line-of-business app: registered in this tenant, so no verified publisher.
    "payrollexport": dict(name="Payroll Export (internal)", verified=None, scopes="",
                          reply=["https://payroll-export.harbourline.example/auth"]),
}
for k, a in APPS.items():
    a["appId"] = str(uuid.uuid5(NS, "app:" + k))
    a["ownerOrg"] = str(uuid.uuid5(NS, "owner:" + k))

# Graph application roles used below. IDs are deterministic placeholders, not Microsoft's GUIDs.
APP_ROLES = {"Mail.ReadWrite": "Read and write mail in all mailboxes",
             "User.Read.All": "Read all users' full profiles"}

FIRST_PARTY_APPS = [("Office 365 Exchange Online", "00000002-0000-0ff1-ce00-000000000000"),
                    ("Microsoft Teams", "1fec8e78-bce4-4aaf-ab1b-5451cc387264"),
                    ("OfficeHome", "4765445b-32c6-49b0-83e6-1d93765276ca")]
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
# A stale browser string a spray kit sends from every proxy exit, so it never looks like Python.
SPRAY_KIT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/108.0.0.0 Safari/537.36"


def did(*parts) -> str:
    """Deterministic GUID, so re-running the generator gives stable IDs."""
    return str(uuid.uuid5(NS, ":".join(str(p) for p in parts)))


def load_config() -> dict:
    return yaml.safe_load((HERE / "tenants.yaml").read_text())


class World:
    def __init__(self, org: dict, now: datetime, seed: int = 7):
        self.o = org
        self.now = now
        self.rng = random.Random(seed)
        self.tables = set(org["baseline_tables"]) | set(org["optional_tables"])
        self.rows: dict[str, list] = defaultdict(list)
        self.graph = {"servicePrincipals": {}, "oauth2PermissionGrants": [], "appRoleAssignments": []}
        self.truth: list[dict] = []
        self.sp_created: set[str] = set()

    # -- helpers --------------------------------------------------------------------------
    def ts(self, minutes_ago: float) -> str:
        return (self.now - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def emit(self, table: str, row: dict):
        assert table in self.tables, table
        row.setdefault("TenantId", self.o["tenant_id"])
        self.rows[table].append(row)

    def label(self, sid, detection, label, match, note):
        self.truth.append(dict(id=sid, detection=detection, tenant=self.o["key"], label=label,
                               match_any=match, note=note))

    def upn(self, n) -> str:
        return f"u{n:03d}@{self.o['domain']}" if isinstance(n, int) else f"{n}@{self.o['domain']}"

    def uid(self, upn):
        return did(self.o["key"], "user", upn)

    def site(self, n: int) -> dict:
        return next(s for s in self.o["sites"] if s["users"][0] <= n <= s["users"][1])

    def home_ip(self, n):
        s = self.site(n)
        lo, hi = s["home_ip_range"]
        return s["home_ip_prefix"] + str(lo + n % (hi - lo + 1))

    def device(self, upn):
        return {"deviceId": did(self.o["key"], "dev", upn), "isCompliant": True, "isManaged": True,
                "trustType": "Azure AD joined", "operatingSystem": "Windows10", "browser": "Chrome 131"}

    def users(self):
        return range(1, max(s["users"][1] for s in self.o["sites"]) + 1)

    def strip_signins(self, upn, after_minutes_ago, asn=None):
        """Drop a user's baseline sign-ins after a point, so a scripted story isn't interrupted."""
        cutoff = self.ts(after_minutes_ago)
        self.rows["SigninLogs"] = [r for r in self.rows["SigninLogs"]
                                   if not (r["UserPrincipalName"] == upn and r["TimeGenerated"] > cutoff
                                           and (asn is None or r["AutonomousSystemNumber"] == asn))]

    # -- sign-ins -------------------------------------------------------------------------
    def signin(self, upn, minutes_ago, ip, asn, place, result="0", client="Browser",
               ua=BROWSER_UA, device=None, named=None, session=None, risk="none",
               app=None, interactive=True, auth_req="multiFactorAuthentication"):
        city, country, lat, lon = PLACES[place]
        app_name, app_id = app or self.rng.choice(FIRST_PARTY_APPS)
        desc = {"0": "", "50126": "Invalid username or password.",
                "50053": "Account is locked.", "50076": "Strong authentication required.",
                "50074": "Strong authentication is required."}.get(result, "")
        p2 = self.o["risk_data"]
        self.emit("SigninLogs", dict(
            TimeGenerated=self.ts(minutes_ago), UserPrincipalName=upn, UserId=self.uid(upn),
            AppDisplayName=app_name, AppId=app_id, IPAddress=ip, AutonomousSystemNumber=asn,
            ResultType=result, ResultDescription=desc, ClientAppUsed=client, UserAgent=ua,
            LocationDetails={"city": city, "countryOrRegion": country,
                             "geoCoordinates": {"latitude": lat, "longitude": lon}},
            DeviceDetail=device or {}, NetworkLocationDetails=(
                [{"networkType": "namedNetwork", "networkNames": [named]}] if named else []),
            AuthenticationRequirement=auth_req,
            RiskLevelDuringSignIn=risk if p2 else "hidden",
            RiskState=("atRisk" if risk not in ("none", "low") else "none") if p2 else "hidden",
            SessionId=session or did(self.o["key"], "sess", upn, minutes_ago),
            CorrelationId=did(self.o["key"], "corr", upn, minutes_ago, ip), IsInteractive=interactive))

    def office(self, upn, minutes_ago, operation, ip, app_id=OUTLOOK_APP_ID, owner=None, params=None):
        """One OfficeActivity (Exchange) record: mailbox access, a send, or an inbox-rule change."""
        admin = operation.endswith("InboxRule")
        self.emit("OfficeActivity", dict(
            TimeGenerated=self.ts(minutes_ago), RecordType="ExchangeAdmin" if admin else "ExchangeItem",
            Operation=operation, OfficeWorkload="Exchange", UserId=upn, ClientIP=ip, ClientAppId=app_id,
            MailboxOwnerUPN=owner or upn, ResultStatus="True" if admin else "Succeeded",
            Parameters=json.dumps(params or [])))

    def baseline(self):
        """Normal week: office and home sign-ins on a compliant device, the odd typo, normal mail."""
        for n in self.users():
            upn, s = self.upn(n), self.site(n)
            for day in range(7):
                for _ in range(self.rng.randint(2, 5)):
                    m = day * 1440 + self.rng.randint(0, 1439)
                    at_office = self.rng.random() < 0.6
                    ip = s["corp_ip"] if at_office else self.home_ip(n)
                    named = "Corp-Egress" if at_office else None
                    if self.rng.random() < 0.04:  # typo, then success
                        self.signin(upn, m + 1, ip, s["asn"], s["code"], "50126", device=self.device(upn), named=named)
                    self.signin(upn, m, ip, s["asn"], s["code"], device=self.device(upn), named=named)
                    self.office(upn, m - 2, "MailItemsAccessed", ip)
                    if self.rng.random() < 0.5:
                        self.office(upn, m - 5, "Send", ip)
        # Ordinary users tidy their own inboxes. An inbox rule on its own is not an attack.
        for n in (4, 27, 66):
            self.office(self.upn(n), 3000 + n, "New-InboxRule", self.home_ip(n),
                        params=[{"Name": "Name", "Value": "Newsletters"}, {"Name": "From", "Value": "news@vendor.example"},
                                {"Name": "MoveToFolder", "Value": "Newsletters"}])

    # -- OAuth consent --------------------------------------------------------------------
    def ensure_sp(self, app_key, created_minutes_ago, audit_upn=None):
        a = APPS[app_key]
        sp_id = did(self.o["key"], "sp", app_key)
        if app_key in self.sp_created:
            return sp_id
        self.sp_created.add(app_key)
        self.graph["servicePrincipals"][sp_id] = {
            "id": sp_id, "appId": a["appId"], "displayName": a["name"],
            "appOwnerOrganizationId": self.o["tenant_id"] if app_key == "payrollexport" else a["ownerOrg"],
            "accountEnabled": True, "createdDateTime": self.ts(created_minutes_ago), "replyUrls": a["reply"],
            "verifiedPublisher": ({"displayName": a["verified"], "verifiedPublisherId": did("mpn", app_key)}
                                  if a["verified"] else {}),
            "publisherName": a["verified"] or "Unknown",
        }
        if audit_upn:   # created inside the 7-day window: the audit event is in the data
            self.emit("AuditLogs", dict(
                TimeGenerated=self.ts(created_minutes_ago), OperationName="Add service principal",
                Category="ApplicationManagement", Result="success",
                CorrelationId=did(self.o["key"], "addsp", app_key),
                InitiatedBy={"user": {"userPrincipalName": audit_upn, "id": self.uid(audit_upn),
                                      "ipAddress": self.home_ip(1)}},
                AdditionalDetails=[{"key": "AppId", "value": a["appId"]}],
                TargetResources=[{"id": sp_id, "displayName": a["name"], "type": "ServicePrincipal",
                                  "modifiedProperties": []}]))
        return sp_id

    def consent(self, upn, app_key, minutes_ago, admin=False, scopes=None, ip=None):
        """User or admin consent to delegated permissions. Returns (sp_id, CorrelationId)."""
        a = APPS[app_key]
        scopes = scopes or a["scopes"]
        # The SP is created at first consent, so its createdDateTime says nothing about the app's age.
        sp_id = self.ensure_sp(app_key, minutes_ago + 0.1, audit_upn=upn)
        graph_sp = did(self.o["key"], "sp", "msgraph")
        corr = did(self.o["key"], "consent", app_key, upn, minutes_ago)
        initiated = {"user": {"userPrincipalName": upn, "id": self.uid(upn), "ipAddress": ip or self.home_ip(1)}}
        grant_id = did(self.o["key"], "grant", app_key, "all" if admin else upn, scopes)
        self.graph["oauth2PermissionGrants"].append({
            "id": grant_id, "clientId": sp_id, "resourceId": graph_sp,
            "consentType": "AllPrincipals" if admin else "Principal",
            "principalId": None if admin else self.uid(upn), "scope": scopes})
        perms = (f"[] => [[Id: {grant_id}, ClientId: {sp_id}, PrincipalId: {'' if admin else self.uid(upn)}, "
                 f"ResourceId: {graph_sp}, ConsentType: {'AllPrincipals' if admin else 'Principal'}, "
                 f"Scope: {scopes}, CreatedDateTime: , LastModifiedDateTime ]]; ")
        self.emit("AuditLogs", dict(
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
        return sp_id, corr

    def app_role(self, upn, app_key, role, minutes_ago, ip):
        """An admin grants an APPLICATION permission (app role) directly, e.g. through the Graph
        API or the portal. No 'Consent to application' event is written for this path."""
        a = APPS[app_key]
        sp_id = did(self.o["key"], "sp", app_key)
        graph_sp = did(self.o["key"], "sp", "msgraph")
        role_id = did("approle", role)
        corr = did(self.o["key"], "approle", app_key, role, minutes_ago)
        self.graph["appRoleAssignments"].append({
            "id": did(self.o["key"], "assignment", app_key, role), "principalId": sp_id, "resourceId": graph_sp,
            "appRoleId": role_id, "principalDisplayName": a["name"], "resourceDisplayName": "Microsoft Graph"})

        def q(v):
            return f'"{v}"'
        self.emit("AuditLogs", dict(
            TimeGenerated=self.ts(minutes_ago), OperationName="Add app role assignment to service principal",
            Category="ApplicationManagement", Result="success", CorrelationId=corr,
            InitiatedBy={"user": {"userPrincipalName": upn, "id": self.uid(upn), "ipAddress": ip}},
            AdditionalDetails=[{"key": "User-Agent", "value": BROWSER_UA}],
            TargetResources=[{"id": graph_sp, "displayName": "Microsoft Graph", "type": "ServicePrincipal",
                              "modifiedProperties": [
                                  {"displayName": "AppRole.Id", "newValue": q(role_id)},
                                  {"displayName": "AppRole.Value", "newValue": q(role)},
                                  {"displayName": "AppRole.DisplayName", "newValue": q(APP_ROLES[role])},
                                  {"displayName": "ServicePrincipal.ObjectID", "newValue": q(sp_id)},
                                  {"displayName": "ServicePrincipal.DisplayName", "newValue": q(a["name"])},
                                  {"displayName": "ServicePrincipal.AppId", "newValue": q(a["appId"])}]}]))
        return corr

    def app_activity(self, app_key, sp_id, start_ago, ip, calls, upn=None, mailboxes=None):
        """Service principal sign-ins plus what the app did with its token: Graph API calls
        (MicrosoftGraphActivityLogs, optional) and the matching mailbox audit records
        (OfficeActivity, baseline). App-only access spreads across `mailboxes`."""
        a = APPS[app_key]
        for i in range(3):
            self.emit("AADServicePrincipalSignInLogs", dict(
                TimeGenerated=self.ts(start_ago - 5 - i * 30), ServicePrincipalId=sp_id,
                ServicePrincipalName=a["name"], AppId=a["appId"], IPAddress=ip, Location="NL",
                ResultType="0", ResourceDisplayName="Microsoft Graph"))
        owners = mailboxes or [upn]
        for uri, method, count in calls:
            for i in range(count):
                owner = owners[i % len(owners)]
                path = uri if upn else uri.replace("/me/", f"/users/{self.uid(owner)}/")
                t = start_ago - 6 - i * 0.5
                self.emit("MicrosoftGraphActivityLogs", dict(
                    TimeGenerated=self.ts(t), AppId=a["appId"], ServicePrincipalId=sp_id,
                    UserId=self.uid(upn) if upn else "", RequestMethod=method,
                    RequestUri=f"https://graph.microsoft.com/v1.0{path}", ResponseStatusCode=200, IPAddress=ip))
                if "/messages" in uri and method == "GET":
                    self.office(upn or a["name"], t, "MailItemsAccessed", ip, app_id=a["appId"], owner=owner)
                elif "/sendMail" in uri:
                    self.office(upn or a["name"], t, "Send", ip, app_id=a["appId"], owner=owner)

    def oauth_scenarios(self):
        # Benign: popular verified app with low scopes, consented by many users in both offices.
        for n in (3, 7, 12, 18, 25, 31, 44, 52, 62, 69, 74, 82, 90):
            self.consent(self.upn(n), "meetingnotes", self.rng.randint(600, 9000))
        self.label("oauth-meetingnotes", "oauth_consent", "benign",
                   [{"AppId": APPS["meetingnotes"]["appId"]}], "Popular verified app, low scopes")
        # Benign: admin consent to an approved, verified app (on the ApprovedApps watchlist).
        _, corr = self.consent(self.upn("admin"), "expensesnap", 4300, admin=True)
        self.label("oauth-expensesnap", "oauth_consent", "benign",
                   [{"CorrelationId": corr}], "Approved app, admin consent to its approved scopes")
        # Benign: the same approved app gets a low-risk application permission. Routine.
        corr = self.app_role(self.upn("admin"), "expensesnap", "User.Read.All", 4290, self.home_ip(1))
        self.label("approle-expensesnap", "oauth_consent", "benign",
                   [{"CorrelationId": corr}], "Approved app, low-risk application permission")
        # Benign but worth a human look: verified app asking for Mail.Send.
        sp, _ = self.consent(self.upn(41), "mailmerge", 1500)
        self.app_activity("mailmerge", sp, 1500, "203.0.113.60",
                          [("/me/messages", "GET", 20), ("/me/sendMail", "POST", 4)], upn=self.upn(41))
        self.label("oauth-mailmerge", "oauth_consent", "benign",
                   [{"AppId": APPS["mailmerge"]["appId"]}], "Verified app, high scopes, legitimate use")
        # Benign: unverified app with only User.Read.
        self.consent(self.upn(70), "taskyboard", 2900)
        self.label("oauth-taskyboard", "oauth_consent", "benign",
                   [{"AppId": APPS["taskyboard"]["appId"]}], "Unverified but trivial scope")
        # MALICIOUS: consent-phishing campaign hitting two users in two offices within ~2 hours.
        sp, _ = self.consent(self.upn(33), "docviewer", 360)
        self.app_activity("docviewer", sp, 360, "198.51.100.90",
                          [("/me/messages", "GET", 180), ("/me/sendMail", "POST", 12),
                           ("/me/drive/root/children", "GET", 20)], upn=self.upn(33))
        self.consent(self.upn(79), "docviewer", 240)
        self.label("oauth-docviewer", "oauth_consent", "malicious",
                   [{"AppId": APPS["docviewer"]["appId"]}], "Illicit consent grant campaign (2 users)")
        # MALICIOUS (gap): an APPROVED app is re-consented with a new mailbox scope. An
        # exclude-by-AppId allow-list hides this; the tuned rule compares against approved scopes.
        _, corr = self.consent(self.upn("admin"), "expensesnap", 500, admin=True,
                               scopes="openid profile User.Read User.Read.All Mail.ReadWrite")
        self.label("oauth-expensesnap-creep", "oauth_consent", "malicious", [{"CorrelationId": corr}],
                   "Approved app gains Mail.ReadWrite (scope creep / compromised publisher)")
        # MALICIOUS (gap): a compromised admin account grants the org's own app an APPLICATION
        # permission to every mailbox, then the app reads them. There is no consent event at all.
        admin2 = self.upn("itadmin")
        self.signin(admin2, 130, "198.51.100.95", 64603, "AMS", ua="Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0")
        sp = self.ensure_sp("payrollexport", 400 * 1440)
        corr = self.app_role(admin2, "payrollexport", "Mail.ReadWrite", 120, "198.51.100.95")
        self.app_activity("payrollexport", sp, 115, "198.51.100.95", [("/me/messages", "GET", 120)],
                          mailboxes=[self.upn(n) for n in range(1, 41)])
        self.label("approle-payrollexport", "oauth_consent", "malicious",
                   [{"CorrelationId": corr}, {"AppId": APPS["payrollexport"]["appId"]}],
                   "Compromised admin grants an internal app Mail.ReadWrite (application) and reads 40 mailboxes")

    # -- password spray -------------------------------------------------------------------
    def spray_scenarios(self):
        akl, syd = self.o["sites"]
        # MALICIOUS: classic spray from one hosting IP against the Auckland office. One account
        # answers "MFA required", which means the password was right.
        for i, n in enumerate(range(1, 46)):
            result = "50076" if n == 17 else "50126"
            self.signin(self.upn(n), 300 - i * 0.6, "198.51.100.23", 64600, "AMS", result,
                        client="Mobile Apps and Desktop clients", ua="python-requests/2.31",
                        auth_req="singleFactorAuthentication")
        # Second pass on three accounts trips smart lockout (50053): targeted, not compromised,
        # but the user will be locked out and should hear from the SOC.
        for n in (40, 41, 42):
            self.signin(self.upn(n), 270 - n * 0.1, "198.51.100.23", 64600, "AMS", "50053",
                        client="Mobile Apps and Desktop clients", ua="python-requests/2.31",
                        auth_req="singleFactorAuthentication")
        self.label("spray-singleip", "password_spray", "malicious",
                   [{"IPAddress": "198.51.100.23"}, {"AutonomousSystemNumber": 64600}],
                   "Single-IP spray; u017 password valid (50076); u040-u042 locked out")
        # MALICIOUS: low-and-slow over IMAP from 6 IPs in one hosting ASN against the Sydney
        # office, under any per-IP threshold. One legacy-auth success means no MFA was ever asked.
        ips = [f"198.51.100.{130 + k}" for k in range(6)]
        for i, n in enumerate(range(61, 83)):
            result = "0" if n == 75 else "50126"   # u075 falls to legacy auth
            self.signin(self.upn(n), 600 - i * 11, ips[i % 6], 64601, "SIN", result,
                        client="IMAP4", ua="", auth_req="singleFactorAuthentication")
        # Follow-on: with the password, the attacker signs in to the browser from a *different*
        # provider (so it isn't part of the spray source), registers their own MFA method, and
        # sets a forwarding rule so they keep reading mail after a password reset.
        upn75 = self.upn(75)
        self.signin(upn75, 420, "198.51.100.150", 64602, "SIN", ua="Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0")
        self.emit("AuditLogs", dict(
            TimeGenerated=self.ts(415), OperationName="User registered security info",
            Category="UserManagement", Result="success", CorrelationId=did("spray-imap-mfa", upn75),
            InitiatedBy={"user": {"userPrincipalName": upn75, "id": self.uid(upn75), "ipAddress": "198.51.100.150"}},
            TargetResources=[{"id": self.uid(upn75), "displayName": upn75, "type": "User", "modifiedProperties": []}],
            AdditionalDetails=[{"key": "Method", "value": "Authenticator App"}]))
        self.office(upn75, 410, "New-InboxRule", "198.51.100.150",
                    params=[{"Name": "Name", "Value": "."}, {"Name": "ForwardTo", "Value": "relay@mailbox-relay.example"},
                            {"Name": "MarkAsRead", "Value": "True"}])
        self.label("spray-imap", "password_spray", "malicious",
                   [{"AutonomousSystemNumber": 64601}, {"IPAddress": ips}],
                   "Distributed IMAP spray; u075 legacy-auth success, then browser sign-in, MFA registration, forwarding rule")
        # MALICIOUS (gap): residential-proxy spray. Every attempt comes from a different consumer
        # ISP address, one per user, so there is no IP or hosting ASN to cluster on. What they
        # share: the kit's user agent, and addresses that never had a sign-in from a managed device.
        res_ips = []
        places = ["AMS", "IAD", "SIN", "SYD", "MEL", "PER"]
        for i, n in enumerate(range(83, 97)):
            ip = f"198.51.100.{160 + i}"
            res_ips.append(ip)
            self.signin(self.upn(n), 800 - i * 25, ip, 64512 + i % 2, places[i % 6], "50076" if n == 88 else "50126",
                        ua=SPRAY_KIT_UA, auth_req="singleFactorAuthentication")
        self.label("spray-residential", "password_spray", "malicious",
                   [{"IPAddress": res_ips}],
                   "Residential-proxy spray, 14 IPs for 14 users; u088 password valid (50076)")
        # BENIGN: Monday-morning office NAT, many users fat-finger then succeed.
        for n in range(1, 13):
            self.signin(self.upn(n), 1500 + n, akl["corp_ip"], akl["asn"], akl["code"], "50126",
                        device=self.device(self.upn(n)), named="Corp-Egress")
            self.signin(self.upn(n), 1499 + n, akl["corp_ip"], akl["asn"], akl["code"],
                        device=self.device(self.upn(n)), named="Corp-Egress")
        self.label("officenat", "password_spray", "benign",
                   [{"IPAddress": akl["corp_ip"]}], "Office NAT typos")
        # BENIGN: scanner service account with a stale password, hammering one account.
        for i in range(40):
            self.signin(self.upn("svc-scanner"), 2000 - i * 3, syd["corp_ip"], syd["asn"], syd["code"], "50126",
                        client="Authenticated SMTP", ua="", named="Corp-Egress", auth_req="singleFactorAuthentication")
        self.label("stalecred", "password_spray", "benign",
                   [{"UserPrincipalName": self.upn("svc-scanner")}, {"IPAddress": syd["corp_ip"]}],
                   "Stale service-account password (hygiene ticket, not spray)")
        # BENIGN: after a forced password change, 12 users' phones keep retrying the old password
        # from home. Many users, one user agent, no success: shaped like the residential spray,
        # except that every one of these home addresses has signed in from a managed device before.
        homes = []
        for n in (46, 47, 48, 49, 51, 53, 54, 55, 56, 57, 58, 59):
            homes.append(self.home_ip(n))
            for k in range(3):
                self.signin(self.upn(n), 2100 - n - k * 7, self.home_ip(n), akl["asn"], akl["code"], "50126",
                            client="Mobile Apps and Desktop clients", ua="Outlook-iOS/2.0")
        self.label("expiredpw", "password_spray", "benign", [{"IPAddress": homes}],
                   "Phones retrying an old password after a forced change")

    # -- impossible travel ----------------------------------------------------------------
    def travel_scenarios(self):
        akl, syd = self.o["sites"]
        # MALICIOUS: AiTM. Attacker replays the victim's session cookie from a hosting ASN,
        # registers their own MFA method, and hides replies with an inbox rule.
        upn = self.upn(8)
        sess = did("aitm", upn)
        self.signin(upn, 180, self.home_ip(8), akl["asn"], "AKL", device=self.device(upn), session=sess)
        self.signin(upn, 170, "198.51.100.77", 64603, "IAD", session=sess, risk="medium",
                    ua="Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0")
        self.emit("AuditLogs", dict(
            TimeGenerated=self.ts(160), OperationName="User registered security info",
            Category="UserManagement", Result="success", CorrelationId=did("aitm-mfa", upn),
            InitiatedBy={"user": {"userPrincipalName": upn, "id": self.uid(upn), "ipAddress": "198.51.100.77"}},
            TargetResources=[{"id": self.uid(upn), "displayName": upn, "type": "User", "modifiedProperties": []}],
            AdditionalDetails=[{"key": "Method", "value": "Authenticator App"}]))
        self.office(upn, 150, "New-InboxRule", "198.51.100.77",
                    params=[{"Name": "Name", "Value": ".."}, {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;payment;bank"},
                            {"Name": "DeleteMessage", "Value": "True"}])
        self.label("aitm", "impossible_travel", "malicious", [{"UserPrincipalName": upn}],
                   "AiTM session replay from hosting ASN + MFA registration + inbox rule")
        # MALICIOUS (gap): slow session replay with a normal sign-in in between. The cookie is
        # issued in Auckland, the user signs in again (new session), then the attacker replays the
        # OLD cookie from a Sydney hosting provider 5 h later: 432 km/h, and not consecutive.
        upn = self.upn(50)
        self.strip_signins(upn, 1100)
        sess = did("replay", upn)
        self.signin(upn, 1020, self.home_ip(50), akl["asn"], "AKL", device=self.device(upn), session=sess)
        self.signin(upn, 600, self.home_ip(50), akl["asn"], "AKL", device=self.device(upn))
        self.signin(upn, 300, "198.51.100.81", 64603, "SYD", session=sess,
                    ua="Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0")
        self.office(upn, 290, "New-InboxRule", "198.51.100.81",
                    params=[{"Name": "Name", "Value": "."}, {"Name": "From", "Value": "it-helpdesk@harbourline.example"},
                            {"Name": "MoveToFolder", "Value": "RSS Subscriptions"}])
        self.label("replay-interleaved", "impossible_travel", "malicious", [{"UserPrincipalName": upn}],
                   "Session replay 12 h after issue, from a nearby hosting ASN, with a sign-in in between")
        # BENIGN: user on the corporate VPN that egresses in Sydney.
        upn = self.upn(21)
        self.signin(upn, 400, self.home_ip(21), akl["asn"], "AKL", device=self.device(upn))
        self.signin(upn, 380, VPN_IP, VPN_ASN, "SYD", device=self.device(upn), named="Corp-VPN")
        self.label("vpn", "impossible_travel", "benign", [{"UserPrincipalName": upn}], "VPN egress")
        # BENIGN: real trip AKL->SYD (~2,160 km in 4 h = 540 km/h; naive 500 km/h threshold trips).
        upn = self.upn(30)
        self.signin(upn, 1800, self.home_ip(30), akl["asn"], "AKL", device=self.device(upn))
        # The traveller really is in Sydney now: drop their Auckland home/office sign-ins after
        # departure, otherwise the data would show them teleporting home and back.
        self.strip_signins(upn, 1800, asn=akl["asn"])
        for m in (1560, 1100, 700, 200):
            self.signin(upn, m, "192.0.2.180", 64520, "SYD", device=self.device(upn))
        self.label("realtravel", "impossible_travel", "benign", [{"UserPrincipalName": upn}], "Actual flight")
        # BENIGN: mobile carrier IP geolocated to Perth while the user is in Sydney.
        upn = self.upn(65)
        self.signin(upn, 500, self.home_ip(65), syd["asn"], "SYD", device=self.device(upn))
        self.signin(upn, 485, MOBILE_PREFIX + "1a2b", MOBILE_ASN, "PER", device=self.device(upn),
                    client="Mobile Apps and Desktop clients")
        self.label("mobile", "impossible_travel", "benign", [{"UserPrincipalName": upn}], "Carrier geo-IP")
        # MALICIOUS: stolen password + MFA fatigue from overseas, unknown device.
        upn = self.upn(72)
        self.signin(upn, 260, self.home_ip(72), syd["asn"], "MEL", device=self.device(upn))
        self.signin(upn, 230, "198.51.100.200", 64602, "SIN", ua="Mozilla/5.0 (Macintosh) Safari/605")
        self.label("foreign", "impossible_travel", "malicious", [{"UserPrincipalName": upn}],
                   "New country, new device, hosting ASN")
        # The IMAP spray victim (u075, IMAP success from Singapore) also looks like impossible
        # travel. Real attacks surface in more than one rule, so label it.
        self.label("spraysuccess", "impossible_travel", "malicious",
                   [{"UserPrincipalName": self.upn(75)}], "Legacy-auth login after spray (same attack as spray-imap)")

    # -- watchlists, usage, output --------------------------------------------------------
    def watchlists(self) -> list[dict]:
        rows = [dict(WatchlistAlias="NetworkClassification", SearchKey=str(asn),
                     WatchlistItem={"ASN": str(asn), "NetworkType": kind}) for asn, kind in ASN_TYPES.items()]
        a = APPS["expensesnap"]
        rows.append(dict(WatchlistAlias="ApprovedApps", SearchKey=a["appId"],
                         WatchlistItem={"AppId": a["appId"], "AppName": a["name"], "ApprovedScopes": a["scopes"],
                                        "ApprovedBy": "change-ticket (fictional)"}))
        return rows

    def usage(self, tables) -> list[dict]:
        return [dict(TimeGenerated=self.ts(day * 1440 + 60), DataType=table,
                     Quantity=round(self.rng.uniform(5, 50), 2), IsBillable=True)
                for table in sorted(tables) for day in range(7)]

    def write(self, profiles: dict[str, str]):
        OUT.mkdir(parents=True, exist_ok=True)
        for stale in (d for d in OUT.iterdir() if d.is_dir() and d.name not in profiles):
            # A profile (or an old tenant folder) removed from tenants.yaml must not linger. Best
            # effort: OneDrive/AV can hold it open; the loader only trusts ground_truth.json anyway.
            shutil.rmtree(stale, ignore_errors=True)
        for name, kind in profiles.items():
            tables = self.tables if kind == "full" else set(self.o["baseline_tables"])
            risk = self.o["risk_data"] and kind == "full"
            d = OUT / name
            d.mkdir(exist_ok=True)
            for old in d.glob("*.jsonl"):
                old.unlink()
            out = {t: rows for t, rows in self.rows.items() if t in tables}
            out["Watchlist"] = self.watchlists()
            out["Usage"] = self.usage(tables)
            for table, rows in out.items():
                rows = sorted(rows, key=lambda r: r.get("TimeGenerated", ""))
                with (d / f"{table}.jsonl").open("w", encoding="utf-8", newline="\n") as f:
                    for r in rows:
                        if table == "SigninLogs" and not risk:   # no P2: the fields exist but say "hidden"
                            r = {**r, "RiskLevelDuringSignIn": "hidden", "RiskState": "hidden"}
                        f.write(json.dumps(r, separators=(",", ":")) + "\n")
        (OUT / "graph_fixtures.json").write_text(json.dumps({self.o["key"]: self.graph}, indent=2),
                                                 encoding="utf-8", newline="\n")
        (OUT / "ground_truth.json").write_text(json.dumps(
            {"generated_at": self.ts(0), "tenant": self.o["key"], "profiles": profiles,
             "scenarios": self.truth}, indent=2), encoding="utf-8", newline="\n")


def generate(now: datetime | None = None) -> Path:
    now = now or datetime.now(timezone.utc).replace(second=0, microsecond=0)
    cfg = load_config()
    w = World(cfg["tenant"], now)
    w.baseline()
    w.oauth_scenarios()
    w.spray_scenarios()
    w.travel_scenarios()
    w.write(cfg["profiles"])
    return OUT


if __name__ == "__main__":
    out = generate()
    for d in sorted(p for p in out.iterdir() if p.is_dir()):
        counts = {f.stem: sum(1 for _ in f.open()) for f in sorted(d.glob("*.jsonl"))}
        print(d.name, counts)
    print("ground truth + graph fixtures ->", out)
