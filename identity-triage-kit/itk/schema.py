"""Sentinel table schemas (the subset of columns this kit uses).

Column names and types mirror the real Microsoft Sentinel / Log Analytics tables, so KQL
written here runs unchanged in a real workspace. One list drives both the synthetic generator
(what to emit) and the loader (what to `.create table`).
"""

TABLES: dict[str, list[tuple[str, str]]] = {
    "SigninLogs": [
        ("TimeGenerated", "datetime"), ("TenantId", "string"),
        ("UserPrincipalName", "string"), ("UserId", "string"),
        ("AppDisplayName", "string"), ("AppId", "string"),
        ("IPAddress", "string"), ("AutonomousSystemNumber", "int"),
        ("ResultType", "string"), ("ResultDescription", "string"),
        ("ClientAppUsed", "string"), ("UserAgent", "string"),
        ("LocationDetails", "dynamic"), ("DeviceDetail", "dynamic"),
        ("NetworkLocationDetails", "dynamic"),
        ("AuthenticationRequirement", "string"),
        ("RiskLevelDuringSignIn", "string"), ("RiskState", "string"),
        ("SessionId", "string"), ("CorrelationId", "string"), ("IsInteractive", "bool"),
    ],
    "AuditLogs": [
        ("TimeGenerated", "datetime"), ("TenantId", "string"),
        ("OperationName", "string"), ("Category", "string"), ("Result", "string"),
        ("CorrelationId", "string"), ("InitiatedBy", "dynamic"),
        ("TargetResources", "dynamic"), ("AdditionalDetails", "dynamic"),
    ],
    "AADServicePrincipalSignInLogs": [
        ("TimeGenerated", "datetime"), ("TenantId", "string"),
        ("ServicePrincipalId", "string"), ("ServicePrincipalName", "string"),
        ("AppId", "string"), ("IPAddress", "string"), ("Location", "string"),
        ("ResultType", "string"), ("ResourceDisplayName", "string"),
    ],
    "MicrosoftGraphActivityLogs": [
        ("TimeGenerated", "datetime"), ("TenantId", "string"),
        ("AppId", "string"), ("ServicePrincipalId", "string"), ("UserId", "string"),
        ("RequestMethod", "string"), ("RequestUri", "string"),
        ("ResponseStatusCode", "int"), ("IPAddress", "string"),
    ],
    # Microsoft 365 audit (Office 365 connector, free to ingest): mailbox access, sends and
    # inbox-rule changes. Baseline in this kit: it's what still shows mailbox abuse when
    # MicrosoftGraphActivityLogs isn't ingested.
    "OfficeActivity": [
        ("TimeGenerated", "datetime"), ("TenantId", "string"),
        ("RecordType", "string"), ("Operation", "string"), ("OfficeWorkload", "string"),
        ("UserId", "string"), ("ClientIP", "string"), ("ClientAppId", "string"),
        ("MailboxOwnerUPN", "string"), ("ResultStatus", "string"), ("Parameters", "string"),
    ],
    # Every Log Analytics workspace has Usage. We use it as the capability probe:
    # "which tables does this workspace actually ingest?"
    "Usage": [
        ("TimeGenerated", "datetime"), ("DataType", "string"),
        ("Quantity", "real"), ("IsBillable", "bool"),
    ],
    # Local stand-in for Sentinel watchlists. Real _GetWatchlist() also returns SearchKey and
    # WatchlistItem, so queries that only use those two columns are portable.
    "Watchlist": [
        ("WatchlistAlias", "string"), ("SearchKey", "string"), ("WatchlistItem", "dynamic"),
    ],
}

# Tables that always exist locally because they're infrastructure, not ingested data.
ALWAYS_PRESENT = {"Usage", "Watchlist"}
