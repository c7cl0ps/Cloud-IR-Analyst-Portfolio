# MITRE ATT&CK mapping

| Scenario | Tactic | Technique | Where we see it | Detection / enrichment |
|---|---|---|---|---|
| Consent phishing | Initial Access | T1566.002 Phishing: Spearphishing Link | (email, out of scope) | n/a. The consent is the first log we get |
| Consent phishing | Credential Access | T1528 Steal Application Access Token | AuditLogs `Consent to application` | `detections/oauth_consent/tuned.yaml` (`GrantType = delegated`) |
| Application permission granted by a compromised admin | Persistence / Privilege Escalation | T1098.003 Account Manipulation: Additional Cloud Roles | AuditLogs `Add app role assignment to service principal` | tuned OAuth rule (`GrantType = application`), scoring `application_permission` |
| Approved app re-consented for more | Persistence | T1098.003 Account Manipulation: Additional Cloud Roles | AuditLogs `Consent to application` on an ApprovedApps entry | tuned OAuth rule (`UnapprovedScopes`), scoring `approved_scope_creep` |
| Consent phishing | Defense Evasion / Lateral Movement | T1550.001 Use Alternate Authentication Material: Application Access Token | AADServicePrincipalSignInLogs, MicrosoftGraphActivityLogs | `enrichment/oauth_consent/sp_signins.kql`, `graph_activity.kql` |
| Consent phishing / application permission | Collection | T1114.002 Email Collection: Remote Email Collection | MicrosoftGraphActivityLogs `/messages`; OfficeActivity `MailItemsAccessed` (baseline) | `enrichment/oauth_consent/graph_activity.kql`, `mailbox_activity.kql` |
| Consent phishing | Lateral Movement | T1534 Internal Spearphishing | MicrosoftGraphActivityLogs `/sendMail`; OfficeActivity `Send` (baseline) | `enrichment/oauth_consent/graph_activity.kql`, `mailbox_activity.kql` |
| Password spray | Credential Access | T1110.003 Brute Force: Password Spraying | SigninLogs `50126`, `50053` | `detections/password_spray/tuned.yaml` (distinct users per IP, hosting ASN or user agent) |
| Residential-proxy spray | Command and Control | T1090.002 Proxy: External Proxy | SigninLogs: one consumer-ISP IP per user, one user agent | tuned spray rule (`SourceKind = useragent`) |
| Password spray | Initial Access | T1078.004 Valid Accounts: Cloud Accounts | SigninLogs `0` / `50074` / `50076` after spray | tuned spray rule `PasswordAcceptedUsers`, `LegacyAuthSuccesses` |
| Impossible travel / AiTM | Credential Access | T1557 Adversary-in-the-Middle; T1539 Steal Web Session Cookie | SigninLogs session reuse across IP/ASN | `detections/impossible_travel/tuned.yaml` `SessionReplay` (compared with the session's first use) |
| Impossible travel / AiTM | Defense Evasion | T1550.004 Use Alternate Authentication Material: Web Session Cookie | SigninLogs | tuned travel rule (session-replay override) |
| Post-compromise | Persistence | T1098.005 Account Manipulation: Device Registration *(MFA method)* | AuditLogs `User registered security info` | `enrichment/impossible_travel/post_login_persistence.kql`, `enrichment/password_spray/candidate_persistence.kql` |
| Post-compromise | Collection | T1114.003 Email Collection: Email Forwarding Rule | OfficeActivity `New-InboxRule` / `Set-InboxRule` with forwarding | `enrichment/impossible_travel/mailbox_rules_after.kql`, `enrichment/password_spray/candidate_mailbox_rules.kql` |
| Post-compromise | Defense Evasion | T1564.008 Hide Artifacts: Email Hiding Rules | OfficeActivity inbox rule that moves or deletes mail | `enrichment/impossible_travel/mailbox_rules_after.kql`, `enrichment/password_spray/candidate_mailbox_rules.kql` |

**Navigator layer:** [attack-navigator-layer.json](attack-navigator-layer.json), generated from this table by `tools/build_sentinel.py`. Open it at the ATT&CK Navigator site via *Open Existing Layer → Upload from local*. Green = detected or enriched; grey = mapped but out of scope.
