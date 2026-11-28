# MITRE ATT&CK mapping

| Scenario | Tactic | Technique | Where we see it | Detection / enrichment |
|---|---|---|---|---|
| Consent phishing | Initial Access | T1566.002 Phishing: Spearphishing Link | (email, out of scope) | n/a. The consent is the first log we get |
| Consent phishing | Credential Access | T1528 Steal Application Access Token | AuditLogs `Consent to application` | `detections/oauth_consent/tuned.yaml` |
| Consent phishing | Persistence | T1098.003 Account Manipulation: Additional Cloud Roles *(admin consent / app roles)* | AuditLogs `Add app role assignment to service principal` | tuned rule, `IsAdminConsent` |
| Consent phishing | Defense Evasion / Lateral Movement | T1550.001 Use Alternate Authentication Material: Application Access Token | AADServicePrincipalSignInLogs, MicrosoftGraphActivityLogs | `enrichment/oauth_consent/sp_signins.kql`, `graph_activity.kql` |
| Consent phishing | Collection | T1114.002 Email Collection: Remote Email Collection | MicrosoftGraphActivityLogs `/me/messages` | `graph_activity.kql` |
| Consent phishing | Lateral Movement | T1534 Internal Spearphishing | MicrosoftGraphActivityLogs `/me/sendMail` | `graph_activity.kql` |
| Password spray | Credential Access | T1110.003 Brute Force: Password Spraying | SigninLogs `50126`, `50053` | `detections/password_spray/tuned.yaml` (distinct users per source / ASN cluster) |
| Password spray | Initial Access | T1078.004 Valid Accounts: Cloud Accounts | SigninLogs `0` / `50074` / `50076` after spray | tuned spray rule `PasswordAcceptedUsers`, `LegacyAuthSuccesses` |
| Impossible travel / AiTM | Credential Access | T1557 Adversary-in-the-Middle; T1539 Steal Web Session Cookie | SigninLogs session reuse across IP/ASN | `detections/impossible_travel/tuned.yaml` `SessionReplay` |
| Impossible travel / AiTM | Defense Evasion | T1550.004 Use Alternate Authentication Material: Web Session Cookie | SigninLogs | tuned travel rule (session-replay override) |
| Post-compromise | Persistence | T1098.005 Account Manipulation: Device Registration *(MFA method)* | AuditLogs `User registered security info` | `enrichment/impossible_travel/post_login_persistence.kql`, `enrichment/password_spray/candidate_persistence.kql` |

**Navigator layer:** [attack-navigator-layer.json](attack-navigator-layer.json), generated from this table by `tools/build_sentinel.py`. Open it at the ATT&CK Navigator site via *Open Existing Layer → Upload from local*. Green = detected or enriched; grey = mapped but out of scope.
