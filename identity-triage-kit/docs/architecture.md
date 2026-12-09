# Architecture

## Production shape (Microsoft Sentinel, one organisation)

```mermaid
flowchart LR
  subgraph ORG["The organisation's Azure subscription and Entra tenant"]
    LA[("Log Analytics + Sentinel<br/>baseline + optional tables")]
    RULE["3 tuned analytic rules<br/>(customDetails carry all triage fields)"]
    AR["Automation rule<br/>rule X → playbook X"]
    PB["Logic App: ITK-Triage<br/>(one definition, 3 instances)<br/>system identity: Graph READ roles"]
    CID["User-assigned identity<br/>Graph WRITE roles<br/>(OAuth containment only)"]
    FN["Function: /plan · /score<br/>(itk.api, tested code)"]
    TEAMS["Teams adaptive card"]
    EV[("Evidence container<br/>(versioned)")]
    GRAPH["Microsoft Graph<br/>(same tenant)"]
    LA --> RULE --> AR --> PB
  end
  PB -- "1 capability probe" --> LA
  PB -- "2 Graph: SP + grants + app roles (OAuth only)" --> GRAPH
  PB -- "3 plan" --> FN
  PB -- "4 run planned KQL" --> LA
  PB -- "5 score + card" --> FN
  PB -- "6 approve" --> TEAMS
  PB -- "7 snapshot FIRST" --> EV
  PB -- "8 disable SP · delete grants + app roles · revoke sessions" --> CID --> GRAPH
```

The playbook is **plumbing only**: it probes the workspace, runs whatever KQL the Function plans,
and carries out the decision. All the judgement (which queries apply given what the workspace
ingests, scoring, the card, the order of containment calls) lives in `itk.api` behind the
Function. That's the same Python the local CLI and the tests run.

## Local shape (what runs on the laptop)

```mermaid
flowchart LR
  GEN["synthetic/generate.py<br/>1 org + ground truth"] --> K[("Kusto emulator<br/>harbourline (as configured)<br/>harbourline_baseline (what-if)")]
  CLI["itk.triage<br/>(local Logic App)"] -- "itk.api.plan / score_alert" --> API["itk.api<br/>(same code as the Function)"]
  CLI -- "same KQL files" --> K
  CLI --> MG["Mock Graph<br/>(records write calls)"]
  MET["itk.metrics"] -- "naive vs tuned" --> K
  T["tests: round-trip<br/>custom details → Function == CLI"] --> API
```

**Two databases, one organisation.** `harbourline` is the workspace as configured (baseline +
optional sources + P2). `harbourline_baseline` is the *same week* with the optional sources
removed and risk fields `hidden`. Missing tables really are missing there, so the code has to
cope. The alerts are identical on both; only what triage can see differs.

## Ingestion: baseline and optional

| Source | Tier | Cost / licence | Used by |
|---|---|---|---|
| `SigninLogs` | baseline | Entra ID P1 (any Microsoft 365 business plan with Entra P1) | all three rules, travel and spray enrichment |
| `AuditLogs` | baseline | free | OAuth rule, MFA-registration checks, org prevalence |
| `OfficeActivity` | baseline | free with the Microsoft 365 connector | mailbox access and sends by an app, inbox/forwarding rules |
| `AADServicePrincipalSignInLogs` | optional | P1, but extra diagnostic setting + ingestion | did the app sign in since consent? |
| `MicrosoftGraphActivityLogs` | optional | extra diagnostic setting, high volume | what the app did through Graph |
| Entra ID P2 risk fields | optional | P2 licence | `risky_signin`, risky consenting user |

Why keep the capability probe and the confidence score when there's only one organisation?
Because a single organisation still has gaps: P2 licensed for some users only, Graph activity
logs switched off when the ingestion bill arrives, a diagnostic setting broken by a change, a
new table turned on mid-year. The rules depend only on baseline tables, so they always run.
Triage measures what it could see and says so.

## Design decisions

1. **Risk and confidence are separate numbers.** Missing data never lowers risk silently. It
   lowers confidence. *Low risk + low confidence* goes to "Review (low visibility)", never to
   auto-close. This is what stops a logging gap from becoming a blind spot.
2. **Capability probe first.** The playbook asks the workspace what it ingests
   (`enrichment/_capability_probe.kql`: tables from `Usage`, plus whether P2 risk fields are
   *populated*). It only runs enrichments whose required tables exist, and the card lists what
   was skipped. Capability means "the column has data", not "the table exists".
3. **Two sources for the same behaviour.** Mail harvesting and internal phishing by an app show
   up in Graph activity logs (optional) *and* the Exchange mailbox audit in `OfficeActivity`
   (baseline). The scoring model's `requires_any` makes the signal available if either source
   is, and it fires on the larger count. So switching Graph activity logs off costs little.
4. **Evidence before containment.** The snapshot covers the SP object, delegated grants,
   app-role assignments, the alert, enrichment results and the score. It is written *before*
   any destructive call. The local CLI also writes a SHA-256 manifest; the playbook does not
   hash (see Known limitations). Disabling, not deleting, the SP keeps the object for
   investigation.
5. **Read and write identities are separate.** Enrichment calls Graph with each playbook's own
   system-assigned managed identity, which holds read roles only. Containment calls use a
   separate user-assigned identity with the write roles, attached only to the OAuth playbook.
   No app registration, client secret or certificate to rotate. Removing that identity's roles
   (or setting `containmentEnabled=false`) turns the playbook recommend-only: it posts the exact
   steps for an Entra admin instead.
6. **No hardcoded IDs.** Workspace, identities and the org's response settings come from
   Bicep parameters; locally from `config/org.yaml`. A test checks the two agree.
7. **Single source of truth.** Rule queries live once, in the Sentinel YAML. Enrichment KQL
   lives once, in `enrichment/`. Scoring lives once, in `itk/scoring.py`, which runs locally
   and as the Function.
8. **`_GetWatchlist` portability.** Queries only use `SearchKey` and `WatchlistItem`, so the
   same KQL runs in Sentinel and against the emulator. Locally, a small stored function stands
   in for `_GetWatchlist`.
9. **Thin playbook, thick Function.** Logic Apps are good at connectors and approvals and bad at
   logic you can test. So `/plan` decides which queries to run, and `/score` does the scoring,
   the card and the ordered containment plan. The playbook just loops and calls.
10. **Custom details are a contract.** Each tuned rule puts every field triage needs in
    `customDetails`, so the playbook never re-queries. An integration test wraps real alert rows
    the way Sentinel does (lists of strings) and proves the Function gets the same risk and
    verdict as the CLI, on both ingestion profiles.
11. **A failure is not "nothing found".** If a Graph lookup or an enrichment query errors
    (throttling, permissions, schema drift), the playbook records it. Signals that needed that
    result are *unavailable* (lower confidence), and the Function caps the outcome: never
    auto-benign, never auto-contain. If the playbook fails before it can score, it says so on
    the incident and ends the run as failed.
12. **One definition, three instances.** The same workflow deploys once per detection (a Bicep
    loop with a `detection` parameter). Only OAuth can reach the containment branch.
13. **Tested without a tenant.** A static lint test checks every `runAfter`, action reference
    and parameter in the workflow, that every field the playbook reads from `/score` exists, and
    that Graph calls use the right identity. It caught a real `canContain` / `can_contain`
    mismatch on its first run.

## Rule gaps closed in the single-org version

Each has a synthetic attack the naive rule misses (and the old tuned rule missed too), plus a
benign look-alike that the fix must stay quiet on. Tests in `tests/test_rule_edges.py`.

| Gap | Attack in the data | Fix | Look-alike that stays quiet |
|---|---|---|---|
| Application permission granted directly: no consent event | compromised admin gives an internal app `Mail.ReadWrite` (application) and reads 40 mailboxes | OAuth rule also reads `Add app role assignment to service principal` | low-risk `User.Read.All` app role on an approved app |
| Approved app comes back for more | approved app re-consented with `Mail.ReadWrite` | ApprovedApps carries `ApprovedScopes`; only those are excluded | the same app's original, approved admin consent |
| Scope names in another case | (edge test) `mail.readwrite` | compare scopes lower-cased | n/a |
| Residential-proxy spray: one IP per user | 14 users, 14 consumer-ISP IPs, one kit user agent | cluster failures from IPs no compliant device has used (14 days) by user agent | 12 phones retrying an old password from home |
| Slow cookie replay with sign-ins in between | cookie issued in Auckland, replayed 12 h later from a Sydney host | compare each session with its own first use, not the previous sign-in | real flight, VPN, carrier geo-IP |
| Legacy-auth success abroad under 900 km/h | IMAP spray victim signs in from Singapore at 763 km/h | 500 km/h bar for hosting or legacy-auth legs | real flight at 540 km/h on a normal ISP |

## Known limitations

- **One alert per incident is triaged.** The playbook runs when an incident is created and
  reads its first alert. If the incident already holds more, the card and comment say how many
  were not triaged, the verdict is capped, and "Benign" will not close it. Alerts grouped into
  the incident *after* the run are not triaged or flagged at all.
- **Admin consent with application permissions raises two alerts** (the consent event and the
  app-role event). They share the AppId, so incident grouping folds them into one incident.
- **Cloud evidence is not hashed.** Logic Apps has no built-in SHA-256, so the playbook relies
  on the versioned container. Add a time-based immutability policy, or hash in the Function,
  before using it as forensic evidence. Neither snapshot copies raw audit events.
- **Graph results are read one page deep.** `@odata.nextLink` is not followed for delegated
  grants or app-role assignments.
- **The failure comment covers triage, not response.** A failure while posting the triage
  comment, writing evidence or acting on a decision shows in the Logic App run history only.
- **Impossible travel** needs geo-IP more than 300 km apart (including for session replay),
  needs the session's first sign-in inside the 1-day window, and trusts any compliant later device.
- **Password spray:** a kit that randomises its user agent per attempt defeats the user-agent
  cluster. From a trusted network, a sign-in on a compliant device is treated as the real user,
  so an attacker on a compromised compliant device inside that network isn't counted as an
  accepted account (the spray still alerts, and the account still appears in the per-account
  table for its failed attempts).
- **MailItemsAccessed** depends on mailbox auditing and the licence tier (Purview Audit). A zero
  from `mailbox_activity` on a low tier may mean "not logged", not "not accessed".

## Scaling to multiple tenants

The kit is built for one organisation, which is what an internal SOC runs. An MSSP, or a group
with several Entra tenants, would add these pieces back. None of them is in the code.

- **Access:** Azure Lighthouse delegates each customer workspace to the SOC tenant (Azure RBAC).
  Lighthouse does not cover Microsoft Graph: Graph calls into each customer's directory need an
  identity *that tenant* has consented to, typically a multi-tenant app registration owned by the
  SOC with certificate auth from Key Vault (managed identities can't cross tenants), or GDAP.
- **Per-tenant settings:** a `TenantConfig` watchlist with one row per tenant (workspace ID,
  Graph app, certificate name, whether the customer consented to the containment app,
  auto-contain opt-in, approval channel) replaces the playbook parameters used here.
- **Cross-tenant signal:** a `workspace()` union over every customer's `AuditLogs` gives
  "first seen anywhere we look after" and "unverified app consented in several customers at
  once", a campaign signal no single tenant can see. Here, `org_prevalence.kql` asks the same
  question across the org's own users.
- **Containment consent per customer:** each customer can decline the write permissions, so the
  playbook falls back to recommend-only per tenant, not per deployment.
- **Data residency and separation:** evidence and approvals per customer, and a SOC tenant that
  never stores customer data it doesn't need.
