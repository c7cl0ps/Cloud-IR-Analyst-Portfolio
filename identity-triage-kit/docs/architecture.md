# Architecture

## Production shape (Microsoft Sentinel, MSSP)

```mermaid
flowchart LR
  subgraph CT["Customer tenant (one per client)"]
    LA[("Log Analytics + Sentinel<br/>tables vary per tenant")]
    RULE["3 tuned analytic rules<br/>(customDetails carry all triage fields)"]
    AR["Automation rule<br/>rule X → playbook X"]
    APP["MSSP multi-tenant app reg<br/>(consented per tenant)"]
    LA --> RULE --> AR
  end
  subgraph MSSP["MSSP tenant"]
    PB["Logic App: ITK-Triage<br/>(one definition, 3 instances)"]
    CFG[("Watchlist: TenantConfig")]
    FN["Function: /plan · /score<br/>(itk.api, tested code)"]
    KV["Key Vault<br/>Graph app cert"]
    TEAMS["Teams adaptive card"]
    EV[("Evidence container<br/>(versioned)")]
  end
  AR -- "incident (Lighthouse)" --> PB
  PB -- "1 config" --> CFG
  PB -- "2 capability probe" --> LA
  PB -- "3 Graph: SP + grants (OAuth only)" --> APP
  PB -- "4 plan" --> FN
  PB -- "5 run planned KQL" --> LA
  PB -- "6 score + card" --> FN
  PB -- "7 approve" --> TEAMS
  PB -- "8 snapshot FIRST" --> EV
  PB -- "9 disable SP · delete grants + app roles · revoke sessions" --> APP
  PB -. cert .- KV
```

The playbook is **plumbing only**: it fetches config, runs whatever KQL the Function plans, and
carries out the decision. All the judgement (which queries apply to this tenant, scoring,
the card, the order of containment calls) lives in `itk.api` behind the Function. That's the
same Python the local CLI and the tests run.

## Local shape (what runs on the laptop)

```mermaid
flowchart LR
  GEN["synthetic/generate.py<br/>2 tenants + ground truth"] --> K[("Kusto emulator<br/>db per tenant = workspace per tenant")]
  CLI["itk.triage<br/>(local Logic App)"] -- "itk.api.plan / score_alert" --> API["itk.api<br/>(same code as the Function)"]
  CLI -- "same KQL files" --> K
  CLI --> MG["Mock Graph<br/>(records write calls)"]
  MET["itk.metrics"] -- "naive vs tuned" --> K
  T["tests: round-trip<br/>custom details → Function == CLI"] --> API
```

**One database per tenant** copies the real topology. A missing table in a tenant really is
missing, so the code has to cope. Cross-tenant queries use `database("x")`, the local twin of
`workspace("x")`.

## Design decisions

1. **Risk and confidence are separate numbers.** Missing data never lowers risk silently. It
   lowers confidence. *Low risk + low confidence* goes to "Review (low visibility)", never to
   auto-close. This is the core idea that stops a degraded tenant from becoming a blind spot.
2. **Capability probe first.** The playbook asks the workspace what it ingests
   (`enrichment/_capability_probe.kql`: tables from `Usage`, plus whether P2 risk fields are
   *populated*). It only runs enrichments whose required tables exist, and the card lists what
   was skipped. Capability means "the column has data", not "the table exists".
3. **Evidence before containment.** The snapshot covers the SP object, delegated grants,
   app-role assignments, the alert, enrichment results and the score. It is written *before*
   any destructive call. The local CLI also writes a SHA-256 manifest; the playbook does not
   hash (see Known limitations). Disabling, not deleting, the SP keeps the object for
   investigation.
4. **Separation of read and write identities.** Enrichment runs on read-only permissions.
   Containment permissions are only used after a human clicks Contain, or when a tenant has
   explicitly opted into auto-contain at very high risk *and* confidence.
5. **No hardcoded IDs.** Everything tenant-specific comes from the `TenantConfig` watchlist.
6. **Single source of truth.** Rule queries live once, in the Sentinel YAML. Enrichment KQL
   lives once, in `enrichment/`. Scoring lives once, in `itk/scoring.py`, which runs locally
   and as the Function.
7. **`_GetWatchlist` portability.** Queries only use `SearchKey` and `WatchlistItem`, so the
   same KQL runs in Sentinel and against the emulator. Locally, a small stored function stands
   in for `_GetWatchlist`.
8. **Thin playbook, thick Function.** Logic Apps are good at connectors and approvals and bad at
   logic you can test. So `/plan` decides which queries to run, and `/score` does the scoring,
   the card and the ordered containment plan. The playbook just loops and calls.
9. **Custom details are a contract.** Each tuned rule puts every field triage needs in
   `customDetails`, so the playbook never re-queries. An integration test wraps real alert rows
   the way Sentinel does (lists of strings) and proves the Function gets the same risk and
   verdict as the CLI.
10. **A failure is not "nothing found".** If a Graph lookup or an enrichment query errors
    (throttling, consent, schema drift), the playbook records it. Signals that needed that
    result are *unavailable* (lower confidence), and the Function caps the outcome: never
    auto-benign, never auto-contain. If the playbook fails before it can score, it says so on
    the incident and ends the run as failed.
11. **One definition, three instances.** The same workflow deploys once per detection (a Bicep
    loop with a `detection` parameter). Only OAuth can reach the containment branch, and only
    where the customer consented to the containment app.
12. **Tested without a tenant.** A static lint test checks every `runAfter`, action reference
    and parameter in the workflow, and that every field the playbook reads from `/score` exists.
    It caught a real `canContain` / `can_contain` mismatch on its first run.

## Known limitations

- **One alert per incident is triaged.** The playbook runs when an incident is created and
  reads its first alert. If the incident already holds more, the card and comment say how many
  were not triaged, the verdict is capped, and "Benign" will not close it. Alerts grouped into
  the incident *after* the run are not triaged or flagged at all.
- **Cloud evidence is not hashed.** Logic Apps has no built-in SHA-256, so the playbook relies
  on the versioned container. Add a time-based immutability policy, or hash in the Function,
  before using it as forensic evidence. Neither snapshot copies raw audit events.
- **Graph results are read one page deep.** `@odata.nextLink` is not followed for delegated
  grants or app-role assignments.
- **The failure comment covers triage, not response.** A failure while posting the triage
  comment, writing evidence or acting on a decision shows in the Logic App run history only.
- **Impossible travel** compares consecutive successful sign-ins only, needs geo-IP more than
  300 km apart (including for session replay), and trusts any compliant later device.
- **Password spray** from a trusted network that still alerts treats a sign-in on a compliant
  device as the real user, so an attacker working from a compromised compliant device inside
  that network isn't counted as an accepted account (the spray still alerts, and the account
  still appears in the per-account table for its failed attempts).

## Multi-tenant design

- **Lighthouse covers Azure RBAC, not Graph.** The MSSP can read customer workspaces and run
  playbooks through Azure Lighthouse. Graph calls into a customer's Entra directory need an
  identity that the *customer tenant* has consented to: a multi-tenant app registration owned
  by the MSSP, using certificate auth from Key Vault. (GDAP is the partner-centre alternative.)
- **Permissions per customer tenant (Graph application permissions):**
  - Enrich: `Application.Read.All`, `DelegatedPermissionGrant.Read.All` (or
    `Directory.Read.All`), `AuditLog.Read.All`
  - Contain: `Application.ReadWrite.All` (disable SP), `DelegatedPermissionGrant.ReadWrite.All`,
    `AppRoleAssignment.ReadWrite.All`, `User.RevokeSessions.All`
  - `Application.ReadWrite.All` is powerful. It's the reason containment is a
    separate app registration, which a customer can decline. The playbook then degrades to
    "recommend actions".
- **TenantConfig watchlist** has one row per tenant: workspace, Graph client ID, Key Vault
  secret name, auto-contain opt-in, approval channel. See `watchlists/tenant_config.csv`.
