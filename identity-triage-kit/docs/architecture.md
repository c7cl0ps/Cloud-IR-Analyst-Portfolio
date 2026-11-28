# Architecture

## Production shape (Microsoft Sentinel, MSSP)

```mermaid
flowchart LR
  subgraph CT["Customer tenant (one per client)"]
    LA[("Log Analytics + Sentinel<br/>tables vary per tenant")]
    RULE["Analytic rule<br/>(tuned KQL)"]
    APP["MSSP multi-tenant app reg<br/>(consented per tenant)"]
    LA --> RULE
  end
  subgraph MSSP["MSSP tenant"]
    PB["Logic App playbook<br/>OAuthConsent-Triage"]
    CFG[("Watchlist: TenantConfig")]
    KV["Key Vault<br/>app cert"]
    FN["Function: score()"]
    TEAMS["Teams adaptive card<br/>Contain / Benign / Escalate"]
    EV[("Evidence storage<br/>(hash manifest)")]
  end
  RULE -- "incident (Lighthouse)" --> PB
  PB --> CFG
  PB -- "KQL: capability probe + enrichment" --> LA
  PB -- "cert" --> KV
  PB -- "Graph: SP, grants (read)" --> APP
  PB --> FN --> PB
  PB --> TEAMS
  TEAMS -- "Contain" --> PB
  PB -- "1 snapshot" --> EV
  PB -- "2 disable SP · 3 delete grants · 4 revoke sessions" --> APP
```

## Local shape (what runs on the laptop)

```mermaid
flowchart LR
  GEN["synthetic/generate.py<br/>3 tenants + ground truth"] --> K[("Kusto emulator<br/>db per tenant = workspace per tenant")]
  CLI["itk.triage (stands in for Logic App)"] -- "same KQL files" --> K
  CLI --> MG["Mock Graph<br/>(records write calls)"]
  CLI --> SC["itk.scoring<br/>(same code as the Function)"]
  CLI --> CARD["Adaptive card JSON"]
  MET["itk.metrics"] -- "naive vs tuned" --> K
```

**One database per tenant** copies the real topology. A missing table in a tenant really is
missing, so the code has to cope. Cross-tenant queries use `database("x")`, the local twin of
`workspace("x")`.

## Design decisions

1. **Risk and confidence are separate numbers.** Missing data never lowers risk silently. It
   lowers confidence. *Low risk + low confidence* goes to "Review (low visibility)", never to
   auto-close. This is the core idea that stops a degraded tenant from becoming a blind spot.
2. **Capability probe first.** The playbook asks the workspace what it ingests
   (`Usage | distinct DataType`) and only runs enrichments whose required tables exist. The
   card lists what was skipped.
3. **Evidence before containment.** The snapshot covers the SP object, grants, role
   assignments, audit events and the score. It is written and hashed *before* any destructive
   call. Disabling, not deleting, the SP keeps the object for investigation.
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
