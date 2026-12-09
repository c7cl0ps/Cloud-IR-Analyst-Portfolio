# Identity Triage Kit

> Tuned detections and triage automation for three of the noisiest Microsoft Entra alerts in an
> organisation's own SOC: **OAuth consent and application permissions**, **password spray** and
> **impossible travel**. The triage says how risky an alert looks *and* how much it could see.

**Status:** ✅ Phases 1–3 built: three detections run end-to-end locally on the Kusto emulator, and
the Sentinel packaging (analytic rules, playbook, scoring Function, Bicep) is complete,
statically tested, and the Bicep compiles with zero warnings. 🚧 Not yet deployed to a live
tenant ([deployment runbook](docs/deploy.md)).

**Headline (synthetic, one fictional organisation, 7 days):**

| | Alerts naive → tuned | False positives | Attacks caught |
|---|---|---|---|
| OAuth consent / app permissions | 19 → 5 | 16 → 1 | **2/3 → 3/3** (catches an application permission granted with no consent event) |
| Password spray | 4 → 3 | 3 → 0 | **1/3 → 3/3** (catches the low-and-slow and the residential-proxy spray) |
| Impossible travel | 7 → 4 | 4 → 0 | **3/4 → 4/4** (catches a slow cookie replay with sign-ins in between) |

Password-spray triage hands the analyst **one table, one row per targeted account, worst first**
(81 targeted accounts → 8 that need a human). With the optional log sources switched off, every
alert still fires and every attack still scores Contain; confidence drops, and the card says
which checks it couldn't run.

<!-- TODO: link the 2-minute demo video here -->

## The problem

These three alerts are high-volume in any Entra-heavy SOC, and they share three failure modes:

1. **Naive rules alert on the event, not the context.** The rule fires on "a consent
   happened", "lots of failures from one IP" or "two far-apart sign-ins". That buries the
   analyst in benign noise: office NATs, VPN egress, popular verified apps. Worse, it misses
   the attack that doesn't look like the event: a spray that rotates IPs, an application
   permission granted with no consent prompt, a stolen cookie replayed hours later.
2. **The SOC can't always see everything.** Every Microsoft 365 organisation can send sign-in,
   audit and mailbox audit logs to Sentinel. Service-principal sign-ins, Graph activity logs
   and Entra ID P2 risk data need extra licences or ingestion budget, so many organisations
   run without some of them, or have them for part of the year. A playbook that assumes every
   table exists either breaks, or silently reports "no suspicious activity" when it simply
   couldn't look.
3. **Spray alerts hand the analyst a list, not an answer.** "44 users targeted" means opening
   44 users. The triage should say which accounts were compromised, which passwords were right,
   who got locked out, and who needs nothing.

## What this does

| | Naive | Tuned | Triage automation |
|---|---|---|---|
| OAuth | every consent | high-risk scopes (case-insensitive) or admin consent, **plus application permissions granted directly**; approved apps excluded **only for their approved scopes** | Publisher, reply URL, scopes, grant type, prevalence in the org, SP sign-ins, mailbox activity (Graph activity logs *or* the Exchange mailbox audit), granting user's risk. Then **risk + confidence**, an approval card, and on Contain: evidence snapshot, disable SP, remove grants and app roles, revoke sessions |
| Password spray | ≥10 failures per IP | distinct users per IP, per hosting ASN, **or per user agent across IPs no managed device has used** (residential proxies); minus trusted egress with a high success rate; flags `50074/50076` (password was right) and legacy-auth success | **Per-account triage table**: one row per targeted account with outcome (signed in / password valid / locked out / failed only), attempts, clients, and what happened next (new-country or hosting sign-ins, MFA registered), sorted worst first. Plus inbox/forwarding rules created by compromised accounts. Response steps grouped by outcome |
| Impossible travel | >500 km/h between sign-ins | >900 km/h (500 from a hosting or legacy-auth leg), minus VPN / mobile, minus pairs whose later leg is a compliant device; **always** alerts on a session used >300 km from where it was issued, at any speed, even with sign-ins in between | New country/ASN for the user, MFA registered or inbox rule created within 4h, Entra ID Protection risk where licensed. Recommend-only card: revoke sessions (a reset alone doesn't kill a stolen cookie), remove the rogue MFA method and inbox rule |

## See it

- **Interactive showcase:** [c7cl0ps.github.io/Cloud-IR-Analyst-Portfolio/identity-triage-kit/](https://c7cl0ps.github.io/Cloud-IR-Analyst-Portfolio/identity-triage-kit/).
  Naive vs tuned KQL side by side, each rule's real results, and the playbook's score, reasoning
  and approval card for every tuned alert, scored with and without the optional log sources.
  Generated from a real run by `tools/build_showcase.py`.
- **The KQL:**

  | Detection | Naive | Tuned | Enrichment |
  |---|---|---|---|
  | OAuth consent | [naive.kql](detections/oauth_consent/naive.kql) | [tuned.kql](detections/oauth_consent/tuned.kql) | [enrichment/oauth_consent/](enrichment/oauth_consent/) |
  | Password spray | [naive.kql](detections/password_spray/naive.kql) | [tuned.kql](detections/password_spray/tuned.kql) | [enrichment/password_spray/](enrichment/password_spray/) |
  | Impossible travel | [naive.kql](detections/impossible_travel/naive.kql) | [tuned.kql](detections/impossible_travel/tuned.kql) | [enrichment/impossible_travel/](enrichment/impossible_travel/) |

  The `.kql` files are generated from the rule YAML (the deployable source of truth) by `tools/build_sentinel.py`.

## The organisation and its logs

One fictional organisation, **Harbourline Group**: offices in Auckland and Sydney, one Entra
tenant, one Sentinel workspace, 100 users (`synthetic/tenants.yaml`).

| Source | Tier | Why it matters here |
|---|---|---|
| `SigninLogs`, `AuditLogs` | baseline | every rule runs on these alone |
| `OfficeActivity` (Microsoft 365 connector, free to ingest) | baseline | mailbox access and sends by an app, inbox/forwarding rules after a takeover |
| `AADServicePrincipalSignInLogs` | optional | did the consented app actually sign in? |
| `MicrosoftGraphActivityLogs` | optional | what the app did through Graph (mail, files) |
| Entra ID P2 risk fields | optional | `RiskLevelDuringSignIn` is `hidden` without P2 |

The lab ingests everything. The generator also writes the **same week with the optional sources
off** (database `harbourline_baseline`), so triage can be compared both ways. Risk and
confidence stay separate numbers, and the capability probe stays, because a single organisation
still lacks licences or tables, loses a diagnostic setting, or turns a table on mid-year.

## Results (synthetic lab)

<!-- Generated by `python -m itk.metrics`. Never paste real numbers from work. -->
See [docs/metrics.md](docs/metrics.md).

## Design rationale

- **Three alerts, one in depth.** OAuth gets the full treatment (enrichment, scoring,
  approval, containment). Password spray and impossible travel get tuned detections and scoring,
  with containment kept to recommended steps, because their response is mostly "revoke
  sessions, reset, block the source", which an analyst approves rather than a playbook improvises.
- **Offline-first.** Everything runs locally against a Kusto emulator with synthetic
  Sentinel-schema data, so detections and playbook logic are tested without a tenant. The same
  KQL and definitions deploy to Sentinel unchanged.
- **Ingestion-aware by design.** Missing data lowers confidence, never risk, and is listed on
  the card. That's where naive automation fails silently.
- **Managed identities, read and write apart.** Graph reads use each playbook's own identity;
  the Graph write roles sit on a separate identity that only the containment calls use.
- **Deliberately out of scope:** cross-cloud (AWS) detections (see the AWS lab in this repo), AI
  workload abuse, attack-path visualisation, and multi-tenant (MSSP) operation (see
  [scaling to multiple tenants](docs/architecture.md#scaling-to-multiple-tenants)).

## Architecture

See [docs/architecture.md](docs/architecture.md) for the diagram and design decisions.

## ATT&CK coverage

See [docs/attack-mapping.md](docs/attack-mapping.md) and the generated [ATT&CK Navigator layer](docs/attack-navigator-layer.json).

## Run it locally

```powershell
cd identity-triage-kit
docker compose -f kusto/docker-compose.yml up -d     # Kusto emulator on :8080
python -m itk.load                                    # generate the synthetic org (both profiles) and load it
python -m itk.triage oauth                            # detect, enrich, score, write approval cards
python -m itk.triage oauth --profile baseline         # same alerts, optional log sources switched off
python -m itk.triage oauth --decision contain         # + evidence snapshot and containment plan (dry run)
python -m itk.triage spray                            # password spray (recommend-only cards)
python -m itk.triage travel                           # impossible travel (recommend-only cards)
python -m itk.metrics                                 # naive vs tuned against ground truth
python tools/build_showcase.py                        # regenerate the showcase page (index.html)
python -m unittest discover -s tests -t .              # 110 tests; 33 need the emulator, 2 the Bicep CLI
```

## Deploy to Microsoft Sentinel

`infra/main.bicep` deploys the lab end-to-end:
- the workspace and Sentinel;
- the three tuned **analytic rules**, generated from the YAML by `tools/build_sentinel.py`;
- the two **watchlists** (approved apps with their approved scopes, network classification);
- the scoring **Function** (`/plan`, `/score`, packaged by `tools/build_function.py`);
- one **playbook** instance per detection, from a single workflow definition;
- **automation rules** routing each rule's incidents to its playbook;
- a user-assigned **containment identity** (Graph write roles), separate from the playbooks' own;
- a versioned **evidence** container;
- least-privilege role assignments.

Org settings (`containmentEnabled` for recommend-only, `allowAutoContain`) are playbook
parameters, mirrored in `config/org.yaml` for the local run; a test keeps them in step.
Step-by-step instructions, the Graph app-role grants, costs and the honest "still to verify"
list are in [docs/deploy.md](docs/deploy.md).

## Repo map

```
detections/   Sentinel analytic rules (YAML, the source of truth) + generated .kql copies for reading
enrichment/   Parameterised KQL used by both the local runner and the Logic App
scoring/      Risk/confidence models (YAML): weights, data requirements, verdict bands
itk/          Python: api (plan/score), detections registry, scoring, cards, containment, Kusto client, CLI
functions/    Azure Function: HTTP binding + handlers over itk.api (custom-detail normalisation)
tools/        build_sentinel.py (rules/watchlists/ATT&CK layer), build_function.py, build_showcase.py
synthetic/    Generator for one fictional organisation's Sentinel-schema logs, with ground truth
config/       The org's response settings for the local run (org.yaml)
watchlists/   Example watchlists (approved apps, network classification)
playbooks/    ITK-Triage Logic App definition (one, deployed per detection)
infra/        Bicep + generated/analytic_rules.json
docs/         Architecture, deploy runbook, ATT&CK mapping + layer, metrics
```

## Disclaimer

The organisation, users, apps, IPs (RFC 5737 documentation ranges) and ASNs (private-use range)
are fictional. No employer code, configuration or client data was used.
