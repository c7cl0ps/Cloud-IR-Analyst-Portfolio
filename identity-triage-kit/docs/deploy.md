# Live deployment runbook (trial tenant)

Goal: deploy once, see one real incident flow through, record the demo, tear it all down.
Budget: a free Azure account's credit, plus the Sentinel 31-day free trial on a new workspace.

> **You do these steps yourself:** creating the Azure account and any trials, entering card and
> phone details, accepting terms, and granting admin consent. Never use a work tenant.

## 0. Before you start (on the laptop)

```powershell
python -m unittest discover -s tests -t .     # all green, emulator running
python tools/build_sentinel.py                # regenerate rules + watchlists
python tools/build_function.py                # dist/function.zip
```

The Bicep CLI is installed (winget). `python -m unittest tests.test_bicep` compiles
`infra/main.bicep` and fails on any warning, so run it before spending trial time. You'll
still need the **Azure CLI** (`winget install Microsoft.AzureCLI`) for the deploy commands below.

## 1. Tenant and licences

1. Create a free Azure account. That gives you a new Entra tenant and a subscription.
2. In the Entra admin center, start an **Entra ID P2 trial**. Without it there's no risk data,
   and that's fine: the kit degrades, and that's part of the demo.
3. Create 3–5 test users. Optionally start a Teams trial for the approval card. If Teams isn't
   available, swap `Post_card_and_wait` for Office 365 "Send approval email". It's the same
   pattern.

## 2. Diagnostic settings (the data)

Entra admin center → Monitoring → Diagnostic settings → send **AuditLogs**, **SignInLogs**,
**ServicePrincipalSignInLogs** (and **MicrosoftGraphActivityLogs** if offered) to the workspace
Bicep creates. To show degradation live, leave one out.

## 3. Graph app (the "MSSP multi-tenant app")

1. App registrations → New → **Accounts in any organizational directory** (multi-tenant).
2. Certificate: create it in Key Vault (`az keyvault certificate create ...`) and upload the
   public part to the app. The playbook reads the PFX from Key Vault, so no secret ever sits
   in the Logic App.
3. Application permissions, then **grant admin consent**:
   - Enrich: `Application.Read.All`, `DelegatedPermissionGrant.Read.All` (or `Directory.Read.All`)
   - Contain: `Application.ReadWrite.All`, `DelegatedPermissionGrant.ReadWrite.All`,
     `User.RevokeSessions.All`
4. Put the app's client ID, tenant ID and workspace name/ID into `watchlists/tenant_config.csv`
   (one row), then rerun `python tools/build_sentinel.py`.

## 4. Deploy

```powershell
az group create -n rg-itk-lab -l australiaeast
$sentinelSp = az ad sp show --id 98785600-1bb7-4fb9-b9fa-19afe2c8a360 --query id -o tsv
az deployment group create -g rg-itk-lab -f infra/main.bicep -p sentinelAutomationPrincipalId=$sentinelSp deployPlaybooks=false
az functionapp deployment source config-zip -g rg-itk-lab -n <func-name> --src dist/function.zip
az deployment group create -g rg-itk-lab -f infra/main.bicep -p sentinelAutomationPrincipalId=$sentinelSp
```

There are two passes because the playbooks need the Function's host key, which only exists
once code is published. Then authorise the Teams connection once in the portal.

## 5. Make an incident happen

- **OAuth (the demo):** register a second, *unverified* multi-tenant app in a second free
  tenant, ask for `Mail.Read Mail.Send offline_access`, and consent to it as a test user. The
  rule runs hourly. Use *Run query now* on the rule to speed things up.
- **Spray:** a handful of wrong-password sign-ins for 10+ test users from one machine. Keep it
  modest, because smart lockout is real.
- **Travel:** sign in as a test user from your laptop, then from a phone on mobile data with
  a VPN exiting overseas.

## 6. Record a short demo

Capture: the incident, the triage comment, the Teams card, the Contain click, the evidence
blob, the SP showing *disabled* in Entra, and the grant gone.

## 7. Tear down (same day)

```powershell
az group delete -n rg-itk-lab --yes
```

Also delete the app registrations and test users, and cancel any trials you don't need.

## Expected cost

| Item | Cost |
|---|---|
| Sentinel + Log Analytics (31-day free trial, 1 GB/day cap set in Bicep) | $0 |
| Logic Apps Consumption (a few runs × ~30 actions) | < $0.05 |
| Function (Consumption free grant) | $0 |
| Storage, Key Vault, App Insights | cents |
| **Total** | **≈ $0 inside the free credit; under NZD 10 if it runs past the trial** |

## Known things to verify in the trial (listed honestly)

- The Teams "post card and wait" connector path and response shape (`data.decision`).
- The custom-detail key length limit, and how Sentinel stringifies booleans and arrays.
  `normalize_alert` handles both forms.
- Whether `listKeys` on the Function host works in a single pass (that's why there are two passes).
- The Linux Consumption plan's availability in your region. Fall back to Flex Consumption.
