# Live deployment runbook (one trial tenant)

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

**Baseline (the rules need only these):**

- Entra admin center → Monitoring → Diagnostic settings → send **AuditLogs** and
  **SignInLogs** to the workspace Bicep creates.
- Sentinel → Content hub → **Microsoft 365** solution → enable the Office 365 connector for
  **Exchange**. That fills `OfficeActivity`, the mailbox audit (`MailItemsAccessed`, `Send`,
  `New-InboxRule`). Mailbox auditing is on by default; `MailItemsAccessed` needs the Purview
  Audit tier your trial licence includes.

**Optional (better triage, more cost):**

- **ServicePrincipalSignInLogs** and **MicrosoftGraphActivityLogs** in the same Entra
  diagnostic setting.
- The Entra ID P2 trial from step 1 populates the risk fields.

To show the baseline profile live, leave the optional sources off at first: the alerts are the
same, and the card lists what it couldn't check.

## 3. Graph permissions for the playbooks (managed identities, no app registration)

Everything lives in one tenant, so there's no app registration, secret or certificate. Bicep
creates:

- a **system-assigned identity** on each playbook. It gets Graph **read** roles for enrichment;
- one **user-assigned identity** (output `containIdentityPrincipalId`), attached only to the
  OAuth playbook. It gets Graph **write** roles for containment.

Managed identities can't be given Graph application roles in the portal. Grant them with the
script below after the first deploy (step 4), as a Privileged Role Administrator or Global
Administrator. This is the admin-consent step, so you run it yourself:

```powershell
$rg = 'rg-itk-lab'
$graphSp = az ad sp show --id 00000003-0000-0000-c000-000000000000 --query id -o tsv
function Grant-GraphRole($principalId, $roleName) {
  $roleId = az ad sp show --id 00000003-0000-0000-c000-000000000000 --query "appRoles[?value=='$roleName'].id" -o tsv
  $body = @{ principalId = $principalId; resourceId = $graphSp; appRoleId = $roleId } | ConvertTo-Json -Compress
  $body | Out-File -Encoding ascii grant.json
  az rest --method POST --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$graphSp/appRoleAssignedTo" --body '@grant.json' --headers 'Content-Type=application/json'
}

# Read roles: the OAuth playbook's own identity (the other two playbooks don't call Graph)
$readId = az resource show -g $rg -n itk-triage-oauth-consent --resource-type Microsoft.Logic/workflows --query identity.principalId -o tsv
'Application.Read.All','DelegatedPermissionGrant.Read.All' | ForEach-Object { Grant-GraphRole $readId $_ }

# Write roles: the containment identity only
$writeId = az deployment group show -g $rg -n main --query properties.outputs.containIdentityPrincipalId.value -o tsv
'Application.ReadWrite.All','DelegatedPermissionGrant.ReadWrite.All','AppRoleAssignment.ReadWrite.All','User.RevokeSessions.All' |
  ForEach-Object { Grant-GraphRole $writeId $_ }
Remove-Item grant.json
```

To turn containment off later without redeploying, remove the containment identity's role
assignments (or redeploy with `containmentEnabled=false`). The playbook then recommends the
steps instead of calling Graph.

## 4. Deploy

```powershell
az group create -n rg-itk-lab -l australiaeast
$sentinelSp = az ad sp show --id 98785600-1bb7-4fb9-b9fa-19afe2c8a360 --query id -o tsv
az deployment group create -g rg-itk-lab -f infra/main.bicep -p sentinelAutomationPrincipalId=$sentinelSp deployPlaybooks=false
az functionapp deployment source config-zip -g rg-itk-lab -n <func-name> --src dist/function.zip
az deployment group create -g rg-itk-lab -f infra/main.bicep -p sentinelAutomationPrincipalId=$sentinelSp containmentEnabled=false
```

Then run the role script in section 3. Redeploy without `containmentEnabled=false` once the
containment identity holds its write roles. Until then a Contain click posts the steps for an
Entra admin instead of calling Graph.

There are two passes because the playbooks need the Function's host key, which only exists
once code is published. Then authorise the Teams connection once in the portal.

## 5. Make an incident happen

- **OAuth, consent phishing (the demo):** register an *unverified* multi-tenant app in a second
  free tenant (the attacker's), ask for `Mail.Read Mail.Send offline_access`, and consent to it
  as a test user. The rule runs hourly. Use *Run query now* on the rule to speed things up.
- **OAuth, application permission:** in the trial tenant, register an app, add the
  **application** permission `Mail.Read`, and grant admin consent. That writes
  `Add app role assignment to service principal`, which the tuned rule catches with
  `GrantType = application`. Containment deletes app-role assignments as well as grants.
- **OAuth, approved app asking for more:** add an app to `watchlists/approved_apps.csv` with
  `ApprovedScopes` of `User.Read`, rebuild and redeploy the watchlist, then consent to it with
  `Mail.ReadWrite`. Only the unapproved scope raises the alert.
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

Also delete the app registrations (including the attacker tenant's app) and test users, and cancel any trials you don't need.

## Expected cost

| Item | Cost |
|---|---|
| Sentinel + Log Analytics (31-day free trial, 1 GB/day cap set in Bicep) | $0 |
| Logic Apps Consumption (a few runs × ~30 actions) | < $0.05 |
| Function (Consumption free grant) | $0 |
| Storage, App Insights | cents |
| **Total** | **≈ $0 inside the free credit; under NZD 10 if it runs past the trial** |

## Known things to verify in the trial (listed honestly)

- The Teams "post card and wait" connector path and response shape (`data.decision`).
- The custom-detail key length limit, and how Sentinel stringifies booleans and arrays.
  `normalize_alert` handles both forms.
- Whether `listKeys` on the Function host works in a single pass (that's why there are two passes).
- Whether the Logic App HTTP action accepts `ManagedServiceIdentity` authentication with the
  user-assigned identity (`containIdentityId`) as written.
- How long a new Graph role grant to a managed identity takes to apply (tokens are cached, so
  allow up to an hour).
- The Linux Consumption plan's availability in your region. Fall back to Flex Consumption.
