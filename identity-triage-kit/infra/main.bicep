// Identity Triage Kit: deployment for ONE organisation (an internal SOC). One workspace, one
// Entra tenant: rules, watchlists, playbooks, the scoring Function and the evidence store all
// live together. Graph calls use managed identities, so there is no app registration, client
// secret or certificate to manage. (Scaling to many tenants: see docs/architecture.md.)
//
// STATUS: compiles + lints with zero warnings (tests/test_bicep.py). Not yet deployed.
//   python tools/build_sentinel.py            # regenerate rules/watchlists first
//   az bicep build --file infra/main.bicep
//   az group create -n rg-itk-lab -l australiaeast
//   az deployment group create -g rg-itk-lab -f infra/main.bicep -p sentinelAutomationPrincipalId=<id>
//   python tools/build_function.py && az functionapp deployment source config-zip -g rg-itk-lab -n <func> --src dist/function.zip
//   Then grant the Graph app roles (docs/deploy.md section 3) and authorise the Teams connection once.
// Tear down after recording:  az group delete -n rg-itk-lab

@description('Short prefix for resource names')
param prefix string = 'itk'
param location string = resourceGroup().location

@description('Object ID of the "Azure Security Insights" service principal in your tenant (appId 98785600-1bb7-4fb9-b9fa-19afe2c8a360): az ad sp show --id 98785600-1bb7-4fb9-b9fa-19afe2c8a360 --query id -o tsv. Sentinel needs it to run playbooks from automation rules.')
param sentinelAutomationPrincipalId string

@description('Teams team (group) and channel IDs for the approval card')
param teamsGroupId string = ''
param teamsChannelId string = ''

@description('Organisation name shown on cards and comments')
param orgDisplay string = 'Harbourline Group (fictional)'

@description('Recommend-only fallback. false = the playbook never calls Graph write APIs; on Contain it posts the steps for an Entra admin. Keep false until the containment identity has its Graph roles.')
param containmentEnabled bool = true

@description('Contain without waiting for an analyst when risk and confidence clear the scoring model bar (OAuth only). Off by default: a human decides.')
param allowAutoContain bool = false

@description('Set false on the very first deploy if listKeys on the new Function fails; redeploy with true after the code is published.')
param deployPlaybooks bool = true

var suffix = uniqueString(resourceGroup().id)
var rules = loadJsonContent('generated/analytic_rules.json')

// ------------------------------------------------------------------ workspace + Sentinel
resource law 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${prefix}-law-${suffix}'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
    workspaceCapping: { dailyQuotaGb: 1 } // guard-rail against a surprise bill
  }
}

resource sentinel 'Microsoft.SecurityInsights/onboardingStates@2024-03-01' = {
  scope: law
  name: 'default'
  properties: {}
}

// ------------------------------------------------------------------ watchlists
var watchlists = [
  { alias: 'ApprovedApps', key: 'AppId', file: 'approved_apps.csv', csv: loadTextContent('../watchlists/approved_apps.csv') }
  { alias: 'NetworkClassification', key: 'ASN', file: 'network_classification.csv', csv: loadTextContent('../watchlists/network_classification.csv') }
]

resource wl 'Microsoft.SecurityInsights/watchlists@2024-03-01' = [for w in watchlists: {
  scope: law
  name: w.alias
  dependsOn: [ sentinel ]
  properties: {
    displayName: w.alias
    provider: 'Identity Triage Kit'
    source: w.file
    itemsSearchKey: w.key
    contentType: 'text/csv'
    numberOfLinesToSkip: 0
    rawContent: w.csv
  }
}]

// ------------------------------------------------------------------ analytic rules (generated from detections/*/tuned.yaml)
resource rule 'Microsoft.SecurityInsights/alertRules@2024-03-01' = [for r in rules: {
  scope: law
  name: r.id
  kind: 'Scheduled'
  dependsOn: [ sentinel, wl ]
  properties: r.properties
}]

// ------------------------------------------------------------------ containment identity
// Graph WRITE roles (disable SP, delete grants and app roles, revoke sessions) live on this
// user-assigned identity, attached only to the OAuth playbook and used only by its containment
// calls. Enrichment uses each playbook's system-assigned identity with Graph READ roles. So a
// bug or injection in the enrichment path can't reach a write permission, and removing this
// identity's roles turns containment off without redeploying anything.
resource containId 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${prefix}-id-contain'
  location: location
}

// ------------------------------------------------------------------ evidence + observability
resource st 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: '${prefix}st${take(suffix, 10)}'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    supportsHttpsTrafficOnly: true
  }
}

resource blobSvc 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: st
  name: 'default'
  properties: {
    isVersioningEnabled: true // overwrite-safe evidence; add a time-based immutability policy in production
    deleteRetentionPolicy: { enabled: true, days: 30 }
  }
}

resource evidence 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobSvc
  name: 'evidence'
  properties: { publicAccess: 'None' }
}

resource appi 'Microsoft.Insights/components@2020-02-02' = {
  name: '${prefix}-appi-${suffix}'
  location: location
  kind: 'web'
  properties: { Application_Type: 'web', WorkspaceResourceId: law.id }
}

// ------------------------------------------------------------------ scoring Function (itk.api behind HTTP)
// Linux Consumption keeps the lab at ~$0. For production consider Flex Consumption and
// identity-based AzureWebJobsStorage instead of a key.
resource plan 'Microsoft.Web/serverfarms@2023-12-01' = {
  name: '${prefix}-plan-${suffix}'
  location: location
  sku: { name: 'Y1', tier: 'Dynamic' }
  kind: 'functionapp'
  properties: { reserved: true }
}

resource func 'Microsoft.Web/sites@2023-12-01' = {
  name: '${prefix}-func-${suffix}'
  location: location
  kind: 'functionapp,linux'
  identity: { type: 'SystemAssigned' }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    siteConfig: {
      linuxFxVersion: 'Python|3.11'
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      appSettings: [
        { name: 'AzureWebJobsStorage', value: 'DefaultEndpointsProtocol=https;AccountName=${st.name};AccountKey=${st.listKeys().keys[0].value};EndpointSuffix=${environment().suffixes.storage}' }
        { name: 'FUNCTIONS_EXTENSION_VERSION', value: '~4' }
        { name: 'FUNCTIONS_WORKER_RUNTIME', value: 'python' }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: appi.properties.ConnectionString }
        { name: 'SCM_DO_BUILD_DURING_DEPLOYMENT', value: 'true' } // pip install requirements.txt on zip deploy
      ]
    }
  }
}

// ------------------------------------------------------------------ API connections
resource sentinelConn 'Microsoft.Web/connections@2016-06-01' = {
  name: '${prefix}-conn-sentinel'
  location: location
  properties: {
    displayName: 'sentinel'
    api: { id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'azuresentinel') }
    // Real property for managed-identity connections (used in Microsoft's Sentinel templates);
    // missing from Bicep's type definitions, hence the suppression.
    #disable-next-line BCP037
    parameterValueType: 'Alternative' // managed identity auth, no stored credentials
  }
}

resource teamsConn 'Microsoft.Web/connections@2016-06-01' = {
  name: '${prefix}-conn-teams'
  location: location
  properties: {
    displayName: 'teams'
    api: { id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'teams') }
    // OAuth connection: authorise once in the portal after deploy (a person signs in).
  }
}

// ------------------------------------------------------------------ playbooks: one definition, one instance per detection
var definition = loadJsonContent('../playbooks/ITK-Triage/workflow.json')

resource playbook 'Microsoft.Logic/workflows@2019-05-01' = [for r in rules: if (deployPlaybooks) {
  name: '${prefix}-triage-${replace(r.detection, '_', '-')}'
  location: location
  // Only the OAuth playbook can contain, so only it carries the containment identity.
  identity: r.detection == 'oauth_consent'
    ? { type: 'SystemAssigned, UserAssigned', userAssignedIdentities: { '${containId.id}': {} } }
    : { type: 'SystemAssigned' }
  properties: {
    state: 'Enabled'
    definition: definition
    parameters: {
      '$connections': { value: {
        azuresentinel: {
          connectionId: sentinelConn.id
          connectionName: sentinelConn.name
          id: sentinelConn.properties.api.id
          connectionProperties: { authentication: { type: 'ManagedServiceIdentity' } }
        }
        teams: {
          connectionId: teamsConn.id
          connectionName: teamsConn.name
          id: teamsConn.properties.api.id
        }
      } }
      detection: { value: r.detection }
      functionBaseUrl: { value: 'https://${func.properties.defaultHostName}' }
      functionKey: { value: deployPlaybooks ? listKeys('${func.id}/host/default', '2023-12-01').functionKeys.default : '' }
      workspaceId: { value: law.properties.customerId }
      orgDisplay: { value: orgDisplay }
      allowAutoContain: { value: allowAutoContain }
      containmentEnabled: { value: containmentEnabled }
      containIdentityId: { value: containId.id }
      evidenceContainerUrl: { value: '${st.properties.primaryEndpoints.blob}${evidence.name}' }
      teamsGroupId: { value: teamsGroupId }
      teamsChannelId: { value: teamsChannelId }
      // Single source of truth: the same .kql files the local runner and tests execute.
      q_capability_probe: { value: loadTextContent('../enrichment/_capability_probe.kql') }
    }
  }
}]

// ------------------------------------------------------------------ automation rules: incident from rule X -> playbook X
resource automation 'Microsoft.SecurityInsights/automationRules@2024-03-01' = [for (r, i) in rules: if (deployPlaybooks) {
  scope: law
  name: guid(law.id, r.id, 'itk-automation')
  dependsOn: [ rbacSentinelRunsPlaybooks ]
  properties: {
    displayName: 'ITK: triage ${r.detection}'
    order: 10 + i
    triggeringLogic: {
      isEnabled: true
      triggersOn: 'Incidents'
      triggersWhen: 'Created'
      conditions: [ {
        conditionType: 'Property'
        conditionProperties: {
          propertyName: 'IncidentRelatedAnalyticRuleIds'
          operator: 'Contains'
          propertyValues: [ rule[i].id ]
        }
      } ]
    }
    actions: [ {
      order: 1
      actionType: 'RunPlaybook'
      actionConfiguration: { tenantId: subscription().tenantId, logicAppResourceId: playbook[i].id }
    } ]
  }
}]

// ------------------------------------------------------------------ least-privilege RBAC
var roles = {
  logAnalyticsReader: '73c42c96-874c-492b-b04d-ab87d138a893'
  sentinelResponder: '3e150937-b8fe-4cfb-8069-0eaf05ecd056'
  storageBlobDataContributor: 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
  sentinelAutomationContributor: 'f4c81013-99ee-4d62-a7ee-b3f1f648599a'
}

// Sentinel itself must be allowed to trigger playbooks in this resource group.
resource rbacSentinelRunsPlaybooks 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, sentinelAutomationPrincipalId, roles.sentinelAutomationContributor)
  properties: {
    principalId: sentinelAutomationPrincipalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.sentinelAutomationContributor)
  }
}

// Every playbook: read logs, comment on/update incidents.
resource rbacLaw 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (r, i) in rules: if (deployPlaybooks) {
  scope: law
  name: guid(law.id, r.id, roles.logAnalyticsReader)
  properties: {
    principalId: playbook[i]!.identity.principalId // same deployPlaybooks condition, so never null here
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.logAnalyticsReader)
  }
}]

resource rbacResponder 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (r, i) in rules: if (deployPlaybooks) {
  scope: law
  name: guid(law.id, r.id, roles.sentinelResponder)
  properties: {
    principalId: playbook[i]!.identity.principalId // same deployPlaybooks condition, so never null here
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.sentinelResponder)
  }
}]

// Only the OAuth playbook writes evidence. Graph app roles are not Azure RBAC: grant them after
// deploy with the script in docs/deploy.md (read roles to the OAuth playbook, write roles to containId).
resource rbacEvidence 'Microsoft.Authorization/roleAssignments@2022-04-01' = [for (r, i) in rules: if (deployPlaybooks && r.detection == 'oauth_consent') {
  scope: evidence
  name: guid(evidence.id, r.id, roles.storageBlobDataContributor)
  properties: {
    principalId: playbook[i]!.identity.principalId // same deployPlaybooks condition, so never null here
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.storageBlobDataContributor)
  }
}]

output workspaceId string = law.properties.customerId
output functionHost string = func.properties.defaultHostName
output containIdentityPrincipalId string = containId.properties.principalId
output playbookNames array = [for r in rules: '${prefix}-triage-${replace(r.detection, '_', '-')}']
