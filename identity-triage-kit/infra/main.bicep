// Identity Triage Kit: lab deployment (one workspace standing in for the MSSP side).
// STATUS: scaffold, not yet compiled or deployed (Phase 3 / live-trial week).
//   az bicep build --file infra/main.bicep
//   az deployment group create -g rg-itk-lab -f infra/main.bicep
// Tear down after recording: az group delete -n rg-itk-lab

@description('Short prefix for resource names')
param prefix string = 'itk'
param location string = resourceGroup().location

@description('URL of the scoring Function (deployed separately in Phase 3)')
@secure()
param scoringFunctionUrl string = ''

var suffix = uniqueString(resourceGroup().id)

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

resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: '${prefix}-kv-${take(suffix, 8)}'
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 7
  }
}

// TenantConfig watchlist (one row per customer). Uploaded from watchlists/tenant_config.csv.
resource tenantConfig 'Microsoft.SecurityInsights/watchlists@2024-03-01' = {
  scope: law
  name: 'TenantConfig'
  dependsOn: [ sentinel ]
  properties: {
    displayName: 'TenantConfig'
    provider: 'Identity Triage Kit'
    source: 'tenant_config.csv'
    itemsSearchKey: 'WorkspaceName'
    contentType: 'text/csv'
    numberOfLinesToSkip: 0
    rawContent: loadTextContent('../watchlists/tenant_config.csv')
  }
}

resource sentinelConn 'Microsoft.Web/connections@2016-06-01' = {
  name: '${prefix}-conn-sentinel'
  location: location
  properties: {
    displayName: 'sentinel'
    api: { id: subscriptionResourceId('Microsoft.Web/locations/managedApis', location, 'azuresentinel') }
    parameterValueType: 'Alternative' // managed identity auth
  }
}

resource playbook 'Microsoft.Logic/workflows@2019-05-01' = {
  name: '${prefix}-OAuthConsent-Triage'
  location: location
  identity: { type: 'SystemAssigned' }
  properties: {
    state: 'Enabled'
    definition: loadJsonContent('../playbooks/OAuthConsent-Triage/workflow.json')
    parameters: {
      '$connections': { value: { azuresentinel: {
        connectionId: sentinelConn.id
        connectionName: sentinelConn.name
        id: sentinelConn.properties.api.id
        connectionProperties: { authentication: { type: 'ManagedServiceIdentity' } }
      } } }
      msspWorkspaceId: { value: law.properties.customerId }
      scoringFunctionUrl: { value: scoringFunctionUrl }
      keyVaultName: { value: kv.name }
      // Single source of truth: the playbook runs the exact .kql files the local runner tests.
      q_capability: { value: 'Usage | where TimeGenerated > ago(7d) | distinct DataType' }
      q_tenant_prevalence: { value: loadTextContent('../enrichment/oauth_consent/tenant_prevalence.kql') }
      q_cross_tenant_prevalence: { value: loadTextContent('../enrichment/oauth_consent/cross_tenant_prevalence.kql') }
      q_sp_signins: { value: loadTextContent('../enrichment/oauth_consent/sp_signins.kql') }
      q_graph_activity: { value: loadTextContent('../enrichment/oauth_consent/graph_activity.kql') }
      q_user_signin_context: { value: loadTextContent('../enrichment/oauth_consent/user_signin_context.kql') }
    }
  }
}

// Least privilege for the playbook identity: read logs + read KV secrets. Nothing else.
var roles = {
  logAnalyticsReader: '73c42c96-874c-492b-b04d-ab87d138a893'
  keyVaultSecretsUser: '4633458b-17de-408a-b874-0445c86b69e6'
  sentinelResponder: '3e150937-b8fe-4cfb-8069-0eaf05ecd056'
}

resource rLaw 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: law
  name: guid(law.id, playbook.id, roles.logAnalyticsReader)
  properties: {
    principalId: playbook.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.logAnalyticsReader)
  }
}

resource rSentinel 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: law
  name: guid(law.id, playbook.id, roles.sentinelResponder)
  properties: {
    principalId: playbook.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.sentinelResponder)
  }
}

resource rKv 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: kv
  name: guid(kv.id, playbook.id, roles.keyVaultSecretsUser)
  properties: {
    principalId: playbook.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.keyVaultSecretsUser)
  }
}

output workspaceId string = law.properties.customerId
output playbookPrincipalId string = playbook.identity.principalId
