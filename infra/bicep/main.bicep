// Sikkerheit in Azure (06 «Azure и эксплуатация»): one resource group per environment.
targetScope = 'resourceGroup'

@allowed([ 'prod', 'test' ])
param environmentName string = 'prod'
@description('Norway East; Sweden Central when PostgreSQL Flexible Server cannot be created there (06).')
param location string = resourceGroup().location
param alertEmail string
@description('Client id of «Sikkerheit Portal» from setup.sh; empty on the first pass.')
param portalClientId string = ''
@description('Client id of «Sikkerheit Graph Reader» from setup.sh; empty on the first pass.')
param graphClientId string = ''
@description('Budget alert amount in the subscription billing currency; no USD conversion or spending cap. NFR-09 targets: 200 USD prod / 50 USD test; setup.sh requires an approved local-currency amount for new non-USD environments.')
param monthlyBudget int = environmentName == 'prod' ? 200 : 50
param budgetStartDate string = '${utcNow('yyyy-MM')}-01'
@description('True once setup.sh has locked the security-log immutability policy: a locked policy accepts no PUT, only extend.')
param securityLogLocked bool = false
@description('PostgreSQL server of the environment. Empty: psql-sikkerheit-<env>-<5>, the server of the first install. After a restore (RB-05): the restored server, which setup.sh takes from the connection string of the app.')
param databaseServerName string = ''
@description('PostgreSQL disk in GiB. setup.sh passes the current size of an existing server: autoGrow may have enlarged it and Azure refuses to shrink a disk.')
@minValue(32)
param databaseStorageGb int = 32
@description('Agent hostname already bound to the app with TLS. disabled.invalid keeps P2 closed until SP-05.')
param agentHostname string = 'disabled.invalid'
@description('Oldest approved agent version. setup.sh preserves the live value when not overridden.')
param minimumAgentVersion string = '0.1.0'
@minValue(1)
@maxValue(8)
param collectionConcurrency int = 8
@minValue(1)
@maxValue(8)
param maintenanceConcurrency int = 2

var name = 'sikkerheit-${environmentName}'
// Production deploys through a staging slot; test runs on B1, and Basic plans have no slots (06 «Ресурсы»).
var stagingSlot = environmentName == 'prod'
var unique = '${name}-${take(uniqueString(resourceGroup().id), 5)}'
var tenantId = subscription().tenantId

module monitoring 'modules/monitoring.bicep' = {
  name: 'monitoring'
  params: { name: name, location: location, alertEmail: alertEmail, dailyCapGb: environmentName == 'prod' ? 2 : 1 }
}

module network 'modules/network.bicep' = {
  name: 'network'
  params: { name: name, location: location }
}

resource migrations 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${name}-migrations'
  location: location
}

// The restore command reads the security log with it, and in a drill the files too (04 «Журнал безопасности»: only
// read). It is on the production slot, where RB-05 runs the command, and drill.sh attaches it to the drill instance.
resource restore 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'id-${name}-restore'
  location: location
}

module postgres 'modules/postgres.bicep' = {
  name: 'postgres'
  params: {
    serverName: empty(databaseServerName) ? 'psql-${unique}' : databaseServerName
    location: location
    tenantId: tenantId
    skuName: 'Standard_B1ms'
    storageSizeGb: databaseStorageGb
    subnetId: network.outputs.databaseSubnetId
    dnsZoneId: network.outputs.dnsZoneId
    adminPrincipalId: migrations.properties.principalId
    adminPrincipalName: migrations.name
  }
}

module storage 'modules/storage.bicep' = {
  name: 'storage'
  params: { name: unique, location: location, securityLogLocked: securityLogLocked }
}

module vault 'modules/keyvault.bicep' = {
  name: 'keyvault'
  params: { name: unique, location: location, tenantId: tenantId, workspaceId: monitoring.outputs.workspaceId }
}

module app 'modules/app.bicep' = {
  name: 'app'
  params: {
    name: unique
    location: location
    planSku: environmentName == 'prod' ? 'P0v3' : 'B1'
    stagingSlot: stagingSlot
    subnetId: network.outputs.appSubnetId
    tenantId: tenantId
    databaseHost: postgres.outputs.host
    migrationsIdentityId: migrations.id
    migrationsIdentityClientId: migrations.properties.clientId
    migrationsIdentityName: migrations.name
    restoreIdentityId: restore.id
    restoreIdentityClientId: restore.properties.clientId
    blobEndpoint: storage.outputs.blobEndpoint
    vaultName: vault.outputs.vaultName
    vaultUri: vault.outputs.vaultUri
    dataProtectionKeyUri: vault.outputs.dataProtectionKeyUri
    insightsConnectionString: monitoring.outputs.connectionString
    portalClientId: portalClientId
    graphClientId: graphClientId
    agentHostname: agentHostname
    minimumAgentVersion: minimumAgentVersion
    collectionConcurrency: collectionConcurrency
    maintenanceConcurrency: maintenanceConcurrency
  }
}

module access 'modules/access.bicep' = {
  name: 'access'
  params: {
    storageAccountName: storage.outputs.accountName
    vaultName: vault.outputs.vaultName
    dataProtectionKeyName: vault.outputs.dataProtectionKeyName
    principalIds: stagingSlot ? [ app.outputs.productionPrincipalId, app.outputs.stagingPrincipalId ] : [ app.outputs.productionPrincipalId ]
    restorePrincipalId: restore.properties.principalId
  }
}

module alerts 'modules/alerts.bicep' = {
  name: 'alerts'
  params: {
    name: name
    location: location
    siteId: app.outputs.siteId
    insightsId: monitoring.outputs.insightsId
    actionGroupId: monitoring.outputs.actionGroupId
    alertEmail: alertEmail
    monthlyBudget: monthlyBudget
    budgetStartDate: budgetStartDate
  }
}

module jobAlerts 'modules/job-alerts.bicep' = {
  name: 'job-alerts'
  params: {
    name: name
    location: location
    insightsId: monitoring.outputs.insightsId
    actionGroupId: monitoring.outputs.actionGroupId
  }
}

module agentAlerts 'modules/agent-alerts.bicep' = {
  name: 'agent-alerts'
  params: {
    name: name
    location: location
    insightsId: monitoring.outputs.insightsId
    actionGroupId: monitoring.outputs.actionGroupId
    enabled: agentHostname != 'disabled.invalid'
  }
}

output siteName string = app.outputs.siteName
output productionHost string = app.outputs.productionHost
output stagingHost string = app.outputs.stagingHost
output productionPrincipalId string = app.outputs.productionPrincipalId
output stagingPrincipalId string = app.outputs.stagingPrincipalId
output vaultName string = vault.outputs.vaultName
output storageAccountName string = storage.outputs.accountName
output databaseServerName string = postgres.outputs.serverName
output databaseHost string = postgres.outputs.host
