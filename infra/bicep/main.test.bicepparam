using 'main.bicep'

// Local preparation only: deployment requires approval of resources and costs.
param environmentName = 'test'
param location = 'norwayeast'
param alertEmail = readEnvironmentVariable('SIKKERHEIT_ALERT_EMAIL')
// Explicit amount in the subscription billing currency, not a USD conversion or hard spending cap.
param monthlyBudget = int(readEnvironmentVariable('SIKKERHEIT_MONTHLY_BUDGET'))
param portalClientId = readEnvironmentVariable('SIKKERHEIT_PORTAL_CLIENT_ID', '')
param graphClientId = readEnvironmentVariable('SIKKERHEIT_GRAPH_CLIENT_ID', '')
param agentHostname = 'disabled.invalid'
param securityLogLocked = false
