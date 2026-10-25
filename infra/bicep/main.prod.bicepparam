using 'main.bicep'

param environmentName = 'prod'
param alertEmail = readEnvironmentVariable('SIKKERHEIT_ALERT_EMAIL')
param portalClientId = readEnvironmentVariable('SIKKERHEIT_PORTAL_CLIENT_ID', '')
param graphClientId = readEnvironmentVariable('SIKKERHEIT_GRAPH_CLIENT_ID', '')
// Explicit approved amount in the subscription billing currency (200 USD is only the NFR-09 target).
param monthlyBudget = int(readEnvironmentVariable('SIKKERHEIT_MONTHLY_BUDGET'))
