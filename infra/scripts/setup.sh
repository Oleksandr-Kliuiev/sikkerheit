#!/usr/bin/env bash
# One-time setup of a Sikkerheit environment in the company's Azure subscription and Entra tenant (06).
# Run after «az login» by a person with Owner on the subscription and Application Administrator (or Global
# Administrator) in Entra. Idempotent: a repeated run updates what exists.
#
#   SIKKERHEIT_ALERT_EMAIL=drift@firma.no infra/scripts/setup.sh prod
#
# Optional: SIKKERHEIT_LOCATION (norwayeast), SIKKERHEIT_TEAMS_WEBHOOK (Workflows webhook URL),
#           SIKKERHEIT_LOCK_SECURITY_LOG=yes (locks the 30-day immutability policy; cannot be undone),
#           SIKKERHEIT_GITHUB_REPO=owner/repo (identity for .github/workflows/deploy.yml, OIDC without secrets),
#           SIKKERHEIT_DATABASE_SERVER=<server> (the restored server after RB-05; by default the server that the
#           connection string of the app names, on the first install psql-sikkerheit-<env>-<5>).
#           SIKKERHEIT_AGENT_HOST (DNS name already bound with TLS), SIKKERHEIT_MINIMUM_AGENT_VERSION (x.y.z).
#           SIKKERHEIT_COLLECTION_CONCURRENCY / SIKKERHEIT_MAINTENANCE_CONCURRENCY (1..8; live settings are preserved).
#           SIKKERHEIT_MONTHLY_BUDGET (positive integer in the subscription billing currency, not necessarily USD).
#           Existing budget is preserved unless overridden; a new non-USD environment requires an explicit amount.
#           Both default to the live app settings; on the first install P2 is closed (disabled.invalid).
set -euo pipefail
setup_secret_file=""
cleanup_setup() {
  local setup_exit_status=$?
  trap - EXIT
  if [[ -n "$setup_secret_file" ]] && ! rm -f -- "$setup_secret_file"; then
    (( setup_exit_status != 0 )) || setup_exit_status=1
  fi
  exit "$setup_exit_status"
}
trap cleanup_setup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

env="${1:-prod}"
[[ "$env" == prod || "$env" == test ]] || { echo "Usage: $0 prod|test"; exit 2; }
location="${SIKKERHEIT_LOCATION:-norwayeast}"
group="rg-sikkerheit-${env}"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
state="$root/infra/.state"
mkdir -p "$state"
if [[ -z "${SIKKERHEIT_ALERT_EMAIL:-}" ]]; then
  echo "Set SIKKERHEIT_ALERT_EMAIL to the operations mailbox" >&2
  exit 1
fi
repository_pattern='^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'
if [[ -n "${SIKKERHEIT_GITHUB_REPO:-}" && ! "$SIKKERHEIT_GITHUB_REPO" =~ $repository_pattern ]]; then
  echo "SIKKERHEIT_GITHUB_REPO must be owner/repo exactly as on GitHub"; exit 2
fi

say() { printf '\n== %s\n' "$*"; }
tenant="$(az account show --query tenantId -o tsv)"
me="$(az ad signed-in-user show --query id -o tsv)"
say "Subscription $(az account show --query name -o tsv), tenant $tenant, environment $env in $location"

# Cost budgets use the billing currency; 50 in a NOK subscription is not 50 USD. Resolve before any cloud mutation.
resolve_monthly_budget() {
  local currency subscription amount errors
  subscription="$(az account show --query id -o tsv)" || return 1
  [[ -n "$subscription" ]] || { echo "Cannot determine subscription; stopping" >&2; return 1; }
  currency="$(az rest --method GET --url "https://management.azure.com/subscriptions/$subscription/providers/Microsoft.Billing/billingProperty/default?api-version=2024-04-01" \
    --query properties.billingCurrency -o tsv)" || return 1
  [[ "$currency" =~ ^[A-Z]{3}$ ]] || { echo "Cannot determine subscription billing currency; stopping" >&2; return 1; }
  amount="${SIKKERHEIT_MONTHLY_BUDGET:-}"
  if [[ -z "$amount" ]]; then
    errors="$(mktemp)"
    if ! amount="$(az rest --method GET --url "https://management.azure.com/subscriptions/$subscription/resourceGroups/$group/providers/Microsoft.Consumption/budgets/budget-sikkerheit-$env?api-version=2023-11-01" \
      --query properties.amount -o tsv 2>"$errors")"; then
      if grep -q -E 'ResourceNotFound|ResourceGroupNotFound|BudgetNotFound' "$errors"; then
        amount=""
      else
        cat "$errors" >&2; rm -f "$errors"
        echo "Cannot read existing budget; stopping before resource creation" >&2; return 1
      fi
    elif [[ -z "$amount" ]]; then
      rm -f "$errors"; echo "Existing budget has no amount; stopping" >&2; return 1
    fi
    rm -f "$errors"
    # ARM may serialize an integer budget as 750.0; retain its exact whole-unit value for Bicep's int parameter.
    if [[ "$amount" =~ ^[1-9][0-9]{0,8}\.0+$ ]]; then amount="${amount%%.*}"; fi
    if [[ -z "$amount" ]]; then
      [[ "$currency" == USD ]] || {
        echo "Set SIKKERHEIT_MONTHLY_BUDGET to an approved amount in $currency (no automatic USD conversion)" >&2; return 1;
      }
      if [[ "$env" == prod ]]; then amount=200; else amount=50; fi
    fi
  fi
  [[ "$amount" =~ ^[1-9][0-9]{0,8}$ ]] || {
    echo "SIKKERHEIT_MONTHLY_BUDGET must be a positive integer (up to 9 digits) in $currency" >&2; return 2;
  }
  echo "Budget alert: $amount $currency/month; this does not cap or stop Azure spending" >&2
  echo "$amount"
}
monthly_budget="$(resolve_monthly_budget)"

# A locked immutability policy accepts no PUT, only extend: once locked, the template leaves it out. A failed az call
# stops the run (set -e does not hold in «$(...)»): guessing «locked» or «not locked» would make Bicep send a PUT that
# Azure rejects, or leave a lock out of the template. Only «no storage account yet» and «no container yet» (a first
# install) count as not locked.
security_log_locked() {
  local account state errors
  errors="$(mktemp)"
  account="$(az storage account list --resource-group "$group" --query "[?starts_with(name, 'stsikkerheit${env}')].name | [0]" -o tsv)" \
    || { rm -f "$errors"; echo "Cannot list storage accounts in $group: the lock of security-log is unknown, stopping" >&2; return 1; }
  if [[ -z "$account" ]]; then
    rm -f "$errors"; echo false; return 0
  fi
  if ! state="$(az storage container immutability-policy show --account-name "$account" --resource-group "$group" \
        --container-name security-log --query state -o tsv 2>"$errors")"; then
    if grep -q -E 'ContainerNotFound|ResourceNotFound' "$errors"; then
      rm -f "$errors"; echo false; return 0
    fi
    cat "$errors" >&2; rm -f "$errors"
    echo "Cannot read the immutability policy of security-log in $account: the lock is unknown, stopping" >&2
    return 1
  fi
  rm -f "$errors"
  if [[ "$state" == Locked ]]; then echo true; else echo false; fi
}
# The database server the service runs on. A restore (RB-05) moves the service to a new server, so a repeated run keeps
# the server of the app's connection string; SIKKERHEIT_DATABASE_SERVER must name the same server and is needed only
# without an app or without a host in its connection string. Empty on the first install: main.bicep then creates
# psql-<name>. Anything else stops the run, a failed az call too (set -e does not hold in «$(...)»): Bicep would point
# the service at the old server or create a new, empty one.
resolve_database_server() {
  local wanted="${SIKKERHEIT_DATABASE_SERVER:-}" site current="" server
  site="$(az webapp list --resource-group "$group" --query "[?starts_with(name, 'app-sikkerheit-${env}-')].name | [0]" -o tsv)" \
    || return 1
  if [[ -n "$site" ]]; then
    current="$(az webapp config appsettings list --resource-group "$group" --name "$site" \
      --query "[?name=='ConnectionStrings__Sikkerheit'].value | [0]" -o tsv | sed -n 's/^Host=\([^.;]*\)\..*/\1/p')" || return 1
  fi
  if [[ -n "$wanted" && -n "$current" && "$wanted" != "$current" ]]; then
    echo "$site runs on $current, SIKKERHEIT_DATABASE_SERVER is $wanted: switch the connection strings first (RB-05, step 2)" >&2
    return 1
  fi
  server="${wanted:-$current}"
  if [[ -z "$server" ]]; then
    [[ -z "$site" ]] && return 0
    echo "No database host in the connection string of $site: set SIKKERHEIT_DATABASE_SERVER (RB-05)" >&2
    return 1
  fi
  az postgres flexible-server show --resource-group "$group" --name "$server" -o none 2>/dev/null || {
    echo "No PostgreSQL server $server in $group: set SIKKERHEIT_DATABASE_SERVER to the server of the service (RB-05)" >&2
    return 1
  }
  echo "$server"
}
# PostgreSQL storage in GiB for the template. Azure refuses to shrink a disk and autoGrow may have enlarged it, so an
# existing server is never given less than it has now; the first install gets the 32 GiB of the template.
resolve_database_storage() {
  local minimum=32 current
  if [[ -z "$database_server" ]]; then
    echo "$minimum"; return 0
  fi
  current="$(az postgres flexible-server show --resource-group "$group" --name "$database_server" --query storage.storageSizeGb -o tsv)" \
    || { echo "Cannot read the disk size of $database_server: stopping before the deployment" >&2; return 1; }
  if [[ ! "$current" =~ ^[0-9]+$ ]]; then
    echo "Unexpected disk size '${current}' of ${database_server}: stopping before the deployment" >&2; return 1
  fi
  echo $(( current > minimum ? current : minimum ))
}
deploy() {
  local locked
  locked="$(security_log_locked)" || return 1
  az deployment group create --resource-group "$group" --name "sikkerheit-$(date +%Y%m%d%H%M%S)" \
    --template-file "$root/infra/bicep/main.bicep" \
    --parameters environmentName="$env" location="$location" alertEmail="$SIKKERHEIT_ALERT_EMAIL" \
                 monthlyBudget="$monthly_budget" \
                 portalClientId="${1:-}" graphClientId="${2:-}" securityLogLocked="$locked" databaseServerName="$database_server" databaseStorageGb="$database_storage" \
                 agentHostname="$agent_hostname" minimumAgentVersion="$minimum_agent_version" \
                 collectionConcurrency="$collection_concurrency" maintenanceConcurrency="$maintenance_concurrency" \
    --query properties.outputs -o json > "$state/$env.json"
}
output() { jq -r ".$1.value" "$state/$env.json"; }

say "1/7 Resource group and resources (first pass)"
az group create --name "$group" --location "$location" --tags app=sikkerheit environment="$env" -o none
database_server="$(resolve_database_server)"
database_storage="$(resolve_database_storage)"
existing_site="$(az webapp list --resource-group "$group" --query "[?starts_with(name, 'app-sikkerheit-${env}-')].name | [0]" -o tsv)"
agent_settings='[]'
if [[ -n "$existing_site" ]]; then
  agent_settings="$(az webapp config appsettings list --resource-group "$group" --name "$existing_site" \
    --query "[?name=='Hosting__AgentHosts__0'||name=='Agents__MinimumAgentVersion'||name=='Jobs__CollectionConcurrency'||name=='Jobs__MaintenanceConcurrency'].{name:name,value:value}" -o json)"
fi
agent_hostname="${SIKKERHEIT_AGENT_HOST:-$(jq -r 'map(select(.name=="Hosting__AgentHosts__0"))[0].value // "disabled.invalid"' <<<"$agent_settings")}"
minimum_agent_version="${SIKKERHEIT_MINIMUM_AGENT_VERSION:-$(jq -r 'map(select(.name=="Agents__MinimumAgentVersion"))[0].value // "0.1.0"' <<<"$agent_settings")}"
collection_concurrency="${SIKKERHEIT_COLLECTION_CONCURRENCY:-$(jq -r 'map(select(.name=="Jobs__CollectionConcurrency"))[0].value // "8"' <<<"$agent_settings")}"
maintenance_concurrency="${SIKKERHEIT_MAINTENANCE_CONCURRENCY:-$(jq -r 'map(select(.name=="Jobs__MaintenanceConcurrency"))[0].value // "2"' <<<"$agent_settings")}"
[[ "$collection_concurrency" =~ ^[1-8]$ && "$maintenance_concurrency" =~ ^[1-8]$ ]] \
  || { echo "Job concurrency must be between 1 and 8: stopping before deployment" >&2; exit 2; }
[[ ${#agent_hostname} -le 253 && "$agent_hostname" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ && "$minimum_agent_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
  || { echo "Invalid agent hostname or minimum version: stopping before deployment" >&2; exit 2; }
echo "   database server: ${database_server:-psql-sikkerheit-$env-<5> (new)}, disk ${database_storage} GiB"
deploy "$(cat "$state/$env.portal" 2>/dev/null || true)" "$(cat "$state/$env.graph" 2>/dev/null || true)"
site="$(output siteName)"; prod_host="$(output productionHost)"; staging_host="$(output stagingHost)"
prod_principal="$(output productionPrincipalId)"; staging_principal="$(output stagingPrincipalId)"
vault="$(output vaultName)"; storage="$(output storageAccountName)"

app_id_by_name() { az ad app list --display-name "$1" --query "[0].appId" -o tsv; }
ensure_app() {
  local name="$1" audience="$2" id
  id="$(app_id_by_name "$name")"
  if [[ -z "$id" ]]; then
    id="$(az ad app create --display-name "$name" --sign-in-audience "$audience" --query appId -o tsv)"
  fi
  az ad sp show --id "$id" -o none 2>/dev/null || az ad sp create --id "$id" -o none
  echo "$id"
}
graph_patch() { az rest --method PATCH --url "https://graph.microsoft.com/v1.0/applications(appId='$1')" --headers 'Content-Type=application/json' --body "$2" -o none; }

say "2/7 Entra application «Sikkerheit Portal ($env)»: sign-in, app roles, own API with v1 tokens (amr)"
portal="$(ensure_app "Sikkerheit Portal ($env)" AzureADMyOrg)"
scope_id="$(az ad app show --id "$portal" --query "api.oauth2PermissionScopes[?value=='access_as_user'].id | [0]" -o tsv)"
[[ -n "$scope_id" ]] || scope_id="$(uuidgen | tr '[:upper:]' '[:lower:]')"
role_id() { az ad app show --id "$portal" --query "appRoles[?value=='$1'].id | [0]" -o tsv; }
admin_role="$(role_id Admin)"; technician_role="$(role_id Technician)"; reader_role="$(role_id Reader)"
[[ -n "$admin_role" ]] || admin_role="$(uuidgen | tr '[:upper:]' '[:lower:]')"
[[ -n "$technician_role" ]] || technician_role="$(uuidgen | tr '[:upper:]' '[:lower:]')"
[[ -n "$reader_role" ]] || reader_role="$(uuidgen | tr '[:upper:]' '[:lower:]')"
graph_patch "$portal" "$(jq -n --arg portal "$portal" --arg scope "$scope_id" --arg prod "$prod_host" --arg staging "$staging_host" \
  --arg admin "$admin_role" --arg technician "$technician_role" --arg reader "$reader_role" '{
  identifierUris: ["api://\($portal)"],
  web: { redirectUris: ([$prod, $staging] | map(select(. != "")) | map("https://\(.)/auth/callback")),
         implicitGrantSettings: { enableIdTokenIssuance: false, enableAccessTokenIssuance: false } },
  api: { requestedAccessTokenVersion: 1, oauth2PermissionScopes: [{ id: $scope, value: "access_as_user", type: "User",
         isEnabled: true, adminConsentDisplayName: "Use Sikkerheit", adminConsentDescription: "Sign in to the Sikkerheit portal.",
         userConsentDisplayName: "Use Sikkerheit", userConsentDescription: "Sign in to the Sikkerheit portal." }] },
  appRoles: [
    { id: $admin, value: "Admin", displayName: "Admin", description: "Administrator of Sikkerheit", allowedMemberTypes: ["User"], isEnabled: true },
    { id: $technician, value: "Technician", displayName: "Technician", description: "Technician", allowedMemberTypes: ["User"], isEnabled: true },
    { id: $reader, value: "Reader", displayName: "Reader", description: "Read-only access", allowedMemberTypes: ["User"], isEnabled: true } ],
  requiredResourceAccess: [ { resourceAppId: $portal, resourceAccess: [ { id: $scope, type: "Scope" } ] } ] }')"
portal_sp="$(az ad sp show --id "$portal" --query id -o tsv)"
az rest --method PATCH --url "https://graph.microsoft.com/v1.0/servicePrincipals/$portal_sp" --headers 'Content-Type=application/json' \
  --body '{"appRoleAssignmentRequired": true}' -o none
for principal in "$prod_principal" "$staging_principal"; do
  [[ -n "$principal" ]] || continue  # test has no staging slot
  name="slot-$principal"
  if [[ -z "$(az ad app federated-credential list --id "$portal" --query "[?name=='$name'].id | [0]" -o tsv)" ]]; then
    az ad app federated-credential create --id "$portal" --parameters "$(jq -n --arg name "$name" --arg tenant "$tenant" --arg subject "$principal" \
      '{name: $name, issuer: "https://login.microsoftonline.com/\($tenant)/v2.0", subject: $subject, audiences: ["api://AzureADTokenExchange"]}')" -o none
  fi
done
az ad app permission admin-consent --id "$portal" -o none 2>/dev/null || echo "   (admin consent for the own API scope: grant it in the Entra admin center if this failed)"
if [[ -z "$(az rest --method GET --url "https://graph.microsoft.com/v1.0/servicePrincipals/$portal_sp/appRoleAssignedTo" --query "value[?principalId=='$me'].id | [0]" -o tsv)" ]]; then
  az rest --method POST --url "https://graph.microsoft.com/v1.0/servicePrincipals/$portal_sp/appRoleAssignedTo" --headers 'Content-Type=application/json' \
    --body "$(jq -n --arg me "$me" --arg sp "$portal_sp" --arg role "$admin_role" '{principalId: $me, resourceId: $sp, appRoleId: $role}')" -o none
fi
echo "$portal" > "$state/$env.portal"

say "3/7 Entra application «Sikkerheit Graph Reader»: multi-tenant, application permissions to read only"
graph="$(ensure_app "Sikkerheit Graph Reader$([[ $env == prod ]] || echo " ($env)")" AzureADMultipleOrgs)"
graph_sp_id="$(az ad sp show --id 00000003-0000-0000-c000-000000000000 --query id -o tsv)"
permissions='[]'
for value in Organization.Read.All User.Read.All UserAuthenticationMethod.Read.All RoleManagement.Read.Directory GroupMember.Read.All Policy.Read.All; do
  id="$(az rest --method GET --url "https://graph.microsoft.com/v1.0/servicePrincipals/$graph_sp_id/appRoles" --query "value[?value=='$value'].id | [0]" -o tsv)"
  [[ -n "$id" ]] || { echo "Microsoft Graph has no application permission $value"; exit 1; }
  permissions="$(jq --arg id "$id" '. + [{id: $id, type: "Role"}]' <<<"$permissions")"
done
graph_patch "$graph" "$(jq -n --arg prod "$prod_host" --argjson access "$permissions" '{
  web: { redirectUris: ["https://\($prod)/consent-complete"] },
  requiredResourceAccess: [ { resourceAppId: "00000003-0000-0000-c000-000000000000", resourceAccess: $access } ] }')"
echo "$graph" > "$state/$env.graph"

say "4/7 Key Vault: Graph certificate (RSA-HSM 3072, not exportable), secrets"
vault_id="$(az keyvault show --name "$vault" --query id -o tsv)"
for role in "Key Vault Certificates Officer" "Key Vault Secrets Officer"; do
  az role assignment create --assignee-object-id "$me" --assignee-principal-type User --role "$role" --scope "$vault_id" -o none 2>/dev/null || true
done
sleep 30
if ! az keyvault certificate show --vault-name "$vault" --name graph-reader -o none 2>/dev/null; then
  policy="$(jq -n '{ issuerParameters: { name: "Self" }, keyProperties: { exportable: false, keyType: "RSA-HSM", keySize: 3072, reuseKey: false },
    secretProperties: { contentType: "application/x-pem-file" },
    x509CertificateProperties: { subject: "CN=Sikkerheit Graph Reader", validityInMonths: 12, keyUsage: ["digitalSignature"] },
    lifetimeActions: [ { trigger: { daysBeforeExpiry: 30 }, action: { actionType: "EmailContacts" } } ] }')"
  az keyvault certificate create --vault-name "$vault" --name graph-reader --policy "$policy" -o none
fi
# The certificate policy mails the contacts of the vault 30 days before expiry (06 «Наблюдаемость», RB-02); without a
# contact no mail goes out. «contact add» refuses an existing address, so it runs only when the address is missing.
if ! az keyvault certificate contact list --vault-name "$vault" -o json 2>/dev/null \
    | jq -e --arg email "$SIKKERHEIT_ALERT_EMAIL" 'any(.[]?; (.email // .emailAddress) == $email)' >/dev/null; then
  az keyvault certificate contact add --vault-name "$vault" --email "$SIKKERHEIT_ALERT_EMAIL" -o none
fi
az keyvault certificate download --vault-name "$vault" --name graph-reader --file "$state/graph-reader.pem" --encoding PEM
thumb="$(az keyvault certificate show --vault-name "$vault" --name graph-reader --query x509ThumbprintHex -o tsv)"
if [[ -z "$(az ad app credential list --id "$graph" --cert --query "[?customKeyIdentifier=='$thumb'].keyId | [0]" -o tsv)" ]]; then
  az ad app credential reset --id "$graph" --cert "@$state/graph-reader.pem" --append -o none
fi
rm -f "$state/graph-reader.pem"
# Only the production slot may sign with the Graph key (04 «Ключ приложения»).
az role assignment create --assignee-object-id "$prod_principal" --assignee-principal-type ServicePrincipal \
  --role "Key Vault Crypto User" --scope "$vault_id/keys/graph-reader" -o none
az role assignment create --assignee-object-id "$prod_principal" --assignee-principal-type ServicePrincipal \
  --role "Key Vault Certificate User" --scope "$vault_id/certificates/graph-reader" -o none
# List metadata rather than treating every failed read as "missing": a transient failure must never rotate a key.
# Pass new keys through a private file, so they never appear in the process arguments or the deployment outputs.
ensure_random_secret() {
  local name="$1" existing secret_file
  existing="$(az keyvault secret list --vault-name "$vault" --query "[?name=='$name'].id | [0]" -o tsv)" || return 1
  [[ -z "$existing" ]] || return 0
  secret_file="$(umask 077; mktemp)" || return 1
  setup_secret_file="$secret_file"
  if ! openssl rand -base64 32 > "$secret_file" \
    || ! az keyvault secret set --vault-name "$vault" --name "$name" --file "$secret_file" --encoding utf-8 -o none; then
    rm -f "$secret_file"
    return 1
  fi
  rm -f "$secret_file"
  setup_secret_file=""
}
ensure_random_secret cursor-key
ensure_random_secret agents-nonce-key
if [[ -n "${SIKKERHEIT_TEAMS_WEBHOOK:-}" ]]; then
  az keyvault secret set --vault-name "$vault" --name teams-webhook --value "$SIKKERHEIT_TEAMS_WEBHOOK" -o none
fi

say "5/7 Security log immutability"
policy_state="$(az storage container immutability-policy show --account-name "$storage" --resource-group "$group" \
  --container-name security-log --query state -o tsv)"
if [[ "$policy_state" == Locked ]]; then
  echo "   locked for 30 days per record"
elif [[ "${SIKKERHEIT_LOCK_SECURITY_LOG:-no}" == yes ]]; then
  etag="$(az storage container immutability-policy show --account-name "$storage" --resource-group "$group" \
    --container-name security-log --query etag -o tsv)"
  az storage container immutability-policy lock --account-name "$storage" --resource-group "$group" \
    --container-name security-log --if-match "$etag" -o none
  echo "   locked for 30 days per record"
else
  echo "   not locked yet: set SIKKERHEIT_LOCK_SECURITY_LOG=yes before the pilot (locking cannot be undone)"
fi

say "6/7 Resources with the application ids (second pass)"
deploy "$portal" "$graph"
if [[ -n "$staging_host" ]]; then
  # The staging slot runs only during deployments (06); deploy-app.sh starts it.
  az webapp stop --resource-group "$group" --name "$site" --slot staging -o none
fi

if [[ -n "${SIKKERHEIT_GITHUB_REPO:-}" ]]; then
  say "GitHub deployment identity for $SIKKERHEIT_GITHUB_REPO, environment $env (OIDC, no secrets)"
  deployer="id-sikkerheit-${env}-deploy"
  az identity show --resource-group "$group" --name "$deployer" -o none 2>/dev/null \
    || az identity create --resource-group "$group" --name "$deployer" --location "$location" -o none
  deployer_client="$(az identity show --resource-group "$group" --name "$deployer" --query clientId -o tsv)"
  deployer_principal="$(az identity show --resource-group "$group" --name "$deployer" --query principalId -o tsv)"
  az identity federated-credential create --resource-group "$group" --identity-name "$deployer" --name "github-$env" \
    --issuer https://token.actions.githubusercontent.com --subject "repo:${SIKKERHEIT_GITHUB_REPO}:environment:${env}" \
    --audiences api://AzureADTokenExchange -o none
  # Code deployment only: the app and its slots. No access to the database, Key Vault or the storage data (06).
  az role assignment create --assignee-object-id "$deployer_principal" --assignee-principal-type ServicePrincipal \
    --role "Website Contributor" --scope "$(az group show --name "$group" --query id -o tsv)" -o none
  if [[ -z "$staging_host" ]]; then
    # Without a slot the deployment attaches the migrations identity to the app for its duration.
    az role assignment create --assignee-object-id "$deployer_principal" --assignee-principal-type ServicePrincipal \
      --role "Managed Identity Operator" \
      --scope "$(az identity show --resource-group "$group" --name "id-sikkerheit-${env}-migrations" --query id -o tsv)" -o none
  fi
  cat <<VARIABLES
   GitHub → Settings → Environments → $env → Environment variables:
     AZURE_CLIENT_ID=$deployer_client
     AZURE_TENANT_ID=$tenant
     AZURE_SUBSCRIPTION_ID=$(az account show --query id -o tsv)
VARIABLES
fi

say "7/7 Done"
echo "Portal:        https://$prod_host"
[[ -z "$staging_host" ]] || echo "Staging slot:  https://$staging_host (stopped; deploy-app.sh starts it)"
cat <<NEXT
Next:
  * Deploy the service:  infra/scripts/deploy-app.sh $env
  * Give staff roles: Entra admin center → Enterprise applications → «Sikkerheit Portal ($env)» → Users and groups
    (Admin, Technician, Reader). You have the Admin role already.
  * Conditional Access in the company tenant must require MFA for «Sikkerheit Portal ($env)».
  * Publisher verification of «Sikkerheit Graph Reader» before the pilot (04).
NEXT
