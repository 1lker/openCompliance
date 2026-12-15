#!/usr/bin/env bash
# Creates the read-only identity the Open Compliance Azure connector reads with.
#
#   deploy/azure/setup-read-only.sh [--name NAME] [--secret-file PATH] SUBSCRIPTION_ID...
#
# Run it signed in to the Azure CLI (az login) as someone who may create app registrations
# in the tenant and assign roles on each subscription (Owner or User Access Administrator).
# Granting tenant-wide admin consent for Microsoft Graph User.Read.All also needs a
# Privileged Role Administrator or Global Administrator.
# It creates an app registration and its service principal, assigns Reader on each
# subscription, adds the read-only Microsoft Graph application permission User.Read.All
# when not yet declared (and attempts tenant admin consent when not yet granted), writes
# a new client secret to a file readable only by you (mode 0600) without printing it, and
# prints the settings to add to the server. It grants no write permission. Running it
# again reuses the app registration, only when exactly one app has the name and you own
# it, skips already-declared or already-consented Graph permissions, and adds a new secret.
set -euo pipefail

name="open-compliance-read-only"
secret_file="./open-compliance-azure-client-secret"
subscriptions=()
roles=("Reader")
# Microsoft Graph API ID and least-privileged User.Read.All application permission ID.
# Needed by azure-rbac-no-guest-owners (Owner on a subscription, resource group, or resource)
# and azure-rbac-no-disabled-accounts (any role in a subscription) to read user profiles
# (userType, userPrincipalName, externalUserState, creationType, identities, accountEnabled)
# via GET /v1.0/users/{id}.
graph_api_id="00000003-0000-0000-c000-000000000000"
graph_user_read_all_role_id="df021288-bdef-4463-88db-98f22de89214"

usage() {
  sed -n '4s/^#   /usage: /p' "$0" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --name) name="${2:?}"; shift 2 ;;
    --secret-file) secret_file="${2:?}"; shift 2 ;;
    -h|--help) usage ;;
    -*) echo "Unknown option: $1" >&2; usage ;;
    *) subscriptions+=("$1"); shift ;;
  esac
done
[ "${#subscriptions[@]}" -gt 0 ] || usage

command -v az >/dev/null || { echo "The Azure CLI (az) is required: https://learn.microsoft.com/cli/azure/install-azure-cli" >&2; exit 1; }
if [ -e "$secret_file" ]; then
  echo "$secret_file already exists. Choose another --secret-file; this script never overwrites a secret." >&2
  exit 1
fi

tenant="$(az account show --query tenantId --output tsv)"
for subscription in "${subscriptions[@]}"; do
  owner="$(az account show --subscription "$subscription" --query tenantId --output tsv)"
  if [ "$owner" != "$tenant" ]; then
    echo "Subscription $subscription belongs to tenant $owner, not $tenant. Sign in to one tenant at a time." >&2
    exit 1
  fi
done

found="$(az ad app list --display-name "$name" --query '[].appId' --output tsv)"
if [ -z "$found" ]; then
  app_id="$(az ad app create --display-name "$name" --sign-in-audience AzureADMyOrg --query appId --output tsv)"
  echo "Created app registration $name ($app_id)."
else
  # An app of the same name may belong to someone else and hold more than Reader: reuse only
  # the one app of that name that the signed-in user owns.
  if [ "$(printf '%s\n' "$found" | wc -l | tr -d ' ')" != 1 ]; then
    echo "More than one app registration is named $name. Choose a new --name." >&2
    exit 1
  fi
  app_id="$found"
  me="$(az ad signed-in-user show --query id --output tsv)"
  owners="$(az ad app owner list --id "$app_id" --query '[].id' --output tsv)"
  if ! grep -qxF -- "$me" <<< "$owners"; then
    echo "The app registration $name ($app_id) exists and you do not own it. Choose a new --name." >&2
    exit 1
  fi
  echo "Using the existing app registration $name ($app_id), which you own."
fi
principal="$(az ad sp list --filter "appId eq '$app_id'" --query '[0].id' --output tsv)"
if [ -z "$principal" ]; then
  principal="$(az ad sp create --id "$app_id" --query id --output tsv)"
  echo "Created its service principal."
fi

for subscription in "${subscriptions[@]}"; do
  for role in "${roles[@]}"; do
    az role assignment create \
      --assignee-object-id "$principal" \
      --assignee-principal-type ServicePrincipal \
      --role "$role" \
      --scope "/subscriptions/$subscription" \
      --output none
    echo "Assigned $role on subscription $subscription."
  done
done

# Add Microsoft Graph application permission User.Read.All only when not already declared
# so azure-rbac-no-guest-owners (Owner on a subscription, resource group, or resource) and
# azure-rbac-no-disabled-accounts (any role in a subscription) can read user profiles
# (userType, userPrincipalName, externalUserState, creationType, identities, accountEnabled)
# via GET /v1.0/users/{id}. User.Read.All is the least-privileged Microsoft Graph application
# permission for those reads (read-only).
declared_graph_role="$(az ad app permission list --id "$app_id" \
  --query "[?resourceAppId=='$graph_api_id'].resourceAccess[?id=='$graph_user_read_all_role_id' && type=='Role'].id | [] | [0]" \
  --output tsv)"
if [ "$declared_graph_role" = "$graph_user_read_all_role_id" ]; then
  echo "Microsoft Graph application permission User.Read.All is already declared; skipping add."
else
  az ad app permission add \
    --id "$app_id" \
    --api "$graph_api_id" \
    --api-permissions "${graph_user_read_all_role_id}=Role" \
    --output none
  echo "Added Microsoft Graph application permission User.Read.All."
fi

# Check whether the service principal already holds Microsoft Graph User.Read.All before
# calling admin-consent so re-runs (secret rotation or adding subscriptions) do not fail
# for non-admin operators or trigger redundant tenant-wide consent.
graph_sp_id="$(az ad sp list --filter "appId eq '$graph_api_id'" --query '[0].id' --output tsv 2>/dev/null || true)"
consented_graph_role=""
if [ -n "$graph_sp_id" ]; then
  assignments_uri="https://graph.microsoft.com/v1.0/servicePrincipals/$principal/appRoleAssignments"
  while [ -n "$assignments_uri" ]; do
    if ! consented_graph_role="$(az rest \
      --method get \
      --uri "$assignments_uri" \
      --query "value[?resourceId=='$graph_sp_id' && appRoleId=='$graph_user_read_all_role_id'].appRoleId | [0]" \
      --output tsv 2>/dev/null)"; then
      consented_graph_role=""
      break
    fi
    if [ "$consented_graph_role" = "$graph_user_read_all_role_id" ]; then
      break
    fi
    next_uri="$(az rest \
      --method get \
      --uri "$assignments_uri" \
      --query '"@odata.nextLink"' \
      --output tsv 2>/dev/null || true)"
    case "$next_uri" in
      https://graph.microsoft.com/*)
        if [ "$next_uri" = "$assignments_uri" ]; then
          assignments_uri=""
        else
          assignments_uri="$next_uri"
        fi
        ;;
      *) assignments_uri="" ;;
    esac
  done
fi

if [ "$consented_graph_role" = "$graph_user_read_all_role_id" ]; then
  echo "Tenant admin consent for Microsoft Graph User.Read.All is already granted; skipping admin-consent."
elif az ad app permission admin-consent --id "$app_id" --output none; then
  echo "Granted tenant admin consent for Microsoft Graph User.Read.All."
else
  cat >&2 <<WARN
Warning: could not grant tenant admin consent for Microsoft Graph User.Read.All.
Granting tenant admin consent requires a Privileged Role Administrator or Global Administrator.
Have a tenant administrator run:
  az ad app permission admin-consent --id "$app_id"
or grant admin consent for User.Read.All in the Microsoft Entra admin center.
Without consent, Verify connection and Setup check report User.Read.All as missing, and
azure-rbac-no-guest-owners and azure-rbac-no-disabled-accounts report insufficient evidence
naming User.Read.All while all ARM checks continue to run.
WARN
fi

# The secret goes to a temporary file beside the target and is moved into place only when the
# reset succeeds, so a failed reset leaves no empty secret file behind.
umask 077
pending="$(mktemp "$(dirname "$secret_file")/.open-compliance-azure-secret.XXXXXX")"
trap 'rm -f "$pending"' EXIT
if ! az ad app credential reset --id "$app_id" --append --display-name open-compliance \
  --query password --output tsv > "$pending" || [ ! -s "$pending" ]; then
  echo "The client secret could not be created; no secret file was written." >&2
  exit 1
fi
chmod 600 "$pending"
mv "$pending" "$secret_file"
trap - EXIT
echo "Wrote a new client secret to $secret_file (mode 0600). It is not shown here."

joined="$(IFS=,; echo "${subscriptions[*]}")"
cat <<SETTINGS

Add these settings to the Open Compliance server, mount the secret file read-only, and
point OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE at its path inside the container:

OPEN_COMPLIANCE_AZURE_WORKSPACE=<your workspace ID>
OPEN_COMPLIANCE_AZURE_TENANT_ID=$tenant
OPEN_COMPLIANCE_AZURE_SUBSCRIPTIONS=$joined
OPEN_COMPLIANCE_AZURE_CLIENT_ID=$app_id
OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE=/run/secrets/open-compliance-azure-client-secret
SETTINGS
