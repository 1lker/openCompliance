#!/usr/bin/env bash
# Creates the read-only identity the Open Compliance Azure connector reads with.
#
#   deploy/azure/setup-read-only.sh [--name NAME] [--secret-file PATH] SUBSCRIPTION_ID...
#
# Run it signed in to the Azure CLI (az login) as someone who may create app registrations
# in the tenant and assign roles on each subscription (Owner or User Access Administrator).
# It creates an app registration and its service principal, assigns Reader on each
# subscription, writes a new client secret to a file readable only by you
# (mode 0600) without printing it, and prints the settings to add to the server. It grants
# no write permission. Running it again reuses the app registration, only when exactly one
# app has the name and you own it, and adds a new secret.
set -euo pipefail

name="open-compliance-read-only"
secret_file="./open-compliance-azure-client-secret"
subscriptions=()
roles=("Reader")

usage() {
  sed -n '4,4p' "$0" | sed 's/^#   /usage: /' >&2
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
  if ! az ad app owner list --id "$app_id" --query '[].id' --output tsv | grep -qxF "$me"; then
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
