#!/usr/bin/env bash
# Sets up the read-only service account the Open Compliance Google Cloud connector reads with.
#
#   deploy/gcp/setup-read-only.sh --projects my-project[,other-project] \
#       --operator you@example.com --workspace my-workspace --interval-hours 24
#   deploy/gcp/setup-read-only.sh --organization 123456789012 --host-project my-ops-project \
#       --operator you@example.com --workspace my-workspace --interval-hours 24
#
# It enables the APIs the tests read, creates the service account in the host project
# (the first listed project unless --host-project names another), grants it Security
# Reviewer on each project or on the organization, lets the operator impersonate it
# (Service Account Token Creator on that one account), and prints the settings to add.
# It grants no write role and creates no key. Run it as someone who may change IAM on the
# projects or the organization; it changes nothing else.
set -euo pipefail

NAME="open-compliance-reader"
READ_ROLE="roles/iam.securityReviewer"
TOKEN_ROLE="roles/iam.serviceAccountTokenCreator"
# APIs the connector calls. Compute Engine is left out on purpose: enabling it creates the
# default network in a project that has none.
APIS=(iamcredentials.googleapis.com iam.googleapis.com cloudresourcemanager.googleapis.com
  storage.googleapis.com sqladmin.googleapis.com)

projects=""
organization=""
host=""
operator=""
workspace=""
interval=""

usage() {
  sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --projects) projects="${2:-}"; shift 2 ;;
    --organization) organization="${2:-}"; shift 2 ;;
    --host-project) host="${2:-}"; shift 2 ;;
    --operator) operator="${2:-}"; shift 2 ;;
    --workspace) workspace="${2:-}"; shift 2 ;;
    --interval-hours) interval="${2:-}"; shift 2 ;;
    --service-account-name) NAME="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown option: $1" >&2; usage ;;
  esac
done

if [ -n "$projects" ] && [ -n "$organization" ]; then
  echo "Choose --projects or --organization, not both." >&2; exit 2
fi
if [ -z "$projects" ] && [ -z "$organization" ]; then
  echo "Name the projects (--projects) or the organization (--organization)." >&2; exit 2
fi
if [ -z "$operator" ] || [ -z "$workspace" ] || [ -z "$interval" ]; then
  echo "--operator, --workspace and --interval-hours are required." >&2; exit 2
fi
case "$interval" in
  ''|*[!0-9]*) echo "--interval-hours must be a whole number from 1 to 168." >&2; exit 2 ;;
esac
if [ "$interval" -lt 1 ] || [ "$interval" -gt 168 ]; then
  echo "--interval-hours must be a whole number from 1 to 168." >&2; exit 2
fi
projects="${projects// /}"
project_words="${projects//,/ }"
if [ -z "$host" ]; then
  if [ -n "$organization" ]; then
    echo "--host-project is required with --organization." >&2; exit 2
  fi
  host="${projects%%,*}"
fi
case "$operator" in
  *:*) member="$operator" ;;
  *) member="user:$operator" ;;
esac
account="$NAME@$host.iam.gserviceaccount.com"

echo "Enabling the APIs the connector calls in $host"
gcloud services enable "${APIS[@]}" --project "$host"
for project in $project_words; do
  [ "$project" = "$host" ] && continue
  echo "Enabling the APIs the tests read in $project"
  gcloud services enable storage.googleapis.com sqladmin.googleapis.com --project "$project"
done

if gcloud iam service-accounts describe "$account" --project "$host" >/dev/null 2>&1; then
  echo "Service account $account already exists"
else
  echo "Creating service account $account"
  gcloud iam service-accounts create "$NAME" --project "$host" \
    --display-name "Open Compliance read-only" \
    --description "Reads Google Cloud configuration for Open Compliance tests. No write access."
fi

if [ -n "$organization" ]; then
  echo "Granting $READ_ROLE on organization $organization"
  gcloud organizations add-iam-policy-binding "$organization" \
    --member "serviceAccount:$account" --role "$READ_ROLE" --condition None >/dev/null
else
  for project in $project_words; do
    echo "Granting $READ_ROLE on project $project"
    gcloud projects add-iam-policy-binding "$project" \
      --member "serviceAccount:$account" --role "$READ_ROLE" --condition None >/dev/null
  done
fi

echo "Letting $member impersonate $account"
gcloud iam service-accounts add-iam-policy-binding "$account" --project "$host" \
  --member "$member" --role "$TOKEN_ROLE" >/dev/null

for project in ${project_words:-$host}; do
  if ! gcloud services list --enabled --project "$project" \
      --filter "config.name=compute.googleapis.com" --format "value(config.name)" | grep -q compute; then
    echo "Note: the Compute Engine API is off in $project, so the network and firewall tests"
    echo "      will show insufficient evidence there. Enabling it creates the default network."
  fi
done

if [ -n "$organization" ]; then
  scope_line="OPEN_COMPLIANCE_GCP_ORGANIZATION_ID=$organization"
else
  scope_line="OPEN_COMPLIANCE_GCP_PROJECTS=$projects"
fi
cat <<SETTINGS

Done. Add these settings to the Open Compliance server and restart it:

OPEN_COMPLIANCE_GCP_WORKSPACE=$workspace
$scope_line
OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT=$account
OPEN_COMPLIANCE_GCP_INTERVAL_HOURS=$interval

On the server, sign in once as $operator so Application Default Credentials can impersonate
the service account:

gcloud auth application-default login
gcloud auth application-default set-quota-project $host
SETTINGS
