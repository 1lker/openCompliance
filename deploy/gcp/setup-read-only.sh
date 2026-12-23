#!/usr/bin/env bash
# Sets up the read-only service account the Open Compliance Google Cloud connector reads with.
#
#   deploy/gcp/setup-read-only.sh --projects my-project[,other-project] \
#       --operator you@example.com --workspace my-workspace
#   deploy/gcp/setup-read-only.sh --organization 123456789012 --host-project my-ops-project \
#       --operator you@example.com --workspace my-workspace
#   deploy/gcp/setup-read-only.sh --projects my-project --key-file key.json
#
# With --key-file it also creates one JSON key for the service account and writes it to that
# file, for the Connect form in the app (Connectors, Google Cloud, Connect Google Cloud); then
# --operator and --workspace are not needed.
#
# It enables the base read APIs, creates the service account in the host project
# (the first listed project unless --host-project names another), grants Google's
# non-data predefined viewer roles plus a narrow custom role for the remaining metadata
# list permissions on each project or on the organization, lets the operator impersonate it
# (Service Account Token Creator on that one account), and prints the settings to add.
# It grants no write role, no data-access role (log contents remain opt-in), and creates no key
# unless --key-file asks for one.
# Run it as someone who may change IAM and custom roles on the projects or the organization;
# it changes nothing else. With --organization it enables the base APIs only in the host project.
set -euo pipefail

NAME="open-compliance-reader"
CUSTOM_ROLE_ID="openComplianceReadOnly"
CUSTOM_ROLE_TITLE="Open Compliance Read-Only Metadata"
CUSTOM_ROLE_DESCRIPTION="Least-privilege read-only metadata list permissions for Open Compliance Google Cloud tests. No data or log-content access."

# Predefined viewer roles that grant configuration/posture metadata without data access.
PREDEFINED_ROLES=(
  roles/iam.securityReviewer
  roles/osconfig.viewer
  roles/securitycenter.findingsViewer
  roles/serviceusage.serviceUsageViewer
  roles/cloudfunctions.viewer
  roles/appengine.appViewer
  roles/container.clusterViewer
  # Grants bigquery.datasets.get (not in roles/iam.securityReviewer) so
  # google-cloud.bq-dataset-not-public can inspect BigQuery dataset metadata and ACLs
  # without reading table data.
  roles/bigquery.metadataViewer
)

# Exact remaining metadata list permissions where no non-data predefined viewer role fits:
# - Backup and DR: roles/backupdr.viewer grants backup object listing and is flagged as a
#   restricted backup role by backupdr-vault-iam-controls.
# - Web Security Scanner: no read-only predefined viewer role exists (runner can start/stop scans).
# - Compute Engine instances: roles/compute.viewer includes VM screenshots and guest attributes.
# - Cloud Logging sinks: roles/logging.viewer grants opt-in log-content reading and
#   roles/logging.configWriter grants write access.
CUSTOM_PERMISSIONS=(
  backupdr.backupVaults.list
  backupdr.backupPlans.list
  backupdr.backupPlanAssociations.list
  backupdr.locations.list
  backupdr.operations.list
  cloudsecurityscanner.scans.list
  cloudsecurityscanner.scanruns.list
  compute.instances.list
  logging.sinks.list
)

TOKEN_ROLE="roles/iam.serviceAccountTokenCreator"
# Base APIs the connector calls, including the four APIs required by the critical exposure tests
# (Cloud Run Admin, Cloud Functions, Cloud KMS, and BigQuery) in every project read so those tests
# do not report insufficient evidence. Workload and paid APIs (Compute Engine, App Engine, GKE,
# OS Config, Backup and DR, Security Command Center and its Security Center Management API, Web
# Security Scanner) are left as they are:
# enabling Compute Engine creates the default network in a project that has none, and enabling
# paid services can incur charges.
APIS=(
  iamcredentials.googleapis.com
  iam.googleapis.com
  cloudresourcemanager.googleapis.com
  serviceusage.googleapis.com
  storage.googleapis.com
  sqladmin.googleapis.com
  logging.googleapis.com
  # Cloud Run Admin API: needed by google-cloud.run-no-public-invoker and to inspect the backing
  # Cloud Run services of 2nd gen Cloud Functions (google-cloud.functions-no-public-invoker).
  run.googleapis.com
  # Cloud Functions API: needed by google-cloud.functions-no-public-invoker (and
  # google-cloud.unsupported-online-service-runtimes).
  cloudfunctions.googleapis.com
  # Cloud KMS API: needed by google-cloud.kms-key-not-public to inspect key ring and key IAM policies.
  cloudkms.googleapis.com
  # BigQuery API: needed by google-cloud.bq-dataset-not-public to list datasets and read dataset ACLs.
  bigquery.googleapis.com
  # Essential Contacts API (no charge): needed by google-cloud.essential-contacts-security to read
  # the security contacts Google resolves for the project, its folders and its organization.
  essentialcontacts.googleapis.com
  # Cloud Monitoring API: needed by google-cloud.logging-sinks-and-alerts to list alert policies.
  monitoring.googleapis.com
)
PROJECT_APIS=(
  serviceusage.googleapis.com
  storage.googleapis.com
  sqladmin.googleapis.com
  logging.googleapis.com
  # Cloud Run Admin API: needed by google-cloud.run-no-public-invoker and to inspect the backing
  # Cloud Run services of 2nd gen Cloud Functions (google-cloud.functions-no-public-invoker).
  run.googleapis.com
  # Cloud Functions API: needed by google-cloud.functions-no-public-invoker (and
  # google-cloud.unsupported-online-service-runtimes).
  cloudfunctions.googleapis.com
  # Cloud KMS API: needed by google-cloud.kms-key-not-public to inspect key ring and key IAM policies.
  cloudkms.googleapis.com
  # BigQuery API: needed by google-cloud.bq-dataset-not-public to list datasets and read dataset ACLs.
  bigquery.googleapis.com
  # Essential Contacts API (no charge): needed by google-cloud.essential-contacts-security to read
  # the security contacts Google resolves for the project, its folders and its organization.
  essentialcontacts.googleapis.com
  # Cloud Monitoring API: needed by google-cloud.logging-sinks-and-alerts to list alert policies.
  monitoring.googleapis.com
)

projects=""
organization=""
host=""
operator=""
workspace=""
key_file=""

usage() {
  sed -n '2,22s/^# \{0,1\}//p' "$0"
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --projects) projects="${2:-}"; shift 2 ;;
    --organization) organization="${2:-}"; shift 2 ;;
    --host-project) host="${2:-}"; shift 2 ;;
    --operator) operator="${2:-}"; shift 2 ;;
    --workspace) workspace="${2:-}"; shift 2 ;;
    --key-file) key_file="${2:-}"; shift 2 ;;
    --service-account-name) NAME="${2:-}"; shift 2 ;;
    --custom-role-id) CUSTOM_ROLE_ID="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "Unknown option: $1" >&2; usage ;;
  esac
done

projects="${projects//[[:space:]]/}"
if [ -n "$projects" ] && [ -n "$organization" ]; then
  echo "Choose --projects or --organization, not both." >&2; exit 2
fi
if [ -z "$projects" ] && [ -z "$organization" ]; then
  echo "Name the projects (--projects) or the organization (--organization)." >&2; exit 2
fi
if [ -z "$key_file" ] && { [ -z "$operator" ] || [ -z "$workspace" ]; }; then
  echo "--operator and --workspace are required, unless --key-file asks for a key." >&2; exit 2
fi
if [ -n "$key_file" ] && [ -e "$key_file" ]; then
  echo "$key_file already exists; name a new file for the key." >&2; exit 2
fi
project_list=()
if [ -n "$projects" ]; then
  case "$projects" in
    ,*|*,|*,,*)
      echo "Empty project ID in --projects: $projects" >&2
      exit 2
      ;;
  esac
  IFS=',' read -r -a project_list <<< "$projects"
  for project in "${project_list[@]}"; do
    if [ -z "$project" ]; then
      echo "Empty project ID in --projects: $projects" >&2
      exit 2
    fi
  done
fi
if [ -z "$host" ]; then
  if [ -n "$organization" ]; then
    echo "--host-project is required with --organization." >&2; exit 2
  fi
  host="${project_list[0]}"
fi
case "$operator" in
  "") member="" ;;
  *:*) member="$operator" ;;
  *) member="user:$operator" ;;
esac
account="$NAME@$host.iam.gserviceaccount.com"
custom_permissions_csv="$(IFS=,; echo "${CUSTOM_PERMISSIONS[*]}")"

ensure_custom_role() {
  local scope_flag="$1"
  local scope_id="$2"
  if gcloud iam roles describe "$CUSTOM_ROLE_ID" "$scope_flag" "$scope_id" >/dev/null 2>&1; then
    echo "Updating custom role $CUSTOM_ROLE_ID on $scope_id"
    gcloud iam roles update "$CUSTOM_ROLE_ID" "$scope_flag" "$scope_id" \
      --title "$CUSTOM_ROLE_TITLE" \
      --description "$CUSTOM_ROLE_DESCRIPTION" \
      --permissions "$custom_permissions_csv" \
      --stage GA --quiet >/dev/null
  else
    echo "Creating custom role $CUSTOM_ROLE_ID on $scope_id"
    gcloud iam roles create "$CUSTOM_ROLE_ID" "$scope_flag" "$scope_id" \
      --title "$CUSTOM_ROLE_TITLE" \
      --description "$CUSTOM_ROLE_DESCRIPTION" \
      --permissions "$custom_permissions_csv" \
      --stage GA --quiet >/dev/null
  fi
}

echo "Enabling base APIs the connector calls in $host"
gcloud services enable "${APIS[@]}" --project "$host"
if [ "${#project_list[@]}" -gt 0 ]; then
  for project in "${project_list[@]}"; do
    [ "$project" = "$host" ] && continue
    echo "Enabling base APIs the tests read in $project"
    gcloud services enable "${PROJECT_APIS[@]}" --project "$project"
  done
fi

if gcloud iam service-accounts describe "$account" --project "$host" >/dev/null 2>&1; then
  echo "Service account $account already exists"
else
  echo "Creating service account $account"
  gcloud iam service-accounts create "$NAME" --project "$host" \
    --display-name "Open Compliance read-only" \
    --description "Reads Google Cloud configuration for Open Compliance tests. No write access."
fi

if [ -n "$organization" ]; then
  ensure_custom_role --organization "$organization"
  custom_role="organizations/$organization/roles/$CUSTOM_ROLE_ID"
  for role in "${PREDEFINED_ROLES[@]}" "$custom_role"; do
    echo "Granting $role on organization $organization"
    gcloud organizations add-iam-policy-binding "$organization" \
      --member "serviceAccount:$account" --role "$role" --condition None >/dev/null
  done
else
  for project in "${project_list[@]}"; do
    ensure_custom_role --project "$project"
    custom_role="projects/$project/roles/$CUSTOM_ROLE_ID"
    for role in "${PREDEFINED_ROLES[@]}" "$custom_role"; do
      echo "Granting $role on project $project"
      gcloud projects add-iam-policy-binding "$project" \
        --member "serviceAccount:$account" --role "$role" --condition None >/dev/null
    done
  done
fi

if [ -n "$member" ]; then
  echo "Letting $member impersonate $account"
  gcloud iam service-accounts add-iam-policy-binding "$account" --project "$host" \
    --member "$member" --role "$TOKEN_ROLE" >/dev/null
fi

check_projects=()
if [ "${#project_list[@]}" -gt 0 ]; then
  check_projects=("${project_list[@]}")
else
  check_projects=("$host")
fi
for project in "${check_projects[@]}"; do
  enabled_compute="$(gcloud services list --enabled --project "$project" \
      --filter "config.name=compute.googleapis.com" --format "value(config.name)")"
  if ! grep -q -- compute <<< "$enabled_compute"; then
    echo "Note: the Compute Engine API is off in $project, so the network, firewall and VM tests"
    echo "      will show insufficient evidence there. Enabling it creates the default network."
    if [ "${#project_list[@]}" -eq 0 ]; then
      echo "      With an organization, the firewall tests need it on in this project for every project."
    fi
  fi
done

if [ -n "$key_file" ]; then
  existing="$(gcloud iam service-accounts keys list --iam-account "$account" --project "$host" \
      --managed-by user --format "value(name.basename())")"
  if [ -n "$existing" ]; then
    echo "Note: $account already has these keys; delete the ones no longer in use with"
    echo "      gcloud iam service-accounts keys delete KEY_ID --iam-account $account"
    echo "$existing" | sed 's/^/      /'
  fi
  echo "Creating a JSON key for $account in $key_file"
  if ! (umask 077 && gcloud iam service-accounts keys create "$key_file" \
      --iam-account "$account" --project "$host"); then
    echo "Google refused the key (its reason is above). One common cause is the organization policy" >&2
    echo "iam.disableServiceAccountKeyCreation: an organization policy administrator can allow keys" >&2
    echo "for $host, or connect the server with impersonation instead (docs/connector-setup.md)." >&2
    exit 1
  fi
fi

if [ -n "$key_file" ]; then
  if [ -n "$organization" ]; then
    scope_text="Organization ID: $organization"
  else
    scope_text="Projects: $projects"
  fi
  cat <<CONNECT

Done. In Open Compliance, open Connectors, Google Cloud, and choose Connect Google Cloud:

$scope_text
Service account key: choose $key_file (cloudshell download $key_file) or paste all of it

Then delete $key_file here. The server keeps the key encrypted and never shows it again.
CONNECT
  exit 0
fi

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

On the server, sign in once as $operator so Application Default Credentials can impersonate
the service account:

gcloud auth application-default login
gcloud auth application-default set-quota-project $host

Log-content inspection for google-cloud.cloud-logging-app-control-events stays opt-in and
was not granted by this script. See docs/connector-setup.md if you configure the
app_control_log_window_hours setting on google-cloud.cloud-logging-app-control-events's
Settings page.
SETTINGS
