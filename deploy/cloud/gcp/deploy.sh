#!/bin/bash
# Installs Open Compliance into a Google Cloud project from Cloud Shell (or any shell with gcloud
# and terraform). It asks for a few values, keeps the Terraform state in a bucket of the project,
# and applies the configuration in this directory. Run it again to change or repair the install.
set -euo pipefail
cd "$(dirname "$0")"

ask() {
    local prompt=$1 default=${2:-} answer
    if [ -n "$default" ]; then read -r -p "$prompt [$default]: " answer; else read -r -p "$prompt: " answer; fi
    printf '%s' "${answer:-$default}"
}

command -v terraform >/dev/null || { echo "Install Terraform first: https://developer.hashicorp.com/terraform/install" >&2; exit 1; }
command -v gcloud >/dev/null || { echo "Install the gcloud CLI first." >&2; exit 1; }

if [ -f terraform.tfvars ]; then
    echo "Using the values in $(pwd)/terraform.tfvars. Delete that file to answer the questions again."
    project=$(sed -n 's/^project_id *= *"\(.*\)"/\1/p' terraform.tfvars)
else
    echo "Open Compliance on Google Cloud. Press Enter to accept a default."
    project=$(ask "Project ID" "$(gcloud config get-value project 2>/dev/null || true)")
    region=$(ask "Region" "us-central1")
    domain=$(ask "Domain for the app, such as compliance.example.com (empty: use a free sslip.io name)" "")
    trust=$(ask "Domain for the public Trust Center (optional)" "")
    email=$(ask "Administrator email (for certificate notices)" "$(gcloud config get-value account 2>/dev/null || true)")
    free=$(ask "Use the free e2-micro? Slow, only in us-west1, us-central1 and us-east1 (yes/no)" "no")
    case "$free" in y|yes|Y|YES) free=true ;; *) free=false ;; esac
    cat >terraform.tfvars <<VARS
project_id          = "$project"
region              = "$region"
domain              = "$domain"
trust_center_domain = "$trust"
admin_email         = "$email"
free_tier           = $free
VARS
fi
[ -n "$project" ] || { echo "No project ID." >&2; exit 1; }

# The state goes to a versioned bucket in the project, so anyone with access can change the
# install later, from any machine.
state_bucket="${project}-opencompliance-tfstate"
gcloud services enable storage.googleapis.com --project "$project" >/dev/null
if ! gcloud storage buckets describe "gs://$state_bucket" --project "$project" >/dev/null 2>&1; then
    gcloud storage buckets create "gs://$state_bucket" --project "$project" \
        --location "$(sed -n 's/^region *= *"\(.*\)"/\1/p' terraform.tfvars)" \
        --uniform-bucket-level-access --public-access-prevention
    gcloud storage buckets update "gs://$state_bucket" --versioning
fi
cat >state.tf <<STATE
terraform {
  backend "gcs" {
    bucket = "$state_bucket"
    prefix = "opencompliance"
  }
}
STATE

terraform init -input=false -upgrade >/dev/null
terraform apply -input=false
echo
terraform output
cat <<'NEXT'

Next:
  1. If you entered a domain, create the A record(s) shown under dns_records at your DNS provider.
  2. Wait about 10 minutes, then run the setup_link_command above and open the link it prints.
     It makes you the first administrator.
NEXT
