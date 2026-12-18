#!/usr/bin/env bash
# Creates the Open Compliance read-only role with the plain AWS CLI, the same role the
# CloudFormation template in this folder creates: AWS managed SecurityAudit (which already
# includes the read-only IAM Identity Center sso:* and identitystore:* checks when deployed
# in the AWS Organizations management account or a delegated administrator account) plus the
# narrow OpenComplianceBackupRestoreReadOnly inline policy (backup:ListRestoreJobs, account:GetAlternateContact).
#
# Usage: deploy/aws/create-read-only-role.sh <trusted-principal-arn> <external-id> [role-name]
# Run it with credentials allowed to create IAM roles in the account Open Compliance reads,
# for example: AWS_PROFILE=admin deploy/aws/create-read-only-role.sh arn:aws:iam::111122223333:root "$external_id"
set -euo pipefail

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  echo "usage: $0 <trusted-principal-arn> <external-id> [role-name]" >&2
  exit 64
fi
principal="$1"
external_id="$2"
role="${3:-OpenComplianceReadOnly}"

# Match the parameter validation patterns in deploy/aws/open-compliance-read-only-role.yaml.
if [[ ! "$principal" =~ ^arn:aws[a-z-]*:(iam|sts)::[0-9]{12}:.+$ ]]; then
  echo "Invalid trusted principal ARN: $principal" >&2
  exit 64
fi
if [ "${#external_id}" -lt 2 ] || [ "${#external_id}" -gt 1224 ] || [[ ! "$external_id" =~ ^[A-Za-z0-9+=,.@:/_-]+$ ]]; then
  echo "Invalid external ID: must be 2 to 1224 characters from [A-Za-z0-9+=,.@:/_-]." >&2
  exit 64
fi
if [[ ! "$role" =~ ^[A-Za-z0-9+=,.@_-]{1,64}$ ]]; then
  echo "Invalid role name: must be 1 to 64 characters from [A-Za-z0-9+=,.@_-]." >&2
  exit 64
fi

command -v aws >/dev/null || { echo "The AWS CLI (aws) is required." >&2; exit 1; }
command -v jq >/dev/null || { echo "jq is required to construct the IAM trust policy JSON safely." >&2; exit 1; }

caller_arn="$(aws sts get-caller-identity --query Arn --output text)"
partition="${caller_arn#arn:}"
partition="${partition%%:*}"
if [[ ! "$partition" =~ ^aws(-[a-z]+)*$ ]]; then
  echo "Could not determine a valid AWS partition from caller ARN: $caller_arn" >&2
  exit 1
fi

trust="$(jq -nc \
  --arg principal "$principal" \
  --arg external_id "$external_id" \
  '{
    Version: "2012-10-17",
    Statement: [{
      Effect: "Allow",
      Principal: { AWS: $principal },
      Action: "sts:AssumeRole",
      Condition: { StringEquals: { "sts:ExternalId": $external_id } }
    }]
  }')"

aws iam create-role \
  --role-name "$role" \
  --description "Read-only access for the Open Compliance AWS tests." \
  --assume-role-policy-document "$trust" \
  --query Role.Arn --output text
aws iam attach-role-policy \
  --role-name "$role" \
  --policy-arn "arn:${partition}:iam::aws:policy/SecurityAudit"

backup_restore_policy='{"Version":"2012-10-17","Statement":[{"Sid":"ReadBackupRestoreTesting","Effect":"Allow","Action":["backup:ListRestoreJobs"],"Resource":"*"},{"Sid":"ReadAccountSecurityContact","Effect":"Allow","Action":["account:GetAlternateContact"],"Resource":"*"}]}'
aws iam put-role-policy \
  --role-name "$role" \
  --policy-name "OpenComplianceBackupRestoreReadOnly" \
  --policy-document "$backup_restore_policy"
