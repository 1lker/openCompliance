#!/bin/sh
# Creates the Open Compliance read-only role with the plain AWS CLI, the same role the
# CloudFormation template in this folder creates: AWS managed SecurityAudit (which already
# includes the read-only IAM Identity Center sso:* and identitystore:* checks when deployed
# in the AWS Organizations management account or a delegated administrator account) plus the
# narrow OpenComplianceBackupRestoreReadOnly inline policy (backup:ListRestoreJobs).
#
# Usage: deploy/aws/create-read-only-role.sh <trusted-principal-arn> <external-id> [role-name]
# Run it with credentials allowed to create IAM roles in the account Open Compliance reads,
# for example: AWS_PROFILE=admin deploy/aws/create-read-only-role.sh arn:aws:iam::111122223333:root "$external_id"
set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  echo "usage: $0 <trusted-principal-arn> <external-id> [role-name]" >&2
  exit 64
fi
principal=$1
external_id=$2
role=${3:-OpenComplianceReadOnly}

trust=$(printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"%s"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"%s"}}}]}' "$principal" "$external_id")

aws iam create-role \
  --role-name "$role" \
  --description "Read-only access for the Open Compliance AWS tests." \
  --assume-role-policy-document "$trust" \
  --query Role.Arn --output text
aws iam attach-role-policy \
  --role-name "$role" \
  --policy-arn "arn:aws:iam::aws:policy/SecurityAudit"

backup_restore_policy='{"Version":"2012-10-17","Statement":[{"Sid":"ReadBackupRestoreTesting","Effect":"Allow","Action":["backup:ListRestoreJobs"],"Resource":"*"}]}'
aws iam put-role-policy \
  --role-name "$role" \
  --policy-name "OpenComplianceBackupRestoreReadOnly" \
  --policy-document "$backup_restore_policy"
