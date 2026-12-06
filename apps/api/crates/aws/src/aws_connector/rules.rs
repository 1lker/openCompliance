//! The AWS rules this release runs, with the wording the test catalog shows. Rule IDs,
//! conditions and permissions follow the audited AWS test research.

use crate::connector_contract::{
    Provider, RuleIdentity,
    catalog::{CatalogRule, RuleVersion},
};

const fn identity(
    id: &'static str,
    version: &'static str,
    check_prefix: &'static str,
    permissions: &'static [&'static str],
    title: &'static str,
    statement: &'static str,
) -> RuleIdentity {
    RuleIdentity {
        id,
        version,
        provider: Provider::Aws,
        permissions,
        check_prefix,
        record_addressed: true,
        title,
        statement,
    }
}

pub(crate) const S3_PUBLIC_ACCESS: RuleIdentity = identity(
    "aws-s3-account-public-access-block",
    "aws-s3-account-public-access-block@1",
    "aws-s3-account-public-access",
    &["s3:GetAccountPublicAccessBlock"],
    "S3 Block Public Access for the account",
    "All four account-level S3 Block Public Access settings are on.",
);

pub(crate) const CLOUDTRAIL: RuleIdentity = identity(
    "aws-cloudtrail-all-regions",
    "aws-cloudtrail-all-regions@1",
    "aws-cloudtrail-regions",
    &[
        "ec2:DescribeRegions",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetEventSelectors",
    ],
    "CloudTrail logging in every selected Region",
    "A multi-Region trail records read and write management events, and every selected Region has a trail that is logging with no failing delivery.",
);

pub(crate) const ROOT_MFA: RuleIdentity = identity(
    "aws-root-mfa",
    "aws-root-mfa@1",
    "aws-root-mfa",
    &[
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:GetAccountSummary",
    ],
    "Root user MFA",
    "The root user has MFA turned on, or has no credentials at all.",
);

pub(crate) const ROOT_ACCESS_KEYS: RuleIdentity = identity(
    "aws-root-no-access-keys",
    "aws-root-no-access-keys@1",
    "aws-root-access-keys",
    &[
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:GetAccountSummary",
    ],
    "No root access keys",
    "The root user has no active access keys.",
);

pub(crate) const PASSWORD_POLICY: RuleIdentity = identity(
    "aws-iam-password-policy",
    "aws-iam-password-policy@1",
    "aws-iam-password-policy",
    &[
        "iam:GetAccountPasswordPolicy",
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
    ],
    "IAM password policy",
    "The account password policy meets the configured standard.",
);

pub(crate) const GUARDDUTY: RuleIdentity = identity(
    "aws-guardduty-enabled",
    "aws-guardduty-enabled@1",
    "aws-guardduty",
    &[
        "ec2:DescribeRegions",
        "guardduty:ListDetectors",
        "guardduty:GetDetector",
    ],
    "GuardDuty in every selected Region",
    "Every selected Region has an enabled GuardDuty detector.",
);

pub(crate) const EBS_ENCRYPTION: RuleIdentity = identity(
    "aws-ec2-ebs-default-encryption",
    "aws-ec2-ebs-default-encryption@1",
    "aws-ebs-default-encryption",
    &["ec2:DescribeRegions", "ec2:GetEbsEncryptionByDefault"],
    "EBS encryption by default",
    "EBS encryption by default is on in every selected Region.",
);

pub(crate) const ACCESS_ANALYZER: RuleIdentity = identity(
    "aws-access-analyzer-enabled",
    "aws-access-analyzer-enabled@1",
    "aws-access-analyzer",
    &["ec2:DescribeRegions", "access-analyzer:ListAnalyzers"],
    "IAM Access Analyzer in every selected Region",
    "Every selected Region has an active external access analyzer.",
);

pub(crate) const CONFIG_RECORDER: RuleIdentity = identity(
    "aws-config-recorder-enabled",
    "aws-config-recorder-enabled@1",
    "aws-config-recorder",
    &[
        "ec2:DescribeRegions",
        "config:DescribeConfigurationRecorders",
        "config:DescribeConfigurationRecorderStatus",
        "config:DescribeDeliveryChannels",
    ],
    "AWS Config recorder in every selected Region",
    "Every selected Region has an AWS Config recorder that records all supported resources, with a delivery channel.",
);

pub(crate) const SECURITY_HUB: RuleIdentity = identity(
    "aws-securityhub-enabled",
    "aws-securityhub-enabled@1",
    "aws-securityhub",
    &[
        "ec2:DescribeRegions",
        "securityhub:DescribeHub",
        "securityhub:GetEnabledStandards",
    ],
    "Security Hub in every selected Region",
    "Security Hub CSPM is on with a ready security standard in every selected Region.",
);

pub(crate) const CONSOLE_USERS_MFA: RuleIdentity = identity(
    "aws-iam-console-users-mfa",
    "aws-iam-console-users-mfa@1",
    "aws-iam-console-users-mfa",
    &["iam:GenerateCredentialReport", "iam:GetCredentialReport"],
    "MFA for IAM users with a console password",
    "Every IAM user with a console password has MFA.",
);

pub(crate) const ADMIN_USERS_MFA: RuleIdentity = identity(
    "aws-iam-admin-users-mfa",
    "aws-iam-admin-users-mfa@1",
    "aws-iam-admin-users-mfa",
    &[
        "iam:GetAccountAuthorizationDetails",
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
    ],
    "MFA for IAM administrators",
    "Every IAM user with administrator rights, directly or through a group, has MFA.",
);

pub(crate) const FULL_ADMIN_POLICIES: RuleIdentity = identity(
    "aws-iam-no-full-admin-custom-policies",
    "aws-iam-no-full-admin-custom-policies@1",
    "aws-iam-no-full-admin-custom-policies",
    &["iam:GetAccountAuthorizationDetails"],
    "No custom policy grants full administrator access",
    "No customer managed policy in use and no inline policy allows every action on every resource.",
);

pub(crate) const ADMIN_PORTS: RuleIdentity = identity(
    "aws-ec2-no-admin-ports-open",
    "aws-ec2-no-admin-ports-open@1",
    "aws-ec2-no-admin-ports-open",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroupRules",
        "ec2:DescribeNetworkInterfaces",
    ],
    "No remote administration port open to the internet",
    "No security group allows SSH or RDP from the whole internet in any selected Region.",
);

pub(crate) const HIGH_RISK_PORTS: RuleIdentity = identity(
    "aws-ec2-no-high-risk-ports-open",
    "aws-ec2-no-high-risk-ports-open@1",
    "aws-ec2-no-high-risk-ports-open",
    &["ec2:DescribeRegions", "ec2:DescribeSecurityGroupRules"],
    "No high-risk port open to the internet",
    "No security group allows a high-risk port from the whole internet in any selected Region.",
);

pub(crate) const VOLUMES_ENCRYPTED: RuleIdentity = identity(
    "aws-ec2-ebs-volumes-encrypted",
    "aws-ec2-ebs-volumes-encrypted@1",
    "aws-ec2-ebs-volumes-encrypted",
    &["ec2:DescribeRegions", "ec2:DescribeVolumes"],
    "Attached EBS volumes encrypted",
    "Every attached EBS volume in every selected Region is encrypted.",
);

pub(crate) const PUBLIC_SNAPSHOTS: RuleIdentity = identity(
    "aws-ec2-ebs-snapshots-not-public",
    "aws-ec2-ebs-snapshots-not-public@1",
    "aws-ec2-ebs-snapshots-not-public",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeSnapshots",
        "ec2:GetSnapshotBlockPublicAccessState",
    ],
    "No public EBS snapshots",
    "No snapshot of the account can be restored by everyone, and snapshot block public access blocks all sharing in every selected Region.",
);

pub(crate) const PUBLIC_IMAGES: RuleIdentity = identity(
    "aws-ec2-no-public-amis",
    "aws-ec2-no-public-amis@1",
    "aws-ec2-no-public-amis",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeImages",
        "ec2:GetImageBlockPublicAccessState",
    ],
    "No public AMIs",
    "No AMI of the account is public, and AMI block public access is on in every selected Region.",
);

pub(crate) const RDS_NOT_PUBLIC: RuleIdentity = identity(
    "aws-rds-not-public",
    "aws-rds-not-public@1",
    "aws-rds-not-public",
    &["ec2:DescribeRegions", "rds:DescribeDBInstances"],
    "No publicly accessible RDS instance",
    "No DB instance the RDS API lists, of any engine, is publicly accessible in any selected Region.",
);

pub(crate) const RDS_ENCRYPTED: RuleIdentity = identity(
    "aws-rds-encrypted",
    "aws-rds-encrypted@1",
    "aws-rds-encrypted",
    &[
        "ec2:DescribeRegions",
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
    ],
    "RDS instances and clusters encrypted at rest",
    "Every DB instance and DB cluster the RDS API lists, of any engine, is encrypted at rest in every selected Region.",
);

pub(crate) const RDS_SNAPSHOTS_NOT_PUBLIC: RuleIdentity = identity(
    "aws-rds-snapshots-not-public",
    "aws-rds-snapshots-not-public@1",
    "aws-rds-snapshots-not-public",
    &[
        "ec2:DescribeRegions",
        "rds:DescribeDBSnapshots",
        "rds:DescribeDBSnapshotAttributes",
        "rds:DescribeDBClusterSnapshots",
        "rds:DescribeDBClusterSnapshotAttributes",
    ],
    "No public RDS or Aurora snapshots",
    "No manual DB snapshot or DB cluster snapshot of the account can be restored by every AWS account in any selected Region.",
);

pub(crate) const RDS_SNAPSHOTS_ENCRYPTED: RuleIdentity = identity(
    "aws-rds-snapshots-encrypted",
    "aws-rds-snapshots-encrypted@1",
    "aws-rds-snapshots-encrypted",
    &[
        "ec2:DescribeRegions",
        "rds:DescribeDBSnapshots",
        "rds:DescribeDBClusterSnapshots",
    ],
    "RDS and Aurora snapshots encrypted",
    "Every DB snapshot and DB cluster snapshot of the account, automated or manual, is encrypted at rest in every selected Region.",
);

pub(crate) const DOCUMENTDB_ENCRYPTED: RuleIdentity = identity(
    "aws-documentdb-cluster-encrypted-at-rest",
    "aws-documentdb-cluster-encrypted-at-rest@1",
    "aws-documentdb-cluster-encrypted-at-rest",
    &["ec2:DescribeRegions", "rds:DescribeDBClusters"],
    "DocumentDB clusters encrypted at rest",
    "Every Amazon DocumentDB cluster is encrypted at rest in every selected Region.",
);

pub(crate) const DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC: RuleIdentity = identity(
    "aws-documentdb-manual-snapshot-not-public",
    "aws-documentdb-manual-snapshot-not-public@1",
    "aws-documentdb-manual-snapshot-not-public",
    &[
        "ec2:DescribeRegions",
        "rds:DescribeDBClusterSnapshots",
        "rds:DescribeDBClusterSnapshotAttributes",
    ],
    "No public DocumentDB snapshots",
    "No manual Amazon DocumentDB cluster snapshot of the account can be restored by every AWS account in any selected Region.",
);

pub(crate) const NEPTUNE_ENCRYPTED: RuleIdentity = identity(
    "aws-neptune-encrypted-at-rest",
    "aws-neptune-encrypted-at-rest@1",
    "aws-neptune-encrypted-at-rest",
    &["ec2:DescribeRegions", "rds:DescribeDBClusters"],
    "Neptune clusters encrypted at rest",
    "Every Amazon Neptune DB cluster is encrypted at rest in every selected Region.",
);

pub(crate) const NEPTUNE_SNAPSHOTS_NOT_PUBLIC: RuleIdentity = identity(
    "aws-neptune-snapshots-not-public",
    "aws-neptune-snapshots-not-public@1",
    "aws-neptune-snapshots-not-public",
    &[
        "ec2:DescribeRegions",
        "rds:DescribeDBClusterSnapshots",
        "rds:DescribeDBClusterSnapshotAttributes",
    ],
    "No public Neptune snapshots",
    "No manual Amazon Neptune DB cluster snapshot of the account can be restored by every AWS account in any selected Region.",
);

pub(crate) const QUEUE_POLICY: RuleIdentity = identity(
    "aws-sqs-queue-policy-not-public",
    "aws-sqs-queue-policy-not-public@1",
    "aws-sqs-queue-policy-not-public",
    &[
        "ec2:DescribeRegions",
        "sqs:ListQueues",
        "sqs:GetQueueAttributes",
    ],
    "No public SQS queue policies",
    "No SQS queue policy in any selected Region allows everyone without a condition that limits access to named callers.",
);

pub(crate) const TOPIC_POLICY: RuleIdentity = identity(
    "aws-sns-topic-policy-not-public",
    "aws-sns-topic-policy-not-public@1",
    "aws-sns-topic-policy-not-public",
    &[
        "ec2:DescribeRegions",
        "sns:ListTopics",
        "sns:GetTopicAttributes",
    ],
    "No public SNS topic policies",
    "No SNS topic policy in any selected Region allows everyone without a condition that limits access to named callers.",
);

pub(crate) const KEY_POLICY: RuleIdentity = identity(
    "aws-kms-keys-not-public",
    "aws-kms-keys-not-public@1",
    "aws-kms-keys-not-public",
    &[
        "ec2:DescribeRegions",
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyPolicy",
    ],
    "No public KMS key policies",
    "No customer managed KMS key policy in any selected Region allows everyone without a condition that limits access to named callers.",
);

pub(crate) const FUNCTION_POLICY: RuleIdentity = identity(
    "aws-lambda-not-public",
    "aws-lambda-not-public@1",
    "aws-lambda-not-public",
    &[
        "ec2:DescribeRegions",
        "lambda:ListFunctions",
        "lambda:GetPolicy",
    ],
    "No public Lambda function policies",
    "No Lambda function policy in any selected Region allows everyone without a condition that limits access to named callers, or lets Amazon S3 invoke a function without aws:SourceAccount.",
);

pub(crate) const FUNCTION_URL_AUTH: RuleIdentity = identity(
    "aws-lambda-function-url-auth",
    "aws-lambda-function-url-auth@1",
    "aws-lambda-function-url-auth",
    &[
        "ec2:DescribeRegions",
        "lambda:ListFunctions",
        "lambda:ListFunctionUrlConfigs",
    ],
    "Lambda function URLs require IAM authentication",
    "Every Lambda function URL in every selected Region has the auth type AWS_IAM.",
);

pub(crate) const REPOSITORY_POLICY: RuleIdentity = identity(
    "aws-ecr-no-public-repository-policy",
    "aws-ecr-no-public-repository-policy@1",
    "aws-ecr-no-public-repository-policy",
    &[
        "ec2:DescribeRegions",
        "ecr:DescribeRepositories",
        "ecr:GetRepositoryPolicy",
    ],
    "No public ECR repository policies",
    "No ECR repository policy in any selected Region allows everyone without a condition that limits access to named callers.",
);

pub(crate) const PUBLIC_DOCUMENTS: RuleIdentity = identity(
    "aws-ssm-documents-not-public",
    "aws-ssm-documents-not-public@1",
    "aws-ssm-documents-not-public",
    &[
        "ec2:DescribeRegions",
        "ssm:ListDocuments",
        "ssm:DescribeDocumentPermission",
        "ssm:GetServiceSetting",
    ],
    "No public Systems Manager documents",
    "No Systems Manager document the account owns is shared with every AWS account, and block public sharing is on in every selected Region.",
);

pub(crate) const EFS_ENCRYPTED: RuleIdentity = identity(
    "aws-efs-encrypted",
    "aws-efs-encrypted@1",
    "aws-efs-encrypted",
    &[
        "ec2:DescribeRegions",
        "elasticfilesystem:DescribeFileSystems",
    ],
    "EFS file systems encrypted at rest",
    "Every EFS file system of the account is encrypted at rest in every selected Region.",
);

pub(crate) const ELASTICACHE_ENCRYPTED: RuleIdentity = identity(
    "aws-elasticache-replication-group-encrypted-at-rest",
    "aws-elasticache-replication-group-encrypted-at-rest@1",
    "aws-elasticache-replication-group-encrypted-at-rest",
    &[
        "ec2:DescribeRegions",
        "elasticache:DescribeReplicationGroups",
    ],
    "ElastiCache replication groups encrypted at rest",
    "Every ElastiCache replication group of the account is encrypted at rest in every selected Region.",
);

pub(crate) const OPENSEARCH_ENCRYPTED: RuleIdentity = identity(
    "aws-opensearch-encrypted-at-rest",
    "aws-opensearch-encrypted-at-rest@1",
    "aws-opensearch-encrypted-at-rest",
    &[
        "ec2:DescribeRegions",
        "es:ListDomainNames",
        "es:DescribeDomain",
    ],
    "OpenSearch domains encrypted at rest",
    "Every OpenSearch and Elasticsearch domain of the account is encrypted at rest in every selected Region.",
);

pub(crate) const REDSHIFT_ENCRYPTED: RuleIdentity = identity(
    "aws-redshift-encrypted-at-rest",
    "aws-redshift-encrypted-at-rest@1",
    "aws-redshift-encrypted-at-rest",
    &["ec2:DescribeRegions", "redshift:DescribeClusters"],
    "Redshift clusters encrypted at rest",
    "Every provisioned Redshift cluster of the account is encrypted at rest in every selected Region.",
);

pub(crate) const DAX_ENCRYPTED: RuleIdentity = identity(
    "aws-dax-encryption",
    "aws-dax-encryption@1",
    "aws-dax-encryption",
    &["ec2:DescribeRegions", "dax:DescribeClusters"],
    "DAX clusters encrypted at rest and in transit",
    "Every DAX cluster of the account is encrypted at rest and its endpoint uses TLS in every selected Region.",
);

pub(crate) const RECOVERY_POINTS_ENCRYPTED: RuleIdentity = identity(
    "aws-backup-recovery-points-encrypted",
    "aws-backup-recovery-points-encrypted@1",
    "aws-backup-recovery-points-encrypted",
    &[
        "ec2:DescribeRegions",
        "backup:ListBackupVaults",
        "backup:ListRecoveryPointsByBackupVault",
    ],
    "AWS Backup recovery points encrypted",
    "Every recovery point in every backup vault of the account is encrypted in every selected Region.",
);

pub(crate) const REDSHIFT_NOT_PUBLIC: RuleIdentity = identity(
    "aws-redshift-not-public",
    "aws-redshift-not-public@1",
    "aws-redshift-not-public",
    &["ec2:DescribeRegions", "redshift:DescribeClusters"],
    "No publicly accessible Redshift cluster",
    "No provisioned Redshift cluster of the account is publicly accessible in any selected Region.",
);

pub(crate) const REDSHIFT_PORT_NOT_OPEN: RuleIdentity = identity(
    "aws-redshift-port-not-open-to-internet",
    "aws-redshift-port-not-open-to-internet@1",
    "aws-redshift-port-not-open-to-internet",
    &[
        "ec2:DescribeRegions",
        "redshift:DescribeClusters",
        "ec2:DescribeSecurityGroupRules",
    ],
    "No Redshift cluster port open to the internet",
    "No security group of a provisioned Redshift cluster allows the cluster's port from the whole internet in any selected Region.",
);

pub(crate) const REDSHIFT_SERVERLESS_NOT_PUBLIC: RuleIdentity = identity(
    "aws-redshiftserverless-not-public",
    "aws-redshiftserverless-not-public@1",
    "aws-redshiftserverless-not-public",
    &["ec2:DescribeRegions", "redshift-serverless:ListWorkgroups"],
    "No publicly accessible Redshift Serverless workgroup",
    "No Redshift Serverless workgroup of the account is publicly accessible in any selected Region.",
);

/// Every AWS rule, in the order a run records them.
pub const ALL: [RuleIdentity; 42] = [
    S3_PUBLIC_ACCESS,
    CLOUDTRAIL,
    ROOT_MFA,
    ROOT_ACCESS_KEYS,
    PASSWORD_POLICY,
    GUARDDUTY,
    EBS_ENCRYPTION,
    ACCESS_ANALYZER,
    CONFIG_RECORDER,
    SECURITY_HUB,
    CONSOLE_USERS_MFA,
    ADMIN_USERS_MFA,
    FULL_ADMIN_POLICIES,
    ADMIN_PORTS,
    HIGH_RISK_PORTS,
    VOLUMES_ENCRYPTED,
    PUBLIC_SNAPSHOTS,
    PUBLIC_IMAGES,
    RDS_NOT_PUBLIC,
    RDS_ENCRYPTED,
    RDS_SNAPSHOTS_NOT_PUBLIC,
    RDS_SNAPSHOTS_ENCRYPTED,
    DOCUMENTDB_ENCRYPTED,
    DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC,
    NEPTUNE_ENCRYPTED,
    NEPTUNE_SNAPSHOTS_NOT_PUBLIC,
    QUEUE_POLICY,
    TOPIC_POLICY,
    KEY_POLICY,
    FUNCTION_POLICY,
    FUNCTION_URL_AUTH,
    REPOSITORY_POLICY,
    PUBLIC_DOCUMENTS,
    EFS_ENCRYPTED,
    ELASTICACHE_ENCRYPTED,
    OPENSEARCH_ENCRYPTED,
    REDSHIFT_ENCRYPTED,
    DAX_ENCRYPTED,
    RECOVERY_POINTS_ENCRYPTED,
    REDSHIFT_NOT_PUBLIC,
    REDSHIFT_PORT_NOT_OPEN,
    REDSHIFT_SERVERLESS_NOT_PUBLIC,
];

const REGION_SCOPE: &str = "The Regions selected for the connected AWS account, or every Region enabled for it when none are selected.";
const ACCOUNT_SCOPE: &str = "The connected AWS account.";
const READ_FAILURE: &str = "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer. The result names the call and every Region that could not be read.";

const fn catalog(
    rule: RuleIdentity,
    resource_scope: &'static str,
    how_to_fix: &'static str,
    versions: &'static [RuleVersion],
) -> CatalogRule {
    CatalogRule {
        rule,
        resource_scope,
        how_to_fix,
        versions,
    }
}

pub const CATALOG_S3_PUBLIC_ACCESS: CatalogRule = catalog(
    S3_PUBLIC_ACCESS,
    ACCOUNT_SCOPE,
    "Turn on all four Block Public Access settings for the account in the S3 console.",
    &[RuleVersion {
        version: "aws-s3-account-public-access-block@1",
        checks: "The four account-level S3 Block Public Access settings, as S3 Control reports them for the account.",
        passes_when: "Block public ACLs, ignore public ACLs, block public policies and restrict public buckets are all on.",
        fails_when: "Any of the four settings is off, or the account has no Block Public Access configuration.",
        insufficient_when: READ_FAILURE,
    }],
);

pub const CATALOG_CLOUDTRAIL: CatalogRule = catalog(
    CLOUDTRAIL,
    REGION_SCOPE,
    "Create a multi-Region trail, or an organization trail, that logs read and write management events, and fix the delivery error of any trail that reports one.",
    &[RuleVersion {
        version: "aws-cloudtrail-all-regions@1",
        checks: "Which trails exist in each selected Region, counting a multi-Region or organization trail in every Region it covers, whether each is logging now, whether its delivery is failing, and which management events it records.",
        passes_when: "A multi-Region trail is logging read and write management events, and every selected Region has a covering trail that is logging with no delivery error.",
        fails_when: "There is no such multi-Region trail, or a selected Region has no covering trail that is logging without a delivery error. A stopped trail fails.",
        insufficient_when: READ_FAILURE,
    }],
);

pub const CATALOG_ROOT_MFA: CatalogRule = catalog(
    ROOT_MFA,
    ACCOUNT_SCOPE,
    "Turn on MFA for the root user, or remove root credentials from member accounts with centralized root access.",
    &[RuleVersion {
        version: "aws-root-mfa@1",
        checks: "The root user row of the IAM credential report, cross-checked with the account summary.",
        passes_when: "The root user has MFA active, or has no password and no active access key.",
        fails_when: "The root user has a password or an active access key without MFA.",
        insufficient_when: "The credential report or account summary could not be read, IAM was still generating the report when the run's time ran out, or the two disagree.",
    }],
);

pub const CATALOG_ROOT_ACCESS_KEYS: CatalogRule = catalog(
    ROOT_ACCESS_KEYS,
    ACCOUNT_SCOPE,
    "Delete the root user's access keys and use IAM roles instead.",
    &[RuleVersion {
        version: "aws-root-no-access-keys@1",
        checks: "The root user's access keys in the IAM credential report, cross-checked with the account summary.",
        passes_when: "Neither root access key is active.",
        fails_when: "A root access key is active.",
        insufficient_when: "The credential report or account summary could not be read, IAM was still generating the report when the run's time ran out, or the two disagree.",
    }],
);

pub const CATALOG_PASSWORD_POLICY: CatalogRule = catalog(
    PASSWORD_POLICY,
    ACCOUNT_SCOPE,
    "Set an account password policy that meets your authentication standard, or move people to federated sign-in.",
    &[RuleVersion {
        version: "aws-iam-password-policy@1",
        checks: "The IAM account password policy against the configured standard: all four character classes, a minimum length, reuse prevention and a maximum age.",
        passes_when: "A policy exists, requires all four character classes, and meets the minimum length, reuse prevention and maximum age of the standard.",
        fails_when: "No policy exists, a value is below the standard, or reuse prevention or a maximum age is not set.",
        insufficient_when: "The policy or the credential report could not be read, or IAM was still generating the report when the run's time ran out. The result is not applicable when no IAM user has a console password.",
    }],
);

pub const CATALOG_GUARDDUTY: CatalogRule = catalog(
    GUARDDUTY,
    REGION_SCOPE,
    "Enable GuardDuty in every selected Region, ideally through the organization's delegated administrator.",
    &[RuleVersion {
        version: "aws-guardduty-enabled@1",
        checks: "Whether each selected Region has a GuardDuty detector and whether it is enabled.",
        passes_when: "Every selected Region has an enabled detector.",
        fails_when: "Never: GuardDuty is a paid service the team may not use.",
        insufficient_when: "A selected Region has no enabled detector, or could not be read.",
    }],
);

pub const CATALOG_EBS_ENCRYPTION: CatalogRule = catalog(
    EBS_ENCRYPTION,
    REGION_SCOPE,
    "Turn on EBS encryption by default in each selected Region.",
    &[RuleVersion {
        version: "aws-ec2-ebs-default-encryption@1",
        checks: "The account's EBS encryption by default setting in each selected Region.",
        passes_when: "EBS encryption by default is on in every selected Region.",
        fails_when: "It is off in a selected Region.",
        insufficient_when: READ_FAILURE,
    }],
);

pub const CATALOG_ACCESS_ANALYZER: CatalogRule = catalog(
    ACCESS_ANALYZER,
    REGION_SCOPE,
    "Create an account or organization analyzer in every selected Region.",
    &[RuleVersion {
        version: "aws-access-analyzer-enabled@1",
        checks: "The external access analyzers (account or organization) of IAM Access Analyzer in each selected Region.",
        passes_when: "Every selected Region has an active external access analyzer.",
        fails_when: "A selected Region has no external access analyzer, or only disabled or failed ones. In a member account an organization analyzer elsewhere cannot be seen, so name that account to the reviewer.",
        insufficient_when: "An analyzer is still being created, or a Region could not be read.",
    }],
);

pub const CATALOG_CONFIG_RECORDER: CatalogRule = catalog(
    CONFIG_RECORDER,
    REGION_SCOPE,
    "Turn on AWS Config with a recorder that records all supported resources and a delivery channel in every selected Region.",
    &[RuleVersion {
        version: "aws-config-recorder-enabled@1",
        checks: "The AWS Config recorder of each selected Region: whether it is recording, its last status, whether it records all supported resource types, its role and its delivery channel.",
        passes_when: "Every selected Region has a recorder that is recording all supported resource types with a successful last status, a delivery channel, and the AWS Config service-linked role.",
        fails_when: "A selected Region has no recorder, it is not recording, its last status is a failure, it has no delivery channel, or it uses another role.",
        insufficient_when: "A recorder has not reported a recording result yet, records only some resource types, or a Region could not be read.",
    }],
);

pub const CATALOG_SECURITY_HUB: CatalogRule = catalog(
    SECURITY_HUB,
    REGION_SCOPE,
    "Enable Security Hub CSPM and a standard such as AWS Foundational Security Best Practices in every selected Region.",
    &[RuleVersion {
        version: "aws-securityhub-enabled@1",
        checks: "Whether Security Hub CSPM is enabled in each selected Region and whether a security standard is ready.",
        passes_when: "Every selected Region has Security Hub CSPM enabled with at least one ready standard.",
        fails_when: "Never: Security Hub is a paid service the team may not use.",
        insufficient_when: "Security Hub is not enabled or has no ready standard in a selected Region, or a Region could not be read.",
    }],
);

/// When the credential report cannot settle a test.
const REPORT_FAILURE: &str = "The credential report could not be read or parsed, for example because the role lacks a permission or a service control policy denies it, or IAM was still generating the report when the run's time ran out. A user's row that could not be read leaves the result unproven unless another user already fails.";
/// When the account's authorization details cannot settle a test.
const AUTHORIZATION_FAILURE: &str = "The account's authorization details could not be read to the last page, for example because the role lacks a permission or a service control policy denies it, or a policy document could not be parsed. A policy that could not be read leaves the result unproven unless another one already fails.";

pub const CATALOG_CONSOLE_USERS_MFA: CatalogRule = catalog(
    CONSOLE_USERS_MFA,
    "Every IAM user of the connected AWS account, root left out.",
    "Assign an MFA device to each IAM user who signs in to the console, or move people to IAM Identity Center and remove IAM user passwords.",
    &[RuleVersion {
        version: "aws-iam-console-users-mfa@1",
        checks: "The password and MFA columns of every IAM user's row in the credential report, root left out.",
        passes_when: "Every IAM user with a console password has MFA active, or no IAM user has a console password.",
        fails_when: "An IAM user has a console password and no active MFA device; the result names each one.",
        insufficient_when: REPORT_FAILURE,
    }],
);

pub const CATALOG_ADMIN_USERS_MFA: CatalogRule = catalog(
    ADMIN_USERS_MFA,
    "Every IAM user of the connected AWS account with administrator rights, directly or through a group.",
    "Require MFA for every administrator, or replace administrator IAM users with IAM Identity Center permission sets.",
    &[RuleVersion {
        version: "aws-iam-admin-users-mfa@1",
        checks: "Which IAM users hold AdministratorAccess or a policy allowing every action on every resource, attached or inline, directly or through a group, and whether the credential report shows MFA active for each.",
        passes_when: "Every administrator user has MFA active, or no IAM user holds administrator rights.",
        fails_when: "An administrator user has no active MFA device; the result names the user and the policy that makes them an administrator.",
        insufficient_when: "The authorization details or the credential report could not be read or parsed, a policy that may make a user an administrator could not be read, or an administrator user is not in the credential report yet. IAM regenerates the report at most once every four hours.",
    }],
);

pub const CATALOG_FULL_ADMIN_POLICIES: CatalogRule = catalog(
    FULL_ADMIN_POLICIES,
    "The customer managed policies attached to an IAM user, group or role of the connected AWS account, and every inline policy.",
    "Replace full-administrator custom policies with policies scoped to what each principal needs, and keep administrator access in a few named roles.",
    &[RuleVersion {
        version: "aws-iam-no-full-admin-custom-policies@1",
        checks: "The default version of every attached customer managed policy and every inline policy of an IAM user, group or role, for a statement that allows every action on every resource. AWS managed AdministratorAccess is not counted here.",
        passes_when: "No such policy has a statement with Effect Allow, Action * and Resource *.",
        fails_when: "A policy has such a statement; the result names the policy, the statement and who uses it.",
        insufficient_when: AUTHORIZATION_FAILURE,
    }],
);

pub const CATALOG_ADMIN_PORTS: CatalogRule = catalog(
    ADMIN_PORTS,
    REGION_SCOPE,
    "Remove the open rule, and reach instances through Systems Manager Session Manager, a VPN or a narrow source range.",
    &[RuleVersion {
        version: "aws-ec2-no-admin-ports-open@1",
        checks: "Every inbound security group rule in each selected Region whose source is 0.0.0.0/0 or ::/0, for the remote administration ports 22 and 3389 over TCP, UDP or every protocol, including port ranges that contain them, and the network interfaces that use each group it finds.",
        passes_when: "No security group rule allows port 22 or 3389 from the whole internet in any selected Region.",
        fails_when: "Such a rule exists; the result names the security group, the rule, the ports and the network interfaces that use the group.",
        insufficient_when: READ_FAILURE,
    }],
);

pub const CATALOG_HIGH_RISK_PORTS: CatalogRule = catalog(
    HIGH_RISK_PORTS,
    REGION_SCOPE,
    "Restrict the rule's source range or remove the rule.",
    &[RuleVersion {
        version: "aws-ec2-no-high-risk-ports-open@1",
        checks: "Every inbound security group rule in each selected Region whose source is 0.0.0.0/0 or ::/0, for the high-risk ports of Security Hub CSPM EC2.19: 20, 21, 22, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 3389, 4333, 5000, 5432, 5500, 5601, 8080, 8088, 8888, 9200 and 9300, over TCP, UDP or every protocol.",
        passes_when: "No security group rule allows one of these ports from the whole internet in any selected Region.",
        fails_when: "Such a rule exists; the result names the security group, the rule and the ports.",
        insufficient_when: READ_FAILURE,
    }],
);

pub const CATALOG_VOLUMES_ENCRYPTED: CatalogRule = catalog(
    VOLUMES_ENCRYPTED,
    REGION_SCOPE,
    "Snapshot the volume, copy the snapshot with encryption, and replace the volume with one restored from the encrypted copy.",
    &[RuleVersion {
        version: "aws-ec2-ebs-volumes-encrypted@1",
        checks: "The encryption of every EBS volume that is in use in each selected Region.",
        passes_when: "Every in-use volume is encrypted, or no volume is in use.",
        fails_when: "An in-use volume is not encrypted; the result names the volume and its instance.",
        insufficient_when: "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, AWS did not answer, or did not say whether an in-use volume is encrypted. The result names the call and every Region that could not be read.",
    }],
);

pub const CATALOG_PUBLIC_SNAPSHOTS: CatalogRule = catalog(
    PUBLIC_SNAPSHOTS,
    REGION_SCOPE,
    "Remove public sharing from each listed snapshot, and set snapshot block public access to block all sharing in each Region.",
    &[RuleVersion {
        version: "aws-ec2-ebs-snapshots-not-public@1",
        checks: "The account's own EBS snapshots that every AWS account may restore, and the snapshot block public access state, in each selected Region.",
        passes_when: "No snapshot of the account is restorable by everyone, and block public access blocks all sharing, in every selected Region.",
        fails_when: "A snapshot is restorable by everyone, or block public access blocks only new sharing (snapshots shared earlier stay public) or is off.",
        insufficient_when: "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, AWS did not answer, or reported a block public access state it did not document. The result names the call and every Region that could not be read.",
    }],
);

pub const CATALOG_PUBLIC_IMAGES: CatalogRule = catalog(
    PUBLIC_IMAGES,
    REGION_SCOPE,
    "Make each listed AMI private, and turn on block public access for AMIs in each Region.",
    &[RuleVersion {
        version: "aws-ec2-no-public-amis@1",
        checks: "The account's own AMIs, disabled and deprecated ones included, that every AWS account may launch, and the AMI block public access state, in each selected Region.",
        passes_when: "No AMI of the account is public, and AMI block public access is on, in every selected Region.",
        fails_when: "An AMI of the account is public, or AMI block public access is off.",
        insufficient_when: "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, AWS did not answer, or reported a block public access state it did not document. The result names the call and every Region that could not be read.",
    }],
);

/// When an RDS listing or answer cannot settle a test.
const RDS_READ_FAILURE: &str = "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, AWS did not answer, or RDS did not report the field the test reads. The result names the call and every Region that could not be read.";

pub const CATALOG_RDS_NOT_PUBLIC: CatalogRule = catalog(
    RDS_NOT_PUBLIC,
    REGION_SCOPE,
    "Modify each listed DB instance so it is not publicly accessible, and keep its security group closed to the internet.",
    &[RuleVersion {
        version: "aws-rds-not-public@1",
        checks: "The PubliclyAccessible setting of every DB instance RDS DescribeDBInstances lists in each selected Region, DocumentDB and Neptune instances included, as Security Hub CSPM RDS.2 does.",
        passes_when: "No DB instance is publicly accessible, or there is none, in every selected Region.",
        fails_when: "A DB instance is publicly accessible; the result names it and its engine.",
        insufficient_when: RDS_READ_FAILURE,
    }],
);

pub const CATALOG_RDS_ENCRYPTED: CatalogRule = catalog(
    RDS_ENCRYPTED,
    REGION_SCOPE,
    "Encryption cannot be turned on in place: restore the database from an encrypted copy of a snapshot and retire the plain one.",
    &[RuleVersion {
        version: "aws-rds-encrypted@1",
        checks: "The encryption at rest of every DB instance and DB cluster the RDS API lists in each selected Region, Aurora, DocumentDB and Neptune included (Security Hub CSPM RDS.3 and RDS.27). StorageEncryptionType is read first, because a resource encrypted with an AWS owned key reports StorageEncrypted false; without it, StorageEncrypted decides. A DB instance of an Aurora, DocumentDB or Neptune cluster is judged by its DB cluster, which AWS makes the owner of that encryption.",
        passes_when: "Every DB instance and DB cluster is encrypted at rest, or there is none, in every selected Region.",
        fails_when: "A DB instance or DB cluster is not encrypted at rest; the result names it and its engine.",
        insufficient_when: RDS_READ_FAILURE,
    }],
);

pub const CATALOG_RDS_SNAPSHOTS_NOT_PUBLIC: CatalogRule = catalog(
    RDS_SNAPSHOTS_NOT_PUBLIC,
    REGION_SCOPE,
    "Remove the value all from the restore attribute of each listed snapshot.",
    &[RuleVersion {
        version: "aws-rds-snapshots-not-public@1",
        checks: "The restore attribute of every manual DB snapshot and DB cluster snapshot of the account in each selected Region, of any engine (Security Hub CSPM RDS.1). Automated snapshots cannot be shared and are not read.",
        passes_when: "No manual snapshot has the value all in its restore attribute, in every selected Region.",
        fails_when: "A manual snapshot has the value all in its restore attribute; the result names it.",
        insufficient_when: "A listing or a snapshot's attribute read was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, AWS did not answer, or an answer had no restore attribute. The result names the call, the snapshots and every Region that could not be read.",
    }],
);

pub const CATALOG_RDS_SNAPSHOTS_ENCRYPTED: CatalogRule = catalog(
    RDS_SNAPSHOTS_ENCRYPTED,
    REGION_SCOPE,
    "Copy each listed snapshot with encryption and delete the plain copy.",
    &[RuleVersion {
        version: "aws-rds-snapshots-encrypted@1",
        checks: "The encryption at rest of every automated and manual DB snapshot and DB cluster snapshot of the account in each selected Region, of any engine (Security Hub CSPM RDS.4). StorageEncryptionType is read first; without it, Encrypted or StorageEncrypted decides.",
        passes_when: "Every snapshot is encrypted at rest, or there is none, in every selected Region.",
        fails_when: "A snapshot is not encrypted at rest; the result names it and its engine.",
        insufficient_when: RDS_READ_FAILURE,
    }],
);

/// When the clusters of one engine cannot settle a test.
const ENGINE_CLUSTER_READ_FAILURE: &str = "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, AWS did not answer, or RDS did not report a cluster's engine or encryption state. The result names the call and every Region that could not be read.";

/// When the manual cluster snapshots of one engine cannot settle a test.
const ENGINE_SNAPSHOT_READ_FAILURE: &str = "A listing or a snapshot's attribute read was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, AWS did not answer, or an answer had no engine or no restore attribute. The result names the call, the snapshots and every Region that could not be read.";

pub const CATALOG_DOCUMENTDB_ENCRYPTED: CatalogRule = catalog(
    DOCUMENTDB_ENCRYPTED,
    REGION_SCOPE,
    "Encryption cannot be changed after a cluster is created: restore a copy of a snapshot into a new encrypted cluster and retire the old one.",
    &[RuleVersion {
        version: "aws-documentdb-cluster-encrypted-at-rest@1",
        checks: "The encryption at rest of every cluster RDS DescribeDBClusters lists with the engine filter docdb in each selected Region; a cluster of another engine is dropped (Security Hub CSPM DocumentDB.1). StorageEncryptionType is read first; without it, StorageEncrypted decides.",
        passes_when: "Every DocumentDB cluster is encrypted at rest, or there is none, in every selected Region.",
        fails_when: "A DocumentDB cluster is not encrypted at rest; the result names it.",
        insufficient_when: ENGINE_CLUSTER_READ_FAILURE,
    }],
);

pub const CATALOG_DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC: CatalogRule = catalog(
    DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC,
    REGION_SCOPE,
    "Remove the value all from the restore attribute of each listed snapshot.",
    &[RuleVersion {
        version: "aws-documentdb-manual-snapshot-not-public@1",
        checks: "The restore attribute of every manual DB cluster snapshot of the account whose engine is docdb, in each selected Region (Security Hub CSPM DocumentDB.3). RDS DescribeDBClusterSnapshots lists the snapshots of every engine and the others are dropped. Automated snapshots cannot be shared and are not read.",
        passes_when: "No manual DocumentDB cluster snapshot has the value all in its restore attribute, in every selected Region.",
        fails_when: "A manual DocumentDB cluster snapshot has the value all in its restore attribute; the result names it.",
        insufficient_when: ENGINE_SNAPSHOT_READ_FAILURE,
    }],
);

pub const CATALOG_NEPTUNE_ENCRYPTED: CatalogRule = catalog(
    NEPTUNE_ENCRYPTED,
    REGION_SCOPE,
    "Encryption can only be set when a cluster is created: create an encrypted cluster and restore the data into it.",
    &[RuleVersion {
        version: "aws-neptune-encrypted-at-rest@1",
        checks: "The encryption at rest of every cluster RDS DescribeDBClusters lists with the engine filter neptune in each selected Region; a cluster of another engine is dropped (Security Hub CSPM Neptune.1). StorageEncryptionType is read first; without it, StorageEncrypted decides.",
        passes_when: "Every Neptune cluster is encrypted at rest, or there is none, in every selected Region.",
        fails_when: "A Neptune cluster is not encrypted at rest; the result names it.",
        insufficient_when: ENGINE_CLUSTER_READ_FAILURE,
    }],
);

pub const CATALOG_NEPTUNE_SNAPSHOTS_NOT_PUBLIC: CatalogRule = catalog(
    NEPTUNE_SNAPSHOTS_NOT_PUBLIC,
    REGION_SCOPE,
    "Remove the value all from the restore attribute of each listed snapshot.",
    &[RuleVersion {
        version: "aws-neptune-snapshots-not-public@1",
        checks: "The restore attribute of every manual DB cluster snapshot of the account whose engine is neptune, in each selected Region (Security Hub CSPM Neptune.3). RDS DescribeDBClusterSnapshots lists the snapshots of every engine and the others are dropped. Automated snapshots cannot be shared and are not read.",
        passes_when: "No manual Neptune cluster snapshot has the value all in its restore attribute, in every selected Region.",
        fails_when: "A manual Neptune cluster snapshot has the value all in its restore attribute; the result names it.",
        insufficient_when: ENGINE_SNAPSHOT_READ_FAILURE,
    }],
);

/// What a resource policy test checks: the policies it reads, then what makes a statement of
/// one open to everyone, as S3 defines a policy that is not public.
/// https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html#access-control-block-public-access-policy-status
macro_rules! policy_checks {
    ($reads:literal, unjudged $(, $more:literal)?) => {
        policy_checks!(
            $reads,
            " A wildcard or a policy variable in the value of such a condition, for example aws:SourceAccount set to *, leaves the statement unjudged: the result is insufficient evidence, not a failure."
            $(, $more)?
        )
    };
    ($reads:literal, open $(, $more:literal)?) => {
        policy_checks!(
            $reads,
            " A wildcard or a policy variable in the value of such a condition, for example aws:SourceAccount set to *, limits nothing: the statement is open to everyone and the result fails."
            $(, $more)?
        )
    };
    ($reads:literal, $wildcards:literal $(, $more:literal)?) => {
        concat!(
            $reads,
            " An Allow statement whose principal is * or AWS * is open to everyone unless one of its conditions limits it, with fixed values, to an organization, account, principal, source ARN, VPC, VPC endpoint, user ID or a source IP range no broader than /8 (IPv4) or /32 (IPv6). Deny statements are not counted.",
            $wildcards
            $(, " ", $more)?
        )
    };
}

/// When a resource policy test cannot settle a Region.
const POLICY_INSUFFICIENT: &str = "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer; a policy could not be parsed; or a statement that allows everyone uses NotPrincipal or a condition the test cannot judge: a wildcard or policy variable in a value, a negated, IfExists or set operator, an empty value list, or a condition key the test does not know. Such a condition never counts as limiting access. The result names the call or the condition key, the resource and every Region that could not be read.";

/// The same for a test where a wildcard or policy variable in a limiting condition fails the
/// statement instead (Lambda.1); a statement that lets Amazon S3 invoke the function is
/// unjudged the same way when its aws:SourceAccount condition is one the test cannot judge.
const POLICY_INSUFFICIENT_OPEN_WILDCARDS: &str = "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer; a policy could not be parsed; or a statement that allows everyone uses NotPrincipal or a condition the test cannot judge: a negated, IfExists or set operator, an empty value list, or a condition key the test does not know. Such a condition never counts as limiting access. A statement that lets Amazon S3 invoke the function is insufficient evidence too when its aws:SourceAccount condition uses a negated, IfExists or set operator, or has an empty value list. The result names the call or the condition key, the resource and every Region that could not be read.";

pub const CATALOG_QUEUE_POLICY: CatalogRule = catalog(
    QUEUE_POLICY,
    REGION_SCOPE,
    "Remove the statement that allows everyone from the queue's access policy, or limit it with a condition such as aws:SourceArn or aws:SourceAccount.",
    &[RuleVersion {
        version: "aws-sqs-queue-policy-not-public@1",
        checks: policy_checks!(
            "The access policy of every SQS queue in each selected Region (Security Hub CSPM SQS.3).",
            unjudged
        ),
        passes_when: "No queue policy has such a statement, or a queue has no policy.",
        fails_when: "A queue policy allows everyone without such a condition; the result names the queue and the statement.",
        insufficient_when: POLICY_INSUFFICIENT,
    }],
);

pub const CATALOG_TOPIC_POLICY: CatalogRule = catalog(
    TOPIC_POLICY,
    REGION_SCOPE,
    "Remove the statement that allows everyone from the topic's access policy, or limit it with a condition such as aws:SourceOwner, aws:SourceAccount or aws:PrincipalOrgID.",
    &[RuleVersion {
        version: "aws-sns-topic-policy-not-public@1",
        checks: policy_checks!(
            "The access policy of every SNS topic in each selected Region (Security Hub CSPM SNS.4).",
            unjudged
        ),
        passes_when: "No topic policy has such a statement. The default topic policy, which limits everyone to the topic owner's account with aws:SourceOwner, passes.",
        fails_when: "A topic policy allows everyone without such a condition; the result names the topic and the statement.",
        insufficient_when: POLICY_INSUFFICIENT,
    }],
);

pub const CATALOG_KEY_POLICY: CatalogRule = catalog(
    KEY_POLICY,
    REGION_SCOPE,
    "Replace the statement that allows everyone in the key policy with the principals that use the key, or limit it with a condition such as kms:CallerAccount or aws:PrincipalOrgID.",
    &[RuleVersion {
        version: "aws-kms-keys-not-public@1",
        checks: policy_checks!(
            "The key policy of every customer managed KMS key in each selected Region (Security Hub CSPM KMS.5); AWS managed keys are left out.",
            open,
            "kms:CallerAccount with a fixed account also limits a statement to that account's identities, as KMS documents."
        ),
        passes_when: "No customer managed key policy has such a statement.",
        fails_when: "A key policy allows everyone without such a condition; the result names the key ID and the statement.",
        insufficient_when: "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer; DescribeKey did not say who manages a key; a key policy could not be read or parsed, for example because the key's state does not allow it; or a statement that allows everyone uses NotPrincipal or a condition the test cannot judge: a negated, IfExists or set operator, an empty value list, or a condition key the test does not know. Such a condition never counts as limiting access. The result names the call or the condition key, the key and every Region that could not be read.",
    }],
);

pub const CATALOG_FUNCTION_POLICY: CatalogRule = catalog(
    FUNCTION_POLICY,
    REGION_SCOPE,
    "Remove the permission that allows everyone from the function policy, or limit it with a condition such as aws:SourceArn or aws:PrincipalOrgID; give each Amazon S3 permission an aws:SourceAccount condition that names the bucket owner.",
    &[RuleVersion {
        version: "aws-lambda-not-public@1",
        checks: policy_checks!(
            "The resource-based policy of every Lambda function in each selected Region (Security Hub CSPM Lambda.1); policies of published versions and aliases are not read.",
            open,
            "lambda:FunctionUrlAuthType and lambda:InvokedViaFunctionUrl say how a caller reaches the function, never who it is, so they never limit a statement. A statement that lets Amazon S3 (s3.amazonaws.com) invoke the function fails unless aws:SourceAccount names the bucket owner with a fixed value; when its aws:SourceAccount condition uses a negated, IfExists or set operator, or has an empty value list, the test cannot judge it and the result is insufficient evidence."
        ),
        passes_when: "No function policy has such a statement, or a function has no policy.",
        fails_when: "A function policy allows everyone without such a condition, or lets Amazon S3 invoke the function without aws:SourceAccount or with a wildcard or policy variable as its value; the result names the function and the statement.",
        insufficient_when: POLICY_INSUFFICIENT_OPEN_WILDCARDS,
    }],
);

pub const CATALOG_FUNCTION_URL_AUTH: CatalogRule = catalog(
    FUNCTION_URL_AUTH,
    REGION_SCOPE,
    "Change the function URL's auth type to AWS_IAM and give its callers lambda:InvokeFunctionUrl, or delete the URL.",
    &[RuleVersion {
        version: "aws-lambda-function-url-auth@1",
        checks: "The auth type of every URL of every Lambda function, an alias's URL included, in each selected Region.",
        passes_when: "Every function URL has the auth type AWS_IAM, or no function has a URL.",
        fails_when: "A function URL has the auth type NONE, so anyone with the URL may call it; the result names the function and the alias.",
        insufficient_when: "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer, or a URL has an auth type Lambda did not document when the test was written. The result names the call, the function and every Region that could not be read.",
    }],
);

pub const CATALOG_REPOSITORY_POLICY: CatalogRule = catalog(
    REPOSITORY_POLICY,
    REGION_SCOPE,
    "Remove the statement that allows everyone from the repository policy, or limit it with a condition such as aws:PrincipalOrgID or aws:SourceAccount. Use a public registry for images meant for everyone.",
    &[RuleVersion {
        version: "aws-ecr-no-public-repository-policy@1",
        checks: policy_checks!(
            "The repository policy of every private ECR repository in each selected Region.",
            unjudged
        ),
        passes_when: "No repository policy has such a statement, or a repository has no policy.",
        fails_when: "A repository policy allows everyone without such a condition, so anyone may pull or push images as the statement allows; the result names the repository and the statement.",
        insufficient_when: POLICY_INSUFFICIENT,
    }],
);

pub const CATALOG_PUBLIC_DOCUMENTS: CatalogRule = catalog(
    PUBLIC_DOCUMENTS,
    REGION_SCOPE,
    "Stop sharing each listed document with all accounts, and turn on block public sharing for Systems Manager documents in each Region.",
    &[RuleVersion {
        version: "aws-ssm-documents-not-public@1",
        checks: "Who each Systems Manager document the account owns is shared with (Security Hub CSPM SSM.4), and the block public sharing setting /ssm/documents/console/public-sharing-permission (SSM.7), in each selected Region.",
        passes_when: "No document the account owns is shared with every AWS account, and the setting is Disable, which blocks public sharing, in every selected Region.",
        fails_when: "A document is shared with every AWS account, or the setting is not Disable. Turning the block on does not unshare a document that is already public. The result names each public document.",
        insufficient_when: "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer, for example DescribeDocumentPermission for a document shared through AWS RAM; or the Region has no public sharing setting. The result names the call, the document and every Region that could not be read.",
    }],
);

/// When a data at rest test cannot settle a Region.
const AT_REST_READ_FAILURE: &str = "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer, or the service did not report a resource's encryption state or reported a value its API reference does not document. The result names the call, the resource and every Region that could not be read.";

pub const CATALOG_EFS_ENCRYPTED: CatalogRule = catalog(
    EFS_ENCRYPTED,
    REGION_SCOPE,
    "Encryption at rest can only be turned on when a file system is created: create an encrypted file system, copy the data into it, and retire the plain one.",
    &[RuleVersion {
        version: "aws-efs-encrypted@1",
        checks: "The Encrypted flag of every file system EFS DescribeFileSystems lists in each selected Region (Security Hub CSPM EFS.1 and EFS.8).",
        passes_when: "Every file system is encrypted at rest, or there is none, in every selected Region.",
        fails_when: "A file system is not encrypted at rest; the result names it.",
        insufficient_when: AT_REST_READ_FAILURE,
    }],
);

pub const CATALOG_ELASTICACHE_ENCRYPTED: CatalogRule = catalog(
    ELASTICACHE_ENCRYPTED,
    REGION_SCOPE,
    "Encryption at rest cannot be changed after a replication group is created: create a replication group with encryption at rest, move the data into it, and retire the plain one.",
    &[RuleVersion {
        version: "aws-elasticache-replication-group-encrypted-at-rest@1",
        checks: "The encryption at rest of every Valkey and Redis OSS replication group ElastiCache DescribeReplicationGroups lists in each selected Region (Security Hub CSPM ElastiCache.4). StorageEncryptionType is read first, because ElastiCache names it the effective state and encryption at rest can be on while AtRestEncryptionEnabled is false; without it, only AtRestEncryptionEnabled true settles the group.",
        passes_when: "Every replication group is encrypted at rest, or there is none, in every selected Region.",
        fails_when: "A replication group's StorageEncryptionType is none; the result names it and its engine.",
        insufficient_when: AT_REST_READ_FAILURE,
    }],
);

pub const CATALOG_OPENSEARCH_ENCRYPTED: CatalogRule = catalog(
    OPENSEARCH_ENCRYPTED,
    REGION_SCOPE,
    "Turn on encryption at rest for the domain in its security configuration; a domain whose engine version or instance type cannot turn it on in place needs a new domain with it on and the data moved there.",
    &[RuleVersion {
        version: "aws-opensearch-encrypted-at-rest@1",
        checks: "EncryptionAtRestOptions.Enabled of every OpenSearch and Elasticsearch domain OpenSearch ListDomainNames lists in each selected Region, read with DescribeDomain once for each (Security Hub CSPM Opensearch.1 and ES.1).",
        passes_when: "Every domain is encrypted at rest, or there is none, in every selected Region.",
        fails_when: "A domain reports encryption at rest off; the result names it and its engine.",
        insufficient_when: AT_REST_READ_FAILURE,
    }],
);

pub const CATALOG_REDSHIFT_ENCRYPTED: CatalogRule = catalog(
    REDSHIFT_ENCRYPTED,
    REGION_SCOPE,
    "Change the cluster's encryption to use a KMS key; Redshift encrypts the cluster and its data in place.",
    &[RuleVersion {
        version: "aws-redshift-encrypted-at-rest@1",
        checks: "The Encrypted flag of every provisioned cluster Redshift DescribeClusters lists in each selected Region (Security Hub CSPM Redshift.10). Redshift Serverless namespaces are not read.",
        passes_when: "Every cluster is encrypted at rest, or there is none, in every selected Region.",
        fails_when: "A cluster is not encrypted at rest; the result names it.",
        insufficient_when: AT_REST_READ_FAILURE,
    }],
);

pub const CATALOG_DAX_ENCRYPTED: CatalogRule = catalog(
    DAX_ENCRYPTED,
    REGION_SCOPE,
    "Neither setting can be changed after a DAX cluster is created: create a cluster with encryption at rest and TLS on its endpoint, move the application to it, and delete the old one.",
    &[RuleVersion {
        version: "aws-dax-encryption@1",
        checks: "SSEDescription.Status and ClusterEndpointEncryptionType of every cluster DAX DescribeClusters lists in each selected Region (Security Hub CSPM DynamoDB.3 and DynamoDB.7).",
        passes_when: "Every cluster has SSEDescription status ENABLED and endpoint encryption TLS, or there is none, in every selected Region.",
        fails_when: "A cluster's SSEDescription status is ENABLING, DISABLING or DISABLED, or its endpoint encryption is NONE; the result names the cluster and the setting.",
        insufficient_when: AT_REST_READ_FAILURE,
    }],
);

pub const CATALOG_RECOVERY_POINTS_ENCRYPTED: CatalogRule = catalog(
    RECOVERY_POINTS_ENCRYPTED,
    REGION_SCOPE,
    "Back up into vaults that encrypt their recovery points, and copy each recovery point that is not encrypted into such a vault, so the copy is encrypted; then retire the plain one.",
    &[RuleVersion {
        version: "aws-backup-recovery-points-encrypted@1",
        checks: "IsEncrypted of every recovery point Backup ListRecoveryPointsByBackupVault lists in every vault Backup ListBackupVaults lists, in each selected Region (Security Hub CSPM Backup.1).",
        passes_when: "Every recovery point is encrypted, or there is none, in every selected Region.",
        fails_when: "A recovery point is not encrypted; the result names it, its resource type and its vault. The SDK reads a missing IsEncrypted as false, so a recovery point without it fails too.",
        insufficient_when: "A call that lists the vaults of a Region or the recovery points of one vault was denied, for example because the role lacks a permission or a service control policy blocks it, or AWS limited requests, did not answer, or answered with a vault or recovery point without its name or ARN. The result names the call, the vault and every Region that could not be read.",
    }],
);

const REDSHIFT_READ_FAILURE: &str = "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer, or Redshift did not report a cluster's setting. The result names the call, the cluster and every Region that could not be read.";

pub const CATALOG_REDSHIFT_NOT_PUBLIC: CatalogRule = catalog(
    REDSHIFT_NOT_PUBLIC,
    REGION_SCOPE,
    "Modify each listed cluster so it is not publicly accessible, and keep its security groups closed to the internet.",
    &[RuleVersion {
        version: "aws-redshift-not-public@1",
        checks: "The PubliclyAccessible setting of every provisioned cluster Redshift DescribeClusters lists in each selected Region (Security Hub CSPM Redshift.1).",
        passes_when: "No cluster is publicly accessible, or there is none, in every selected Region.",
        fails_when: "A cluster is publicly accessible; the result names it.",
        insufficient_when: REDSHIFT_READ_FAILURE,
    }],
);

pub const CATALOG_REDSHIFT_PORT_NOT_OPEN: CatalogRule = catalog(
    REDSHIFT_PORT_NOT_OPEN,
    REGION_SCOPE,
    "Remove or narrow each listed inbound rule so the cluster port is open only to the networks that need it.",
    &[RuleVersion {
        version: "aws-redshift-port-not-open-to-internet@1",
        checks: "The inbound rules of every VPC security group of every provisioned cluster Redshift DescribeClusters lists in each selected Region, from EC2 DescribeSecurityGroupRules, against the cluster's port (Security Hub CSPM Redshift.15). Only a TCP rule or a rule for every protocol can admit a client; a rule for every protocol, or without a port range, covers the port.",
        passes_when: "No security group of any cluster allows its port from 0.0.0.0/0 or ::/0, or there is no cluster, in every selected Region.",
        fails_when: "A security group of a cluster allows the cluster port from 0.0.0.0/0 or ::/0; the result names the cluster, the port, the group and the rule.",
        insufficient_when: REDSHIFT_READ_FAILURE,
    }],
);

pub const CATALOG_REDSHIFT_SERVERLESS_NOT_PUBLIC: CatalogRule = catalog(
    REDSHIFT_SERVERLESS_NOT_PUBLIC,
    REGION_SCOPE,
    "Turn off public access in each listed workgroup's network and security settings.",
    &[RuleVersion {
        version: "aws-redshiftserverless-not-public@1",
        checks: "The publiclyAccessible setting of every workgroup Redshift Serverless ListWorkgroups lists in each selected Region (Security Hub CSPM RedshiftServerless.3).",
        passes_when: "No workgroup is publicly accessible, or there is none, in every selected Region.",
        fails_when: "A workgroup is publicly accessible; the result names it.",
        insufficient_when: "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer, or Redshift Serverless did not report a workgroup's setting. The result names the call, the workgroup and every Region that could not be read.",
    }],
);
