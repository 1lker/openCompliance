//! The AWS rules this release runs, with the wording the test catalog shows. Rule IDs,
//! conditions and permissions follow the audited AWS test research.

pub use super::{
    essential_eight_settings::{JUDGES, PARAMETER_INPUTS, PARAMETERS},
    identity_center_settings::{
        IDENTITY_CENTER_JUDGES, IDENTITY_CENTER_PARAMETER_INPUTS, IDENTITY_CENTER_PARAMETERS,
    },
};
use crate::connector_contract::{
    Provider, RuleIdentity,
    catalog::{CatalogRule, RuleVersion},
};

/// Opt-in log-content and agent-configuration reads. Excluded from the default read-only
/// role, probed by Verify only when their setting is configured, and missing them makes
/// only `aws-cloudwatch-app-control-event-logging` insufficient evidence without degrading
/// connector health.
pub(crate) const OPT_IN_PERMISSIONS: &[&str] = &["logs:FilterLogEvents", "ssm:GetParameter"];

pub(crate) fn is_opt_in_permission(action: &str) -> bool {
    OPT_IN_PERMISSIONS.contains(&action)
}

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
    "aws-iam-admin-users-mfa@3",
    "aws-iam-admin-users-mfa",
    &[
        "iam:GetAccountAuthorizationDetails",
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
    ],
    "MFA for IAM administrators",
    "Every IAM user with administrator rights, directly or through a group, has MFA.",
);
/// Historical receipts passed a policy that allows all but a few actions or resources.
const ADMIN_USERS_MFA_V1: RuleIdentity = RuleIdentity {
    version: "aws-iam-admin-users-mfa@1",
    ..ADMIN_USERS_MFA
};
/// Historical receipts weighed every policy of a user by itself.
const ADMIN_USERS_MFA_V2: RuleIdentity = RuleIdentity {
    version: "aws-iam-admin-users-mfa@2",
    ..ADMIN_USERS_MFA
};

pub(crate) const FULL_ADMIN_POLICIES: RuleIdentity = identity(
    "aws-iam-no-full-admin-custom-policies",
    "aws-iam-no-full-admin-custom-policies@3",
    "aws-iam-no-full-admin-custom-policies",
    &["iam:GetAccountAuthorizationDetails"],
    "No custom policy grants full administrator access",
    "No customer managed policy in use and no inline policy allows every action on every resource.",
);
/// Historical receipts passed a policy that allows all but a few actions or resources.
const FULL_ADMIN_POLICIES_V1: RuleIdentity = RuleIdentity {
    version: "aws-iam-no-full-admin-custom-policies@1",
    ..FULL_ADMIN_POLICIES
};
/// Historical receipts took a policy that changes service-linked roles for one that may open IAM.
const FULL_ADMIN_POLICIES_V2: RuleIdentity = RuleIdentity {
    version: "aws-iam-no-full-admin-custom-policies@2",
    ..FULL_ADMIN_POLICIES
};

pub(crate) const ADMIN_PORTS: RuleIdentity = identity(
    "aws-ec2-no-admin-ports-open",
    "aws-ec2-no-admin-ports-open@2",
    "aws-ec2-no-admin-ports-open",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroupRules",
        "ec2:GetManagedPrefixListEntries",
        "ec2:DescribeManagedPrefixLists",
        "ec2:DescribeNetworkInterfaces",
    ],
    "No remote administration port open to the internet",
    "No security group allows SSH or RDP from the whole internet in any selected Region.",
);
/// Historical receipts judged each range alone and did not read prefix lists.
const ADMIN_PORTS_V1: RuleIdentity = RuleIdentity {
    version: "aws-ec2-no-admin-ports-open@1",
    permissions: &[
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroupRules",
        "ec2:DescribeNetworkInterfaces",
    ],
    ..ADMIN_PORTS
};

pub(crate) const HIGH_RISK_PORTS: RuleIdentity = identity(
    "aws-ec2-no-high-risk-ports-open",
    "aws-ec2-no-high-risk-ports-open@2",
    "aws-ec2-no-high-risk-ports-open",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroupRules",
        "ec2:GetManagedPrefixListEntries",
        "ec2:DescribeManagedPrefixLists",
    ],
    "No high-risk port open to the internet",
    "No security group allows a high-risk port from the whole internet in any selected Region.",
);
/// Historical receipts judged each range alone and did not read prefix lists.
const HIGH_RISK_PORTS_V1: RuleIdentity = RuleIdentity {
    version: "aws-ec2-no-high-risk-ports-open@1",
    permissions: &["ec2:DescribeRegions", "ec2:DescribeSecurityGroupRules"],
    ..HIGH_RISK_PORTS
};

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

pub(crate) const RDS_BACKUPS: RuleIdentity = identity(
    "aws-rds-backups-enabled",
    "aws-rds-backups-enabled@1",
    "aws-rds-backups-enabled",
    &[
        "ec2:DescribeRegions",
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
    ],
    "RDS databases have automated backups",
    "Every DB instance and DB cluster the RDS API lists, DB instances that are read replicas left out, keeps automated backups for at least the set number of days in every selected Region.",
);

pub(crate) const ACCESS_KEYS_ROTATED: RuleIdentity = identity(
    "aws-iam-access-keys-rotated",
    "aws-iam-access-keys-rotated@1",
    "aws-iam-access-keys-rotated",
    &["iam:GenerateCredentialReport", "iam:GetCredentialReport"],
    "IAM access keys replaced on time",
    "Every active access key of an IAM user was created or replaced within the set number of days.",
);

pub(crate) const KMS_KEY_ROTATION: RuleIdentity = identity(
    "aws-kms-key-rotation-enabled",
    "aws-kms-key-rotation-enabled@1",
    "aws-kms-key-rotation-enabled",
    &[
        "ec2:DescribeRegions",
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
    ],
    "KMS keys rotate automatically",
    "Every active customer managed KMS key that AWS can rotate automatically has automatic rotation on in every selected Region.",
);

pub(crate) const VPC_FLOW_LOGS: RuleIdentity = identity(
    "aws-vpc-flow-logs-enabled",
    "aws-vpc-flow-logs-enabled@1",
    "aws-vpc-flow-logs-enabled",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeVpcs",
        "ec2:DescribeFlowLogs",
        "ec2:DescribeNetworkInterfaces",
    ],
    "VPCs have flow logs",
    "Every VPC of the account that holds a network interface has an active flow log that is delivered and records at least rejected traffic, in every selected Region.",
);

pub(crate) const ACM_CERTIFICATES: RuleIdentity = identity(
    "aws-acm-certificates-not-expiring",
    "aws-acm-certificates-not-expiring@1",
    "aws-acm-certificates-not-expiring",
    &["ec2:DescribeRegions", "acm:ListCertificates"],
    "ACM certificates in use are not about to expire",
    "Every ACM certificate in use stays valid for at least the set number of days and is not revoked, in every selected Region.",
);

pub(crate) const CLOUDFRONT_HTTPS: RuleIdentity = identity(
    "aws-cloudfront-https-only",
    "aws-cloudfront-https-only@1",
    "aws-cloudfront-https-only",
    &["cloudfront:ListDistributions"],
    "CloudFront distributions require HTTPS",
    "Every enabled CloudFront distribution redirects or refuses plain HTTP requests in each of its cache behaviors.",
);

pub(crate) const CLOUDFRONT_WAF: RuleIdentity = identity(
    "aws-cloudfront-waf-enabled",
    "aws-cloudfront-waf-enabled@1",
    "aws-cloudfront-waf-enabled",
    &["cloudfront:ListDistributions"],
    "CloudFront distributions have a web application firewall",
    "Every enabled CloudFront distribution has an AWS WAF web ACL.",
);

pub(crate) const EC2_IMDSV2: RuleIdentity = identity(
    "aws-ec2-imdsv2-required",
    "aws-ec2-imdsv2-required@1",
    "aws-ec2-imdsv2-required",
    &["ec2:DescribeRegions", "ec2:DescribeInstances"],
    "EC2 instances require IMDSv2",
    "Every EC2 instance answers metadata requests only with a session token (IMDSv2) or not at all, in every selected Region.",
);

pub(crate) const S3_HTTPS_ONLY: RuleIdentity = identity(
    "aws-s3-buckets-https-only",
    "aws-s3-buckets-https-only@1",
    "aws-s3-buckets-https-only",
    &["s3:ListAllMyBuckets", "s3:GetBucketPolicy"],
    "S3 buckets require HTTPS",
    "The policy of every general purpose S3 bucket refuses all requests over plain HTTP.",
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
    "aws-redshift-port-not-open-to-internet@2",
    "aws-redshift-port-not-open-to-internet",
    &[
        "ec2:DescribeRegions",
        "redshift:DescribeClusters",
        "ec2:DescribeSecurityGroupRules",
        "ec2:GetManagedPrefixListEntries",
        "ec2:DescribeManagedPrefixLists",
    ],
    "No Redshift cluster port open to the internet",
    "No security group of a provisioned Redshift cluster allows the cluster's port from the whole internet in any selected Region.",
);
/// Historical receipts judged each range alone and did not read prefix lists.
const REDSHIFT_PORT_NOT_OPEN_V1: RuleIdentity = RuleIdentity {
    version: "aws-redshift-port-not-open-to-internet@1",
    permissions: &[
        "ec2:DescribeRegions",
        "redshift:DescribeClusters",
        "ec2:DescribeSecurityGroupRules",
    ],
    ..REDSHIFT_PORT_NOT_OPEN
};

pub(crate) const REDSHIFT_SERVERLESS_NOT_PUBLIC: RuleIdentity = identity(
    "aws-redshiftserverless-not-public",
    "aws-redshiftserverless-not-public@1",
    "aws-redshiftserverless-not-public",
    &["ec2:DescribeRegions", "redshift-serverless:ListWorkgroups"],
    "No publicly accessible Redshift Serverless workgroup",
    "No Redshift Serverless workgroup of the account is publicly accessible in any selected Region.",
);

pub(crate) const INSPECTOR_VULNERABILITY_SLA: RuleIdentity = identity(
    "aws-inspector-vulnerability-sla",
    "aws-inspector-vulnerability-sla@1",
    "aws-inspector-vulnerability-sla",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "inspector2:BatchGetAccountStatus",
        "inspector2:ListFindings",
        "inspector2:ListCoverage",
    ],
    "Amazon Inspector vulnerability remediation SLAs",
    "Active fixable Inspector findings stay within the Essential Eight remediation windows: 48 hours for critical or exploited flaws, 14 days for non-critical flaws on online services and internet-facing servers, and 30 days for non-critical flaws on internal servers.",
);

/// The deadlines test as recorded before it read what Inspector covers.
const INSPECTOR_VULNERABILITY_SLA_WITHOUT_COVERAGE: RuleIdentity = RuleIdentity {
    permissions: &[
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "inspector2:BatchGetAccountStatus",
        "inspector2:ListFindings",
    ],
    ..INSPECTOR_VULNERABILITY_SLA
};

pub(crate) const BACKUP_VAULT_ACCESS_CONTROLS: RuleIdentity = identity(
    "aws-backup-vault-access-controls",
    "aws-backup-vault-access-controls@2",
    "aws-backup-vault-access-controls",
    &[
        "ec2:DescribeRegions",
        "backup:ListBackupVaults",
        "backup:DescribeBackupVault",
        "backup:GetBackupVaultAccessPolicy",
        "iam:GetAccountAuthorizationDetails",
    ],
    "AWS Backup vault access restricted to backup administrators",
    "No IAM principal outside the approved backup administrator list holds effective access to read, restore, modify, or delete recovery points in any AWS Backup vault.",
);

pub const BACKUP_VAULT_ACCESS_CONTROLS_V1: RuleIdentity = identity(
    "aws-backup-vault-access-controls",
    "aws-backup-vault-access-controls@1",
    "aws-backup-vault-access-controls",
    &[
        "ec2:DescribeRegions",
        "backup:ListBackupVaults",
        "backup:DescribeBackupVault",
        "backup:GetBackupVaultAccessPolicy",
        "iam:GetAccountAuthorizationDetails",
    ],
    "AWS Backup vault access restricted to backup administrators",
    "No IAM principal outside the approved backup administrator list holds effective access to read, restore, modify, or delete recovery points in any AWS Backup vault.",
);

pub(crate) const INSPECTOR_SCANNING_COVERAGE: RuleIdentity = identity(
    "aws-inspector-scanning-coverage",
    "aws-inspector-scanning-coverage@2",
    "aws-inspector-scanning-coverage",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "inspector2:BatchGetAccountStatus",
        "inspector2:ListCoverage",
        "inspector2:GetConfiguration",
    ],
    "Amazon Inspector vulnerability scanning cadence and EC2 discovery",
    "Amazon Inspector actively scans internet-facing servers and online services at least every 24 hours and internal servers at least every 14 days, with continuous ECR rescanning and verified EC2 discovery mode.",
);

pub const INSPECTOR_SCANNING_COVERAGE_V1: RuleIdentity = identity(
    "aws-inspector-scanning-coverage",
    "aws-inspector-scanning-coverage@1",
    "aws-inspector-scanning-coverage",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "inspector2:BatchGetAccountStatus",
        "inspector2:ListCoverage",
        "inspector2:GetConfiguration",
    ],
    "Amazon Inspector vulnerability scanning cadence",
    "Amazon Inspector actively scans internet-facing servers and online services at least every 24 hours and internal servers at least every 14 days, with continuous ECR rescanning enabled.",
);

pub(crate) const SSM_WINDOWS_FEATURE_INVENTORY: RuleIdentity = identity(
    "aws-ssm-windows-feature-inventory",
    "aws-ssm-windows-feature-inventory@1",
    "aws-ssm-windows-feature-inventory",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "ssm:DescribeInstanceInformation",
        "ssm:ListInventoryEntries",
    ],
    "Legacy Windows features disabled on SSM-managed servers",
    "Windows PowerShell 2.0, Internet Explorer 11, and .NET Framework 3.5 are disabled or removed across every SSM-managed Windows server.",
);

pub(crate) const SSM_APP_CONTROL_COMPLIANCE: RuleIdentity = identity(
    "aws-ssm-app-control-compliance",
    "aws-ssm-app-control-compliance@2",
    "aws-ssm-app-control-compliance",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "ssm:DescribeInstanceInformation",
        "ssm:ListComplianceItems",
        "ssm:ListAssociations",
        "ssm:DescribeAssociation",
    ],
    "Application control compliance on SSM-managed servers",
    "Every running EC2 and SSM-managed server reports COMPLIANT for the configured Systems Manager application control compliance type or association.",
);

pub const SSM_APP_CONTROL_COMPLIANCE_V1: RuleIdentity = identity(
    "aws-ssm-app-control-compliance",
    "aws-ssm-app-control-compliance@1",
    "aws-ssm-app-control-compliance",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "ssm:DescribeInstanceInformation",
        "ssm:ListComplianceItems",
        "ssm:ListAssociations",
        "ssm:DescribeAssociation",
    ],
    "Application control compliance on SSM-managed servers",
    "Every running EC2 and SSM-managed server reports COMPLIANT for the configured Systems Manager application control compliance type or association.",
);

pub(crate) const SSM_OS_VERSION_AND_EOL: RuleIdentity = identity(
    "aws-ssm-os-version-and-eol",
    "aws-ssm-os-version-and-eol@2",
    "aws-ssm-os-version-and-eol",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "ssm:DescribeInstanceInformation",
    ],
    "Vendor-supported operating systems on SSM-managed servers",
    "Every running EC2 and SSM-managed server runs a vendor-supported operating system according to the shipped lifecycle catalog and any per-workspace support-date overrides.",
);

pub(crate) const SSM_OS_RELEASE_CURRENCY: RuleIdentity = identity(
    "aws-ssm-os-release-currency",
    "aws-ssm-os-release-currency@1",
    "aws-ssm-os-release-currency",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "ssm:DescribeInstanceInformation",
    ],
    "Latest or previous operating system releases on SSM-managed servers",
    "Every running EC2 and SSM-managed server runs the latest or previous (N or N-1) operating system release according to the shipped lifecycle catalog and any per-workspace release-currency overrides.",
);

pub const SSM_OS_VERSION_AND_EOL_V1: RuleIdentity = identity(
    "aws-ssm-os-version-and-eol",
    "aws-ssm-os-version-and-eol@1",
    "aws-ssm-os-version-and-eol",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "ssm:DescribeInstanceInformation",
    ],
    "Supported and current operating systems on SSM-managed servers",
    "Every running EC2 and SSM-managed server runs a vendor-supported operating system within the configured latest or previous (N or N-1) release catalog.",
);

pub(crate) const BACKUP_PLAN_COVERAGE_AND_JOBS: RuleIdentity = identity(
    "aws-backup-plan-coverage-and-jobs",
    "aws-backup-plan-coverage-and-jobs@2",
    "aws-backup-plan-coverage-and-jobs",
    &[
        "ec2:DescribeRegions",
        "backup:ListBackupPlans",
        "backup:GetBackupPlan",
        "backup:ListBackupSelections",
        "backup:GetBackupSelection",
        "backup:ListProtectedResources",
        "backup:ListBackupJobs",
    ],
    "AWS Backup plan retention and recent job completion",
    "Active AWS Backup plans meet the configured minimum retention period, cover protected resources without unresolved gaps, and report completed recent backup jobs.",
);

pub const BACKUP_PLAN_COVERAGE_AND_JOBS_V1: RuleIdentity = identity(
    "aws-backup-plan-coverage-and-jobs",
    "aws-backup-plan-coverage-and-jobs@1",
    "aws-backup-plan-coverage-and-jobs",
    &[
        "ec2:DescribeRegions",
        "backup:ListBackupPlans",
        "backup:GetBackupPlan",
        "backup:ListBackupSelections",
        "backup:GetBackupSelection",
        "backup:ListProtectedResources",
        "backup:ListBackupJobs",
    ],
    "AWS Backup plan retention and recent job completion",
    "Active AWS Backup plans meet the configured minimum retention period, cover protected resources without unresolved gaps, and report completed recent backup jobs.",
);

pub(crate) const BACKUP_RESTORE_TESTING: RuleIdentity = identity(
    "aws-backup-restore-testing",
    "aws-backup-restore-testing@2",
    "aws-backup-restore-testing",
    &[
        "ec2:DescribeRegions",
        "backup:ListProtectedResources",
        "backup:ListRestoreJobs",
    ],
    "AWS Backup periodic restore testing",
    "Every resource type protected by AWS Backup has a completed and validated restore job within the configured restore-testing interval.",
);

pub const BACKUP_RESTORE_TESTING_V1: RuleIdentity = identity(
    "aws-backup-restore-testing",
    "aws-backup-restore-testing@1",
    "aws-backup-restore-testing",
    &[
        "ec2:DescribeRegions",
        "backup:ListProtectedResources",
        "backup:ListRestoreJobs",
    ],
    "AWS Backup periodic restore testing",
    "Every resource type protected by AWS Backup has a completed and validated restore job within the configured restore-testing interval.",
);

pub(crate) const BACKUP_VAULT_LOCK_IMMUTABILITY: RuleIdentity = identity(
    "aws-backup-vault-lock-immutability",
    "aws-backup-vault-lock-immutability@2",
    "aws-backup-vault-lock-immutability",
    &[
        "ec2:DescribeRegions",
        "backup:ListBackupVaults",
        "backup:DescribeBackupVault",
    ],
    "AWS Backup Vault Lock immutability in Compliance mode",
    "Every AWS Backup vault is either a logically air-gapped vault or locked in irreversible Compliance mode whose cooling-off grace period has expired.",
);

pub const BACKUP_VAULT_LOCK_IMMUTABILITY_V1: RuleIdentity = identity(
    "aws-backup-vault-lock-immutability",
    "aws-backup-vault-lock-immutability@1",
    "aws-backup-vault-lock-immutability",
    &[
        "ec2:DescribeRegions",
        "backup:ListBackupVaults",
        "backup:DescribeBackupVault",
    ],
    "AWS Backup Vault Lock immutability in Compliance mode",
    "Every AWS Backup vault is either a logically air-gapped vault or locked in irreversible Compliance mode whose cooling-off grace period has expired.",
);

pub(crate) const BACKUP_VAULT_SECURITY_AND_RESILIENCE: RuleIdentity = identity(
    "aws-backup-vault-security-and-resilience",
    "aws-backup-vault-security-and-resilience@2",
    "aws-backup-vault-security-and-resilience",
    &[
        "ec2:DescribeRegions",
        "backup:ListBackupVaults",
        "backup:DescribeBackupVault",
        "backup:ListRecoveryPointsByBackupVault",
        "backup:ListBackupPlans",
        "backup:GetBackupPlan",
    ],
    "AWS Backup vault encryption and replication resilience",
    "Every AWS Backup vault and recovery point is encrypted and every active backup plan meets the configured cross-Region, cross-account, or air-gapped resilience policy.",
);

pub const BACKUP_VAULT_SECURITY_AND_RESILIENCE_V1: RuleIdentity = identity(
    "aws-backup-vault-security-and-resilience",
    "aws-backup-vault-security-and-resilience@1",
    "aws-backup-vault-security-and-resilience",
    &[
        "ec2:DescribeRegions",
        "backup:ListBackupVaults",
        "backup:DescribeBackupVault",
        "backup:ListRecoveryPointsByBackupVault",
        "backup:ListBackupPlans",
        "backup:GetBackupPlan",
    ],
    "AWS Backup vault encryption and replication resilience",
    "Every AWS Backup vault and recovery point is encrypted and every active backup plan meets the configured cross-Region, cross-account, or air-gapped resilience policy.",
);

pub(crate) const CLOUDWATCH_APP_CONTROL_EVENT_LOGGING: RuleIdentity = identity(
    "aws-cloudwatch-app-control-event-logging",
    "aws-cloudwatch-app-control-event-logging@2",
    "aws-cloudwatch-app-control-event-logging",
    &[
        "ec2:DescribeRegions",
        "logs:DescribeLogGroups",
        "logs:FilterLogEvents",
        "ssm:GetParameter",
        "ssm:ListAssociations",
    ],
    "Centralised CloudWatch logging of application control events",
    "The deployed CloudWatch Agent collects allowed and blocked application control events into retained CloudWatch Logs groups with recent ingested events.",
);

pub const CLOUDWATCH_APP_CONTROL_EVENT_LOGGING_V1: RuleIdentity = identity(
    "aws-cloudwatch-app-control-event-logging",
    "aws-cloudwatch-app-control-event-logging@1",
    "aws-cloudwatch-app-control-event-logging",
    &[
        "ec2:DescribeRegions",
        "logs:DescribeLogGroups",
        "logs:FilterLogEvents",
        "ssm:GetParameter",
        "ssm:ListAssociations",
    ],
    "Centralised CloudWatch logging of application control events",
    "The deployed CloudWatch Agent collects allowed and blocked application control events into retained CloudWatch Logs groups with recent ingested events.",
);

pub(crate) const S3_OBJECT_LOCK_COMPLIANCE: RuleIdentity = identity(
    "aws-s3-object-lock-compliance",
    "aws-s3-object-lock-compliance@2",
    "aws-s3-object-lock-compliance",
    &["s3:ListAllMyBuckets", "s3:GetBucketObjectLockConfiguration"],
    "S3 backup buckets protected with Object Lock Compliance mode",
    "Every configured S3 backup bucket has Object Lock enabled with default retention in COMPLIANCE mode.",
);

pub const S3_OBJECT_LOCK_COMPLIANCE_V1: RuleIdentity = identity(
    "aws-s3-object-lock-compliance",
    "aws-s3-object-lock-compliance@1",
    "aws-s3-object-lock-compliance",
    &["s3:ListAllMyBuckets", "s3:GetBucketObjectLockConfiguration"],
    "S3 backup buckets protected with Object Lock Compliance mode",
    "Every configured S3 backup bucket has Object Lock enabled with default retention in COMPLIANCE mode.",
);

pub(crate) const UNSUPPORTED_ONLINE_SERVICE_RUNTIMES: RuleIdentity = identity(
    "aws-unsupported-online-service-runtimes",
    "aws-unsupported-online-service-runtimes@1",
    "aws-unsupported-online-service-runtimes",
    &[
        "ec2:DescribeRegions",
        "securityhub:DescribeHub",
        "securityhub:GetEnabledStandards",
        "securityhub:BatchGetSecurityControls",
        "securityhub:GetFindings",
    ],
    "Supported runtimes on AWS Lambda and Amazon EKS",
    "No active AWS Security Hub CSPM finding reports an unsupported Lambda runtime (Lambda.2) or unsupported EKS Kubernetes version (EKS.2, EKS.9) in any selected Region.",
);

pub(crate) const ACCOUNT_SECURITY_CONTACT: RuleIdentity = identity(
    "aws-account-security-contact",
    "aws-account-security-contact@1",
    "aws-account-security-contact",
    &["account:GetAlternateContact"],
    "AWS account security alternate contact",
    "The connected AWS account has a populated SECURITY alternate contact matching any configured approved security contact list.",
);

pub(crate) const CLOUDTRAIL_LOG_PROTECTION: RuleIdentity = identity(
    "aws-cloudtrail-log-protection",
    "aws-cloudtrail-log-protection@1",
    "aws-cloudtrail-log-protection",
    &[
        "ec2:DescribeRegions",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "s3:ListAllMyBuckets",
        "s3:GetBucketObjectLockConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketPolicy",
        "iam:GetAccountAuthorizationDetails",
    ],
    "CloudTrail log integrity and WORM protection",
    "Active CloudTrail trails enable log file validation, deliver to non-public S3 buckets locked in Object Lock COMPLIANCE mode with Versioning, and restrict trail and log deletion permissions to approved log administrators.",
);

pub(crate) const CLOUDWATCH_LOG_GROUP_PROTECTION: RuleIdentity = identity(
    "aws-cloudwatch-log-group-protection",
    "aws-cloudwatch-log-group-protection@1",
    "aws-cloudwatch-log-group-protection",
    &[
        "ec2:DescribeRegions",
        "cloudtrail:DescribeTrails",
        "logs:DescribeLogGroups",
        "iam:GetAccountAuthorizationDetails",
    ],
    "CloudWatch Log Group deletion protection and IAM guard",
    "Security CloudWatch Log Groups enforce deletion protection, meet the configured retention policy, and restrict log-deletion and deletion-protection modification permissions to approved log administrators.",
);

pub(crate) const CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS: RuleIdentity = identity(
    "aws-cloudwatch-server-log-forwarding-and-alerts",
    "aws-cloudwatch-server-log-forwarding-and-alerts@1",
    "aws-cloudwatch-server-log-forwarding-and-alerts",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
        "logs:DescribeLogGroups",
        "logs:DescribeMetricFilters",
        "logs:DescribeSubscriptionFilters",
        "cloudwatch:DescribeAlarms",
        "ssm:ListAssociations",
    ],
    "CloudWatch server log forwarding and security alert wiring",
    "Configured server CloudWatch Log Groups retain logs, ship via healthy CloudWatch Agent associations where required, and export to an approved SIEM pipeline or enabled CloudWatch metric-filter security alarms.",
);

pub(crate) const GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE: RuleIdentity = identity(
    "aws-guardduty-runtime-and-server-coverage",
    "aws-guardduty-runtime-and-server-coverage@1",
    "aws-guardduty-runtime-and-server-coverage",
    &[
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
        "guardduty:ListDetectors",
        "guardduty:GetDetector",
        "guardduty:ListCoverage",
    ],
    "GuardDuty Runtime Monitoring and server coverage",
    "Enabled GuardDuty detectors activate VPC Flow Logs, DNS Query Logs, and Runtime Monitoring (with EC2 agent management) and report HEALTHY coverage across every running server in every selected Region.",
);

pub(crate) const SECURITY_FINDINGS_TIMELY_TRIAGE: RuleIdentity = identity(
    "aws-security-findings-timely-triage",
    "aws-security-findings-timely-triage@1",
    "aws-security-findings-timely-triage",
    &[
        "ec2:DescribeRegions",
        "guardduty:ListDetectors",
        "guardduty:GetDetector",
        "guardduty:ListFindings",
        "guardduty:GetFindings",
        "securityhub:DescribeHub",
        "securityhub:GetFindings",
    ],
    "GuardDuty and Security Hub threat findings timely triage",
    "Unarchived Amazon GuardDuty findings and active NEW AWS Security Hub threat findings do not exceed the workspace's configured triage SLA for their severity band in any selected Region.",
);

/// Reads the reserved role path for member accounts without a visible instance.
pub(crate) const LIST_ROLES: &str = "iam:ListRoles";
/// Distinguishes standalone, management and member accounts.
pub(crate) const DESCRIBE_ORGANIZATION: &str = "organizations:DescribeOrganization";

// Portable records bind the ordered permissions as well as the version. Keep the
// earlier lists available only for replay, never for collection or verification probes.
macro_rules! identity_center_rule {
    ($rule:ident, $history:ident, $id:literal, $version:literal, [$($read:literal),+ $(,)?], $title:literal, $statement:literal $(,)?) => {
        pub(crate) const $rule: RuleIdentity = identity(
            $id, concat!($id, "@", $version), $id,
            &["ec2:DescribeRegions", DESCRIBE_ORGANIZATION, LIST_ROLES, $($read),+],
            $title, $statement,
        );
        const $history: [RuleIdentity; 2] = [
            RuleIdentity { version: concat!($id, "@1"), permissions: &["ec2:DescribeRegions", $($read),+], ..$rule },
            RuleIdentity { version: concat!($id, "@1"), permissions: &["ec2:DescribeRegions", DESCRIBE_ORGANIZATION, $($read),+], ..$rule },
        ];
    };
}

identity_center_rule!(
    IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
    PRIVILEGED_HISTORY,
    "aws-identity-center-privileged-access-approved",
    "3",
    [
        "sso:ListInstances",
        "sso:DescribeInstance",
        "sso:ListPermissionSets",
        "sso:DescribePermissionSet",
        "sso:ListManagedPoliciesInPermissionSet",
        "sso:GetInlinePolicyForPermissionSet",
        "sso:ListCustomerManagedPolicyReferencesInPermissionSet",
        "sso:ListAccountsForProvisionedPermissionSet",
        "sso:ListAccountAssignments",
        "identitystore:ListUsers",
        "identitystore:ListGroups",
        "identitystore:ListGroupMemberships",
    ],
    "AWS IAM Identity Center privileged access approved",
    "Every principal assigned an administrator permission set in AWS IAM Identity Center is on the approved administrator list.",
);

/// Historical receipts passed a permission set that allows all but a few actions or resources.
pub(crate) const PRIVILEGED_ACCESS_V1: RuleIdentity = RuleIdentity {
    version: "aws-identity-center-privileged-access-approved@1",
    ..IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED
};
/// Historical receipts judged only the inline policy and AdministratorAccess of a permission set.
pub(crate) const PRIVILEGED_ACCESS_V2: RuleIdentity = RuleIdentity {
    version: "aws-identity-center-privileged-access-approved@2",
    ..IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED
};

identity_center_rule!(
    IDENTITY_CENTER_LEAVERS_DEACTIVATED,
    LEAVERS_HISTORY,
    "aws-identity-center-leavers-deactivated",
    "1",
    ["sso:ListInstances", "identitystore:ListUsers",],
    "AWS IAM Identity Center accounts disabled or removed for leavers",
    "Every person the HR people roster records as having left has no enabled AWS IAM Identity Center account past the grace period.",
);

identity_center_rule!(
    IDENTITY_CENTER_SESSION_DURATION,
    SESSION_HISTORY,
    "aws-identity-center-session-duration",
    "1",
    [
        "sso:ListInstances",
        "sso:DescribeInstance",
        "sso:ListPermissionSets",
        "sso:DescribePermissionSet",
    ],
    "AWS IAM Identity Center permission set session duration",
    "Every AWS IAM Identity Center permission set enforces a session duration at or below the configured maximum.",
);

/// Rules with a prior permission list, for offline receipt verification.
pub fn permission_history() -> impl Iterator<Item = RuleIdentity> {
    identity_center_history().chain([
        INSPECTOR_VULNERABILITY_SLA_WITHOUT_COVERAGE,
        ADMIN_PORTS_V1,
        HIGH_RISK_PORTS_V1,
        REDSHIFT_PORT_NOT_OPEN_V1,
        ADMIN_USERS_MFA_V1,
        ADMIN_USERS_MFA_V2,
        FULL_ADMIN_POLICIES_V1,
        FULL_ADMIN_POLICIES_V2,
        PRIVILEGED_ACCESS_V1,
        PRIVILEGED_ACCESS_V2,
    ])
}

/// Prior Identity Center permission lists.
pub(crate) fn identity_center_history() -> impl Iterator<Item = RuleIdentity> {
    PRIVILEGED_HISTORY
        .into_iter()
        .chain(LEAVERS_HISTORY)
        .chain(SESSION_HISTORY)
}

pub(crate) const S3_BUCKETS_NOT_PUBLIC: RuleIdentity = identity(
    "aws-s3-buckets-not-public",
    "aws-s3-buckets-not-public@1",
    "aws-s3-buckets-not-public",
    &[
        "s3:ListAllMyBuckets",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketAcl",
    ],
    "No S3 bucket allows public read or write access",
    "No general purpose S3 bucket is effectively public by bucket policy or bucket ACL under account and bucket Block Public Access settings.",
);

pub(crate) const AUTOSCALING_LAUNCHCONFIG_NO_PUBLIC_IP: RuleIdentity = identity(
    "aws-autoscaling-launchconfig-no-public-ip",
    "aws-autoscaling-launchconfig-no-public-ip@1",
    "aws-autoscaling-launchconfig-no-public-ip",
    &[
        "ec2:DescribeRegions",
        "autoscaling:DescribeLaunchConfigurations",
    ],
    "Auto Scaling launch configurations do not assign public IP addresses",
    "Every EC2 Auto Scaling launch configuration in every selected Region disables public IP address assignment.",
);

pub(crate) const BEDROCK_AGENTCORE_RUNTIME_VPC: RuleIdentity = identity(
    "aws-bedrockagentcore-runtime-vpc",
    "aws-bedrockagentcore-runtime-vpc@1",
    "aws-bedrockagentcore-runtime-vpc",
    &[
        "ec2:DescribeRegions",
        "bedrock-agentcore:ListAgentRuntimes",
        "bedrock-agentcore:GetAgentRuntime",
    ],
    "Bedrock AgentCore runtimes use VPC network mode, not public",
    "Every in-scope Amazon Bedrock AgentCore runtime in every selected Region uses VPC network mode rather than public mode.",
);

pub(crate) const BEDROCK_AGENTCORE_GATEWAY_AUTHORIZER: RuleIdentity = identity(
    "aws-bedrockagentcore-gateway-authorizer",
    "aws-bedrockagentcore-gateway-authorizer@1",
    "aws-bedrockagentcore-gateway-authorizer",
    &[
        "ec2:DescribeRegions",
        "bedrock-agentcore:ListGateways",
        "bedrock-agentcore:GetGateway",
    ],
    "Bedrock AgentCore gateways require inbound authorization",
    "Every Amazon Bedrock AgentCore gateway in every selected Region enforces inbound authorization with CUSTOM_JWT or AWS_IAM.",
);

pub(crate) const BEDROCK_AGENTCORE_BROWSER_VPC: RuleIdentity = identity(
    "aws-bedrockagentcore-browser-vpc",
    "aws-bedrockagentcore-browser-vpc@1",
    "aws-bedrockagentcore-browser-vpc",
    &[
        "ec2:DescribeRegions",
        "bedrock-agentcore:ListBrowsers",
        "bedrock-agentcore:GetBrowser",
    ],
    "Bedrock AgentCore custom browsers do not use public network mode",
    "Every custom Amazon Bedrock AgentCore browser in every selected Region uses VPC network mode rather than public mode.",
);

pub(crate) const BEDROCK_AGENTCORE_CODE_INTERPRETER_PRIVATE: RuleIdentity = identity(
    "aws-bedrockagentcore-code-interpreter-private",
    "aws-bedrockagentcore-code-interpreter-private@1",
    "aws-bedrockagentcore-code-interpreter-private",
    &[
        "ec2:DescribeRegions",
        "bedrock-agentcore:ListCodeInterpreters",
        "bedrock-agentcore:GetCodeInterpreter",
    ],
    "Bedrock AgentCore custom code interpreters use a private network configuration",
    "Every custom Amazon Bedrock AgentCore code interpreter in every selected Region uses VPC network mode rather than public or sandbox mode.",
);

pub(crate) const CODEBUILD_NO_PLAINTEXT_AWS_CREDENTIALS: RuleIdentity = identity(
    "aws-codebuild-no-plaintext-aws-credentials",
    "aws-codebuild-no-plaintext-aws-credentials@1",
    "aws-codebuild-no-plaintext-aws-credentials",
    &[
        "ec2:DescribeRegions",
        "codebuild:ListProjects",
        "codebuild:BatchGetProjects",
    ],
    "CodeBuild projects do not hold AWS access keys in environment variables",
    "No AWS CodeBuild project in any selected Region stores AWS_ACCESS_KEY_ID or AWS_SECRET_ACCESS_KEY as a PLAINTEXT environment variable.",
);

pub(crate) const DMS_REPLICATION_INSTANCE_NOT_PUBLIC: RuleIdentity = identity(
    "aws-dms-replication-instance-not-public",
    "aws-dms-replication-instance-not-public@1",
    "aws-dms-replication-instance-not-public",
    &["ec2:DescribeRegions", "dms:DescribeReplicationInstances"],
    "DMS replication instances are not publicly accessible",
    "No AWS DMS replication instance in any selected Region is marked publicly accessible.",
);

pub(crate) const EMR_PRIMARY_NODE_NO_PUBLIC_IP: RuleIdentity = identity(
    "aws-emr-primary-node-no-public-ip",
    "aws-emr-primary-node-no-public-ip@1",
    "aws-emr-primary-node-no-public-ip",
    &[
        "ec2:DescribeRegions",
        "elasticmapreduce:ListClusters",
        "elasticmapreduce:DescribeCluster",
        "elasticmapreduce:ListInstances",
    ],
    "EMR primary nodes have no public IP address",
    "No primary node of a running or waiting Amazon EMR cluster in any selected Region has a public IP address.",
);

pub(crate) const EMR_BLOCK_PUBLIC_ACCESS: RuleIdentity = identity(
    "aws-emr-block-public-access",
    "aws-emr-block-public-access@1",
    "aws-emr-block-public-access",
    &[
        "ec2:DescribeRegions",
        "elasticmapreduce:GetBlockPublicAccessConfiguration",
    ],
    "EMR block public access is on in each Region",
    "Amazon EMR block public access is enabled in every selected Region and permits no public security group rule ports other than port 22.",
);

pub(crate) const OPENSEARCH_IN_VPC: RuleIdentity = identity(
    "aws-opensearch-in-vpc",
    "aws-opensearch-in-vpc@1",
    "aws-opensearch-in-vpc",
    &[
        "ec2:DescribeRegions",
        "es:ListDomainNames",
        "es:DescribeDomain",
    ],
    "OpenSearch and Elasticsearch domains are inside a VPC",
    "Every Amazon OpenSearch Service and Elasticsearch domain in every selected Region is deployed inside a VPC rather than on a public endpoint.",
);

pub(crate) const MSK_NOT_PUBLIC: RuleIdentity = identity(
    "aws-msk-not-public",
    "aws-msk-not-public@1",
    "aws-msk-not-public",
    &["ec2:DescribeRegions", "kafka:ListClustersV2"],
    "MSK clusters have public access disabled",
    "Every provisioned Amazon MSK cluster in every selected Region has public access disabled.",
);

pub(crate) const SAGEMAKER_NOTEBOOK_NO_DIRECT_INTERNET: RuleIdentity = identity(
    "aws-sagemaker-notebook-no-direct-internet",
    "aws-sagemaker-notebook-no-direct-internet@1",
    "aws-sagemaker-notebook-no-direct-internet",
    &[
        "ec2:DescribeRegions",
        "sagemaker:ListNotebookInstances",
        "sagemaker:DescribeNotebookInstance",
    ],
    "SageMaker notebook instances have no direct internet access",
    "Every Amazon SageMaker notebook instance in every selected Region has direct internet access disabled.",
);

/// Every AWS rule, in the order a run records them.
pub const ALL: [RuleIdentity; 87] = [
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
    INSPECTOR_VULNERABILITY_SLA,
    BACKUP_VAULT_ACCESS_CONTROLS,
    INSPECTOR_SCANNING_COVERAGE,
    SSM_WINDOWS_FEATURE_INVENTORY,
    SSM_APP_CONTROL_COMPLIANCE,
    SSM_OS_VERSION_AND_EOL,
    SSM_OS_RELEASE_CURRENCY,
    BACKUP_PLAN_COVERAGE_AND_JOBS,
    BACKUP_RESTORE_TESTING,
    BACKUP_VAULT_LOCK_IMMUTABILITY,
    BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
    S3_OBJECT_LOCK_COMPLIANCE,
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    ACCOUNT_SECURITY_CONTACT,
    CLOUDTRAIL_LOG_PROTECTION,
    CLOUDWATCH_LOG_GROUP_PROTECTION,
    CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
    GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
    SECURITY_FINDINGS_TIMELY_TRIAGE,
    IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
    IDENTITY_CENTER_LEAVERS_DEACTIVATED,
    IDENTITY_CENTER_SESSION_DURATION,
    S3_BUCKETS_NOT_PUBLIC,
    AUTOSCALING_LAUNCHCONFIG_NO_PUBLIC_IP,
    BEDROCK_AGENTCORE_RUNTIME_VPC,
    BEDROCK_AGENTCORE_GATEWAY_AUTHORIZER,
    BEDROCK_AGENTCORE_BROWSER_VPC,
    BEDROCK_AGENTCORE_CODE_INTERPRETER_PRIVATE,
    CODEBUILD_NO_PLAINTEXT_AWS_CREDENTIALS,
    DMS_REPLICATION_INSTANCE_NOT_PUBLIC,
    EMR_PRIMARY_NODE_NO_PUBLIC_IP,
    EMR_BLOCK_PUBLIC_ACCESS,
    OPENSEARCH_IN_VPC,
    MSK_NOT_PUBLIC,
    SAGEMAKER_NOTEBOOK_NO_DIRECT_INTERNET,
    RDS_BACKUPS,
    ACCESS_KEYS_ROTATED,
    KMS_KEY_ROTATION,
    VPC_FLOW_LOGS,
    ACM_CERTIFICATES,
    CLOUDFRONT_HTTPS,
    CLOUDFRONT_WAF,
    EC2_IMDSV2,
    S3_HTTPS_ONLY,
];

/// Historical `@1` versions of the ten parameterized AWS Essential Eight rules, kept so older
/// recorded checks continue to replay offline.
pub const ESSENTIAL_EIGHT_V1: [RuleIdentity; 10] = [
    BACKUP_VAULT_ACCESS_CONTROLS_V1,
    INSPECTOR_SCANNING_COVERAGE_V1,
    SSM_APP_CONTROL_COMPLIANCE_V1,
    SSM_OS_VERSION_AND_EOL_V1,
    BACKUP_PLAN_COVERAGE_AND_JOBS_V1,
    BACKUP_RESTORE_TESTING_V1,
    BACKUP_VAULT_LOCK_IMMUTABILITY_V1,
    BACKUP_VAULT_SECURITY_AND_RESILIENCE_V1,
    CLOUDWATCH_APP_CONTROL_EVENT_LOGGING_V1,
    S3_OBJECT_LOCK_COMPLIANCE_V1,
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
        why_it_matters: Some(
            "Account-wide safeguards help prevent a mistaken permission from exposing stored files to everyone.",
        ),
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
        why_it_matters: Some("Gaps in the activity log can hide who changed account settings."),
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
        why_it_matters: Some(
            "A stolen password alone should not give someone full control of the account.",
        ),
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
        why_it_matters: Some(
            "A leaked root key can give someone unrestricted access to the account.",
        ),
        checks: "The root user's access keys in the IAM credential report, cross-checked with the account summary.",
        passes_when: "Neither root access key is active.",
        fails_when: "A root access key is active.",
        insufficient_when: "The credential report or account summary could not be read, IAM was still generating the report when the run's time ran out, the report does not state whether a root access key is active, or the two disagree.",
    }],
);

pub const CATALOG_PASSWORD_POLICY: CatalogRule = catalog(
    PASSWORD_POLICY,
    ACCOUNT_SCOPE,
    "Set an account password policy that meets your authentication standard, or move people to federated sign-in.",
    &[RuleVersion {
        version: "aws-iam-password-policy@1",
        why_it_matters: Some(
            "Weak or reused passwords make it easier to break into user accounts.",
        ),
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
        why_it_matters: Some("Suspicious activity in an unmonitored region can go unnoticed."),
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
        why_it_matters: Some(
            "A new disk can store sensitive data unencrypted if its creator forgets to turn on encryption.",
        ),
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
        why_it_matters: Some(
            "An accidental grant to someone outside the account can go unnoticed.",
        ),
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
        why_it_matters: Some(
            "Without a history of settings, it can be hard to trace when a resource became exposed.",
        ),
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
        why_it_matters: Some(
            "Security warnings can go unseen when a region is missing from the central view.",
        ),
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
const FULL_ADMIN_FAILURE: &str = "The account's authorization details could not be read to the last page, for example because the role lacks a permission or a service control policy denies it, or a policy document could not be parsed. A policy that could not be read leaves the result unproven unless another one already fails. A policy allows all but some actions or resources, and whether its holder can give out permissions with IAM depends on a condition or on resources that the policy names only in part.";

pub const CATALOG_CONSOLE_USERS_MFA: CatalogRule = catalog(
    CONSOLE_USERS_MFA,
    "Every IAM user of the connected AWS account, root left out.",
    "Assign an MFA device to each IAM user who signs in to the console, or move people to IAM Identity Center and remove IAM user passwords.",
    &[RuleVersion {
        version: "aws-iam-console-users-mfa@1",
        why_it_matters: Some(
            "A second sign-in step helps keep someone with a stolen password out of the console.",
        ),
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
    &[
        RuleVersion {
            version: "aws-iam-admin-users-mfa@3",
            why_it_matters: Some(
                "A stolen password alone should not let someone sign in as an administrator.",
            ),
            checks: "Which IAM users hold AdministratorAccess or a policy allowing every action on every resource, attached or inline, directly or through a group, and whether the credential report shows MFA active for each. A statement that allows all but the actions or resources it names (NotAction, NotResource) counts too when all policies of the user together leave IAM open, because the user can use IAM to get the rest: AWS managed PowerUserAccess leaves IAM out, and IAMFullAccess beside it gives it back. Such a statement does not count when a Deny in any of these policies closes IAM; a policy that allows every action on every resource counts whatever is denied. Permissions boundaries are not read. Not counted: iam:* without such a statement, and iam:PassRole, although their holder may reach full access.",
            passes_when: "Every administrator user has MFA active, or no IAM user holds administrator rights.",
            fails_when: "An administrator user has no active MFA device; the result names the user and the policy, or the policies together, that make them an administrator.",
            insufficient_when: "The authorization details or the credential report could not be read or parsed, a policy that may make a user an administrator could not be read or judged, for example because it allows all but some actions or resources and another one opens IAM only under a condition or in part, or an administrator user is not in the credential report yet. IAM regenerates the report at most once every four hours.",
        },
        RuleVersion {
            version: "aws-iam-admin-users-mfa@2",
            why_it_matters: Some(
                "A stolen password alone should not let someone sign in as an administrator.",
            ),
            checks: "Which IAM users hold AdministratorAccess or a policy allowing every action on every resource, attached or inline, directly or through a group, and whether the credential report shows MFA active for each. A statement that allows all but the actions or resources it names (NotAction, NotResource) counts too when the policy as a whole leaves IAM open, because its holder can use IAM to get the rest.",
            passes_when: "Every administrator user has MFA active, or no IAM user holds administrator rights.",
            fails_when: "An administrator user has no active MFA device; the result names the user and the policy that makes them an administrator.",
            insufficient_when: "The authorization details or the credential report could not be read or parsed, a policy that may make a user an administrator could not be read or judged, for example because it allows all but some actions or resources under a condition, or an administrator user is not in the credential report yet. IAM regenerates the report at most once every four hours.",
        },
        RuleVersion {
            version: "aws-iam-admin-users-mfa@1",
            why_it_matters: Some(
                "A stolen password alone should not let someone sign in as an administrator.",
            ),
            checks: "Which IAM users hold AdministratorAccess or a policy allowing every action on every resource, attached or inline, directly or through a group, and whether the credential report shows MFA active for each.",
            passes_when: "Every administrator user has MFA active, or no IAM user holds administrator rights.",
            fails_when: "An administrator user has no active MFA device; the result names the user and the policy that makes them an administrator.",
            insufficient_when: "The authorization details or the credential report could not be read or parsed, a policy that may make a user an administrator could not be read, or an administrator user is not in the credential report yet. IAM regenerates the report at most once every four hours.",
        },
    ],
);

pub const CATALOG_FULL_ADMIN_POLICIES: CatalogRule = catalog(
    FULL_ADMIN_POLICIES,
    "The customer managed policies attached to an IAM user, group or role of the connected AWS account, and every inline policy.",
    "Replace full-administrator custom policies with policies scoped to what each principal needs, and keep administrator access in a few named roles.",
    &[
        RuleVersion {
            version: "aws-iam-no-full-admin-custom-policies@3",
            why_it_matters: Some(
                "One overly broad policy can let an attacker take over the entire account.",
            ),
            checks: "The default version of every attached customer managed policy and every inline policy of an IAM user, group or role, for a statement that allows every action on every resource. A statement that allows all but the actions or resources it names (NotAction, NotResource) counts too when the policy as a whole leaves IAM open, because its holder can use IAM to get the rest. Each policy is judged by itself, and permissions on service-linked roles, which only AWS can change, do not open IAM. Not counted: iam:* without such a statement, and iam:PassRole, although their holder may reach full access. AWS managed AdministratorAccess is not counted here.",
            passes_when: "No such policy has a statement with Effect Allow, Action * and Resource *, or one that allows all but some actions or resources and leaves IAM open.",
            fails_when: "A policy has such a statement; the result names the policy, the statement and who uses it.",
            insufficient_when: FULL_ADMIN_FAILURE,
        },
        RuleVersion {
            version: "aws-iam-no-full-admin-custom-policies@2",
            why_it_matters: Some(
                "One overly broad policy can let an attacker take over the entire account.",
            ),
            checks: "The default version of every attached customer managed policy and every inline policy of an IAM user, group or role, for a statement that allows every action on every resource. A statement that allows all but the actions or resources it names (NotAction, NotResource) counts too when the policy as a whole leaves IAM open, because its holder can use IAM to get the rest. AWS managed AdministratorAccess is not counted here.",
            passes_when: "No such policy has a statement with Effect Allow, Action * and Resource *, or one that allows all but some actions or resources and leaves IAM open.",
            fails_when: "A policy has such a statement; the result names the policy, the statement and who uses it.",
            insufficient_when: FULL_ADMIN_FAILURE,
        },
        RuleVersion {
            version: "aws-iam-no-full-admin-custom-policies@1",
            why_it_matters: Some(
                "One overly broad policy can let an attacker take over the entire account.",
            ),
            checks: "The default version of every attached customer managed policy and every inline policy of an IAM user, group or role, for a statement that allows every action on every resource. AWS managed AdministratorAccess is not counted here.",
            passes_when: "No such policy has a statement with Effect Allow, Action * and Resource *.",
            fails_when: "A policy has such a statement; the result names the policy, the statement and who uses it.",
            insufficient_when: AUTHORIZATION_FAILURE,
        },
    ],
);

pub const CATALOG_ADMIN_PORTS: CatalogRule = catalog(
    ADMIN_PORTS,
    REGION_SCOPE,
    "Remove the open rule, and reach instances through Systems Manager Session Manager, a VPN or a narrow source range.",
    &[
        RuleVersion {
            version: "aws-ec2-no-admin-ports-open@2",
            why_it_matters: Some(
                "Exposed remote login ports let anyone on the internet try to sign in to a server.",
            ),
            checks: "Every inbound security group rule in each selected Region, for the remote administration ports 22 and 3389 over TCP, UDP or every protocol, port ranges that contain them included. A rule's sources are its IPv4 or IPv6 range, or every entry of its prefix list, one of AWS's own included. The ranges a security group admits on the same port are judged together. The network interfaces that use each group it finds are read too.",
            passes_when: "No security group admits the whole internet on port 22 or 3389 in any selected Region, through one rule or several together, over IPv4 or IPv6.",
            fails_when: "A security group admits every public IPv4 or every public IPv6 address on one of the ports; the result names the security group, the rules, the ports and the network interfaces that use the group.",
            insufficient_when: PORT_READ_FAILURE,
        },
        RuleVersion {
            version: "aws-ec2-no-admin-ports-open@1",
            why_it_matters: Some(
                "Exposed remote login ports let anyone on the internet try to sign in to a server.",
            ),
            checks: "Every inbound security group rule in each selected Region whose source is 0.0.0.0/0 or ::/0, for the remote administration ports 22 and 3389 over TCP, UDP or every protocol, including port ranges that contain them, and the network interfaces that use each group it finds.",
            passes_when: "No security group rule allows port 22 or 3389 from the whole internet in any selected Region.",
            fails_when: "Such a rule exists; the result names the security group, the rule, the ports and the network interfaces that use the group.",
            insufficient_when: READ_FAILURE,
        },
    ],
);

pub const CATALOG_HIGH_RISK_PORTS: CatalogRule = catalog(
    HIGH_RISK_PORTS,
    REGION_SCOPE,
    "Restrict the rule's source range or remove the rule.",
    &[
        RuleVersion {
            version: "aws-ec2-no-high-risk-ports-open@2",
            why_it_matters: Some(
                "Open service ports can expose internal databases and other services to strangers.",
            ),
            checks: "Every inbound security group rule in each selected Region, for the high-risk ports of Security Hub CSPM EC2.19: 20, 21, 22, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 3389, 4333, 5000, 5432, 5500, 5601, 8080, 8088, 8888, 9200 and 9300, over TCP, UDP or every protocol. A rule's sources are its IPv4 or IPv6 range, or every entry of its prefix list, one of AWS's own included. The ranges a security group admits on the same port are judged together.",
            passes_when: "No security group admits the whole internet on one of these ports in any selected Region, through one rule or several together, over IPv4 or IPv6.",
            fails_when: "A security group admits every public IPv4 or every public IPv6 address on one of these ports; the result names the security group, the rules and the ports.",
            insufficient_when: PORT_READ_FAILURE,
        },
        RuleVersion {
            version: "aws-ec2-no-high-risk-ports-open@1",
            why_it_matters: Some(
                "Open service ports can expose internal databases and other services to strangers.",
            ),
            checks: "Every inbound security group rule in each selected Region whose source is 0.0.0.0/0 or ::/0, for the high-risk ports of Security Hub CSPM EC2.19: 20, 21, 22, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 3389, 4333, 5000, 5432, 5500, 5601, 8080, 8088, 8888, 9200 and 9300, over TCP, UDP or every protocol.",
            passes_when: "No security group rule allows one of these ports from the whole internet in any selected Region.",
            fails_when: "Such a rule exists; the result names the security group, the rule and the ports.",
            insufficient_when: READ_FAILURE,
        },
    ],
);

pub const CATALOG_VOLUMES_ENCRYPTED: CatalogRule = catalog(
    VOLUMES_ENCRYPTED,
    REGION_SCOPE,
    "Snapshot the volume, copy the snapshot with encryption, and replace the volume with one restored from the encrypted copy.",
    &[RuleVersion {
        version: "aws-ec2-ebs-volumes-encrypted@1",
        why_it_matters: Some("Someone who obtains an unencrypted disk can read the data on it."),
        checks: "The encryption of every EBS volume that is in use in each selected Region.",
        passes_when: "Every in-use volume is encrypted. Not applicable when no volume is in use in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some("A public disk snapshot can give strangers a copy of private files."),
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
        why_it_matters: Some(
            "A public machine image can expose credentials and files left on the original server.",
        ),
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
        why_it_matters: Some(
            "A public database address can let outsiders attempt to connect directly.",
        ),
        checks: "The PubliclyAccessible setting of every DB instance RDS DescribeDBInstances lists in each selected Region, DocumentDB and Neptune instances included, as Security Hub CSPM RDS.2 does.",
        passes_when: "No DB instance is publicly accessible in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "An unencrypted database can expose customer records if its storage is copied.",
        ),
        checks: "The encryption at rest of every DB instance and DB cluster the RDS API lists in each selected Region, Aurora, DocumentDB and Neptune included (Security Hub CSPM RDS.3 and RDS.27). StorageEncryptionType is read first, because a resource encrypted with an AWS owned key reports StorageEncrypted false; without it, StorageEncrypted decides. A DB instance of an Aurora, DocumentDB or Neptune cluster is judged by its DB cluster, which AWS makes the owner of that encryption.",
        passes_when: "Every DB instance and DB cluster is encrypted at rest in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
        fails_when: "A DB instance or DB cluster is not encrypted at rest; the result names it and its engine.",
        insufficient_when: RDS_READ_FAILURE,
    }],
);

pub const CATALOG_RDS_BACKUPS: CatalogRule = catalog(
    RDS_BACKUPS,
    REGION_SCOPE,
    "In the RDS console open each database named here, choose Modify and set Backup retention period to at least the number of days in this test's Settings.",
    &[RuleVersion {
        version: RDS_BACKUPS.version,
        why_it_matters: Some(
            "Without automated backups, a deleted or damaged database cannot be brought back to an earlier moment.",
        ),
        checks: "The backup retention period of every DB instance and DB cluster the RDS API lists in each selected Region, Aurora, DocumentDB and Neptune included. A DB instance that belongs to a DB cluster is judged by its cluster, which holds the backups. DB instances that are read replicas are left out and counted, as Security Hub CSPM RDS.11 does. The limit is Minimum backup retention, 7 days unless you change it.",
        passes_when: "Every DB instance and DB cluster keeps automated backups for at least the set number of days in every selected Region. Not applicable when there is no database to judge in any selected Region.",
        fails_when: "A database has automated backups off, or keeps them for fewer days than the set number; the result names it and its engine. Backups made only by AWS Backup do not count here.",
        insufficient_when: "RDS did not state the retention period of a database, or did not list the DB cluster an instance belongs to. Also when a call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer.",
    }],
);

pub const CATALOG_ACCESS_KEYS_ROTATED: CatalogRule = catalog(
    ACCESS_KEYS_ROTATED,
    "Every IAM user of the connected AWS account, root left out.",
    "For each access key named here, create a second key, move the application to it, then turn off and delete the old one. Where possible, use an IAM role instead of a long-term key.",
    &[RuleVersion {
        version: ACCESS_KEYS_ROTATED.version,
        why_it_matters: Some(
            "The longer an access key stays the same, the longer a leaked copy of it keeps working.",
        ),
        checks: "The two access keys in every IAM user's row of the credential report: whether each is active and when it was created or last replaced, as Security Hub CSPM IAM.3 does. The limit is Maximum access key age, 90 days unless you change it. Root access keys have their own test.",
        passes_when: "Every active access key was created or replaced within the set number of days. Not applicable when no IAM user has an active access key.",
        fails_when: "An active access key is older than the set number of days; the result names the user, the key's place and its age.",
        insufficient_when: "The credential report could not be read or parsed, for example because the role lacks a permission or a service control policy denies it, or IAM was still generating the report when the run's time ran out. Also when a user's row could not be read, or the report does not say whether a key is active or since when, unless another key already fails.",
    }],
);

/// Where the CloudFront tests look: CloudFront is one service for all Regions.
const CLOUDFRONT_SCOPE: &str = "Every enabled CloudFront distribution of the connected AWS account, whatever Regions are selected. CloudFront has no Regions of its own.";

pub const CATALOG_KMS_KEY_ROTATION: CatalogRule = catalog(
    KMS_KEY_ROTATION,
    REGION_SCOPE,
    "In the AWS KMS console open each key named here, choose Key rotation and turn on automatic rotation. Data already encrypted stays readable.",
    &[RuleVersion {
        version: KMS_KEY_ROTATION.version,
        why_it_matters: Some(
            "The longer one key protects your data, the more a leak of that key exposes.",
        ),
        checks: "Whether automatic rotation is on for every customer managed key in each selected Region, as Security Hub CSPM KMS.4 does. AWS managed keys, disabled keys and keys that wait for their deletion or key material are left out. So are keys AWS cannot rotate automatically: asymmetric and HMAC keys, imported key material and custom key stores; the result counts them, and you rotate them yourself.",
        passes_when: "Automatic rotation is on for every key judged, in every selected Region. Not applicable when there is no key to judge in any selected Region.",
        fails_when: "Automatic rotation is off for a key; the result names it.",
        insufficient_when: "KMS reported a manager, state, origin or type of key this test does not know, or left one out. Also when a call was denied, for example because the role lacks a permission or the key's own policy blocks it, AWS limited requests, or AWS did not answer. The result names the call and the key.",
    }],
);

pub const CATALOG_VPC_FLOW_LOGS: CatalogRule = catalog(
    VPC_FLOW_LOGS,
    REGION_SCOPE,
    "In the Amazon VPC console open each VPC named here and create a flow log with the filter Reject or All. If its delivery fails, correct the log destination or its permissions.",
    &[RuleVersion {
        version: VPC_FLOW_LOGS.version,
        why_it_matters: Some(
            "Without a record of network traffic, nobody can tell afterwards who tried to reach your servers.",
        ),
        checks: "The flow logs of every VPC the account owns in each selected Region (Security Hub CSPM EC2.6). A flow log counts when it belongs to the VPC itself, is active, records rejected or all traffic, and its last delivery succeeded. One of a single subnet or network interface does not count. VPCs that hold no network interface, such as an unused default VPC, and VPCs another account shares are left out and counted.",
        passes_when: "Every VPC judged has such a flow log in every selected Region. Not applicable when there is no VPC to judge in any selected Region.",
        fails_when: "A VPC has no flow log, or only ones that record accepted traffic alone or are not delivered in full; the result names it and why.",
        insufficient_when: "EC2 did not report what a flow log records, its state or its delivery, or did not report who owns a VPC. Also when a call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer. The result names the call.",
    }],
);

pub const CATALOG_ACM_CERTIFICATES: CatalogRule = catalog(
    ACM_CERTIFICATES,
    REGION_SCOPE,
    "Renew or replace each certificate named here. For one AWS issued, check that the validation record is still in your DNS, so that AWS can renew it. Import a new version of one you brought yourself.",
    &[RuleVersion {
        version: ACM_CERTIFICATES.version,
        why_it_matters: Some(
            "An expired certificate stops customers from reaching your service safely.",
        ),
        checks: "The expiry date and status of every AWS Certificate Manager certificate that an AWS resource uses, or that may be exported, in each selected Region, imported ones included (Security Hub CSPM ACM.1). Certificates of CloudFront are in us-east-1, so select that Region to include them. Certificates not in use are left out and counted. Certificates an ACME client requests are not read, because that client renews them. The limit is Minimum days before expiry, 30 days unless you change it.",
        passes_when: "Every certificate judged stays valid for at least the set number of days in every selected Region. Not applicable when no certificate is in use in any selected Region.",
        fails_when: "A certificate has expired, expires within the set number of days or was revoked; the result names it and its date.",
        insufficient_when: "ACM did not say whether a certificate is in use or when it expires, or reported a status this test cannot judge. Also when the call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer.",
    }],
);

pub const CATALOG_CLOUDFRONT_HTTPS: CatalogRule = catalog(
    CLOUDFRONT_HTTPS,
    CLOUDFRONT_SCOPE,
    "In the CloudFront console open each distribution named here and set Viewer protocol policy to Redirect HTTP to HTTPS or HTTPS only, in every behavior named.",
    &[RuleVersion {
        version: CLOUDFRONT_HTTPS.version,
        why_it_matters: Some(
            "Someone on the same network can read or change what a visitor sends over plain HTTP.",
        ),
        checks: "The viewer protocol policy of the default cache behavior and every other cache behavior of each enabled distribution, as Security Hub CSPM CloudFront.3 does. Disabled distributions are left out and counted.",
        passes_when: "Every cache behavior redirects plain HTTP to HTTPS or refuses it. Not applicable when the account has no enabled distribution.",
        fails_when: "A cache behavior allows plain HTTP; the result names the distribution and the path.",
        insufficient_when: "CloudFront did not report a policy, or reported one this test does not know. Also when the call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer.",
    }],
);

pub const CATALOG_CLOUDFRONT_WAF: CatalogRule = catalog(
    CLOUDFRONT_WAF,
    CLOUDFRONT_SCOPE,
    "In the CloudFront console open each distribution named here and turn on AWS WAF under Security. If one needs no firewall, such as a site of static files, leave it out of the tests with the reason.",
    &[RuleVersion {
        version: CLOUDFRONT_WAF.version,
        why_it_matters: Some(
            "A web application firewall stops common attacks before they reach your application.",
        ),
        checks: "Whether each enabled distribution has an AWS WAF web ACL, as Security Hub CSPM CloudFront.6 does. It does not read the rules in the web ACL. Disabled distributions are left out and counted.",
        passes_when: "Every enabled distribution has a web ACL. Not applicable when the account has no enabled distribution.",
        fails_when: "An enabled distribution has no web ACL; the result names it.",
        insufficient_when: "A distribution with a web ACL serves several tenants, each of which may turn the web ACL off, or CloudFront did not report the web ACL. Also when the call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer.",
    }],
);

pub const CATALOG_EC2_IMDSV2: CatalogRule = catalog(
    EC2_IMDSV2,
    REGION_SCOPE,
    "First update the software on each instance named here that still uses IMDSv1. Then choose Actions, Instance settings, Modify instance metadata options in the EC2 console and set IMDSv2 to Required. Set it in the launch template too, or a new instance brings the fault back.",
    &[RuleVersion {
        version: EC2_IMDSV2.version,
        why_it_matters: Some(
            "Through a flaw in a web application, an attacker can fetch the server's AWS credentials when no token is needed.",
        ),
        checks: "The metadata options of every EC2 instance in each selected Region, stopped ones included. It is the setting Security Hub CSPM EC2.8 checks. An instance whose metadata service is off meets the test too. Terminated instances are skipped.",
        passes_when: "Every instance requires IMDSv2 or has its metadata service off, in every selected Region. Not applicable when there is no instance in any selected Region.",
        fails_when: "An instance also answers without a token (IMDSv1); the result names it.",
        insufficient_when: "EC2 did not report the metadata options of an instance, or is still applying a change to them. Also when the call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer.",
    }],
);

pub const CATALOG_S3_HTTPS_ONLY: CatalogRule = catalog(
    S3_HTTPS_ONLY,
    "Every general purpose S3 bucket of the connected AWS account, whatever Regions are selected.",
    "Add a statement to the policy of each bucket named here that denies s3:* to everyone, on the bucket and its objects, when aws:SecureTransport is false. A bucket that serves a website from its S3 website address works only over HTTP: put CloudFront in front of it, or leave it out of the tests with the reason.",
    &[RuleVersion {
        version: S3_HTTPS_ONLY.version,
        why_it_matters: Some(
            "Over plain HTTP, others on the network can read or change the files on their way.",
        ),
        checks: "The policy of every general purpose bucket, as Security Hub CSPM S3.5 does: whether it denies every action to everyone over plain HTTP (aws:SecureTransport false), on the bucket and all its objects.",
        passes_when: "Every bucket has such a policy. Not applicable when the account has no bucket.",
        fails_when: "A bucket has no policy, or its policy refuses no or only some requests over plain HTTP; the result names it.",
        insufficient_when: "A policy limits plain HTTP in a form this test cannot judge, or could not be parsed. Also when a call was denied, for example because the role lacks a permission or the bucket's own policy blocks it, AWS limited requests, or AWS did not answer. The result names the bucket.",
    }],
);

pub const CATALOG_RDS_SNAPSHOTS_NOT_PUBLIC: CatalogRule = catalog(
    RDS_SNAPSHOTS_NOT_PUBLIC,
    REGION_SCOPE,
    "Remove the value all from the restore attribute of each listed snapshot.",
    &[RuleVersion {
        version: "aws-rds-snapshots-not-public@1",
        why_it_matters: Some("Anyone can copy a public database snapshot and inspect its records."),
        checks: "The restore attribute of every manual DB snapshot and DB cluster snapshot of the account in each selected Region, of any engine (Security Hub CSPM RDS.1). Automated snapshots cannot be shared and are not read.",
        passes_when: "No manual snapshot has the value all in its restore attribute, in every selected Region. Not applicable when there is no manual snapshot in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "An unencrypted snapshot can expose an entire database if the backup falls into the wrong hands.",
        ),
        checks: "The encryption at rest of every automated and manual DB snapshot and DB cluster snapshot of the account in each selected Region, of any engine (Security Hub CSPM RDS.4). StorageEncryptionType is read first; without it, Encrypted or StorageEncrypted decides.",
        passes_when: "Every snapshot is encrypted at rest in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "Someone who obtains the underlying storage could read private documents without a key.",
        ),
        checks: "The encryption at rest of every cluster RDS DescribeDBClusters lists with the engine filter docdb in each selected Region; a cluster of another engine is dropped (Security Hub CSPM DocumentDB.1). StorageEncryptionType is read first; without it, StorageEncrypted decides.",
        passes_when: "Every DocumentDB cluster is encrypted at rest in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some("A public snapshot can expose every document in the database."),
        checks: "The restore attribute of every manual DB cluster snapshot of the account whose engine is docdb, in each selected Region (Security Hub CSPM DocumentDB.3). RDS DescribeDBClusterSnapshots lists the snapshots of every engine and the others are dropped. Automated snapshots cannot be shared and are not read.",
        passes_when: "No manual DocumentDB cluster snapshot has the value all in its restore attribute, in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "Unencrypted storage can reveal sensitive relationships between people or accounts.",
        ),
        checks: "The encryption at rest of every cluster RDS DescribeDBClusters lists with the engine filter neptune in each selected Region; a cluster of another engine is dropped (Security Hub CSPM Neptune.1). StorageEncryptionType is read first; without it, StorageEncrypted decides.",
        passes_when: "Every Neptune cluster is encrypted at rest in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "A public snapshot can reveal the entire network of relationships in a database.",
        ),
        checks: "The restore attribute of every manual DB cluster snapshot of the account whose engine is neptune, in each selected Region (Security Hub CSPM Neptune.3). RDS DescribeDBClusterSnapshots lists the snapshots of every engine and the others are dropped. Automated snapshots cannot be shared and are not read.",
        passes_when: "No manual Neptune cluster snapshot has the value all in its restore attribute, in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "An open queue can let strangers read messages or inject false requests.",
        ),
        checks: policy_checks!(
            "The access policy of every SQS queue in each selected Region (Security Hub CSPM SQS.3).",
            unjudged
        ),
        passes_when: "No queue policy has such a statement, or a queue has no policy. Not applicable when there is no queue in any selected Region (earlier releases recorded this as a pass).",
        fails_when: "A queue policy allows everyone without such a condition; the result names the queue and the statement.",
        insufficient_when: "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer; a policy could not be parsed; SNS returned a topic without any attribute; or a statement that allows everyone uses NotPrincipal or a condition the test cannot judge: a wildcard or policy variable in a value, a negated, IfExists or set operator, an empty value list, or a condition key the test does not know. Such a condition never counts as limiting access. The result names the call or the condition key, the resource and every Region that could not be read.",
    }],
);

pub const CATALOG_TOPIC_POLICY: CatalogRule = catalog(
    TOPIC_POLICY,
    REGION_SCOPE,
    "Remove the statement that allows everyone from the topic's access policy, or limit it with a condition such as aws:SourceOwner, aws:SourceAccount or aws:PrincipalOrgID.",
    &[RuleVersion {
        version: "aws-sns-topic-policy-not-public@1",
        why_it_matters: Some(
            "An open notification topic can let outsiders send misleading messages to subscribers.",
        ),
        checks: policy_checks!(
            "The access policy of every SNS topic in each selected Region (Security Hub CSPM SNS.4).",
            unjudged
        ),
        passes_when: "No topic policy has such a statement. The default topic policy, which limits everyone to the topic owner's account with aws:SourceOwner, passes. Not applicable when there is no topic in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "An overly broad key policy can let outsiders use keys that protect private data.",
        ),
        checks: policy_checks!(
            "The key policy of every customer managed KMS key in each selected Region (Security Hub CSPM KMS.5); AWS managed keys are left out.",
            open,
            "kms:CallerAccount with a fixed account also limits a statement to that account's identities, as KMS documents."
        ),
        passes_when: "No customer managed key policy has such a statement. Not applicable when there is no customer managed key in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some("Public access can let strangers run a function at your expense."),
        checks: policy_checks!(
            "The resource-based policy of every Lambda function in each selected Region (Security Hub CSPM Lambda.1); policies of published versions and aliases are not read.",
            open,
            "lambda:FunctionUrlAuthType and lambda:InvokedViaFunctionUrl say how a caller reaches the function, never who it is, so they never limit a statement. A statement that lets Amazon S3 (s3.amazonaws.com) invoke the function fails unless aws:SourceAccount names the bucket owner with a fixed value; when its aws:SourceAccount condition uses a negated, IfExists or set operator, or has an empty value list, the test cannot judge it and the result is insufficient evidence."
        ),
        passes_when: "No function policy has such a statement, or a function has no policy. Not applicable when there is no function in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "An unprotected function address can let anyone trigger work without signing in.",
        ),
        checks: "The auth type of every URL of every Lambda function, an alias's URL included, in each selected Region.",
        passes_when: "Every function URL has the auth type AWS_IAM. Not applicable when no function has a URL in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "A public repository policy can expose private software images to outsiders.",
        ),
        checks: policy_checks!(
            "The repository policy of every private ECR repository in each selected Region.",
            unjudged
        ),
        passes_when: "No repository policy has such a statement, or a repository has no policy. Not applicable when there is no repository in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "Shared automation documents can reveal internal commands and system details.",
        ),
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
        why_it_matters: Some(
            "An unencrypted file system can expose shared files if someone obtains the storage.",
        ),
        checks: "The Encrypted flag of every file system EFS DescribeFileSystems lists in each selected Region (Security Hub CSPM EFS.1 and EFS.8).",
        passes_when: "Every file system is encrypted at rest in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "An unencrypted cache can expose stored session data if its disks are copied.",
        ),
        checks: "The encryption at rest of every Valkey and Redis OSS replication group ElastiCache DescribeReplicationGroups lists in each selected Region (Security Hub CSPM ElastiCache.4). StorageEncryptionType is read first, because ElastiCache names it the effective state and encryption at rest can be on while AtRestEncryptionEnabled is false; without it, only AtRestEncryptionEnabled true settles the group.",
        passes_when: "Every replication group is encrypted at rest in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "Unencrypted search indexes can reveal private records if the storage is copied.",
        ),
        checks: "EncryptionAtRestOptions.Enabled of every OpenSearch and Elasticsearch domain OpenSearch ListDomainNames lists in each selected Region, read with DescribeDomain once for each (Security Hub CSPM Opensearch.1 and ES.1).",
        passes_when: "Every domain is encrypted at rest in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "Unencrypted warehouse storage can expose large collections of business records.",
        ),
        checks: "The Encrypted flag of every provisioned cluster Redshift DescribeClusters lists in each selected Region (Security Hub CSPM Redshift.10). Redshift Serverless namespaces are not read.",
        passes_when: "Every cluster is encrypted at rest in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "Unencrypted cache storage can reveal copies of sensitive database records.",
        ),
        checks: "SSEDescription.Status and ClusterEndpointEncryptionType of every cluster DAX DescribeClusters lists in each selected Region (Security Hub CSPM DynamoDB.3 and DynamoDB.7).",
        passes_when: "Every cluster has SSEDescription status ENABLED and endpoint encryption TLS in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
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
        why_it_matters: Some(
            "An unencrypted backup can expose data even when the original is protected.",
        ),
        checks: "IsEncrypted of every recovery point Backup ListRecoveryPointsByBackupVault lists in every vault Backup ListBackupVaults lists, in each selected Region (Security Hub CSPM Backup.1).",
        passes_when: "Every recovery point is encrypted in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
        fails_when: "A recovery point is not encrypted; the result names it, its resource type and its vault. The SDK reads a missing IsEncrypted as false, so a recovery point without it fails too.",
        insufficient_when: "A call that lists the vaults of a Region or the recovery points of one vault was denied, for example because the role lacks a permission or a service control policy blocks it, or AWS limited requests, did not answer, or answered with a vault or recovery point without its name or ARN. The result names the call, the vault and every Region that could not be read.",
    }],
);

const PORT_READ_FAILURE: &str = "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer. The result names the call and every Region that could not be read. A rule on one of the ports whose prefix list could not be read is named with that list.";
const REDSHIFT_PORT_READ_FAILURE: &str = "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer, or Redshift did not report a cluster's port or security groups. The result names the call, the cluster and every Region that could not be read. A rule on the port whose prefix list could not be read is named with that list.";
const REDSHIFT_READ_FAILURE: &str = "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer, or Redshift did not report a cluster's setting. The result names the call, the cluster and every Region that could not be read.";

pub const CATALOG_REDSHIFT_NOT_PUBLIC: CatalogRule = catalog(
    REDSHIFT_NOT_PUBLIC,
    REGION_SCOPE,
    "Modify each listed cluster so it is not publicly accessible, and keep its security groups closed to the internet.",
    &[RuleVersion {
        version: "aws-redshift-not-public@1",
        why_it_matters: Some(
            "A public address exposes the data warehouse to connection attempts from outside your network.",
        ),
        checks: "The PubliclyAccessible setting of every provisioned cluster Redshift DescribeClusters lists in each selected Region (Security Hub CSPM Redshift.1).",
        passes_when: "No cluster is publicly accessible in every selected Region. Not applicable when there is none in any selected Region (earlier releases recorded this as a pass).",
        fails_when: "A cluster is publicly accessible; the result names it.",
        insufficient_when: REDSHIFT_READ_FAILURE,
    }],
);

pub const CATALOG_REDSHIFT_PORT_NOT_OPEN: CatalogRule = catalog(
    REDSHIFT_PORT_NOT_OPEN,
    REGION_SCOPE,
    "Remove or narrow each listed inbound rule so the cluster port is open only to the networks that need it.",
    &[
        RuleVersion {
            version: "aws-redshift-port-not-open-to-internet@2",
            why_it_matters: Some(
                "An open warehouse port lets strangers try to reach the database directly.",
            ),
            checks: "The inbound rules of every VPC security group of every provisioned cluster Redshift DescribeClusters lists in each selected Region, from EC2 DescribeSecurityGroupRules, against the cluster's port (Security Hub CSPM Redshift.15). Only a TCP rule or a rule for every protocol can admit a client; a rule for every protocol, or without a port range, covers the port. A rule's sources are its IPv4 or IPv6 range, or every entry of its prefix list, one of AWS's own included. The ranges all groups of a cluster admit on its port are judged together.",
            passes_when: "The security groups of no cluster admit the whole internet on its port, through one rule or several together, over IPv4 or IPv6, in every selected Region. Not applicable when there is no cluster in any selected Region.",
            fails_when: "The security groups of a cluster admit every public IPv4 or every public IPv6 address on its port; the result names the cluster, the port, the groups and the rules.",
            insufficient_when: REDSHIFT_PORT_READ_FAILURE,
        },
        RuleVersion {
            version: "aws-redshift-port-not-open-to-internet@1",
            why_it_matters: Some(
                "An open warehouse port lets strangers try to reach the database directly.",
            ),
            checks: "The inbound rules of every VPC security group of every provisioned cluster Redshift DescribeClusters lists in each selected Region, from EC2 DescribeSecurityGroupRules, against the cluster's port (Security Hub CSPM Redshift.15). Only a TCP rule or a rule for every protocol can admit a client; a rule for every protocol, or without a port range, covers the port.",
            passes_when: "No security group of any cluster allows its port from 0.0.0.0/0 or ::/0, in every selected Region. Not applicable when there is no cluster in any selected Region (earlier releases recorded this as a pass).",
            fails_when: "A security group of a cluster allows the cluster port from 0.0.0.0/0 or ::/0; the result names the cluster, the port, the group and the rule.",
            insufficient_when: REDSHIFT_READ_FAILURE,
        },
    ],
);

pub const CATALOG_REDSHIFT_SERVERLESS_NOT_PUBLIC: CatalogRule = catalog(
    REDSHIFT_SERVERLESS_NOT_PUBLIC,
    REGION_SCOPE,
    "Turn off public access in each listed workgroup's network and security settings.",
    &[RuleVersion {
        version: "aws-redshiftserverless-not-public@1",
        why_it_matters: Some(
            "A public endpoint can expose the warehouse to unwanted connection attempts.",
        ),
        checks: "The publiclyAccessible setting of every workgroup Redshift Serverless ListWorkgroups lists in each selected Region (Security Hub CSPM RedshiftServerless.3).",
        passes_when: "No workgroup is publicly accessible in any selected Region. Not applicable when there is no workgroup in any selected Region (earlier releases recorded this as a pass).",
        fails_when: "A workgroup is publicly accessible; the result names it.",
        insufficient_when: "A call was denied, for example because the role lacks a permission or a service control policy blocks it, AWS limited requests, or AWS did not answer, or Redshift Serverless did not report a workgroup's setting. The result names the call, the workgroup and every Region that could not be read.",
    }],
);

pub const CATALOG_INSPECTOR_VULNERABILITY_SLA: CatalogRule = catalog(
    INSPECTOR_VULNERABILITY_SLA,
    REGION_SCOPE,
    "Enable Amazon Inspector across active EC2, ECR, and Lambda workloads and patch or mitigate overdue vulnerabilities within the Essential Eight timeframes (48 hours critical/exploited, 14 days non-critical internet-facing/online services, 30 days non-critical internal).",
    &[RuleVersion {
        version: "aws-inspector-vulnerability-sla@1",
        why_it_matters: Some(
            "Delaying an available fix gives attackers more time to exploit a known flaw.",
        ),
        checks: "Active PACKAGE_VULNERABILITY and CODE_VULNERABILITY findings with an available fix from Amazon Inspector v2 ListFindings across every selected Region, joined with EC2 DescribeInstances public IP exposure. Age is measured from max(vendorCreatedAt, firstObservedAt) against the Essential Eight SLAs: 48 hours for critical or exploited flaws (ISM-1876, ISM-1877, ISM-1696), 14 days for non-critical unexploited flaws on online services and internet-facing EC2 instances (ISM-1690, ISM-1694), and 30 days for non-critical unexploited flaws on internal EC2 instances (ISM-1693, ISM-1695, ISM-1902).",
        passes_when: "Amazon Inspector is enabled in every selected Region, scans EC2 where EC2 instances run and at least one of EC2, ECR and Lambda, and no active fixable finding exceeds its Essential Eight SLA. The result names the scan types that are off.",
        fails_when: "Any active fixable finding exceeds 48 hours (critical or exploited), 14 days (non-critical on online services or internet-facing EC2), or 30 days (non-critical on internal EC2).",
        insufficient_when: "Amazon Inspector is disabled in a selected Region (paid service), it does not scan EC2 while EC2 instances run or scans none of EC2, ECR and Lambda, any active finding is UNTRIAGED or lacks required severity/timestamp fields, a timestamp is in the future, or an Inspector or EC2 call could not be read to its last page. Where every server and finding was left out of the test, that includes Inspector v2 ListCoverage, which shows whether images or functions are left to judge.",
    }],
);

pub const CATALOG_BACKUP_VAULT_ACCESS_CONTROLS: CatalogRule = catalog(
    BACKUP_VAULT_ACCESS_CONTROLS,
    REGION_SCOPE,
    "Set Approved backup admin principals (backup_admin_principals) on this test's Settings page (or confirm none if zero principals are approved), restrict IAM policies that grant backup read/restore/delete actions, attach explicit Deny statements on each AWS Backup vault access policy for non-backup principals, and enable Compliance Vault Lock.",
    &[
        RuleVersion {
            version: "aws-backup-vault-access-controls@2",
            why_it_matters: Some(
                "Unapproved users could read, restore or delete sensitive backups.",
            ),
            checks: "Every AWS Backup vault's access policy and Vault Lock state in each selected Region, cross-checked against IAM GetAccountAuthorizationDetails to verify that no principal outside the approved backup admin principals setting can read, restore, modify, or delete backups (ISM-1705, ISM-1706, ISM-1707, ISM-1812, ISM-1813, ISM-1814).",
            passes_when: "Approved backup admin principals is set (or confirmed none) on this test's Settings page, at least one AWS Backup vault exists, no vault access policy is open to everyone, and no IAM principal outside the approved list holds effective read, restore, modify, or delete access to any vault. Not applicable when no AWS Backup vault exists in any selected Region (earlier releases recorded this as insufficient evidence).",
            fails_when: "A vault access policy allows everyone without narrowing conditions, or any IAM principal outside the approved backup admin principals list holds effective read, restore, modify, or delete access to a vault without an explicit vault-policy Deny (or Compliance Vault Lock for modify/delete).",
            insufficient_when: "Approved backup admin principals is not set on this test's Settings page (while no public vault exposure is found), a vault or IAM policy document cannot be parsed, or an AWS Backup or IAM call could not be read.",
        },
        RuleVersion {
            version: "aws-backup-vault-access-controls@1",
            why_it_matters: Some(
                "Unapproved users could read, restore or delete sensitive backups.",
            ),
            checks: "Every AWS Backup vault's access policy and Vault Lock state in each selected Region, cross-checked against IAM GetAccountAuthorizationDetails to verify that no principal outside OPEN_COMPLIANCE_AWS_BACKUP_ADMIN_PRINCIPALS can read, restore, modify, or delete backups (ISM-1705, ISM-1706, ISM-1707, ISM-1812, ISM-1813, ISM-1814).",
            passes_when: "OPEN_COMPLIANCE_AWS_BACKUP_ADMIN_PRINCIPALS is configured, at least one AWS Backup vault exists, no vault access policy is open to everyone, and no IAM principal outside the approved list holds effective read, restore, modify, or delete access to any vault.",
            fails_when: "A vault access policy allows everyone without narrowing conditions, or any IAM principal outside OPEN_COMPLIANCE_AWS_BACKUP_ADMIN_PRINCIPALS holds effective read, restore, modify, or delete access to a vault without an explicit vault-policy Deny (or Compliance Vault Lock for modify/delete).",
            insufficient_when: "OPEN_COMPLIANCE_AWS_BACKUP_ADMIN_PRINCIPALS is not configured, no AWS Backup vaults exist in any selected Region, a vault or IAM policy document cannot be parsed, or an AWS Backup or IAM call could not be read.",
        },
    ],
);

pub const CATALOG_INSPECTOR_SCANNING_COVERAGE: CatalogRule = catalog(
    INSPECTOR_SCANNING_COVERAGE,
    REGION_SCOPE,
    "Enable Amazon Inspector scanning for EC2 (in EC2_HYBRID automatic discovery mode), ECR (continuous rescanning), and Lambda in every selected Region, ensure all running EC2 instances report active package scanning within 24 hours (internet-facing) or 14 days (internal), and optionally enable require_ec2_hybrid_discovery on this test's Settings page.",
    &[
        RuleVersion {
            version: "aws-inspector-scanning-coverage@2",
            why_it_matters: Some(
                "Gaps in scanning can leave vulnerable software running unnoticed.",
            ),
            checks: "Amazon Inspector vulnerability scanning coverage and EC2 discovery mode across each selected Region. Reads Inspector v2 BatchGetAccountStatus, GetConfiguration (ec2Configuration.scanModeState and ecrConfiguration.rescanDuration), and ListCoverage joined with running EC2 instances from DescribeInstances against the 24-hour and 14-day scanning cadences (ISM-1698, ISM-1700, ISM-1701, ISM-1702) and the optional require_ec2_hybrid_discovery setting.",
            passes_when: "Amazon Inspector is enabled in every selected Region, scans at least one of EC2, ECR and Lambda, ECR scanning is not limited to scan-on-push when ECR scanning is active, EC2 scanning reports scanModeStatus SUCCESS (with EC2_HYBRID when require_ec2_hybrid_discovery is true or any running EC2 instance would otherwise be uncovered), and every running EC2 instance and covered ECR/Lambda resource has ACTIVE scan status with lastScannedAt within 24 hours (internet-facing/online services) or 14 days (internal EC2). The result names the scan types that are off.",
            fails_when: "ECR scanning is set to scan-on-push only, EC2 scanMode is EC2_SSM_AGENT_BASED while running EC2 instances are uncovered or require_ec2_hybrid_discovery is true, a running EC2 instance is uncovered or INACTIVE, a covered resource is INACTIVE, or lastScannedAt exceeds 24 hours (internet-facing/online services) or 14 days (internal EC2).",
            insufficient_when: "Amazon Inspector is disabled in a selected Region (paid service), it does not scan EC2 while EC2 instances run or scans none of EC2, ECR and Lambda, EC2 scanning is active while scanModeStatus is PENDING or scanModeState is omitted or undocumented, an active covered resource omits lastScannedAt or reports a future timestamp, or an Inspector or EC2 call could not be read to its last page.",
        },
        RuleVersion {
            version: "aws-inspector-scanning-coverage@1",
            why_it_matters: Some(
                "Gaps in scanning can leave vulnerable software running unnoticed.",
            ),
            checks: "Amazon Inspector v2 BatchGetAccountStatus, GetConfiguration, and ListCoverage joined with running EC2 instances from DescribeInstances in each selected Region against the Essential Eight scanning cadences: 24 hours for online services and internet-facing EC2 instances (ISM-1698, ISM-1701) and 14 days for internal EC2 instances (ISM-1700, ISM-1702).",
            passes_when: "Amazon Inspector is enabled in every selected Region, ECR scanning is not limited to scan-on-push when ECR scanning is active, and every running EC2 instance and covered ECR/Lambda resource has ACTIVE scan status with lastScannedAt within 24 hours (internet-facing/online services) or 14 days (internal EC2).",
            fails_when: "ECR scanning is set to scan-on-push only, a running EC2 instance is uncovered or INACTIVE, a covered resource is INACTIVE, or lastScannedAt exceeds 24 hours (internet-facing/online services) or 14 days (internal EC2).",
            insufficient_when: "Amazon Inspector is disabled in a selected Region (paid service), an active covered resource omits lastScannedAt or reports a future timestamp, or an Inspector or EC2 call could not be read to its last page.",
        },
    ],
);

pub const CATALOG_SSM_WINDOWS_FEATURE_INVENTORY: CatalogRule = catalog(
    SSM_WINDOWS_FEATURE_INVENTORY,
    REGION_SCOPE,
    "Enroll all Windows Server instances in AWS Systems Manager Inventory (AWS-GatherSoftwareInventory) and disable or remove Windows PowerShell 2.0, Internet Explorer 11, and .NET Framework 3.5.",
    &[RuleVersion {
        version: "aws-ssm-windows-feature-inventory@1",
        why_it_matters: Some(
            "Outdated server features can give attackers another way into a system.",
        ),
        checks: "AWS:WindowsRole and AWS:Application SSM inventory entries from ListInventoryEntries on every online Windows managed instance from DescribeInstanceInformation, cross-checked against running Windows EC2 instances from DescribeInstances (ISM-1621, ISM-1654, ISM-1655).",
        passes_when: "Every running Windows EC2 instance is online in SSM with Windows inventory collected, and none reports Windows PowerShell 2.0, Internet Explorer 11, or .NET Framework 3.5 installed. Not applicable when no selected Region runs a Windows server (earlier releases recorded this as a pass).",
        fails_when: "Any SSM-managed Windows server reports PowerShell 2.0 (PowerShell-V2), Internet Explorer 11, or .NET Framework 3.5 (NET-Framework-Core) installed.",
        insufficient_when: "A running Windows EC2 instance is not enrolled or not Online in SSM, Windows inventory has not been collected for a managed Windows server, a matched feature entry has an unreadable Installed flag, SSM does not state the platform of a managed server, or an SSM or EC2 call could not be read.",
    }],
);

pub const CATALOG_SSM_APP_CONTROL_COMPLIANCE: CatalogRule = catalog(
    SSM_APP_CONTROL_COMPLIANCE,
    REGION_SCOPE,
    "Deploy an AWS Systems Manager State Manager association or custom compliance type auditing WDAC, AppLocker, or fapolicyd enforcement, configure app_control_compliance_type or app_control_association on this test's Settings page, and remediate non-compliant servers.",
    &[
        RuleVersion {
            version: "aws-ssm-app-control-compliance@2",
            why_it_matters: Some(
                "Servers without application restrictions can run unapproved or harmful programs.",
            ),
            checks: "SSM ListComplianceItems, ListAssociations, DescribeAssociation, DescribeInstanceInformation, and EC2 DescribeInstances in each selected Region for the application control compliance type or State Manager association configured on this test's Settings page (ISM-1490, ISM-1656).",
            passes_when: "An application control compliance type or association is set on this test's Settings page, every running EC2 instance is online in SSM, the configured association (when set) exists and is not failed, and every managed server reports COMPLIANT. Not applicable when every selected Region was read in full and runs no EC2 or SSM-managed server (earlier releases recorded this as a pass).",
            fails_when: "Any managed server reports NON_COMPLIANT or lacks a compliance item for the configured application control compliance type, or the configured association is missing or failed.",
            insufficient_when: "Neither app_control_compliance_type nor app_control_association is set on this test's Settings page, app_control_compliance_type is set to Association without app_control_association, a running EC2 instance is not enrolled or not Online in SSM, a compliance item has an unknown status, or an SSM or EC2 call could not be read.",
        },
        RuleVersion {
            version: "aws-ssm-app-control-compliance@1",
            why_it_matters: Some(
                "Servers without application restrictions can run unapproved or harmful programs.",
            ),
            checks: "SSM ListComplianceItems, ListAssociations, DescribeAssociation, DescribeInstanceInformation, and EC2 DescribeInstances in each selected Region for the configured application control compliance type or State Manager association (ISM-1490, ISM-1656).",
            passes_when: "An application control compliance type or association is configured, every running EC2 instance is online in SSM, the configured association (when set) exists and is not failed, and every managed server reports COMPLIANT.",
            fails_when: "Any managed server reports NON_COMPLIANT or lacks a compliance item for the configured application control compliance type, or the configured association is missing or failed.",
            insufficient_when: "Neither OPEN_COMPLIANCE_AWS_APP_CONTROL_COMPLIANCE_TYPE nor OPEN_COMPLIANCE_AWS_APP_CONTROL_ASSOCIATION is configured, a running EC2 instance is not enrolled or not Online in SSM, a compliance item has an unknown status, or an SSM or EC2 call could not be read.",
        },
    ],
);

pub const CATALOG_SSM_OS_VERSION_AND_EOL: CatalogRule = catalog(
    SSM_OS_VERSION_AND_EOL,
    REGION_SCOPE,
    "Enroll all running EC2 instances in SSM, upgrade or replace servers running operating systems past their vendor end-of-support date, and configure support_date_overrides on this test's Settings page if extended support or custom lifecycle dates apply.",
    &[
        RuleVersion {
            version: "aws-ssm-os-version-and-eol@2",
            why_it_matters: Some(
                "Unsupported operating systems may stop receiving fixes for newly discovered flaws.",
            ),
            checks: "PlatformName and PlatformVersion of every online SSM-managed server from DescribeInstanceInformation, cross-checked against running EC2 instances from DescribeInstances, evaluated against the shipped versioned OS lifecycle catalog and any per-workspace support_date_overrides set on this test's Settings page (ISM-1501). Each server's observation records whether the versioned lifecycle catalog entry or a workspace override decided its status.",
            passes_when: "Every running EC2 instance is online in SSM and every managed server's operating system has a published end-of-support date (from the shipped lifecycle catalog or a workspace override) on or after the run's UTC date. Not applicable when every selected Region was read in full and runs no EC2 or SSM-managed server (earlier releases recorded this as a pass).",
            fails_when: "Any managed server runs an operating system whose end-of-support date (from the shipped lifecycle catalog or a workspace override) is earlier than the run's UTC date.",
            insufficient_when: "A running EC2 instance is not enrolled or not Online in SSM, a managed server omits PlatformName or PlatformVersion, a server's operating system has no published vendor end-of-support date (such as macOS or Bottlerocket without a workspace override) or is unmapped in the shipped lifecycle catalog, or an SSM or EC2 call could not be read.",
        },
        RuleVersion {
            version: "aws-ssm-os-version-and-eol@1",
            why_it_matters: Some(
                "Unsupported operating systems may stop receiving fixes for newly discovered flaws.",
            ),
            checks: "PlatformName and PlatformVersion of every online SSM-managed server from DescribeInstanceInformation, cross-checked against running EC2 instances from DescribeInstances, evaluated against the configured supported (N and N-1) and unsupported/EOL OS catalog (ISM-1407, ISM-1501).",
            passes_when: "Every running EC2 instance is online in SSM, the OS lifecycle catalog is configured, and every managed server's normalized platform name and version matches an entry in OPEN_COMPLIANCE_AWS_SUPPORTED_OS_VERSIONS (and none in OPEN_COMPLIANCE_AWS_UNSUPPORTED_OS_VERSIONS).",
            fails_when: "Any managed server runs an OS platform and version listed in OPEN_COMPLIANCE_AWS_UNSUPPORTED_OS_VERSIONS, or outside OPEN_COMPLIANCE_AWS_SUPPORTED_OS_VERSIONS when both supported and unsupported catalogs classify it as outdated.",
            insufficient_when: "No OS lifecycle catalog is configured, a running EC2 instance is not enrolled or not Online in SSM, a managed server omits PlatformName or PlatformVersion or is absent from the configured catalog, or an SSM or EC2 call could not be read.",
        },
    ],
);

pub const CATALOG_SSM_OS_RELEASE_CURRENCY: CatalogRule = catalog(
    SSM_OS_RELEASE_CURRENCY,
    REGION_SCOPE,
    "Enroll all running EC2 instances in SSM, upgrade servers running operating system releases older than the vendor's latest or previous (N or N-1) release, and configure release_currency_overrides on this test's Settings page if a custom release currency classification applies.",
    &[RuleVersion {
        version: "aws-ssm-os-release-currency@1",
        why_it_matters: Some(
            "Servers several releases behind can miss newer security protections.",
        ),
        checks: "PlatformName and PlatformVersion of every online SSM-managed server from DescribeInstanceInformation, cross-checked against running EC2 instances from DescribeInstances, evaluated for latest or previous (N or N-1) OS release currency against the shipped versioned lifecycle catalog and any per-workspace release_currency_overrides set on this test's Settings page (ISM-1407). Judged apart from vendor end-of-support dates (ISM-1501) so long-term support releases older than N-1 can pass ISM-1501 while failing ISM-1407.",
        passes_when: "Every running EC2 instance is online in SSM and every managed server runs an operating system classified as latest or previous (N or N-1) by the shipped lifecycle catalog or a workspace override. Not applicable when every selected Region was read in full and runs no EC2 or SSM-managed server (earlier releases recorded this as a pass).",
        fails_when: "Any managed server runs an operating system classified as older than the vendor's latest or previous (N or N-1) release by the shipped lifecycle catalog or a workspace override.",
        insufficient_when: "A running EC2 instance is not enrolled or not Online in SSM, a managed server omits PlatformName or PlatformVersion, a server runs a rolling OS without discrete N / N-1 release tracks (such as Bottlerocket without an override) or an OS unmapped in the shipped lifecycle catalog, or an SSM or EC2 call could not be read.",
    }],
);

pub const CATALOG_BACKUP_PLAN_COVERAGE_AND_JOBS: CatalogRule = catalog(
    BACKUP_PLAN_COVERAGE_AND_JOBS,
    REGION_SCOPE,
    "Set backup_min_retention_days (1 to 36500) and backup_max_job_age_days (1 to 30) on this test's Settings page, ensure active AWS Backup plans meet the retention target for every protected resource, and remediate failed backup jobs.",
    &[
        RuleVersion {
            version: "aws-backup-plan-coverage-and-jobs@2",
            why_it_matters: Some(
                "Missing or failed backups can leave recent work impossible to recover.",
            ),
            checks: "AWS Backup plans, rules, lifecycle retention (DeleteAfterDays), selections, protected resources, and backup jobs from the last 30 days across every selected Region against backup_min_retention_days and backup_max_job_age_days set on this test's Settings page (ISM-1511).",
            passes_when: "Both backup_min_retention_days and backup_max_job_age_days are set on this test's Settings page, active backup plans exist with lifecycle retention meeting or exceeding the minimum (or indefinite), every protected resource is covered by a resolvable plan selection, and each protected resource's latest finished backup job within the window is COMPLETED.",
            fails_when: "Any active backup plan rule has DeleteAfterDays below backup_min_retention_days, any protected resource is excluded or uncovered by active selections, or any protected resource's latest finished backup job is FAILED, EXPIRED, ABORTED, or PARTIAL, or older than backup_max_job_age_days.",
            insufficient_when: "backup_min_retention_days or backup_max_job_age_days is not set on this test's Settings page (while no other failure is found), no backup plans or protected resources exist, a selection relies solely on unresolved tag/condition filters, no finished backup job exists in the 30-day API window, or an AWS Backup call could not be read.",
        },
        RuleVersion {
            version: "aws-backup-plan-coverage-and-jobs@1",
            why_it_matters: Some(
                "Missing or failed backups can leave recent work impossible to recover.",
            ),
            checks: "AWS Backup plans, rules, lifecycle retention (DeleteAfterDays), selections, protected resources, and backup jobs from the last 30 days across every selected Region (ISM-1511).",
            passes_when: "Minimum retention and job-age parameters are configured, active backup plans exist with lifecycle retention meeting or exceeding the minimum (or indefinite), every protected resource is covered by a resolvable plan selection, and each protected resource's latest finished backup job within the window is COMPLETED.",
            fails_when: "Any active backup plan rule has DeleteAfterDays below the configured minimum, any protected resource is excluded or uncovered by active selections, or any protected resource's latest finished backup job is FAILED, EXPIRED, ABORTED, or PARTIAL, or older than the configured maximum job age.",
            insufficient_when: "OPEN_COMPLIANCE_AWS_BACKUP_MIN_RETENTION_DAYS or OPEN_COMPLIANCE_AWS_BACKUP_MAX_JOB_AGE_DAYS is not configured, no backup plans or protected resources exist, a selection relies solely on unresolved tag/condition filters, no finished backup job exists in the 30-day API window, or an AWS Backup call could not be read.",
        },
    ],
);

pub const CATALOG_BACKUP_RESTORE_TESTING: CatalogRule = catalog(
    BACKUP_RESTORE_TESTING,
    REGION_SCOPE,
    "Grant the supplementary backup:ListRestoreJobs read permission from deploy/aws/open-compliance-read-only-role.yaml, set restore_test_interval_days on this test's Settings page, and run periodic AWS Backup restore testing across every protected resource type.",
    &[
        RuleVersion {
            version: "aws-backup-restore-testing@2",
            why_it_matters: Some(
                "An untested backup may turn out to be unusable during an outage.",
            ),
            checks: "AWS Backup protected resource types from ListProtectedResources against ListRestoreJobs in each selected Region within restore_test_interval_days set on this test's Settings page (ISM-1515).",
            passes_when: "restore_test_interval_days is set on this test's Settings page, protected resources exist, and every protected resource type's newest restore job within the interval is COMPLETED with ValidationStatus SUCCESSFUL (when reported).",
            fails_when: "A protected resource type has no COMPLETED restore job within restore_test_interval_days (with none currently VALIDATING), or its newest restore job within the interval reports status FAILED/ABORTED or ValidationStatus FAILED/TIMED_OUT.",
            insufficient_when: "restore_test_interval_days is not set on this test's Settings page, the connector role lacks backup:ListRestoreJobs, no protected resources exist in any selected Region, a restore job is still running or VALIDATING with no newer passing restore in the window, or an AWS Backup call could not be read.",
        },
        RuleVersion {
            version: "aws-backup-restore-testing@1",
            why_it_matters: Some(
                "An untested backup may turn out to be unusable during an outage.",
            ),
            checks: "AWS Backup protected resource types from ListProtectedResources against ListRestoreJobs in each selected Region within the configured restore-testing interval (ISM-1515).",
            passes_when: "OPEN_COMPLIANCE_AWS_RESTORE_TEST_INTERVAL_DAYS is configured, protected resources exist, and every protected resource type's newest restore job within the interval is COMPLETED with ValidationStatus SUCCESSFUL (when reported).",
            fails_when: "A protected resource type has no COMPLETED restore job within the configured interval (with none currently VALIDATING), or its newest restore job within the interval reports ValidationStatus FAILED or TIMED_OUT.",
            insufficient_when: "OPEN_COMPLIANCE_AWS_RESTORE_TEST_INTERVAL_DAYS is not configured, the connector role lacks backup:ListRestoreJobs, no protected resources exist in any selected Region, a restore job is still VALIDATING with no newer passing restore in the window, or an AWS Backup call could not be read.",
        },
    ],
);

pub const CATALOG_BACKUP_VAULT_LOCK_IMMUTABILITY: CatalogRule = catalog(
    BACKUP_VAULT_LOCK_IMMUTABILITY,
    REGION_SCOPE,
    "Enable AWS Backup Vault Lock in Compliance mode (with ChangeableForDays so LockDate is set and expires into irreversible protection) or migrate backups to Logically Air-Gapped Vaults, and set backup_min_retention_days (1 to 36500) on this test's Settings page.",
    &[
        RuleVersion {
            version: "aws-backup-vault-lock-immutability@2",
            why_it_matters: Some(
                "Someone who compromises an account could delete backups before you can restore them.",
            ),
            checks: "VaultType, VaultState, Locked, LockDate, and MinRetentionDays from DescribeBackupVault for every vault from ListBackupVaults in each selected Region against backup_min_retention_days set on this test's Settings page (ISM-1708). Governance-mode Vault Lock sets Locked true without a LockDate and can be removed by administrators, so only Compliance mode with an expired LockDate or an AVAILABLE Logically Air-Gapped Vault satisfies immutability.",
            passes_when: "backup_min_retention_days is set on this test's Settings page, at least one AWS Backup vault exists, and every vault is either an AVAILABLE LOGICALLY_AIR_GAPPED_BACKUP_VAULT or has Locked true with LockDate <= now and MinRetentionDays >= backup_min_retention_days. Not applicable when no AWS Backup vault exists in any selected Region (earlier releases recorded this as insufficient evidence).",
            fails_when: "Any vault is unlocked, locked in Governance mode (no LockDate), still inside its changeable cooling-off grace period (LockDate > now), in a FAILED vault state, or enforces no minimum retention (no MinRetentionDays) or MinRetentionDays below backup_min_retention_days.",
            insufficient_when: "backup_min_retention_days is not set on this test's Settings page (while no vault fails immutability), a vault is still CREATING or omits required lock state, or an AWS Backup call could not be read.",
        },
        RuleVersion {
            version: "aws-backup-vault-lock-immutability@1",
            why_it_matters: Some(
                "Someone who compromises an account could delete backups before you can restore them.",
            ),
            checks: "VaultType, VaultState, Locked, LockDate, and MinRetentionDays from DescribeBackupVault for every vault from ListBackupVaults in each selected Region (ISM-1708). Governance-mode Vault Lock sets Locked true without a LockDate and can be removed by administrators, so only Compliance mode with an expired LockDate or an AVAILABLE Logically Air-Gapped Vault satisfies immutability.",
            passes_when: "At least one AWS Backup vault exists and every vault is either an AVAILABLE LOGICALLY_AIR_GAPPED_BACKUP_VAULT or has Locked true with LockDate <= now (and MinRetentionDays >= OPEN_COMPLIANCE_AWS_BACKUP_MIN_RETENTION_DAYS when configured).",
            fails_when: "Any vault is unlocked, locked in Governance mode (no LockDate), still inside its changeable cooling-off grace period (LockDate > now), in a FAILED vault state, or below the configured minimum retention days.",
            insufficient_when: "No AWS Backup vaults exist in any selected Region, a vault is still CREATING or omits required lock fields, or an AWS Backup call could not be read.",
        },
    ],
);

pub const CATALOG_BACKUP_VAULT_SECURITY_AND_RESILIENCE: CatalogRule = catalog(
    BACKUP_VAULT_SECURITY_AND_RESILIENCE,
    REGION_SCOPE,
    "Ensure every AWS Backup vault and recovery point is encrypted, set backup_resilience_mode and backup_require_cmk on this test's Settings page, and add cross-Region, cross-account, or air-gapped CopyActions to every active backup plan.",
    &[
        RuleVersion {
            version: "aws-backup-vault-security-and-resilience@2",
            why_it_matters: Some(
                "A single incident could destroy both the original data and its only usable backup.",
            ),
            checks: "Vault encryption keys (EncryptionKeyArn, EncryptionKeyType), recovery point encryption (IsEncrypted), and backup plan rule CopyActions and target vault types across every selected Region against backup_resilience_mode and backup_require_cmk set on this test's Settings page (ISM-1811).",
            passes_when: "Both backup_resilience_mode and backup_require_cmk are set on this test's Settings page, at least one vault and backup plan exist, every vault has an encryption key (customer-managed KMS when backup_require_cmk is true), every recovery point is encrypted, and every backup plan rule satisfies backup_resilience_mode.",
            fails_when: "Any recovery point is unencrypted (IsEncrypted false), any vault lacks an encryption key (or lacks a customer-managed KMS key when backup_require_cmk is true), or any backup plan rule does not satisfy backup_resilience_mode.",
            insufficient_when: "backup_resilience_mode or backup_require_cmk is not set on this test's Settings page (while no encryption or configured policy failure is found), no AWS Backup vaults or plans exist, a CopyAction destination ARN cannot be parsed, or an AWS Backup call could not be read.",
        },
        RuleVersion {
            version: "aws-backup-vault-security-and-resilience@1",
            why_it_matters: Some(
                "A single incident could destroy both the original data and its only usable backup.",
            ),
            checks: "Vault encryption keys (EncryptionKeyArn, EncryptionKeyType), recovery point encryption (IsEncrypted), and backup plan rule CopyActions and target vault types across every selected Region (ISM-1811).",
            passes_when: "OPEN_COMPLIANCE_AWS_BACKUP_RESILIENCE_MODE is configured, at least one vault and backup plan exist, every vault has an encryption key (customer-managed KMS when OPEN_COMPLIANCE_AWS_BACKUP_REQUIRE_CMK is true), every recovery point is encrypted, and every backup plan rule satisfies the configured resilience mode.",
            fails_when: "Any recovery point is unencrypted (IsEncrypted false), any vault lacks an encryption key (or lacks a customer-managed KMS key when required), or any backup plan rule does not satisfy the configured cross-Region, cross-account, or air-gapped resilience mode.",
            insufficient_when: "OPEN_COMPLIANCE_AWS_BACKUP_RESILIENCE_MODE is not configured (while no encryption failure is found), no AWS Backup vaults or plans exist, a CopyAction destination ARN cannot be parsed, or an AWS Backup call could not be read.",
        },
    ],
);

pub const CATALOG_CLOUDWATCH_APP_CONTROL_EVENT_LOGGING: CatalogRule = catalog(
    CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
    REGION_SCOPE,
    "Opt in to narrow read-only logs:FilterLogEvents and ssm:GetParameter permissions, set cw_app_control_parameter and cw_app_control_event_window_hours on this test's Settings page, and configure CloudWatch Agent to forward allowed and blocked application control events to a retained CloudWatch Logs group.",
    &[
        RuleVersion {
            version: "aws-cloudwatch-app-control-event-logging@2",
            why_it_matters: Some("Missing logs can hide attempts to run blocked software."),
            checks: "CloudWatch Agent JSON configuration stored in SSM Parameter Store (ssm:GetParameter, opt-in), SSM ManageAgent associations (ssm:ListAssociations), target CloudWatch Logs group retention (logs:DescribeLogGroups), and recent ingested events (logs:FilterLogEvents, opt-in) across selected Regions using cw_app_control_parameter and cw_app_control_event_window_hours set on this test's Settings page (ISM-1660).",
            passes_when: "The opt-in permissions are granted, cw_app_control_parameter and cw_app_control_event_window_hours are set on this test's Settings page, CloudWatch Agent collects both allowed (INFORMATION) and blocked (WARNING/ERROR) Windows CodeIntegrity/AppLocker channels or Linux fapolicyd/auditd logs into an existing log group with retention configured, and recent events were ingested within the window.",
            fails_when: "The CloudWatch Agent parameter is missing or omits required application control channels, drops INFORMATION-level allowed events, targets a missing log group or one with no retention, or ingested zero events within the configured window.",
            insufficient_when: "The opt-in ssm:GetParameter or logs:FilterLogEvents permissions are not granted to the role, cw_app_control_parameter or cw_app_control_event_window_hours is not set on this test's Settings page, the parameter JSON cannot be parsed, or an AWS call could not be read.",
        },
        RuleVersion {
            version: "aws-cloudwatch-app-control-event-logging@1",
            why_it_matters: Some("Missing logs can hide attempts to run blocked software."),
            checks: "CloudWatch Agent JSON configuration stored in SSM Parameter Store (ssm:GetParameter, opt-in), SSM ManageAgent associations (ssm:ListAssociations), target CloudWatch Logs group retention (logs:DescribeLogGroups), and recent ingested events (logs:FilterLogEvents, opt-in) across selected Regions (ISM-1660).",
            passes_when: "The opt-in permissions are granted, parameter name and event window are configured, CloudWatch Agent collects both allowed (INFORMATION) and blocked (WARNING/ERROR) Windows CodeIntegrity/AppLocker channels or Linux fapolicyd/auditd logs into an existing log group with retention configured, and recent events were ingested within the window.",
            fails_when: "The CloudWatch Agent parameter is missing or omits required application control channels, drops INFORMATION-level allowed events, targets a missing log group or one with no retention, or ingested zero events within the configured window.",
            insufficient_when: "The opt-in ssm:GetParameter or logs:FilterLogEvents permissions are not granted to the role, OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_PARAMETER or OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_EVENT_WINDOW_HOURS is not configured, the parameter JSON cannot be parsed, or an AWS call could not be read.",
        },
    ],
);

pub const CATALOG_S3_OBJECT_LOCK_COMPLIANCE: CatalogRule = catalog(
    S3_OBJECT_LOCK_COMPLIANCE,
    ACCOUNT_SCOPE,
    "Set s3_backup_buckets (or confirm none if no S3 buckets store backups) and s3_object_lock_min_retention_days (1 to 36500) on this test's Settings page, and configure S3 Object Lock with default retention in COMPLIANCE mode on every backup bucket.",
    &[
        RuleVersion {
            version: "aws-s3-object-lock-compliance@2",
            why_it_matters: Some(
                "Someone could overwrite or delete backup files before their retention period ends.",
            ),
            checks: "Amazon S3 ListBuckets and per-bucket GetObjectLockConfiguration routed to each bucket's Region for every bucket listed in s3_backup_buckets against s3_object_lock_min_retention_days set on this test's Settings page (ISM-1708). Confirming none for s3_backup_buckets marks this test not applicable.",
            passes_when: "s3_backup_buckets and s3_object_lock_min_retention_days are set on this test's Settings page, and every listed bucket has ObjectLockEnabled Enabled, Rule.DefaultRetention.Mode COMPLIANCE, and a positive default retention period meeting or exceeding s3_object_lock_min_retention_days.",
            fails_when: "Any listed backup bucket has no Object Lock configuration, has ObjectLockEnabled not Enabled, uses GOVERNANCE mode instead of COMPLIANCE, lacks a positive default retention period, or has retention shorter than s3_object_lock_min_retention_days.",
            insufficient_when: "s3_backup_buckets is unset (not confirmed none), s3_object_lock_min_retention_days is unset while listed buckets exist and none fail Object Lock checks, a listed bucket was not found in the account, S3 returned an undocumented mode or invalid retention value, or ListBuckets / GetObjectLockConfiguration could not be read.",
        },
        RuleVersion {
            version: "aws-s3-object-lock-compliance@1",
            why_it_matters: Some(
                "Someone could overwrite or delete backup files before their retention period ends.",
            ),
            checks: "Amazon S3 ListBuckets and per-bucket GetObjectLockConfiguration routed to each bucket's Region for every bucket listed in OPEN_COMPLIANCE_AWS_S3_BACKUP_BUCKETS (ISM-1708).",
            passes_when: "OPEN_COMPLIANCE_AWS_S3_BACKUP_BUCKETS is configured and non-empty, and every listed bucket has ObjectLockEnabled Enabled, Rule.DefaultRetention.Mode COMPLIANCE, and a positive default retention period (meeting or exceeding OPEN_COMPLIANCE_AWS_S3_OBJECT_LOCK_MIN_RETENTION_DAYS when configured).",
            fails_when: "Any listed backup bucket has no Object Lock configuration, has ObjectLockEnabled not Enabled, uses GOVERNANCE mode instead of COMPLIANCE, lacks a positive default retention period, or has retention shorter than the configured minimum.",
            insufficient_when: "OPEN_COMPLIANCE_AWS_S3_BACKUP_BUCKETS is not configured, a listed bucket was not found in the account, S3 returned an undocumented mode or invalid retention value, or ListBuckets / GetObjectLockConfiguration could not be read.",
        },
    ],
);

pub const CATALOG_UNSUPPORTED_ONLINE_SERVICE_RUNTIMES: CatalogRule = catalog(
    UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    REGION_SCOPE,
    "Enable AWS Security Hub CSPM with Lambda.2, EKS.2, and EKS.9 enabled in every selected Region and upgrade or decommission any Lambda function or EKS cluster/node group using an unsupported runtime or Kubernetes version.",
    &[RuleVersion {
        version: "aws-unsupported-online-service-runtimes@1",
        why_it_matters: Some(
            "Unsupported software can leave internet-facing services exposed to unpatched flaws.",
        ),
        checks: "AWS Security Hub CSPM control enablement (BatchGetSecurityControls) and active findings (GetFindings) for controls Lambda.2 (supported Lambda runtimes), EKS.2 (supported EKS cluster Kubernetes versions), and EKS.9 (supported EKS node group Kubernetes versions) across every selected Region (ISM-1905). Covers AWS Lambda and Amazon EKS via AWS's live support schedules; RDS engines and custom container/EC2 runtimes are outside Security Hub's coverage.",
        passes_when: "Security Hub CSPM is enabled with a ready standard and Lambda.2, EKS.2, and EKS.9 enabled in every selected Region, and zero active non-suppressed findings for those controls report FAILED, WARNING, or NOT_AVAILABLE.",
        fails_when: "Any active non-suppressed Security Hub finding for Lambda.2, EKS.2, or EKS.9 reports FAILED.",
        insufficient_when: "Security Hub CSPM is not enabled or has no ready standard in a selected Region (paid service), any of Lambda.2, EKS.2, or EKS.9 is disabled or cannot be verified as enabled, any active finding reports WARNING or NOT_AVAILABLE or an undocumented status, or a Security Hub call could not be read to its last page.",
    }],
);

pub const CATALOG_ACCOUNT_SECURITY_CONTACT: CatalogRule = catalog(
    ACCOUNT_SECURITY_CONTACT,
    ACCOUNT_SCOPE,
    "Configure a SECURITY alternate contact in AWS Account Management with a security distribution email address, name, title, and phone number, and optionally set approved_security_contacts on this test's Settings page.",
    &[RuleVersion {
        version: "aws-account-security-contact@1",
        why_it_matters: Some(
            "Urgent security warnings can go unanswered if they reach the wrong person.",
        ),
        checks: "Whether the AWS account has a populated security alternate contact and matches your allowlist. Reads AWS Account Management GetAlternateContact (Security Hub Account.1 / CIS AWS 1.2) against optional approved_security_contacts set on this test's Settings page; evidences inbound AWS-to-customer security notification routing only, and never stores raw personal phone numbers or names in logs or receipts.",
        passes_when: "A SECURITY alternate contact is configured with non-empty EmailAddress, Name, PhoneNumber, and Title, and EmailAddress matches approved_security_contacts when configured.",
        fails_when: "No SECURITY alternate contact is set (HTTP 404 ResourceNotFoundException), any required field (EmailAddress, Name, PhoneNumber, or Title) is blank, or EmailAddress does not match approved_security_contacts when configured.",
        insufficient_when: "GetAlternateContact returned HTTP 403 AccessDeniedException, HTTP 429 TooManyRequestsException past the retry budget, HTTP 500 InternalServerException, or an AWS Organizations trusted-access refusal.",
    }],
);

pub const CATALOG_CLOUDTRAIL_LOG_PROTECTION: CatalogRule = catalog(
    CLOUDTRAIL_LOG_PROTECTION,
    REGION_SCOPE,
    "Enable CloudTrail log file validation, store trail logs in non-public versioned S3 buckets with Object Lock in COMPLIANCE mode meeting min_retention_days, set approved_log_admin_principals and min_retention_days on this test's Settings page, and remove trail/log delete and modification permissions from unapproved IAM principals.",
    &[RuleVersion {
        version: "aws-cloudtrail-log-protection@1",
        why_it_matters: Some(
            "Someone who changes account settings could erase the log entries that reveal it.",
        ),
        checks: "CloudTrail log file validation, immutable S3 log storage, and log-admin access controls in each Region. Inspects active covering trails (LogFileValidationEnabled, S3BucketName), destination S3 bucket Object Lock in COMPLIANCE mode against min_retention_days, Versioning, Block Public Access, bucket policy status and delete statements, and account IAM GetAccountAuthorizationDetails against approved_log_admin_principals (ISM-1815).",
        passes_when: "approved_log_admin_principals and min_retention_days are set on this test's Settings page, every selected Region has an active covering trail with LogFileValidationEnabled true delivering to a non-public versioned S3 bucket with Object Lock in COMPLIANCE mode meeting min_retention_days, no bucket policy grants unapproved log deletion, and no IAM principal outside approved_log_admin_principals holds trail or log modification/deletion permissions.",
        fails_when: "Any active trail has LogFileValidationEnabled false, any destination S3 bucket lacks Object Lock COMPLIANCE mode (including GOVERNANCE mode) or Versioning or Block Public Access or has retention below min_retention_days or is public, a bucket policy grants s3:DeleteObject* to unapproved callers, or an IAM principal outside approved_log_admin_principals holds trail/log modification or deletion permissions.",
        insufficient_when: "approved_log_admin_principals or min_retention_days is unset on this test's Settings page (while no unconditional failure is found), a selected Region has no active covering trail, a trail delivers to an unreadable cross-account S3 bucket (403 AccessDenied, named in the result), a policy document cannot be parsed, or any CloudTrail, S3, or IAM call failed or truncated pagination.",
    }],
);

pub const CATALOG_CLOUDWATCH_LOG_GROUP_PROTECTION: CatalogRule = catalog(
    CLOUDWATCH_LOG_GROUP_PROTECTION,
    REGION_SCOPE,
    "Enable deletion protection on every security CloudWatch Log Group, configure retention meeting min_retention_days, set security_log_group_prefixes, min_retention_days, allow_never_expire, and approved_log_admin_principals on this test's Settings page, and restrict CloudWatch Logs deletion and deletion-protection modification permissions to approved log administrators.",
    &[RuleVersion {
        version: "aws-cloudwatch-log-group-protection@1",
        why_it_matters: Some(
            "Early deletion of security logs can erase evidence needed to investigate an incident.",
        ),
        checks: "Deletion protection, retention policies, and log-admin access controls for security CloudWatch log groups. Inspects CloudWatch Log Groups matching security_log_group_prefixes and CloudTrail CloudWatchLogsLogGroupArn targets via DescribeLogGroups (deletionProtectionEnabled, retentionInDays, kmsKeyId) cross-checked against IAM GetAccountAuthorizationDetails and workspace settings (ISM-1815).",
        passes_when: "approved_log_admin_principals and min_retention_days are set on this test's Settings page, at least one in-scope security log group is found, every in-scope log group has deletionProtectionEnabled true and compliant retentionInDays (or never-expire when allow_never_expire is true), and no IAM principal outside approved_log_admin_principals holds logs:DeleteLogGroup, logs:DeleteLogStream, logs:PutLogGroupDeletionProtection, logs:PutRetentionPolicy, or logs:DeleteRetentionPolicy.",
        fails_when: "Any in-scope security log group has deletionProtectionEnabled false or omitted, has retentionInDays below min_retention_days (or never-expire when allow_never_expire is false), or any IAM principal outside approved_log_admin_principals holds CloudWatch Logs deletion, retention-modification, or deletion-protection-modification permissions.",
        insufficient_when: "No security_log_group_prefixes are configured and no CloudTrail-linked log group is found, approved_log_admin_principals or min_retention_days is unset (or allow_never_expire is unset while an in-scope log group omits retentionInDays), an IAM policy cannot be parsed, or any CloudWatch Logs, CloudTrail, or IAM call failed or truncated pagination.",
    }],
);

pub const CATALOG_CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS: CatalogRule = catalog(
    CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
    REGION_SCOPE,
    "Set server_log_groups and either siem_destination_arns or required_metric_filter_alarms on this test's Settings page, retain each configured server log group, keep AmazonCloudWatch-ManageAgent healthy (or set verify_ssm_manage_agent to false for an alternate shipper), and wire every log group to an approved SIEM subscription filter or enabled metric-filter CloudWatch alarms.",
    &[RuleVersion {
        version: "aws-cloudwatch-server-log-forwarding-and-alerts@1",
        why_it_matters: Some(
            "Warning signs buried in server logs can go unnoticed until damage spreads.",
        ),
        checks: "Whether server CloudWatch log groups retain logs and route events to a SIEM or enabled security alarms. Inspects configured server_log_groups (retentionInDays), subscription filters (destinationArn), metric filters and linked CloudWatch metric alarms (ActionsEnabled, AlarmActions, matching dimensions), AmazonCloudWatch-ManageAgent SSM associations, and running EC2 server exposure (ISM-1906, ISM-1907).",
        passes_when: "server_log_groups and at least one of siem_destination_arns or required_metric_filter_alarms are set on this test's Settings page, every configured server log group exists in each Region with running EC2 servers (and at least one configured log group exists across the selected Regions; idle Regions with zero running EC2 servers do not fail for absent log groups), every matched log group has positive retentionInDays and either an approved SIEM subscription filter or all required metric filters wired to enabled CloudWatch Alarms with matching dimensions and non-empty AlarmActions, and SSM ManageAgent association is healthy in every Region with running EC2 servers (unless verify_ssm_manage_agent is false).",
        fails_when: "Any configured server log group is missing in a Region with running EC2 servers (or zero configured server log groups match across all selected Regions), any matched server log group has no retentionInDays, SSM ManageAgent association is missing or failed in a Region with running EC2 servers (when verified), or a matched log group lacks both an approved SIEM subscription filter and enabled metric-filter CloudWatch Alarms with matching dimensions and non-empty AlarmActions (or server_log_groups is confirmed none while running EC2 servers exist).",
        insufficient_when: "server_log_groups is unset or both siem_destination_arns and required_metric_filter_alarms are unset on this test's Settings page (while no unconditional failure is found), or any CloudWatch Logs, CloudWatch Alarms, SSM, or EC2 call failed, throttled past retry budget, or truncated pagination.",
    }],
);

pub const CATALOG_GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE: CatalogRule = catalog(
    GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
    REGION_SCOPE,
    "Enable Amazon GuardDuty with VPC Flow Logs, DNS Query Logs, and Runtime Monitoring (including automated agent management) in every selected Region and remediate any UNHEALTHY or uncovered running servers.",
    &[RuleVersion {
        version: "aws-guardduty-runtime-and-server-coverage@1",
        why_it_matters: Some(
            "Unmonitored servers can run harmful processes without raising an alert.",
        ),
        checks: "GuardDuty runtime monitoring, network log sources, and healthy server coverage across selected Regions. Inspects GuardDuty GetDetector features (FLOW_LOGS, DNS_LOGS, RUNTIME_MONITORING, EC2_AGENT_MANAGEMENT, EKS_ADDON_MANAGEMENT, and ECS_FARGATE_AGENT_MANAGEMENT for Fargate clusters) and ListCoverage resource health joined with running internet-facing (ISM-1906) and internal (ISM-1907) EC2 instances and EKS/ECS clusters.",
        passes_when: "Every selected Region has an ENABLED GuardDuty detector; every Region with running EC2 instances or EKS/ECS clusters enables FLOW_LOGS, DNS_LOGS, and RUNTIME_MONITORING with the matching automated agent management (EC2_AGENT_MANAGEMENT for running EC2, EKS_ADDON_MANAGEMENT for EKS clusters, and ECS_FARGATE_AGENT_MANAGEMENT for Fargate ECS clusters) and reports coverageStatus HEALTHY for every in-scope running EC2 instance and EKS/ECS workload; and enabled detectors in Regions with confirmed zero running EC2, EKS, and ECS workloads do not fail disabled runtime or network log features.",
        fails_when: "GuardDuty is enabled in a Region with running EC2 instances or EKS/ECS clusters, and a required feature (FLOW_LOGS, DNS_LOGS, RUNTIME_MONITORING, EC2_AGENT_MANAGEMENT for running EC2, EKS_ADDON_MANAGEMENT for EKS clusters, or ECS_FARGATE_AGENT_MANAGEMENT for Fargate ECS clusters) is DISABLED, or any in-scope running EC2 instance or EKS/ECS workload is UNHEALTHY or absent from ListCoverage.",
        insufficient_when: "No GuardDuty detector is enabled in a selected Region (paid service), workload presence cannot be read in a Region with no observed workloads, an EC2 instance's exposure or coverage status cannot be classified, or any GuardDuty or EC2 call failed, throttled past retry budget, or truncated pagination.",
    }],
);

pub const CATALOG_SECURITY_FINDINGS_TIMELY_TRIAGE: CatalogRule = catalog(
    SECURITY_FINDINGS_TIMELY_TRIAGE,
    REGION_SCOPE,
    "Set min_severity and per-severity triage SLA hours on this test's Settings page, ensure GuardDuty or Security Hub is active in every selected Region, and triage or resolve overdue security findings within SLA.",
    &[RuleVersion {
        version: "aws-security-findings-timely-triage@1",
        why_it_matters: Some(
            "An unanswered threat alert can give an intruder time to reach more systems.",
        ),
        checks: "Whether active GuardDuty and Security Hub threat findings stay within your triage SLA windows. Evaluates unarchived GuardDuty findings (service.archived == false) and active NEW Security Hub threat findings (excluding CSPM posture controls) across every selected Region against min_severity, per-severity triage SLA hours, and optional securityhub_threat_products (ISM-1228).",
        passes_when: "min_severity and triage SLA hours for every in-scope severity band are set on this test's Settings page, at least one threat-detection service (GuardDuty or Security Hub) is active in every selected Region, and zero unarchived GuardDuty or ACTIVE NEW Security Hub threat findings exceed their severity band's triage SLA.",
        fails_when: "Any unarchived GuardDuty finding or ACTIVE NEW Security Hub threat finding in scope exceeds the configured triage SLA for its severity band.",
        insufficient_when: "min_severity or any in-scope severity band's triage SLA is unset on this test's Settings page (while no already-configured band is overdue), neither GuardDuty nor Security Hub is active in a selected Region, securityhub_threat_products names a product Security Hub does not know, a finding has an unclassified severity or missing/future/corrupt createdAt timestamp, GuardDuty lists a finding but does not describe it, or any GuardDuty or Security Hub call failed, throttled past retry budget, or truncated pagination.",
    }],
);

pub const CATALOG_IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED: CatalogRule = catalog(
    IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
    REGION_SCOPE,
    "Set Approved administrator principals (or confirm none) in Settings, remove unapproved user or group assignments from administrator permission sets in AWS IAM Identity Center, and avoid cross-account customer-managed policies on assigned permission sets.",
    &[
        RuleVersion {
            version: "aws-identity-center-privileged-access-approved@3",
            why_it_matters: Some(
                "An unapproved administrator could change access for everyone in the account.",
            ),
            checks: "Checks that every user assigned an administrator permission set in AWS IAM Identity Center is on the approved administrator list. Inspects direct user assignments and group memberships on permission sets with full administrator access: AWS managed AdministratorAccess, or policies that allow every action on every resource. A statement that allows all but the actions or resources it names (NotAction, NotResource) counts too when the AWS managed policies and the inline policy of the permission set together leave IAM open, because its holder can use IAM to get the rest: PowerUserAccess leaves IAM out, and IAMFullAccess beside it gives it back. Permissions boundaries are not read. Not counted: iam:* without such a statement, and iam:PassRole, although their holder may reach full access.",
            passes_when: "At least one active IAM Identity Center instance with permission sets enabled is read without gaps, Approved administrator principals is set (or confirmed none), no permission set has an inline policy that cannot be read, nobody but approved administrators holds one whose policies cannot be judged, no assigned permission set references cross-account customer-managed policies, and every resolved user holding an administrator permission set is on Approved administrator principals.",
            fails_when: "Approved administrator principals is set (or confirmed none) and any resolved user assigned an administrator permission set directly or through a group is not on Approved administrator principals.",
            insufficient_when: "Approved administrator principals is unset, no active IAM Identity Center instance with permission sets enabled exists in the selected Regions (or an instance's primary Region is outside the selected Regions), a non-active instance exists, a permission set has an inline policy that cannot be read, or somebody who is not approved holds one whose policies cannot be judged, for example because they allow all but some actions or resources (NotAction, NotResource) and leave IAM open only under a condition or in part, or because the account does not list what an AWS managed policy beside such a one says, an assigned permission set references cross-account customer-managed policies, a principal or group member cannot be resolved, or Identity Center or Identity Store could not be read in full. Returns not applicable for a standalone account without an instance, and for a member account without one when no permission set is provisioned in it or another connected account of the same AWS Organization read the organization's instance in full in the same run and AWS lists none for it in any Region.",
        },
        RuleVersion {
            version: "aws-identity-center-privileged-access-approved@2",
            why_it_matters: Some(
                "An unapproved administrator could change access for everyone in the account.",
            ),
            checks: "Checks that every user assigned an administrator permission set in AWS IAM Identity Center is on the approved administrator list. Inspects direct user assignments and group memberships on permission sets with full administrator access: AWS managed AdministratorAccess, or an inline policy that allows every action on every resource. A statement that allows all but the actions or resources it names (NotAction, NotResource) counts too when the policy as a whole leaves IAM open, because its holder can use IAM to get the rest.",
            passes_when: "At least one active IAM Identity Center instance with permission sets enabled is read without gaps, Approved administrator principals is set (or confirmed none), no permission set has an inline policy that cannot be read or judged, no assigned permission set references cross-account customer-managed policies, and every resolved user holding an administrator permission set is on Approved administrator principals.",
            fails_when: "Approved administrator principals is set (or confirmed none) and any resolved user assigned an administrator permission set directly or through a group is not on Approved administrator principals.",
            insufficient_when: "Approved administrator principals is unset, no active IAM Identity Center instance with permission sets enabled exists in the selected Regions (or an instance's primary Region is outside the selected Regions), a non-active instance exists, a permission set has an inline policy that cannot be read, or somebody who is not approved holds one whose inline policy cannot be judged, for example because it allows all but some actions or resources (NotAction, NotResource) and leaves IAM open only under a condition or in part, an assigned permission set references cross-account customer-managed policies, a principal or group member cannot be resolved, or Identity Center or Identity Store could not be read in full. Returns not applicable for a standalone account without an instance, and for a member account without one when no permission set is provisioned in it or another connected account of the same AWS Organization read the organization's instance in full in the same run and AWS lists none for it in any Region.",
        },
        RuleVersion {
            version: "aws-identity-center-privileged-access-approved@1",
            why_it_matters: Some(
                "An unapproved administrator could change access for everyone in the account.",
            ),
            checks: "Checks that every user assigned an administrator permission set in AWS IAM Identity Center is on the approved administrator list. Inspects direct user assignments and group memberships on permission sets with full administrator access.",
            passes_when: "At least one active IAM Identity Center instance with permission sets enabled is read without gaps, Approved administrator principals is set (or confirmed none), no permission set has an unreadable inline policy, no assigned permission set references cross-account customer-managed policies, and every resolved user holding an administrator permission set is on Approved administrator principals.",
            fails_when: "Approved administrator principals is set (or confirmed none) and any resolved user assigned an administrator permission set directly or through a group is not on Approved administrator principals.",
            insufficient_when: "Approved administrator principals is unset, no active IAM Identity Center instance with permission sets enabled exists in the selected Regions (or an instance's primary Region is outside the selected Regions), a non-active instance exists, any permission set has an unreadable inline policy, an assigned permission set references cross-account customer-managed policies, a principal or group member cannot be resolved, or Identity Center or Identity Store could not be read in full. Returns not applicable for a standalone account without an instance, and for a member account without one when no permission set is provisioned in it or another connected account of the same AWS Organization read the organization's instance in full in the same run and AWS lists none for it in any Region.",
        },
    ],
);

pub const CATALOG_IDENTITY_CENTER_LEAVERS_DEACTIVATED: CatalogRule = catalog(
    IDENTITY_CENTER_LEAVERS_DEACTIVATED,
    REGION_SCOPE,
    "Disable or remove the AWS Identity Store user account for each listed leaver, or deprovision them from your identity provider, choose a source of people (People, Source) that is read in full, and set Leaver grace days in Settings.",
    &[RuleVersion {
        version: "aws-identity-center-leavers-deactivated@1",
        why_it_matters: Some(
            "Former staff could keep using their accounts to reach private resources.",
        ),
        checks: "Checks that people marked as leavers on the HR people roster have their AWS IAM Identity Center account disabled or removed within the grace period.",
        passes_when: "At least one active IAM Identity Center instance with listed users and a complete HR people roster exist, every leaver on the roster has no matching Identity Store account or a disabled account (or an enabled account still within its grace period alongside at least one disabled or removed leaver), and no enabled user lacks an email address.",
        fails_when: "Any leaver on the HR people roster still holds an enabled AWS Identity Store account past their end date plus Leaver grace days.",
        insufficient_when: "No active IAM Identity Center instance exists (or an instance's primary Region is outside the selected Regions), a non-active instance exists, Identity Store lists zero users or no matchable email addresses, an enabled user (or an unknown-status user when a leaver has no matched account) has no email address, the HR people roster is missing or incomplete, or records conflict across connected HR systems, Leaver grace days is unset while a leaver remains enabled past their end date, a matched user does not report a known account status, a leaver lacks a work email or end date or matches ambiguously, or Identity Center or Identity Store could not be read in full. Returns not applicable when the complete HR roster lists no leavers or every leaver is still within the grace period. Also returns not applicable for a standalone account without an instance, and for a member account without one when no permission set is provisioned in it or another connected account of the same AWS Organization read the organization's instance in full in the same run and AWS lists none for it in any Region.",
    }],
);

pub const CATALOG_IDENTITY_CENTER_SESSION_DURATION: CatalogRule = catalog(
    IDENTITY_CENTER_SESSION_DURATION,
    REGION_SCOPE,
    "Set Maximum session duration in Settings and shorten any permission set whose session duration is longer.",
    &[RuleVersion {
        version: "aws-identity-center-session-duration@1",
        why_it_matters: Some("Long sessions give someone with a stolen session more time to act."),
        checks: "Checks that every AWS IAM Identity Center permission set limits session duration to the configured maximum.",
        passes_when: "Maximum session duration is set, at least one active IAM Identity Center instance with permission sets enabled and at least one permission set exist, and every permission set reports a valid session duration at or below Maximum session duration.",
        fails_when: "Maximum session duration is set and any permission set reports a session duration longer than Maximum session duration.",
        insufficient_when: "Maximum session duration is unset, no active IAM Identity Center instance with permission sets enabled or no permission set exists in the selected Regions (or an instance's primary Region is outside the selected Regions), a non-active instance exists, a permission set omits its session duration or reports an unreadable duration, or IAM Identity Center could not be read in full. Returns not applicable for a standalone account without an instance, and for a member account without one when no permission set is provisioned in it or another connected account of the same AWS Organization read the organization's instance in full in the same run and AWS lists none for it in any Region.",
    }],
);

pub const CATALOG_S3_BUCKETS_NOT_PUBLIC: CatalogRule = catalog(
    S3_BUCKETS_NOT_PUBLIC,
    ACCOUNT_SCOPE,
    "Turn on Block Public Access on the bucket or account and remove public bucket policy statements and public ACL grants, or record a check exception with its reason for an intentionally public bucket.",
    &[RuleVersion {
        version: "aws-s3-buckets-not-public@1",
        why_it_matters: Some("A public bucket can expose private files to anyone on the internet."),
        checks: "Each general purpose S3 bucket's effective public status from account and bucket Block Public Access settings, S3's own GetBucketPolicyStatus IsPublic evaluation, and bucket ACL grants to AllUsers or AuthenticatedUsers (Security Hub CSPM S3.2 and S3.3).",
        passes_when: "Every general purpose bucket is neither effectively public by bucket policy (IsPublic true while RestrictPublicBuckets is off at both account and bucket levels) nor effectively public by ACL (AllUsers or AuthenticatedUsers grant while IgnorePublicAcls is off at both levels). Not applicable when the account has no S3 bucket (earlier releases recorded this as a pass).",
        fails_when: "Any bucket is effectively public by bucket policy or by bucket ACL while the corresponding Block Public Access setting is off at both account and bucket levels. The result names each public bucket and why it counts as public.",
        insufficient_when: "Account Block Public Access, bucket listing, or any per-bucket Block Public Access, policy status, or ACL call could not be read or returned NoSuchBucket mid-run.",
    }],
);

pub const CATALOG_AUTOSCALING_LAUNCHCONFIG_NO_PUBLIC_IP: CatalogRule = catalog(
    AUTOSCALING_LAUNCHCONFIG_NO_PUBLIC_IP,
    REGION_SCOPE,
    "Create a new launch configuration or launch template with public IP assignment disabled and switch the Auto Scaling group to it.",
    &[RuleVersion {
        version: "aws-autoscaling-launchconfig-no-public-ip@1",
        why_it_matters: Some(
            "New servers can become reachable from the internet as capacity grows.",
        ),
        checks: "AssociatePublicIpAddress of every EC2 Auto Scaling launch configuration in every selected Region (Security Hub CSPM Autoscaling.5).",
        passes_when: "Every launch configuration has AssociatePublicIpAddress set to false. Not applicable when no launch configuration exists in any selected Region (earlier releases recorded this as a pass).",
        fails_when: "Any launch configuration has AssociatePublicIpAddress set to true.",
        insufficient_when: "Any launch configuration omits AssociatePublicIpAddress (so the subnet default applies and cannot be proven private from the launch configuration alone), or DescribeLaunchConfigurations could not be read to its last page.",
    }],
);

pub const CATALOG_BEDROCK_AGENTCORE_RUNTIME_VPC: CatalogRule = catalog(
    BEDROCK_AGENTCORE_RUNTIME_VPC,
    REGION_SCOPE,
    "Update the Amazon Bedrock AgentCore runtime to use VPC network mode.",
    &[RuleVersion {
        version: "aws-bedrockagentcore-runtime-vpc@1",
        why_it_matters: Some(
            "An agent outside your private network can send sensitive requests beyond your network controls.",
        ),
        checks: "networkConfiguration.networkMode of every in-scope Amazon Bedrock AgentCore runtime in every selected Region; runtimes backed by a capacity provider (capacityProviderConfiguration present) are out of scope (Security Hub CSPM BedrockAgentCore.1).",
        passes_when: "Every in-scope runtime has networkMode VPC. Not applicable when no in-scope runtime exists in any selected Region (earlier releases recorded this as a pass). Regions where Amazon Bedrock AgentCore is not available are recorded plainly and do not count as a gap.",
        fails_when: "Any in-scope runtime has networkMode PUBLIC.",
        insufficient_when: "Any in-scope runtime omits networkConfiguration.networkMode or reports an undocumented network mode, or ListAgentRuntimes or GetAgentRuntime could not be read in full.",
    }],
);

pub const CATALOG_BEDROCK_AGENTCORE_GATEWAY_AUTHORIZER: CatalogRule = catalog(
    BEDROCK_AGENTCORE_GATEWAY_AUTHORIZER,
    REGION_SCOPE,
    "Configure inbound authorization (CUSTOM_JWT or AWS_IAM) on the Amazon Bedrock AgentCore gateway.",
    &[RuleVersion {
        version: "aws-bedrockagentcore-gateway-authorizer@1",
        why_it_matters: Some(
            "An unprotected gateway can let strangers use tools connected to your agent.",
        ),
        checks: "authorizerType of every Amazon Bedrock AgentCore gateway in every selected Region (Security Hub CSPM BedrockAgentCore.2).",
        passes_when: "Every gateway has authorizerType CUSTOM_JWT or AWS_IAM. Not applicable when no gateway exists in any selected Region (earlier releases recorded this as a pass). Regions where Amazon Bedrock AgentCore is not available are recorded plainly and do not count as a gap.",
        fails_when: "Any gateway has authorizerType NONE.",
        insufficient_when: "Any gateway has authorizerType AUTHENTICATE_ONLY (reported for review) or an undocumented value, or ListGateways or GetGateway could not be read in full.",
    }],
);

pub const CATALOG_BEDROCK_AGENTCORE_BROWSER_VPC: CatalogRule = catalog(
    BEDROCK_AGENTCORE_BROWSER_VPC,
    REGION_SCOPE,
    "Delete the custom Amazon Bedrock AgentCore browser and recreate it in VPC network mode.",
    &[RuleVersion {
        version: "aws-bedrockagentcore-browser-vpc@1",
        why_it_matters: Some(
            "An automated browser can send private data to websites outside your network controls.",
        ),
        checks: "networkConfiguration.networkMode of every custom Amazon Bedrock AgentCore browser (type CUSTOM) in every selected Region (Security Hub CSPM BedrockAgentCore.5).",
        passes_when: "Every custom browser has networkMode VPC. Not applicable when no custom browser exists in any selected Region (earlier releases recorded this as a pass). Regions where Amazon Bedrock AgentCore is not available are recorded plainly and do not count as a gap.",
        fails_when: "Any custom browser has networkMode PUBLIC.",
        insufficient_when: "Any custom browser omits networkConfiguration.networkMode or reports an undocumented network mode, or ListBrowsers or GetBrowser could not be read in full.",
    }],
);

pub const CATALOG_BEDROCK_AGENTCORE_CODE_INTERPRETER_PRIVATE: CatalogRule = catalog(
    BEDROCK_AGENTCORE_CODE_INTERPRETER_PRIVATE,
    REGION_SCOPE,
    "Delete the custom Amazon Bedrock AgentCore code interpreter and recreate it in VPC network mode.",
    &[RuleVersion {
        version: "aws-bedrockagentcore-code-interpreter-private@1",
        why_it_matters: Some(
            "Code running with unrestricted network access can send private data to outsiders.",
        ),
        checks: "networkConfiguration.networkMode of every custom Amazon Bedrock AgentCore code interpreter (type CUSTOM) in every selected Region (Security Hub CSPM BedrockAgentCore.7).",
        passes_when: "Every custom code interpreter has networkMode VPC. Not applicable when no custom code interpreter exists in any selected Region (earlier releases recorded this as a pass). Regions where Amazon Bedrock AgentCore is not available are recorded plainly and do not count as a gap.",
        fails_when: "Any custom code interpreter has networkMode PUBLIC or SANDBOX.",
        insufficient_when: "Any custom code interpreter omits networkConfiguration.networkMode or reports an undocumented network mode, or ListCodeInterpreters or GetCodeInterpreter could not be read in full.",
    }],
);

pub const CATALOG_CODEBUILD_NO_PLAINTEXT_AWS_CREDENTIALS: CatalogRule = catalog(
    CODEBUILD_NO_PLAINTEXT_AWS_CREDENTIALS,
    REGION_SCOPE,
    "Remove plaintext AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY variables from the CodeBuild project and grant permissions through its IAM service role or reference Parameter Store or Secrets Manager.",
    &[RuleVersion {
        version: "aws-codebuild-no-plaintext-aws-credentials@1",
        why_it_matters: Some(
            "Anyone who can read the build settings could copy exposed keys and use the account.",
        ),
        checks: "Whether any CodeBuild project environment variable named AWS_ACCESS_KEY_ID or AWS_SECRET_ACCESS_KEY uses type PLAINTEXT (including omitted type, which defaults to PLAINTEXT) in every selected Region (Security Hub CSPM CodeBuild.2). Only variable names and types are read; values are never stored.",
        passes_when: "No project defines AWS_ACCESS_KEY_ID or AWS_SECRET_ACCESS_KEY as a PLAINTEXT environment variable. Not applicable when no project exists in any selected Region (earlier releases recorded this as a pass).",
        fails_when: "Any project defines AWS_ACCESS_KEY_ID or AWS_SECRET_ACCESS_KEY with type PLAINTEXT or omitted type.",
        insufficient_when: "BatchGetProjects reports a listed project in projectsNotFound or omits a project or its environment, an AWS credential variable reports an undocumented type, or ListProjects or BatchGetProjects could not be read in full.",
    }],
);

pub const CATALOG_DMS_REPLICATION_INSTANCE_NOT_PUBLIC: CatalogRule = catalog(
    DMS_REPLICATION_INSTANCE_NOT_PUBLIC,
    REGION_SCOPE,
    "Recreate the AWS DMS replication instance without the Publicly accessible option and migrate tasks to it.",
    &[RuleVersion {
        version: "aws-dms-replication-instance-not-public@1",
        why_it_matters: Some(
            "A public replication server can expose the system that moves data between databases.",
        ),
        checks: "PubliclyAccessible of every AWS DMS replication instance in every selected Region (Security Hub CSPM DMS.1).",
        passes_when: "Every replication instance has PubliclyAccessible false. Not applicable when no replication instance exists in any selected Region (earlier releases recorded this as a pass).",
        fails_when: "Any replication instance has PubliclyAccessible true.",
        insufficient_when: "Any replication instance omits PubliclyAccessible, or DescribeReplicationInstances could not be read to its last page.",
    }],
);

pub const CATALOG_EMR_PRIMARY_NODE_NO_PUBLIC_IP: CatalogRule = catalog(
    EMR_PRIMARY_NODE_NO_PUBLIC_IP,
    REGION_SCOPE,
    "Launch a replacement Amazon EMR cluster in a private VPC subnet that does not assign public IPv4 addresses.",
    &[RuleVersion {
        version: "aws-emr-primary-node-no-public-ip@1",
        why_it_matters: Some(
            "A public address can expose the node that controls the whole cluster.",
        ),
        checks: "PublicIpAddress of every non-terminated primary (master) node of every RUNNING or WAITING Amazon EMR cluster in every selected Region (Security Hub CSPM EMR.1).",
        passes_when: "No non-terminated primary node of any RUNNING or WAITING cluster has a public IP address. Not applicable when no such cluster exists in any selected Region (earlier releases recorded this as a pass).",
        fails_when: "Any non-terminated primary node of a RUNNING or WAITING cluster has a public IP address.",
        insufficient_when: "DescribeCluster omits or reports an undocumented InstanceCollectionType for a cluster, ListInstances names no primary node of a running cluster, or ListClusters, DescribeCluster, or ListInstances could not be read in full.",
    }],
);

pub const CATALOG_EMR_BLOCK_PUBLIC_ACCESS: CatalogRule = catalog(
    EMR_BLOCK_PUBLIC_ACCESS,
    REGION_SCOPE,
    "Enable Amazon EMR block public access in the Region and remove any permitted public security group rule port ranges other than port 22.",
    &[RuleVersion {
        version: "aws-emr-block-public-access@1",
        why_it_matters: Some(
            "A single network rule can expose cluster services to the entire internet.",
        ),
        checks: "BlockPublicSecurityGroupRules and PermittedPublicSecurityGroupRuleRanges from Amazon EMR GetBlockPublicAccessConfiguration in every selected Region (Security Hub CSPM EMR.2).",
        passes_when: "In every selected Region, BlockPublicSecurityGroupRules is true and PermittedPublicSecurityGroupRuleRanges contains no port other than 22.",
        fails_when: "In any selected Region, BlockPublicSecurityGroupRules is false or any permitted port range covers a port other than 22.",
        insufficient_when: "GetBlockPublicAccessConfiguration omitted its configuration, BlockPublicSecurityGroupRules flag, or a range's MinRange, or the call could not be read.",
    }],
);

pub const CATALOG_OPENSEARCH_IN_VPC: CatalogRule = catalog(
    OPENSEARCH_IN_VPC,
    REGION_SCOPE,
    "Create a replacement Amazon OpenSearch Service domain inside a VPC and migrate the data; a public domain cannot be moved into a VPC.",
    &[RuleVersion {
        version: "aws-opensearch-in-vpc@1",
        why_it_matters: Some(
            "A public search endpoint can let strangers try to access indexed data.",
        ),
        checks: "VPCOptions of every Amazon OpenSearch Service and Elasticsearch domain in every selected Region (Security Hub CSPM Opensearch.2 and ES.2).",
        passes_when: "Every domain has VPCOptions with a non-empty VPCId. Not applicable when no domain exists in any selected Region (earlier releases recorded this as a pass).",
        fails_when: "Any domain has no VPCOptions (public endpoint).",
        insufficient_when: "DescribeDomain omitted DomainStatus or returned VPCOptions without a VPCId, or ListDomainNames or DescribeDomain could not be read.",
    }],
);

pub const CATALOG_MSK_NOT_PUBLIC: CatalogRule = catalog(
    MSK_NOT_PUBLIC,
    REGION_SCOPE,
    "Turn off public access on the provisioned Amazon MSK cluster.",
    &[RuleVersion {
        version: "aws-msk-not-public@1",
        why_it_matters: Some(
            "Public message brokers can expose internal data streams to outside connection attempts.",
        ),
        checks: "Provisioned.BrokerNodeGroupInfo.ConnectivityInfo.PublicAccess.Type of every provisioned Amazon MSK cluster in every selected Region; serverless clusters are out of scope (Security Hub CSPM MSK.4).",
        passes_when: "Every provisioned cluster has PublicAccess.Type DISABLED. Not applicable when no provisioned cluster exists in any selected Region (earlier releases recorded this as a pass).",
        fails_when: "Any provisioned cluster has PublicAccess.Type SERVICE_PROVIDED_EIPS.",
        insufficient_when: "Any cluster omits or reports an undocumented ClusterType, any provisioned cluster omits or reports an undocumented PublicAccess.Type, or ListClustersV2 could not be read to its last page.",
    }],
);

pub const CATALOG_SAGEMAKER_NOTEBOOK_NO_DIRECT_INTERNET: CatalogRule = catalog(
    SAGEMAKER_NOTEBOOK_NO_DIRECT_INTERNET,
    REGION_SCOPE,
    "Recreate the Amazon SageMaker notebook instance inside a VPC with DirectInternetAccess disabled.",
    &[RuleVersion {
        version: "aws-sagemaker-notebook-no-direct-internet@1",
        why_it_matters: Some(
            "Direct internet access can let notebook code send sensitive data outside your network.",
        ),
        checks: "DirectInternetAccess of every Amazon SageMaker notebook instance in every selected Region (Security Hub CSPM SageMaker.1).",
        passes_when: "Every notebook instance has DirectInternetAccess Disabled. Not applicable when no notebook instance exists in any selected Region (earlier releases recorded this as a pass).",
        fails_when: "Any notebook instance has DirectInternetAccess Enabled.",
        insufficient_when: "DescribeNotebookInstance omitted or reported an undocumented DirectInternetAccess value, or ListNotebookInstances or DescribeNotebookInstance could not be read in full.",
    }],
);
