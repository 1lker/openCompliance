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

/// Every AWS rule, in the order a run records them.
pub const ALL: [RuleIdentity; 26] = [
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
