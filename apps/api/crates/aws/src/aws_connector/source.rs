//! What the AWS tests read, one provider call at a time. The SDK implements it for live
//! runs and the tests implement it with hand-written responses.

use std::{collections::BTreeMap, future::Future, time::Duration};

use chrono::{DateTime, Utc};
use tokio::time::Instant;

use crate::connector_contract::CoverageReason;

/// Why one provider call returned no usable answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallError {
    /// AccessDenied, UnauthorizedOperation or a Region that is not enabled for the account.
    Denied,
    Throttled,
    Unavailable,
    /// The credential report is still being generated.
    NotReady,
}

impl CallError {
    pub(crate) fn reason(self) -> CoverageReason {
        match self {
            Self::Denied => CoverageReason::MissingPermission,
            Self::Throttled => CoverageReason::RateLimit,
            Self::Unavailable | Self::NotReady => CoverageReason::SourceUnavailable,
        }
    }

    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Denied => "was denied",
            Self::Throttled => "was rate limited",
            Self::Unavailable => "did not answer",
            Self::NotReady => "is still being generated",
        }
    }
}

/// One page of a listing and the token of the next one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Page<T> {
    pub(crate) items: Vec<T>,
    pub(crate) next: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PublicAccessBlock {
    pub(crate) block_public_acls: bool,
    pub(crate) ignore_public_acls: bool,
    pub(crate) block_public_policy: bool,
    pub(crate) restrict_public_buckets: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Trail {
    /// Identifies the trail in the calls that read it.
    pub(crate) arn: String,
    /// Names the trail in evidence text.
    pub(crate) name: String,
    pub(crate) home_region: String,
    pub(crate) multi_region: bool,
    pub(crate) organization: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TrailStatus {
    pub(crate) logging: bool,
    /// CloudTrail's last delivery error, empty when delivery is working.
    pub(crate) delivery_error: Option<String>,
}

/// Whether a trail's selectors record read and write management events with no source
/// left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ManagementEvents {
    pub(crate) all_read_write: bool,
}

/// The rows of the IAM credential report a test reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CredentialReport {
    pub(crate) root: CredentialRow,
    pub(crate) console_passwords: ConsolePasswords,
    /// Every IAM user's row that could be read, root left out.
    pub(crate) users: Vec<UserCredentials>,
    /// Whether a user's row could not be read.
    pub(crate) unread_rows: bool,
}

/// One IAM user's row of the credential report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UserCredentials {
    pub(crate) name: String,
    pub(crate) password_enabled: bool,
    pub(crate) mfa_active: bool,
    /// As the report gives it: a time, `no_information` or `N/A`.
    pub(crate) password_last_used: String,
}

/// A policy embedded in a user, group or role, its document already URL-decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InlinePolicy {
    pub(crate) name: String,
    pub(crate) document: String,
}

/// Who holds a set of policies: an IAM user, group or role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Principal {
    pub(crate) name: String,
    /// ARNs of the managed policies attached to it.
    pub(crate) attached: Vec<String>,
    pub(crate) inline: Vec<InlinePolicy>,
    /// For a user, the groups it belongs to; empty otherwise.
    pub(crate) groups: Vec<String>,
}

/// A managed policy and the document of its default version, URL-decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ManagedPolicy {
    pub(crate) arn: String,
    pub(crate) name: String,
    /// None when IAM did not say how many principals the policy is attached to.
    pub(crate) attachment_count: Option<i32>,
    /// None when the default version's document was not returned.
    pub(crate) document: Option<String>,
}

/// One item of an IAM GetAccountAuthorizationDetails page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Authorization {
    User(Principal),
    Group(Principal),
    Role(Principal),
    Policy(ManagedPolicy),
}

/// One rule of a security group, as EC2 DescribeSecurityGroupRules returns it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SecurityGroupRule {
    pub(crate) group_id: String,
    pub(crate) rule_id: String,
    pub(crate) egress: bool,
    /// `tcp`, `udp`, `icmp`, `-1` for every protocol, or a protocol number.
    pub(crate) protocol: String,
    /// -1 or absent for every port.
    pub(crate) from_port: Option<i32>,
    pub(crate) to_port: Option<i32>,
    pub(crate) cidr_ipv4: Option<String>,
    pub(crate) cidr_ipv6: Option<String>,
}

/// A network interface that uses a security group, and the instance it is attached to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NetworkInterface {
    pub(crate) id: String,
    pub(crate) instance: Option<String>,
}

/// An EBS volume and whether it is attached and encrypted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Volume {
    pub(crate) id: String,
    pub(crate) in_use: bool,
    /// None when EC2 did not say.
    pub(crate) encrypted: Option<bool>,
    pub(crate) instances: Vec<String>,
}

/// A Region's snapshot or AMI block public access state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BlockPublicAccess {
    /// Snapshots: block-all-sharing, so snapshots shared earlier are no longer public.
    BlockAllSharing,
    /// block-new-sharing: new public sharing is refused, earlier public sharing stays.
    BlockNewSharing,
    Unblocked,
    /// A value EC2 adds later, or none: what it blocks is unknown.
    Unknown(String),
}

/// What RDS reports about one resource's encryption at rest, as it gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AtRest {
    /// `StorageEncryptionType`: `none`, `sse-kms`, `sse-rds`, or a value RDS adds later.
    pub(crate) encryption_type: Option<String>,
    /// `StorageEncrypted`, or `Encrypted` for a DB snapshot.
    pub(crate) encrypted: Option<bool>,
}

/// A DB instance as RDS DescribeDBInstances lists it, of any engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DbInstance {
    pub(crate) id: String,
    pub(crate) engine: Option<String>,
    /// The DB cluster the instance is a member of (`DBClusterIdentifier`), none for an instance
    /// that belongs to no cluster or when RDS did not say.
    pub(crate) cluster: Option<String>,
    /// None when RDS did not say.
    pub(crate) publicly_accessible: Option<bool>,
    pub(crate) at_rest: AtRest,
}

/// A DB cluster, or a DB snapshot or DB cluster snapshot, as the RDS API lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DbResource {
    pub(crate) id: String,
    pub(crate) engine: Option<String>,
    pub(crate) at_rest: AtRest,
}

/// Which snapshots an RDS snapshot listing asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Snapshots {
    /// No SnapshotType: the account's automated and manual snapshots.
    AutomatedAndManual,
    /// SnapshotType manual: the snapshots the account took, the only ones it can share.
    Manual,
}

/// An EFS file system as DescribeFileSystems lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FileSystem {
    pub(crate) id: String,
    /// The value of its Name tag; none when it has none.
    pub(crate) name: Option<String>,
    /// `Encrypted`; None when EFS did not say.
    pub(crate) encrypted: Option<bool>,
}

/// An ElastiCache replication group as DescribeReplicationGroups lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplicationGroup {
    pub(crate) id: String,
    /// `Engine`, valkey or redis; none when ElastiCache did not say.
    pub(crate) engine: Option<String>,
    /// `StorageEncryptionType`: `none`, `sse-elasticache`, `sse-kms`, or a value ElastiCache adds
    /// later; none when it did not say.
    pub(crate) encryption_type: Option<String>,
    /// `AtRestEncryptionEnabled`; none when ElastiCache did not say.
    pub(crate) at_rest_enabled: Option<bool>,
}

/// An OpenSearch Service domain as ListDomainNames lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Domain {
    pub(crate) name: String,
    /// `EngineType`, OpenSearch or Elasticsearch; none when the service did not say.
    pub(crate) engine: Option<String>,
}

/// A provisioned Redshift cluster as DescribeClusters lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RedshiftCluster {
    pub(crate) id: String,
    /// `Encrypted`; None when Redshift did not say.
    pub(crate) encrypted: Option<bool>,
    /// `PubliclyAccessible`; None when Redshift did not say.
    pub(crate) public: Option<bool>,
    /// `Endpoint.Port`; None when Redshift did not say, as for a cluster still being created.
    pub(crate) port: Option<i32>,
    /// The IDs of its VPC security groups; None when Redshift listed a membership without
    /// the ID of its group, so the groups cannot all be checked.
    pub(crate) security_groups: Option<Vec<String>>,
}

/// An AWS Backup recovery point as ListRecoveryPointsByBackupVault lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecoveryPoint {
    /// The last segment of its ARN, which names it without the account.
    pub(crate) id: String,
    /// `ResourceType`, such as EBS or RDS; None when Backup did not say.
    pub(crate) resource_type: Option<String>,
    /// `IsEncrypted`. The field is a plain boolean in the SDK, which reads a missing value as
    /// false.
    pub(crate) encrypted: bool,
}

/// A Redshift Serverless workgroup as ListWorkgroups lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Workgroup {
    pub(crate) name: String,
    /// `publiclyAccessible`; None when Redshift Serverless did not say.
    pub(crate) public: Option<bool>,
}

/// A DAX cluster as DescribeClusters lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DaxCluster {
    pub(crate) name: String,
    /// `SSEDescription.Status`: `ENABLING`, `ENABLED`, `DISABLING`, `DISABLED`, or a value DAX
    /// adds later; None when DAX did not say.
    pub(crate) at_rest: Option<String>,
    /// `ClusterEndpointEncryptionType`: `NONE`, `TLS`, or a value DAX adds later; None when
    /// DAX did not say.
    pub(crate) endpoint: Option<String>,
}

/// Whether any IAM user other than root has a console password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConsolePasswords {
    /// A user's row shows a console password.
    Present,
    /// Every user's row was read and none shows one.
    Absent,
    /// No row read shows one, but a user's row could not be read.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CredentialRow {
    pub(crate) password_enabled: bool,
    pub(crate) mfa_active: bool,
    pub(crate) access_key_1_active: bool,
    pub(crate) access_key_2_active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AccountSummary {
    pub(crate) mfa_enabled: Option<bool>,
    pub(crate) access_keys_present: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PasswordPolicy {
    pub(crate) require_uppercase: bool,
    pub(crate) require_lowercase: bool,
    pub(crate) require_symbols: bool,
    pub(crate) require_numbers: bool,
    pub(crate) minimum_length: Option<i32>,
    pub(crate) reuse_prevention: Option<i32>,
    pub(crate) max_age_days: Option<i32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnalyzerKind {
    /// ACCOUNT or ORGANIZATION: analyzes access from outside the zone of trust.
    ExternalAccess,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnalyzerStatus {
    Active,
    Creating,
    Disabled,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Analyzer {
    pub(crate) name: String,
    pub(crate) kind: AnalyzerKind,
    pub(crate) status: AnalyzerStatus,
}

/// The `lastStatus` AWS Config reports for a recorder. Only Failure is evidence of a failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecorderLastStatus {
    Success,
    Failure,
    /// Pending, NotApplicable, a value AWS adds later, or no status at all: the recorder has
    /// not reported a recording result yet.
    NoResult,
}

/// The customer managed AWS Config recorder of a Region and its delivery channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConfigRecorder {
    pub(crate) name: String,
    pub(crate) recording: bool,
    pub(crate) last_status: RecorderLastStatus,
    pub(crate) all_supported: bool,
    pub(crate) role_arn: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConfigState {
    pub(crate) recorder: Option<ConfigRecorder>,
    pub(crate) delivery_channel: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StandardStatus {
    Ready,
    NotReady,
}

/// A kind of resource whose resource policy a test reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum PolicyResource {
    Queue,
    Topic,
    Key,
    Function,
    Repository,
}

impl PolicyResource {
    /// The call that lists the resources of one Region.
    pub(crate) fn list_call(self) -> &'static str {
        match self {
            Self::Queue => "SQS ListQueues",
            Self::Topic => "SNS ListTopics",
            Self::Key => "KMS ListKeys",
            Self::Function => "Lambda ListFunctions",
            Self::Repository => "ECR DescribeRepositories",
        }
    }

    /// The call that returns one resource's policy.
    pub(crate) fn policy_call(self) -> &'static str {
        match self {
            Self::Queue => "SQS GetQueueAttributes",
            Self::Topic => "SNS GetTopicAttributes",
            Self::Key => "KMS GetKeyPolicy",
            Self::Function => "Lambda GetPolicy",
            Self::Repository => "ECR GetRepositoryPolicy",
        }
    }
}

/// What reading one resource's policy gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PolicyRead {
    /// The resource has no policy.
    NoPolicy,
    Policy(String),
    /// The resource is not one the test judges, such as an AWS managed KMS key.
    OutOfScope,
    /// A call that returned no usable answer.
    Failed(&'static str, CallError),
    /// A call that answered with something the test cannot read: the call, and what it was.
    Unreadable(&'static str, String),
}

/// How a Lambda function URL authenticates its callers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UrlAuth {
    /// AWS_IAM: callers sign their requests.
    Iam,
    /// NONE: anyone who has the URL may call it.
    Open,
    /// An auth type Lambda did not document when this test was written.
    Unknown(String),
}

/// One URL of a Lambda function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FunctionUrl {
    /// The function name, and its alias when the URL belongs to one.
    pub(crate) name: String,
    pub(crate) auth: UrlAuth,
}

/// An EC2 instance summary from `ec2:DescribeInstances` for exposure and SSM coverage checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ec2Instance {
    pub(crate) id: String,
    pub(crate) running: bool,
    pub(crate) public_ip: bool,
    pub(crate) is_windows: bool,
}

/// Amazon Inspector v2 activation state for one account in one Region (`BatchGetAccountStatus`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InspectorAccountStatus {
    /// Account-level status such as `ENABLED`, `DISABLED`, `ENABLING`, `DISABLING`, `SUSPENDED`.
    pub(crate) account_status: Option<String>,
    pub(crate) ec2_status: Option<String>,
    pub(crate) ecr_status: Option<String>,
    pub(crate) lambda_status: Option<String>,
    pub(crate) lambda_code_status: Option<String>,
}

/// One active vulnerability finding from Amazon Inspector v2 (`inspector2:ListFindings`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InspectorFinding {
    /// Short identifier (last ARN segment or finding ID, never holding an account ID).
    pub(crate) id: String,
    /// `ACTIVE`, `SUPPRESSED`, `CLOSED`.
    pub(crate) status: Option<String>,
    /// `PACKAGE_VULNERABILITY`, `CODE_VULNERABILITY`, `NETWORK_REACHABILITY`.
    pub(crate) finding_type: Option<String>,
    /// `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`, `UNTRIAGED`.
    pub(crate) severity: Option<String>,
    /// `YES`, `NO`.
    pub(crate) exploit_available: Option<String>,
    /// `YES`, `PARTIAL`, `NO`.
    pub(crate) fix_available: Option<String>,
    pub(crate) first_observed_at: Option<DateTime<Utc>>,
    pub(crate) vendor_created_at: Option<DateTime<Utc>>,
    pub(crate) vendor_severity: Option<String>,
    pub(crate) vulnerability_id: Option<String>,
    /// Resource type (`AWS_EC2_INSTANCE`, `AWS_ECR_CONTAINER_IMAGE`, `AWS_LAMBDA_FUNCTION`, ...).
    pub(crate) resource_type: Option<String>,
    pub(crate) resource_id: Option<String>,
}

/// One resource coverage row from Amazon Inspector v2 (`inspector2:ListCoverage`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InspectorCoveredResource {
    pub(crate) resource_id: String,
    pub(crate) resource_type: Option<String>,
    pub(crate) scan_type: Option<String>,
    /// `ACTIVE` or `INACTIVE`.
    pub(crate) status_code: Option<String>,
    pub(crate) status_reason: Option<String>,
    pub(crate) last_scanned_at: Option<DateTime<Utc>>,
}

/// Amazon Inspector v2 scanning configuration (`inspector2:GetConfiguration`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InspectorConfiguration {
    /// ECR rescan duration such as `LIFETIME`, `DAYS_180`, `DAYS_30`, `DAYS_14`, `DAYS_7`, or
    /// `SCAN_ON_PUSH` / `DISABLED`.
    pub(crate) ecr_rescan_duration: Option<String>,
}

/// Metadata of one AWS Backup vault from `backup:DescribeBackupVault`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BackupVaultDetails {
    pub(crate) name: String,
    /// `BACKUP_VAULT`, `LOGICALLY_AIR_GAPPED_BACKUP_VAULT`, etc.
    pub(crate) vault_type: Option<String>,
    /// `AVAILABLE`, `CREATING`, `FAILED`, etc.
    pub(crate) vault_state: Option<String>,
    pub(crate) locked: Option<bool>,
    pub(crate) lock_date: Option<DateTime<Utc>>,
    pub(crate) min_retention_days: Option<i64>,
    pub(crate) encryption_key_arn: Option<String>,
    /// `AWS_OWNED_KMS_KEY` or `CUSTOMER_MANAGED_KMS_KEY`.
    pub(crate) encryption_key_type: Option<String>,
}

/// One rule of an AWS Backup plan (`backup:GetBackupPlan`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BackupPlanRule {
    pub(crate) name: String,
    pub(crate) target_vault: String,
    /// `Lifecycle.DeleteAfterDays`; `None` or `-1` means no expiry / indefinite retention.
    pub(crate) delete_after_days: Option<i64>,
    /// Destination vault ARNs from `CopyActions`.
    pub(crate) copy_destinations: Vec<String>,
}

/// One AWS Backup plan (`backup:ListBackupPlans` + `backup:GetBackupPlan`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BackupPlan {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) rules: Vec<BackupPlanRule>,
}

/// One backup selection attached to an AWS Backup plan (`backup:GetBackupSelection`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BackupSelection {
    pub(crate) id: String,
    pub(crate) resources: Vec<String>,
    pub(crate) not_resources: Vec<String>,
    /// True when the selection uses tags or IAM-style conditions that require resource-tag
    /// resolution outside AWS Backup.
    pub(crate) uses_tags_or_conditions: bool,
}

/// One resource protected by AWS Backup (`backup:ListProtectedResources`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProtectedResource {
    pub(crate) arn: String,
    pub(crate) resource_type: Option<String>,
    pub(crate) last_backup_time: Option<DateTime<Utc>>,
}

/// One AWS Backup job (`backup:ListBackupJobs`, last 30 days).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BackupJob {
    pub(crate) resource_arn: String,
    /// `COMPLETED`, `FAILED`, `EXPIRED`, `ABORTED`, `PARTIAL`, `RUNNING`, etc.
    pub(crate) state: Option<String>,
    pub(crate) completion_date: Option<DateTime<Utc>>,
    pub(crate) creation_date: Option<DateTime<Utc>>,
}

/// One AWS Backup restore job (`backup:ListRestoreJobs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RestoreJob {
    pub(crate) id: String,
    pub(crate) resource_type: Option<String>,
    /// `COMPLETED`, `RUNNING`, `PENDING`, `FAILED`, `ABORTED`.
    pub(crate) status: Option<String>,
    /// `SUCCESSFUL`, `FAILED`, `TIMED_OUT`, `VALIDATING`.
    pub(crate) validation_status: Option<String>,
    pub(crate) creation_date: Option<DateTime<Utc>>,
    pub(crate) completion_date: Option<DateTime<Utc>>,
}

/// One SSM managed instance (`ssm:DescribeInstanceInformation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ManagedInstance {
    pub(crate) id: String,
    pub(crate) platform_type: Option<String>,
    pub(crate) platform_name: Option<String>,
    pub(crate) platform_version: Option<String>,
    /// `Online`, `ConnectionLost`, `Inactive`.
    pub(crate) ping_status: Option<String>,
}

/// One SSM compliance item (`ssm:ListComplianceItems`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SsmComplianceItem {
    pub(crate) compliance_type: String,
    pub(crate) resource_id: String,
    /// Item identifier: for `ComplianceType == "Association"`, the State Manager `AssociationId`.
    pub(crate) id: Option<String>,
    /// `COMPLIANT`, `NON_COMPLIANT`, etc.
    pub(crate) status: Option<String>,
}

/// One SSM State Manager association (`ssm:ListAssociations` / `ssm:DescribeAssociation`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SsmAssociation {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) overview_status: Option<String>,
}

/// One CloudWatch Logs group (`logs:DescribeLogGroups`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LogGroup {
    pub(crate) name: String,
    pub(crate) retention_days: Option<i32>,
}

/// One page of CloudWatch Logs `FilterLogEvents` (`logs:FilterLogEvents`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LogEventsPage {
    pub(crate) has_events: bool,
    pub(crate) next: Option<String>,
}

/// One S3 bucket listed by `s3:ListAllMyBuckets`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct S3Bucket {
    pub(crate) name: String,
    pub(crate) region: Option<String>,
}

/// Bucket Object Lock configuration returned by `s3:GetBucketObjectLockConfiguration`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct S3ObjectLock {
    pub(crate) enabled: Option<String>,
    pub(crate) mode: Option<String>,
    pub(crate) days: Option<i32>,
    pub(crate) years: Option<i32>,
}

/// Result of reading one S3 bucket's Object Lock configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum S3ObjectLockRead {
    Configured(S3ObjectLock),
    /// `ObjectLockConfigurationNotFoundError`: Object Lock is not enabled on the bucket.
    NotConfigured,
    /// `NoSuchBucket`: configured bucket does not exist in the account.
    BucketNotFound,
}

/// One AWS Security Hub CSPM control finding for runtime support checks (`Lambda.2`, `EKS.2`,
/// `EKS.9`) from `securityhub:GetFindings`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SecurityHubRuntimeFinding {
    pub(crate) control_id: String,
    /// `PASSED`, `FAILED`, `WARNING`, `NOT_AVAILABLE`.
    pub(crate) compliance_status: Option<String>,
    /// `NEW`, `NOTIFIED`, `RESOLVED`, `SUPPRESSED`.
    pub(crate) workflow_status: Option<String>,
    /// `ACTIVE` or `ARCHIVED`.
    pub(crate) record_state: Option<String>,
    pub(crate) resource_id: Option<String>,
}

/// Enablement status of one AWS Security Hub CSPM security control (`Lambda.2`, `EKS.2`,
/// `EKS.9`) from `securityhub:BatchGetSecurityControls`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SecurityHubControlStatus {
    pub(crate) control_id: String,
    /// `ENABLED`, `DISABLED`, or `NOT_FOUND` (absent from enabled standards).
    pub(crate) status: Option<String>,
    /// `READY`, `UPDATING`, etc.
    pub(crate) update_status: Option<String>,
}

/// Lifecycle status of an AWS IAM Identity Center instance (`sso:ListInstances`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IdentityCenterInstanceStatus {
    Active,
    CreateInProgress,
    CreateFailed,
    DeleteInProgress,
    /// A status value AWS adds later or does not document as active.
    Other(String),
}

/// One AWS Region entry reported on an IAM Identity Center instance
/// (`InstanceMetadata.Regions[]` / `DescribeInstance.Regions[]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityCenterInstanceRegion {
    pub(crate) region_name: String,
    pub(crate) is_primary_region: bool,
    /// Per-Region status (`ACTIVE`, `ADDING`, `REMOVING`, etc.) when reported by AWS.
    pub(crate) status: Option<String>,
}

/// One AWS IAM Identity Center instance listed by `sso:ListInstances`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityCenterInstance {
    pub(crate) arn: String,
    pub(crate) identity_store_id: String,
    pub(crate) name: Option<String>,
    pub(crate) status: IdentityCenterInstanceStatus,
    /// Primary AWS Region of the instance (`InstanceMetadata.PrimaryRegion`), or inferred from
    /// `Regions[]` where `IsPrimaryRegion == true` when omitted.
    pub(crate) primary_region: Option<String>,
    /// Multi-Region replication entries (`InstanceMetadata.Regions[]`) when reported by AWS.
    pub(crate) regions: Vec<IdentityCenterInstanceRegion>,
}

/// Details of one AWS IAM Identity Center instance (`sso:DescribeInstance`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityCenterInstanceDetails {
    pub(crate) arn: String,
    pub(crate) identity_store_id: String,
    pub(crate) status: IdentityCenterInstanceStatus,
    /// Whether permission sets are enabled (`DescribeInstance.PermissionSetsEnabled`).
    /// `Some(false)` identifies an Account Instance (or instance without permission sets);
    /// `Some(true)` confirms permission sets are enabled; `None` means AWS omitted the field.
    pub(crate) permission_sets_enabled: Option<bool>,
    pub(crate) primary_region: Option<String>,
    pub(crate) regions: Vec<IdentityCenterInstanceRegion>,
}

/// Metadata of one AWS IAM Identity Center permission set (`sso:DescribePermissionSet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityCenterPermissionSet {
    pub(crate) arn: String,
    pub(crate) name: Option<String>,
    /// ISO-8601 duration string such as `PT1H`, `PT8H`, or `PT12H`; None when AWS omitted it.
    pub(crate) session_duration: Option<String>,
}

/// One AWS managed policy attached to an IAM Identity Center permission set
/// (`sso:ListManagedPoliciesInPermissionSet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityCenterManagedPolicy {
    pub(crate) arn: String,
    pub(crate) name: Option<String>,
}

/// One customer-managed policy reference attached to an IAM Identity Center permission set
/// (`sso:ListCustomerManagedPolicyReferencesInPermissionSet`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityCenterCustomerManagedPolicyRef {
    pub(crate) name: String,
    /// IAM path in target accounts; defaults to `"/"` when AWS omits `Path`.
    pub(crate) path: String,
}

/// Kind of principal named by an IAM Identity Center account assignment
/// (`sso:ListAccountAssignments`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IdentityCenterPrincipalType {
    User,
    Group,
    /// A principal type AWS adds later.
    Unknown(String),
}

/// One principal assignment for a permission set in an AWS account
/// (`sso:ListAccountAssignments`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityCenterAssignment {
    pub(crate) account_id: String,
    pub(crate) permission_set_arn: String,
    pub(crate) principal_id: String,
    pub(crate) principal_type: IdentityCenterPrincipalType,
}

/// Account status of an AWS Identity Store user (`identitystore:ListUsers`).
/// `UserStatus` is optional in the Identity Store API; missing or undocumented values stay
/// [`IdentityCenterUserStatus::Unknown`] and never default to enabled or disabled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IdentityCenterUserStatus {
    Enabled,
    Disabled,
    /// Missing (`None`) or an undocumented `UserStatus` value (`Some(raw)`).
    Unknown(Option<String>),
}

/// One user in an AWS Identity Store directory (`identitystore:ListUsers`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityCenterUser {
    pub(crate) user_id: String,
    pub(crate) user_name: Option<String>,
    pub(crate) display_name: Option<String>,
    /// Non-empty `Emails[].Value` strings reported for the user.
    pub(crate) emails: Vec<String>,
    pub(crate) status: IdentityCenterUserStatus,
}

/// One group in an AWS Identity Store directory (`identitystore:ListGroups`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityCenterGroup {
    pub(crate) group_id: String,
    pub(crate) display_name: Option<String>,
}

/// One user membership in an AWS Identity Store group (`identitystore:ListGroupMemberships`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IdentityCenterGroupMembership {
    pub(crate) user_id: String,
    pub(crate) membership_id: Option<String>,
}

/// Every read the shipped AWS tests make. Methods named per Region take that Region.
pub(crate) trait Source: Sync {
    fn public_access_block(
        &self,
    ) -> impl Future<Output = Result<Option<PublicAccessBlock>, CallError>> + Send;
    fn trails(&self, region: &str) -> impl Future<Output = Result<Vec<Trail>, CallError>> + Send;
    fn trail_status(
        &self,
        region: &str,
        arn: &str,
    ) -> impl Future<Output = Result<TrailStatus, CallError>> + Send;
    fn management_events(
        &self,
        region: &str,
        arn: &str,
    ) -> impl Future<Output = Result<ManagementEvents, CallError>> + Send;
    /// Asks IAM for a credential report (GenerateCredentialReport); true once IAM says it is
    /// complete.
    fn request_credential_report(&self) -> impl Future<Output = Result<bool, CallError>> + Send;
    /// Reads the credential report; [`CallError::NotReady`] while IAM is still generating it.
    fn credential_report(&self)
    -> impl Future<Output = Result<CredentialReport, CallError>> + Send;
    fn account_summary(&self) -> impl Future<Output = Result<AccountSummary, CallError>> + Send;
    fn password_policy(
        &self,
    ) -> impl Future<Output = Result<Option<PasswordPolicy>, CallError>> + Send;
    fn guardduty_detectors(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    fn guardduty_detector_enabled(
        &self,
        region: &str,
        detector: &str,
    ) -> impl Future<Output = Result<bool, CallError>> + Send;
    fn ebs_encryption_by_default(
        &self,
        region: &str,
    ) -> impl Future<Output = Result<bool, CallError>> + Send;
    fn analyzers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<Analyzer>, CallError>> + Send;
    fn config_state(
        &self,
        region: &str,
    ) -> impl Future<Output = Result<ConfigState, CallError>> + Send;
    /// Whether Security Hub CSPM is enabled in the Region.
    fn security_hub(&self, region: &str) -> impl Future<Output = Result<bool, CallError>> + Send;
    fn enabled_standards(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<StandardStatus>, CallError>> + Send;
    /// One page of IAM GetAccountAuthorizationDetails: users, groups, roles and managed
    /// policies with their documents.
    fn authorization_details(
        &self,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<Authorization>, CallError>> + Send;
    fn security_group_rules(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<SecurityGroupRule>, CallError>> + Send;
    /// The network interfaces that use one security group.
    fn group_interfaces(
        &self,
        region: &str,
        group: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<NetworkInterface>, CallError>> + Send;
    fn volumes(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<Volume>, CallError>> + Send;
    /// IDs of the account's own snapshots that every AWS account may restore.
    fn public_snapshots(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    fn snapshot_block_public_access(
        &self,
        region: &str,
    ) -> impl Future<Output = Result<BlockPublicAccess, CallError>> + Send;
    /// IDs of the account's own AMIs that every AWS account may launch.
    fn public_images(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    fn image_block_public_access(
        &self,
        region: &str,
    ) -> impl Future<Output = Result<BlockPublicAccess, CallError>> + Send;
    /// One page of RDS DescribeDBInstances, every engine included.
    fn db_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<DbInstance>, CallError>> + Send;
    /// One page of RDS DescribeDBClusters; `engine` narrows it with RDS's engine filter.
    fn db_clusters(
        &self,
        region: &str,
        engine: Option<&'static str>,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<DbResource>, CallError>> + Send;
    /// One page of the account's own DB snapshots (RDS DescribeDBSnapshots).
    fn db_snapshots(
        &self,
        region: &str,
        kind: Snapshots,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<DbResource>, CallError>> + Send;
    /// One page of the account's own DB cluster snapshots (RDS DescribeDBClusterSnapshots),
    /// of every engine.
    fn db_cluster_snapshots(
        &self,
        region: &str,
        kind: Snapshots,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<DbResource>, CallError>> + Send;
    /// The values of a manual DB snapshot's restore attribute (RDS
    /// DescribeDBSnapshotAttributes); None when the answer has no restore attribute.
    fn db_snapshot_restore(
        &self,
        region: &str,
        snapshot: &str,
    ) -> impl Future<Output = Result<Option<Vec<String>>, CallError>> + Send;
    /// The values of a manual DB cluster snapshot's restore attribute (RDS
    /// DescribeDBClusterSnapshotAttributes); None when the answer has no restore attribute.
    fn db_cluster_snapshot_restore(
        &self,
        region: &str,
        snapshot: &str,
    ) -> impl Future<Output = Result<Option<Vec<String>>, CallError>> + Send;
    /// One page of the resources of `kind` in a Region, each by the identifier that reads its
    /// policy.
    fn policy_resources(
        &self,
        kind: PolicyResource,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// The resource policy of one listed resource.
    fn resource_policy(
        &self,
        kind: PolicyResource,
        region: &str,
        resource: &str,
    ) -> impl Future<Output = PolicyRead> + Send;
    /// One page of the URL configurations of one Lambda function.
    fn function_urls(
        &self,
        region: &str,
        function: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<FunctionUrl>, CallError>> + Send;
    /// One page of the names of the Systems Manager documents the account owns.
    fn documents(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// One page of the accounts a document is shared with; `all` means every AWS account.
    fn document_shares(
        &self,
        region: &str,
        document: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// The Region's block public sharing setting for Systems Manager documents; None when
    /// Systems Manager says the setting is not there.
    fn document_public_sharing(
        &self,
        region: &str,
    ) -> impl Future<Output = Result<Option<String>, CallError>> + Send;
    /// One page of the account's EFS file systems (EFS DescribeFileSystems).
    fn file_systems(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<FileSystem>, CallError>> + Send;
    /// One page of the account's ElastiCache replication groups (ElastiCache
    /// DescribeReplicationGroups).
    fn replication_groups(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<ReplicationGroup>, CallError>> + Send;
    /// The account's OpenSearch Service domains of both engines in one Region (OpenSearch
    /// ListDomainNames, which answers every domain at once).
    fn domains(&self, region: &str) -> impl Future<Output = Result<Vec<Domain>, CallError>> + Send;
    /// `EncryptionAtRestOptions.Enabled` of one domain (OpenSearch DescribeDomain); None when
    /// the service did not say.
    fn domain_encrypted(
        &self,
        region: &str,
        domain: &str,
    ) -> impl Future<Output = Result<Option<bool>, CallError>> + Send;
    /// One page of the account's provisioned Redshift clusters (Redshift DescribeClusters).
    fn redshift_clusters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<RedshiftCluster>, CallError>> + Send;
    /// One page of the account's DAX clusters (DAX DescribeClusters).
    fn dax_clusters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<DaxCluster>, CallError>> + Send;
    /// One page of the names of the account's backup vaults (Backup ListBackupVaults).
    fn backup_vaults(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// One page of the recovery points in one backup vault (Backup
    /// ListRecoveryPointsByBackupVault).
    fn recovery_points(
        &self,
        region: &str,
        vault: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<RecoveryPoint>, CallError>> + Send;
    /// One page of the account's Redshift Serverless workgroups (Redshift Serverless
    /// ListWorkgroups).
    fn workgroups(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<Workgroup>, CallError>> + Send;
    /// One page of EC2 instances in a Region (`ec2:DescribeInstances`).
    fn ec2_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<Ec2Instance>, CallError>> + Send;
    /// Amazon Inspector v2 activation state for the connected account in a Region
    /// (`inspector2:BatchGetAccountStatus`).
    fn inspector_account_status(
        &self,
        region: &str,
    ) -> impl Future<Output = Result<InspectorAccountStatus, CallError>> + Send;
    /// One page of active Amazon Inspector v2 vulnerability findings (`inspector2:ListFindings`).
    fn inspector_findings(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<InspectorFinding>, CallError>> + Send;
    /// One page of Amazon Inspector v2 covered resources (`inspector2:ListCoverage`).
    fn inspector_coverage(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<InspectorCoveredResource>, CallError>> + Send;
    /// Amazon Inspector v2 scanning configuration (`inspector2:GetConfiguration`).
    fn inspector_configuration(
        &self,
        region: &str,
    ) -> impl Future<Output = Result<InspectorConfiguration, CallError>> + Send;
    /// Details of one AWS Backup vault (`backup:DescribeBackupVault`).
    fn backup_vault_details(
        &self,
        region: &str,
        vault: &str,
    ) -> impl Future<Output = Result<BackupVaultDetails, CallError>> + Send;
    /// Resource-based access policy of one AWS Backup vault (`backup:GetBackupVaultAccessPolicy`);
    /// `Ok(None)` when no policy is attached (`ResourceNotFoundException`).
    fn backup_vault_access_policy(
        &self,
        region: &str,
        vault: &str,
    ) -> impl Future<Output = Result<Option<String>, CallError>> + Send;
    /// One page of AWS Backup plan IDs in a Region (`backup:ListBackupPlans`).
    fn backup_plan_ids(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// Full definition of one AWS Backup plan (`backup:GetBackupPlan`).
    fn backup_plan(
        &self,
        region: &str,
        plan_id: &str,
    ) -> impl Future<Output = Result<BackupPlan, CallError>> + Send;
    /// One page of selection IDs for one AWS Backup plan (`backup:ListBackupSelections`).
    fn backup_selection_ids(
        &self,
        region: &str,
        plan_id: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// Full definition of one AWS Backup selection (`backup:GetBackupSelection`).
    fn backup_selection(
        &self,
        region: &str,
        plan_id: &str,
        selection_id: &str,
    ) -> impl Future<Output = Result<BackupSelection, CallError>> + Send;
    /// One page of resources protected by AWS Backup (`backup:ListProtectedResources`).
    fn protected_resources(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<ProtectedResource>, CallError>> + Send;
    /// One page of AWS Backup jobs from the last 30 days (`backup:ListBackupJobs`).
    fn backup_jobs(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<BackupJob>, CallError>> + Send;
    /// One page of AWS Backup restore jobs (`backup:ListRestoreJobs`).
    fn restore_jobs(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<RestoreJob>, CallError>> + Send;
    /// One page of SSM managed instances (`ssm:DescribeInstanceInformation`).
    fn managed_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<ManagedInstance>, CallError>> + Send;
    /// One page of SSM inventory entries of `type_name` for one managed instance
    /// (`ssm:ListInventoryEntries`).
    fn inventory_entries(
        &self,
        region: &str,
        instance_id: &str,
        type_name: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<BTreeMap<String, String>>, CallError>> + Send;
    /// One page of SSM compliance items for ManagedInstance resources
    /// (`ssm:ListComplianceItems`).
    fn compliance_items(
        &self,
        region: &str,
        compliance_type: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<SsmComplianceItem>, CallError>> + Send;
    /// One page of SSM State Manager associations (`ssm:ListAssociations`).
    fn ssm_associations(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<SsmAssociation>, CallError>> + Send;
    /// Details of one SSM State Manager association (`ssm:DescribeAssociation`).
    fn describe_ssm_association(
        &self,
        region: &str,
        association_id: &str,
    ) -> impl Future<Output = Result<SsmAssociation, CallError>> + Send;
    /// Reads one SSM Parameter Store value (`ssm:GetParameter`; opt-in permission).
    /// `Ok(None)` when the parameter does not exist (`ParameterNotFound`).
    fn ssm_parameter(
        &self,
        region: &str,
        name: &str,
    ) -> impl Future<Output = Result<Option<String>, CallError>> + Send;
    /// One page of CloudWatch Logs log groups (`logs:DescribeLogGroups`).
    fn log_groups(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<LogGroup>, CallError>> + Send;
    /// Reads one page of CloudWatch Logs `FilterLogEvents` for a log group in
    /// `[start_ms, end_ms]` (`logs:FilterLogEvents`; opt-in permission).
    fn has_log_events(
        &self,
        region: &str,
        log_group: &str,
        start_ms: i64,
        end_ms: i64,
        token: Option<String>,
    ) -> impl Future<Output = Result<LogEventsPage, CallError>> + Send;
    /// One page of S3 buckets owned by the account (`s3:ListAllMyBuckets`).
    fn s3_buckets(
        &self,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<S3Bucket>, CallError>> + Send;
    /// Object Lock configuration of one S3 bucket (`s3:GetBucketObjectLockConfiguration`).
    fn s3_object_lock(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> impl Future<Output = Result<S3ObjectLockRead, CallError>> + Send;
    /// Enablement state of runtime controls (`Lambda.2`, `EKS.2`, `EKS.9`) in a Region
    /// (`securityhub:BatchGetSecurityControls`).
    fn security_hub_runtime_controls(
        &self,
        region: &str,
    ) -> impl Future<Output = Result<Vec<SecurityHubControlStatus>, CallError>> + Send;
    /// One page of AWS Security Hub CSPM runtime support findings (`Lambda.2`, `EKS.2`, `EKS.9`)
    /// from `securityhub:GetFindings`.
    fn security_hub_runtime_findings(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<SecurityHubRuntimeFinding>, CallError>> + Send;
    /// One page of AWS IAM Identity Center instances in a Region (`sso:ListInstances`).
    fn sso_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<IdentityCenterInstance>, CallError>> + Send;
    /// Details of one AWS IAM Identity Center instance (`sso:DescribeInstance`), including
    /// `PermissionSetsEnabled` to distinguish Account Instances from Organization Instances.
    fn sso_describe_instance(
        &self,
        region: &str,
        instance_arn: &str,
    ) -> impl Future<Output = Result<IdentityCenterInstanceDetails, CallError>> + Send;
    /// One page of permission set ARNs in an IAM Identity Center instance
    /// (`sso:ListPermissionSets`).
    fn sso_permission_sets(
        &self,
        region: &str,
        instance_arn: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// Details of one IAM Identity Center permission set (`sso:DescribePermissionSet`).
    fn sso_permission_set(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
    ) -> impl Future<Output = Result<IdentityCenterPermissionSet, CallError>> + Send;
    /// One page of AWS managed policies attached to a permission set
    /// (`sso:ListManagedPoliciesInPermissionSet`).
    fn sso_managed_policies(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<IdentityCenterManagedPolicy>, CallError>> + Send;
    /// Inline IAM policy document attached to a permission set, if any
    /// (`sso:GetInlinePolicyForPermissionSet`).
    fn sso_inline_policy(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
    ) -> impl Future<Output = Result<Option<String>, CallError>> + Send;
    /// One page of customer-managed policy references attached to a permission set
    /// (`sso:ListCustomerManagedPolicyReferencesInPermissionSet`).
    fn sso_customer_managed_policy_refs(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<IdentityCenterCustomerManagedPolicyRef>, CallError>> + Send;
    /// One page of AWS account IDs where a permission set is provisioned
    /// (`sso:ListAccountsForProvisionedPermissionSet`).
    fn sso_provisioned_accounts(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// One page of principal assignments for a permission set in one AWS account
    /// (`sso:ListAccountAssignments`).
    fn sso_account_assignments(
        &self,
        region: &str,
        instance_arn: &str,
        account_id: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<IdentityCenterAssignment>, CallError>> + Send;
    /// One page of users in an AWS Identity Store directory (`identitystore:ListUsers`).
    fn identity_store_users(
        &self,
        region: &str,
        identity_store_id: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<IdentityCenterUser>, CallError>> + Send;
    /// One page of groups in an AWS Identity Store directory (`identitystore:ListGroups`).
    fn identity_store_groups(
        &self,
        region: &str,
        identity_store_id: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<IdentityCenterGroup>, CallError>> + Send;
    /// One page of user memberships in an AWS Identity Store group
    /// (`identitystore:ListGroupMemberships`).
    fn identity_store_group_memberships(
        &self,
        region: &str,
        identity_store_id: &str,
        group_id: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<IdentityCenterGroupMembership>, CallError>> + Send;
    /// The connected AWS account ID, used when inspecting cross-account Backup CopyActions.
    fn account_id(&self) -> &str;
    /// Wall-clock UTC time used for SLA, scan-recency, and lock-expiry comparisons.
    fn utc_now(&self) -> DateTime<Utc> {
        Utc::now()
    }
    /// Waits between two checks of the credential report.
    fn pause(&self, delay: Duration) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(delay)
    }
    /// The time the run's budget is measured against.
    fn now(&self) -> Instant {
        Instant::now()
    }
}
