//! What the AWS tests read, one provider call at a time. The SDK implements it for live
//! runs and the tests implement it with hand-written responses.

use std::{future::Future, time::Duration};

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
    /// Waits between two checks of the credential report.
    fn pause(&self, delay: Duration) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(delay)
    }
    /// The time the run's budget is measured against.
    fn now(&self) -> Instant {
        Instant::now()
    }
}
