//! What the AWS tests read, one provider call at a time. The SDK implements it for live
//! runs and the tests implement it with hand-written responses.

use std::{collections::BTreeMap, future::Future, time::Duration};

use chrono::{DateTime, Utc};
use tokio::time::Instant;

use super::{
    inspector_feed::{self, InspectorFeed},
    left_out::{self, LeftOut},
};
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

/// Result of reading a regional AWS service that is not deployed in every AWS Region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RegionalService<T> {
    /// The service endpoint exists in this Region and answered with `T`.
    Available(T),
    /// The service is not deployed in this Region (endpoint does not resolve or AWS explicitly
    /// reports the Region as unsupported).
    NotAvailableInRegion,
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
    /// `LogFileValidationEnabled` from `DescribeTrails`.
    pub(crate) log_file_validation_enabled: Option<bool>,
    /// `S3BucketName` from `DescribeTrails`.
    pub(crate) s3_bucket_name: Option<String>,
    /// `CloudWatchLogsLogGroupArn` from `DescribeTrails`, when CloudTrail delivers to CloudWatch Logs.
    pub(crate) cloudwatch_logs_log_group_arn: Option<String>,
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
    /// The user's two access key slots, first and second.
    pub(crate) access_keys: [AccessKey; 2],
}

/// One access key slot of an IAM user, as the credential report states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccessKey {
    /// No key, or one that is turned off.
    NotActive,
    /// An active key and when it was created or last replaced.
    Active(DateTime<Utc>),
    /// The report did not say whether the key is active, or since when.
    Unread,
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
    /// The ID of the prefix list that is the rule's source or destination.
    pub(crate) prefix_list: Option<String>,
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
    /// Days RDS keeps automated backups, 0 when they are off; none when RDS did not say.
    pub(crate) backup_days: Option<u32>,
    /// Whether another DB instance or DB cluster is the source this one replicates.
    pub(crate) read_replica: bool,
    pub(crate) at_rest: AtRest,
}

/// A DB cluster, or a DB snapshot or DB cluster snapshot, as the RDS API lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DbResource {
    pub(crate) id: String,
    pub(crate) engine: Option<String>,
    /// Days RDS keeps a DB cluster's automated backups; none for a snapshot, or when RDS did not
    /// say.
    pub(crate) backup_days: Option<u32>,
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

/// What OpenSearch `DescribeDomain` reports for one domain's encryption at rest and VPC
/// placement (`es:DescribeDomain`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DomainDetails {
    /// False when `DescribeDomain` returned no `DomainStatus`.
    pub(crate) has_status: bool,
    /// `DomainStatus.EncryptionAtRestOptions.Enabled`.
    pub(crate) encrypted_at_rest: Option<bool>,
    /// True when `DomainStatus.VPCOptions` is present.
    pub(crate) has_vpc_options: bool,
    /// `DomainStatus.VPCOptions.VPCId`.
    pub(crate) vpc_id: Option<String>,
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

/// A KMS key as DescribeKey reports it, each value as KMS spells it; None for one it left out.
/// https://docs.aws.amazon.com/kms/latest/APIReference/API_KeyMetadata.html
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KmsKey {
    pub(crate) manager: Option<String>,
    pub(crate) spec: Option<String>,
    pub(crate) origin: Option<String>,
    pub(crate) state: Option<String>,
}

/// A VPC and the account that owns it: DescribeVpcs also lists the VPCs other accounts share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Vpc {
    pub(crate) id: String,
    pub(crate) owner: Option<String>,
}

/// A flow log of a VPC, a subnet or a network interface, each value as EC2 spells it.
/// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_FlowLog.html
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FlowLog {
    pub(crate) id: String,
    /// What it records: the VPC, subnet or network interface.
    pub(crate) resource: Option<String>,
    pub(crate) status: Option<String>,
    pub(crate) traffic: Option<String>,
    pub(crate) delivery: Option<String>,
    pub(crate) delivery_error: Option<String>,
}

/// Which certificates one ListCertificates listing asks for: ACM lists those that chain to an
/// Amazon N2 root only when they are asked for, and then no others.
/// https://docs.aws.amazon.com/acm/latest/APIReference/API_ListCertificates.html
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum CertificateRoots {
    Default,
    AmazonN2,
}

/// An ACM certificate as ListCertificates reports it.
/// https://docs.aws.amazon.com/acm/latest/APIReference/API_CertificateSummary.html
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Certificate {
    pub(crate) arn: String,
    pub(crate) domain: Option<String>,
    pub(crate) status: Option<String>,
    /// Whether an AWS resource uses it.
    pub(crate) in_use: Option<bool>,
    /// Whether it was, or may be, taken out of AWS, where ACM cannot see its use.
    pub(crate) exportable: bool,
    pub(crate) not_after: Option<DateTime<Utc>>,
}

/// A CloudFront distribution as ListDistributions reports it.
/// https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_DistributionSummary.html
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Distribution {
    pub(crate) id: String,
    /// Its own domain name, such as `d111111abcdef8.cloudfront.net`.
    pub(crate) domain: String,
    /// The first name of its own it answers to, such as `www.example.com`.
    pub(crate) alias: Option<String>,
    pub(crate) enabled: Option<bool>,
    /// Whether it serves tenants, each of which may turn the web ACL off.
    pub(crate) multi_tenant: bool,
    /// The web ACL, empty for none; None when CloudFront did not say.
    pub(crate) web_acl: Option<String>,
    /// The viewer protocol policy of every cache behavior, by its path pattern: the default
    /// behavior is `*`.
    pub(crate) viewer_policies: Vec<(String, Option<String>)>,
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
    /// Private IPv4 and IPv6 addresses assigned to the instance or its ENIs, used to match
    /// `TargetType=ip` ALB/NLB targets.
    pub(crate) private_ips: Vec<String>,
    pub(crate) is_windows: bool,
    /// A member left the server out of the tests. It still counts when a test decides whether a
    /// service has to be on.
    pub(crate) left_out: bool,
    pub(crate) metadata: MetadataService,
}

/// How an EC2 instance answers requests for its metadata, which include the credentials of its
/// role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MetadataService {
    /// Only with a session token (IMDSv2).
    TokensRequired,
    /// Also without one (IMDSv1).
    TokensOptional,
    /// Not at all.
    Off,
    /// EC2 did not state it, is still applying it, or answered with a value this build does not
    /// know.
    Unread,
    /// The instance is shutting down for good or gone; EC2 lists it for a while.
    Terminated,
}

impl Ec2Instance {
    /// Whether the tests of running servers judge this one.
    pub(crate) fn judged(&self) -> bool {
        self.running && !self.left_out
    }
}

/// One Elastic Load Balancing v2 load balancer (`elasticloadbalancing:DescribeLoadBalancers`,
/// API version `2015-12-01`: Application, Network, or Gateway Load Balancer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ElbV2LoadBalancer {
    pub(crate) arn: String,
    pub(crate) name: String,
    /// `internet-facing` or `internal`.
    pub(crate) scheme: Option<String>,
    /// `application`, `network`, or `gateway`.
    pub(crate) lb_type: Option<String>,
}

/// One Elastic Load Balancing v2 target group (`elasticloadbalancing:DescribeTargetGroups`,
/// API version `2015-12-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ElbV2TargetGroup {
    pub(crate) arn: String,
    /// `instance`, `ip`, `lambda`, or `alb`.
    pub(crate) target_type: Option<String>,
}

/// One registered target returned by `elasticloadbalancing:DescribeTargetHealth`
/// (API version `2015-12-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ElbTarget {
    /// Instance ID (`instance`), IP address (`ip`), ALB ARN (`alb`), or Lambda ARN (`lambda`).
    pub(crate) id: String,
}

/// One Classic Load Balancer (`elasticloadbalancing:DescribeLoadBalancers`,
/// API version `2012-06-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClassicLoadBalancer {
    pub(crate) name: String,
    /// `internet-facing` or `internal`.
    pub(crate) scheme: Option<String>,
    /// Registered EC2 instance IDs.
    pub(crate) instance_ids: Vec<String>,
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
    pub(crate) report: InspectorReport,
}

/// What an Inspector finding says that only the vulnerability register needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct InspectorReport {
    /// The account the finding is about, which an organization's administrator may not be.
    pub(crate) account: Option<String>,
    pub(crate) title: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) last_observed_at: Option<DateTime<Utc>>,
    pub(crate) cvss: Option<InspectorCvss>,
    pub(crate) references: Vec<String>,
    /// IDs of related vulnerabilities, such as the CVEs of an advisory.
    pub(crate) related: Vec<String>,
    /// The packages with their versions and the version that fixes each.
    pub(crate) packages: Vec<String>,
}

/// A CVSS 3 or 4 base score with the vector it was computed from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InspectorCvss {
    pub(crate) version: String,
    pub(crate) score_tenths: i16,
    pub(crate) vector: String,
}

/// One resource coverage row from Amazon Inspector v2 (`inspector2:ListCoverage`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InspectorCoveredResource {
    /// The account that holds it, which an organization's administrator may not be.
    pub(crate) account: Option<String>,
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
    /// `ec2Configuration.scanModeState.scanMode`: `EC2_HYBRID` or `EC2_SSM_AGENT_BASED`.
    pub(crate) ec2_scan_mode: Option<String>,
    /// `ec2Configuration.scanModeState.scanModeStatus`: `SUCCESS` or `PENDING`.
    pub(crate) ec2_scan_mode_status: Option<String>,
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
    /// `logGroupArn` (or `arn`) returned by `DescribeLogGroups`.
    pub(crate) arn: Option<String>,
    /// `deletionProtectionEnabled` returned by `DescribeLogGroups` (`None` when omitted).
    pub(crate) deletion_protection_enabled: Option<bool>,
    /// `kmsKeyId` returned by `DescribeLogGroups`.
    pub(crate) kms_key_id: Option<String>,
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
    /// The resource in full, only to tell resources apart. It names the account, so it stays out
    /// of the evidence.
    pub(crate) resource_arn: Option<String>,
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

/// Populated metadata of the AWS Account Management `SECURITY` alternate contact
/// (`account:GetAlternateContact`, `POST /getAlternateContact`, omitting `AccountId`).
/// Raw `PhoneNumber` and `Name` values are intentionally never retained so personal phone
/// numbers cannot leak into logs, errors, observations, or receipts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SecurityAlternateContact {
    /// `AlternateContactType` returned by AWS (expected `"SECURITY"`).
    pub(crate) contact_type: Option<String>,
    /// `EmailAddress` returned by AWS (trimmed; `None` if absent/blank).
    pub(crate) email_address: Option<String>,
    /// `Title` returned by AWS (trimmed; `None` if absent/blank).
    pub(crate) title: Option<String>,
    /// True iff `Name` was present and non-empty after trimming.
    pub(crate) name_present: bool,
    /// True iff `PhoneNumber` was present and non-empty after trimming (value never retained).
    pub(crate) phone_number_present: bool,
}

/// S3 bucket versioning settings (`s3:GetBucketVersioning`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct S3BucketVersioning {
    /// `Enabled`, `Suspended`, or `None` (never enabled).
    pub(crate) status: Option<String>,
    /// `Enabled`, `Disabled`, or `None`.
    pub(crate) mfa_delete: Option<String>,
}

/// Result of reading one S3 bucket's versioning configuration (`s3:GetBucketVersioning`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum S3BucketVersioningRead {
    Configured(S3BucketVersioning),
    BucketNotFound,
}

/// Result of reading one S3 bucket's Block Public Access settings (`s3:GetBucketPublicAccessBlock`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum S3BucketPublicAccessBlockRead {
    Configured(PublicAccessBlock),
    NotConfigured,
    BucketNotFound,
}

/// Result of reading one S3 bucket's policy status (`s3:GetBucketPolicyStatus`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum S3BucketPolicyStatusRead {
    Status { is_public: bool },
    NoPolicy,
    BucketNotFound,
}

/// One grant in an S3 bucket ACL (`s3:GetBucketAcl`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct S3BucketAclGrant {
    /// Predefined group URI (`Grantee.URI`), when the grantee is a group.
    pub(crate) grantee_uri: Option<String>,
    /// Granted permission (`READ`, `WRITE`, `READ_ACP`, `WRITE_ACP`, `FULL_CONTROL`).
    pub(crate) permission: Option<String>,
}

/// Result of reading one S3 bucket's ACL (`s3:GetBucketAcl`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum S3BucketAclRead {
    Grants(Vec<S3BucketAclGrant>),
    BucketNotFound,
}

/// An EC2 Auto Scaling launch configuration (`autoscaling:DescribeLaunchConfigurations`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LaunchConfiguration {
    pub(crate) name: String,
    /// `AssociatePublicIpAddress`; `None` when omitted (subnet default applies).
    pub(crate) associate_public_ip_address: Option<bool>,
    pub(crate) security_groups: Vec<String>,
}

/// Summary of an Amazon Bedrock AgentCore runtime (`bedrock-agentcore:ListAgentRuntimes`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentRuntimeSummary {
    pub(crate) id: String,
    pub(crate) name: String,
}

/// Details of an Amazon Bedrock AgentCore runtime (`bedrock-agentcore:GetAgentRuntime`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentRuntimeDetails {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) version: String,
    /// `networkConfiguration.networkMode` (`PUBLIC` or `VPC`).
    pub(crate) network_mode: Option<String>,
    /// True when `capacityProviderConfiguration` is present (out of scope per BedrockAgentCore.1).
    pub(crate) has_capacity_provider: bool,
}

/// Summary of an Amazon Bedrock AgentCore gateway (`bedrock-agentcore:ListGateways`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentGatewaySummary {
    pub(crate) id: String,
    pub(crate) name: String,
}

/// Details of an Amazon Bedrock AgentCore gateway (`bedrock-agentcore:GetGateway`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentGatewayDetails {
    pub(crate) id: String,
    pub(crate) name: String,
    /// `authorizerType`: `CUSTOM_JWT`, `AWS_IAM`, `NONE`, `AUTHENTICATE_ONLY`, or unknown.
    pub(crate) authorizer_type: String,
    pub(crate) protocol_type: String,
    pub(crate) gateway_url: Option<String>,
}

/// Summary of a custom Amazon Bedrock AgentCore browser
/// (`bedrock-agentcore:ListBrowsers`, `type=CUSTOM`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentBrowserSummary {
    pub(crate) id: String,
    pub(crate) name: Option<String>,
}

/// Details of a custom Amazon Bedrock AgentCore browser (`bedrock-agentcore:GetBrowser`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentBrowserDetails {
    pub(crate) id: String,
    pub(crate) name: String,
    /// `networkConfiguration.networkMode` (`PUBLIC` or `VPC`).
    pub(crate) network_mode: Option<String>,
}

/// Summary of a custom Amazon Bedrock AgentCore code interpreter
/// (`bedrock-agentcore:ListCodeInterpreters`, `type=CUSTOM`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentCodeInterpreterSummary {
    pub(crate) id: String,
    pub(crate) name: Option<String>,
}

/// Details of a custom Amazon Bedrock AgentCore code interpreter
/// (`bedrock-agentcore:GetCodeInterpreter`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentCodeInterpreterDetails {
    pub(crate) id: String,
    pub(crate) name: String,
    /// `networkConfiguration.networkMode` (`PUBLIC`, `SANDBOX`, or `VPC`).
    pub(crate) network_mode: Option<String>,
}

/// Name and storage type of one CodeBuild project environment variable. The value is
/// intentionally never read or stored so secrets cannot leak into observations or receipts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodeBuildEnvVar {
    pub(crate) name: String,
    /// `PLAINTEXT`, `PARAMETER_STORE`, `SECRETS_MANAGER`, or `None` (AWS defaults to `PLAINTEXT`).
    pub(crate) var_type: Option<String>,
}

/// One CodeBuild project returned by `codebuild:BatchGetProjects`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodeBuildProject {
    pub(crate) name: String,
    /// `None` when `environment` was omitted by CodeBuild.
    pub(crate) environment_variables: Option<Vec<CodeBuildEnvVar>>,
}

/// One response of `codebuild:BatchGetProjects`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodeBuildBatch {
    pub(crate) projects: Vec<CodeBuildProject>,
    pub(crate) projects_not_found: Vec<String>,
}

/// An AWS DMS replication instance (`dms:DescribeReplicationInstances`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DmsReplicationInstance {
    pub(crate) id: String,
    pub(crate) class: Option<String>,
    pub(crate) status: Option<String>,
    /// `PubliclyAccessible`; `None` when omitted by DMS (fails closed as insufficient evidence).
    pub(crate) publicly_accessible: Option<bool>,
    pub(crate) vpc_id: Option<String>,
    pub(crate) security_groups: Vec<String>,
}

/// Summary of an Amazon EMR cluster (`elasticmapreduce:ListClusters`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmrClusterSummary {
    pub(crate) id: String,
    pub(crate) name: Option<String>,
}

/// How an Amazon EMR cluster organizes its instances (`DescribeCluster.InstanceCollectionType`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum EmrInstanceCollection {
    InstanceGroup,
    InstanceFleet,
}

/// Details of an Amazon EMR cluster (`elasticmapreduce:DescribeCluster`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmrClusterDetails {
    /// `INSTANCE_GROUP`, `INSTANCE_FLEET`, or another/missing value.
    pub(crate) instance_collection_type: Option<String>,
}

/// One primary (master) instance of an Amazon EMR cluster (`elasticmapreduce:ListInstances`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmrInstance {
    /// EC2 instance ID when present, otherwise EMR instance ID.
    pub(crate) id: String,
    pub(crate) public_ip_address: Option<String>,
    pub(crate) state: Option<String>,
}

/// One permitted public security group port range in Amazon EMR Block Public Access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EmrPortRange {
    pub(crate) min_range: Option<i32>,
    pub(crate) max_range: Option<i32>,
}

/// Amazon EMR Block Public Access configuration in one Region
/// (`elasticmapreduce:GetBlockPublicAccessConfiguration`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EmrBlockPublicAccess {
    /// False when `BlockPublicAccessConfiguration` was absent in the response.
    pub(crate) has_configuration: bool,
    pub(crate) block_public_security_group_rules: Option<bool>,
    pub(crate) permitted_ranges: Vec<EmrPortRange>,
}

/// An Amazon MSK cluster (`kafka:ListClustersV2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MskCluster {
    pub(crate) name: String,
    /// `PROVISIONED` or `SERVERLESS` (or unknown/missing).
    pub(crate) cluster_type: Option<String>,
    /// `Provisioned.BrokerNodeGroupInfo.ConnectivityInfo.PublicAccess.Type`:
    /// `DISABLED`, `SERVICE_PROVIDED_EIPS`, or unknown/missing.
    pub(crate) public_access_type: Option<String>,
    pub(crate) security_groups: Vec<String>,
}

/// Details of an Amazon SageMaker notebook instance (`sagemaker:DescribeNotebookInstance`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SageMakerNotebookDetails {
    pub(crate) name: String,
    /// `DirectInternetAccess`: `Enabled`, `Disabled`, or unknown/missing.
    pub(crate) direct_internet_access: Option<String>,
}

/// Result of reading one S3 bucket's policy document (`s3:GetBucketPolicy`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum S3BucketPolicyRead {
    Policy(String),
    NoPolicy,
    BucketNotFound,
}

/// One metric transformation declared by a CloudWatch Logs metric filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MetricTransformation {
    pub(crate) metric_name: String,
    pub(crate) metric_namespace: String,
    /// Sorted, deduplicated CloudWatch dimension names declared by the transformation.
    pub(crate) dimension_names: Vec<String>,
}

/// One CloudWatch Logs metric filter (`logs:DescribeMetricFilters`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LogMetricFilter {
    pub(crate) filter_name: String,
    pub(crate) log_group_name: String,
    pub(crate) filter_pattern: Option<String>,
    pub(crate) metric_transformations: Vec<MetricTransformation>,
}

/// One CloudWatch Logs subscription filter (`logs:DescribeSubscriptionFilters`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LogSubscriptionFilter {
    pub(crate) filter_name: String,
    pub(crate) log_group_name: String,
    pub(crate) destination_arn: String,
}

/// One metric referenced by a CloudWatch metric alarm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AlarmMetricRef {
    pub(crate) metric_name: String,
    pub(crate) namespace: String,
    /// Sorted, deduplicated CloudWatch dimension names monitored by the alarm metric.
    pub(crate) dimension_names: Vec<String>,
}

/// One CloudWatch metric alarm (`cloudwatch:DescribeAlarms`, `AlarmTypes=MetricAlarm`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CloudWatchMetricAlarm {
    pub(crate) alarm_name: String,
    pub(crate) actions_enabled: Option<bool>,
    pub(crate) alarm_actions: Vec<String>,
    pub(crate) metrics: Vec<AlarmMetricRef>,
}

/// One CloudWatch composite alarm (`cloudwatch:DescribeAlarms`, `AlarmTypes=CompositeAlarm`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CloudWatchCompositeAlarm {
    pub(crate) alarm_name: String,
    pub(crate) actions_enabled: Option<bool>,
    pub(crate) alarm_actions: Vec<String>,
    pub(crate) alarm_rule: Option<String>,
}

/// Additional configuration entry on a GuardDuty detector feature (`GetDetector`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuardDutyAdditionalConfig {
    pub(crate) name: String,
    pub(crate) status: Option<String>,
}

/// One feature entry on a GuardDuty detector (`GetDetector.features[]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuardDutyDetectorFeature {
    pub(crate) name: String,
    pub(crate) status: Option<String>,
    pub(crate) additional_configuration: Vec<GuardDutyAdditionalConfig>,
}

/// Detailed GuardDuty detector state and feature configuration (`guardduty:GetDetector`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuardDutyDetector {
    pub(crate) id: String,
    /// `ENABLED`, `DISABLED`, or undocumented.
    pub(crate) status: Option<String>,
    pub(crate) features: Vec<GuardDutyDetectorFeature>,
}

/// One runtime coverage resource from `guardduty:ListCoverage`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GuardDutyCoverageResource {
    /// EC2 instance ID, EKS cluster name, ECS cluster name, or short resource ID (never account-bearing ARN).
    pub(crate) resource_id: String,
    /// `EC2`, `EKS`, `ECS`, or undocumented.
    pub(crate) resource_type: Option<String>,
    /// True when `resourceDetails.ecsClusterDetails.fargateDetails` is present (Fargate-backed ECS cluster).
    pub(crate) ecs_is_fargate: bool,
    /// `HEALTHY`, `UNHEALTHY`, or undocumented.
    pub(crate) coverage_status: Option<String>,
    pub(crate) agent_version: Option<String>,
    pub(crate) issue: Option<String>,
    pub(crate) updated_at: Option<DateTime<Utc>>,
}

/// One GuardDuty threat finding from `guardduty:GetFindings`.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct GuardDutyFinding {
    pub(crate) id: String,
    pub(crate) finding_type: Option<String>,
    pub(crate) title: Option<String>,
    /// Numeric GuardDuty severity (`9.0..=10.0` Critical, `7.0..9.0` High, `4.0..7.0` Medium, `1.0..4.0` Low).
    pub(crate) severity: Option<f64>,
    pub(crate) archived: Option<bool>,
    pub(crate) resource_id: Option<String>,
    pub(crate) created_at: Option<DateTime<Utc>>,
    pub(crate) updated_at: Option<DateTime<Utc>>,
    /// True if raw `createdAt` string was present but failed RFC-3339 parsing.
    pub(crate) created_at_unparseable: bool,
}

/// One AWS Security Hub threat finding from `securityhub:GetFindings`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SecurityHubThreatFinding {
    /// A short ID can repeat across products. Match on the full source identity.
    pub(crate) source_digest: String,
    /// Short finding ID (never leaking credentials).
    pub(crate) id: String,
    pub(crate) product_name: Option<String>,
    pub(crate) title: Option<String>,
    pub(crate) finding_type: Option<String>,
    /// `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`.
    pub(crate) severity_label: Option<String>,
    /// `ACTIVE` or `ARCHIVED`.
    pub(crate) record_state: Option<String>,
    /// `NEW`, `NOTIFIED`, `RESOLVED`, `SUPPRESSED`.
    pub(crate) workflow_status: Option<String>,
    /// True when `Compliance` carries a `security_control_id`, `status`, or `associated_standards`
    /// (CSPM posture check -> excluded from threat triage).
    pub(crate) has_compliance_control: bool,
    pub(crate) resource_id: Option<String>,
    pub(crate) created_at: Option<DateTime<Utc>>,
    pub(crate) updated_at: Option<DateTime<Utc>>,
    pub(crate) created_at_unparseable: bool,
}

/// Account relationship established by AWS Organizations DescribeOrganization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OrganizationStatus {
    Standalone,
    Management,
    Member,
}

/// What AWS Organizations DescribeOrganization answered for one account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccountOrganization {
    pub(crate) status: OrganizationStatus,
    /// The organization's own ID and its management account; none for a standalone account, or when
    /// AWS left either out.
    pub(crate) organization: Option<Organization>,
}

/// One AWS organization, as every account in it reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Organization {
    pub(crate) id: String,
    pub(crate) management_account: String,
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
    /// The account that owns the instance (`InstanceMetadata.OwnerAccountId`): the management
    /// account for the organization's instance. None when AWS omitted it.
    pub(crate) owner_account_id: Option<String>,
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
    /// The resources of the account that members left out of the tests.
    fn left_out(&self) -> &LeftOut {
        &left_out::NOTHING
    }
    /// Where the run keeps Inspector's findings for the vulnerability register.
    fn inspector_feed(&self) -> &InspectorFeed {
        &inspector_feed::OFF
    }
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
    /// The current version of a prefix list, `None` for a list without versions.
    fn prefix_list_version(
        &self,
        region: &str,
        list: &str,
    ) -> impl Future<Output = Result<Option<i64>, CallError>> + Send;
    /// The CIDR blocks of a prefix list, the account's own, one shared with it or one of AWS's,
    /// at one version or, without one, at the current one.
    fn prefix_list_entries(
        &self,
        region: &str,
        list: &str,
        version: Option<i64>,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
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
    /// Encryption at rest and VPC placement details of one domain (OpenSearch `DescribeDomain`).
    fn domain_details(
        &self,
        region: &str,
        domain: &str,
    ) -> impl Future<Output = Result<DomainDetails, CallError>> + Send;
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
    /// The connected account's `SECURITY` alternate contact (`account:GetAlternateContact`).
    /// `Ok(None)` when AWS returns HTTP 404 `ResourceNotFoundException`.
    fn security_alternate_contact(
        &self,
    ) -> impl Future<Output = Result<Option<SecurityAlternateContact>, CallError>> + Send;
    /// S3 bucket versioning state (`s3:GetBucketVersioning`).
    fn s3_bucket_versioning(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> impl Future<Output = Result<S3BucketVersioningRead, CallError>> + Send;
    /// S3 bucket Block Public Access configuration (`s3:GetBucketPublicAccessBlock`).
    fn s3_bucket_public_access_block(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> impl Future<Output = Result<S3BucketPublicAccessBlockRead, CallError>> + Send;
    /// S3 bucket policy status (`s3:GetBucketPolicyStatus`).
    fn s3_bucket_policy_status(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> impl Future<Output = Result<S3BucketPolicyStatusRead, CallError>> + Send;
    /// S3 bucket access policy JSON (`s3:GetBucketPolicy`).
    fn s3_bucket_policy(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> impl Future<Output = Result<S3BucketPolicyRead, CallError>> + Send;
    /// One page of CloudWatch Logs metric filters for a log group (`logs:DescribeMetricFilters`).
    fn log_metric_filters(
        &self,
        region: &str,
        log_group: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<LogMetricFilter>, CallError>> + Send;
    /// One page of CloudWatch Logs subscription filters for a log group (`logs:DescribeSubscriptionFilters`).
    fn log_subscription_filters(
        &self,
        region: &str,
        log_group: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<LogSubscriptionFilter>, CallError>> + Send;
    /// One page of CloudWatch metric alarms (`cloudwatch:DescribeAlarms`, `AlarmTypes=MetricAlarm`).
    fn cloudwatch_metric_alarms(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<CloudWatchMetricAlarm>, CallError>> + Send;
    /// One page of CloudWatch composite alarms (`cloudwatch:DescribeAlarms`,
    /// `AlarmTypes=CompositeAlarm`).
    fn cloudwatch_composite_alarms(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<CloudWatchCompositeAlarm>, CallError>> + Send;
    /// Full GuardDuty detector details including `features[]` (`guardduty:GetDetector`).
    fn guardduty_detector(
        &self,
        region: &str,
        detector: &str,
    ) -> impl Future<Output = Result<GuardDutyDetector, CallError>> + Send;
    /// One page of GuardDuty Runtime Monitoring coverage resources (`guardduty:ListCoverage`).
    fn guardduty_coverage(
        &self,
        region: &str,
        detector: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<GuardDutyCoverageResource>, CallError>> + Send;
    /// One page of unarchived GuardDuty finding IDs (`guardduty:ListFindings`).
    fn guardduty_finding_ids(
        &self,
        region: &str,
        detector: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// Batch read of up to 50 GuardDuty findings by ID (`guardduty:GetFindings`).
    fn guardduty_findings(
        &self,
        region: &str,
        detector: &str,
        finding_ids: &[String],
    ) -> impl Future<Output = Result<Vec<GuardDutyFinding>, CallError>> + Send;
    /// One page of active Security Hub `NEW` threat findings (`securityhub:GetFindings`).
    fn security_hub_threat_findings(
        &self,
        region: &str,
        products: &[String],
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<SecurityHubThreatFinding>, CallError>> + Send;
    /// One page of the names of the products that can send findings to Security Hub in a Region
    /// (`securityhub:DescribeProducts`).
    fn security_hub_product_names(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// Whether Security Hub holds any finding of `product`, whatever its state
    /// (`securityhub:GetFindings`). A custom product is in no product list.
    fn security_hub_has_findings_of(
        &self,
        region: &str,
        product: &str,
    ) -> impl Future<Output = Result<bool, CallError>> + Send;
    fn organization_status(
        &self,
    ) -> impl Future<Output = Result<AccountOrganization, CallError>> + Send;
    /// Whether IAM lists any role under the Identity Center reserved path.
    fn has_identity_center_roles(&self) -> impl Future<Output = Result<bool, CallError>> + Send;
    /// One page of AWS IAM Identity Center instances in a Region (`sso:ListInstances`).
    fn sso_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<IdentityCenterInstance>, CallError>> + Send;
    /// Every AWS IAM Identity Center instance the account owns or is shared, in any Region
    /// (`sso:ListInstances` with `RegionScope: "ALL_REGIONS"`), asked in `region`.
    fn sso_instances_all_regions(
        &self,
        region: &str,
    ) -> impl Future<Output = Result<Vec<IdentityCenterInstance>, CallError>> + Send;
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
    /// One page of ELBv2 load balancers in a Region (`elasticloadbalancing:DescribeLoadBalancers`,
    /// API version `2015-12-01`).
    fn elb_v2_load_balancers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<ElbV2LoadBalancer>, CallError>> + Send;
    /// One page of ELBv2 target groups attached to a load balancer
    /// (`elasticloadbalancing:DescribeTargetGroups`, API version `2015-12-01`).
    fn elb_v2_target_groups(
        &self,
        region: &str,
        load_balancer_arn: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<ElbV2TargetGroup>, CallError>> + Send;
    /// Registered targets of one ELBv2 target group (`elasticloadbalancing:DescribeTargetHealth`,
    /// API version `2015-12-01`).
    fn elb_v2_target_health(
        &self,
        region: &str,
        target_group_arn: &str,
    ) -> impl Future<Output = Result<Vec<ElbTarget>, CallError>> + Send;
    /// One page of Classic Load Balancers in a Region
    /// (`elasticloadbalancing:DescribeLoadBalancers`, API version `2012-06-01`).
    fn classic_load_balancers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<ClassicLoadBalancer>, CallError>> + Send;
    /// S3 bucket ACL grants (`s3:GetBucketAcl`).
    fn s3_bucket_acl(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> impl Future<Output = Result<S3BucketAclRead, CallError>> + Send;
    /// One page of EC2 Auto Scaling launch configurations
    /// (`autoscaling:DescribeLaunchConfigurations`).
    fn launch_configurations(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<LaunchConfiguration>, CallError>> + Send;
    /// One page of Bedrock AgentCore runtimes (`bedrock-agentcore:ListAgentRuntimes`).
    fn agent_runtimes(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<RegionalService<Page<AgentRuntimeSummary>>, CallError>> + Send;
    /// Details of one Bedrock AgentCore runtime (`bedrock-agentcore:GetAgentRuntime`).
    fn agent_runtime(
        &self,
        region: &str,
        runtime_id: &str,
    ) -> impl Future<Output = Result<AgentRuntimeDetails, CallError>> + Send;
    /// One page of Bedrock AgentCore gateways (`bedrock-agentcore:ListGateways`).
    fn agent_gateways(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<RegionalService<Page<AgentGatewaySummary>>, CallError>> + Send;
    /// Details of one Bedrock AgentCore gateway (`bedrock-agentcore:GetGateway`).
    fn agent_gateway(
        &self,
        region: &str,
        gateway_id: &str,
    ) -> impl Future<Output = Result<AgentGatewayDetails, CallError>> + Send;
    /// One page of custom Bedrock AgentCore browsers
    /// (`bedrock-agentcore:ListBrowsers`, `type=CUSTOM`).
    fn agent_browsers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<RegionalService<Page<AgentBrowserSummary>>, CallError>> + Send;
    /// Details of one custom Bedrock AgentCore browser (`bedrock-agentcore:GetBrowser`).
    fn agent_browser(
        &self,
        region: &str,
        browser_id: &str,
    ) -> impl Future<Output = Result<AgentBrowserDetails, CallError>> + Send;
    /// One page of custom Bedrock AgentCore code interpreters
    /// (`bedrock-agentcore:ListCodeInterpreters`, `type=CUSTOM`).
    fn agent_code_interpreters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<RegionalService<Page<AgentCodeInterpreterSummary>>, CallError>> + Send;
    /// Details of one custom Bedrock AgentCore code interpreter
    /// (`bedrock-agentcore:GetCodeInterpreter`).
    fn agent_code_interpreter(
        &self,
        region: &str,
        code_interpreter_id: &str,
    ) -> impl Future<Output = Result<AgentCodeInterpreterDetails, CallError>> + Send;
    /// One page of CodeBuild project names (`codebuild:ListProjects`).
    fn codebuild_project_names(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// Batch read of up to 100 CodeBuild projects (`codebuild:BatchGetProjects`).
    fn codebuild_projects(
        &self,
        region: &str,
        names: &[String],
    ) -> impl Future<Output = Result<CodeBuildBatch, CallError>> + Send;
    /// What KMS says about one listed key (`kms:DescribeKey`).
    fn kms_key(
        &self,
        region: &str,
        key: &str,
    ) -> impl Future<Output = Result<KmsKey, CallError>> + Send;
    /// Whether KMS replaces the material of a key automatically (`kms:GetKeyRotationStatus`).
    fn kms_key_rotation(
        &self,
        region: &str,
        key: &str,
    ) -> impl Future<Output = Result<bool, CallError>> + Send;
    /// One page of the VPCs of a Region (`ec2:DescribeVpcs`).
    fn vpcs(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<Vpc>, CallError>> + Send;
    /// One page of the flow logs of a Region (`ec2:DescribeFlowLogs`).
    fn flow_logs(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<FlowLog>, CallError>> + Send;
    /// One page of the IDs of the network interfaces in a VPC (`ec2:DescribeNetworkInterfaces`).
    fn vpc_interfaces(
        &self,
        region: &str,
        vpc: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// One page of the ACM certificates of a Region, of every key type (`acm:ListCertificates`).
    fn certificates(
        &self,
        region: &str,
        roots: CertificateRoots,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<Certificate>, CallError>> + Send;
    /// One page of the account's CloudFront distributions (`cloudfront:ListDistributions`).
    fn distributions(
        &self,
        token: Option<String>,
    ) -> impl Future<Output = Result<RegionalService<Page<Distribution>>, CallError>> + Send;
    /// One page of DMS replication instances (`dms:DescribeReplicationInstances`).
    fn dms_replication_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<DmsReplicationInstance>, CallError>> + Send;
    /// One page of RUNNING and WAITING EMR clusters (`elasticmapreduce:ListClusters`).
    fn emr_clusters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<EmrClusterSummary>, CallError>> + Send;
    /// Details of one EMR cluster (`elasticmapreduce:DescribeCluster`).
    fn emr_cluster(
        &self,
        region: &str,
        cluster_id: &str,
    ) -> impl Future<Output = Result<EmrClusterDetails, CallError>> + Send;
    /// One page of primary (master) nodes of one EMR cluster (`elasticmapreduce:ListInstances`).
    fn emr_primary_instances(
        &self,
        region: &str,
        cluster_id: &str,
        collection: EmrInstanceCollection,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<EmrInstance>, CallError>> + Send;
    /// EMR Block Public Access configuration in one Region
    /// (`elasticmapreduce:GetBlockPublicAccessConfiguration`).
    fn emr_block_public_access(
        &self,
        region: &str,
    ) -> impl Future<Output = Result<EmrBlockPublicAccess, CallError>> + Send;
    /// One page of Amazon MSK clusters (`kafka:ListClustersV2`).
    fn msk_clusters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<MskCluster>, CallError>> + Send;
    /// One page of Amazon SageMaker notebook instance names (`sagemaker:ListNotebookInstances`).
    fn sagemaker_notebook_names(
        &self,
        region: &str,
        token: Option<String>,
    ) -> impl Future<Output = Result<Page<String>, CallError>> + Send;
    /// Details of one Amazon SageMaker notebook instance (`sagemaker:DescribeNotebookInstance`).
    fn sagemaker_notebook(
        &self,
        region: &str,
        name: &str,
    ) -> impl Future<Output = Result<SageMakerNotebookDetails, CallError>> + Send;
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
