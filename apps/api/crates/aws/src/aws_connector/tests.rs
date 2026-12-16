//! Contract tests of the AWS tests on hand-written provider responses: pass, fail and
//! insufficient evidence for every test, plus paging and permission-denied cases.

use open_compliance_core::canonical_json::hex_lower;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::{DateTime, TimeZone, Utc};
use tokio::time::Instant;

use super::{
    PasswordStandard, collect,
    essential_eight_settings::EssentialEightSettings,
    identity_center_settings::IdentityCenterSettings,
    rules::{self},
    source::{
        AccountSummary, AgentBrowserDetails, AgentBrowserSummary, AgentCodeInterpreterDetails,
        AgentCodeInterpreterSummary, AgentGatewayDetails, AgentGatewaySummary, AgentRuntimeDetails,
        AgentRuntimeSummary, AlarmMetricRef, Analyzer, AnalyzerKind, AnalyzerStatus, AtRest,
        Authorization, BackupJob, BackupPlan, BackupSelection, BackupVaultDetails,
        BlockPublicAccess, CallError, ClassicLoadBalancer, CloudWatchCompositeAlarm,
        CloudWatchMetricAlarm, CodeBuildBatch, CodeBuildEnvVar, CodeBuildProject, ConfigRecorder,
        ConfigState, ConsolePasswords, CredentialReport, CredentialRow, DaxCluster, DbInstance,
        DbResource, DmsReplicationInstance, Domain, DomainDetails, Ec2Instance, ElbTarget,
        ElbV2LoadBalancer, ElbV2TargetGroup, EmrBlockPublicAccess, EmrClusterDetails,
        EmrClusterSummary, EmrInstance, EmrInstanceCollection, EmrPortRange, FileSystem,
        FunctionUrl, GuardDutyAdditionalConfig, GuardDutyCoverageResource, GuardDutyDetector,
        GuardDutyDetectorFeature, GuardDutyFinding, IdentityCenterAssignment,
        IdentityCenterCustomerManagedPolicyRef, IdentityCenterGroup, IdentityCenterGroupMembership,
        IdentityCenterInstance, IdentityCenterInstanceDetails, IdentityCenterInstanceRegion,
        IdentityCenterInstanceStatus, IdentityCenterManagedPolicy, IdentityCenterPermissionSet,
        IdentityCenterPrincipalType, IdentityCenterUser, IdentityCenterUserStatus, InlinePolicy,
        InspectorAccountStatus, InspectorConfiguration, InspectorCoveredResource, InspectorFinding,
        LaunchConfiguration, LogEventsPage, LogGroup, LogMetricFilter, LogSubscriptionFilter,
        ManagedInstance, ManagedPolicy, ManagementEvents, MetricTransformation, MskCluster,
        NetworkInterface, Page, PasswordPolicy, PolicyRead, PolicyResource, Principal,
        ProtectedResource, PublicAccessBlock, RecorderLastStatus, RecoveryPoint, RedshiftCluster,
        RegionalService, ReplicationGroup, RestoreJob, S3Bucket, S3BucketAclGrant, S3BucketAclRead,
        S3BucketPolicyRead, S3BucketPolicyStatusRead, S3BucketPublicAccessBlockRead,
        S3BucketVersioning, S3BucketVersioningRead, S3ObjectLock, S3ObjectLockRead,
        SageMakerNotebookDetails, SecurityAlternateContact, SecurityGroupRule,
        SecurityHubControlStatus, SecurityHubRuntimeFinding, SecurityHubThreatFinding, Snapshots,
        Source, SsmAssociation, SsmComplianceItem, StandardStatus, Trail, TrailStatus,
        UserCredentials, Volume, Workgroup,
    },
};

mod account_security_contact;
mod cloudtrail_log_protection;
mod cloudwatch_log_group_protection;
mod cloudwatch_server_logs;
mod critical;
mod essential_eight;
mod essential_eight_backup_r2;
mod fixtures;
mod guardduty_runtime;
mod identity_center;
mod inspector_hybrid;
mod resources;
mod security_findings_triage;
mod storage;
use crate::{
    connector_contract::{
        CoverageReason, CoverageState, Outcome, RuleIdentity, schedule::LEASE_SECONDS,
    },
    hr_roster,
};

const ACCOUNT: &str = "111122223333";
const EU: &str = "eu-west-1";
const US: &str = "us-east-1";
const MULTI: &str = "arn:aws:cloudtrail:us-east-1:111122223333:trail/organization-audit";
const REGIONAL: &str = "arn:aws:cloudtrail:eu-west-1:111122223333:trail/eu-only";

type Answer<T> = Result<T, CallError>;
type DbPage = Answer<Page<DbResource>>;
type InventoryEntry = BTreeMap<String, String>;
type InventoryKey = (String, String, String, Option<String>);
type InventoryAnswers = HashMap<InventoryKey, Answer<Page<InventoryEntry>>>;
type SsoManagedPolicyAnswers =
    HashMap<(String, String, String, Option<String>), Answer<Page<IdentityCenterManagedPolicy>>>;
type SsoCustomerManagedRefAnswers = HashMap<
    (String, String, String, Option<String>),
    Answer<Page<IdentityCenterCustomerManagedPolicyRef>>,
>;
type SsoProvisionedAccountAnswers =
    HashMap<(String, String, String, Option<String>), Answer<Page<String>>>;
type SsoAccountAssignmentAnswers = HashMap<
    (String, String, String, String, Option<String>),
    Answer<Page<IdentityCenterAssignment>>,
>;
type IdentityStoreMembershipAnswers =
    HashMap<(String, String, String, Option<String>), Answer<Page<IdentityCenterGroupMembership>>>;
type EmrPrimaryInstanceAnswers =
    HashMap<(String, String, EmrInstanceCollection, Option<String>), Answer<Page<EmrInstance>>>;
type RegionalPageAnswers<T> = HashMap<(String, Option<String>), Answer<RegionalService<Page<T>>>>;

#[derive(Clone)]
struct Fake {
    public_access: Answer<Option<PublicAccessBlock>>,
    trails: HashMap<String, Answer<Vec<Trail>>>,
    status: HashMap<String, Answer<TrailStatus>>,
    events: HashMap<String, Answer<ManagementEvents>>,
    /// What GenerateCredentialReport answers: true once the report is complete.
    requested: Answer<bool>,
    report: Answer<CredentialReport>,
    /// How many checks of the report answer that IAM is still generating it.
    report_ready_after: usize,
    report_checks: Arc<Mutex<usize>>,
    /// The time the run waited between checks, on a clock only the waits move.
    waited: Arc<Mutex<Duration>>,
    started: Instant,
    summary: Answer<AccountSummary>,
    policy: Answer<Option<PasswordPolicy>>,
    detectors: HashMap<(String, Option<String>), Answer<Page<String>>>,
    ebs: HashMap<String, Answer<bool>>,
    analyzers: HashMap<(String, Option<String>), Answer<Page<Analyzer>>>,
    config: HashMap<String, Answer<ConfigState>>,
    hub: HashMap<String, Answer<bool>>,
    standards: HashMap<(String, Option<String>), Answer<Page<StandardStatus>>>,
    authorization: HashMap<Option<String>, Answer<Page<Authorization>>>,
    group_rules: HashMap<(String, Option<String>), Answer<Page<SecurityGroupRule>>>,
    /// The network interfaces of a security group, by Region and group.
    interfaces: HashMap<(String, String), Answer<Page<NetworkInterface>>>,
    volumes: HashMap<(String, Option<String>), Answer<Page<Volume>>>,
    snapshots: HashMap<(String, Option<String>), Answer<Page<String>>>,
    snapshot_state: HashMap<String, Answer<BlockPublicAccess>>,
    images: HashMap<(String, Option<String>), Answer<Page<String>>>,
    image_state: HashMap<String, Answer<BlockPublicAccess>>,
    db_instances: HashMap<(String, Option<String>), Answer<Page<DbInstance>>>,
    /// DB clusters by Region, engine filter and page.
    db_clusters: HashMap<(String, Option<&'static str>, Option<String>), DbPage>,
    db_snapshots: HashMap<(String, Snapshots, Option<String>), DbPage>,
    db_cluster_snapshots: HashMap<(String, Snapshots, Option<String>), DbPage>,
    /// The restore attribute values of a manual snapshot, by Region and snapshot.
    db_snapshot_restore: HashMap<(String, String), Answer<Option<Vec<String>>>>,
    db_cluster_snapshot_restore: HashMap<(String, String), Answer<Option<Vec<String>>>>,
    /// Every RDS read the run made, as the call and its arguments, in order.
    rds_reads: Arc<Mutex<Vec<String>>>,
    /// The Region where DescribeDBClusters never answers.
    clusters_never_answer: Option<String>,
    /// The resources of each kind a resource policy test lists, by Region and page token.
    resources: HashMap<(PolicyResource, String, Option<String>), Answer<Page<String>>>,
    /// Every call that listed resources, as its kind and Region, in order.
    resource_listings: Arc<Mutex<Vec<(PolicyResource, String)>>>,
    /// What reading a listed resource's policy gives, by kind, Region and resource.
    policies: HashMap<(PolicyResource, String, String), PolicyRead>,
    /// The URLs of a Lambda function, by Region, function and page token.
    function_urls: HashMap<(String, String, Option<String>), Answer<Page<FunctionUrl>>>,
    /// The Systems Manager documents the account owns, by Region and page token.
    documents: HashMap<(String, Option<String>), Answer<Page<String>>>,
    /// The accounts a document is shared with, by Region, document and page token.
    document_shares: HashMap<(String, String, Option<String>), Answer<Page<String>>>,
    /// The block public sharing setting of each Region.
    document_sharing: HashMap<String, Answer<Option<String>>>,
    /// EFS file systems by Region and page token.
    file_systems: HashMap<(String, Option<String>), Answer<Page<FileSystem>>>,
    /// ElastiCache replication groups by Region and page token.
    replication_groups: HashMap<(String, Option<String>), Answer<Page<ReplicationGroup>>>,
    /// OpenSearch domains by Region.
    domains: HashMap<String, Answer<Vec<Domain>>>,
    /// The encryption at rest flag of each domain, by Region and domain name.
    domain_encryption: HashMap<(String, String), Answer<Option<bool>>>,
    /// Provisioned Redshift clusters by Region and page token.
    redshift_clusters: HashMap<(String, Option<String>), Answer<Page<RedshiftCluster>>>,
    /// DAX clusters by Region and page token.
    dax_clusters: HashMap<(String, Option<String>), Answer<Page<DaxCluster>>>,
    /// Backup vault names by Region and page token.
    backup_vaults: HashMap<(String, Option<String>), Answer<Page<String>>>,
    /// Recovery points by Region, vault and page token.
    recovery_points: HashMap<(String, String, Option<String>), Answer<Page<RecoveryPoint>>>,
    /// Redshift Serverless workgroups by Region and page token.
    workgroups: HashMap<(String, Option<String>), Answer<Page<Workgroup>>>,
    /// Fixed UTC wall clock for deterministic Essential Eight SLA and lock-date assertions.
    now_utc: DateTime<Utc>,
    ec2_instances: HashMap<(String, Option<String>), Answer<Page<Ec2Instance>>>,
    inspector_account_status: HashMap<String, Answer<InspectorAccountStatus>>,
    inspector_findings: HashMap<(String, Option<String>), Answer<Page<InspectorFinding>>>,
    inspector_coverage: HashMap<(String, Option<String>), Answer<Page<InspectorCoveredResource>>>,
    inspector_configuration: HashMap<String, Answer<InspectorConfiguration>>,
    backup_vault_details: HashMap<(String, String), Answer<BackupVaultDetails>>,
    backup_vault_access_policy: HashMap<(String, String), Answer<Option<String>>>,
    backup_plan_ids: HashMap<(String, Option<String>), Answer<Page<String>>>,
    backup_plans: HashMap<(String, String), Answer<BackupPlan>>,
    backup_selection_ids: HashMap<(String, String, Option<String>), Answer<Page<String>>>,
    backup_selections: HashMap<(String, String, String), Answer<BackupSelection>>,
    protected_resources: HashMap<(String, Option<String>), Answer<Page<ProtectedResource>>>,
    backup_jobs: HashMap<(String, Option<String>), Answer<Page<BackupJob>>>,
    restore_jobs: HashMap<(String, Option<String>), Answer<Page<RestoreJob>>>,
    managed_instances: HashMap<(String, Option<String>), Answer<Page<ManagedInstance>>>,
    inventory_entries: InventoryAnswers,
    compliance_items: HashMap<(String, String, Option<String>), Answer<Page<SsmComplianceItem>>>,
    ssm_associations: HashMap<(String, Option<String>), Answer<Page<SsmAssociation>>>,
    describe_ssm_association: HashMap<(String, String), Answer<SsmAssociation>>,
    ssm_parameters: HashMap<(String, String), Answer<Option<String>>>,
    log_groups: HashMap<(String, Option<String>), Answer<Page<LogGroup>>>,
    has_log_events: HashMap<(String, String, Option<String>), Answer<LogEventsPage>>,
    log_event_windows: Arc<Mutex<Vec<(i64, i64)>>>,
    s3_buckets: HashMap<Option<String>, Answer<Page<S3Bucket>>>,
    s3_object_lock: HashMap<String, Answer<S3ObjectLockRead>>,
    security_hub_runtime_controls: HashMap<String, Answer<Vec<SecurityHubControlStatus>>>,
    security_hub_runtime_findings:
        HashMap<(String, Option<String>), Answer<Page<SecurityHubRuntimeFinding>>>,
    security_alternate_contact: Answer<Option<SecurityAlternateContact>>,
    s3_bucket_versioning: HashMap<String, Answer<S3BucketVersioningRead>>,
    s3_bucket_public_access_block: HashMap<String, Answer<S3BucketPublicAccessBlockRead>>,
    s3_bucket_policy_status: HashMap<String, Answer<S3BucketPolicyStatusRead>>,
    s3_bucket_policy: HashMap<String, Answer<S3BucketPolicyRead>>,
    log_metric_filters: HashMap<(String, String, Option<String>), Answer<Page<LogMetricFilter>>>,
    log_subscription_filters:
        HashMap<(String, String, Option<String>), Answer<Page<LogSubscriptionFilter>>>,
    cloudwatch_metric_alarms:
        HashMap<(String, Option<String>), Answer<Page<CloudWatchMetricAlarm>>>,
    cloudwatch_composite_alarms:
        HashMap<(String, Option<String>), Answer<Page<CloudWatchCompositeAlarm>>>,
    guardduty_detector: HashMap<(String, String), Answer<GuardDutyDetector>>,
    guardduty_coverage:
        HashMap<(String, String, Option<String>), Answer<Page<GuardDutyCoverageResource>>>,
    guardduty_finding_ids: HashMap<(String, String, Option<String>), Answer<Page<String>>>,
    guardduty_findings: HashMap<(String, String), Answer<Vec<GuardDutyFinding>>>,
    guardduty_get_findings_batches: Arc<Mutex<Vec<usize>>>,
    security_hub_threat_findings:
        HashMap<(String, Option<String>), Answer<Page<SecurityHubThreatFinding>>>,
    security_hub_threat_products_queried: Arc<Mutex<Vec<Vec<String>>>>,
    sso_instances: HashMap<(String, Option<String>), Answer<Page<IdentityCenterInstance>>>,
    sso_describe_instance: HashMap<(String, String), Answer<IdentityCenterInstanceDetails>>,
    sso_permission_sets: HashMap<(String, String, Option<String>), Answer<Page<String>>>,
    sso_permission_set: HashMap<(String, String, String), Answer<IdentityCenterPermissionSet>>,
    sso_managed_policies: SsoManagedPolicyAnswers,
    sso_inline_policy: HashMap<(String, String, String), Answer<Option<String>>>,
    sso_customer_managed_policy_refs: SsoCustomerManagedRefAnswers,
    sso_provisioned_accounts: SsoProvisionedAccountAnswers,
    sso_account_assignments: SsoAccountAssignmentAnswers,
    identity_store_users:
        HashMap<(String, String, Option<String>), Answer<Page<IdentityCenterUser>>>,
    identity_store_groups:
        HashMap<(String, String, Option<String>), Answer<Page<IdentityCenterGroup>>>,
    identity_store_group_memberships: IdentityStoreMembershipAnswers,
    elb_v2_load_balancers: HashMap<(String, Option<String>), Answer<Page<ElbV2LoadBalancer>>>,
    elb_v2_target_groups: HashMap<(String, String, Option<String>), Answer<Page<ElbV2TargetGroup>>>,
    elb_v2_target_health: HashMap<(String, String), Answer<Vec<ElbTarget>>>,
    classic_load_balancers: HashMap<(String, Option<String>), Answer<Page<ClassicLoadBalancer>>>,
    domain_details: HashMap<(String, String), Answer<DomainDetails>>,
    s3_bucket_acl: HashMap<String, Answer<S3BucketAclRead>>,
    launch_configurations: HashMap<(String, Option<String>), Answer<Page<LaunchConfiguration>>>,
    agent_runtimes: RegionalPageAnswers<AgentRuntimeSummary>,
    agent_runtime: HashMap<(String, String), Answer<AgentRuntimeDetails>>,
    agent_gateways: RegionalPageAnswers<AgentGatewaySummary>,
    agent_gateway: HashMap<(String, String), Answer<AgentGatewayDetails>>,
    agent_browsers: RegionalPageAnswers<AgentBrowserSummary>,
    agent_browser: HashMap<(String, String), Answer<AgentBrowserDetails>>,
    agent_code_interpreters: RegionalPageAnswers<AgentCodeInterpreterSummary>,
    agent_code_interpreter: HashMap<(String, String), Answer<AgentCodeInterpreterDetails>>,
    codebuild_project_names: HashMap<(String, Option<String>), Answer<Page<String>>>,
    codebuild_projects: HashMap<(String, Vec<String>), Answer<CodeBuildBatch>>,
    codebuild_batch_sizes: Arc<Mutex<Vec<usize>>>,
    dms_replication_instances:
        HashMap<(String, Option<String>), Answer<Page<DmsReplicationInstance>>>,
    emr_clusters: HashMap<(String, Option<String>), Answer<Page<EmrClusterSummary>>>,
    emr_cluster: HashMap<(String, String), Answer<EmrClusterDetails>>,
    emr_primary_instances: EmrPrimaryInstanceAnswers,
    emr_block_public_access: HashMap<String, Answer<EmrBlockPublicAccess>>,
    msk_clusters: HashMap<(String, Option<String>), Answer<Page<MskCluster>>>,
    sagemaker_notebook_names: HashMap<(String, Option<String>), Answer<Page<String>>>,
    sagemaker_notebook: HashMap<(String, String), Answer<SageMakerNotebookDetails>>,
    call_counts: Arc<Mutex<BTreeMap<String, usize>>>,
}

fn regions() -> Vec<String> {
    vec![EU.to_owned(), US.to_owned()]
}

fn page<T>(items: Vec<T>) -> Answer<Page<T>> {
    Ok(Page { items, next: None })
}

fn available_page<T>(items: Vec<T>) -> Answer<RegionalService<Page<T>>> {
    Ok(RegionalService::Available(Page { items, next: None }))
}

const CLOUDTRAIL_BUCKET: &str = "northwind-cloudtrail-logs";
const CLOUDTRAIL_LOG_GROUP: &str = "/aws/cloudtrail/audit";
const SERVER_LOG_GROUP: &str = "/aws/ec2/server-events";

fn multi_region_trail() -> Trail {
    Trail {
        arn: MULTI.to_owned(),
        name: "organization-audit".to_owned(),
        home_region: US.to_owned(),
        multi_region: true,
        organization: true,
        log_file_validation_enabled: Some(true),
        s3_bucket_name: Some(CLOUDTRAIL_BUCKET.to_owned()),
        cloudwatch_logs_log_group_arn: Some(format!(
            "arn:aws:logs:{US}:{ACCOUNT}:log-group:{CLOUDTRAIL_LOG_GROUP}:*"
        )),
    }
}

fn logging() -> Answer<TrailStatus> {
    Ok(TrailStatus {
        logging: true,
        delivery_error: None,
    })
}

/// AWS managed AdministratorAccess, attached to an administrator in the healthy account.
const ADMINISTRATOR_ACCESS: &str = "arn:aws:iam::aws:policy/AdministratorAccess";
const READ_REPORTS: &str = "arn:aws:iam::111122223333:policy/read-reports";
const READ_ONLY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:ListBucket"],"Resource":"arn:aws:s3:::northwind-reports/*"}]}"#;
const EVERYTHING: &str = r#"{"Version":"2012-10-17","Statement":[{"Sid":"Everything","Effect":"Allow","Action":"*","Resource":"*"}]}"#;

fn console_user(name: &str, mfa_active: bool) -> UserCredentials {
    UserCredentials {
        name: name.to_owned(),
        password_enabled: true,
        mfa_active,
        password_last_used: "2026-12-01T09:00:00+00:00".to_owned(),
    }
}

fn principal(name: &str, attached: &[&str], inline: Vec<InlinePolicy>) -> Principal {
    Principal {
        name: name.to_owned(),
        attached: attached.iter().map(|arn| (*arn).to_owned()).collect(),
        inline,
        groups: Vec::new(),
    }
}

fn inline(name: &str, document: &str) -> InlinePolicy {
    InlinePolicy {
        name: name.to_owned(),
        document: document.to_owned(),
    }
}

fn managed(arn: &str, name: &str, attachment_count: i32, document: &str) -> Authorization {
    Authorization::Policy(ManagedPolicy {
        arn: arn.to_owned(),
        name: name.to_owned(),
        attachment_count: Some(attachment_count),
        document: Some(document.to_owned()),
    })
}

/// Priya administers the account through AdministratorAccess and has MFA; Arjun reads
/// reports through a customer managed policy; a deploy role has a scoped inline policy.
fn authorization() -> Vec<Authorization> {
    vec![
        Authorization::User(principal("priya", &[ADMINISTRATOR_ACCESS], Vec::new())),
        Authorization::User(principal("arjun", &[READ_REPORTS], Vec::new())),
        Authorization::Role(principal(
            "deploy",
            &[],
            vec![inline("deploy-artifacts", READ_ONLY)],
        )),
        managed(ADMINISTRATOR_ACCESS, "AdministratorAccess", 1, EVERYTHING),
        managed(READ_REPORTS, "read-reports", 1, READ_ONLY),
    ]
}

const WEB_GROUP: &str = "sg-0a1b2c3d4e5f60718";

/// An inbound rule from `source` for one port range over TCP.
fn ingress(rule_id: &str, from: i32, to: i32, source: &str) -> SecurityGroupRule {
    SecurityGroupRule {
        group_id: WEB_GROUP.to_owned(),
        rule_id: rule_id.to_owned(),
        egress: false,
        protocol: "tcp".to_owned(),
        from_port: Some(from),
        to_port: Some(to),
        cidr_ipv4: Some(source.to_owned()),
        cidr_ipv6: None,
    }
}

fn volume(id: &str, in_use: bool, encrypted: Option<bool>) -> Volume {
    Volume {
        id: id.to_owned(),
        in_use,
        encrypted,
        instances: if in_use {
            vec!["i-0123456789abcdef0".to_owned()]
        } else {
            Vec::new()
        },
    }
}

/// Encryption at rest as RDS reports it: `StorageEncryptionType` and `StorageEncrypted`.
fn stored(encryption_type: Option<&str>, encrypted: Option<bool>) -> AtRest {
    AtRest {
        encryption_type: encryption_type.map(str::to_owned),
        encrypted,
    }
}

fn kms() -> AtRest {
    stored(Some("sse-kms"), Some(true))
}

fn db_instance(id: &str, publicly_accessible: Option<bool>, at_rest: AtRest) -> DbInstance {
    DbInstance {
        id: id.to_owned(),
        engine: Some("postgres".to_owned()),
        cluster: None,
        publicly_accessible,
        at_rest,
    }
}

fn db_resource(id: &str, engine: &str, at_rest: AtRest) -> DbResource {
    DbResource {
        id: id.to_owned(),
        engine: Some(engine.to_owned()),
        at_rest,
    }
}

const ORDERS_DB: &str = "orders-db";
const MANUAL_SNAPSHOT: &str = "orders-before-migration";
const MANUAL_CLUSTER_SNAPSHOT: &str = "billing-archive";
const PARTNER_ACCOUNT: &str = "444455556666";
const DOCUMENTDB_CLUSTER: &str = "catalog-docs";
const DOCUMENTDB_SNAPSHOT: &str = "catalog-docs-archive";
const NEPTUNE_CLUSTER: &str = "knowledge-graph";
const NEPTUNE_SNAPSHOT: &str = "knowledge-graph-archive";

/// One Region's RDS resources in the healthy account: a private encrypted instance, an
/// Aurora cluster encrypted with a customer key, a cluster encrypted with an AWS owned key
/// (StorageEncrypted false, StorageEncryptionType sse-rds), an encrypted DocumentDB cluster
/// and Neptune cluster, an automated and a manual snapshot of each kind, and manual snapshots
/// shared with no account or with one partner account.
fn healthy_rds(fake: &mut Fake, region: &str) {
    let region = region.to_owned();
    fake.db_instances.insert(
        (region.clone(), None),
        page(vec![db_instance(ORDERS_DB, Some(false), kms())]),
    );
    let documentdb = db_resource(DOCUMENTDB_CLUSTER, "docdb", kms());
    let neptune = db_resource(NEPTUNE_CLUSTER, "neptune", kms());
    fake.db_clusters.insert(
        (region.clone(), None, None),
        page(vec![
            db_resource("billing", "aurora-postgresql", kms()),
            db_resource(
                "sessions",
                "aurora-mysql",
                stored(Some("sse-rds"), Some(false)),
            ),
            documentdb.clone(),
            neptune.clone(),
        ]),
    );
    fake.db_clusters.insert(
        (region.clone(), Some("docdb"), None),
        page(vec![documentdb]),
    );
    fake.db_clusters
        .insert((region.clone(), Some("neptune"), None), page(vec![neptune]));
    let manual = db_resource(MANUAL_SNAPSHOT, "postgres", kms());
    fake.db_snapshots.insert(
        (region.clone(), Snapshots::AutomatedAndManual, None),
        page(vec![
            db_resource("rds:orders-db-2026-12-05-03-10", "postgres", kms()),
            manual.clone(),
        ]),
    );
    fake.db_snapshots.insert(
        (region.clone(), Snapshots::Manual, None),
        page(vec![manual]),
    );
    let manual_cluster = db_resource(
        MANUAL_CLUSTER_SNAPSHOT,
        "aurora-postgresql",
        stored(None, Some(true)),
    );
    let manual_documentdb = db_resource(DOCUMENTDB_SNAPSHOT, "docdb", kms());
    let manual_neptune = db_resource(NEPTUNE_SNAPSHOT, "neptune", kms());
    fake.db_cluster_snapshots.insert(
        (region.clone(), Snapshots::AutomatedAndManual, None),
        page(vec![
            db_resource("rds:billing-2026-12-05-03-10", "aurora-postgresql", kms()),
            manual_cluster.clone(),
            manual_documentdb.clone(),
            manual_neptune.clone(),
        ]),
    );
    fake.db_cluster_snapshots.insert(
        (region.clone(), Snapshots::Manual, None),
        page(vec![manual_cluster, manual_documentdb, manual_neptune]),
    );
    fake.db_cluster_snapshot_restore.insert(
        (region.clone(), NEPTUNE_SNAPSHOT.to_owned()),
        Ok(Some(vec![PARTNER_ACCOUNT.to_owned()])),
    );
    fake.db_cluster_snapshot_restore.insert(
        (region.clone(), DOCUMENTDB_SNAPSHOT.to_owned()),
        Ok(Some(Vec::new())),
    );
    fake.db_snapshot_restore.insert(
        (region.clone(), MANUAL_SNAPSHOT.to_owned()),
        Ok(Some(Vec::new())),
    );
    fake.db_cluster_snapshot_restore.insert(
        (region, MANUAL_CLUSTER_SNAPSHOT.to_owned()),
        Ok(Some(vec![PARTNER_ACCOUNT.to_owned()])),
    );
}

fn recorder() -> ConfigState {
    ConfigState {
        recorder: Some(ConfigRecorder {
            name: "default".to_owned(),
            recording: true,
            last_status: RecorderLastStatus::Success,
            all_supported: true,
            role_arn: "arn:aws:iam::111122223333:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig".to_owned(),
        }),
        delivery_channel: true,
    }
}

/// An account where every test passes in both Regions.
fn healthy() -> Fake {
    let mut fake = Fake {
        public_access: Ok(Some(PublicAccessBlock {
            block_public_acls: true,
            ignore_public_acls: true,
            block_public_policy: true,
            restrict_public_buckets: true,
        })),
        trails: HashMap::new(),
        status: HashMap::from([(MULTI.to_owned(), logging())]),
        events: HashMap::from([(
            MULTI.to_owned(),
            Ok(ManagementEvents {
                all_read_write: true,
            }),
        )]),
        requested: Ok(true),
        report_ready_after: 0,
        report_checks: Arc::new(Mutex::new(0)),
        waited: Arc::new(Mutex::new(Duration::ZERO)),
        started: Instant::now(),
        report: Ok(CredentialReport {
            root: CredentialRow {
                password_enabled: true,
                mfa_active: true,
                access_key_1_active: false,
                access_key_2_active: false,
            },
            console_passwords: ConsolePasswords::Present,
            users: vec![console_user("priya", true), console_user("arjun", true)],
            unread_rows: false,
        }),
        summary: Ok(AccountSummary {
            mfa_enabled: Some(true),
            access_keys_present: Some(false),
        }),
        policy: Ok(Some(PasswordPolicy {
            require_uppercase: true,
            require_lowercase: true,
            require_symbols: true,
            require_numbers: true,
            minimum_length: Some(14),
            reuse_prevention: Some(24),
            max_age_days: Some(90),
        })),
        detectors: HashMap::new(),
        ebs: HashMap::new(),
        analyzers: HashMap::new(),
        config: HashMap::new(),
        hub: HashMap::new(),
        standards: HashMap::new(),
        authorization: HashMap::from([(None, page(authorization()))]),
        group_rules: HashMap::new(),
        interfaces: HashMap::new(),
        volumes: HashMap::new(),
        snapshots: HashMap::new(),
        snapshot_state: HashMap::new(),
        images: HashMap::new(),
        image_state: HashMap::new(),
        db_instances: HashMap::new(),
        db_clusters: HashMap::new(),
        db_snapshots: HashMap::new(),
        db_cluster_snapshots: HashMap::new(),
        db_snapshot_restore: HashMap::new(),
        db_cluster_snapshot_restore: HashMap::new(),
        rds_reads: Arc::default(),
        clusters_never_answer: None,
        resources: HashMap::new(),
        resource_listings: Arc::new(Mutex::new(Vec::new())),
        policies: HashMap::new(),
        function_urls: HashMap::new(),
        documents: HashMap::new(),
        document_shares: HashMap::new(),
        document_sharing: HashMap::new(),
        file_systems: HashMap::new(),
        replication_groups: HashMap::new(),
        domains: HashMap::new(),
        domain_encryption: HashMap::new(),
        redshift_clusters: HashMap::new(),
        dax_clusters: HashMap::new(),
        backup_vaults: HashMap::new(),
        recovery_points: HashMap::new(),
        workgroups: HashMap::new(),
        now_utc: Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap(),
        ec2_instances: HashMap::new(),
        inspector_account_status: HashMap::new(),
        inspector_findings: HashMap::new(),
        inspector_coverage: HashMap::new(),
        inspector_configuration: HashMap::new(),
        backup_vault_details: HashMap::new(),
        backup_vault_access_policy: HashMap::new(),
        backup_plan_ids: HashMap::new(),
        backup_plans: HashMap::new(),
        backup_selection_ids: HashMap::new(),
        backup_selections: HashMap::new(),
        protected_resources: HashMap::new(),
        backup_jobs: HashMap::new(),
        restore_jobs: HashMap::new(),
        managed_instances: HashMap::new(),
        inventory_entries: HashMap::new(),
        compliance_items: HashMap::new(),
        ssm_associations: HashMap::new(),
        describe_ssm_association: HashMap::new(),
        ssm_parameters: HashMap::new(),
        log_groups: HashMap::new(),
        has_log_events: HashMap::new(),
        log_event_windows: Arc::new(Mutex::new(Vec::new())),
        s3_buckets: HashMap::new(),
        s3_object_lock: HashMap::new(),
        security_hub_runtime_controls: HashMap::new(),
        security_hub_runtime_findings: HashMap::new(),
        security_alternate_contact: Ok(Some(SecurityAlternateContact {
            contact_type: Some("SECURITY".to_owned()),
            email_address: Some("security@example.com".to_owned()),
            title: Some("Security Operations".to_owned()),
            name_present: true,
            phone_number_present: true,
        })),
        s3_bucket_versioning: HashMap::from([(
            CLOUDTRAIL_BUCKET.to_owned(),
            Ok(S3BucketVersioningRead::Configured(S3BucketVersioning {
                status: Some("Enabled".to_owned()),
                mfa_delete: None,
            })),
        )]),
        s3_bucket_public_access_block: HashMap::from([(
            CLOUDTRAIL_BUCKET.to_owned(),
            Ok(S3BucketPublicAccessBlockRead::Configured(
                PublicAccessBlock {
                    block_public_acls: true,
                    ignore_public_acls: true,
                    block_public_policy: true,
                    restrict_public_buckets: true,
                },
            )),
        )]),
        s3_bucket_policy_status: HashMap::from([(
            CLOUDTRAIL_BUCKET.to_owned(),
            Ok(S3BucketPolicyStatusRead::Status { is_public: false }),
        )]),
        s3_bucket_policy: HashMap::from([(
            CLOUDTRAIL_BUCKET.to_owned(),
            Ok(S3BucketPolicyRead::NoPolicy),
        )]),
        log_metric_filters: HashMap::new(),
        log_subscription_filters: HashMap::new(),
        cloudwatch_metric_alarms: HashMap::new(),
        cloudwatch_composite_alarms: HashMap::new(),
        guardduty_detector: HashMap::new(),
        guardduty_coverage: HashMap::new(),
        guardduty_finding_ids: HashMap::new(),
        guardduty_findings: HashMap::new(),
        guardduty_get_findings_batches: Arc::new(Mutex::new(Vec::new())),
        security_hub_threat_findings: HashMap::new(),
        security_hub_threat_products_queried: Arc::new(Mutex::new(Vec::new())),
        sso_instances: HashMap::new(),
        sso_describe_instance: HashMap::new(),
        sso_permission_sets: HashMap::new(),
        sso_permission_set: HashMap::new(),
        sso_managed_policies: HashMap::new(),
        sso_inline_policy: HashMap::new(),
        sso_customer_managed_policy_refs: HashMap::new(),
        sso_provisioned_accounts: HashMap::new(),
        sso_account_assignments: HashMap::new(),
        identity_store_users: HashMap::new(),
        identity_store_groups: HashMap::new(),
        identity_store_group_memberships: HashMap::new(),
        elb_v2_load_balancers: HashMap::new(),
        elb_v2_target_groups: HashMap::new(),
        elb_v2_target_health: HashMap::new(),
        classic_load_balancers: HashMap::new(),
        domain_details: HashMap::new(),
        s3_bucket_acl: HashMap::new(),
        launch_configurations: HashMap::new(),
        agent_runtimes: HashMap::new(),
        agent_runtime: HashMap::new(),
        agent_gateways: HashMap::new(),
        agent_gateway: HashMap::new(),
        agent_browsers: HashMap::new(),
        agent_browser: HashMap::new(),
        agent_code_interpreters: HashMap::new(),
        agent_code_interpreter: HashMap::new(),
        codebuild_project_names: HashMap::new(),
        codebuild_projects: HashMap::new(),
        codebuild_batch_sizes: Arc::new(Mutex::new(Vec::new())),
        dms_replication_instances: HashMap::new(),
        emr_clusters: HashMap::new(),
        emr_cluster: HashMap::new(),
        emr_primary_instances: HashMap::new(),
        emr_block_public_access: HashMap::new(),
        msk_clusters: HashMap::new(),
        sagemaker_notebook_names: HashMap::new(),
        sagemaker_notebook: HashMap::new(),
        call_counts: Arc::new(Mutex::new(BTreeMap::new())),
    };
    essential_eight::healthy_account(&mut fake);
    identity_center::healthy_account(&mut fake);
    critical::healthy_account(&mut fake);
    fake.s3_object_lock.insert(
        CLOUDTRAIL_BUCKET.to_owned(),
        Ok(S3ObjectLockRead::Configured(S3ObjectLock {
            enabled: Some("Enabled".to_owned()),
            mode: Some("COMPLIANCE".to_owned()),
            days: Some(365),
            years: None,
        })),
    );
    for region in regions() {
        healthy_rds(&mut fake, &region);
        fake.trails
            .insert(region.clone(), Ok(vec![multi_region_trail()]));
        let detector = format!("detector-{region}");
        fake.detectors
            .insert((region.clone(), None), page(vec![detector.clone()]));
        fake.guardduty_detector.insert(
            (region.clone(), detector.clone()),
            Ok(GuardDutyDetector {
                id: detector.clone(),
                status: Some("ENABLED".to_owned()),
                features: vec![
                    GuardDutyDetectorFeature {
                        name: "FLOW_LOGS".to_owned(),
                        status: Some("ENABLED".to_owned()),
                        additional_configuration: Vec::new(),
                    },
                    GuardDutyDetectorFeature {
                        name: "DNS_LOGS".to_owned(),
                        status: Some("ENABLED".to_owned()),
                        additional_configuration: Vec::new(),
                    },
                    GuardDutyDetectorFeature {
                        name: "RUNTIME_MONITORING".to_owned(),
                        status: Some("ENABLED".to_owned()),
                        additional_configuration: vec![
                            GuardDutyAdditionalConfig {
                                name: "EC2_AGENT_MANAGEMENT".to_owned(),
                                status: Some("ENABLED".to_owned()),
                            },
                            GuardDutyAdditionalConfig {
                                name: "EKS_ADDON_MANAGEMENT".to_owned(),
                                status: Some("ENABLED".to_owned()),
                            },
                            GuardDutyAdditionalConfig {
                                name: "ECS_FARGATE_AGENT_MANAGEMENT".to_owned(),
                                status: Some("ENABLED".to_owned()),
                            },
                        ],
                    },
                ],
            }),
        );
        fake.guardduty_coverage.insert(
            (region.clone(), detector.clone(), None),
            page(vec![
                GuardDutyCoverageResource {
                    resource_id: "i-0lnx123456789abcd".to_owned(),
                    resource_type: Some("EC2".to_owned()),
                    ecs_is_fargate: false,
                    coverage_status: Some("HEALTHY".to_owned()),
                    agent_version: Some("1.9.0".to_owned()),
                    issue: None,
                    updated_at: Some(fake.now_utc - chrono::Duration::hours(1)),
                },
                GuardDutyCoverageResource {
                    resource_id: "i-0win123456789abcd".to_owned(),
                    resource_type: Some("EC2".to_owned()),
                    ecs_is_fargate: false,
                    coverage_status: Some("HEALTHY".to_owned()),
                    agent_version: Some("1.9.0".to_owned()),
                    issue: None,
                    updated_at: Some(fake.now_utc - chrono::Duration::hours(1)),
                },
            ]),
        );
        fake.guardduty_finding_ids
            .insert((region.clone(), detector.clone(), None), page(Vec::new()));
        fake.guardduty_findings
            .insert((region.clone(), detector), Ok(Vec::new()));
        fake.security_hub_threat_findings
            .insert((region.clone(), None), page(Vec::new()));
        fake.log_subscription_filters.insert(
            (region.clone(), SERVER_LOG_GROUP.to_owned(), None),
            page(vec![LogSubscriptionFilter {
                filter_name: "siem-forward".to_owned(),
                log_group_name: SERVER_LOG_GROUP.to_owned(),
                destination_arn: format!(
                    "arn:aws:firehose:{region}:{ACCOUNT}:deliverystream/central-siem"
                ),
            }]),
        );
        fake.log_metric_filters.insert(
            (region.clone(), SERVER_LOG_GROUP.to_owned(), None),
            page(Vec::new()),
        );
        fake.cloudwatch_metric_alarms
            .insert((region.clone(), None), page(Vec::new()));
        fake.cloudwatch_composite_alarms
            .insert((region.clone(), None), page(Vec::new()));
        fake.ebs.insert(region.clone(), Ok(true));
        fake.analyzers.insert(
            (region.clone(), None),
            page(vec![Analyzer {
                name: "external-access".to_owned(),
                kind: AnalyzerKind::ExternalAccess,
                status: AnalyzerStatus::Active,
            }]),
        );
        fake.config.insert(region.clone(), Ok(recorder()));
        fake.hub.insert(region.clone(), Ok(true));
        fake.standards
            .insert((region.clone(), None), page(vec![StandardStatus::Ready]));
        // HTTPS is open to everyone and SSH only to the office range.
        fake.group_rules.insert(
            (region.clone(), None),
            page(vec![
                ingress("sgr-0https000000000001", 443, 443, "0.0.0.0/0"),
                ingress("sgr-0ssh00000000000002", 22, 22, "10.20.0.0/16"),
            ]),
        );
        // An unencrypted volume that is not attached is out of scope.
        fake.volumes.insert(
            (region.clone(), None),
            page(vec![
                volume("vol-0f1e2d3c4b5a69788", true, Some(true)),
                volume("vol-0aaaabbbbccccdddd", false, Some(false)),
            ]),
        );
        fake.snapshots
            .insert((region.clone(), None), page(Vec::new()));
        fake.snapshot_state
            .insert(region.clone(), Ok(BlockPublicAccess::BlockAllSharing));
        fake.images.insert((region.clone(), None), page(Vec::new()));
        fake.image_state
            .insert(region.clone(), Ok(BlockPublicAccess::BlockNewSharing));
        resources::healthy_region(&mut fake, &region);
        storage::healthy_region(&mut fake, &region);
        essential_eight::healthy_region(&mut fake, &region);
        critical::healthy_region(&mut fake, &region);
    }
    fake
}

fn get<K: std::hash::Hash + Eq, T: Clone>(map: &HashMap<K, Answer<T>>, key: &K) -> Answer<T> {
    map.get(key).cloned().unwrap_or(Err(CallError::Unavailable))
}

impl Fake {
    fn read_rds(&self, call: String) {
        self.rds_reads.lock().unwrap().push(call);
    }

    fn record_call(&self, name: &str) {
        *self
            .call_counts
            .lock()
            .unwrap()
            .entry(name.to_owned())
            .or_insert(0) += 1;
    }

    fn call_count(&self, name: &str) -> usize {
        self.call_counts
            .lock()
            .unwrap()
            .get(name)
            .copied()
            .unwrap_or(0)
    }

    fn reset_call_counts(&self) {
        self.call_counts.lock().unwrap().clear();
    }
}

impl Source for Fake {
    async fn public_access_block(&self) -> Answer<Option<PublicAccessBlock>> {
        self.record_call("public_access_block");
        self.public_access
    }
    async fn trails(&self, region: &str) -> Answer<Vec<Trail>> {
        self.record_call("trails");
        get(&self.trails, &region.to_owned())
    }
    async fn trail_status(&self, _: &str, arn: &str) -> Answer<TrailStatus> {
        self.record_call("trail_status");
        get(&self.status, &arn.to_owned())
    }
    async fn management_events(&self, _: &str, arn: &str) -> Answer<ManagementEvents> {
        get(&self.events, &arn.to_owned())
    }
    async fn request_credential_report(&self) -> Answer<bool> {
        self.requested
    }
    async fn credential_report(&self) -> Answer<CredentialReport> {
        let mut checks = self.report_checks.lock().unwrap();
        *checks += 1;
        if *checks <= self.report_ready_after {
            return Err(CallError::NotReady);
        }
        self.report.clone()
    }
    async fn account_summary(&self) -> Answer<AccountSummary> {
        self.summary
    }
    async fn password_policy(&self) -> Answer<Option<PasswordPolicy>> {
        self.policy
    }
    async fn guardduty_detectors(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.record_call("guardduty_detectors");
        get(&self.detectors, &(region.to_owned(), token))
    }
    async fn ebs_encryption_by_default(&self, region: &str) -> Answer<bool> {
        get(&self.ebs, &region.to_owned())
    }
    async fn analyzers(&self, region: &str, token: Option<String>) -> Answer<Page<Analyzer>> {
        get(&self.analyzers, &(region.to_owned(), token))
    }
    async fn config_state(&self, region: &str) -> Answer<ConfigState> {
        get(&self.config, &region.to_owned())
    }
    async fn security_hub(&self, region: &str) -> Answer<bool> {
        self.record_call("security_hub");
        get(&self.hub, &region.to_owned())
    }
    async fn enabled_standards(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<StandardStatus>> {
        get(&self.standards, &(region.to_owned(), token))
    }
    async fn authorization_details(&self, token: Option<String>) -> Answer<Page<Authorization>> {
        get(&self.authorization, &token)
    }
    async fn security_group_rules(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<SecurityGroupRule>> {
        get(&self.group_rules, &(region.to_owned(), token))
    }
    async fn group_interfaces(
        &self,
        region: &str,
        group: &str,
        token: Option<String>,
    ) -> Answer<Page<NetworkInterface>> {
        if token.is_some() {
            return Err(CallError::Unavailable);
        }
        get(&self.interfaces, &(region.to_owned(), group.to_owned()))
    }
    async fn volumes(&self, region: &str, token: Option<String>) -> Answer<Page<Volume>> {
        get(&self.volumes, &(region.to_owned(), token))
    }
    async fn public_snapshots(&self, region: &str, token: Option<String>) -> Answer<Page<String>> {
        get(&self.snapshots, &(region.to_owned(), token))
    }
    async fn snapshot_block_public_access(&self, region: &str) -> Answer<BlockPublicAccess> {
        get(&self.snapshot_state, &region.to_owned())
    }
    async fn public_images(&self, region: &str, token: Option<String>) -> Answer<Page<String>> {
        get(&self.images, &(region.to_owned(), token))
    }
    async fn image_block_public_access(&self, region: &str) -> Answer<BlockPublicAccess> {
        get(&self.image_state, &region.to_owned())
    }
    async fn db_instances(&self, region: &str, token: Option<String>) -> Answer<Page<DbInstance>> {
        self.read_rds(format!("DescribeDBInstances {region} {token:?}"));
        get(&self.db_instances, &(region.to_owned(), token))
    }
    async fn db_clusters(
        &self,
        region: &str,
        engine: Option<&'static str>,
        token: Option<String>,
    ) -> Answer<Page<DbResource>> {
        self.read_rds(format!("DescribeDBClusters {region} {engine:?} {token:?}"));
        if self.clusters_never_answer.as_deref() == Some(region) {
            return std::future::pending().await;
        }
        get(&self.db_clusters, &(region.to_owned(), engine, token))
    }
    async fn db_snapshots(
        &self,
        region: &str,
        kind: Snapshots,
        token: Option<String>,
    ) -> Answer<Page<DbResource>> {
        self.read_rds(format!("DescribeDBSnapshots {region} {kind:?} {token:?}"));
        get(&self.db_snapshots, &(region.to_owned(), kind, token))
    }
    async fn db_cluster_snapshots(
        &self,
        region: &str,
        kind: Snapshots,
        token: Option<String>,
    ) -> Answer<Page<DbResource>> {
        self.read_rds(format!(
            "DescribeDBClusterSnapshots {region} {kind:?} {token:?}"
        ));
        get(
            &self.db_cluster_snapshots,
            &(region.to_owned(), kind, token),
        )
    }
    async fn db_snapshot_restore(
        &self,
        region: &str,
        snapshot: &str,
    ) -> Answer<Option<Vec<String>>> {
        self.read_rds(format!("DescribeDBSnapshotAttributes {region} {snapshot}"));
        get(
            &self.db_snapshot_restore,
            &(region.to_owned(), snapshot.to_owned()),
        )
    }
    async fn db_cluster_snapshot_restore(
        &self,
        region: &str,
        snapshot: &str,
    ) -> Answer<Option<Vec<String>>> {
        self.read_rds(format!(
            "DescribeDBClusterSnapshotAttributes {region} {snapshot}"
        ));
        get(
            &self.db_cluster_snapshot_restore,
            &(region.to_owned(), snapshot.to_owned()),
        )
    }
    async fn policy_resources(
        &self,
        kind: PolicyResource,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.resource_listings
            .lock()
            .unwrap()
            .push((kind, region.to_owned()));
        get(&self.resources, &(kind, region.to_owned(), token))
    }
    async fn resource_policy(
        &self,
        kind: PolicyResource,
        region: &str,
        resource: &str,
    ) -> PolicyRead {
        self.policies
            .get(&(kind, region.to_owned(), resource.to_owned()))
            .cloned()
            .unwrap_or(PolicyRead::Failed(
                kind.policy_call(),
                CallError::Unavailable,
            ))
    }
    async fn function_urls(
        &self,
        region: &str,
        function: &str,
        token: Option<String>,
    ) -> Answer<Page<FunctionUrl>> {
        get(
            &self.function_urls,
            &(region.to_owned(), function.to_owned(), token),
        )
    }
    async fn documents(&self, region: &str, token: Option<String>) -> Answer<Page<String>> {
        get(&self.documents, &(region.to_owned(), token))
    }
    async fn document_shares(
        &self,
        region: &str,
        document: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        get(
            &self.document_shares,
            &(region.to_owned(), document.to_owned(), token),
        )
    }
    async fn document_public_sharing(&self, region: &str) -> Answer<Option<String>> {
        get(&self.document_sharing, &region.to_owned())
    }
    async fn file_systems(&self, region: &str, token: Option<String>) -> Answer<Page<FileSystem>> {
        get(&self.file_systems, &(region.to_owned(), token))
    }
    async fn replication_groups(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<ReplicationGroup>> {
        get(&self.replication_groups, &(region.to_owned(), token))
    }
    async fn domains(&self, region: &str) -> Answer<Vec<Domain>> {
        self.record_call("domains");
        get(&self.domains, &region.to_owned())
    }
    async fn redshift_clusters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<RedshiftCluster>> {
        get(&self.redshift_clusters, &(region.to_owned(), token))
    }
    async fn dax_clusters(&self, region: &str, token: Option<String>) -> Answer<Page<DaxCluster>> {
        get(&self.dax_clusters, &(region.to_owned(), token))
    }
    async fn backup_vaults(&self, region: &str, token: Option<String>) -> Answer<Page<String>> {
        get(&self.backup_vaults, &(region.to_owned(), token))
    }
    async fn recovery_points(
        &self,
        region: &str,
        vault: &str,
        token: Option<String>,
    ) -> Answer<Page<RecoveryPoint>> {
        get(
            &self.recovery_points,
            &(region.to_owned(), vault.to_owned(), token),
        )
    }
    async fn workgroups(&self, region: &str, token: Option<String>) -> Answer<Page<Workgroup>> {
        get(&self.workgroups, &(region.to_owned(), token))
    }
    async fn domain_details(&self, region: &str, domain: &str) -> Answer<DomainDetails> {
        self.record_call("domain_details");
        let key = (region.to_owned(), domain.to_owned());
        if let Some(details) = self.domain_details.get(&key) {
            return details.clone();
        }
        get(&self.domain_encryption, &key).map(|encrypted_at_rest| DomainDetails {
            has_status: true,
            encrypted_at_rest,
            has_vpc_options: true,
            vpc_id: Some("vpc-0123456789abcdef0".to_owned()),
        })
    }
    async fn ec2_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<Ec2Instance>> {
        get(&self.ec2_instances, &(region.to_owned(), token))
    }
    async fn inspector_account_status(&self, region: &str) -> Answer<InspectorAccountStatus> {
        get(&self.inspector_account_status, &region.to_owned())
    }
    async fn inspector_findings(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<InspectorFinding>> {
        get(&self.inspector_findings, &(region.to_owned(), token))
    }
    async fn inspector_coverage(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<InspectorCoveredResource>> {
        get(&self.inspector_coverage, &(region.to_owned(), token))
    }
    async fn inspector_configuration(&self, region: &str) -> Answer<InspectorConfiguration> {
        get(&self.inspector_configuration, &region.to_owned())
    }
    async fn backup_vault_details(&self, region: &str, vault: &str) -> Answer<BackupVaultDetails> {
        get(
            &self.backup_vault_details,
            &(region.to_owned(), vault.to_owned()),
        )
    }
    async fn backup_vault_access_policy(
        &self,
        region: &str,
        vault: &str,
    ) -> Answer<Option<String>> {
        get(
            &self.backup_vault_access_policy,
            &(region.to_owned(), vault.to_owned()),
        )
    }
    async fn backup_plan_ids(&self, region: &str, token: Option<String>) -> Answer<Page<String>> {
        get(&self.backup_plan_ids, &(region.to_owned(), token))
    }
    async fn backup_plan(&self, region: &str, plan_id: &str) -> Answer<BackupPlan> {
        get(&self.backup_plans, &(region.to_owned(), plan_id.to_owned()))
    }
    async fn backup_selection_ids(
        &self,
        region: &str,
        plan_id: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        get(
            &self.backup_selection_ids,
            &(region.to_owned(), plan_id.to_owned(), token),
        )
    }
    async fn backup_selection(
        &self,
        region: &str,
        plan_id: &str,
        selection_id: &str,
    ) -> Answer<BackupSelection> {
        get(
            &self.backup_selections,
            &(
                region.to_owned(),
                plan_id.to_owned(),
                selection_id.to_owned(),
            ),
        )
    }
    async fn protected_resources(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<ProtectedResource>> {
        get(&self.protected_resources, &(region.to_owned(), token))
    }
    async fn backup_jobs(&self, region: &str, token: Option<String>) -> Answer<Page<BackupJob>> {
        get(&self.backup_jobs, &(region.to_owned(), token))
    }
    async fn restore_jobs(&self, region: &str, token: Option<String>) -> Answer<Page<RestoreJob>> {
        get(&self.restore_jobs, &(region.to_owned(), token))
    }
    async fn managed_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<ManagedInstance>> {
        get(&self.managed_instances, &(region.to_owned(), token))
    }
    async fn inventory_entries(
        &self,
        region: &str,
        instance_id: &str,
        type_name: &str,
        token: Option<String>,
    ) -> Answer<Page<BTreeMap<String, String>>> {
        get(
            &self.inventory_entries,
            &(
                region.to_owned(),
                instance_id.to_owned(),
                type_name.to_owned(),
                token,
            ),
        )
    }
    async fn compliance_items(
        &self,
        region: &str,
        compliance_type: &str,
        token: Option<String>,
    ) -> Answer<Page<SsmComplianceItem>> {
        get(
            &self.compliance_items,
            &(region.to_owned(), compliance_type.to_owned(), token),
        )
    }
    async fn ssm_associations(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<SsmAssociation>> {
        self.record_call("ssm_associations");
        get(&self.ssm_associations, &(region.to_owned(), token))
    }
    async fn describe_ssm_association(
        &self,
        region: &str,
        association_id: &str,
    ) -> Answer<SsmAssociation> {
        get(
            &self.describe_ssm_association,
            &(region.to_owned(), association_id.to_owned()),
        )
    }
    async fn ssm_parameter(&self, region: &str, name: &str) -> Answer<Option<String>> {
        get(&self.ssm_parameters, &(region.to_owned(), name.to_owned()))
    }
    async fn log_groups(&self, region: &str, token: Option<String>) -> Answer<Page<LogGroup>> {
        self.record_call("log_groups");
        get(&self.log_groups, &(region.to_owned(), token))
    }
    async fn has_log_events(
        &self,
        region: &str,
        log_group: &str,
        start_ms: i64,
        end_ms: i64,
        token: Option<String>,
    ) -> Answer<LogEventsPage> {
        self.log_event_windows
            .lock()
            .unwrap()
            .push((start_ms, end_ms));
        get(
            &self.has_log_events,
            &(region.to_owned(), log_group.to_owned(), token),
        )
    }
    async fn s3_buckets(&self, token: Option<String>) -> Answer<Page<S3Bucket>> {
        self.record_call("s3_buckets");
        get(&self.s3_buckets, &token)
    }
    async fn s3_object_lock(
        &self,
        bucket: &str,
        _bucket_region: Option<&str>,
    ) -> Answer<S3ObjectLockRead> {
        get(&self.s3_object_lock, &bucket.to_owned())
    }
    async fn security_hub_runtime_controls(
        &self,
        region: &str,
    ) -> Answer<Vec<SecurityHubControlStatus>> {
        get(&self.security_hub_runtime_controls, &region.to_owned())
    }
    async fn security_hub_runtime_findings(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<SecurityHubRuntimeFinding>> {
        get(
            &self.security_hub_runtime_findings,
            &(region.to_owned(), token),
        )
    }
    async fn security_alternate_contact(&self) -> Answer<Option<SecurityAlternateContact>> {
        self.security_alternate_contact.clone()
    }
    async fn s3_bucket_versioning(
        &self,
        bucket: &str,
        _bucket_region: Option<&str>,
    ) -> Answer<S3BucketVersioningRead> {
        get(&self.s3_bucket_versioning, &bucket.to_owned())
    }
    async fn s3_bucket_public_access_block(
        &self,
        bucket: &str,
        _bucket_region: Option<&str>,
    ) -> Answer<S3BucketPublicAccessBlockRead> {
        get(&self.s3_bucket_public_access_block, &bucket.to_owned())
    }
    async fn s3_bucket_policy_status(
        &self,
        bucket: &str,
        _bucket_region: Option<&str>,
    ) -> Answer<S3BucketPolicyStatusRead> {
        get(&self.s3_bucket_policy_status, &bucket.to_owned())
    }
    async fn s3_bucket_policy(
        &self,
        bucket: &str,
        _bucket_region: Option<&str>,
    ) -> Answer<S3BucketPolicyRead> {
        get(&self.s3_bucket_policy, &bucket.to_owned())
    }
    async fn log_metric_filters(
        &self,
        region: &str,
        log_group: &str,
        token: Option<String>,
    ) -> Answer<Page<LogMetricFilter>> {
        get(
            &self.log_metric_filters,
            &(region.to_owned(), log_group.to_owned(), token),
        )
    }
    async fn log_subscription_filters(
        &self,
        region: &str,
        log_group: &str,
        token: Option<String>,
    ) -> Answer<Page<LogSubscriptionFilter>> {
        get(
            &self.log_subscription_filters,
            &(region.to_owned(), log_group.to_owned(), token),
        )
    }
    async fn cloudwatch_metric_alarms(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<CloudWatchMetricAlarm>> {
        get(&self.cloudwatch_metric_alarms, &(region.to_owned(), token))
    }
    async fn cloudwatch_composite_alarms(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<CloudWatchCompositeAlarm>> {
        get(
            &self.cloudwatch_composite_alarms,
            &(region.to_owned(), token),
        )
    }
    async fn guardduty_detector(&self, region: &str, detector: &str) -> Answer<GuardDutyDetector> {
        self.record_call("guardduty_detector");
        get(
            &self.guardduty_detector,
            &(region.to_owned(), detector.to_owned()),
        )
    }
    async fn guardduty_coverage(
        &self,
        region: &str,
        detector: &str,
        token: Option<String>,
    ) -> Answer<Page<GuardDutyCoverageResource>> {
        get(
            &self.guardduty_coverage,
            &(region.to_owned(), detector.to_owned(), token),
        )
    }
    async fn guardduty_finding_ids(
        &self,
        region: &str,
        detector: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        get(
            &self.guardduty_finding_ids,
            &(region.to_owned(), detector.to_owned(), token),
        )
    }
    async fn guardduty_findings(
        &self,
        region: &str,
        detector: &str,
        finding_ids: &[String],
    ) -> Answer<Vec<GuardDutyFinding>> {
        self.guardduty_get_findings_batches
            .lock()
            .unwrap()
            .push(finding_ids.len());
        let all = get(
            &self.guardduty_findings,
            &(region.to_owned(), detector.to_owned()),
        )?;
        Ok(all
            .into_iter()
            .filter(|f| finding_ids.iter().any(|id| id == &f.id))
            .collect())
    }
    async fn security_hub_threat_findings(
        &self,
        region: &str,
        products: &[String],
        token: Option<String>,
    ) -> Answer<Page<SecurityHubThreatFinding>> {
        self.security_hub_threat_products_queried
            .lock()
            .unwrap()
            .push(products.to_vec());
        let mut page = get(
            &self.security_hub_threat_findings,
            &(region.to_owned(), token),
        )?;
        let allowed: BTreeSet<&str> = products
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .collect();
        page.items.retain(|finding| {
            let trimmed = finding
                .product_name
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty());
            if allowed.is_empty() {
                !matches!(trimmed, Some("Security Hub" | "Security Hub CSPM"))
            } else {
                trimmed.is_some_and(|p| allowed.contains(p))
            }
        });
        Ok(page)
    }
    async fn sso_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterInstance>> {
        get(&self.sso_instances, &(region.to_owned(), token))
    }
    async fn sso_describe_instance(
        &self,
        region: &str,
        instance_arn: &str,
    ) -> Answer<IdentityCenterInstanceDetails> {
        get(
            &self.sso_describe_instance,
            &(region.to_owned(), instance_arn.to_owned()),
        )
    }
    async fn sso_permission_sets(
        &self,
        region: &str,
        instance_arn: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        get(
            &self.sso_permission_sets,
            &(region.to_owned(), instance_arn.to_owned(), token),
        )
    }
    async fn sso_permission_set(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
    ) -> Answer<IdentityCenterPermissionSet> {
        get(
            &self.sso_permission_set,
            &(
                region.to_owned(),
                instance_arn.to_owned(),
                permission_set_arn.to_owned(),
            ),
        )
    }
    async fn sso_managed_policies(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterManagedPolicy>> {
        get(
            &self.sso_managed_policies,
            &(
                region.to_owned(),
                instance_arn.to_owned(),
                permission_set_arn.to_owned(),
                token,
            ),
        )
    }
    async fn sso_inline_policy(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
    ) -> Answer<Option<String>> {
        get(
            &self.sso_inline_policy,
            &(
                region.to_owned(),
                instance_arn.to_owned(),
                permission_set_arn.to_owned(),
            ),
        )
    }
    async fn sso_customer_managed_policy_refs(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterCustomerManagedPolicyRef>> {
        get(
            &self.sso_customer_managed_policy_refs,
            &(
                region.to_owned(),
                instance_arn.to_owned(),
                permission_set_arn.to_owned(),
                token,
            ),
        )
    }
    async fn sso_provisioned_accounts(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        get(
            &self.sso_provisioned_accounts,
            &(
                region.to_owned(),
                instance_arn.to_owned(),
                permission_set_arn.to_owned(),
                token,
            ),
        )
    }
    async fn sso_account_assignments(
        &self,
        region: &str,
        instance_arn: &str,
        account_id: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterAssignment>> {
        get(
            &self.sso_account_assignments,
            &(
                region.to_owned(),
                instance_arn.to_owned(),
                account_id.to_owned(),
                permission_set_arn.to_owned(),
                token,
            ),
        )
    }
    async fn identity_store_users(
        &self,
        region: &str,
        identity_store_id: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterUser>> {
        get(
            &self.identity_store_users,
            &(region.to_owned(), identity_store_id.to_owned(), token),
        )
    }
    async fn identity_store_groups(
        &self,
        region: &str,
        identity_store_id: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterGroup>> {
        get(
            &self.identity_store_groups,
            &(region.to_owned(), identity_store_id.to_owned(), token),
        )
    }
    async fn identity_store_group_memberships(
        &self,
        region: &str,
        identity_store_id: &str,
        group_id: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterGroupMembership>> {
        get(
            &self.identity_store_group_memberships,
            &(
                region.to_owned(),
                identity_store_id.to_owned(),
                group_id.to_owned(),
                token,
            ),
        )
    }
    async fn elb_v2_load_balancers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<ElbV2LoadBalancer>> {
        self.record_call("elb_v2_load_balancers");
        get(&self.elb_v2_load_balancers, &(region.to_owned(), token))
    }
    async fn elb_v2_target_groups(
        &self,
        region: &str,
        load_balancer_arn: &str,
        token: Option<String>,
    ) -> Answer<Page<ElbV2TargetGroup>> {
        self.record_call("elb_v2_target_groups");
        get(
            &self.elb_v2_target_groups,
            &(region.to_owned(), load_balancer_arn.to_owned(), token),
        )
    }
    async fn elb_v2_target_health(
        &self,
        region: &str,
        target_group_arn: &str,
    ) -> Answer<Vec<ElbTarget>> {
        self.record_call("elb_v2_target_health");
        get(
            &self.elb_v2_target_health,
            &(region.to_owned(), target_group_arn.to_owned()),
        )
    }
    async fn classic_load_balancers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<ClassicLoadBalancer>> {
        self.record_call("classic_load_balancers");
        get(&self.classic_load_balancers, &(region.to_owned(), token))
    }
    async fn s3_bucket_acl(
        &self,
        bucket: &str,
        _bucket_region: Option<&str>,
    ) -> Answer<S3BucketAclRead> {
        get(&self.s3_bucket_acl, &bucket.to_owned())
    }
    async fn launch_configurations(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<LaunchConfiguration>> {
        get(&self.launch_configurations, &(region.to_owned(), token))
    }
    async fn agent_runtimes(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<RegionalService<Page<AgentRuntimeSummary>>> {
        get(&self.agent_runtimes, &(region.to_owned(), token))
    }
    async fn agent_runtime(&self, region: &str, runtime_id: &str) -> Answer<AgentRuntimeDetails> {
        get(
            &self.agent_runtime,
            &(region.to_owned(), runtime_id.to_owned()),
        )
    }
    async fn agent_gateways(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<RegionalService<Page<AgentGatewaySummary>>> {
        get(&self.agent_gateways, &(region.to_owned(), token))
    }
    async fn agent_gateway(&self, region: &str, gateway_id: &str) -> Answer<AgentGatewayDetails> {
        get(
            &self.agent_gateway,
            &(region.to_owned(), gateway_id.to_owned()),
        )
    }
    async fn agent_browsers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<RegionalService<Page<AgentBrowserSummary>>> {
        get(&self.agent_browsers, &(region.to_owned(), token))
    }
    async fn agent_browser(&self, region: &str, browser_id: &str) -> Answer<AgentBrowserDetails> {
        get(
            &self.agent_browser,
            &(region.to_owned(), browser_id.to_owned()),
        )
    }
    async fn agent_code_interpreters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<RegionalService<Page<AgentCodeInterpreterSummary>>> {
        get(&self.agent_code_interpreters, &(region.to_owned(), token))
    }
    async fn agent_code_interpreter(
        &self,
        region: &str,
        code_interpreter_id: &str,
    ) -> Answer<AgentCodeInterpreterDetails> {
        get(
            &self.agent_code_interpreter,
            &(region.to_owned(), code_interpreter_id.to_owned()),
        )
    }
    async fn codebuild_project_names(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        get(&self.codebuild_project_names, &(region.to_owned(), token))
    }
    async fn codebuild_projects(&self, region: &str, names: &[String]) -> Answer<CodeBuildBatch> {
        self.codebuild_batch_sizes.lock().unwrap().push(names.len());
        get(
            &self.codebuild_projects,
            &(region.to_owned(), names.to_vec()),
        )
    }
    async fn dms_replication_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<DmsReplicationInstance>> {
        get(&self.dms_replication_instances, &(region.to_owned(), token))
    }
    async fn emr_clusters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<EmrClusterSummary>> {
        get(&self.emr_clusters, &(region.to_owned(), token))
    }
    async fn emr_cluster(&self, region: &str, cluster_id: &str) -> Answer<EmrClusterDetails> {
        get(
            &self.emr_cluster,
            &(region.to_owned(), cluster_id.to_owned()),
        )
    }
    async fn emr_primary_instances(
        &self,
        region: &str,
        cluster_id: &str,
        collection: EmrInstanceCollection,
        token: Option<String>,
    ) -> Answer<Page<EmrInstance>> {
        get(
            &self.emr_primary_instances,
            &(region.to_owned(), cluster_id.to_owned(), collection, token),
        )
    }
    async fn emr_block_public_access(&self, region: &str) -> Answer<EmrBlockPublicAccess> {
        get(&self.emr_block_public_access, &region.to_owned())
    }
    async fn msk_clusters(&self, region: &str, token: Option<String>) -> Answer<Page<MskCluster>> {
        get(&self.msk_clusters, &(region.to_owned(), token))
    }
    async fn sagemaker_notebook_names(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        get(&self.sagemaker_notebook_names, &(region.to_owned(), token))
    }
    async fn sagemaker_notebook(
        &self,
        region: &str,
        name: &str,
    ) -> Answer<SageMakerNotebookDetails> {
        get(
            &self.sagemaker_notebook,
            &(region.to_owned(), name.to_owned()),
        )
    }
    fn account_id(&self) -> &str {
        ACCOUNT
    }
    fn utc_now(&self) -> DateTime<Utc> {
        self.now_utc
    }
    async fn pause(&self, delay: Duration) {
        *self.waited.lock().unwrap() += delay;
    }
    fn now(&self) -> Instant {
        self.started + *self.waited.lock().unwrap()
    }
}

/// The deadline a run gets: the schedule lease from now.
fn lease() -> Instant {
    Instant::now() + Duration::from_secs(u64::try_from(LEASE_SECONDS).unwrap())
}

/// The settled outcome and coverage of one rule among the evaluations of a run.
fn settle(
    evaluations: Vec<(RuleIdentity, collect::Evaluation)>,
    rule: RuleIdentity,
) -> (Outcome, CoverageState, Vec<CoverageReason>) {
    let now = Utc::now();
    let (rule, evaluation) = evaluations
        .into_iter()
        .find(|(identity, _)| identity.id == rule.id)
        .unwrap();
    let result = collect::result(ACCOUNT, &regions(), rule, evaluation, now, now);
    let coverage = &result.collection().coverage;
    (
        result.outcome(),
        coverage.state(),
        coverage.reasons().to_vec(),
    )
}

/// Runs every test and returns the settled outcome and coverage of one rule.
async fn settled(fake: &Fake, rule: RuleIdentity) -> (Outcome, CoverageState, Vec<CoverageReason>) {
    settled_with(fake, rule, &essential_eight::healthy_settings()).await
}

/// Runs every test with explicit Essential Eight workspace test settings.
async fn settled_with(
    fake: &Fake,
    rule: RuleIdentity,
    settings: &EssentialEightSettings,
) -> (Outcome, CoverageState, Vec<CoverageReason>) {
    let (evaluations, _finished_at) = collect::run_all(
        fake,
        &regions(),
        &PasswordStandard::default(),
        settings,
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    settle(evaluations, rule)
}

async fn outcome(fake: &Fake, rule: RuleIdentity) -> Outcome {
    settled(fake, rule).await.0
}

/// Runs `collect::run_all` across `regions` with `settings` and returns the raw
/// [`collect::Evaluation`] and `finished_at` timestamp for `rule`.
async fn eval_rule_in(
    fake: &Fake,
    regions: &[String],
    settings: &EssentialEightSettings,
    rule: RuleIdentity,
) -> (collect::Evaluation, DateTime<Utc>) {
    let (evaluations, finished_at) = collect::run_all(
        fake,
        regions,
        &PasswordStandard::default(),
        settings,
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    let eval = evaluations
        .into_iter()
        .find(|(identity, _)| identity.id == rule.id)
        .unwrap_or_else(|| panic!("{} evaluation must be emitted by collect::run_all", rule.id))
        .1;
    (eval, finished_at)
}

/// Runs `collect::run_all` across the default test Regions (`EU`, `US`) with `settings` and
/// returns the raw [`collect::Evaluation`] and `finished_at` timestamp for `rule`.
async fn eval_rule(
    fake: &Fake,
    settings: &EssentialEightSettings,
    rule: RuleIdentity,
) -> (collect::Evaluation, DateTime<Utc>) {
    eval_rule_in(fake, &regions(), settings, rule).await
}

/// Builds an untrimmed contract result for `eval` across `regions` and replays its portable
/// receipt offline, returning the replayed [`Outcome`] or any verification error.
fn replay_eval_in(
    fake: &Fake,
    regions: &[String],
    rule: RuleIdentity,
    eval: collect::Evaluation,
    finished_at: DateTime<Utc>,
) -> std::io::Result<Outcome> {
    let check = collect::result(ACCOUNT, regions, rule, eval, fake.now_utc, finished_at);
    replayed(serde_json::to_value(&check).unwrap(), rule.check_prefix)
        .map(|verified| verified.outcome)
}

/// Builds an untrimmed contract result for `eval` across the default test Regions (`EU`, `US`)
/// and replays its portable receipt offline.
fn replay_eval(
    fake: &Fake,
    rule: RuleIdentity,
    eval: collect::Evaluation,
    finished_at: DateTime<Utc>,
) -> std::io::Result<Outcome> {
    replay_eval_in(fake, &regions(), rule, eval, finished_at)
}

#[tokio::test]
async fn every_test_passes_on_a_healthy_account() {
    let fake = healthy();
    let (evaluations, _finished_at) = collect::run_all(
        &fake,
        &regions(),
        &PasswordStandard::default(),
        &essential_eight::healthy_settings(),
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    for rule in rules::ALL {
        assert_eq!(
            settle(evaluations.clone(), rule),
            (Outcome::Passed, CoverageState::Complete, Vec::new()),
            "{}",
            rule.id
        );
    }
}

#[tokio::test]
async fn s3_block_public_access_needs_all_four_settings() {
    let mut fake = healthy();
    fake.public_access = Ok(Some(PublicAccessBlock {
        block_public_acls: true,
        ignore_public_acls: true,
        block_public_policy: false,
        restrict_public_buckets: true,
    }));
    assert_eq!(
        outcome(&fake, rules::S3_PUBLIC_ACCESS).await,
        Outcome::Failed
    );
    fake.public_access = Ok(None);
    assert_eq!(
        outcome(&fake, rules::S3_PUBLIC_ACCESS).await,
        Outcome::Failed
    );
    fake.public_access = Err(CallError::Denied);
    assert_eq!(
        settled(&fake, rules::S3_PUBLIC_ACCESS).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Unknown,
            vec![CoverageReason::MissingPermission]
        )
    );
}

#[tokio::test]
async fn a_stopped_trail_fails_and_an_unread_region_leaves_cloudtrail_unproven() {
    let mut fake = healthy();
    fake.status.insert(
        MULTI.to_owned(),
        Ok(TrailStatus {
            logging: false,
            delivery_error: None,
        }),
    );
    assert_eq!(outcome(&fake, rules::CLOUDTRAIL).await, Outcome::Failed);

    let mut fake = healthy();
    fake.status.insert(
        MULTI.to_owned(),
        Ok(TrailStatus {
            logging: true,
            delivery_error: Some("AccessDenied".to_owned()),
        }),
    );
    assert_eq!(outcome(&fake, rules::CLOUDTRAIL).await, Outcome::Failed);

    let mut fake = healthy();
    fake.trails.insert(US.to_owned(), Err(CallError::Denied));
    assert_eq!(
        settled(&fake, rules::CLOUDTRAIL).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
}

#[tokio::test]
async fn a_regional_trail_covers_only_its_region_and_cloudtrail_needs_a_multi_region_trail() {
    let mut fake = healthy();
    let regional = Trail {
        arn: REGIONAL.to_owned(),
        name: "eu-only".to_owned(),
        home_region: EU.to_owned(),
        multi_region: false,
        organization: false,
        log_file_validation_enabled: Some(true),
        s3_bucket_name: Some(CLOUDTRAIL_BUCKET.to_owned()),
        cloudwatch_logs_log_group_arn: None,
    };
    fake.trails.insert(EU.to_owned(), Ok(vec![regional]));
    fake.trails.insert(US.to_owned(), Ok(Vec::new()));
    fake.status.insert(REGIONAL.to_owned(), logging());
    fake.events.insert(
        REGIONAL.to_owned(),
        Ok(ManagementEvents {
            all_read_write: true,
        }),
    );
    assert_eq!(outcome(&fake, rules::CLOUDTRAIL).await, Outcome::Failed);
    let evaluation = collect::cloudtrail(&fake, &regions()).await;
    let us = evaluation
        .facts
        .iter()
        .find(|fact| fact.key == format!("region-{US}"))
        .unwrap();
    assert_eq!(us.detail, "No trail covers this Region.");
}

#[tokio::test]
async fn root_mfa_passes_without_root_credentials_and_fails_without_mfa() {
    let mut fake = healthy();
    fake.report = Ok(CredentialReport {
        root: CredentialRow {
            password_enabled: false,
            mfa_active: false,
            access_key_1_active: false,
            access_key_2_active: false,
        },
        console_passwords: ConsolePasswords::Present,
        users: Vec::new(),
        unread_rows: false,
    });
    fake.summary = Ok(AccountSummary {
        mfa_enabled: Some(false),
        access_keys_present: Some(false),
    });
    assert_eq!(outcome(&fake, rules::ROOT_MFA).await, Outcome::Passed);
    let mut fake = healthy();
    fake.report = Ok(CredentialReport {
        root: CredentialRow {
            password_enabled: true,
            mfa_active: false,
            access_key_1_active: false,
            access_key_2_active: false,
        },
        console_passwords: ConsolePasswords::Present,
        users: Vec::new(),
        unread_rows: false,
    });
    fake.summary = Ok(AccountSummary {
        mfa_enabled: Some(false),
        access_keys_present: Some(false),
    });
    assert_eq!(outcome(&fake, rules::ROOT_MFA).await, Outcome::Failed);
    fake.summary = Ok(AccountSummary {
        mfa_enabled: Some(true),
        access_keys_present: Some(false),
    });
    assert_eq!(
        outcome(&fake, rules::ROOT_MFA).await,
        Outcome::InsufficientEvidence
    );
    fake.report = Err(CallError::NotReady);
    assert_eq!(
        settled(&fake, rules::ROOT_MFA).await.1,
        CoverageState::Unknown
    );
}

#[tokio::test]
async fn an_active_root_access_key_fails() {
    let mut fake = healthy();
    fake.report = Ok(CredentialReport {
        root: CredentialRow {
            password_enabled: true,
            mfa_active: true,
            access_key_1_active: false,
            access_key_2_active: true,
        },
        console_passwords: ConsolePasswords::Present,
        users: Vec::new(),
        unread_rows: false,
    });
    fake.summary = Ok(AccountSummary {
        mfa_enabled: Some(true),
        access_keys_present: Some(true),
    });
    assert_eq!(
        outcome(&fake, rules::ROOT_ACCESS_KEYS).await,
        Outcome::Failed
    );
    fake.summary = Ok(AccountSummary {
        mfa_enabled: Some(true),
        access_keys_present: Some(false),
    });
    assert_eq!(
        outcome(&fake, rules::ROOT_ACCESS_KEYS).await,
        Outcome::InsufficientEvidence
    );
    fake.summary = Err(CallError::Denied);
    assert_eq!(
        settled(&fake, rules::ROOT_ACCESS_KEYS).await.2,
        vec![CoverageReason::MissingPermission]
    );
}

#[tokio::test]
async fn the_password_policy_is_compared_with_the_standard() {
    let mut fake = healthy();
    fake.policy = Ok(Some(PasswordPolicy {
        require_uppercase: true,
        require_lowercase: true,
        require_symbols: true,
        require_numbers: true,
        minimum_length: Some(14),
        reuse_prevention: Some(5),
        max_age_days: Some(90),
    }));
    assert_eq!(
        outcome(&fake, rules::PASSWORD_POLICY).await,
        Outcome::Failed
    );
    fake.policy = Ok(None);
    assert_eq!(
        outcome(&fake, rules::PASSWORD_POLICY).await,
        Outcome::Failed
    );
    fake.policy = Err(CallError::Throttled);
    assert_eq!(
        settled(&fake, rules::PASSWORD_POLICY).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Unknown,
            vec![CoverageReason::RateLimit]
        )
    );
    let mut fake = healthy();
    fake.report = Ok(CredentialReport {
        root: CredentialRow {
            password_enabled: true,
            mfa_active: true,
            access_key_1_active: false,
            access_key_2_active: false,
        },
        console_passwords: ConsolePasswords::Absent,
        users: Vec::new(),
        unread_rows: false,
    });
    fake.policy = Ok(None);
    assert_eq!(
        outcome(&fake, rules::PASSWORD_POLICY).await,
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn guardduty_off_is_insufficient_never_failed_and_its_listing_is_paged() {
    let mut fake = healthy();
    fake.detectors
        .insert((US.to_owned(), None), page(Vec::new()));
    assert_eq!(
        settled(&fake, rules::GUARDDUTY).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Complete,
            Vec::new()
        )
    );
    let mut fake = healthy();
    fake.guardduty_detector.insert(
        (US.to_owned(), format!("detector-{US}")),
        Ok(GuardDutyDetector {
            id: format!("detector-{US}"),
            status: Some("DISABLED".to_owned()),
            features: Vec::new(),
        }),
    );
    fake.detectors.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![format!("detector-{US}")],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.detectors.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        page(vec!["detector-second".to_owned()]),
    );
    fake.guardduty_detector.insert(
        (US.to_owned(), "detector-second".to_owned()),
        Ok(GuardDutyDetector {
            id: "detector-second".to_owned(),
            status: Some("ENABLED".to_owned()),
            features: Vec::new(),
        }),
    );
    assert_eq!(outcome(&fake, rules::GUARDDUTY).await, Outcome::Passed);
    fake.detectors.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::GUARDDUTY).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );
}

#[tokio::test]
async fn a_listing_whose_token_repeats_is_a_gap_not_a_loop() {
    let mut fake = healthy();
    fake.analyzers.insert(
        (EU.to_owned(), None),
        Ok(Page {
            items: Vec::new(),
            next: Some("same".to_owned()),
        }),
    );
    fake.analyzers.insert(
        (EU.to_owned(), Some("same".to_owned())),
        Ok(Page {
            items: Vec::new(),
            next: Some("same".to_owned()),
        }),
    );
    assert_eq!(
        settled(&fake, rules::ACCESS_ANALYZER).await.1,
        CoverageState::Partial
    );
}

#[tokio::test]
async fn ebs_encryption_off_in_one_region_fails() {
    let mut fake = healthy();
    fake.ebs.insert(US.to_owned(), Ok(false));
    assert_eq!(outcome(&fake, rules::EBS_ENCRYPTION).await, Outcome::Failed);
    let mut fake = healthy();
    fake.ebs.insert(US.to_owned(), Err(CallError::Denied));
    assert_eq!(
        settled(&fake, rules::EBS_ENCRYPTION).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
}

#[tokio::test]
async fn access_analyzer_needs_an_active_external_analyzer() {
    let mut fake = healthy();
    fake.analyzers.insert(
        (US.to_owned(), None),
        page(vec![Analyzer {
            name: "unused-access".to_owned(),
            kind: AnalyzerKind::Other,
            status: AnalyzerStatus::Active,
        }]),
    );
    assert_eq!(
        outcome(&fake, rules::ACCESS_ANALYZER).await,
        Outcome::Failed
    );
    fake.analyzers.insert(
        (US.to_owned(), None),
        page(vec![Analyzer {
            name: "external-access".to_owned(),
            kind: AnalyzerKind::ExternalAccess,
            status: AnalyzerStatus::Creating,
        }]),
    );
    assert_eq!(
        outcome(&fake, rules::ACCESS_ANALYZER).await,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn a_config_recorder_that_stopped_fails() {
    let mut fake = healthy();
    let mut stopped = recorder();
    if let Some(recorder) = stopped.recorder.as_mut() {
        recorder.recording = false;
    }
    fake.config.insert(US.to_owned(), Ok(stopped));
    assert_eq!(
        outcome(&fake, rules::CONFIG_RECORDER).await,
        Outcome::Failed
    );
    fake.config.insert(
        US.to_owned(),
        Ok(ConfigState {
            recorder: None,
            delivery_channel: false,
        }),
    );
    assert_eq!(
        outcome(&fake, rules::CONFIG_RECORDER).await,
        Outcome::Failed
    );
    let mut subset = recorder();
    if let Some(recorder) = subset.recorder.as_mut() {
        recorder.all_supported = false;
    }
    fake.config.insert(US.to_owned(), Ok(subset));
    assert_eq!(
        outcome(&fake, rules::CONFIG_RECORDER).await,
        Outcome::InsufficientEvidence
    );
    fake.config.insert(US.to_owned(), Err(CallError::Denied));
    assert_eq!(
        settled(&fake, rules::CONFIG_RECORDER).await.1,
        CoverageState::Partial
    );
}

/// Only a recorder whose last status is Failure fails; one that has not reported a result yet
/// (Pending, NotApplicable or anything else) is insufficient evidence.
#[tokio::test]
async fn a_recorder_fails_only_on_a_failed_last_status() {
    for (last_status, expected) in [
        (RecorderLastStatus::Success, Outcome::Passed),
        (RecorderLastStatus::Failure, Outcome::Failed),
        (RecorderLastStatus::NoResult, Outcome::InsufficientEvidence),
    ] {
        let mut fake = healthy();
        let mut state = recorder();
        if let Some(recorder) = state.recorder.as_mut() {
            recorder.last_status = last_status;
        }
        fake.config.insert(EU.to_owned(), Ok(state));
        assert_eq!(
            outcome(&fake, rules::CONFIG_RECORDER).await,
            expected,
            "{last_status:?}"
        );
    }
}

#[tokio::test]
async fn security_hub_off_is_insufficient_never_failed() {
    let mut fake = healthy();
    fake.hub.insert(US.to_owned(), Ok(false));
    assert_eq!(
        outcome(&fake, rules::SECURITY_HUB).await,
        Outcome::InsufficientEvidence
    );
    let mut fake = healthy();
    fake.standards
        .insert((US.to_owned(), None), page(vec![StandardStatus::NotReady]));
    assert_eq!(
        outcome(&fake, rules::SECURITY_HUB).await,
        Outcome::InsufficientEvidence
    );
    let mut fake = healthy();
    fake.hub.insert(US.to_owned(), Err(CallError::Denied));
    assert_eq!(
        settled(&fake, rules::SECURITY_HUB).await.2,
        vec![CoverageReason::MissingPermission]
    );
}

#[tokio::test]
async fn the_credential_report_requested_first_is_read_once_iam_completes_it() {
    let mut fake = healthy();
    fake.requested = Ok(false);
    fake.report_ready_after = 2;
    for rule in [
        rules::ROOT_MFA,
        rules::ROOT_ACCESS_KEYS,
        rules::PASSWORD_POLICY,
        rules::CONSOLE_USERS_MFA,
        rules::ADMIN_USERS_MFA,
    ] {
        *fake.report_checks.lock().unwrap() = 0;
        assert_eq!(settled(&fake, rule).await.0, Outcome::Passed, "{}", rule.id);
        assert_eq!(*fake.report_checks.lock().unwrap(), 3, "{}", rule.id);
    }
    assert!(*fake.waited.lock().unwrap() > Duration::ZERO);
}

#[tokio::test]
async fn a_report_still_generating_when_the_lease_ends_leaves_only_its_tests_unproven() {
    let mut fake = healthy();
    fake.requested = Ok(false);
    fake.report_ready_after = usize::MAX;
    let regions = regions();
    let (evaluations, finished_at) = collect::run_all(
        &fake,
        &regions,
        &PasswordStandard::default(),
        &essential_eight::healthy_settings(),
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        fake.started + Duration::from_secs(u64::try_from(LEASE_SECONDS).unwrap()),
    )
    .await;
    assert_eq!(evaluations.len(), rules::ALL.len());
    for (rule, evaluation) in evaluations {
        let result = collect::result(
            ACCOUNT,
            &regions,
            rule,
            evaluation,
            fake.now_utc,
            finished_at,
        );
        let expected = if [
            rules::ROOT_MFA,
            rules::ROOT_ACCESS_KEYS,
            rules::PASSWORD_POLICY,
            rules::CONSOLE_USERS_MFA,
            rules::ADMIN_USERS_MFA,
        ]
        .iter()
        .any(|report| report.id == rule.id)
        {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        };
        assert_eq!(result.outcome(), expected, "{}", rule.id);
    }
    let waited = *fake.waited.lock().unwrap();
    assert!(waited > Duration::ZERO);
    assert!(waited < Duration::from_secs(u64::try_from(LEASE_SECONDS).unwrap()));
}

/// A user's row the credential report could not parse leaves the password test unproven,
/// never not applicable, and the root tests keep their results.
#[tokio::test]
async fn an_unreadable_user_row_leaves_only_the_password_test_unproven() {
    let mut fake = healthy();
    if let Ok(report) = fake.report.as_mut() {
        report.console_passwords = ConsolePasswords::Unknown;
    }
    assert_eq!(
        settled(&fake, rules::PASSWORD_POLICY).await.0,
        Outcome::InsufficientEvidence
    );
    assert_eq!(outcome(&fake, rules::ROOT_MFA).await, Outcome::Passed);
    assert_eq!(
        outcome(&fake, rules::ROOT_ACCESS_KEYS).await,
        Outcome::Passed
    );
}

/// The evaluation of one rule before the coverage rule settles it, with its facts.
async fn evaluated(fake: &Fake, rule: RuleIdentity) -> collect::Evaluation {
    evaluated_in(fake, rule, &regions()).await
}

/// The evaluation of one rule in `regions` before the coverage rule settles it, with its facts.
async fn evaluated_in(fake: &Fake, rule: RuleIdentity, regions: &[String]) -> collect::Evaluation {
    collect::run_all(
        fake,
        regions,
        &PasswordStandard::default(),
        &essential_eight::healthy_settings(),
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await
    .0
    .into_iter()
    .find(|(identity, _)| identity.id == rule.id)
    .unwrap()
    .1
}

fn details(evaluation: &collect::Evaluation) -> String {
    evaluation
        .facts
        .iter()
        .map(|fact| fact.detail.as_str())
        .collect::<Vec<_>>()
        .join(" | ")
}

fn with_report_users(fake: &mut Fake, users: Vec<UserCredentials>) {
    if let Ok(report) = fake.report.as_mut() {
        report.users = users;
    }
}

#[tokio::test]
async fn a_console_user_without_mfa_fails_and_names_the_user() {
    let mut fake = healthy();
    with_report_users(
        &mut fake,
        vec![console_user("priya", true), console_user("ops-bot", false)],
    );
    let evaluation = evaluated(&fake, rules::CONSOLE_USERS_MFA).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(
        evaluation
            .facts
            .iter()
            .any(|fact| fact.key == "user-ops-bot" && fact.detail.contains("MFA active: no")),
        "{}",
        details(&evaluation)
    );
    assert!(evaluation.facts.iter().all(|fact| fact.key != "user-priya"));

    // A user without a console password is not in scope, MFA or not.
    let mut no_password = console_user("ci", false);
    no_password.password_enabled = false;
    with_report_users(&mut fake, vec![console_user("priya", true), no_password]);
    assert_eq!(
        settled(&fake, rules::CONSOLE_USERS_MFA).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    with_report_users(&mut fake, Vec::new());
    assert_eq!(
        outcome(&fake, rules::CONSOLE_USERS_MFA).await,
        Outcome::Passed
    );
}

/// A row the report could not parse leaves the test unproven, but a user already found
/// without MFA still fails.
#[tokio::test]
async fn an_unread_row_leaves_console_mfa_unproven_unless_a_user_already_fails() {
    let mut fake = healthy();
    if let Ok(report) = fake.report.as_mut() {
        report.unread_rows = true;
    }
    assert_eq!(
        settled(&fake, rules::CONSOLE_USERS_MFA).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    if let Ok(report) = fake.report.as_mut() {
        report.users.push(console_user("ops-bot", false));
    }
    assert_eq!(
        settled(&fake, rules::CONSOLE_USERS_MFA).await.0,
        Outcome::Failed
    );

    // A denied report is insufficient evidence that names the call.
    fake.report = Err(CallError::Denied);
    assert_eq!(
        settled(&fake, rules::CONSOLE_USERS_MFA).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Unknown,
            vec![CoverageReason::MissingPermission]
        )
    );
    assert!(
        details(&evaluated(&fake, rules::CONSOLE_USERS_MFA).await)
            .contains("IAM GetCredentialReport was denied")
    );
}

#[tokio::test]
async fn an_administrator_through_a_group_without_mfa_fails() {
    let mut fake = healthy();
    let mut dana = principal("dana", &[], Vec::new());
    dana.groups = vec!["platform-admins".to_owned()];
    let mut items = authorization();
    items.push(Authorization::User(dana));
    items.push(Authorization::Group(principal(
        "platform-admins",
        &[],
        vec![inline("break-glass", EVERYTHING)],
    )));
    fake.authorization = HashMap::from([(None, page(items))]);
    with_report_users(
        &mut fake,
        vec![
            console_user("priya", true),
            console_user("arjun", false),
            console_user("dana", false),
        ],
    );
    let evaluation = evaluated(&fake, rules::ADMIN_USERS_MFA).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    let dana = evaluation
        .facts
        .iter()
        .find(|fact| fact.key == "user-dana")
        .unwrap();
    assert!(
        dana.detail
            .contains("inline policy break-glass (group platform-admins)")
    );
    assert!(dana.detail.contains("MFA active: no"));
    // Arjun has no MFA but is no administrator, so he is not in this test.
    assert!(evaluation.facts.iter().all(|fact| fact.key != "user-arjun"));

    with_report_users(
        &mut fake,
        vec![console_user("priya", true), console_user("dana", true)],
    );
    assert_eq!(
        outcome(&fake, rules::ADMIN_USERS_MFA).await,
        Outcome::Passed
    );

    // An administrator the report does not list yet is unproven, never a pass.
    with_report_users(&mut fake, vec![console_user("priya", true)]);
    assert_eq!(
        settled(&fake, rules::ADMIN_USERS_MFA).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
}

/// A user whose policy cannot be read might be an administrator: the test is unproven, and
/// a denied listing names the call.
#[tokio::test]
async fn an_unreadable_policy_leaves_administrator_mfa_unproven() {
    let mut fake = healthy();
    let mut items = authorization();
    items.retain(
        |item| !matches!(item, Authorization::Policy(policy) if policy.arn == READ_REPORTS),
    );
    items.push(Authorization::Policy(ManagedPolicy {
        arn: READ_REPORTS.to_owned(),
        name: "read-reports".to_owned(),
        attachment_count: Some(1),
        document: Some("{\"Statement\": [".to_owned()),
    }));
    fake.authorization = HashMap::from([(None, page(items))]);
    let evaluation = evaluated(&fake, rules::ADMIN_USERS_MFA).await;
    assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
    assert!(details(&evaluation).contains("read-reports could not be read"));

    fake.authorization = HashMap::from([(None, Err(CallError::Throttled))]);
    for rule in [rules::ADMIN_USERS_MFA, rules::FULL_ADMIN_POLICIES] {
        assert_eq!(
            settled(&fake, rule).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Unknown,
                vec![CoverageReason::RateLimit]
            ),
            "{}",
            rule.id
        );
        assert!(
            details(&evaluated(&fake, rule).await)
                .contains("IAM GetAccountAuthorizationDetails was rate limited")
        );
    }
}

/// The second page of the authorization details is read: an administrator listed only there
/// still fails.
#[tokio::test]
async fn the_authorization_details_are_read_to_the_last_page() {
    let mut fake = healthy();
    fake.authorization = HashMap::from([
        (
            None,
            Ok(Page {
                items: authorization(),
                next: Some("page-2".to_owned()),
            }),
        ),
        (
            Some("page-2".to_owned()),
            page(vec![Authorization::User(principal(
                "sam",
                &[ADMINISTRATOR_ACCESS],
                Vec::new(),
            ))]),
        ),
    ]);
    with_report_users(
        &mut fake,
        vec![console_user("priya", true), console_user("sam", false)],
    );
    assert_eq!(
        outcome(&fake, rules::ADMIN_USERS_MFA).await,
        Outcome::Failed
    );

    // A page that fails after the first is a gap, never the end of the listing.
    fake.authorization
        .insert(Some("page-2".to_owned()), Err(CallError::Unavailable));
    assert_eq!(
        settled(&fake, rules::FULL_ADMIN_POLICIES).await.0,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn a_custom_policy_that_allows_everything_fails_and_names_who_uses_it() {
    // AWS managed AdministratorAccess is not a custom policy.
    let fake = healthy();
    assert_eq!(
        settled(&fake, rules::FULL_ADMIN_POLICIES).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );

    let mut fake = healthy();
    let mut items = authorization();
    items.push(managed(
        "arn:aws:iam::111122223333:policy/ops-everything",
        "ops-everything",
        1,
        EVERYTHING,
    ));
    items.push(Authorization::Role(principal(
        "ops",
        &["arn:aws:iam::111122223333:policy/ops-everything"],
        Vec::new(),
    )));
    fake.authorization = HashMap::from([(None, page(items.clone()))]);
    let evaluation = evaluated(&fake, rules::FULL_ADMIN_POLICIES).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    let policy = evaluation
        .facts
        .iter()
        .find(|fact| fact.key == "policy/ops-everything")
        .unwrap();
    assert!(policy.detail.contains("Statement 1 (Everything)"));
    assert!(policy.detail.contains("role ops"));

    // The same policy attached to nobody is not in use.
    items.retain(|item| !matches!(item, Authorization::Role(role) if role.name == "ops"));
    items.retain(
        |item| !matches!(item, Authorization::Policy(policy) if policy.name == "ops-everything"),
    );
    items.push(managed(
        "arn:aws:iam::111122223333:policy/ops-everything",
        "ops-everything",
        0,
        EVERYTHING,
    ));
    fake.authorization = HashMap::from([(None, page(items.clone()))]);
    assert_eq!(
        outcome(&fake, rules::FULL_ADMIN_POLICIES).await,
        Outcome::Passed
    );

    // An inline policy of a role that allows everything fails.
    items.push(Authorization::Role(principal(
        "legacy",
        &[],
        vec![inline("legacy-admin", EVERYTHING)],
    )));
    fake.authorization = HashMap::from([(None, page(items.clone()))]);
    let evaluation = evaluated(&fake, rules::FULL_ADMIN_POLICIES).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(
        evaluation
            .facts
            .iter()
            .any(|fact| fact.key == "inline/role/legacy/legacy-admin")
    );

    // An inline policy that cannot be parsed leaves the test unproven, never a pass.
    items.pop();
    items.push(Authorization::Role(principal(
        "legacy",
        &[],
        vec![inline("legacy-admin", "")],
    )));
    fake.authorization = HashMap::from([(None, page(items))]);
    assert_eq!(
        settled(&fake, rules::FULL_ADMIN_POLICIES).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
}

/// IAM allows `-` in role and policy names, so a role and its inline policy never share an
/// observation key with another pair whose names join to the same text.
#[tokio::test]
async fn hyphenated_role_and_policy_names_keep_their_observation_keys_apart() {
    let mut fake = healthy();
    let mut items = authorization();
    items.push(Authorization::Role(principal(
        "ops-admin",
        &[],
        vec![inline("root", EVERYTHING)],
    )));
    items.push(Authorization::Role(principal(
        "ops",
        &[],
        vec![inline("admin-root", EVERYTHING)],
    )));
    fake.authorization = HashMap::from([(None, page(items))]);
    let now = Utc::now();
    let check = collect::result(
        ACCOUNT,
        &regions(),
        rules::FULL_ADMIN_POLICIES,
        evaluated(&fake, rules::FULL_ADMIN_POLICIES).await,
        now,
        now,
    );
    assert_eq!(check.outcome(), Outcome::Failed);
    let keys: Vec<&str> = check
        .observations()
        .iter()
        .map(|observation| observation.key.as_str())
        .collect();
    let distinct: std::collections::HashSet<&str> = keys.iter().copied().collect();
    assert_eq!(keys.len(), 3, "{keys:?}");
    assert_eq!(distinct.len(), keys.len(), "{keys:?}");
}

/// A customer managed policy a principal holds is checked whatever its attachment count
/// says, and one a principal holds that the listing left out is unread, never a pass.
#[tokio::test]
async fn a_policy_a_principal_holds_is_checked_and_one_left_out_is_unread() {
    const OPS_EVERYTHING: &str = "arn:aws:iam::111122223333:policy/ops-everything";
    let mut fake = healthy();
    let mut items = authorization();
    items.push(managed(OPS_EVERYTHING, "ops-everything", 0, EVERYTHING));
    items.push(Authorization::Role(principal(
        "ops",
        &[OPS_EVERYTHING],
        Vec::new(),
    )));
    fake.authorization = HashMap::from([(None, page(items))]);
    assert_eq!(
        outcome(&fake, rules::FULL_ADMIN_POLICIES).await,
        Outcome::Failed
    );

    let mut items = authorization();
    items.push(Authorization::Role(principal(
        "ops",
        &[OPS_EVERYTHING],
        Vec::new(),
    )));
    fake.authorization = HashMap::from([(None, page(items))]);
    assert_eq!(
        settled(&fake, rules::FULL_ADMIN_POLICIES).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    assert!(
        details(&evaluated(&fake, rules::FULL_ADMIN_POLICIES).await).contains("ops-everything")
    );
}

/// A customer managed policy that allows everything and that IAM listed without its
/// attachment count, held by no principal the listing names, might be in use: unproven,
/// never a pass.
#[tokio::test]
async fn a_full_admin_policy_without_its_attachment_count_is_unproven() {
    let mut fake = healthy();
    let mut items = authorization();
    items.push(Authorization::Policy(ManagedPolicy {
        arn: "arn:aws:iam::111122223333:policy/ops-everything".to_owned(),
        name: "ops-everything".to_owned(),
        attachment_count: None,
        document: Some(EVERYTHING.to_owned()),
    }));
    fake.authorization = HashMap::from([(None, page(items))]);
    assert_eq!(
        settled(&fake, rules::FULL_ADMIN_POLICIES).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    assert!(
        details(&evaluated(&fake, rules::FULL_ADMIN_POLICIES).await).contains("ops-everything")
    );
}

/// A denied GenerateCredentialReport is named as the call that failed, not the report read
/// the run never reached.
#[tokio::test]
async fn a_denied_report_request_names_generate_credential_report() {
    let mut fake = healthy();
    fake.requested = Err(CallError::Denied);
    for rule in [
        rules::ROOT_MFA,
        rules::CONSOLE_USERS_MFA,
        rules::ADMIN_USERS_MFA,
    ] {
        let evaluation = evaluated(&fake, rule).await;
        assert!(
            details(&evaluation).contains("IAM GenerateCredentialReport was denied"),
            "{}: {}",
            rule.id,
            details(&evaluation)
        );
    }
}

/// Degraded IAM reads keep their evidence honest: a policy IAM listed without its name is
/// named by its ARN, and no summary says "none" while a row or a policy could not be read.
#[tokio::test]
async fn degraded_iam_reads_name_the_policy_and_claim_no_count_they_could_not_read() {
    const OPS_EVERYTHING: &str = "arn:aws:iam::111122223333:policy/ops-everything";
    let mut fake = healthy();
    let mut items = authorization();
    items.push(managed(OPS_EVERYTHING, "", 1, EVERYTHING));
    items.push(Authorization::Role(principal(
        "ops",
        &[OPS_EVERYTHING],
        Vec::new(),
    )));
    fake.authorization = HashMap::from([(None, page(items))]);
    let evaluation = evaluated(&fake, rules::FULL_ADMIN_POLICIES).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(
        evaluation
            .facts
            .iter()
            .any(|fact| fact.label.ends_with(" ops-everything")),
        "{:?}",
        evaluation.facts
    );

    let mut fake = healthy();
    if let Ok(report) = fake.report.as_mut() {
        report.users = Vec::new();
        report.unread_rows = true;
    }
    let evaluation = evaluated(&fake, rules::CONSOLE_USERS_MFA).await;
    assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
    assert!(
        !evaluation.facts[0]
            .detail
            .starts_with("No IAM user has a console password"),
        "{}",
        evaluation.facts[0].detail
    );

    let mut fake = healthy();
    fake.authorization = HashMap::from([(
        None,
        page(vec![
            Authorization::User(principal("arjun", &[READ_REPORTS], Vec::new())),
            managed(READ_REPORTS, "read-reports", 1, "{\"Statement\": ["),
        ]),
    )]);
    let evaluation = evaluated(&fake, rules::ADMIN_USERS_MFA).await;
    assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
    let summary = &evaluation.facts[0];
    assert_eq!(summary.key, "administrators");
    assert!(
        !summary.detail.contains("none holds administrator rights"),
        "{}",
        summary.detail
    );
}

fn region_fact<'a>(evaluation: &'a collect::Evaluation, region: &str) -> &'a str {
    evaluation
        .facts
        .iter()
        .find(|fact| fact.key == format!("region-{region}"))
        .map(|fact| fact.detail.as_str())
        .unwrap()
}

#[tokio::test]
async fn ssh_open_to_the_internet_fails_and_names_the_group_and_its_instance() {
    let mut fake = healthy();
    fake.group_rules.insert(
        (US.to_owned(), None),
        page(vec![ingress("sgr-0ssh00000000000003", 22, 22, "0.0.0.0/0")]),
    );
    fake.interfaces.insert(
        (US.to_owned(), WEB_GROUP.to_owned()),
        page(vec![NetworkInterface {
            id: "eni-0123456789abcdef0".to_owned(),
            instance: Some("i-0123456789abcdef0".to_owned()),
        }]),
    );
    let evaluation = evaluated(&fake, rules::ADMIN_PORTS).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    let us = region_fact(&evaluation, US);
    assert!(us.contains(WEB_GROUP), "{us}");
    assert!(us.contains("tcp port 22 from 0.0.0.0/0"), "{us}");
    assert!(us.contains("instance i-0123456789abcdef0"), "{us}");
    assert!(region_fact(&evaluation, EU).starts_with("No security group rule"));
    // Port 22 is also on the high-risk list.
    assert_eq!(
        outcome(&fake, rules::HIGH_RISK_PORTS).await,
        Outcome::Failed
    );

    // When the group's network interfaces cannot be read the open rule still fails, and the
    // result says what was not read.
    fake.interfaces.insert(
        (US.to_owned(), WEB_GROUP.to_owned()),
        Err(CallError::Denied),
    );
    let evaluation = evaluated(&fake, rules::ADMIN_PORTS).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(region_fact(&evaluation, US).contains("EC2 DescribeNetworkInterfaces was denied"));
}

#[tokio::test]
async fn a_database_port_open_over_ipv6_fails_only_the_high_risk_test() {
    let mut fake = healthy();
    let mut mysql = ingress("sgr-0mysql0000000000004", 3306, 3306, "0.0.0.0/0");
    mysql.cidr_ipv4 = None;
    mysql.cidr_ipv6 = Some("::/0".to_owned());
    fake.group_rules
        .insert((EU.to_owned(), None), page(vec![mysql]));
    assert_eq!(outcome(&fake, rules::ADMIN_PORTS).await, Outcome::Passed);
    let evaluation = evaluated(&fake, rules::HIGH_RISK_PORTS).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(region_fact(&evaluation, EU).contains("port 3306 from ::/0"));
}

/// A Region whose security group rules could not be read leaves both port tests unproven,
/// never passed, and names the call and the Region.
#[tokio::test]
async fn an_unread_region_leaves_the_port_tests_unproven() {
    let mut fake = healthy();
    fake.group_rules
        .insert((EU.to_owned(), None), Err(CallError::Denied));
    for rule in [rules::ADMIN_PORTS, rules::HIGH_RISK_PORTS] {
        assert_eq!(
            settled(&fake, rule).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::MissingPermission]
            ),
            "{}",
            rule.id
        );
        let evaluation = evaluated(&fake, rule).await;
        assert_eq!(evaluation.unread, vec![EU.to_owned()]);
        assert!(region_fact(&evaluation, EU).contains("EC2 DescribeSecurityGroupRules was denied"));
    }
}

#[tokio::test]
async fn an_attached_unencrypted_volume_fails_and_a_detached_one_is_ignored() {
    let mut fake = healthy();
    fake.volumes.insert(
        (US.to_owned(), None),
        page(vec![volume("vol-0bbbbccccddddeeee", true, Some(false))]),
    );
    let evaluation = evaluated(&fake, rules::VOLUMES_ENCRYPTED).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(
        region_fact(&evaluation, US)
            .contains("vol-0bbbbccccddddeeee (instance i-0123456789abcdef0)")
    );

    // EC2 not saying whether an attached volume is encrypted is unproven, never a pass.
    fake.volumes.insert(
        (US.to_owned(), None),
        page(vec![volume("vol-0bbbbccccddddeeee", true, None)]),
    );
    assert_eq!(
        outcome(&fake, rules::VOLUMES_ENCRYPTED).await,
        Outcome::InsufficientEvidence
    );

    // A listing that stops before its last page is a gap.
    fake.volumes.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![volume("vol-0f1e2d3c4b5a69788", true, Some(true))],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.volumes.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::VOLUMES_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );
}

#[tokio::test]
async fn a_public_snapshot_or_sharing_not_fully_blocked_fails() {
    let mut fake = healthy();
    fake.snapshots.insert(
        (US.to_owned(), None),
        page(vec!["snap-0123456789abcdef0".to_owned()]),
    );
    let evaluation = evaluated(&fake, rules::PUBLIC_SNAPSHOTS).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(region_fact(&evaluation, US).contains("snap-0123456789abcdef0"));

    for state in [
        BlockPublicAccess::BlockNewSharing,
        BlockPublicAccess::Unblocked,
    ] {
        let mut fake = healthy();
        fake.snapshot_state.insert(EU.to_owned(), Ok(state.clone()));
        assert_eq!(
            outcome(&fake, rules::PUBLIC_SNAPSHOTS).await,
            Outcome::Failed,
            "{state:?}"
        );
    }

    // A state EC2 does not document is unproven.
    let mut fake = healthy();
    fake.snapshot_state.insert(
        EU.to_owned(),
        Ok(BlockPublicAccess::Unknown("block-some-sharing".to_owned())),
    );
    assert_eq!(
        outcome(&fake, rules::PUBLIC_SNAPSHOTS).await,
        Outcome::InsufficientEvidence
    );

    // A denied listing is unproven while sharing is blocked, and still fails when it is not.
    let mut fake = healthy();
    fake.snapshots
        .insert((EU.to_owned(), None), Err(CallError::Denied));
    assert_eq!(
        outcome(&fake, rules::PUBLIC_SNAPSHOTS).await,
        Outcome::InsufficientEvidence
    );
    let evaluation = evaluated(&fake, rules::PUBLIC_SNAPSHOTS).await;
    assert!(region_fact(&evaluation, EU).contains("EC2 DescribeSnapshots was denied"));
    fake.snapshot_state
        .insert(EU.to_owned(), Ok(BlockPublicAccess::Unblocked));
    assert_eq!(
        outcome(&fake, rules::PUBLIC_SNAPSHOTS).await,
        Outcome::Failed
    );
}

#[tokio::test]
async fn a_public_ami_or_unblocked_ami_sharing_fails() {
    let mut fake = healthy();
    fake.images.insert(
        (EU.to_owned(), None),
        page(vec!["ami-0123456789abcdef0".to_owned()]),
    );
    let evaluation = evaluated(&fake, rules::PUBLIC_IMAGES).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(region_fact(&evaluation, EU).contains("ami-0123456789abcdef0"));

    let mut fake = healthy();
    fake.image_state
        .insert(US.to_owned(), Ok(BlockPublicAccess::Unblocked));
    assert_eq!(outcome(&fake, rules::PUBLIC_IMAGES).await, Outcome::Failed);

    fake.image_state
        .insert(US.to_owned(), Err(CallError::Throttled));
    assert_eq!(
        settled(&fake, rules::PUBLIC_IMAGES).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );
    assert!(
        region_fact(&evaluated(&fake, rules::PUBLIC_IMAGES).await, US)
            .contains("EC2 GetImageBlockPublicAccessState was rate limited")
    );
}

/// EC2 DescribeVolumes, DescribeSnapshots and DescribeImages listings are read across every
/// NextToken, even across an empty page; a finding on a later page fails the test, and a page
/// that fails or repeats a token leaves a coverage gap.
#[tokio::test]
async fn ec2_volume_snapshot_and_ami_listings_are_read_to_their_last_page() {
    // Volumes: 3 pages with an empty middle page pass when all attached volumes are encrypted,
    // fail when an unencrypted attached volume appears on the last page, and report a gap when
    // a later page is rate limited or repeats its token.
    let mut fake = healthy();
    fake.volumes.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![volume("vol-0page1000000000001", true, Some(true))],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.volumes.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Ok(Page {
            items: Vec::new(),
            next: Some("page-3".to_owned()),
        }),
    );
    fake.volumes.insert(
        (US.to_owned(), Some("page-3".to_owned())),
        page(vec![volume("vol-0page3000000000003", true, Some(true))]),
    );
    assert_eq!(
        outcome(&fake, rules::VOLUMES_ENCRYPTED).await,
        Outcome::Passed
    );

    fake.volumes.insert(
        (US.to_owned(), Some("page-3".to_owned())),
        page(vec![volume("vol-0page3000000000003", true, Some(false))]),
    );
    let evaluation = evaluated(&fake, rules::VOLUMES_ENCRYPTED).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(region_fact(&evaluation, US).contains("vol-0page3000000000003"));

    fake.volumes.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::VOLUMES_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );

    fake.volumes.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Ok(Page {
            items: Vec::new(),
            next: Some("page-2".to_owned()),
        }),
    );
    assert_eq!(
        settled(&fake, rules::VOLUMES_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );

    // Public snapshots: 3 pages with an empty first page pass when every page is empty, collect
    // findings from both later pages, and report a gap when a later page fails or repeats a token.
    let mut fake = healthy();
    fake.snapshots.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: Vec::new(),
            next: Some("page-2".to_owned()),
        }),
    );
    fake.snapshots.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Ok(Page {
            items: Vec::new(),
            next: Some("page-3".to_owned()),
        }),
    );
    fake.snapshots
        .insert((US.to_owned(), Some("page-3".to_owned())), page(Vec::new()));
    assert_eq!(
        outcome(&fake, rules::PUBLIC_SNAPSHOTS).await,
        Outcome::Passed
    );

    fake.snapshots.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Ok(Page {
            items: vec!["snap-0page200000000002".to_owned()],
            next: Some("page-3".to_owned()),
        }),
    );
    fake.snapshots.insert(
        (US.to_owned(), Some("page-3".to_owned())),
        page(vec!["snap-0page300000000003".to_owned()]),
    );
    let evaluation = evaluated(&fake, rules::PUBLIC_SNAPSHOTS).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    let us = region_fact(&evaluation, US);
    assert!(us.contains("snap-0page200000000002"), "{us}");
    assert!(us.contains("snap-0page300000000003"), "{us}");

    fake.snapshots.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::PUBLIC_SNAPSHOTS).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );

    fake.snapshots.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Ok(Page {
            items: Vec::new(),
            next: Some("page-2".to_owned()),
        }),
    );
    assert_eq!(
        settled(&fake, rules::PUBLIC_SNAPSHOTS).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );

    // Public AMIs: 3 pages with an empty first page pass when every page is empty, collect
    // findings from both later pages, and report a gap when a later page fails or repeats a token.
    let mut fake = healthy();
    fake.images.insert(
        (EU.to_owned(), None),
        Ok(Page {
            items: Vec::new(),
            next: Some("page-2".to_owned()),
        }),
    );
    fake.images.insert(
        (EU.to_owned(), Some("page-2".to_owned())),
        Ok(Page {
            items: Vec::new(),
            next: Some("page-3".to_owned()),
        }),
    );
    fake.images
        .insert((EU.to_owned(), Some("page-3".to_owned())), page(Vec::new()));
    assert_eq!(outcome(&fake, rules::PUBLIC_IMAGES).await, Outcome::Passed);

    fake.images.insert(
        (EU.to_owned(), Some("page-2".to_owned())),
        Ok(Page {
            items: vec!["ami-0page2000000000002".to_owned()],
            next: Some("page-3".to_owned()),
        }),
    );
    fake.images.insert(
        (EU.to_owned(), Some("page-3".to_owned())),
        page(vec!["ami-0page3000000000003".to_owned()]),
    );
    let evaluation = evaluated(&fake, rules::PUBLIC_IMAGES).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    let eu = region_fact(&evaluation, EU);
    assert!(eu.contains("ami-0page2000000000002"), "{eu}");
    assert!(eu.contains("ami-0page3000000000003"), "{eu}");

    fake.images.insert(
        (EU.to_owned(), Some("page-2".to_owned())),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::PUBLIC_IMAGES).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );

    fake.images.insert(
        (EU.to_owned(), Some("page-2".to_owned())),
        Ok(Page {
            items: Vec::new(),
            next: Some("page-2".to_owned()),
        }),
    );
    assert_eq!(
        settled(&fake, rules::PUBLIC_IMAGES).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
}

/// A Region where one read finds a failure and another read fails reports both: the test
/// fails, and the Region is still a coverage gap with the reason of each call that failed.
#[tokio::test]
async fn a_failure_and_an_unread_call_in_one_region_are_both_reported() {
    let mut fake = healthy();
    fake.snapshots
        .insert((EU.to_owned(), None), Err(CallError::Denied));
    fake.snapshot_state
        .insert(EU.to_owned(), Ok(BlockPublicAccess::Unblocked));
    assert_eq!(
        settled(&fake, rules::PUBLIC_SNAPSHOTS).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    let evaluation = evaluated(&fake, rules::PUBLIC_SNAPSHOTS).await;
    assert_eq!(evaluation.unread, vec![EU.to_owned()]);
    assert!(region_fact(&evaluation, EU).contains("EC2 DescribeSnapshots was denied"));

    // Both reads of a Region fail: each call keeps its reason and is named.
    let mut fake = healthy();
    fake.snapshots
        .insert((EU.to_owned(), None), Err(CallError::Unavailable));
    fake.snapshot_state
        .insert(EU.to_owned(), Err(CallError::Denied));
    assert_eq!(
        settled(&fake, rules::PUBLIC_SNAPSHOTS).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![
                CoverageReason::MissingPermission,
                CoverageReason::SourceUnavailable
            ]
        )
    );
    let eu = region_fact(&evaluated(&fake, rules::PUBLIC_SNAPSHOTS).await, EU).to_owned();
    assert!(eu.contains("EC2 DescribeSnapshots did not answer"), "{eu}");
    assert!(
        eu.contains("EC2 GetSnapshotBlockPublicAccessState was denied"),
        "{eu}"
    );

    // A public AMI next to a block public access state EC2 does not document.
    let mut fake = healthy();
    fake.images.insert(
        (EU.to_owned(), None),
        page(vec!["ami-0123456789abcdef0".to_owned()]),
    );
    fake.image_state.insert(
        EU.to_owned(),
        Ok(BlockPublicAccess::Unknown("block-some-sharing".to_owned())),
    );
    assert_eq!(
        settled(&fake, rules::PUBLIC_IMAGES).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    assert_eq!(
        evaluated(&fake, rules::PUBLIC_IMAGES).await.unread,
        vec![EU.to_owned()]
    );

    // An open administration port whose network interfaces could not be read.
    let mut fake = healthy();
    fake.group_rules.insert(
        (US.to_owned(), None),
        page(vec![ingress("sgr-0ssh00000000000003", 22, 22, "0.0.0.0/0")]),
    );
    fake.interfaces.insert(
        (US.to_owned(), WEB_GROUP.to_owned()),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled(&fake, rules::ADMIN_PORTS).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    assert_eq!(
        evaluated(&fake, rules::ADMIN_PORTS).await.unread,
        vec![US.to_owned()]
    );
}

/// An EC2 answer the test cannot read (an attached volume without its encryption flag, a
/// block public access state EC2 does not document) is a coverage gap that names the call
/// and the Region, and stays reported next to a failure in the same Region.
#[tokio::test]
async fn an_ec2_answer_that_cannot_be_read_is_a_gap_that_names_the_call() {
    let mut fake = healthy();
    fake.volumes.insert(
        (US.to_owned(), None),
        page(vec![volume("vol-0bbbbccccddddeeee", true, None)]),
    );
    assert_eq!(
        settled(&fake, rules::VOLUMES_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let evaluation = evaluated(&fake, rules::VOLUMES_ENCRYPTED).await;
    assert_eq!(evaluation.unread, vec![US.to_owned()]);
    assert!(region_fact(&evaluation, US).contains("EC2 DescribeVolumes"));

    // Next to an attached unencrypted volume, the one EC2 said nothing about is still named.
    fake.volumes.insert(
        (US.to_owned(), None),
        page(vec![
            volume("vol-0ccccddddeeeeffff", true, Some(false)),
            volume("vol-0bbbbccccddddeeee", true, None),
        ]),
    );
    assert_eq!(
        settled(&fake, rules::VOLUMES_ENCRYPTED).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let us = region_fact(&evaluated(&fake, rules::VOLUMES_ENCRYPTED).await, US).to_owned();
    assert!(us.contains("vol-0ccccddddeeeeffff"), "{us}");
    assert!(us.contains("vol-0bbbbccccddddeeee"), "{us}");

    for (rule, call) in [
        (
            rules::PUBLIC_SNAPSHOTS,
            "EC2 GetSnapshotBlockPublicAccessState",
        ),
        (rules::PUBLIC_IMAGES, "EC2 GetImageBlockPublicAccessState"),
    ] {
        let mut fake = healthy();
        let unknown = Ok(BlockPublicAccess::Unknown("block-some-sharing".to_owned()));
        fake.snapshot_state.insert(EU.to_owned(), unknown.clone());
        fake.image_state.insert(EU.to_owned(), unknown);
        assert_eq!(
            settled(&fake, rule).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::SourceUnavailable]
            ),
            "{}",
            rule.id
        );
        let evaluation = evaluated(&fake, rule).await;
        assert_eq!(evaluation.unread, vec![EU.to_owned()], "{}", rule.id);
        assert!(region_fact(&evaluation, EU).contains(call), "{}", rule.id);
    }
}

/// A DB instance RDS reports as publicly accessible fails and is named with its engine; one
/// RDS said nothing about is a gap that names the call, never a private instance, and both
/// are reported when one Region holds each.
#[tokio::test]
async fn a_publicly_accessible_db_instance_fails_and_names_it() {
    let mut fake = healthy();
    fake.db_instances.insert(
        (US.to_owned(), None),
        page(vec![
            db_instance(ORDERS_DB, Some(false), kms()),
            db_instance("legacy-db", Some(true), kms()),
        ]),
    );
    assert_eq!(
        settled(&fake, rules::RDS_NOT_PUBLIC).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let us = region_fact(&evaluated(&fake, rules::RDS_NOT_PUBLIC).await, US).to_owned();
    assert!(us.contains("DB instance legacy-db (postgres)"), "{us}");
    assert!(!us.contains(ORDERS_DB), "{us}");

    fake.db_instances.insert(
        (US.to_owned(), None),
        page(vec![db_instance("reports-db", None, kms())]),
    );
    assert_eq!(
        settled(&fake, rules::RDS_NOT_PUBLIC).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let evaluation = evaluated(&fake, rules::RDS_NOT_PUBLIC).await;
    assert_eq!(evaluation.unread, vec![US.to_owned()]);
    assert!(region_fact(&evaluation, US).contains("RDS DescribeDBInstances did not say"));

    fake.db_instances.insert(
        (US.to_owned(), None),
        page(vec![
            db_instance("legacy-db", Some(true), kms()),
            db_instance("reports-db", None, kms()),
        ]),
    );
    assert_eq!(
        settled(&fake, rules::RDS_NOT_PUBLIC).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    let us = region_fact(&evaluated(&fake, rules::RDS_NOT_PUBLIC).await, US).to_owned();
    assert!(us.contains("legacy-db"), "{us}");
    assert!(us.contains("reports-db"), "{us}");
}

/// Encryption at rest is read from StorageEncryptionType first: a cluster with an AWS owned
/// key reports StorageEncrypted false and still passes, `none` fails, and a type RDS does not
/// document or no state at all is a gap that names the call and the resource.
#[tokio::test]
async fn rds_encryption_reads_the_encryption_type_before_the_flag() {
    let mut fake = healthy();
    fake.db_clusters.insert(
        (EU.to_owned(), None, None),
        page(vec![db_resource(
            "sessions",
            "aurora-mysql",
            stored(Some("sse-rds"), Some(false)),
        )]),
    );
    assert_eq!(outcome(&fake, rules::RDS_ENCRYPTED).await, Outcome::Passed);

    fake.db_instances.insert(
        (EU.to_owned(), None),
        page(vec![db_instance(
            "legacy-db",
            Some(false),
            stored(Some("none"), Some(false)),
        )]),
    );
    let evaluation = evaluated(&fake, rules::RDS_ENCRYPTED).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(region_fact(&evaluation, EU).contains("Not encrypted at rest: DB instance legacy-db"));

    // Without the type, StorageEncrypted decides.
    let mut fake = healthy();
    fake.db_clusters.insert(
        (US.to_owned(), None, None),
        page(vec![db_resource(
            "audit",
            "aurora-postgresql",
            stored(None, Some(false)),
        )]),
    );
    assert_eq!(outcome(&fake, rules::RDS_ENCRYPTED).await, Outcome::Failed);

    // `none` fails whatever the flag says or leaves out.
    for state in [stored(Some("none"), None), stored(Some("none"), Some(true))] {
        let mut fake = healthy();
        fake.db_clusters.insert(
            (US.to_owned(), None, None),
            page(vec![db_resource("audit", "aurora-postgresql", state)]),
        );
        let evaluation = evaluated(&fake, rules::RDS_ENCRYPTED).await;
        assert_eq!(evaluation.outcome, Outcome::Failed);
        assert!(
            region_fact(&evaluation, US)
                .contains("Not encrypted at rest: DB cluster audit (aurora-postgresql)")
        );
    }

    for (state, why) in [
        (
            stored(Some("sse-future"), Some(true)),
            "an encryption type RDS does not document: sse-future",
        ),
        (stored(None, None), "no encryption state"),
    ] {
        let mut fake = healthy();
        fake.db_clusters.insert(
            (US.to_owned(), None, None),
            page(vec![db_resource("audit", "aurora-postgresql", state)]),
        );
        assert_eq!(
            settled(&fake, rules::RDS_ENCRYPTED).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::SourceUnavailable]
            ),
            "{why}"
        );
        let us = region_fact(&evaluated(&fake, rules::RDS_ENCRYPTED).await, US).to_owned();
        assert!(us.contains("RDS DescribeDBClusters did not say"), "{us}");
        assert!(
            us.contains(&format!("DB cluster audit (aurora-postgresql), {why}")),
            "{us}"
        );
    }

    // The same reading applies to automated and manual snapshots of both kinds.
    let mut fake = healthy();
    fake.db_cluster_snapshots.insert(
        (EU.to_owned(), Snapshots::AutomatedAndManual, None),
        page(vec![db_resource(
            "rds:sessions-2026-12-05-03-10",
            "aurora-mysql",
            stored(Some("sse-rds"), Some(false)),
        )]),
    );
    assert_eq!(
        outcome(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await,
        Outcome::Passed
    );
    fake.db_snapshots.insert(
        (EU.to_owned(), Snapshots::AutomatedAndManual, None),
        page(vec![db_resource(
            "rds:legacy-db-2026-12-05-03-10",
            "mysql",
            stored(None, Some(false)),
        )]),
    );
    let evaluation = evaluated(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(
        region_fact(&evaluation, EU).contains("DB snapshot rds:legacy-db-2026-12-05-03-10 (mysql)")
    );
}

/// A manual snapshot whose restore attribute holds `all` fails and is named; a snapshot
/// shared with named accounts is not public. A restore attribute that could not be read, or
/// an answer without it, is a gap that names the call and the snapshot, and stays reported
/// next to a public snapshot in the same Region.
#[tokio::test]
async fn a_manual_snapshot_every_account_may_restore_fails() {
    let mut fake = healthy();
    fake.db_cluster_snapshot_restore.insert(
        (US.to_owned(), MANUAL_CLUSTER_SNAPSHOT.to_owned()),
        Ok(Some(vec![PARTNER_ACCOUNT.to_owned(), "all".to_owned()])),
    );
    assert_eq!(
        settled(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    let us = region_fact(&evaluated(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await, US).to_owned();
    assert!(
        us.contains("DB cluster snapshot billing-archive (aurora-postgresql)"),
        "{us}"
    );
    assert!(!us.contains(MANUAL_SNAPSHOT), "{us}");
    assert!(!us.contains(PARTNER_ACCOUNT), "{us}");

    let mut fake = healthy();
    fake.db_snapshot_restore.insert(
        (EU.to_owned(), MANUAL_SNAPSHOT.to_owned()),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    let evaluation = evaluated(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await;
    assert_eq!(evaluation.unread, vec![EU.to_owned()]);
    let eu = region_fact(&evaluation, EU).to_owned();
    assert!(
        eu.contains("RDS DescribeDBSnapshotAttributes was denied for orders-before-migration"),
        "{eu}"
    );

    let mut fake = healthy();
    fake.db_snapshot_restore
        .insert((EU.to_owned(), MANUAL_SNAPSHOT.to_owned()), Ok(None));
    assert_eq!(
        settled(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    assert!(
        region_fact(&evaluated(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await, EU)
            .contains("returned no restore attribute for orders-before-migration")
    );

    // A public DB snapshot next to a cluster snapshot whose attributes were rate limited.
    fake.db_snapshot_restore.insert(
        (EU.to_owned(), MANUAL_SNAPSHOT.to_owned()),
        Ok(Some(vec!["all".to_owned()])),
    );
    fake.db_cluster_snapshot_restore.insert(
        (EU.to_owned(), MANUAL_CLUSTER_SNAPSHOT.to_owned()),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );
    let evaluation = evaluated(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await;
    assert_eq!(evaluation.unread, vec![EU.to_owned()]);
    let eu = region_fact(&evaluation, EU).to_owned();
    assert!(
        eu.contains("DB snapshot orders-before-migration (postgres)"),
        "{eu}"
    );
    assert!(
        eu.contains("RDS DescribeDBClusterSnapshotAttributes was rate limited for billing-archive"),
        "{eu}"
    );
}

/// An RDS listing is read to its last page; one that stops before it is a gap with the
/// reason of the page that failed, and a listing that failed is named even when another
/// listing of the same test answered.
#[tokio::test]
async fn an_rds_listing_is_read_to_its_last_page() {
    let mut fake = healthy();
    fake.db_instances.insert(
        (US.to_owned(), None),
        Ok(Page {
            items: vec![db_instance(ORDERS_DB, Some(false), kms())],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.db_instances.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        page(vec![db_instance(
            "legacy-db",
            Some(true),
            stored(Some("none"), Some(false)),
        )]),
    );
    assert_eq!(outcome(&fake, rules::RDS_NOT_PUBLIC).await, Outcome::Failed);
    assert_eq!(outcome(&fake, rules::RDS_ENCRYPTED).await, Outcome::Failed);

    fake.db_instances.insert(
        (US.to_owned(), Some("page-2".to_owned())),
        Err(CallError::Throttled),
    );
    for rule in [rules::RDS_NOT_PUBLIC, rules::RDS_ENCRYPTED] {
        assert_eq!(
            settled(&fake, rule).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::RateLimit]
            ),
            "{}",
            rule.id
        );
    }

    let mut fake = healthy();
    fake.db_clusters.insert(
        (EU.to_owned(), None, None),
        Ok(Page {
            items: vec![db_resource("billing", "aurora-postgresql", kms())],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.db_clusters.insert(
        (EU.to_owned(), None, Some("page-2".to_owned())),
        page(vec![db_resource(
            "audit",
            "aurora-postgresql",
            stored(Some("none"), Some(false)),
        )]),
    );
    let evaluation = evaluated(&fake, rules::RDS_ENCRYPTED).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(region_fact(&evaluation, EU).contains("DB cluster audit (aurora-postgresql)"));
    fake.db_clusters.insert(
        (EU.to_owned(), None, Some("page-2".to_owned())),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::RDS_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );

    let mut fake = healthy();
    fake.db_snapshots.insert(
        (US.to_owned(), Snapshots::AutomatedAndManual, None),
        Ok(Page {
            items: vec![db_resource(
                "rds:orders-db-2026-12-05-03-10",
                "postgres",
                kms(),
            )],
            next: Some("page-2".to_owned()),
        }),
    );
    fake.db_snapshots.insert(
        (
            US.to_owned(),
            Snapshots::AutomatedAndManual,
            Some("page-2".to_owned()),
        ),
        page(vec![db_resource(
            "rds:legacy-db-2026-12-05-03-10",
            "mysql",
            stored(Some("none"), Some(false)),
        )]),
    );
    let evaluation = evaluated(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(region_fact(&evaluation, US).contains("DB snapshot rds:legacy-db-2026-12-05-03-10"));
    fake.db_snapshots.insert(
        (
            US.to_owned(),
            Snapshots::AutomatedAndManual,
            Some("page-2".to_owned()),
        ),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    let mut fake = healthy();
    fake.db_cluster_snapshots.insert(
        (EU.to_owned(), Snapshots::Manual, None),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    assert!(
        region_fact(&evaluated(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await, EU)
            .contains("RDS DescribeDBClusterSnapshots was denied")
    );
}

/// The listings `an_rds_listing_is_read_to_its_last_page` leaves out: DB cluster snapshots
/// (automated and manual), manual DB snapshots, and the DocumentDB and Neptune cluster listings
/// asked for with their engine filter. A finding on page two is found, and a page two that
/// fails leaves the tests of that listing unproven with the reason of its error.
#[tokio::test]
async fn the_other_rds_listings_are_read_to_their_last_page() {
    let plain = stored(Some("none"), Some(false));
    let second = || Some("page-2".to_owned());
    let paged = |first: DbResource| -> DbPage {
        Ok(Page {
            items: vec![first],
            next: second(),
        })
    };
    let snapshots = |kind: Snapshots, token: Option<String>| (EU.to_owned(), kind, token);
    let shared = Ok(Some(vec!["all".to_owned()]));

    let mut fake = healthy();
    fake.db_cluster_snapshots.insert(
        snapshots(Snapshots::AutomatedAndManual, None),
        paged(db_resource(
            "rds:billing-2026-12-05-03-10",
            "aurora-postgresql",
            kms(),
        )),
    );
    fake.db_cluster_snapshots.insert(
        snapshots(Snapshots::AutomatedAndManual, second()),
        page(vec![db_resource(
            "rds:audit-2026-12-05-03-10",
            "aurora-postgresql",
            plain.clone(),
        )]),
    );
    let evaluation = evaluated(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(
        region_fact(&evaluation, EU).contains("DB cluster snapshot rds:audit-2026-12-05-03-10")
    );
    fake.db_cluster_snapshots.insert(
        snapshots(Snapshots::AutomatedAndManual, second()),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );

    let mut fake = healthy();
    fake.db_snapshots.insert(
        snapshots(Snapshots::Manual, None),
        paged(db_resource(MANUAL_SNAPSHOT, "postgres", kms())),
    );
    fake.db_snapshots.insert(
        snapshots(Snapshots::Manual, second()),
        page(vec![db_resource("shared-with-everyone", "postgres", kms())]),
    );
    fake.db_snapshot_restore.insert(
        (EU.to_owned(), "shared-with-everyone".to_owned()),
        shared.clone(),
    );
    let evaluation = evaluated(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(region_fact(&evaluation, EU).contains("DB snapshot shared-with-everyone"));
    fake.db_snapshots.insert(
        snapshots(Snapshots::Manual, second()),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );

    let mut fake = healthy();
    fake.db_cluster_snapshots.insert(
        snapshots(Snapshots::Manual, None),
        paged(db_resource(
            MANUAL_CLUSTER_SNAPSHOT,
            "aurora-postgresql",
            kms(),
        )),
    );
    fake.db_cluster_snapshots.insert(
        snapshots(Snapshots::Manual, second()),
        page(vec![db_resource("catalog-docs-public", "docdb", kms())]),
    );
    fake.db_cluster_snapshot_restore
        .insert((EU.to_owned(), "catalog-docs-public".to_owned()), shared);
    for rule in [
        rules::RDS_SNAPSHOTS_NOT_PUBLIC,
        rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC,
    ] {
        assert_eq!(outcome(&fake, rule).await, Outcome::Failed, "{}", rule.id);
    }
    fake.db_cluster_snapshots.insert(
        snapshots(Snapshots::Manual, second()),
        Err(CallError::Throttled),
    );
    for rule in [
        rules::RDS_SNAPSHOTS_NOT_PUBLIC,
        rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC,
    ] {
        assert_eq!(
            settled(&fake, rule).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::RateLimit]
            ),
            "{}",
            rule.id
        );
    }

    for (engine, rule) in [
        ("docdb", rules::DOCUMENTDB_ENCRYPTED),
        ("neptune", rules::NEPTUNE_ENCRYPTED),
    ] {
        let mut fake = healthy();
        fake.db_clusters.insert(
            (EU.to_owned(), Some(engine), None),
            paged(db_resource("first", engine, kms())),
        );
        fake.db_clusters.insert(
            (EU.to_owned(), Some(engine), second()),
            page(vec![db_resource("second", engine, plain.clone())]),
        );
        let evaluation = evaluated(&fake, rule).await;
        assert_eq!(evaluation.outcome, Outcome::Failed, "{engine}");
        assert!(
            region_fact(&evaluation, EU).contains(&format!("DB cluster second ({engine})")),
            "{engine}"
        );
        fake.db_clusters.insert(
            (EU.to_owned(), Some(engine), second()),
            Err(CallError::Throttled),
        );
        assert_eq!(
            settled(&fake, rule).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::RateLimit]
            ),
            "{engine}"
        );
    }
}

/// The DocumentDB encryption test asks RDS for docdb clusters only and judges each by its
/// encryption at rest. A cluster of another engine in the answer is dropped, and one RDS
/// did not name the engine of is a gap, never a pass.
#[tokio::test]
async fn documentdb_clusters_must_be_encrypted_at_rest() {
    let mut fake = healthy();
    fake.db_clusters.insert(
        (EU.to_owned(), Some("docdb"), None),
        page(vec![db_resource(
            DOCUMENTDB_CLUSTER,
            "docdb",
            stored(Some("none"), Some(false)),
        )]),
    );
    let evaluation = evaluated(&fake, rules::DOCUMENTDB_ENCRYPTED).await;
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert!(
        region_fact(&evaluation, EU)
            .contains("Not encrypted at rest: DB cluster catalog-docs (docdb)")
    );

    // An unencrypted Aurora cluster in the answer is not a DocumentDB cluster.
    let mut fake = healthy();
    fake.db_clusters.insert(
        (EU.to_owned(), Some("docdb"), None),
        page(vec![
            db_resource(DOCUMENTDB_CLUSTER, "docdb", kms()),
            db_resource(
                "audit",
                "aurora-postgresql",
                stored(Some("none"), Some(false)),
            ),
        ]),
    );
    assert_eq!(
        outcome(&fake, rules::DOCUMENTDB_ENCRYPTED).await,
        Outcome::Passed
    );

    fake.db_clusters.insert(
        (EU.to_owned(), Some("docdb"), None),
        page(vec![DbResource {
            id: "unnamed".to_owned(),
            engine: None,
            at_rest: kms(),
        }]),
    );
    assert_eq!(
        settled(&fake, rules::DOCUMENTDB_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    assert!(
        region_fact(&evaluated(&fake, rules::DOCUMENTDB_ENCRYPTED).await, EU)
            .contains("RDS DescribeDBClusters did not name the engine of: unnamed.")
    );

    fake.db_clusters
        .insert((EU.to_owned(), Some("docdb"), None), Err(CallError::Denied));
    assert_eq!(
        settled(&fake, rules::DOCUMENTDB_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
}

/// The DocumentDB snapshot test judges the restore attribute of manual docdb cluster
/// snapshots only: a public one fails, a public Aurora snapshot, or one whose attribute could
/// not be read, is not its finding, and an unread attribute of its own is a gap that names the
/// snapshot.
#[tokio::test]
async fn a_public_documentdb_snapshot_fails_and_other_engines_are_not_judged() {
    let mut fake = healthy();
    fake.db_cluster_snapshot_restore.insert(
        (US.to_owned(), DOCUMENTDB_SNAPSHOT.to_owned()),
        Ok(Some(vec!["all".to_owned()])),
    );
    assert_eq!(
        settled(&fake, rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC).await,
        (Outcome::Failed, CoverageState::Complete, Vec::new())
    );
    assert!(
        region_fact(
            &evaluated(&fake, rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC).await,
            US
        )
        .contains("DB cluster snapshot catalog-docs-archive (docdb)")
    );

    let mut fake = healthy();
    fake.db_cluster_snapshot_restore.insert(
        (US.to_owned(), MANUAL_CLUSTER_SNAPSHOT.to_owned()),
        Ok(Some(vec!["all".to_owned()])),
    );
    fake.db_cluster_snapshot_restore.insert(
        (EU.to_owned(), MANUAL_CLUSTER_SNAPSHOT.to_owned()),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled(&fake, rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC).await,
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    assert_eq!(
        outcome(&fake, rules::RDS_SNAPSHOTS_NOT_PUBLIC).await,
        Outcome::Failed
    );

    let mut fake = healthy();
    fake.db_cluster_snapshot_restore.insert(
        (EU.to_owned(), DOCUMENTDB_SNAPSHOT.to_owned()),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );
    assert!(
        region_fact(
            &evaluated(&fake, rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC).await,
            EU
        )
        .contains(
            "RDS DescribeDBClusterSnapshotAttributes was rate limited for catalog-docs-archive"
        )
    );

    let mut fake = healthy();
    fake.db_cluster_snapshots.insert(
        (EU.to_owned(), Snapshots::Manual, None),
        page(vec![DbResource {
            id: "unnamed-archive".to_owned(),
            engine: None,
            at_rest: kms(),
        }]),
    );
    assert_eq!(
        settled(&fake, rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    assert!(
        region_fact(
            &evaluated(&fake, rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC).await,
            EU
        )
        .contains("RDS DescribeDBClusterSnapshots did not name the engine of: unnamed-archive.")
    );
}

/// The Neptune tests judge Neptune clusters and manual Neptune snapshots only: an unencrypted
/// Neptune cluster and a public Neptune snapshot fail and are named, and neither is a
/// finding of the DocumentDB tests, nor a public DocumentDB snapshot one of theirs.
#[tokio::test]
async fn neptune_tests_judge_neptune_clusters_and_snapshots_only() {
    let mut fake = healthy();
    fake.db_clusters.insert(
        (US.to_owned(), Some("neptune"), None),
        page(vec![db_resource(
            NEPTUNE_CLUSTER,
            "neptune",
            stored(Some("none"), Some(false)),
        )]),
    );
    fake.db_cluster_snapshot_restore.insert(
        (EU.to_owned(), NEPTUNE_SNAPSHOT.to_owned()),
        Ok(Some(vec!["all".to_owned()])),
    );
    let encryption = evaluated(&fake, rules::NEPTUNE_ENCRYPTED).await;
    assert_eq!(encryption.outcome, Outcome::Failed);
    assert!(region_fact(&encryption, US).contains("DB cluster knowledge-graph (neptune)"));
    let snapshots = evaluated(&fake, rules::NEPTUNE_SNAPSHOTS_NOT_PUBLIC).await;
    assert_eq!(snapshots.outcome, Outcome::Failed);
    assert!(
        region_fact(&snapshots, EU)
            .contains("DB cluster snapshot knowledge-graph-archive (neptune)")
    );
    for rule in [
        rules::DOCUMENTDB_ENCRYPTED,
        rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC,
    ] {
        assert_eq!(outcome(&fake, rule).await, Outcome::Passed, "{}", rule.id);
    }

    let mut fake = healthy();
    fake.db_cluster_snapshot_restore.insert(
        (EU.to_owned(), DOCUMENTDB_SNAPSHOT.to_owned()),
        Ok(Some(vec!["all".to_owned()])),
    );
    assert_eq!(
        outcome(&fake, rules::NEPTUNE_SNAPSHOTS_NOT_PUBLIC).await,
        Outcome::Passed
    );

    let mut fake = healthy();
    fake.db_cluster_snapshot_restore
        .insert((US.to_owned(), NEPTUNE_SNAPSHOT.to_owned()), Ok(None));
    assert_eq!(
        settled(&fake, rules::NEPTUNE_SNAPSHOTS_NOT_PUBLIC).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::SourceUnavailable]
        )
    );
    assert!(
        region_fact(
            &evaluated(&fake, rules::NEPTUNE_SNAPSHOTS_NOT_PUBLIC).await,
            US
        )
        .contains("returned no restore attribute for knowledge-graph-archive")
    );
}

/// An engine RDS leaves empty is not an engine: a DocumentDB or Neptune cluster or manual
/// snapshot that carries one is a gap that names the call and the resource, never a pass, and
/// the all-engine tests name such an instance without an engine instead of with empty
/// parentheses.
#[tokio::test]
async fn an_empty_engine_is_a_gap_never_a_pass() {
    let unnamed = |id: &str| DbResource {
        id: id.to_owned(),
        engine: Some(String::new()),
        at_rest: kms(),
    };
    for (rule, engine) in [
        (rules::DOCUMENTDB_ENCRYPTED, "docdb"),
        (rules::NEPTUNE_ENCRYPTED, "neptune"),
    ] {
        let mut fake = healthy();
        fake.db_clusters.insert(
            (EU.to_owned(), Some(engine), None),
            page(vec![unnamed("unnamed")]),
        );
        assert_eq!(
            settled(&fake, rule).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::SourceUnavailable]
            ),
            "{}",
            rule.id
        );
        let eu = region_fact(&evaluated(&fake, rule).await, EU).to_owned();
        let named = "RDS DescribeDBClusters did not name the engine of: unnamed.";
        assert!(eu.contains(named), "{}: {eu}", rule.id);
    }
    for rule in [
        rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC,
        rules::NEPTUNE_SNAPSHOTS_NOT_PUBLIC,
    ] {
        let mut fake = healthy();
        fake.db_cluster_snapshots.insert(
            (EU.to_owned(), Snapshots::Manual, None),
            page(vec![unnamed("unnamed-archive")]),
        );
        assert_eq!(
            settled(&fake, rule).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::SourceUnavailable]
            ),
            "{}",
            rule.id
        );
        let eu = region_fact(&evaluated(&fake, rule).await, EU).to_owned();
        let named = "RDS DescribeDBClusterSnapshots did not name the engine of: unnamed-archive.";
        assert!(eu.contains(named), "{}: {eu}", rule.id);
    }

    let mut fake = healthy();
    fake.db_instances.insert(
        (US.to_owned(), None),
        page(vec![DbInstance {
            engine: Some(String::new()),
            ..db_instance("legacy-db", Some(true), kms())
        }]),
    );
    let us = region_fact(&evaluated(&fake, rules::RDS_NOT_PUBLIC).await, US).to_owned();
    assert!(
        us.contains("DB instance legacy-db (engine not reported)"),
        "{us}"
    );
}

/// An instance of an Aurora, DocumentDB or Neptune cluster is judged by its DB cluster, the
/// owner of that encryption: its own fields neither pass nor fail it. One whose cluster is not
/// among the DB clusters read is a gap that names the cluster, never a pass, and an instance
/// of any other engine, or of no cluster, is judged by its own fields. What the cluster listing
/// leaves unsaid is a gap of `DescribeDBClusters`, and when that call failed its gap is the
/// only one: the instances of those clusters are not judged again under `DescribeDBInstances`.
#[tokio::test]
async fn an_instance_of_a_cluster_managed_engine_is_judged_by_its_cluster() {
    let member = |engine: &str, cluster: &str, at_rest: AtRest| DbInstance {
        engine: Some(engine.to_owned()),
        cluster: Some(cluster.to_owned()),
        ..db_instance("member", Some(false), at_rest)
    };
    let plain = stored(Some("none"), Some(false));
    for (engine, cluster) in [
        ("aurora-postgresql", "orders-aurora"),
        ("aurora-mysql", "sessions-aurora"),
        ("aurora", "legacy-aurora"),
        ("docdb", DOCUMENTDB_CLUSTER),
        ("neptune", NEPTUNE_CLUSTER),
    ] {
        let account = |instance: DbInstance, state: AtRest| {
            let mut fake = healthy();
            fake.db_instances
                .insert((EU.to_owned(), None), page(vec![instance]));
            fake.db_clusters.insert(
                (EU.to_owned(), None, None),
                page(vec![db_resource(cluster, engine, state)]),
            );
            fake
        };
        for own in [stored(None, None), stored(Some("none"), Some(false))] {
            let fake = account(member(engine, cluster, own), kms());
            assert_eq!(
                outcome(&fake, rules::RDS_ENCRYPTED).await,
                Outcome::Passed,
                "{engine}"
            );
        }

        let fake = account(
            member(engine, cluster, kms()),
            stored(Some("none"), Some(false)),
        );
        let evaluation = evaluated(&fake, rules::RDS_ENCRYPTED).await;
        assert_eq!(evaluation.outcome, Outcome::Failed, "{engine}");
        let eu = region_fact(&evaluation, EU);
        let instance = format!("DB instance member ({engine}) of DB cluster {cluster}");
        assert!(eu.contains(&instance), "{eu}");
        assert!(
            eu.contains(&format!("DB cluster {cluster} ({engine})")),
            "{eu}"
        );

        let fake = account(member(engine, "ghost", kms()), kms());
        assert_eq!(
            settled(&fake, rules::RDS_ENCRYPTED).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::SourceUnavailable]
            ),
            "{engine}"
        );
        let evaluation = evaluated(&fake, rules::RDS_ENCRYPTED).await;
        assert_eq!(evaluation.unread, vec![EU.to_owned()], "{engine}");
        let named = format!(
            "RDS DescribeDBInstances did not say whether these are encrypted at rest: \
             DB instance member ({engine}), its DB cluster ghost was not among the DB clusters \
             read."
        );
        assert!(region_fact(&evaluation, EU).contains(&named));

        // The cluster listing failed: its gap is the only one, and the member's own fields,
        // which would fail it, are not read. An instance of no cluster is still judged.
        for (error, reason) in [
            (CallError::Denied, CoverageReason::MissingPermission),
            (CallError::Throttled, CoverageReason::RateLimit),
            (CallError::Unavailable, CoverageReason::SourceUnavailable),
        ] {
            let mut fake = account(member(engine, cluster, plain.clone()), kms());
            fake.db_clusters
                .insert((EU.to_owned(), None, None), Err(error));
            assert_eq!(
                settled(&fake, rules::RDS_ENCRYPTED).await,
                (
                    Outcome::InsufficientEvidence,
                    CoverageState::Partial,
                    vec![reason]
                ),
                "{engine} {error:?}"
            );
            let evaluation = evaluated(&fake, rules::RDS_ENCRYPTED).await;
            assert_eq!(evaluation.unread, vec![EU.to_owned()], "{engine}");
            let eu = region_fact(&evaluation, EU);
            assert!(eu.contains("RDS DescribeDBClusters"), "{eu}");
            assert!(!eu.contains("RDS DescribeDBInstances"), "{eu}");

            fake.db_instances.insert(
                (EU.to_owned(), None),
                page(vec![
                    member(engine, cluster, kms()),
                    db_instance("standalone", Some(false), plain.clone()),
                ]),
            );
            assert_eq!(
                settled(&fake, rules::RDS_ENCRYPTED).await,
                (Outcome::Failed, CoverageState::Partial, vec![reason]),
                "{engine} {error:?}"
            );
            let evaluation = evaluated(&fake, rules::RDS_ENCRYPTED).await;
            let eu = region_fact(&evaluation, EU);
            assert!(eu.contains("DB instance standalone (postgres)"), "{eu}");
            assert!(!eu.contains("DB instance member"), "{eu}");
            assert!(!eu.contains("RDS DescribeDBInstances"), "{eu}");
        }

        // The cluster listing answered but left its encryption unsaid: the gap names the
        // call that returned it, and the member's own fields are not read in its place.
        for unsaid in [stored(None, None), stored(Some("sse-future"), None)] {
            let fake = account(member(engine, cluster, plain.clone()), unsaid);
            assert_eq!(
                settled(&fake, rules::RDS_ENCRYPTED).await,
                (
                    Outcome::InsufficientEvidence,
                    CoverageState::Partial,
                    vec![CoverageReason::SourceUnavailable]
                ),
                "{engine}"
            );
            let evaluation = evaluated(&fake, rules::RDS_ENCRYPTED).await;
            assert_eq!(evaluation.unread, vec![EU.to_owned()], "{engine}");
            let eu = region_fact(&evaluation, EU);
            assert!(eu.contains("RDS DescribeDBClusters did not say"), "{eu}");
            assert!(
                eu.contains(&format!(
                    "DB instance member ({engine}) of DB cluster {cluster}"
                )),
                "{eu}"
            );
            assert!(!eu.contains("RDS DescribeDBInstances"), "{eu}");
        }
    }

    let aurora_without_cluster = DbInstance {
        engine: Some("aurora-postgresql".to_owned()),
        ..db_instance("member", Some(false), plain.clone())
    };
    let aurora_with_empty_cluster = DbInstance {
        cluster: Some(String::new()),
        ..aurora_without_cluster.clone()
    };
    for (instance, expected, shown) in [
        (
            member("postgres", "multi-az-cluster", kms()),
            Outcome::Passed,
            "all are encrypted at rest",
        ),
        (
            member("postgres", "multi-az-cluster", plain.clone()),
            Outcome::Failed,
            "DB instance member (postgres)",
        ),
        (
            aurora_without_cluster,
            Outcome::Failed,
            "DB instance member (aurora-postgresql)",
        ),
        (
            aurora_with_empty_cluster,
            Outcome::Failed,
            "DB instance member (aurora-postgresql)",
        ),
    ] {
        let mut fake = healthy();
        fake.db_instances
            .insert((EU.to_owned(), None), page(vec![instance]));
        assert_eq!(
            settled(&fake, rules::RDS_ENCRYPTED).await,
            (expected, CoverageState::Complete, Vec::new()),
            "{shown}"
        );
        let evaluation = evaluated(&fake, rules::RDS_ENCRYPTED).await;
        let eu = region_fact(&evaluation, EU);
        assert!(eu.contains(shown), "{eu}");
        assert!(!eu.contains("of DB cluster"), "{eu}");
    }
}

/// The snapshot encryption test judges DB cluster snapshots, automated and manual, as it
/// judges DB snapshots: one not encrypted at rest fails and is named, one RDS did not say about
/// is a gap that names the call, and a listing that failed is its own gap, next to a failure
/// the other listing found and without hiding the Regions that answered.
#[tokio::test]
async fn rds_snapshot_encryption_judges_db_cluster_snapshots() {
    let automated = "rds:audit-2026-12-05-03-10";
    let listing = |state: AtRest| {
        page(vec![
            db_resource("rds:billing-2026-12-05-03-10", "aurora-postgresql", kms()),
            db_resource(automated, "aurora-postgresql", state),
        ])
    };

    for (id, state) in [
        (automated, stored(Some("none"), Some(false))),
        (automated, stored(None, Some(false))),
        (MANUAL_CLUSTER_SNAPSHOT, stored(Some("none"), None)),
    ] {
        let mut fake = healthy();
        fake.db_cluster_snapshots.insert(
            (EU.to_owned(), Snapshots::AutomatedAndManual, None),
            page(vec![
                db_resource("rds:billing-2026-12-05-03-10", "aurora-postgresql", kms()),
                db_resource(id, "aurora-postgresql", state),
            ]),
        );
        assert_eq!(
            settled(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await,
            (Outcome::Failed, CoverageState::Complete, Vec::new()),
            "{id}"
        );
        let evaluation = evaluated(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await;
        let eu = region_fact(&evaluation, EU);
        let named = format!("Not encrypted at rest: DB cluster snapshot {id} (aurora-postgresql).");
        assert!(eu.contains(&named), "{eu}");
        assert!(!eu.contains("rds:billing"), "{eu}");
    }

    for (state, why) in [
        (stored(None, None), "no encryption state"),
        (
            stored(Some("sse-future"), Some(true)),
            "an encryption type RDS does not document: sse-future",
        ),
    ] {
        let mut fake = healthy();
        fake.db_cluster_snapshots.insert(
            (US.to_owned(), Snapshots::AutomatedAndManual, None),
            listing(state),
        );
        assert_eq!(
            settled(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await,
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::SourceUnavailable]
            ),
            "{why}"
        );
        let evaluation = evaluated(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await;
        assert_eq!(evaluation.unread, vec![US.to_owned()], "{why}");
        let named = format!(
            "RDS DescribeDBClusterSnapshots did not say whether these are encrypted at rest: \
             DB cluster snapshot {automated} (aurora-postgresql), {why}."
        );
        assert!(region_fact(&evaluation, US).contains(&named), "{why}");
    }

    let mut fake = healthy();
    fake.db_cluster_snapshots.insert(
        (EU.to_owned(), Snapshots::AutomatedAndManual, None),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    let evaluation = evaluated(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await;
    assert_eq!(evaluation.unread, vec![EU.to_owned()]);
    let eu = region_fact(&evaluation, EU);
    assert!(
        eu.contains("RDS DescribeDBClusterSnapshots was denied"),
        "{eu}"
    );
    assert!(!eu.contains("RDS DescribeDBSnapshots"), "{eu}");

    let mut fake = healthy();
    fake.db_snapshots.insert(
        (US.to_owned(), Snapshots::AutomatedAndManual, None),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await,
        (
            Outcome::InsufficientEvidence,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );
    let evaluation = evaluated(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await;
    assert_eq!(evaluation.unread, vec![US.to_owned()]);
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains("RDS DescribeDBSnapshots was rate limited"),
        "{us}"
    );
    assert!(!us.contains("RDS DescribeDBClusterSnapshots"), "{us}");

    let mut fake = healthy();
    fake.db_snapshots.insert(
        (EU.to_owned(), Snapshots::AutomatedAndManual, None),
        page(vec![db_resource(
            "rds:legacy-db-2026-12-05-03-10",
            "mysql",
            stored(None, Some(false)),
        )]),
    );
    fake.db_cluster_snapshots.insert(
        (EU.to_owned(), Snapshots::AutomatedAndManual, None),
        Err(CallError::Throttled),
    );
    assert_eq!(
        settled(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::RateLimit]
        )
    );
    let evaluation = evaluated(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await;
    let eu = region_fact(&evaluation, EU);
    assert!(
        eu.contains("DB snapshot rds:legacy-db-2026-12-05-03-10 (mysql)"),
        "{eu}"
    );
    assert!(
        eu.contains("RDS DescribeDBClusterSnapshots was rate limited"),
        "{eu}"
    );

    let mut fake = healthy();
    fake.db_cluster_snapshots.insert(
        (US.to_owned(), Snapshots::AutomatedAndManual, None),
        listing(stored(Some("none"), Some(false))),
    );
    fake.db_snapshots.insert(
        (US.to_owned(), Snapshots::AutomatedAndManual, None),
        Err(CallError::Denied),
    );
    assert_eq!(
        settled(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await,
        (
            Outcome::Failed,
            CoverageState::Partial,
            vec![CoverageReason::MissingPermission]
        )
    );
    let evaluation = evaluated(&fake, rules::RDS_SNAPSHOTS_ENCRYPTED).await;
    let us = region_fact(&evaluation, US);
    assert!(
        us.contains(&format!(
            "DB cluster snapshot {automated} (aurora-postgresql)"
        )),
        "{us}"
    );
    assert!(us.contains("RDS DescribeDBSnapshots was denied"), "{us}");
}

/// A run reads each RDS listing of a Region once, and the restore attribute of each manual
/// snapshot once, however many tests judge it: the eight RDS family tests share the reads.
#[tokio::test]
async fn a_run_reads_each_rds_listing_of_a_region_once() {
    let fake = healthy();
    collect::run_all(
        &fake,
        &regions(),
        &PasswordStandard::default(),
        &essential_eight::healthy_settings(),
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    let mut read = fake.rds_reads.lock().unwrap().clone();
    read.sort();
    let mut expected = Vec::new();
    for region in regions() {
        for call in [
            "DescribeDBInstances {region} None",
            "DescribeDBClusters {region} None None",
            "DescribeDBClusters {region} Some(\"docdb\") None",
            "DescribeDBClusters {region} Some(\"neptune\") None",
            "DescribeDBSnapshots {region} AutomatedAndManual None",
            "DescribeDBSnapshots {region} Manual None",
            "DescribeDBClusterSnapshots {region} AutomatedAndManual None",
            "DescribeDBClusterSnapshots {region} Manual None",
            "DescribeDBSnapshotAttributes {region} orders-before-migration",
            "DescribeDBClusterSnapshotAttributes {region} billing-archive",
            "DescribeDBClusterSnapshotAttributes {region} catalog-docs-archive",
            "DescribeDBClusterSnapshotAttributes {region} knowledge-graph-archive",
        ] {
            expected.push(call.replace("{region}", &region));
        }
    }
    expected.sort();
    assert_eq!(read, expected);
}

/// A run reads the listings of every selected Region before the restore attribute of any
/// snapshot, so the tests that need only the listings are not held back by one read per
/// snapshot, and a run that ends in the middle of those reads keeps every Region's listings.
#[tokio::test]
async fn a_run_reads_every_regions_rds_listings_before_any_restore_attribute() {
    let fake = healthy();
    collect::run_all(
        &fake,
        &regions(),
        &PasswordStandard::default(),
        &essential_eight::healthy_settings(),
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    let reads = fake.rds_reads.lock().unwrap().clone();
    let attribute = |call: &String| call.contains("Attributes");
    let first_attribute = reads
        .iter()
        .position(attribute)
        .expect("a run reads restore attributes");
    let last_listing = reads
        .iter()
        .rposition(|call| !attribute(call))
        .expect("a run reads listings");
    assert!(last_listing < first_attribute, "{reads:?}");
}

/// A snapshot a listing returns twice, as a repeated item on a later page, has its restore
/// attribute read once.
#[tokio::test]
async fn a_snapshot_a_listing_repeats_has_its_restore_attribute_read_once() {
    let mut fake = healthy();
    let db = db_resource(MANUAL_SNAPSHOT, "postgres", kms());
    let cluster = db_resource(MANUAL_CLUSTER_SNAPSHOT, "aurora-postgresql", kms());
    let first = |snapshot: &DbResource| -> DbPage {
        Ok(Page {
            items: vec![snapshot.clone()],
            next: Some("page-2".to_owned()),
        })
    };
    let second = || Some("page-2".to_owned());
    fake.db_snapshots
        .insert((EU.to_owned(), Snapshots::Manual, None), first(&db));
    fake.db_snapshots
        .insert((EU.to_owned(), Snapshots::Manual, second()), page(vec![db]));
    fake.db_cluster_snapshots
        .insert((EU.to_owned(), Snapshots::Manual, None), first(&cluster));
    fake.db_cluster_snapshots.insert(
        (EU.to_owned(), Snapshots::Manual, second()),
        page(vec![cluster]),
    );
    collect::run_all(
        &fake,
        &regions(),
        &PasswordStandard::default(),
        &essential_eight::healthy_settings(),
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    let reads = fake.rds_reads.lock().unwrap().clone();
    for call in [
        format!("DescribeDBSnapshotAttributes {EU} {MANUAL_SNAPSHOT}"),
        format!("DescribeDBClusterSnapshotAttributes {EU} {MANUAL_CLUSTER_SNAPSHOT}"),
    ] {
        assert_eq!(
            reads.iter().filter(|read| **read == call).count(),
            1,
            "{call}"
        );
    }
}

/// The eight RDS family tests.
fn rds_rules() -> [RuleIdentity; 8] {
    [
        rules::RDS_NOT_PUBLIC,
        rules::RDS_ENCRYPTED,
        rules::RDS_SNAPSHOTS_NOT_PUBLIC,
        rules::RDS_SNAPSHOTS_ENCRYPTED,
        rules::DOCUMENTDB_ENCRYPTED,
        rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC,
        rules::NEPTUNE_ENCRYPTED,
        rules::NEPTUNE_SNAPSHOTS_NOT_PUBLIC,
    ]
}

/// A run whose deadline has passed starts no RDS read: each RDS test is insufficient evidence
/// that nothing was read for.
#[tokio::test]
async fn a_run_past_its_deadline_starts_no_rds_read() {
    let fake = healthy();
    let (evaluations, _) = collect::run_all(
        &fake,
        &regions(),
        &PasswordStandard::default(),
        &essential_eight::healthy_settings(),
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        Instant::now(),
    )
    .await;
    for rule in rds_rules() {
        assert_eq!(
            settle(evaluations.clone(), rule),
            (
                Outcome::InsufficientEvidence,
                CoverageState::Unknown,
                vec![CoverageReason::SourceUnavailable]
            ),
            "{}",
            rule.id
        );
    }
    assert_eq!(*fake.rds_reads.lock().unwrap(), Vec::<String>::new());
}

/// A DescribeDBClusters call that never answers ends with the run's deadline. The Region it
/// hangs in is a gap, the Region read before it keeps its reads, and no RDS read starts after
/// the deadline.
#[tokio::test]
async fn an_rds_read_that_never_answers_ends_by_the_run_deadline() {
    let mut fake = healthy();
    fake.clusters_never_answer = Some(US.to_owned());
    let deadline = Instant::now() + Duration::from_millis(300);
    let (evaluations, _) = tokio::time::timeout(
        Duration::from_secs(3),
        collect::run_all(
            &fake,
            &regions(),
            &PasswordStandard::default(),
            &essential_eight::healthy_settings(),
            &identity_center::healthy_settings(),
            &identity_center::healthy_roster(),
            fake.now_utc,
            deadline,
        ),
    )
    .await
    .expect("the run ends by its deadline");
    assert_eq!(
        settle(evaluations.clone(), rules::RDS_NOT_PUBLIC),
        (Outcome::Passed, CoverageState::Complete, Vec::new())
    );
    for rule in rds_rules() {
        if rule.id == rules::RDS_NOT_PUBLIC.id {
            continue;
        }
        assert_eq!(
            settle(evaluations.clone(), rule),
            (
                Outcome::InsufficientEvidence,
                CoverageState::Partial,
                vec![CoverageReason::SourceUnavailable]
            ),
            "{}",
            rule.id
        );
    }
    let (_, encrypted) = evaluations
        .iter()
        .find(|(identity, _)| identity.id == rules::RDS_ENCRYPTED.id)
        .unwrap();
    assert_eq!(encrypted.unread, vec![US.to_owned()]);
    let reads = fake.rds_reads.lock().unwrap().clone();
    let in_us: Vec<String> = reads
        .iter()
        .filter(|call| call.contains(US))
        .cloned()
        .collect();
    let expected = [
        format!("DescribeDBInstances {US} None"),
        format!("DescribeDBClusters {US} None None"),
    ];
    assert_eq!(in_us, expected);
    assert!(
        !reads.iter().any(|call| call.contains("Attributes")),
        "{reads:?}"
    );
}

/// Evidence text names trails by name and home Region and never prints an ARN or a GuardDuty
/// detector ID.
#[tokio::test]
async fn evidence_names_trails_and_detectors_without_raw_identifiers() {
    let fake = healthy();
    let regions = regions();
    let (evaluations, _) = collect::run_all(
        &fake,
        &regions,
        &PasswordStandard::default(),
        &essential_eight::healthy_settings(),
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    for (rule, evaluation) in evaluations {
        if rule.id != rules::CLOUDTRAIL.id && rule.id != rules::GUARDDUTY.id {
            continue;
        }
        for fact in &evaluation.facts {
            assert!(
                !fact.detail.contains("arn:"),
                "{}: {}",
                rule.id,
                fact.detail
            );
            assert!(
                !fact.detail.contains("detector-"),
                "{}: {}",
                rule.id,
                fact.detail
            );
        }
        if rule.id == rules::CLOUDTRAIL.id {
            assert!(
                evaluation
                    .facts
                    .iter()
                    .any(|fact| fact.detail.contains("organization-audit (us-east-1)"))
            );
        }
    }
}

/// The portable export of a check record, replayed offline as an auditor would.
fn replayed(
    mut record: serde_json::Value,
    prefix: &str,
) -> std::io::Result<crate::connector_contract::portable::Verification> {
    use sha2::{Digest, Sha256};
    record.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&record).unwrap());
    let judges: Vec<_> = rules::JUDGES
        .into_iter()
        .chain(rules::IDENTITY_CENTER_JUDGES)
        .collect();
    crate::connector_contract::portable::Bundle {
        format: crate::connector_contract::portable::FORMAT.into(),
        workspace_id: "northwind".into(),
        check_id: format!("{prefix}-{}", hex_lower(digest)),
        record,
    }
    .replay_judged(rules::ALL, &judges)
}

/// The healthy account, except that each test added with the IAM, EC2 and RDS reads fails.
fn failing() -> Fake {
    let mut fake = healthy();
    with_report_users(&mut fake, vec![console_user("priya", false)]);
    let mut items = authorization();
    items.push(managed(
        "arn:aws:iam::111122223333:policy/ops-everything",
        "ops-everything",
        1,
        EVERYTHING,
    ));
    items.push(Authorization::Role(principal(
        "ops",
        &["arn:aws:iam::111122223333:policy/ops-everything"],
        Vec::new(),
    )));
    fake.authorization = HashMap::from([(None, page(items))]);
    fake.group_rules.insert(
        (US.to_owned(), None),
        page(vec![ingress("sgr-0ssh00000000000003", 22, 22, "0.0.0.0/0")]),
    );
    fake.interfaces.insert(
        (US.to_owned(), WEB_GROUP.to_owned()),
        page(vec![NetworkInterface {
            id: "eni-0123456789abcdef0".to_owned(),
            instance: Some("i-0123456789abcdef0".to_owned()),
        }]),
    );
    fake.volumes.insert(
        (US.to_owned(), None),
        page(vec![volume("vol-0bbbbccccddddeeee", true, Some(false))]),
    );
    fake.snapshots.insert(
        (US.to_owned(), None),
        page(vec!["snap-0123456789abcdef0".to_owned()]),
    );
    fake.images.insert(
        (EU.to_owned(), None),
        page(vec!["ami-0123456789abcdef0".to_owned()]),
    );
    // A public instance without encryption, an unencrypted automated snapshot and a manual
    // snapshot every AWS account may restore.
    fake.db_instances.insert(
        (US.to_owned(), None),
        page(vec![db_instance(
            "legacy-db",
            Some(true),
            stored(Some("none"), Some(false)),
        )]),
    );
    fake.db_snapshots.insert(
        (EU.to_owned(), Snapshots::AutomatedAndManual, None),
        page(vec![db_resource(
            "rds:legacy-db-2026-12-05-03-10",
            "postgres",
            stored(None, Some(false)),
        )]),
    );
    fake.db_snapshot_restore.insert(
        (EU.to_owned(), MANUAL_SNAPSHOT.to_owned()),
        Ok(Some(vec!["all".to_owned()])),
    );
    fake.db_clusters.insert(
        (US.to_owned(), Some("docdb"), None),
        page(vec![db_resource(
            DOCUMENTDB_CLUSTER,
            "docdb",
            stored(Some("none"), Some(false)),
        )]),
    );
    fake.db_cluster_snapshot_restore.insert(
        (US.to_owned(), DOCUMENTDB_SNAPSHOT.to_owned()),
        Ok(Some(vec!["all".to_owned()])),
    );
    fake.db_clusters.insert(
        (EU.to_owned(), Some("neptune"), None),
        page(vec![db_resource(
            NEPTUNE_CLUSTER,
            "neptune",
            stored(None, Some(false)),
        )]),
    );
    fake.db_cluster_snapshot_restore.insert(
        (EU.to_owned(), NEPTUNE_SNAPSHOT.to_owned()),
        Ok(Some(vec![PARTNER_ACCOUNT.to_owned(), "all".to_owned()])),
    );
    resources::failing_account(&mut fake);
    storage::failing_account(&mut fake);
    essential_eight::failing_account(&mut fake);
    identity_center::failing_account(&mut fake);
    critical::failing_account(&mut fake);
    fake.security_alternate_contact = Ok(None);
    fake.log_subscription_filters.insert(
        (US.to_owned(), SERVER_LOG_GROUP.to_owned(), None),
        page(Vec::new()),
    );
    let us_detector = format!("detector-{US}");
    fake.guardduty_coverage.insert(
        (US.to_owned(), us_detector.clone(), None),
        page(vec![
            GuardDutyCoverageResource {
                resource_id: "i-0lnx123456789abcd".to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("UNHEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: Some("AGENT_UNHEALTHY".to_owned()),
                updated_at: Some(fake.now_utc - chrono::Duration::hours(1)),
            },
            GuardDutyCoverageResource {
                resource_id: "i-0win123456789abcd".to_owned(),
                resource_type: Some("EC2".to_owned()),
                ecs_is_fargate: false,
                coverage_status: Some("HEALTHY".to_owned()),
                agent_version: Some("1.9.0".to_owned()),
                issue: None,
                updated_at: Some(fake.now_utc - chrono::Duration::hours(1)),
            },
        ]),
    );
    fake.guardduty_finding_ids.insert(
        (US.to_owned(), us_detector.clone(), None),
        page(vec!["gd-overdue-high-1".to_owned()]),
    );
    fake.guardduty_findings.insert(
        (US.to_owned(), us_detector),
        Ok(vec![GuardDutyFinding {
            id: "gd-overdue-high-1".to_owned(),
            finding_type: Some("UnauthorizedAccess:EC2/SSHBruteForce".to_owned()),
            title: Some("SSH brute force".to_owned()),
            severity: Some(8.0),
            archived: Some(false),
            resource_id: Some("i-0lnx123456789abcd".to_owned()),
            created_at: Some(fake.now_utc - chrono::Duration::hours(48)),
            updated_at: Some(fake.now_utc - chrono::Duration::hours(1)),
            created_at_unparseable: false,
        }]),
    );
    fake
}

/// The healthy account, except that every IAM, EC2 and RDS read of those tests is denied.
fn denied() -> Fake {
    let mut fake = healthy();
    fake.report = Err(CallError::Denied);
    fake.authorization = HashMap::from([(None, Err(CallError::Denied))]);
    fake.security_alternate_contact = Err(CallError::Denied);
    fake.s3_bucket_versioning
        .insert(CLOUDTRAIL_BUCKET.to_owned(), Err(CallError::Denied));
    fake.s3_bucket_public_access_block
        .insert(CLOUDTRAIL_BUCKET.to_owned(), Err(CallError::Denied));
    fake.s3_bucket_policy_status
        .insert(CLOUDTRAIL_BUCKET.to_owned(), Err(CallError::Denied));
    fake.s3_bucket_policy
        .insert(CLOUDTRAIL_BUCKET.to_owned(), Err(CallError::Denied));
    essential_eight::denied_account(&mut fake);
    identity_center::denied_account(&mut fake);
    critical::denied_account(&mut fake);
    for region in regions() {
        let detector = format!("detector-{region}");
        fake.log_subscription_filters.insert(
            (region.clone(), SERVER_LOG_GROUP.to_owned(), None),
            Err(CallError::Denied),
        );
        fake.log_metric_filters.insert(
            (region.clone(), SERVER_LOG_GROUP.to_owned(), None),
            Err(CallError::Denied),
        );
        fake.cloudwatch_metric_alarms
            .insert((region.clone(), None), Err(CallError::Denied));
        fake.cloudwatch_composite_alarms
            .insert((region.clone(), None), Err(CallError::Denied));
        fake.elb_v2_load_balancers
            .insert((region.clone(), None), Err(CallError::Denied));
        fake.classic_load_balancers
            .insert((region.clone(), None), Err(CallError::Denied));
        fake.guardduty_detector
            .insert((region.clone(), detector.clone()), Err(CallError::Denied));
        fake.guardduty_coverage.insert(
            (region.clone(), detector.clone(), None),
            Err(CallError::Denied),
        );
        fake.guardduty_finding_ids.insert(
            (region.clone(), detector.clone(), None),
            Err(CallError::Denied),
        );
        fake.guardduty_findings
            .insert((region.clone(), detector), Err(CallError::Denied));
        fake.security_hub_threat_findings
            .insert((region.clone(), None), Err(CallError::Denied));
        fake.group_rules
            .insert((region.clone(), None), Err(CallError::Denied));
        fake.volumes
            .insert((region.clone(), None), Err(CallError::Denied));
        fake.snapshots
            .insert((region.clone(), None), Err(CallError::Denied));
        fake.snapshot_state
            .insert(region.clone(), Err(CallError::Denied));
        fake.images
            .insert((region.clone(), None), Err(CallError::Denied));
        fake.image_state
            .insert(region.clone(), Err(CallError::Denied));
        fake.db_instances
            .insert((region.clone(), None), Err(CallError::Denied));
        for engine in [None, Some("docdb"), Some("neptune")] {
            fake.db_clusters
                .insert((region.clone(), engine, None), Err(CallError::Denied));
        }
        for kind in [Snapshots::AutomatedAndManual, Snapshots::Manual] {
            fake.db_snapshots
                .insert((region.clone(), kind, None), Err(CallError::Denied));
            fake.db_cluster_snapshots
                .insert((region.clone(), kind, None), Err(CallError::Denied));
        }
        resources::denied_region(&mut fake, &region);
        storage::denied_region(&mut fake, &region);
        essential_eight::denied_region(&mut fake, &region);
        critical::denied_region(&mut fake, &region);
    }
    fake
}

/// Every receipt replays offline to the outcome it recorded: passed on the healthy account,
/// failed where each IAM, EC2 and RDS test finds a problem, and insufficient evidence where their
/// reads are denied. A denied receipt relabelled as passed does not replay.
#[tokio::test]
async fn every_receipt_replays_offline_to_the_outcome_it_recorded() {
    let regions = regions();
    let e8_settings = essential_eight::healthy_settings();
    let idc_settings = identity_center::healthy_settings();
    let roster = identity_center::healthy_roster();
    let mut recorded: HashMap<&str, Vec<Outcome>> = HashMap::new();
    let mut denied_record = None;
    for (case, fake) in [
        ("healthy", healthy()),
        ("failing", failing()),
        ("denied", denied()),
    ] {
        let (evaluations, finished_at) = collect::run_all(
            &fake,
            &regions,
            &PasswordStandard::default(),
            &e8_settings,
            &idc_settings,
            &roster,
            fake.now_utc,
            lease(),
        )
        .await;
        for (rule, evaluation) in evaluations {
            let check = collect::result(
                ACCOUNT,
                &regions,
                rule,
                evaluation,
                fake.now_utc,
                finished_at,
            );
            let record = serde_json::to_value(&check).unwrap();
            let verified = replayed(record.clone(), rule.check_prefix).unwrap();
            assert_eq!(verified.outcome, check.outcome(), "{case}: {}", rule.id);
            recorded.entry(rule.id).or_default().push(check.outcome());
            if case == "denied" && rule.id == rules::CONSOLE_USERS_MFA.id {
                denied_record = Some(record);
            }
        }
    }
    for rule in [
        rules::CONSOLE_USERS_MFA,
        rules::ADMIN_USERS_MFA,
        rules::FULL_ADMIN_POLICIES,
        rules::ADMIN_PORTS,
        rules::HIGH_RISK_PORTS,
        rules::VOLUMES_ENCRYPTED,
        rules::PUBLIC_SNAPSHOTS,
        rules::PUBLIC_IMAGES,
        rules::RDS_NOT_PUBLIC,
        rules::RDS_ENCRYPTED,
        rules::RDS_SNAPSHOTS_NOT_PUBLIC,
        rules::RDS_SNAPSHOTS_ENCRYPTED,
        rules::DOCUMENTDB_ENCRYPTED,
        rules::DOCUMENTDB_SNAPSHOTS_NOT_PUBLIC,
        rules::NEPTUNE_ENCRYPTED,
        rules::NEPTUNE_SNAPSHOTS_NOT_PUBLIC,
        rules::QUEUE_POLICY,
        rules::TOPIC_POLICY,
        rules::KEY_POLICY,
        rules::FUNCTION_POLICY,
        rules::FUNCTION_URL_AUTH,
        rules::REPOSITORY_POLICY,
        rules::PUBLIC_DOCUMENTS,
        rules::EFS_ENCRYPTED,
        rules::ELASTICACHE_ENCRYPTED,
        rules::OPENSEARCH_ENCRYPTED,
        rules::REDSHIFT_ENCRYPTED,
        rules::DAX_ENCRYPTED,
        rules::RECOVERY_POINTS_ENCRYPTED,
        rules::REDSHIFT_NOT_PUBLIC,
        rules::REDSHIFT_PORT_NOT_OPEN,
        rules::REDSHIFT_SERVERLESS_NOT_PUBLIC,
        rules::INSPECTOR_VULNERABILITY_SLA,
        rules::BACKUP_VAULT_ACCESS_CONTROLS,
        rules::INSPECTOR_SCANNING_COVERAGE,
        rules::SSM_WINDOWS_FEATURE_INVENTORY,
        rules::SSM_APP_CONTROL_COMPLIANCE,
        rules::SSM_OS_VERSION_AND_EOL,
        rules::BACKUP_PLAN_COVERAGE_AND_JOBS,
        rules::BACKUP_RESTORE_TESTING,
        rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
        rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
        rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
        rules::S3_OBJECT_LOCK_COMPLIANCE,
        rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
        rules::S3_BUCKETS_NOT_PUBLIC,
        rules::AUTOSCALING_LAUNCHCONFIG_NO_PUBLIC_IP,
        rules::BEDROCK_AGENTCORE_RUNTIME_VPC,
        rules::BEDROCK_AGENTCORE_GATEWAY_AUTHORIZER,
        rules::BEDROCK_AGENTCORE_BROWSER_VPC,
        rules::BEDROCK_AGENTCORE_CODE_INTERPRETER_PRIVATE,
        rules::CODEBUILD_NO_PLAINTEXT_AWS_CREDENTIALS,
        rules::DMS_REPLICATION_INSTANCE_NOT_PUBLIC,
        rules::EMR_PRIMARY_NODE_NO_PUBLIC_IP,
        rules::EMR_BLOCK_PUBLIC_ACCESS,
        rules::OPENSEARCH_IN_VPC,
        rules::MSK_NOT_PUBLIC,
        rules::SAGEMAKER_NOTEBOOK_NO_DIRECT_INTERNET,
    ] {
        assert_eq!(
            recorded[rule.id],
            vec![
                Outcome::Passed,
                Outcome::Failed,
                Outcome::InsufficientEvidence
            ],
            "{}",
            rule.id
        );
    }
    let mut relabelled = denied_record.unwrap();
    relabelled["outcome"] = serde_json::json!("passed");
    assert!(replayed(relabelled, rules::CONSOLE_USERS_MFA.check_prefix).is_err());

    // A run that listed no Region records the account as its scope, so its receipts replay.
    let now = Utc::now();
    for (rule, evaluation) in collect::not_read(
        CallError::Denied,
        "EC2 DescribeRegions",
        &e8_settings,
        &idc_settings,
    ) {
        let check = collect::result(ACCOUNT, &[], rule, evaluation, now, now);
        assert_eq!(
            check.collection().run.requested_scope,
            vec![ACCOUNT.to_owned()]
        );
        let verified = replayed(serde_json::to_value(&check).unwrap(), rule.check_prefix).unwrap();
        assert_eq!(
            verified.outcome,
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
    }
}

/// The healthy account, except that GetCredentialReport never answers.
struct Hanging(Fake);

impl Source for Hanging {
    async fn public_access_block(&self) -> Answer<Option<PublicAccessBlock>> {
        self.0.public_access_block().await
    }
    async fn trails(&self, region: &str) -> Answer<Vec<Trail>> {
        self.0.trails(region).await
    }
    async fn trail_status(&self, region: &str, arn: &str) -> Answer<TrailStatus> {
        self.0.trail_status(region, arn).await
    }
    async fn management_events(&self, region: &str, arn: &str) -> Answer<ManagementEvents> {
        self.0.management_events(region, arn).await
    }
    async fn request_credential_report(&self) -> Answer<bool> {
        Ok(false)
    }
    async fn credential_report(&self) -> Answer<CredentialReport> {
        std::future::pending().await
    }
    async fn account_summary(&self) -> Answer<AccountSummary> {
        self.0.account_summary().await
    }
    async fn password_policy(&self) -> Answer<Option<PasswordPolicy>> {
        self.0.password_policy().await
    }
    async fn guardduty_detectors(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0.guardduty_detectors(region, token).await
    }
    async fn ebs_encryption_by_default(&self, region: &str) -> Answer<bool> {
        self.0.ebs_encryption_by_default(region).await
    }
    async fn analyzers(&self, region: &str, token: Option<String>) -> Answer<Page<Analyzer>> {
        self.0.analyzers(region, token).await
    }
    async fn config_state(&self, region: &str) -> Answer<ConfigState> {
        self.0.config_state(region).await
    }
    async fn security_hub(&self, region: &str) -> Answer<bool> {
        self.0.security_hub(region).await
    }
    async fn enabled_standards(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<StandardStatus>> {
        self.0.enabled_standards(region, token).await
    }
    async fn authorization_details(&self, token: Option<String>) -> Answer<Page<Authorization>> {
        self.0.authorization_details(token).await
    }
    async fn security_group_rules(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<SecurityGroupRule>> {
        self.0.security_group_rules(region, token).await
    }
    async fn group_interfaces(
        &self,
        region: &str,
        group: &str,
        token: Option<String>,
    ) -> Answer<Page<NetworkInterface>> {
        self.0.group_interfaces(region, group, token).await
    }
    async fn volumes(&self, region: &str, token: Option<String>) -> Answer<Page<Volume>> {
        self.0.volumes(region, token).await
    }
    async fn public_snapshots(&self, region: &str, token: Option<String>) -> Answer<Page<String>> {
        self.0.public_snapshots(region, token).await
    }
    async fn snapshot_block_public_access(&self, region: &str) -> Answer<BlockPublicAccess> {
        self.0.snapshot_block_public_access(region).await
    }
    async fn public_images(&self, region: &str, token: Option<String>) -> Answer<Page<String>> {
        self.0.public_images(region, token).await
    }
    async fn db_instances(&self, region: &str, token: Option<String>) -> Answer<Page<DbInstance>> {
        self.0.db_instances(region, token).await
    }
    async fn db_clusters(
        &self,
        region: &str,
        engine: Option<&'static str>,
        token: Option<String>,
    ) -> Answer<Page<DbResource>> {
        self.0.db_clusters(region, engine, token).await
    }
    async fn db_snapshots(
        &self,
        region: &str,
        kind: Snapshots,
        token: Option<String>,
    ) -> Answer<Page<DbResource>> {
        self.0.db_snapshots(region, kind, token).await
    }
    async fn db_cluster_snapshots(
        &self,
        region: &str,
        kind: Snapshots,
        token: Option<String>,
    ) -> Answer<Page<DbResource>> {
        self.0.db_cluster_snapshots(region, kind, token).await
    }
    async fn db_snapshot_restore(
        &self,
        region: &str,
        snapshot: &str,
    ) -> Answer<Option<Vec<String>>> {
        self.0.db_snapshot_restore(region, snapshot).await
    }
    async fn db_cluster_snapshot_restore(
        &self,
        region: &str,
        snapshot: &str,
    ) -> Answer<Option<Vec<String>>> {
        self.0.db_cluster_snapshot_restore(region, snapshot).await
    }
    async fn image_block_public_access(&self, region: &str) -> Answer<BlockPublicAccess> {
        self.0.image_block_public_access(region).await
    }
    async fn policy_resources(
        &self,
        kind: PolicyResource,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0.policy_resources(kind, region, token).await
    }
    async fn resource_policy(
        &self,
        kind: PolicyResource,
        region: &str,
        resource: &str,
    ) -> PolicyRead {
        self.0.resource_policy(kind, region, resource).await
    }
    async fn function_urls(
        &self,
        region: &str,
        function: &str,
        token: Option<String>,
    ) -> Answer<Page<FunctionUrl>> {
        self.0.function_urls(region, function, token).await
    }
    async fn documents(&self, region: &str, token: Option<String>) -> Answer<Page<String>> {
        self.0.documents(region, token).await
    }
    async fn document_shares(
        &self,
        region: &str,
        document: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0.document_shares(region, document, token).await
    }
    async fn document_public_sharing(&self, region: &str) -> Answer<Option<String>> {
        self.0.document_public_sharing(region).await
    }
    async fn file_systems(&self, region: &str, token: Option<String>) -> Answer<Page<FileSystem>> {
        self.0.file_systems(region, token).await
    }
    async fn replication_groups(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<ReplicationGroup>> {
        self.0.replication_groups(region, token).await
    }
    async fn domains(&self, region: &str) -> Answer<Vec<Domain>> {
        self.0.domains(region).await
    }
    async fn domain_details(&self, region: &str, domain: &str) -> Answer<DomainDetails> {
        self.0.domain_details(region, domain).await
    }
    async fn redshift_clusters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<RedshiftCluster>> {
        self.0.redshift_clusters(region, token).await
    }
    async fn dax_clusters(&self, region: &str, token: Option<String>) -> Answer<Page<DaxCluster>> {
        self.0.dax_clusters(region, token).await
    }
    async fn backup_vaults(&self, region: &str, token: Option<String>) -> Answer<Page<String>> {
        self.0.backup_vaults(region, token).await
    }
    async fn recovery_points(
        &self,
        region: &str,
        vault: &str,
        token: Option<String>,
    ) -> Answer<Page<RecoveryPoint>> {
        self.0.recovery_points(region, vault, token).await
    }
    async fn workgroups(&self, region: &str, token: Option<String>) -> Answer<Page<Workgroup>> {
        self.0.workgroups(region, token).await
    }
    async fn ec2_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<Ec2Instance>> {
        self.0.ec2_instances(region, token).await
    }
    async fn inspector_account_status(&self, region: &str) -> Answer<InspectorAccountStatus> {
        self.0.inspector_account_status(region).await
    }
    async fn inspector_findings(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<InspectorFinding>> {
        self.0.inspector_findings(region, token).await
    }
    async fn inspector_coverage(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<InspectorCoveredResource>> {
        self.0.inspector_coverage(region, token).await
    }
    async fn inspector_configuration(&self, region: &str) -> Answer<InspectorConfiguration> {
        self.0.inspector_configuration(region).await
    }
    async fn backup_vault_details(&self, region: &str, vault: &str) -> Answer<BackupVaultDetails> {
        self.0.backup_vault_details(region, vault).await
    }
    async fn backup_vault_access_policy(
        &self,
        region: &str,
        vault: &str,
    ) -> Answer<Option<String>> {
        self.0.backup_vault_access_policy(region, vault).await
    }
    async fn backup_plan_ids(&self, region: &str, token: Option<String>) -> Answer<Page<String>> {
        self.0.backup_plan_ids(region, token).await
    }
    async fn backup_plan(&self, region: &str, plan_id: &str) -> Answer<BackupPlan> {
        self.0.backup_plan(region, plan_id).await
    }
    async fn backup_selection_ids(
        &self,
        region: &str,
        plan_id: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0.backup_selection_ids(region, plan_id, token).await
    }
    async fn backup_selection(
        &self,
        region: &str,
        plan_id: &str,
        selection_id: &str,
    ) -> Answer<BackupSelection> {
        self.0.backup_selection(region, plan_id, selection_id).await
    }
    async fn protected_resources(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<ProtectedResource>> {
        self.0.protected_resources(region, token).await
    }
    async fn backup_jobs(&self, region: &str, token: Option<String>) -> Answer<Page<BackupJob>> {
        self.0.backup_jobs(region, token).await
    }
    async fn restore_jobs(&self, region: &str, token: Option<String>) -> Answer<Page<RestoreJob>> {
        self.0.restore_jobs(region, token).await
    }
    async fn managed_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<ManagedInstance>> {
        self.0.managed_instances(region, token).await
    }
    async fn inventory_entries(
        &self,
        region: &str,
        instance_id: &str,
        type_name: &str,
        token: Option<String>,
    ) -> Answer<Page<BTreeMap<String, String>>> {
        self.0
            .inventory_entries(region, instance_id, type_name, token)
            .await
    }
    async fn compliance_items(
        &self,
        region: &str,
        compliance_type: &str,
        token: Option<String>,
    ) -> Answer<Page<SsmComplianceItem>> {
        self.0
            .compliance_items(region, compliance_type, token)
            .await
    }
    async fn ssm_associations(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<SsmAssociation>> {
        self.0.ssm_associations(region, token).await
    }
    async fn describe_ssm_association(
        &self,
        region: &str,
        association_id: &str,
    ) -> Answer<SsmAssociation> {
        self.0
            .describe_ssm_association(region, association_id)
            .await
    }
    async fn ssm_parameter(&self, region: &str, name: &str) -> Answer<Option<String>> {
        self.0.ssm_parameter(region, name).await
    }
    async fn log_groups(&self, region: &str, token: Option<String>) -> Answer<Page<LogGroup>> {
        self.0.log_groups(region, token).await
    }
    async fn has_log_events(
        &self,
        region: &str,
        log_group: &str,
        start_ms: i64,
        end_ms: i64,
        token: Option<String>,
    ) -> Answer<LogEventsPage> {
        self.0
            .has_log_events(region, log_group, start_ms, end_ms, token)
            .await
    }
    async fn s3_buckets(&self, token: Option<String>) -> Answer<Page<S3Bucket>> {
        self.0.s3_buckets(token).await
    }
    async fn s3_object_lock(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> Answer<S3ObjectLockRead> {
        self.0.s3_object_lock(bucket, bucket_region).await
    }
    async fn security_hub_runtime_controls(
        &self,
        region: &str,
    ) -> Answer<Vec<SecurityHubControlStatus>> {
        self.0.security_hub_runtime_controls(region).await
    }
    async fn security_hub_runtime_findings(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<SecurityHubRuntimeFinding>> {
        self.0.security_hub_runtime_findings(region, token).await
    }
    async fn security_alternate_contact(&self) -> Answer<Option<SecurityAlternateContact>> {
        self.0.security_alternate_contact().await
    }
    async fn s3_bucket_versioning(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> Answer<S3BucketVersioningRead> {
        self.0.s3_bucket_versioning(bucket, bucket_region).await
    }
    async fn s3_bucket_public_access_block(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> Answer<S3BucketPublicAccessBlockRead> {
        self.0
            .s3_bucket_public_access_block(bucket, bucket_region)
            .await
    }
    async fn s3_bucket_policy_status(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> Answer<S3BucketPolicyStatusRead> {
        self.0.s3_bucket_policy_status(bucket, bucket_region).await
    }
    async fn s3_bucket_policy(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> Answer<S3BucketPolicyRead> {
        self.0.s3_bucket_policy(bucket, bucket_region).await
    }
    async fn log_metric_filters(
        &self,
        region: &str,
        log_group: &str,
        token: Option<String>,
    ) -> Answer<Page<LogMetricFilter>> {
        self.0.log_metric_filters(region, log_group, token).await
    }
    async fn log_subscription_filters(
        &self,
        region: &str,
        log_group: &str,
        token: Option<String>,
    ) -> Answer<Page<LogSubscriptionFilter>> {
        self.0
            .log_subscription_filters(region, log_group, token)
            .await
    }
    async fn cloudwatch_metric_alarms(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<CloudWatchMetricAlarm>> {
        self.0.cloudwatch_metric_alarms(region, token).await
    }
    async fn cloudwatch_composite_alarms(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<CloudWatchCompositeAlarm>> {
        self.0.cloudwatch_composite_alarms(region, token).await
    }
    async fn guardduty_detector(&self, region: &str, detector: &str) -> Answer<GuardDutyDetector> {
        self.0.guardduty_detector(region, detector).await
    }
    async fn guardduty_coverage(
        &self,
        region: &str,
        detector: &str,
        token: Option<String>,
    ) -> Answer<Page<GuardDutyCoverageResource>> {
        self.0.guardduty_coverage(region, detector, token).await
    }
    async fn guardduty_finding_ids(
        &self,
        region: &str,
        detector: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0.guardduty_finding_ids(region, detector, token).await
    }
    async fn guardduty_findings(
        &self,
        region: &str,
        detector: &str,
        finding_ids: &[String],
    ) -> Answer<Vec<GuardDutyFinding>> {
        self.0
            .guardduty_findings(region, detector, finding_ids)
            .await
    }
    async fn security_hub_threat_findings(
        &self,
        region: &str,
        products: &[String],
        token: Option<String>,
    ) -> Answer<Page<SecurityHubThreatFinding>> {
        self.0
            .security_hub_threat_findings(region, products, token)
            .await
    }
    async fn sso_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterInstance>> {
        self.0.sso_instances(region, token).await
    }
    async fn sso_describe_instance(
        &self,
        region: &str,
        instance_arn: &str,
    ) -> Answer<IdentityCenterInstanceDetails> {
        self.0.sso_describe_instance(region, instance_arn).await
    }
    async fn sso_permission_sets(
        &self,
        region: &str,
        instance_arn: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0
            .sso_permission_sets(region, instance_arn, token)
            .await
    }
    async fn sso_permission_set(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
    ) -> Answer<IdentityCenterPermissionSet> {
        self.0
            .sso_permission_set(region, instance_arn, permission_set_arn)
            .await
    }
    async fn sso_managed_policies(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterManagedPolicy>> {
        self.0
            .sso_managed_policies(region, instance_arn, permission_set_arn, token)
            .await
    }
    async fn sso_inline_policy(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
    ) -> Answer<Option<String>> {
        self.0
            .sso_inline_policy(region, instance_arn, permission_set_arn)
            .await
    }
    async fn sso_customer_managed_policy_refs(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterCustomerManagedPolicyRef>> {
        self.0
            .sso_customer_managed_policy_refs(region, instance_arn, permission_set_arn, token)
            .await
    }
    async fn sso_provisioned_accounts(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0
            .sso_provisioned_accounts(region, instance_arn, permission_set_arn, token)
            .await
    }
    async fn sso_account_assignments(
        &self,
        region: &str,
        instance_arn: &str,
        account_id: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterAssignment>> {
        self.0
            .sso_account_assignments(region, instance_arn, account_id, permission_set_arn, token)
            .await
    }
    async fn identity_store_users(
        &self,
        region: &str,
        identity_store_id: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterUser>> {
        self.0
            .identity_store_users(region, identity_store_id, token)
            .await
    }
    async fn identity_store_groups(
        &self,
        region: &str,
        identity_store_id: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterGroup>> {
        self.0
            .identity_store_groups(region, identity_store_id, token)
            .await
    }
    async fn identity_store_group_memberships(
        &self,
        region: &str,
        identity_store_id: &str,
        group_id: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterGroupMembership>> {
        self.0
            .identity_store_group_memberships(region, identity_store_id, group_id, token)
            .await
    }
    async fn elb_v2_load_balancers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<ElbV2LoadBalancer>> {
        self.0.elb_v2_load_balancers(region, token).await
    }
    async fn elb_v2_target_groups(
        &self,
        region: &str,
        load_balancer_arn: &str,
        token: Option<String>,
    ) -> Answer<Page<ElbV2TargetGroup>> {
        self.0
            .elb_v2_target_groups(region, load_balancer_arn, token)
            .await
    }
    async fn elb_v2_target_health(
        &self,
        region: &str,
        target_group_arn: &str,
    ) -> Answer<Vec<ElbTarget>> {
        self.0.elb_v2_target_health(region, target_group_arn).await
    }
    async fn classic_load_balancers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<ClassicLoadBalancer>> {
        self.0.classic_load_balancers(region, token).await
    }
    async fn s3_bucket_acl(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> Answer<S3BucketAclRead> {
        self.0.s3_bucket_acl(bucket, bucket_region).await
    }
    async fn launch_configurations(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<LaunchConfiguration>> {
        self.0.launch_configurations(region, token).await
    }
    async fn agent_runtimes(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<RegionalService<Page<AgentRuntimeSummary>>> {
        self.0.agent_runtimes(region, token).await
    }
    async fn agent_runtime(&self, region: &str, runtime_id: &str) -> Answer<AgentRuntimeDetails> {
        self.0.agent_runtime(region, runtime_id).await
    }
    async fn agent_gateways(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<RegionalService<Page<AgentGatewaySummary>>> {
        self.0.agent_gateways(region, token).await
    }
    async fn agent_gateway(&self, region: &str, gateway_id: &str) -> Answer<AgentGatewayDetails> {
        self.0.agent_gateway(region, gateway_id).await
    }
    async fn agent_browsers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<RegionalService<Page<AgentBrowserSummary>>> {
        self.0.agent_browsers(region, token).await
    }
    async fn agent_browser(&self, region: &str, browser_id: &str) -> Answer<AgentBrowserDetails> {
        self.0.agent_browser(region, browser_id).await
    }
    async fn agent_code_interpreters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<RegionalService<Page<AgentCodeInterpreterSummary>>> {
        self.0.agent_code_interpreters(region, token).await
    }
    async fn agent_code_interpreter(
        &self,
        region: &str,
        code_interpreter_id: &str,
    ) -> Answer<AgentCodeInterpreterDetails> {
        self.0
            .agent_code_interpreter(region, code_interpreter_id)
            .await
    }
    async fn codebuild_project_names(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0.codebuild_project_names(region, token).await
    }
    async fn codebuild_projects(&self, region: &str, names: &[String]) -> Answer<CodeBuildBatch> {
        self.0.codebuild_projects(region, names).await
    }
    async fn dms_replication_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<DmsReplicationInstance>> {
        self.0.dms_replication_instances(region, token).await
    }
    async fn emr_clusters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<EmrClusterSummary>> {
        self.0.emr_clusters(region, token).await
    }
    async fn emr_cluster(&self, region: &str, cluster_id: &str) -> Answer<EmrClusterDetails> {
        self.0.emr_cluster(region, cluster_id).await
    }
    async fn emr_primary_instances(
        &self,
        region: &str,
        cluster_id: &str,
        collection: EmrInstanceCollection,
        token: Option<String>,
    ) -> Answer<Page<EmrInstance>> {
        self.0
            .emr_primary_instances(region, cluster_id, collection, token)
            .await
    }
    async fn emr_block_public_access(&self, region: &str) -> Answer<EmrBlockPublicAccess> {
        self.0.emr_block_public_access(region).await
    }
    async fn msk_clusters(&self, region: &str, token: Option<String>) -> Answer<Page<MskCluster>> {
        self.0.msk_clusters(region, token).await
    }
    async fn sagemaker_notebook_names(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0.sagemaker_notebook_names(region, token).await
    }
    async fn sagemaker_notebook(
        &self,
        region: &str,
        name: &str,
    ) -> Answer<SageMakerNotebookDetails> {
        self.0.sagemaker_notebook(region, name).await
    }
    fn account_id(&self) -> &str {
        self.0.account_id()
    }
    fn utc_now(&self) -> DateTime<Utc> {
        self.0.utc_now()
    }
}

/// A credential report that never answers ends with the run's budget: its five tests are
/// insufficient evidence and every other test keeps its result.
#[tokio::test]
async fn a_credential_report_that_never_answers_ends_by_the_run_deadline() {
    let regions = regions();
    let hanging = Hanging(healthy());
    let started_at = hanging.0.now_utc;
    let deadline = Instant::now() + Duration::from_millis(300);
    let (evaluations, _) = tokio::time::timeout(
        Duration::from_secs(3),
        collect::run_all(
            &hanging,
            &regions,
            &PasswordStandard::default(),
            &essential_eight::healthy_settings(),
            &identity_center::healthy_settings(),
            &identity_center::healthy_roster(),
            started_at,
            deadline,
        ),
    )
    .await
    .expect("the run ends by its deadline");
    for (rule, evaluation) in evaluations {
        let report = [
            rules::ROOT_MFA.id,
            rules::ROOT_ACCESS_KEYS.id,
            rules::PASSWORD_POLICY.id,
            rules::CONSOLE_USERS_MFA.id,
            rules::ADMIN_USERS_MFA.id,
        ]
        .contains(&rule.id);
        let expected = if report {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        };
        assert_eq!(evaluation.outcome, expected, "{}", rule.id);
    }
}

#[test]
fn a_run_that_could_not_open_a_session_records_every_test_as_insufficient() {
    let now = Utc::now();
    for (rule, evaluation) in collect::not_read(
        CallError::Denied,
        "STS AssumeRole",
        &EssentialEightSettings::defaults(),
        &IdentityCenterSettings::defaults(),
    ) {
        let result = collect::result(ACCOUNT, &regions(), rule, evaluation, now, now);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
    }
}

#[tokio::test]
async fn p1_281_8_aws_missing_opt_in_log_permissions_never_degrade_connector_health() {
    use crate::connector_contract::health::HealthState;

    let mut fake = healthy();
    assert!(!fake.ssm_parameters.is_empty());
    assert!(!fake.has_log_events.is_empty());
    for value in fake.ssm_parameters.values_mut() {
        *value = Err(CallError::Denied);
    }
    for value in fake.has_log_events.values_mut() {
        *value = Err(CallError::Denied);
    }
    let (evaluations, _) = collect::run_all(
        &fake,
        &regions(),
        &PasswordStandard::default(),
        &essential_eight::healthy_settings(),
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;
    let (cw_rule, cw_eval) = evaluations
        .iter()
        .find(|(rule, _)| rule.id == rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING.id)
        .expect("cloudwatch app-control evaluation present");
    let settled_cw = collect::result(
        ACCOUNT,
        &regions(),
        *cw_rule,
        cw_eval.clone(),
        fake.now_utc,
        fake.now_utc,
    );
    assert_eq!(settled_cw.outcome(), Outcome::InsufficientEvidence);
    assert!(
        cw_eval
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    let health = super::run_health(None, &evaluations);
    assert_eq!(
        health.state,
        HealthState::Verified,
        "missing opt-in ssm:GetParameter / logs:FilterLogEvents must never degrade AWS connector health: {health:?}"
    );
    assert_eq!(health.reason, None);

    // Denying a required permission (logs:DescribeLogGroups) must still degrade connector health.
    let mut required_denied = healthy();
    required_denied
        .log_groups
        .insert((US.to_owned(), None), Err(CallError::Denied));
    let (degraded_evals, _) = collect::run_all(
        &required_denied,
        &regions(),
        &PasswordStandard::default(),
        &essential_eight::healthy_settings(),
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        required_denied.now_utc,
        lease(),
    )
    .await;
    let degraded = super::run_health(None, &degraded_evals);
    assert_eq!(degraded.state, HealthState::Degraded);
    assert_eq!(degraded.reason, Some(CoverageReason::MissingPermission));
}

#[tokio::test]
async fn aws_unset_essential_eight_settings_record_setting_not_set_and_blocking_settings() {
    use crate::{
        aws_connector::essential_eight_settings::{
            self, APP_CONTROL_ASSOCIATION, APP_CONTROL_COMPLIANCE_TYPE, BACKUP_ADMIN_PRINCIPALS,
            BACKUP_MAX_JOB_AGE_DAYS, BACKUP_REQUIRE_CMK, BACKUP_RESILIENCE_MODE,
            CW_APP_CONTROL_EVENT_WINDOW_HOURS, CW_APP_CONTROL_PARAMETER,
            PLAN_BACKUP_MIN_RETENTION_DAYS, RESTORE_TEST_INTERVAL_DAYS, S3_BACKUP_BUCKETS,
            S3_OBJECT_LOCK_MIN_RETENTION_DAYS, VAULT_LOCK_BACKUP_MIN_RETENTION_DAYS,
        },
        connector_contract::{health::HealthState, portable},
    };

    let fake = healthy();
    let (evaluations, finished_at) = collect::run_all(
        &fake,
        &regions(),
        &PasswordStandard::default(),
        &EssentialEightSettings::defaults(),
        &IdentityCenterSettings::defaults(),
        &identity_center::healthy_roster(),
        fake.now_utc,
        lease(),
    )
    .await;

    let health = super::run_health(None, &evaluations);
    assert_eq!(health.state, HealthState::Verified);
    assert_eq!(health.reason, None);

    let results: Vec<_> = evaluations
        .into_iter()
        .map(|(rule, eval)| {
            collect::recorded(
                "northwind",
                ACCOUNT,
                &regions(),
                rule,
                eval,
                fake.now_utc,
                finished_at,
            )
        })
        .collect();
    for result in &results {
        assert!(
            result.collection().coverage.complete_for_connection(),
            "{} must stay complete_for_connection when only settings are unset: {:?}",
            result.collection().rule.id,
            result.collection().coverage
        );
    }

    let expected: [(RuleIdentity, &[&str]); 8] = [
        (
            rules::SSM_APP_CONTROL_COMPLIANCE,
            &[APP_CONTROL_COMPLIANCE_TYPE.key, APP_CONTROL_ASSOCIATION.key],
        ),
        (
            rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
            &[
                CW_APP_CONTROL_PARAMETER.key,
                CW_APP_CONTROL_EVENT_WINDOW_HOURS.key,
            ],
        ),
        (
            rules::BACKUP_VAULT_ACCESS_CONTROLS,
            &[BACKUP_ADMIN_PRINCIPALS.key],
        ),
        (
            rules::BACKUP_PLAN_COVERAGE_AND_JOBS,
            &[
                PLAN_BACKUP_MIN_RETENTION_DAYS.key,
                BACKUP_MAX_JOB_AGE_DAYS.key,
            ],
        ),
        (
            rules::BACKUP_RESTORE_TESTING,
            &[RESTORE_TEST_INTERVAL_DAYS.key],
        ),
        (
            rules::BACKUP_VAULT_LOCK_IMMUTABILITY,
            &[VAULT_LOCK_BACKUP_MIN_RETENTION_DAYS.key],
        ),
        (
            rules::BACKUP_VAULT_SECURITY_AND_RESILIENCE,
            &[BACKUP_RESILIENCE_MODE.key, BACKUP_REQUIRE_CMK.key],
        ),
        (rules::S3_OBJECT_LOCK_COMPLIANCE, &[S3_BACKUP_BUCKETS.key]),
    ];

    for (rule, blocking) in expected {
        let result = results
            .iter()
            .find(|r| r.collection().rule.id == rule.id)
            .unwrap_or_else(|| panic!("missing result for {}", rule.id));
        assert_eq!(
            result.outcome(),
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet],
            "{}",
            rule.id
        );
        assert!(
            !result
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::UnconfirmedRoster),
            "{}",
            rule.id
        );
        assert_eq!(result.blocking_settings(), blocking, "{}", rule.id);
        let replayed = portable::export("northwind", result)
            .unwrap()
            .replay_judged(rules::ALL, &essential_eight_settings::JUDGES)
            .unwrap();
        assert_eq!(
            replayed.outcome,
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
    }

    // Secondary unset setting paths: Association without association name, CW parameter without
    // event window, and S3 backup buckets without Object Lock minimum retention days.
    let secondary: [(RuleIdentity, EssentialEightSettings, &[&str]); 3] = [
        (
            rules::SSM_APP_CONTROL_COMPLIANCE,
            EssentialEightSettings::defaults().with_app_control_compliance_type("Association"),
            &[APP_CONTROL_ASSOCIATION.key],
        ),
        (
            rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
            EssentialEightSettings::defaults()
                .with_cw_app_control_parameter("/open-compliance/cw-agent-app-control"),
            &[CW_APP_CONTROL_EVENT_WINDOW_HOURS.key],
        ),
        (
            rules::S3_OBJECT_LOCK_COMPLIANCE,
            EssentialEightSettings::defaults()
                .with_s3_backup_buckets(&["northwind-immutable-backups"]),
            &[S3_OBJECT_LOCK_MIN_RETENTION_DAYS.key],
        ),
    ];

    for (rule, settings, blocking) in secondary {
        let (evals, done) = collect::run_all(
            &fake,
            &regions(),
            &PasswordStandard::default(),
            &settings,
            &IdentityCenterSettings::defaults(),
            &identity_center::healthy_roster(),
            fake.now_utc,
            lease(),
        )
        .await;
        let eval = evals
            .into_iter()
            .find(|(id, _)| id.id == rule.id)
            .unwrap()
            .1;
        let result = collect::recorded(
            "northwind",
            ACCOUNT,
            &regions(),
            rule,
            eval,
            fake.now_utc,
            done,
        );
        assert_eq!(
            result.outcome(),
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet],
            "{}",
            rule.id
        );
        assert!(
            !result
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::UnconfirmedRoster),
            "{}",
            rule.id
        );
        assert_eq!(result.blocking_settings(), blocking, "{}", rule.id);
        let replayed = portable::export("northwind", &result)
            .unwrap()
            .replay_judged(rules::ALL, &essential_eight_settings::JUDGES)
            .unwrap();
        assert_eq!(
            replayed.outcome,
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
    }
}

#[tokio::test]
async fn p1_281_8_aws_default_role_verifies_healthy_without_opt_in_permissions() {
    use std::{collections::BTreeSet, path::PathBuf};

    use super::routes::{PermissionProbe, verify_with};
    use crate::connector_contract::health::{HealthChange, HealthState};

    /// Actions from AWS managed `SecurityAudit` policy used by the shipped AWS rules
    /// (excluding opt-in `logs:FilterLogEvents` and `ssm:GetParameter`, and excluding
    /// `backup:ListRestoreJobs`, which comes from the narrow inline policy).
    const SECURITY_AUDIT_ACTIONS: &[&str] = &[
        "access-analyzer:ListAnalyzers",
        "account:GetAlternateContact",
        "autoscaling:DescribeLaunchConfigurations",
        "backup:DescribeBackupVault",
        "backup:GetBackupPlan",
        "backup:GetBackupSelection",
        "backup:GetBackupVaultAccessPolicy",
        "backup:ListBackupJobs",
        "backup:ListBackupPlans",
        "backup:ListBackupSelections",
        "backup:ListBackupVaults",
        "backup:ListProtectedResources",
        "backup:ListRecoveryPointsByBackupVault",
        "bedrock-agentcore:GetAgentRuntime",
        "bedrock-agentcore:GetBrowser",
        "bedrock-agentcore:GetCodeInterpreter",
        "bedrock-agentcore:GetGateway",
        "bedrock-agentcore:ListAgentRuntimes",
        "bedrock-agentcore:ListBrowsers",
        "bedrock-agentcore:ListCodeInterpreters",
        "bedrock-agentcore:ListGateways",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetEventSelectors",
        "cloudtrail:GetTrailStatus",
        "cloudwatch:DescribeAlarms",
        "codebuild:BatchGetProjects",
        "codebuild:ListProjects",
        "config:DescribeConfigurationRecorderStatus",
        "config:DescribeConfigurationRecorders",
        "config:DescribeDeliveryChannels",
        "dax:DescribeClusters",
        "dms:DescribeReplicationInstances",
        "ec2:DescribeImages",
        "ec2:DescribeInstances",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeRegions",
        "ec2:DescribeSecurityGroupRules",
        "ec2:DescribeSnapshots",
        "ec2:DescribeVolumes",
        "ec2:GetEbsEncryptionByDefault",
        "ec2:GetImageBlockPublicAccessState",
        "ec2:GetSnapshotBlockPublicAccessState",
        "ecr:DescribeRepositories",
        "ecr:GetRepositoryPolicy",
        "elasticache:DescribeReplicationGroups",
        "elasticfilesystem:DescribeFileSystems",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
        "elasticmapreduce:DescribeCluster",
        "elasticmapreduce:GetBlockPublicAccessConfiguration",
        "elasticmapreduce:ListClusters",
        "elasticmapreduce:ListInstances",
        "es:DescribeDomain",
        "es:ListDomainNames",
        "guardduty:GetDetector",
        "guardduty:GetFindings",
        "guardduty:ListCoverage",
        "guardduty:ListDetectors",
        "guardduty:ListFindings",
        "iam:GenerateCredentialReport",
        "iam:GetAccountAuthorizationDetails",
        "iam:GetAccountPasswordPolicy",
        "iam:GetAccountSummary",
        "iam:GetCredentialReport",
        "identitystore:ListGroupMemberships",
        "identitystore:ListGroups",
        "identitystore:ListUsers",
        "inspector2:BatchGetAccountStatus",
        "inspector2:GetConfiguration",
        "inspector2:ListCoverage",
        "inspector2:ListFindings",
        "kafka:ListClustersV2",
        "kms:DescribeKey",
        "kms:GetKeyPolicy",
        "kms:ListKeys",
        "lambda:GetPolicy",
        "lambda:ListFunctionUrlConfigs",
        "lambda:ListFunctions",
        "logs:DescribeLogGroups",
        "logs:DescribeMetricFilters",
        "logs:DescribeSubscriptionFilters",
        "rds:DescribeDBClusterSnapshotAttributes",
        "rds:DescribeDBClusterSnapshots",
        "rds:DescribeDBClusters",
        "rds:DescribeDBInstances",
        "rds:DescribeDBSnapshotAttributes",
        "rds:DescribeDBSnapshots",
        "redshift-serverless:ListWorkgroups",
        "redshift:DescribeClusters",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketAcl",
        "s3:GetBucketObjectLockConfiguration",
        "s3:GetBucketPolicy",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketVersioning",
        "s3:ListAllMyBuckets",
        "sagemaker:DescribeNotebookInstance",
        "sagemaker:ListNotebookInstances",
        "securityhub:BatchGetSecurityControls",
        "securityhub:DescribeHub",
        "securityhub:GetEnabledStandards",
        "securityhub:GetFindings",
        "sns:GetTopicAttributes",
        "sns:ListTopics",
        "sqs:GetQueueAttributes",
        "sqs:ListQueues",
        "ssm:DescribeAssociation",
        "ssm:DescribeDocumentPermission",
        "ssm:DescribeInstanceInformation",
        "ssm:GetServiceSetting",
        "ssm:ListAssociations",
        "ssm:ListComplianceItems",
        "ssm:ListDocuments",
        "ssm:ListInventoryEntries",
        "sso:DescribeInstance",
        "sso:DescribePermissionSet",
        "sso:GetInlinePolicyForPermissionSet",
        "sso:ListAccountAssignments",
        "sso:ListAccountsForProvisionedPermissionSet",
        "sso:ListCustomerManagedPolicyReferencesInPermissionSet",
        "sso:ListInstances",
        "sso:ListManagedPoliciesInPermissionSet",
        "sso:ListPermissionSets",
    ];

    struct DefaultRoleProbe {
        granted: BTreeSet<String>,
        ssm_params: BTreeMap<String, Result<Option<String>, CallError>>,
        allowed_log_groups: BTreeSet<String>,
        probed: Mutex<Vec<String>>,
        probed_ssm_params: Mutex<Vec<String>>,
        probed_log_groups: Mutex<Vec<String>>,
    }

    impl PermissionProbe for DefaultRoleProbe {
        async fn probe(&self, action: &str) -> Option<CallError> {
            self.probed.lock().unwrap().push(action.to_owned());
            if self.granted.contains(action) {
                None
            } else {
                Some(CallError::Denied)
            }
        }

        async fn probe_ssm_parameter(&self, parameter: &str) -> Result<Option<String>, CallError> {
            self.probed_ssm_params
                .lock()
                .unwrap()
                .push(parameter.to_owned());
            self.ssm_params
                .get(parameter)
                .cloned()
                .unwrap_or(Err(CallError::Denied))
        }

        async fn probe_filter_log_events(&self, log_group: &str) -> Option<CallError> {
            self.probed_log_groups
                .lock()
                .unwrap()
                .push(log_group.to_owned());
            if self.allowed_log_groups.contains(log_group) {
                None
            } else {
                Some(CallError::Denied)
            }
        }

        async fn probe_sso_list_instances(&self) -> Result<Vec<IdentityCenterInstance>, CallError> {
            self.probed
                .lock()
                .unwrap()
                .push("sso:ListInstances".to_owned());
            if self.granted.contains("sso:ListInstances") {
                Ok(vec![IdentityCenterInstance {
                    arn: "arn:aws:sso:::instance/ssoins-7223000000000001".to_owned(),
                    identity_store_id: "d-9067000001".to_owned(),
                    name: Some("Org".to_owned()),
                    status: IdentityCenterInstanceStatus::Active,
                    primary_region: Some("us-east-1".to_owned()),
                    regions: Vec::new(),
                }])
            } else {
                Err(CallError::Denied)
            }
        }

        async fn probe_sso_describe_instance(
            &self,
            _region: &str,
            instance_arn: &str,
        ) -> Result<IdentityCenterInstanceDetails, CallError> {
            self.probed
                .lock()
                .unwrap()
                .push("sso:DescribeInstance".to_owned());
            if self.granted.contains("sso:DescribeInstance") {
                Ok(IdentityCenterInstanceDetails {
                    arn: instance_arn.to_owned(),
                    identity_store_id: "d-9067000001".to_owned(),
                    status: IdentityCenterInstanceStatus::Active,
                    permission_sets_enabled: Some(true),
                    primary_region: Some("us-east-1".to_owned()),
                    regions: Vec::new(),
                })
            } else {
                Err(CallError::Denied)
            }
        }

        async fn probe_identity_center_action(
            &self,
            action: &str,
            _region: &str,
            _instance_arn: &str,
            _identity_store_id: &str,
        ) -> Option<CallError> {
            self.probe(action).await
        }
    }

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../..")
        .canonicalize()
        .expect("workspace root");
    let yaml =
        std::fs::read_to_string(repo_root.join("deploy/aws/open-compliance-read-only-role.yaml"))
            .expect("read deploy/aws/open-compliance-read-only-role.yaml");
    let script = std::fs::read_to_string(repo_root.join("deploy/aws/create-read-only-role.sh"))
        .expect("read deploy/aws/create-read-only-role.sh");
    assert!(yaml.contains("arn:${AWS::Partition}:iam::aws:policy/SecurityAudit"));
    assert!(script.contains("arn:${partition}:iam::aws:policy/SecurityAudit"));

    // Extract inline policy actions from CloudFormation template.
    let policies_block = yaml
        .split_once("Policies:")
        .expect("Policies block")
        .1
        .split_once("Outputs:")
        .expect("Outputs block")
        .0;
    let yaml_inline: BTreeSet<String> = policies_block
        .lines()
        .filter_map(|line| {
            let item = line.trim().strip_prefix("- ")?.trim();
            let (service, action) = item.split_once(':')?;
            (!service.is_empty()
                && !action.is_empty()
                && service
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && action.bytes().all(|b| b.is_ascii_alphanumeric()))
            .then(|| item.to_owned())
        })
        .collect();

    // Extract inline policy actions from AWS CLI script JSON.
    let policy_json = script
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("backup_restore_policy='")?
                .strip_suffix('\'')
        })
        .expect("backup_restore_policy JSON in create-read-only-role.sh");
    let parsed: serde_json::Value =
        serde_json::from_str(policy_json).expect("valid inline policy JSON");
    let script_inline: BTreeSet<String> = parsed["Statement"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|stmt| stmt["Action"].as_array().into_iter().flatten())
        .filter_map(serde_json::Value::as_str)
        .map(str::to_owned)
        .collect();

    assert_eq!(
        yaml_inline, script_inline,
        "CloudFormation template and CLI script must grant identical inline actions"
    );
    assert_eq!(
        yaml_inline,
        BTreeSet::from(["backup:ListRestoreJobs".to_owned()]),
        "inline policy must contain only backup:ListRestoreJobs (no restore-testing plans/selections or opt-in actions)"
    );

    let mut granted: BTreeSet<String> = SECURITY_AUDIT_ACTIONS
        .iter()
        .map(|action| (*action).to_owned())
        .collect();
    granted.extend(yaml_inline);

    // Default unset settings: opt-in actions are not probed, reported as not checked yet (never
    // missing), and the default role verifies healthy.
    let default_probe = DefaultRoleProbe {
        granted: granted.clone(),
        ssm_params: BTreeMap::new(),
        allowed_log_groups: BTreeSet::new(),
        probed: Mutex::new(Vec::new()),
        probed_ssm_params: Mutex::new(Vec::new()),
        probed_log_groups: Mutex::new(Vec::new()),
    };
    let default_cw_settings = EssentialEightSettings::defaults().cw_app_control_logging;
    let default_outcome = verify_with(&default_probe, &default_cw_settings).await;
    assert!(
        default_outcome.missing.is_empty(),
        "default AWS role must have zero missing actions on Verify: {:?}",
        default_outcome.missing
    );
    assert_eq!(
        default_outcome.health,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    );
    let not_checked_actions: Vec<&str> = default_outcome
        .not_checked
        .iter()
        .map(|entry| entry.action)
        .collect();
    assert_eq!(
        not_checked_actions,
        vec!["logs:FilterLogEvents", "ssm:GetParameter"]
    );
    let probed = default_probe.probed.lock().unwrap().clone();
    assert!(!probed.iter().any(|action| action == "logs:FilterLogEvents"));
    assert!(!probed.iter().any(|action| action == "ssm:GetParameter"));
    assert!(default_probe.probed_ssm_params.lock().unwrap().is_empty());
    assert!(default_probe.probed_log_groups.lock().unwrap().is_empty());
    assert!(
        probed
            .iter()
            .any(|action| action == "backup:ListRestoreJobs")
    );
    assert!(
        probed
            .iter()
            .any(|action| action == "securityhub:BatchGetSecurityControls")
    );
    for elb_action in [
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
    ] {
        assert!(
            probed.iter().any(|action| action == elb_action),
            "default verify must probe {elb_action}"
        );
        assert!(
            rules::CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS
                .permissions
                .contains(&elb_action),
            "server log forwarding rule must declare {elb_action}"
        );
        assert!(
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE
                .permissions
                .contains(&elb_action),
            "GuardDuty runtime rule must declare {elb_action}"
        );
    }

    // Opt-in settings configured without granting ssm:GetParameter: configured parameter is probed
    // and listed in `missing`, logs:FilterLogEvents stays not checked yet (log groups unknown), and
    // connector health remains Verified (never Degraded).
    let opt_in_probe = DefaultRoleProbe {
        granted: granted.clone(),
        ssm_params: BTreeMap::new(),
        allowed_log_groups: BTreeSet::new(),
        probed: Mutex::new(Vec::new()),
        probed_ssm_params: Mutex::new(Vec::new()),
        probed_log_groups: Mutex::new(Vec::new()),
    };
    let opt_in_outcome = verify_with(
        &opt_in_probe,
        &essential_eight::healthy_settings().cw_app_control_logging,
    )
    .await;
    assert_eq!(opt_in_outcome.missing, vec!["ssm:GetParameter"]);
    assert_eq!(
        *opt_in_probe.probed_ssm_params.lock().unwrap(),
        vec!["/open-compliance/cw-agent-app-control".to_owned()]
    );
    assert!(opt_in_probe.probed_log_groups.lock().unwrap().is_empty());
    assert_eq!(
        opt_in_outcome
            .not_checked
            .iter()
            .map(|entry| entry.action)
            .collect::<Vec<_>>(),
        vec!["logs:FilterLogEvents"]
    );
    assert_eq!(
        opt_in_outcome.health,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    );

    // Opt-in ssm:GetParameter granted but logs:FilterLogEvents denied on configured log group:
    // logs:FilterLogEvents appears in `missing` while connector health remains Verified.
    let agent_json = r#"{
      "logs": {
        "logs_collected": {
          "windows_events": {
            "collect_list": [{
              "event_name": "Microsoft-Windows-CodeIntegrity/Operational",
              "event_levels": ["INFORMATION", "WARNING", "ERROR"],
              "log_group_name": "/aws/essential-eight/app-control"
            }]
          }
        }
      }
    }"#;
    let logs_denied_probe = DefaultRoleProbe {
        granted: granted.clone(),
        ssm_params: BTreeMap::from([(
            "/open-compliance/cw-agent-app-control".to_owned(),
            Ok(Some(agent_json.to_owned())),
        )]),
        allowed_log_groups: BTreeSet::new(),
        probed: Mutex::new(Vec::new()),
        probed_ssm_params: Mutex::new(Vec::new()),
        probed_log_groups: Mutex::new(Vec::new()),
    };
    let logs_denied_outcome = verify_with(
        &logs_denied_probe,
        &essential_eight::healthy_settings().cw_app_control_logging,
    )
    .await;
    assert_eq!(logs_denied_outcome.missing, vec!["logs:FilterLogEvents"]);
    assert_eq!(
        *logs_denied_probe.probed_log_groups.lock().unwrap(),
        vec!["/aws/essential-eight/app-control".to_owned()]
    );
    assert!(logs_denied_outcome.not_checked.is_empty());
    assert_eq!(
        logs_denied_outcome.health,
        HealthChange {
            state: HealthState::Verified,
            reason: None,
        }
    );

    // Missing a required permission (e.g. backup:ListRestoreJobs) degrades connector health.
    let mut missing_required_set = granted;
    missing_required_set.remove("backup:ListRestoreJobs");
    let required_probe = DefaultRoleProbe {
        granted: missing_required_set,
        ssm_params: BTreeMap::new(),
        allowed_log_groups: BTreeSet::new(),
        probed: Mutex::new(Vec::new()),
        probed_ssm_params: Mutex::new(Vec::new()),
        probed_log_groups: Mutex::new(Vec::new()),
    };
    let req_outcome = verify_with(&required_probe, &default_cw_settings).await;
    assert_eq!(req_outcome.missing, vec!["backup:ListRestoreJobs"]);
    assert_eq!(
        req_outcome.health,
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        }
    );

    // A custom role missing any of the three Elastic Load Balancing read actions reports them as
    // missing in Verify connection and degrades connector health.
    let mut without_elb = default_probe.granted.clone();
    for elb_action in [
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
    ] {
        without_elb.remove(elb_action);
    }
    let no_elb_probe = DefaultRoleProbe {
        granted: without_elb,
        ssm_params: BTreeMap::new(),
        allowed_log_groups: BTreeSet::new(),
        probed: Mutex::new(Vec::new()),
        probed_ssm_params: Mutex::new(Vec::new()),
        probed_log_groups: Mutex::new(Vec::new()),
    };
    let no_elb_outcome = verify_with(&no_elb_probe, &default_cw_settings).await;
    assert_eq!(
        no_elb_outcome.missing,
        vec![
            "elasticloadbalancing:DescribeLoadBalancers",
            "elasticloadbalancing:DescribeTargetGroups",
            "elasticloadbalancing:DescribeTargetHealth",
        ]
    );
    assert_eq!(
        no_elb_outcome.health,
        HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        }
    );
}

#[tokio::test]
async fn aws_verify_probes_configured_parameter_and_log_groups_and_marks_unset_not_checked() {
    use std::collections::BTreeSet;

    use super::routes::{PermissionProbe, verify_with};
    use crate::connector_contract::health::HealthState;

    const CONFIGURED_PARAM: &str = "/ops/AmazonCloudWatch-AppControl";
    const WIN_LOG_GROUP: &str = "/aws/e8/windows-app-control";
    const LINUX_LOG_GROUP: &str = "/aws/e8/linux-app-control";
    const PLACEHOLDER: &str = "open-compliance-permission-probe";
    const MULTI_GROUP_AGENT_JSON: &str = r#"{
      "logs": {
        "logs_collected": {
          "windows_events": {
            "collect_list": [{
              "event_name": "Microsoft-Windows-CodeIntegrity/Operational",
              "event_levels": ["INFORMATION", "WARNING", "ERROR"],
              "log_group_name": "/aws/e8/windows-app-control"
            }]
          },
          "files": {
            "collect_list": [{
              "file_path": "/var/log/fapolicyd-access.log",
              "log_group_name": "/aws/e8/linux-app-control"
            }]
          }
        }
      }
    }"#;

    struct ScopedProbe {
        ssm_params: BTreeMap<String, Result<Option<String>, CallError>>,
        allowed_log_groups: BTreeSet<String>,
        generic_actions: Mutex<Vec<String>>,
        ssm_calls: Mutex<Vec<String>>,
        log_group_calls: Mutex<Vec<String>>,
    }

    impl PermissionProbe for ScopedProbe {
        async fn probe(&self, action: &str) -> Option<CallError> {
            self.generic_actions.lock().unwrap().push(action.to_owned());
            None
        }

        async fn probe_ssm_parameter(&self, parameter: &str) -> Result<Option<String>, CallError> {
            self.ssm_calls.lock().unwrap().push(parameter.to_owned());
            self.ssm_params
                .get(parameter)
                .cloned()
                .unwrap_or(Err(CallError::Denied))
        }

        async fn probe_filter_log_events(&self, log_group: &str) -> Option<CallError> {
            self.log_group_calls
                .lock()
                .unwrap()
                .push(log_group.to_owned());
            if self.allowed_log_groups.contains(log_group) {
                None
            } else {
                Some(CallError::Denied)
            }
        }

        async fn probe_sso_list_instances(&self) -> Result<Vec<IdentityCenterInstance>, CallError> {
            Ok(vec![IdentityCenterInstance {
                arn: "arn:aws:sso:::instance/ssoins-7223000000000001".to_owned(),
                identity_store_id: "d-9067000001".to_owned(),
                name: Some("Org".to_owned()),
                status: IdentityCenterInstanceStatus::Active,
                primary_region: Some("us-east-1".to_owned()),
                regions: Vec::new(),
            }])
        }

        async fn probe_sso_describe_instance(
            &self,
            _region: &str,
            instance_arn: &str,
        ) -> Result<IdentityCenterInstanceDetails, CallError> {
            Ok(IdentityCenterInstanceDetails {
                arn: instance_arn.to_owned(),
                identity_store_id: "d-9067000001".to_owned(),
                status: IdentityCenterInstanceStatus::Active,
                permission_sets_enabled: Some(true),
                primary_region: Some("us-east-1".to_owned()),
                regions: Vec::new(),
            })
        }

        async fn probe_identity_center_action(
            &self,
            _action: &str,
            _region: &str,
            _instance_arn: &str,
            _identity_store_id: &str,
        ) -> Option<CallError> {
            None
        }
    }

    let both_set = EssentialEightSettings::defaults()
        .with_cw_app_control_parameter(CONFIGURED_PARAM)
        .with_cw_app_control_event_window_hours(24)
        .cw_app_control_logging;

    // 1. Both settings configured with a strictly resource-scoped policy granting ONLY the
    //    configured SSM parameter and BOTH configured log groups (denying any placeholder name).
    let scoped_ok = ScopedProbe {
        ssm_params: BTreeMap::from([(
            CONFIGURED_PARAM.to_owned(),
            Ok(Some(MULTI_GROUP_AGENT_JSON.to_owned())),
        )]),
        allowed_log_groups: BTreeSet::from([WIN_LOG_GROUP.to_owned(), LINUX_LOG_GROUP.to_owned()]),
        generic_actions: Mutex::new(Vec::new()),
        ssm_calls: Mutex::new(Vec::new()),
        log_group_calls: Mutex::new(Vec::new()),
    };
    let ok_outcome = verify_with(&scoped_ok, &both_set).await;
    assert_eq!(
        *scoped_ok.ssm_calls.lock().unwrap(),
        vec![CONFIGURED_PARAM.to_owned()]
    );
    assert_eq!(
        *scoped_ok.log_group_calls.lock().unwrap(),
        vec![LINUX_LOG_GROUP.to_owned(), WIN_LOG_GROUP.to_owned()]
    );
    assert!(
        !scoped_ok
            .ssm_calls
            .lock()
            .unwrap()
            .iter()
            .any(|name| name == PLACEHOLDER)
    );
    assert!(
        !scoped_ok
            .log_group_calls
            .lock()
            .unwrap()
            .iter()
            .any(|name| name == PLACEHOLDER)
    );
    assert!(
        !scoped_ok
            .generic_actions
            .lock()
            .unwrap()
            .iter()
            .any(|a| a == "ssm:GetParameter" || a == "logs:FilterLogEvents")
    );
    assert!(ok_outcome.missing.is_empty());
    assert!(ok_outcome.not_checked.is_empty());
    assert_eq!(ok_outcome.health.state, HealthState::Verified);
    for opt_in in ["ssm:GetParameter", "logs:FilterLogEvents"] {
        assert!(
            ok_outcome
                .permissions
                .iter()
                .any(|p| p.action == opt_in && p.granted),
            "{opt_in} must be reported granted when configured resources allow it"
        );
    }

    // 2. Scoped policy allows one configured log group but denies the second: BOTH log groups are
    //    probed and logs:FilterLogEvents is reported missing (while connector health stays Verified).
    let one_group_denied = ScopedProbe {
        ssm_params: BTreeMap::from([(
            CONFIGURED_PARAM.to_owned(),
            Ok(Some(MULTI_GROUP_AGENT_JSON.to_owned())),
        )]),
        allowed_log_groups: BTreeSet::from([LINUX_LOG_GROUP.to_owned()]),
        generic_actions: Mutex::new(Vec::new()),
        ssm_calls: Mutex::new(Vec::new()),
        log_group_calls: Mutex::new(Vec::new()),
    };
    let partial_deny = verify_with(&one_group_denied, &both_set).await;
    assert_eq!(
        *one_group_denied.log_group_calls.lock().unwrap(),
        vec![LINUX_LOG_GROUP.to_owned(), WIN_LOG_GROUP.to_owned()]
    );
    assert_eq!(partial_deny.missing, vec!["logs:FilterLogEvents"]);
    assert!(partial_deny.not_checked.is_empty());
    assert_eq!(partial_deny.health.state, HealthState::Verified);

    // 3. Unset settings: neither opt-in probe runs, neither is in `missing`, and both are reported
    //    as not checked yet.
    let unset_settings = EssentialEightSettings::defaults().cw_app_control_logging;
    let unset_probe = ScopedProbe {
        ssm_params: BTreeMap::new(),
        allowed_log_groups: BTreeSet::new(),
        generic_actions: Mutex::new(Vec::new()),
        ssm_calls: Mutex::new(Vec::new()),
        log_group_calls: Mutex::new(Vec::new()),
    };
    let unset_outcome = verify_with(&unset_probe, &unset_settings).await;
    assert!(unset_probe.ssm_calls.lock().unwrap().is_empty());
    assert!(unset_probe.log_group_calls.lock().unwrap().is_empty());
    assert!(unset_outcome.missing.is_empty());
    assert!(
        !unset_outcome
            .permissions
            .iter()
            .any(|p| p.action == "ssm:GetParameter" || p.action == "logs:FilterLogEvents")
    );
    assert_eq!(unset_outcome.not_checked.len(), 2);
    for action in ["logs:FilterLogEvents", "ssm:GetParameter"] {
        let entry = unset_outcome
            .not_checked
            .iter()
            .find(|item| item.action == action)
            .unwrap_or_else(|| panic!("{action} must be in not_checked when unset"));
        assert!(
            entry
                .reason
                .to_ascii_lowercase()
                .contains("not checked yet"),
            "{action} reason must say not checked yet: {}",
            entry.reason
        );
    }

    // 4. Event window set without cw_app_control_parameter: neither probe runs and both are
    //    reported as not checked yet (never missing).
    let window_only = EssentialEightSettings::defaults()
        .with_cw_app_control_event_window_hours(24)
        .cw_app_control_logging;
    let window_only_probe = ScopedProbe {
        ssm_params: BTreeMap::new(),
        allowed_log_groups: BTreeSet::new(),
        generic_actions: Mutex::new(Vec::new()),
        ssm_calls: Mutex::new(Vec::new()),
        log_group_calls: Mutex::new(Vec::new()),
    };
    let window_only_outcome = verify_with(&window_only_probe, &window_only).await;
    assert!(window_only_probe.ssm_calls.lock().unwrap().is_empty());
    assert!(window_only_probe.log_group_calls.lock().unwrap().is_empty());
    assert!(window_only_outcome.missing.is_empty());
    assert_eq!(window_only_outcome.not_checked.len(), 2);

    // 5. Parameter set and allowed (ParameterNotFound or config with no app-control log groups):
    //    ssm:GetParameter is granted; logs:FilterLogEvents is NOT probed and stays not checked yet.
    for param_result in [Ok(None), Ok(Some(r#"{"logs":{}}"#.to_owned()))] {
        let no_groups_probe = ScopedProbe {
            ssm_params: BTreeMap::from([(CONFIGURED_PARAM.to_owned(), param_result)]),
            allowed_log_groups: BTreeSet::new(),
            generic_actions: Mutex::new(Vec::new()),
            ssm_calls: Mutex::new(Vec::new()),
            log_group_calls: Mutex::new(Vec::new()),
        };
        let no_groups_outcome = verify_with(&no_groups_probe, &both_set).await;
        assert_eq!(
            *no_groups_probe.ssm_calls.lock().unwrap(),
            vec![CONFIGURED_PARAM.to_owned()]
        );
        assert!(no_groups_probe.log_group_calls.lock().unwrap().is_empty());
        assert!(no_groups_outcome.missing.is_empty());
        assert!(
            no_groups_outcome
                .permissions
                .iter()
                .any(|p| p.action == "ssm:GetParameter" && p.granted)
        );
        let logs_entry = no_groups_outcome
            .not_checked
            .iter()
            .find(|item| item.action == "logs:FilterLogEvents")
            .expect("logs:FilterLogEvents must be not_checked when no log groups exist");
        assert!(
            logs_entry
                .reason
                .to_ascii_lowercase()
                .contains("not checked yet")
        );
    }
}

mod settings {
    use std::collections::HashMap;

    use super::super::{Config, ConfigError};

    fn complete() -> HashMap<&'static str, &'static str> {
        HashMap::from([
            ("OPEN_COMPLIANCE_AWS_WORKSPACE", "northwind"),
            ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", "111122223333"),
            (
                "OPEN_COMPLIANCE_AWS_ROLE_ARN",
                "arn:aws:iam::111122223333:role/OpenComplianceReadOnly",
            ),
            ("OPEN_COMPLIANCE_AWS_EXTERNAL_ID", "3f0c9a7e5b2d4c18"),
        ])
    }

    fn load(
        values: &HashMap<&'static str, &'static str>,
        public_demo: bool,
        shared_oidc: bool,
    ) -> Result<bool, ConfigError> {
        Config::from_settings(
            |key| values.get(key).map(|value| (*value).to_owned()),
            public_demo,
            shared_oidc,
        )
        .map(|config| config.is_some())
    }

    #[test]
    fn the_connector_needs_shared_sign_in_and_stays_off_in_the_public_demo() {
        let values = complete();
        assert_eq!(load(&values, false, true), Ok(true));
        assert_eq!(
            load(&values, false, false),
            Err(ConfigError::SignInRequired)
        );
        assert_eq!(load(&values, true, true), Err(ConfigError::PublicDemo));
        assert_eq!(load(&HashMap::new(), true, false), Ok(false));
    }

    /// Debug output of the settings names the role but never carries its external ID.
    #[test]
    fn the_settings_debug_output_leaves_out_the_external_id() {
        let values = complete();
        let config = Config::from_settings(
            |key| values.get(key).map(|value| (*value).to_owned()),
            false,
            true,
        )
        .unwrap()
        .unwrap();
        let shown = format!("{config:?}");
        assert!(shown.contains("OpenComplianceReadOnly"));
        assert!(!shown.contains(values["OPEN_COMPLIANCE_AWS_EXTERNAL_ID"]));
    }

    /// An access key saved for the server: both halves or neither, the ID in IAM's long-term shape,
    /// the secret read from its file and never shown in debug output. A role is optional with it.
    #[test]
    fn an_access_key_needs_both_halves_and_its_secret_stays_out_of_debug_output() {
        let secret = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEYab";
        let path =
            std::env::temp_dir().join(format!("open-compliance-aws-secret-{}", std::process::id()));
        std::fs::write(&path, format!("{secret}\n")).unwrap();
        let file = path.to_str().unwrap().to_owned();
        let load_with = |pairs: &[(&str, &str)]| {
            let values: HashMap<String, String> = [
                ("OPEN_COMPLIANCE_AWS_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", "111122223333"),
            ]
            .iter()
            .chain(pairs)
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
            Config::from_settings(|key| values.get(key).cloned(), false, true)
        };

        let config = load_with(&[
            ("OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
            ("OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE", &file),
        ])
        .unwrap()
        .unwrap();
        let key = config.access_key.as_ref().unwrap();
        assert_eq!(key.id, "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(key.secret, secret);
        assert!(config.role.is_none());
        let shown = format!("{config:?}");
        assert!(shown.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!shown.contains(secret));

        assert_eq!(
            load_with(&[("OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")]).err(),
            Some(ConfigError::Invalid(
                "OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE"
            ))
        );
        assert_eq!(
            load_with(&[("OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE", &file)]).err(),
            Some(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID"))
        );
        // A temporary key needs a session token the server never takes.
        assert_eq!(
            load_with(&[
                ("OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID", "ASIAIOSFODNN7EXAMPLE"),
                ("OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE", &file),
            ])
            .err(),
            Some(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID"))
        );
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            load_with(&[
                ("OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
                ("OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE", &file),
            ])
            .err(),
            Some(ConfigError::Invalid(
                "OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE"
            ))
        );
    }

    #[test]
    fn a_role_needs_its_external_id_and_must_be_in_the_configured_account() {
        let mut values = complete();
        values.remove("OPEN_COMPLIANCE_AWS_EXTERNAL_ID");
        assert_eq!(
            load(&values, false, true),
            Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_EXTERNAL_ID"))
        );
        let mut values = complete();
        values.insert(
            "OPEN_COMPLIANCE_AWS_ROLE_ARN",
            "arn:aws:iam::444455556666:role/OpenComplianceReadOnly",
        );
        assert_eq!(
            load(&values, false, true),
            Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_ROLE_ARN"))
        );
        let mut values = complete();
        values.insert("OPEN_COMPLIANCE_AWS_REGIONS", "eu-west-1, not a region");
        assert_eq!(
            load(&values, false, true),
            Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_REGIONS"))
        );
    }

    /// The settings that turn the connector on are exactly the ones the loader reads, so a
    /// setting the loader reads can never be set without the connector being on and checked.
    #[test]
    fn the_settings_that_turn_the_connector_on_are_the_ones_the_loader_reads() {
        let mut values = complete();
        values.extend([
            ("OPEN_COMPLIANCE_AWS_PROFILE", "compliance"),
            ("OPEN_COMPLIANCE_AWS_REGIONS", "eu-west-1"),
            ("OPEN_COMPLIANCE_AWS_PASSWORD_MINIMUM_LENGTH", "14"),
            ("OPEN_COMPLIANCE_AWS_PASSWORD_REUSE_PREVENTION", "24"),
            ("OPEN_COMPLIANCE_AWS_PASSWORD_MAX_AGE_DAYS", "90"),
        ]);
        let read = std::cell::RefCell::new(std::collections::BTreeSet::new());
        let loaded = Config::from_settings(
            |key| {
                read.borrow_mut().insert(key.to_owned());
                values.get(key).map(|value| (*value).to_owned())
            },
            false,
            true,
        );
        assert!(matches!(loaded, Ok(Some(_))));
        let listed: std::collections::BTreeSet<String> = super::super::SETTINGS
            .iter()
            .map(|key| (*key).to_owned())
            .collect();
        assert_eq!(read.into_inner(), listed);
        for key in &listed {
            let alone = HashMap::from([(key.as_str(), "x")]);
            let turned_on = Config::from_settings(
                |name| alone.get(name).map(|value| (*value).to_owned()),
                false,
                true,
            );
            assert!(turned_on.is_err(), "{key} alone must turn the connector on");
        }
    }

    /// A setting set alone turns the connector on, so the settings it lacks are named instead of
    /// the connector staying away without a word.
    #[test]
    fn one_aws_setting_alone_is_refused_for_the_workspace_it_lacks() {
        for (key, value) in [
            ("OPEN_COMPLIANCE_AWS_PROFILE", "compliance"),
            ("OPEN_COMPLIANCE_AWS_REGIONS", "eu-west-1"),
            ("OPEN_COMPLIANCE_AWS_PASSWORD_MINIMUM_LENGTH", "14"),
            ("OPEN_COMPLIANCE_AWS_PASSWORD_REUSE_PREVENTION", "24"),
            ("OPEN_COMPLIANCE_AWS_PASSWORD_MAX_AGE_DAYS", "90"),
        ] {
            let values = HashMap::from([(key, value)]);
            assert_eq!(
                load(&values, false, true),
                Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_WORKSPACE")),
                "{key}"
            );
            assert_eq!(
                load(&values, false, false),
                Err(ConfigError::SignInRequired),
                "{key}"
            );
        }
        let mut values = complete();
        values.remove("OPEN_COMPLIANCE_AWS_ACCOUNT_ID");
        let refused = load(&values, false, true).unwrap_err();
        assert_eq!(
            refused,
            ConfigError::Invalid("OPEN_COMPLIANCE_AWS_ACCOUNT_ID")
        );
        assert_eq!(
            refused.to_string(),
            "OPEN_COMPLIANCE_AWS_ACCOUNT_ID is missing or has the wrong shape"
        );
    }
}

mod migration {
    use std::borrow::Cow;

    use open_compliance_core::scratch_database::ScratchDatabase;

    const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
    /// The migration that adds AWS; the one before it is the newest a database can already hold.
    const AWS_MIGRATION: i64 = 97;

    /// The kinds whose own check needs a linked record (a control, policy, document,
    /// engagement, applicability statement or report file); the test seeds every other kind.
    const LINKED: &[&str] = &[
        "applicability_statement_exported",
        "audit_applicability_statement_read",
        "audit_github_window_sample_pinned",
        "audit_vendor_read",
        "audit_vendor_revisions_read",
        "control_created",
        "control_evidence_attached",
        "control_evidence_request_reassigned",
        "control_evidence_requested",
        "control_evidence_submission_reviewed",
        "control_evidence_submitted",
        "control_manual_evidence_recorded",
        "control_revised",
        "document_downloaded",
        "document_uploaded",
        "external_report_file_downloaded",
        "policy_acknowledged",
        "policy_acknowledgement_assigned",
        "policy_control_linked",
        "policy_control_unlinked",
        "policy_revision_published",
        "policy_revision_recorded",
        "policy_revision_reviewed",
    ];

    /// A database that already holds an event of every kind the constraint before AWS allows,
    /// apart from the kinds that need a linked record, keeps each one when AWS joins: the
    /// restated kinds keep every earlier kind.
    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn the_aws_migration_keeps_events_of_every_earlier_kind_that_needs_no_linked_record() {
        let url = std::env::var(DATABASE).unwrap();
        ScratchDatabase::run(&url, "oc_aws_migration", |pool| async move {
            let full = &open_compliance_migrations::MIGRATOR;
            let mut earlier = sqlx::migrate::Migrator::DEFAULT;
            earlier.migrations = Cow::Owned(
                full.migrations
                    .iter()
                    .filter(|migration| migration.version < AWS_MIGRATION)
                    .cloned()
                    .collect(),
            );
            earlier.run(&pool).await.unwrap();
            let constraint: String = sqlx::query_scalar(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint
                 WHERE conname = 'access_events_kind_check'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            let kinds: Vec<&str> = constraint
                .split('\'')
                .skip(1)
                .step_by(2)
                .filter(|kind| !LINKED.contains(kind))
                .collect();
            sqlx::query("INSERT INTO workspaces (id) VALUES ('northwind')")
                .execute(&pool)
                .await
                .unwrap();
            for kind in &kinds {
                let (actor, previous_role, role, repository, check) = match *kind {
                    "member_added" => (Some("lena"), None, Some("operator"), None, None),
                    "member_role_changed" => {
                        (Some("lena"), Some("reviewer"), Some("operator"), None, None)
                    }
                    "github_repository_selected" | "github_repository_out_of_scope" => {
                        (None, None, None, Some(987_i64), None)
                    }
                    kind if kind.starts_with("check_exception_") => {
                        (None, None, None, None, Some("check-1"))
                    }
                    _ => (None, None, None, None, None),
                };
                sqlx::query(
                    "INSERT INTO access_events (workspace_id, member_id, kind, actor_member_id,
                         previous_role, role, github_repository_id, check_id)
                     VALUES ('northwind', 'priya', $1, $2, $3::text::workspace_role,
                             $4::text::workspace_role, $5::bigint::numeric, $6)",
                )
                .bind(kind)
                .bind(actor)
                .bind(previous_role)
                .bind(role)
                .bind(repository)
                .bind(check)
                .execute(&pool)
                .await
                .unwrap_or_else(|error| panic!("{kind}: {error}"));
            }
            let applied = full.run(&pool).await;
            let kept: i64 = sqlx::query_scalar("SELECT count(DISTINCT kind) FROM access_events")
                .fetch_one(&pool)
                .await
                .unwrap();
            applied.unwrap();
            assert_eq!(kept, i64::try_from(kinds.len()).unwrap());
        })
        .await;
    }
}

mod lease {
    use std::{collections::HashMap, sync::Arc};

    use chrono::{DateTime, Utc};
    use sqlx::PgPool;

    use super::{ACCOUNT, healthy, lease, regions};
    use crate::{
        access,
        aws_connector::{
            Claim, Collected, Config, PasswordStandard, Reading, RunError, Trigger, claim_due,
            collect, record_claimed, release,
        },
        connector_contract::health::{HealthChange, HealthState},
    };

    const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

    fn config(workspace: &str) -> Arc<Config> {
        let values = HashMap::from([
            ("OPEN_COMPLIANCE_AWS_WORKSPACE", workspace.to_owned()),
            ("OPEN_COMPLIANCE_AWS_ACCOUNT_ID", ACCOUNT.to_owned()),
            (
                "OPEN_COMPLIANCE_AWS_REGIONS",
                "eu-west-1,us-east-1".to_owned(),
            ),
        ]);
        Config::from_settings(|key| values.get(key).cloned(), false, true)
            .unwrap()
            .unwrap()
    }

    /// What a run read on the healthy account, ready to store.
    async fn collected() -> Collected {
        let fake = healthy();
        let started_at = fake.now_utc;
        let regions = regions();
        let (evaluations, finished_at) = collect::run_all(
            &fake,
            &regions,
            &PasswordStandard::default(),
            &super::essential_eight::healthy_settings(),
            &super::identity_center::healthy_settings(),
            &super::identity_center::healthy_roster(),
            started_at,
            lease(),
        )
        .await;
        Collected {
            started_at,
            finished_at,
            reading: Reading {
                inventory: Vec::new(),
                regions,
                evaluations,
                failure: None,
                health: HealthChange {
                    state: HealthState::Verified,
                    reason: None,
                },
            },
        }
    }

    /// The operator saves the schedule on or off, as `configure_schedule` does.
    async fn save_schedule(pool: &PgPool, workspace: &str, enabled: bool) {
        sqlx::query(
            "INSERT INTO aws_check_schedules
                 (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 24, $2, statement_timestamp(), 'priya')
             ON CONFLICT (workspace_id) DO UPDATE SET
                 interval_hours = EXCLUDED.interval_hours,
                 enabled = EXCLUDED.enabled,
                 next_due_at = CASE
                     WHEN aws_check_schedules.enabled AND EXCLUDED.enabled
                     THEN least(aws_check_schedules.next_due_at,
                                statement_timestamp() + make_interval(hours => EXCLUDED.interval_hours))
                     ELSE statement_timestamp()
                 END,
                 updated_by_member_id = EXCLUDED.updated_by_member_id",
        )
        .bind(workspace)
        .bind(enabled)
        .execute(pool)
        .await
        .unwrap();
    }

    async fn lease_until(pool: &PgPool, workspace: &str) -> Option<DateTime<Utc>> {
        sqlx::query_scalar("SELECT lease_until FROM aws_check_schedules WHERE workspace_id = $1")
            .bind(workspace)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    async fn count(pool: &PgPool, table: &str, workspace: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE workspace_id = $1"
        )))
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// Run A claims, outlives its lease, and the operator turns the schedule off and on; run B
    /// claims. A records nothing and its release leaves B's lease, and B records.
    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn a_run_that_outlives_its_lease_records_nothing_once_another_run_claims() {
        let pool = open_compliance_core::test_support::connect_and_migrate_env(
            DATABASE,
            &open_compliance_migrations::MIGRATOR,
        )
        .await;
        let workspace = access::random_token().unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        let config = config(&workspace);
        save_schedule(&pool, &workspace, true).await;

        let first: Claim = claim_due(&pool, &workspace).await.unwrap().unwrap();
        // A second server finds the run in progress and does not claim it.
        assert!(claim_due(&pool, &workspace).await.unwrap().is_none());
        sqlx::query(
            "UPDATE aws_check_schedules SET lease_until = statement_timestamp() - interval '1 second'
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        save_schedule(&pool, &workspace, false).await;
        save_schedule(&pool, &workspace, true).await;
        let second = claim_due(&pool, &workspace).await.unwrap().unwrap();
        assert!(second.fence > first.fence);

        let late = record_claimed(
            &pool,
            &config,
            &first,
            Trigger::Scheduled,
            None,
            collected().await,
        )
        .await;
        assert!(matches!(late, Err(RunError::Superseded)));
        release(&mut pool.acquire().await.unwrap(), &first)
            .await
            .unwrap();
        assert!(lease_until(&pool, &workspace).await.is_some());
        assert_eq!(count(&pool, "aws_runs", &workspace).await, 0);
        assert_eq!(count(&pool, "connector_check_records", &workspace).await, 0);

        record_claimed(
            &pool,
            &config,
            &second,
            Trigger::Scheduled,
            None,
            collected().await,
        )
        .await
        .unwrap();
        assert!(lease_until(&pool, &workspace).await.is_none());
        assert_eq!(count(&pool, "aws_runs", &workspace).await, 1);
        assert_eq!(
            count(&pool, "connector_check_records", &workspace).await,
            i64::try_from(crate::aws_connector::rules::ALL.len()).unwrap()
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn essential_eight_workspace_settings_in_postgres_isolate_runs_and_keep_offline_replay_stable()
     {
        use sha2::{Digest as _, Sha256};

        use crate::{
            aws_connector::{
                essential_eight_settings::{
                    self, BACKUP_MAX_JOB_AGE_DAYS, EssentialEightSettings,
                    PLAN_BACKUP_MIN_RETENTION_DAYS, SUPPORT_DATE_OVERRIDES,
                },
                rules::{BACKUP_PLAN_COVERAGE_AND_JOBS, SSM_OS_VERSION_AND_EOL},
            },
            connector_contract::{Outcome, portable},
            lifecycle_catalog,
            test_settings::{self, Change, Value as SettingValue},
        };

        let pool = open_compliance_core::test_support::connect_and_migrate_env(
            DATABASE,
            &open_compliance_migrations::MIGRATOR,
        )
        .await;

        let ws_a = access::random_token().unwrap();
        let ws_b = access::random_token().unwrap();
        for ws in [&ws_a, &ws_b] {
            sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
                .bind(ws)
                .execute(&pool)
                .await
                .unwrap();
        }

        // Workspace A overrides Amazon Linux 2023 to an expired date and configures backup plan
        // settings; workspace B stays completely unset.
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            SSM_OS_VERSION_AND_EOL.id,
            &SUPPORT_DATE_OVERRIDES,
            Change::Operator {
                value: SettingValue::Names {
                    names: vec!["Amazon Linux:2023=2025-01-01".to_owned()],
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            BACKUP_PLAN_COVERAGE_AND_JOBS.id,
            &PLAN_BACKUP_MIN_RETENTION_DAYS,
            Change::Operator {
                value: SettingValue::Days { days: 30 },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            BACKUP_PLAN_COVERAGE_AND_JOBS.id,
            &BACKUP_MAX_JOB_AGE_DAYS,
            Change::Operator {
                value: SettingValue::Days { days: 7 },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();

        let mut conn = pool.acquire().await.unwrap();
        let resolved_a = EssentialEightSettings::resolve(&mut conn, &ws_a)
            .await
            .unwrap();
        let resolved_b = EssentialEightSettings::resolve(&mut conn, &ws_b)
            .await
            .unwrap();
        drop(conn);

        let fake = healthy();
        let started_at = fake.now_utc;
        let regions = regions();
        let (evals_a, finished_a) = collect::run_all(
            &fake,
            &regions,
            &PasswordStandard::default(),
            &resolved_a,
            &super::IdentityCenterSettings::defaults(),
            &super::hr_roster::Latest::None,
            started_at,
            lease(),
        )
        .await;
        let (evals_b, finished_b) = collect::run_all(
            &fake,
            &regions,
            &PasswordStandard::default(),
            &resolved_b,
            &super::IdentityCenterSettings::defaults(),
            &super::hr_roster::Latest::None,
            started_at,
            lease(),
        )
        .await;

        let find_recorded =
            |ws: &str,
             evals: Vec<(crate::connector_contract::RuleIdentity, collect::Evaluation)>,
             finished_at: DateTime<Utc>,
             rule_id: &str| {
                let (rule, evaluation) = evals
                    .into_iter()
                    .find(|(rule, _)| rule.id == rule_id)
                    .unwrap();
                collect::recorded(
                    ws,
                    ACCOUNT,
                    &regions,
                    rule,
                    evaluation,
                    started_at,
                    finished_at,
                )
            };

        let os_a = find_recorded(
            &ws_a,
            evals_a.clone(),
            finished_a,
            SSM_OS_VERSION_AND_EOL.id,
        );
        let plan_a = find_recorded(&ws_a, evals_a, finished_a, BACKUP_PLAN_COVERAGE_AND_JOBS.id);
        let os_b = find_recorded(
            &ws_b,
            evals_b.clone(),
            finished_b,
            SSM_OS_VERSION_AND_EOL.id,
        );
        let plan_b = find_recorded(&ws_b, evals_b, finished_b, BACKUP_PLAN_COVERAGE_AND_JOBS.id);

        assert_eq!(os_a.outcome(), Outcome::Failed);
        assert!(
            os_a.observations().iter().any(|obs| {
                let lower = obs.detail.to_ascii_lowercase();
                lower.contains("workspace override") && lower.contains("2025-01-01")
            }),
            "workspace A OS observations must record workspace override provenance"
        );
        assert_eq!(plan_a.outcome(), Outcome::Passed);

        assert_eq!(os_b.outcome(), Outcome::Passed);
        let shipped_version = &lifecycle_catalog::shipped().catalog_version;
        assert!(
            os_b.observations().iter().any(|obs| {
                obs.detail
                    .to_ascii_lowercase()
                    .contains("lifecycle catalog")
                    && obs.detail.contains(shipped_version)
            }),
            "workspace B OS observations must record shipped lifecycle catalog version {shipped_version}"
        );
        assert_eq!(plan_b.outcome(), Outcome::InsufficientEvidence);
        assert!(
            plan_b.observations().iter().any(|obs| {
                let lower = obs.detail.to_ascii_lowercase();
                lower.contains("backup_min_retention_days") && lower.contains("settings")
            }),
            "workspace B unset backup plan observation must name parameter and Settings page"
        );

        let bundle_os_a = portable::export(&ws_a, &os_a).unwrap();
        let bytes_os_a = serde_json::to_vec(&bundle_os_a).unwrap();
        let digest_os_a = format!(
            "sha256:{}",
            open_compliance_core::canonical_json::hex_lower(Sha256::digest(&bytes_os_a))
        );

        let bundle_plan_a = portable::export(&ws_a, &plan_a).unwrap();
        let bytes_plan_a = serde_json::to_vec(&bundle_plan_a).unwrap();
        let digest_plan_a = format!(
            "sha256:{}",
            open_compliance_core::canonical_json::hex_lower(Sha256::digest(&bytes_plan_a))
        );

        // Mutate workspace A's settings in Postgres after the run: earlier exported records must
        // replay identically via portable::verify_judged.
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            SSM_OS_VERSION_AND_EOL.id,
            &SUPPORT_DATE_OVERRIDES,
            Change::Operator {
                value: SettingValue::Names {
                    names: vec!["Amazon Linux:2023=2035-01-01".to_owned()],
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            BACKUP_PLAN_COVERAGE_AND_JOBS.id,
            &BACKUP_MAX_JOB_AGE_DAYS,
            Change::Cleared,
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();

        let replayed_os = portable::verify_judged(
            &bytes_os_a[..],
            &digest_os_a,
            crate::aws_connector::rules::ALL,
            &essential_eight_settings::JUDGES,
        )
        .unwrap();
        assert_eq!(replayed_os.outcome, Outcome::Failed);

        let replayed_plan = portable::verify_judged(
            &bytes_plan_a[..],
            &digest_plan_a,
            crate::aws_connector::rules::ALL,
            &essential_eight_settings::JUDGES,
        )
        .unwrap();
        assert_eq!(replayed_plan.outcome, Outcome::Passed);
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn aws_verify_probes_opt_in_cloudwatch_permissions_from_postgres_settings_only_for_configured_workspace()
     {
        use std::sync::Mutex;

        use crate::{
            aws_connector::{
                essential_eight_settings::{
                    CW_APP_CONTROL_EVENT_WINDOW_HOURS, CW_APP_CONTROL_PARAMETER,
                    CW_APP_CONTROL_PARAMS,
                },
                routes::{PermissionProbe, verify_with},
                rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING,
                source::{
                    CallError, IdentityCenterInstance, IdentityCenterInstanceDetails,
                    IdentityCenterInstanceStatus,
                },
            },
            test_settings::{self, Change, Value as SettingValue},
        };

        const AGENT_CONFIG_JSON: &str = r#"{
          "logs": {
            "logs_collected": {
              "windows_events": {
                "collect_list": [{
                  "event_name": "Microsoft-Windows-CodeIntegrity/Operational",
                  "event_levels": ["INFORMATION", "WARNING", "ERROR"],
                  "log_group_name": "/aws/e8/windows-app-control"
                }]
              },
              "files": {
                "collect_list": [{
                  "file_path": "/var/log/fapolicyd-access.log",
                  "log_group_name": "/aws/e8/linux-app-control"
                }]
              }
            }
          }
        }"#;

        struct RecordingProbe {
            ssm_params: Mutex<Vec<String>>,
            log_groups: Mutex<Vec<String>>,
        }

        impl PermissionProbe for RecordingProbe {
            async fn probe(&self, _action: &str) -> Option<CallError> {
                None
            }

            async fn probe_ssm_parameter(
                &self,
                parameter: &str,
            ) -> Result<Option<String>, CallError> {
                self.ssm_params.lock().unwrap().push(parameter.to_owned());
                if parameter == "/open-compliance/cw-agent" {
                    Ok(Some(AGENT_CONFIG_JSON.to_owned()))
                } else {
                    Err(CallError::Denied)
                }
            }

            async fn probe_filter_log_events(&self, log_group: &str) -> Option<CallError> {
                self.log_groups.lock().unwrap().push(log_group.to_owned());
                if matches!(
                    log_group,
                    "/aws/e8/windows-app-control" | "/aws/e8/linux-app-control"
                ) {
                    None
                } else {
                    Some(CallError::Denied)
                }
            }

            async fn probe_sso_list_instances(
                &self,
            ) -> Result<Vec<IdentityCenterInstance>, CallError> {
                Ok(vec![IdentityCenterInstance {
                    arn: "arn:aws:sso:::instance/ssoins-7223000000000001".to_owned(),
                    identity_store_id: "d-9067000001".to_owned(),
                    name: Some("Org".to_owned()),
                    status: IdentityCenterInstanceStatus::Active,
                    primary_region: Some("us-east-1".to_owned()),
                    regions: Vec::new(),
                }])
            }

            async fn probe_sso_describe_instance(
                &self,
                _region: &str,
                instance_arn: &str,
            ) -> Result<IdentityCenterInstanceDetails, CallError> {
                Ok(IdentityCenterInstanceDetails {
                    arn: instance_arn.to_owned(),
                    identity_store_id: "d-9067000001".to_owned(),
                    status: IdentityCenterInstanceStatus::Active,
                    permission_sets_enabled: Some(true),
                    primary_region: Some("us-east-1".to_owned()),
                    regions: Vec::new(),
                })
            }

            async fn probe_identity_center_action(
                &self,
                _action: &str,
                _region: &str,
                _instance_arn: &str,
                _identity_store_id: &str,
            ) -> Option<CallError> {
                None
            }
        }

        let pool = open_compliance_core::test_support::connect_and_migrate_env(
            DATABASE,
            &open_compliance_migrations::MIGRATOR,
        )
        .await;

        let ws_configured = access::random_token().unwrap();
        let ws_partial = access::random_token().unwrap();
        let ws_unset = access::random_token().unwrap();
        for ws in [&ws_configured, &ws_partial, &ws_unset] {
            sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
                .bind(ws)
                .execute(&pool)
                .await
                .unwrap();
        }

        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &ws_configured,
            CLOUDWATCH_APP_CONTROL_EVENT_LOGGING.id,
            &CW_APP_CONTROL_PARAMETER,
            Change::Operator {
                value: SettingValue::Label {
                    label: "/open-compliance/cw-agent".to_owned(),
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &ws_configured,
            CLOUDWATCH_APP_CONTROL_EVENT_LOGGING.id,
            &CW_APP_CONTROL_EVENT_WINDOW_HOURS,
            Change::Operator {
                value: SettingValue::Label {
                    label: "24".to_owned(),
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &ws_partial,
            CLOUDWATCH_APP_CONTROL_EVENT_LOGGING.id,
            &CW_APP_CONTROL_PARAMETER,
            Change::Operator {
                value: SettingValue::Label {
                    label: "/open-compliance/cw-agent".to_owned(),
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();

        let mut conn = pool.acquire().await.unwrap();
        let configured_settings =
            test_settings::resolve(&mut conn, &ws_configured, &CW_APP_CONTROL_PARAMS)
                .await
                .unwrap();
        let partial_settings =
            test_settings::resolve(&mut conn, &ws_partial, &CW_APP_CONTROL_PARAMS)
                .await
                .unwrap();
        let unset_settings = test_settings::resolve(&mut conn, &ws_unset, &CW_APP_CONTROL_PARAMS)
            .await
            .unwrap();
        drop(conn);

        let probe_configured = RecordingProbe {
            ssm_params: Mutex::new(Vec::new()),
            log_groups: Mutex::new(Vec::new()),
        };
        let configured_outcome = verify_with(&probe_configured, &configured_settings).await;
        assert_eq!(
            *probe_configured.ssm_params.lock().unwrap(),
            vec!["/open-compliance/cw-agent".to_owned()]
        );
        assert_eq!(
            *probe_configured.log_groups.lock().unwrap(),
            vec![
                "/aws/e8/linux-app-control".to_owned(),
                "/aws/e8/windows-app-control".to_owned(),
            ]
        );
        assert!(configured_outcome.missing.is_empty());
        assert!(configured_outcome.not_checked.is_empty());

        let probe_partial = RecordingProbe {
            ssm_params: Mutex::new(Vec::new()),
            log_groups: Mutex::new(Vec::new()),
        };
        let partial_outcome = verify_with(&probe_partial, &partial_settings).await;
        assert_eq!(
            *probe_partial.ssm_params.lock().unwrap(),
            vec!["/open-compliance/cw-agent".to_owned()]
        );
        assert!(probe_partial.log_groups.lock().unwrap().is_empty());
        assert!(partial_outcome.missing.is_empty());
        assert_eq!(
            partial_outcome
                .not_checked
                .iter()
                .map(|item| item.action)
                .collect::<Vec<_>>(),
            vec!["logs:FilterLogEvents"]
        );

        let probe_unset = RecordingProbe {
            ssm_params: Mutex::new(Vec::new()),
            log_groups: Mutex::new(Vec::new()),
        };
        let unset_outcome = verify_with(&probe_unset, &unset_settings).await;
        assert!(probe_unset.ssm_params.lock().unwrap().is_empty());
        assert!(probe_unset.log_groups.lock().unwrap().is_empty());
        assert!(unset_outcome.missing.is_empty());
        assert_eq!(
            unset_outcome
                .not_checked
                .iter()
                .map(|item| item.action)
                .collect::<Vec<_>>(),
            vec!["logs:FilterLogEvents", "ssm:GetParameter"]
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn aws_unset_essential_eight_setting_records_setting_not_set_and_keeps_run_complete() {
        use crate::{
            aws_connector::{
                essential_eight_settings::{
                    BACKUP_MAX_JOB_AGE_DAYS, EssentialEightSettings, PLAN_BACKUP_MIN_RETENTION_DAYS,
                },
                rules, run_health,
            },
            connector_contract::{Provider, health},
        };

        let pool = open_compliance_core::test_support::connect_and_migrate_env(
            DATABASE,
            &open_compliance_migrations::MIGRATOR,
        )
        .await;

        let workspace = access::random_token().unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
        let config = config(&workspace);
        save_schedule(&pool, &workspace, true).await;
        let claim = claim_due(&pool, &workspace).await.unwrap().unwrap();

        let fake = healthy();
        let started_at = fake.now_utc;
        let regions = regions();
        let (evaluations, finished_at) = collect::run_all(
            &fake,
            &regions,
            &PasswordStandard::default(),
            &EssentialEightSettings::defaults(),
            &super::IdentityCenterSettings::defaults(),
            &super::identity_center::healthy_roster(),
            started_at,
            lease(),
        )
        .await;
        let reading = Reading {
            inventory: Vec::new(),
            health: run_health(None, &evaluations),
            regions,
            evaluations,
            failure: None,
        };
        record_claimed(
            &pool,
            &config,
            &claim,
            Trigger::Scheduled,
            None,
            Collected {
                started_at,
                finished_at,
                reading,
            },
        )
        .await
        .unwrap();

        let complete: bool = sqlx::query_scalar(
            "SELECT complete FROM aws_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            complete,
            "unset AWS Essential Eight settings must keep aws_runs.complete = true"
        );

        let mut conn = pool.acquire().await.unwrap();
        let latest_health = health::latest(&mut conn, &workspace, Provider::Aws)
            .await
            .unwrap();
        assert_eq!(latest_health.state, HealthState::Verified);
        assert_eq!(latest_health.reason, None);

        let (coverage_reasons, blocking_settings): (
            Vec<String>,
            sqlx::types::Json<serde_json::Value>,
        ) = sqlx::query_as(
            "SELECT coverage_reasons, COALESCE(record->'blockingSettings', '[]'::jsonb)
             FROM connector_check_records
             WHERE workspace_id = $1 AND provider = 'aws' AND rule_id = $2
             LIMIT 1",
        )
        .bind(&workspace)
        .bind(rules::BACKUP_PLAN_COVERAGE_AND_JOBS.id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        assert_eq!(coverage_reasons, vec!["setting_not_set".to_owned()]);
        assert_eq!(
            blocking_settings.0,
            serde_json::json!([
                PLAN_BACKUP_MIN_RETENTION_DAYS.key,
                BACKUP_MAX_JOB_AGE_DAYS.key
            ])
        );
    }

    #[tokio::test]
    #[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
    async fn aws_identity_center_settings_resolve_and_isolate_per_workspace() {
        use sha2::{Digest as _, Sha256};

        use crate::{
            aws_connector::{
                essential_eight_settings::EssentialEightSettings,
                identity_center_settings::{
                    APPROVED_ADMIN_PRINCIPALS, IDENTITY_CENTER_JUDGES, IdentityCenterSettings,
                    LEAVER_GRACE_DAYS, MAX_SESSION_DURATION_HOURS,
                },
                rules,
            },
            connector_contract::{Outcome, portable},
            test_settings::{self, Change, Value as SettingValue},
        };

        let url = std::env::var(DATABASE).unwrap();
        let pool = open_compliance_core::test_support::connect_test_pool(&url).await;
        open_compliance_core::test_support::migrate_once(
            &url,
            &pool,
            &open_compliance_migrations::MIGRATOR,
        )
        .await
        .unwrap();

        let ws_a = access::random_token().unwrap();
        let ws_b = access::random_token().unwrap();
        for ws in [&ws_a, &ws_b] {
            sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
                .bind(ws)
                .execute(&pool)
                .await
                .unwrap();
        }

        // Workspace A configures all three Identity Center settings; Workspace B stays unset.
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.id,
            &APPROVED_ADMIN_PRINCIPALS,
            Change::Operator {
                value: SettingValue::Names {
                    names: vec![
                        "priya@northwind.example".to_owned(),
                        "sam@northwind.example".to_owned(),
                    ],
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED.id,
            &LEAVER_GRACE_DAYS,
            Change::Operator {
                value: SettingValue::Days { days: 2 },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            rules::IDENTITY_CENTER_SESSION_DURATION.id,
            &MAX_SESSION_DURATION_HOURS,
            Change::Operator {
                value: SettingValue::Label {
                    label: "4".to_owned(),
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();

        let mut conn = pool.acquire().await.unwrap();
        let resolved_a = IdentityCenterSettings::resolve(&mut conn, &ws_a)
            .await
            .unwrap();
        let resolved_b = IdentityCenterSettings::resolve(&mut conn, &ws_b)
            .await
            .unwrap();
        drop(conn);

        let fake = healthy();
        let roster = super::identity_center::healthy_roster();
        let started_at = fake.now_utc;
        let regions = regions();
        let (evals_a, finished_a) = collect::run_all(
            &fake,
            &regions,
            &PasswordStandard::default(),
            &EssentialEightSettings::defaults(),
            &resolved_a,
            &roster,
            started_at,
            lease(),
        )
        .await;
        let (evals_b, finished_b) = collect::run_all(
            &fake,
            &regions,
            &PasswordStandard::default(),
            &EssentialEightSettings::defaults(),
            &resolved_b,
            &roster,
            started_at,
            lease(),
        )
        .await;

        let find_recorded =
            |ws: &str,
             evals: &[(crate::connector_contract::RuleIdentity, collect::Evaluation)],
             finished_at: DateTime<Utc>,
             rule_id: &str| {
                let (rule, evaluation) = evals
                    .iter()
                    .find(|(rule, _)| rule.id == rule_id)
                    .unwrap()
                    .clone();
                collect::recorded(
                    ws,
                    ACCOUNT,
                    &regions,
                    rule,
                    evaluation,
                    started_at,
                    finished_at,
                )
            };

        let mut exports_a = Vec::new();
        for rule in [
            rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
            rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
            rules::IDENTITY_CENTER_SESSION_DURATION,
        ] {
            let rec_a = find_recorded(&ws_a, &evals_a, finished_a, rule.id);
            let rec_b = find_recorded(&ws_b, &evals_b, finished_b, rule.id);
            assert_eq!(
                rec_a.outcome(),
                Outcome::Passed,
                "workspace A must pass {} with Postgres settings",
                rule.id
            );
            if rule.id == rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED.id {
                // On healthy_roster every leaver is already disabled/absent, so leavers still
                // passes even when grace days is unset; verify workspace B did NOT inherit A's 2d.
                let bundle_a = portable::export(&ws_a, &rec_a).unwrap();
                let bundle_b = portable::export(&ws_b, &rec_b).unwrap();
                assert!(
                    serde_json::to_string(&bundle_a)
                        .unwrap()
                        .contains("\"days\":2"),
                    "workspace A must export its stored leaver_grace_days=2"
                );
                assert!(
                    !serde_json::to_string(&bundle_b)
                        .unwrap()
                        .contains("\"days\":2"),
                    "workspace B must not inherit workspace A's leaver_grace_days"
                );
            } else {
                assert_eq!(
                    rec_b.outcome(),
                    Outcome::InsufficientEvidence,
                    "workspace B must stay unset (InsufficientEvidence) for {}",
                    rule.id
                );
            }
            let bundle_a = portable::export(&ws_a, &rec_a).unwrap();
            let bytes = serde_json::to_vec(&bundle_a).unwrap();
            let digest = format!(
                "sha256:{}",
                open_compliance_core::canonical_json::hex_lower(Sha256::digest(&bytes))
            );
            exports_a.push((rule.id, bytes, digest));
        }

        // Mutate workspace A's settings in Postgres after export and confirm offline replay
        // remains bound to the recorded settings and reproduces Outcome::Passed.
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED.id,
            &APPROVED_ADMIN_PRINCIPALS,
            Change::Operator {
                value: SettingValue::Names { names: Vec::new() },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &ws_a,
            rules::IDENTITY_CENTER_SESSION_DURATION.id,
            &MAX_SESSION_DURATION_HOURS,
            Change::Operator {
                value: SettingValue::Label {
                    label: "1".to_owned(),
                },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();

        for (rule_id, bytes, digest) in exports_a {
            let replayed =
                portable::verify_judged(&bytes[..], &digest, rules::ALL, &IDENTITY_CENTER_JUDGES)
                    .unwrap();
            assert_eq!(replayed.outcome, Outcome::Passed, "{rule_id}");
        }
    }
}

#[tokio::test]
async fn aws_verify_identity_center_targets_primary_region_handles_account_instance_and_no_instance()
 {
    use super::routes::{PermissionProbe, verify_with};
    use crate::connector_contract::health::HealthState;

    const ORG_ARN: &str = "arn:aws:sso:::instance/ssoins-7223000000000001";
    const ACCT_ARN: &str = "arn:aws:sso:::instance/ssoins-7223000000000002";
    const STORE_ID: &str = "d-9067000001";

    struct IdcVerifyProbe {
        home: &'static str,
        list_result: Result<Vec<IdentityCenterInstance>, CallError>,
        describe_results:
            BTreeMap<(String, String), Result<IdentityCenterInstanceDetails, CallError>>,
        action_results: BTreeMap<(String, String), Option<CallError>>,
        described_calls: Mutex<Vec<(String, String)>>,
        action_calls: Mutex<Vec<(String, String, String, String)>>,
    }

    impl PermissionProbe for IdcVerifyProbe {
        fn home_region(&self) -> &str {
            self.home
        }

        async fn probe(&self, _action: &str) -> Option<CallError> {
            None
        }

        async fn probe_ssm_parameter(&self, _parameter: &str) -> Result<Option<String>, CallError> {
            Ok(None)
        }

        async fn probe_filter_log_events(&self, _log_group: &str) -> Option<CallError> {
            None
        }

        async fn probe_sso_list_instances(&self) -> Result<Vec<IdentityCenterInstance>, CallError> {
            self.list_result.clone()
        }

        async fn probe_sso_describe_instance(
            &self,
            region: &str,
            instance_arn: &str,
        ) -> Result<IdentityCenterInstanceDetails, CallError> {
            self.described_calls
                .lock()
                .unwrap()
                .push((region.to_owned(), instance_arn.to_owned()));
            self.describe_results
                .get(&(region.to_owned(), instance_arn.to_owned()))
                .cloned()
                .unwrap_or(Err(CallError::Unavailable))
        }

        async fn probe_identity_center_action(
            &self,
            action: &str,
            region: &str,
            instance_arn: &str,
            identity_store_id: &str,
        ) -> Option<CallError> {
            self.action_calls.lock().unwrap().push((
                action.to_owned(),
                region.to_owned(),
                instance_arn.to_owned(),
                identity_store_id.to_owned(),
            ));
            self.action_results
                .get(&(action.to_owned(), region.to_owned()))
                .copied()
                .unwrap_or(Some(CallError::Unavailable))
        }
    }

    let cw_unset = EssentialEightSettings::defaults().cw_app_control_logging;

    // 1. Multi-Region Organization Instance: home = eu-west-1, PrimaryRegion = us-east-1.
    //    All permission-set and identitystore probes MUST target us-east-1 (never eu-west-1).
    let mut org_actions = BTreeMap::new();
    for action in [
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
    ] {
        org_actions.insert((action.to_owned(), US.to_owned()), None);
        // Replicated eu-west-1 would reject permission-set probes!
        org_actions.insert(
            (action.to_owned(), EU.to_owned()),
            Some(CallError::Unavailable),
        );
    }
    let multi_region_probe = IdcVerifyProbe {
        home: EU,
        list_result: Ok(vec![IdentityCenterInstance {
            arn: ORG_ARN.to_owned(),
            identity_store_id: STORE_ID.to_owned(),
            name: Some("Org".to_owned()),
            status: IdentityCenterInstanceStatus::Active,
            primary_region: Some(US.to_owned()),
            regions: vec![
                IdentityCenterInstanceRegion {
                    region_name: US.to_owned(),
                    is_primary_region: true,
                    status: Some("ACTIVE".to_owned()),
                },
                IdentityCenterInstanceRegion {
                    region_name: EU.to_owned(),
                    is_primary_region: false,
                    status: Some("ACTIVE".to_owned()),
                },
            ],
        }]),
        describe_results: BTreeMap::from([(
            (US.to_owned(), ORG_ARN.to_owned()),
            Ok(IdentityCenterInstanceDetails {
                arn: ORG_ARN.to_owned(),
                identity_store_id: STORE_ID.to_owned(),
                status: IdentityCenterInstanceStatus::Active,
                permission_sets_enabled: Some(true),
                primary_region: Some(US.to_owned()),
                regions: Vec::new(),
            }),
        )]),
        action_results: org_actions,
        described_calls: Mutex::new(Vec::new()),
        action_calls: Mutex::new(Vec::new()),
    };
    let multi_outcome = verify_with(&multi_region_probe, &cw_unset).await;
    assert!(
        multi_outcome.missing.is_empty(),
        "PrimaryRegion probe must pass with zero missing actions: {:?}",
        multi_outcome.missing
    );
    assert_eq!(multi_outcome.health.state, HealthState::Verified);
    assert_eq!(
        *multi_region_probe.described_calls.lock().unwrap(),
        vec![(US.to_owned(), ORG_ARN.to_owned())]
    );
    let called = multi_region_probe.action_calls.lock().unwrap().clone();
    assert_eq!(called.len(), 10);
    assert!(
        called.iter().all(|(_, region, _, _)| region == US),
        "every Identity Center probe must target PrimaryRegion {US}: {called:?}"
    );

    // 2. Account Instance (PermissionSetsEnabled = false): Verify checks ListInstances,
    //    DescribeInstance, and 3 identitystore:* actions, marks 7 permission-set actions
    //    not_checked (never missing), and keeps connector health Verified.
    let mut acct_actions = BTreeMap::new();
    for action in [
        "identitystore:ListUsers",
        "identitystore:ListGroups",
        "identitystore:ListGroupMemberships",
    ] {
        acct_actions.insert((action.to_owned(), US.to_owned()), None);
    }
    let account_probe = IdcVerifyProbe {
        home: US,
        list_result: Ok(vec![IdentityCenterInstance {
            arn: ACCT_ARN.to_owned(),
            identity_store_id: STORE_ID.to_owned(),
            name: Some("Q Developer Account Instance".to_owned()),
            status: IdentityCenterInstanceStatus::Active,
            primary_region: Some(US.to_owned()),
            regions: Vec::new(),
        }]),
        describe_results: BTreeMap::from([(
            (US.to_owned(), ACCT_ARN.to_owned()),
            Ok(IdentityCenterInstanceDetails {
                arn: ACCT_ARN.to_owned(),
                identity_store_id: STORE_ID.to_owned(),
                status: IdentityCenterInstanceStatus::Active,
                permission_sets_enabled: Some(false),
                primary_region: Some(US.to_owned()),
                regions: Vec::new(),
            }),
        )]),
        action_results: acct_actions,
        described_calls: Mutex::new(Vec::new()),
        action_calls: Mutex::new(Vec::new()),
    };
    let acct_outcome = verify_with(&account_probe, &cw_unset).await;
    assert!(
        acct_outcome.missing.is_empty(),
        "Account Instance must never report false missing permissions: {:?}",
        acct_outcome.missing
    );
    assert_eq!(acct_outcome.health.state, HealthState::Verified);
    let acct_called: Vec<String> = account_probe
        .action_calls
        .lock()
        .unwrap()
        .iter()
        .map(|(action, _, _, _)| action.clone())
        .collect();
    assert_eq!(
        acct_called,
        vec![
            "identitystore:ListGroupMemberships",
            "identitystore:ListGroups",
            "identitystore:ListUsers",
        ],
        "Account Instance must probe identitystore:* and skip permission-set actions"
    );
    for ps_action in [
        "sso:ListPermissionSets",
        "sso:DescribePermissionSet",
        "sso:ListManagedPoliciesInPermissionSet",
        "sso:GetInlinePolicyForPermissionSet",
        "sso:ListCustomerManagedPolicyReferencesInPermissionSet",
        "sso:ListAccountsForProvisionedPermissionSet",
        "sso:ListAccountAssignments",
    ] {
        assert!(
            acct_outcome
                .not_checked
                .iter()
                .any(|entry| entry.action == ps_action),
            "{ps_action} must appear in not_checked for an Account Instance"
        );
    }

    // 3. No active Identity Center instance (member or standalone account): Verify grants
    //    sso:ListInstances, runs ZERO synthetic parameterized probes, marks the 11 dependent
    //    actions not_checked, and keeps connector health Verified.
    let no_instance_probe = IdcVerifyProbe {
        home: EU,
        list_result: Ok(Vec::new()),
        describe_results: BTreeMap::new(),
        action_results: BTreeMap::new(),
        described_calls: Mutex::new(Vec::new()),
        action_calls: Mutex::new(Vec::new()),
    };
    let no_inst_outcome = verify_with(&no_instance_probe, &cw_unset).await;
    assert!(no_inst_outcome.missing.is_empty());
    assert_eq!(no_inst_outcome.health.state, HealthState::Verified);
    assert!(no_instance_probe.described_calls.lock().unwrap().is_empty());
    assert!(no_instance_probe.action_calls.lock().unwrap().is_empty());
    assert!(
        no_inst_outcome
            .permissions
            .iter()
            .any(|p| p.action == "sso:ListInstances" && p.granted)
    );
    assert!(
        no_inst_outcome
            .not_checked
            .iter()
            .any(|entry| entry.action == "sso:DescribeInstance")
    );
    assert!(
        no_inst_outcome
            .not_checked
            .iter()
            .any(|entry| entry.action == "sso:ListPermissionSets")
    );
    assert!(
        no_inst_outcome
            .not_checked
            .iter()
            .any(|entry| entry.action == "identitystore:ListUsers")
    );

    // 4. ListInstances failure: sso:ListInstances is missing (Degraded), dependent actions stay
    //    not_checked, and ZERO synthetic parameterized probes run.
    let list_failed_probe = IdcVerifyProbe {
        home: EU,
        list_result: Err(CallError::Throttled),
        describe_results: BTreeMap::new(),
        action_results: BTreeMap::new(),
        described_calls: Mutex::new(Vec::new()),
        action_calls: Mutex::new(Vec::new()),
    };
    let failed_outcome = verify_with(&list_failed_probe, &cw_unset).await;
    assert_eq!(failed_outcome.missing, vec!["sso:ListInstances"]);
    assert_eq!(failed_outcome.health.state, HealthState::Degraded);
    assert!(list_failed_probe.described_calls.lock().unwrap().is_empty());
    assert!(list_failed_probe.action_calls.lock().unwrap().is_empty());
    assert!(
        failed_outcome
            .not_checked
            .iter()
            .any(|entry| entry.action == "sso:ListPermissionSets")
    );
}

/// Shared AWS API reads are hoisted once per run/Region/trail/detector across all 78 rules, and
/// `logs:DescribeLogGroups` is skipped entirely when no log-group setting or CloudTrail-linked
/// CloudWatch log group ARN requires it.
#[tokio::test]
async fn run_all_deduplicates_shared_aws_reads_and_skips_unused_log_groups() {
    let selected = regions();
    let region_count = selected.len();

    // 1. Default empty settings with no CloudTrail CloudWatch Logs ARN -> zero DescribeLogGroups.
    let mut unused_logs = healthy();
    let mut trail_without_cw = multi_region_trail();
    trail_without_cw.cloudwatch_logs_log_group_arn = None;
    for region in &selected {
        unused_logs
            .trails
            .insert(region.clone(), Ok(vec![trail_without_cw.clone()]));
    }
    let (default_evals, default_finished) = collect::run_all(
        &unused_logs,
        &selected,
        &PasswordStandard::default(),
        &EssentialEightSettings::defaults(),
        &IdentityCenterSettings::defaults(),
        &hr_roster::Latest::None,
        unused_logs.now_utc,
        lease(),
    )
    .await;
    assert_eq!(default_evals.len(), rules::ALL.len());
    assert_eq!(
        unused_logs.call_count("log_groups"),
        0,
        "logs:DescribeLogGroups must be skipped when no setting or trail ARN needs log groups"
    );
    assert_eq!(unused_logs.call_count("trails"), region_count);
    assert_eq!(unused_logs.call_count("trail_status"), 1);
    assert_eq!(unused_logs.call_count("guardduty_detectors"), region_count);
    assert_eq!(unused_logs.call_count("guardduty_detector"), region_count);
    assert_eq!(unused_logs.call_count("security_hub"), region_count);
    assert_eq!(unused_logs.call_count("s3_buckets"), 1);
    assert_eq!(unused_logs.call_count("ssm_associations"), 0);

    let cw_lg_eval = default_evals
        .into_iter()
        .find(|(rule, _)| rule.id == rules::CLOUDWATCH_LOG_GROUP_PROTECTION.id)
        .unwrap()
        .1;
    assert_eq!(cw_lg_eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        replay_eval(
            &unused_logs,
            rules::CLOUDWATCH_LOG_GROUP_PROTECTION,
            cw_lg_eval,
            default_finished,
        )
        .unwrap(),
        Outcome::InsufficientEvidence
    );

    // Zero active trails and unset S3 backup buckets: aws-s3-buckets-not-public still lists S3
    // buckets once per run, while log groups and trail status are skipped.
    unused_logs.reset_call_counts();
    for region in &selected {
        unused_logs.trails.insert(region.clone(), Ok(Vec::new()));
    }
    collect::run_all(
        &unused_logs,
        &selected,
        &PasswordStandard::default(),
        &EssentialEightSettings::defaults(),
        &IdentityCenterSettings::defaults(),
        &hr_roster::Latest::None,
        unused_logs.now_utc,
        lease(),
    )
    .await;
    assert_eq!(unused_logs.call_count("log_groups"), 0);
    assert_eq!(unused_logs.call_count("s3_buckets"), 1);
    assert_eq!(unused_logs.call_count("public_access_block"), 1);
    assert_eq!(unused_logs.call_count("trail_status"), 0);

    // 2. Full multi-Region run with every Essential Eight and security posture setting active:
    // every shared API is read at most once per account / Region / unique trail / detector.
    let full = healthy();
    let full_settings = essential_eight::healthy_settings();
    let (full_evals, _) = collect::run_all(
        &full,
        &selected,
        &PasswordStandard::default(),
        &full_settings,
        &identity_center::healthy_settings(),
        &identity_center::healthy_roster(),
        full.now_utc,
        lease(),
    )
    .await;
    let emitted_ids: Vec<&str> = full_evals.iter().map(|(rule, _)| rule.id).collect();
    let expected_ids: Vec<&str> = rules::ALL.iter().map(|rule| rule.id).collect();
    assert_eq!(emitted_ids, expected_ids);
    for (rule, eval) in &full_evals {
        assert_eq!(eval.outcome, Outcome::Passed, "{}", rule.id);
    }
    assert_eq!(full.call_count("trails"), region_count);
    assert_eq!(full.call_count("trail_status"), 1);
    assert_eq!(full.call_count("guardduty_detectors"), region_count);
    assert_eq!(full.call_count("guardduty_detector"), region_count);
    assert_eq!(full.call_count("security_hub"), region_count);
    assert_eq!(full.call_count("s3_buckets"), 1);
    assert_eq!(full.call_count("public_access_block"), 1);
    assert_eq!(full.call_count("domains"), region_count);
    assert_eq!(full.call_count("domain_details"), region_count);
    assert_eq!(full.call_count("log_groups"), region_count);
    assert_eq!(full.call_count("ssm_associations"), region_count);
    assert_eq!(full.call_count("elb_v2_load_balancers"), region_count);
    assert_eq!(full.call_count("classic_load_balancers"), region_count);

    // Adding a second unique regional trail in EU increments trail_status to exactly 2 (never
    // duplicating the multi-Region trail listed in both Regions).
    let mut two_trails = healthy();
    let regional_trail = Trail {
        arn: REGIONAL.to_owned(),
        name: "eu-only".to_owned(),
        home_region: EU.to_owned(),
        multi_region: false,
        organization: false,
        log_file_validation_enabled: Some(true),
        s3_bucket_name: Some(CLOUDTRAIL_BUCKET.to_owned()),
        cloudwatch_logs_log_group_arn: None,
    };
    two_trails.trails.insert(
        EU.to_owned(),
        Ok(vec![multi_region_trail(), regional_trail]),
    );
    two_trails.status.insert(REGIONAL.to_owned(), logging());
    two_trails.events.insert(
        REGIONAL.to_owned(),
        Ok(ManagementEvents {
            all_read_write: true,
        }),
    );
    let (ct_eval, ct_finished) = eval_rule(
        &two_trails,
        &full_settings,
        rules::CLOUDTRAIL_LOG_PROTECTION,
    )
    .await;
    assert_eq!(ct_eval.outcome, Outcome::Passed);
    assert_eq!(
        replay_eval(
            &two_trails,
            rules::CLOUDTRAIL_LOG_PROTECTION,
            ct_eval,
            ct_finished,
        )
        .unwrap(),
        Outcome::Passed
    );
    assert_eq!(two_trails.call_count("trails"), region_count);
    assert_eq!(two_trails.call_count("trail_status"), 2);
    assert_eq!(two_trails.call_count("guardduty_detectors"), region_count);
    assert_eq!(two_trails.call_count("guardduty_detector"), region_count);
    assert_eq!(two_trails.call_count("security_hub"), region_count);
    assert_eq!(two_trails.call_count("s3_buckets"), 1);
    assert_eq!(two_trails.call_count("log_groups"), region_count);
    assert_eq!(two_trails.call_count("ssm_associations"), region_count);
}
