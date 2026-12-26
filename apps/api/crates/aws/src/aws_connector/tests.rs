//! Contract tests of the AWS tests on hand-written provider responses: pass, fail and
//! insufficient evidence for every test, plus paging and permission-denied cases.

use open_compliance_core::canonical_json::hex_lower;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use chrono::{DateTime, TimeZone, Utc};
use tokio::time::Instant;

use super::{
    PasswordStandard, collect,
    essential_eight_settings::EssentialEightSettings,
    identity_center_settings::IdentityCenterSettings,
    inspector_feed::InspectorFeed,
    left_out::{self, LeftOut},
    rules::{self},
    source::{
        self, AccessKey, AccountOrganization, AccountSummary, AgentBrowserDetails,
        AgentBrowserSummary, AgentCodeInterpreterDetails, AgentCodeInterpreterSummary,
        AgentGatewayDetails, AgentGatewaySummary, AgentRuntimeDetails, AgentRuntimeSummary,
        AlarmMetricRef, Analyzer, AnalyzerKind, AnalyzerStatus, AtRest, Authorization, BackupJob,
        BackupPlan, BackupSelection, BackupVaultDetails, BlockPublicAccess, CallError, Certificate,
        CertificateRoots, ClassicLoadBalancer, CloudWatchCompositeAlarm, CloudWatchMetricAlarm,
        CodeBuildBatch, CodeBuildEnvVar, CodeBuildProject, ConfigRecorder, ConfigState,
        ConsolePasswords, CredentialReport, CredentialRow, DaxCluster, DbInstance, DbResource,
        Distribution, DmsReplicationInstance, Domain, DomainDetails, Ec2Instance, ElbTarget,
        ElbV2LoadBalancer, ElbV2TargetGroup, EmrBlockPublicAccess, EmrClusterDetails,
        EmrClusterSummary, EmrInstance, EmrInstanceCollection, EmrPortRange, FileSystem, FlowLog,
        FunctionUrl, GuardDutyAdditionalConfig, GuardDutyCoverageResource, GuardDutyDetector,
        GuardDutyDetectorFeature, GuardDutyFinding, IdentityCenterAssignment,
        IdentityCenterCustomerManagedPolicyRef, IdentityCenterGroup, IdentityCenterGroupMembership,
        IdentityCenterInstance, IdentityCenterInstanceDetails, IdentityCenterInstanceRegion,
        IdentityCenterInstanceStatus, IdentityCenterManagedPolicy, IdentityCenterPermissionSet,
        IdentityCenterPrincipalType, IdentityCenterUser, IdentityCenterUserStatus, InlinePolicy,
        InspectorAccountStatus, InspectorConfiguration, InspectorCoveredResource, InspectorFinding,
        KmsKey, LaunchConfiguration, LogEventsPage, LogGroup, LogMetricFilter,
        LogSubscriptionFilter, ManagedInstance, ManagedPolicy, ManagementEvents, MetadataService,
        MetricTransformation, MskCluster, NetworkInterface, Organization, OrganizationStatus, Page,
        PasswordPolicy, PolicyRead, PolicyResource, Principal, ProtectedResource,
        PublicAccessBlock, RecorderLastStatus, RecoveryPoint, RedshiftCluster, RegionalService,
        ReplicationGroup, RestoreJob, S3Bucket, S3BucketAclGrant, S3BucketAclRead,
        S3BucketPolicyRead, S3BucketPolicyStatusRead, S3BucketPublicAccessBlockRead,
        S3BucketVersioning, S3BucketVersioningRead, S3ObjectLock, S3ObjectLockRead,
        SageMakerNotebookDetails, SecurityAlternateContact, SecurityGroupRule,
        SecurityHubControlStatus, SecurityHubRuntimeFinding, SecurityHubThreatFinding, Snapshots,
        Source, SsmAssociation, SsmComplianceItem, StandardStatus, Trail, TrailStatus,
        UserCredentials, Volume, Vpc, Workgroup,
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
mod posture;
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

/// A prefix list, the version asked for and the page token.
type ListPage = (String, Option<i64>, Option<String>);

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
    left_out: Arc<LeftOut>,
    inspector_feed: Arc<InspectorFeed>,
    /// The first listing of the findings in `EU` misses them all, as when they change pages.
    inspector_misses_once: Arc<AtomicBool>,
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
    /// The entries of prefix lists.
    prefix_lists: HashMap<ListPage, Answer<Page<String>>>,
    prefix_list_version: Answer<Option<i64>>,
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
    /// What `DescribeProducts` answers in every Region.
    security_hub_products: Answer<Vec<String>>,
    /// Products with a finding that is no longer to triage.
    security_hub_closed_products: Vec<String>,
    organization: Answer<AccountOrganization>,
    identity_center_roles: Answer<bool>,
    sso_instances: HashMap<(String, Option<String>), Answer<Page<IdentityCenterInstance>>>,
    /// What ListInstances answers for all Regions.
    sso_instances_elsewhere: Answer<Vec<IdentityCenterInstance>>,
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
    kms_key: HashMap<(String, String), Answer<KmsKey>>,
    kms_key_rotation: HashMap<(String, String), Answer<bool>>,
    vpcs: HashMap<(String, Option<String>), Answer<Page<Vpc>>>,
    flow_logs: HashMap<(String, Option<String>), Answer<Page<FlowLog>>>,
    vpc_interfaces: HashMap<(String, String, Option<String>), Answer<Page<String>>>,
    certificates: HashMap<(String, CertificateRoots, Option<String>), Answer<Page<Certificate>>>,
    distributions: HashMap<Option<String>, Answer<RegionalService<Page<Distribution>>>>,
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
        access_keys: [
            AccessKey::Active(Utc.with_ymd_and_hms(2026, 12, 1, 9, 0, 0).unwrap()),
            AccessKey::NotActive,
        ],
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
        prefix_list: None,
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
        backup_days: Some(7),
        read_replica: false,
        at_rest,
    }
}

fn db_resource(id: &str, engine: &str, at_rest: AtRest) -> DbResource {
    DbResource {
        id: id.to_owned(),
        engine: Some(engine.to_owned()),
        backup_days: Some(7),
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
        left_out: Arc::default(),
        inspector_feed: Arc::default(),
        inspector_misses_once: Arc::default(),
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
        prefix_lists: HashMap::new(),
        prefix_list_version: Err(CallError::Denied),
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
        security_hub_products: Ok(vec!["GuardDuty".to_owned(), "Inspector".to_owned()]),
        security_hub_closed_products: Vec::new(),
        organization: Ok(membership(OrganizationStatus::Management, None)),
        identity_center_roles: Err(CallError::Unavailable),
        sso_instances: HashMap::new(),
        sso_instances_elsewhere: Ok(Vec::new()),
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
        kms_key: HashMap::new(),
        kms_key_rotation: HashMap::new(),
        vpcs: HashMap::new(),
        flow_logs: HashMap::new(),
        vpc_interfaces: HashMap::new(),
        certificates: HashMap::new(),
        distributions: HashMap::new(),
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
        posture::healthy_region(&mut fake, &region);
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
}

impl Source for Fake {
    fn left_out(&self) -> &LeftOut {
        &self.left_out
    }
    fn inspector_feed(&self) -> &InspectorFeed {
        &self.inspector_feed
    }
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
    async fn prefix_list_entries(
        &self,
        _region: &str,
        list: &str,
        version: Option<i64>,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        get(&self.prefix_lists, &(list.to_owned(), version, token))
    }
    async fn prefix_list_version(&self, _region: &str, _list: &str) -> Answer<Option<i64>> {
        self.prefix_list_version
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
        if region == EU && self.inspector_misses_once.swap(false, Ordering::SeqCst) {
            return page(Vec::new());
        }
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
    async fn security_hub_product_names(
        &self,
        _region: &str,
        _token: Option<String>,
    ) -> Answer<Page<String>> {
        Ok(Page {
            items: self.security_hub_products.clone()?,
            next: None,
        })
    }
    async fn security_hub_has_findings_of(&self, _region: &str, product: &str) -> Answer<bool> {
        Ok(self
            .security_hub_closed_products
            .iter()
            .any(|name| name == product))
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
    async fn organization_status(&self) -> Answer<AccountOrganization> {
        self.organization.clone()
    }
    async fn has_identity_center_roles(&self) -> Answer<bool> {
        self.identity_center_roles
    }
    async fn sso_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterInstance>> {
        get(&self.sso_instances, &(region.to_owned(), token))
    }
    async fn sso_instances_all_regions(
        &self,
        _region: &str,
    ) -> Answer<Vec<IdentityCenterInstance>> {
        self.sso_instances_elsewhere.clone()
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
    async fn kms_key(&self, region: &str, key: &str) -> Answer<KmsKey> {
        get(&self.kms_key, &(region.to_owned(), key.to_owned()))
    }
    async fn kms_key_rotation(&self, region: &str, key: &str) -> Answer<bool> {
        get(&self.kms_key_rotation, &(region.to_owned(), key.to_owned()))
    }
    async fn vpcs(&self, region: &str, token: Option<String>) -> Answer<Page<Vpc>> {
        get(&self.vpcs, &(region.to_owned(), token))
    }
    async fn flow_logs(&self, region: &str, token: Option<String>) -> Answer<Page<FlowLog>> {
        get(&self.flow_logs, &(region.to_owned(), token))
    }
    async fn vpc_interfaces(
        &self,
        region: &str,
        vpc: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        get(
            &self.vpc_interfaces,
            &(region.to_owned(), vpc.to_owned(), token),
        )
    }
    async fn certificates(
        &self,
        region: &str,
        roots: CertificateRoots,
        token: Option<String>,
    ) -> Answer<Page<Certificate>> {
        get(&self.certificates, &(region.to_owned(), roots, token))
    }
    async fn distributions(
        &self,
        token: Option<String>,
    ) -> Answer<RegionalService<Page<Distribution>>> {
        get(&self.distributions, &token)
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
        rules::ACCESS_KEYS_ROTATED,
    ] {
        *fake.report_checks.lock().unwrap() = 0;
        assert_eq!(settled(&fake, rule).await.0, Outcome::Passed, "{}", rule.id);
        assert_eq!(*fake.report_checks.lock().unwrap(), 3, "{}", rule.id);
    }
    assert!(*fake.waited.lock().unwrap() > Duration::ZERO);

    // A key fails on the day after the 90 allowed. One the report says too little about, or dates ahead, is a gap,
    // never a new key, and no active key at all does not apply.
    let active = |days| AccessKey::Active(fake.now_utc - chrono::Duration::days(days));
    let (allowed, old) = (active(90), active(91));
    let rule = rules::ACCESS_KEYS_ROTATED;
    for (keys, expected) in [
        ([allowed, AccessKey::NotActive], Outcome::Passed),
        ([allowed, old], Outcome::Failed),
        ([allowed, AccessKey::Unread], Outcome::InsufficientEvidence),
        ([allowed, active(-2)], Outcome::InsufficientEvidence),
        ([old, AccessKey::Unread], Outcome::Failed),
        ([AccessKey::NotActive; 2], Outcome::NotApplicable),
    ] {
        let mut fake = healthy();
        for user in &mut fake.report.as_mut().unwrap().users {
            user.access_keys = [AccessKey::NotActive; 2];
        }
        fake.report.as_mut().unwrap().users[0].access_keys = keys;
        assert_eq!(settled(&fake, rule).await.0, expected, "{keys:?}");
        let evaluation = evaluated(&fake, rule).await;
        let named = evaluation.failing_resources.clone().unwrap_or_default();
        let failed = expected == Outcome::Failed;
        assert_eq!(named.len(), usize::from(failed), "{keys:?}");
        assert_eq!(
            replay_eval(&fake, rule, evaluation, fake.now_utc).unwrap(),
            expected,
            "{keys:?}"
        );
    }

    let bound = open_compliance_core::limits::PAGE_SIZE;
    let report = fake.report.as_mut().unwrap();
    report
        .users
        .extend((0..=bound).map(|i| console_user(&format!("example-{i}"), false)));
    let total = report.users.len();
    let rule = rules::CONSOLE_USERS_MFA;
    let result = collect::result(
        ACCOUNT,
        &regions(),
        rule,
        evaluated(&fake, rule).await,
        fake.now_utc,
        fake.now_utc,
    );
    let record = serde_json::to_value(&result).unwrap();
    assert_eq!(record["finding"]["total"], total);
    assert_eq!(record["finding"]["failing"], bound + 1);
    assert_eq!(
        record["finding"]["itemLabels"].as_array().unwrap().len(),
        bound
    );
    assert_eq!(record["finding"]["itemLabels"][0], "IAM user example-0");
    assert_eq!(
        replayed(record, rule.check_prefix).unwrap().outcome,
        Outcome::Failed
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

/// The names a failed evaluation gives what it failed on.
fn names_failed(evaluation: &collect::Evaluation) -> BTreeSet<String> {
    let named = evaluation.failing_resources.iter().flatten();
    named.map(|resource| resource.id.clone()).collect()
}

/// Which of `failed` the last run of `rule` knows as left out.
fn names_left_out(fake: &Fake, rule: RuleIdentity, failed: &BTreeSet<String>) -> BTreeSet<String> {
    let failed: Vec<String> = failed.iter().cloned().collect();
    let recorded = fake.left_out.recorded(rule.id, &failed);
    recorded
        .into_iter()
        .flat_map(|asset| asset.failed)
        .collect()
}

/// A server, a function and a Kubernetes cluster that fail the tests that meet them change no result
/// once they are left out, wherever another service mentions them. A resource of the same name in
/// another account still fails.
async fn a_server_a_function_and_a_cluster_left_out() {
    const TRIAL: &str = "i-0aaa1111bbbb2222c";
    fn add<K: std::hash::Hash + Eq, T>(pages: &mut HashMap<K, Answer<Page<T>>>, key: K, item: T) {
        pages
            .entry(key)
            .or_insert_with(|| page(Vec::new()))
            .as_mut()
            .unwrap()
            .items
            .push(item);
    }
    async fn outcomes(fake: &Fake) -> BTreeMap<&'static str, Outcome> {
        collect::run_all(
            fake,
            &regions(),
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
        .map(|(rule, evaluation)| (rule.id, evaluation.outcome))
        .collect()
    }

    let mut fake = healthy();
    let before = outcomes(&fake).await;
    let region = || EU.to_owned();
    let key = || (region(), None);
    let old = fake.now_utc - chrono::Duration::days(200);
    let function = format!("arn:aws:lambda:{EU}:{ACCOUNT}:function:trial-fn:$LATEST");
    add(
        &mut fake.ec2_instances,
        key(),
        fixtures::ec2_instance(TRIAL, true, true, true),
    );
    add(
        &mut fake.volumes,
        key(),
        Volume {
            instances: vec![TRIAL.to_owned()],
            ..volume("vol-0trial", true, Some(false))
        },
    );
    add(
        &mut fake.managed_instances,
        key(),
        ManagedInstance {
            id: TRIAL.to_owned(),
            platform_type: Some("Windows".to_owned()),
            platform_name: None,
            platform_version: None,
            ping_status: Some("ConnectionLost".to_owned()),
        },
    );
    for (kind, id) in [
        ("AWS_EC2_INSTANCE", TRIAL),
        ("AWS_LAMBDA_FUNCTION", function.as_str()),
    ] {
        add(
            &mut fake.inspector_findings,
            key(),
            InspectorFinding {
                id: format!("finding-{kind}"),
                status: Some("ACTIVE".to_owned()),
                finding_type: Some("PACKAGE_VULNERABILITY".to_owned()),
                severity: Some("CRITICAL".to_owned()),
                exploit_available: Some("YES".to_owned()),
                fix_available: Some("YES".to_owned()),
                first_observed_at: Some(old),
                vendor_created_at: Some(old),
                vendor_severity: None,
                vulnerability_id: None,
                resource_type: Some(kind.to_owned()),
                resource_id: Some(id.to_owned()),
                report: source::InspectorReport::default(),
            },
        );
        add(
            &mut fake.inspector_coverage,
            key(),
            InspectorCoveredResource {
                resource_type: Some(kind.to_owned()),
                ..fixtures::inspector_ec2_coverage(id, "INACTIVE", None, None)
            },
        );
    }
    let detectors: Vec<_> = fake
        .guardduty_coverage
        .keys()
        .filter(|(at, _, _)| at == EU)
        .cloned()
        .collect();
    assert!(!detectors.is_empty());
    for detector in detectors {
        for (kind, id) in [("EC2", TRIAL), ("EKS", "trial-cluster")] {
            add(
                &mut fake.guardduty_coverage,
                detector.clone(),
                GuardDutyCoverageResource {
                    resource_type: Some(kind.to_owned()),
                    ..fixtures::gd_ec2_coverage(id, "UNHEALTHY", None, None, None)
                },
            );
        }
    }
    let runtime = |control: &str, arn: String| SecurityHubRuntimeFinding {
        control_id: control.to_owned(),
        compliance_status: Some("FAILED".to_owned()),
        workflow_status: Some("NEW".to_owned()),
        record_state: Some("ACTIVE".to_owned()),
        resource_id: arn.rsplit(['/', ':']).next().map(str::to_owned),
        resource_arn: Some(arn),
    };
    for (control, service, resource) in [
        ("Lambda.2", "lambda", "function:trial-fn"),
        ("EKS.2", "eks", "cluster/trial-cluster"),
        ("EKS.9", "eks", "nodegroup/trial-cluster/workers/0a1b2c3d"),
    ] {
        add(
            &mut fake.security_hub_runtime_findings,
            key(),
            runtime(
                control,
                format!("arn:aws:{service}:{EU}:{ACCOUNT}:{resource}"),
            ),
        );
    }
    add(
        &mut fake.resources,
        (PolicyResource::Function, region(), None),
        "trial-fn".to_owned(),
    );
    fake.policies.insert(
        (PolicyResource::Function, region(), "trial-fn".to_owned()),
        PolicyRead::Policy(
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}]}"#
                .to_owned(),
        ),
    );
    fake.function_urls.insert(
        (region(), "trial-fn".to_owned(), None),
        page(vec![FunctionUrl {
            name: "trial-fn".to_owned(),
            auth: source::UrlAuth::Open,
        }]),
    );

    let changed: BTreeSet<_> = outcomes(&fake)
        .await
        .into_iter()
        .filter(|(rule, outcome)| before[rule] != *outcome)
        .map(|(rule, _)| rule)
        .collect();
    assert_eq!(
        changed,
        BTreeSet::from([
            rules::VOLUMES_ENCRYPTED.id,
            rules::FUNCTION_POLICY.id,
            rules::FUNCTION_URL_AUTH.id,
            rules::INSPECTOR_VULNERABILITY_SLA.id,
            rules::INSPECTOR_SCANNING_COVERAGE.id,
            rules::SSM_WINDOWS_FEATURE_INVENTORY.id,
            rules::SSM_APP_CONTROL_COMPLIANCE.id,
            rules::SSM_OS_VERSION_AND_EOL.id,
            rules::SSM_OS_RELEASE_CURRENCY.id,
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE.id,
            rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES.id,
        ])
    );

    let decisions: Vec<_> = [
        ("EC2", TRIAL),
        ("Lambda", "trial-fn"),
        ("EKS", "trial-cluster"),
    ]
    .into_iter()
    .zip(1..)
    .map(|((service, id), number)| left_out::Resource {
        asset_id: number,
        event_id: number,
        account: ACCOUNT.to_owned(),
        service: service.to_owned(),
        region: EU.to_owned(),
        id: id.to_owned(),
        name: id.to_owned(),
    })
    .collect();
    fake.left_out = Arc::new(LeftOut::new(decisions.clone()));
    assert_eq!(outcomes(&fake).await, before);
    // The server log test only counts servers, so this one changes no result there.
    let counted = rules::CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS.id;
    for rule in changed.into_iter().chain([counted]) {
        assert!(!fake.left_out.of(rule).is_empty(), "{rule}");
    }
    // The volume is noted too: it may have failed on another server before.
    assert_eq!(
        fake.left_out.recorded(rules::VOLUMES_ENCRYPTED.id, &[])[0].parts,
        [format!("ebs-volume/{EU}/vol-0trial")]
    );

    let elsewhere = "arn:aws:lambda:eu-west-1:444455556666:function:trial-fn".to_owned();
    let mut overdue = fake.inspector_findings[&key()].as_ref().unwrap().items[1].clone();
    overdue.resource_type = Some("AWS_LAMBDA_FUNCTION".to_owned());
    overdue.resource_id = Some(elsewhere.clone());
    add(&mut fake.inspector_findings, key(), overdue);
    add(
        &mut fake.security_hub_runtime_findings,
        key(),
        runtime("Lambda.2", elsewhere),
    );
    let after = outcomes(&fake).await;
    for rule in [
        rules::INSPECTOR_VULNERABILITY_SLA,
        rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
    ] {
        assert_eq!(after[rule.id], Outcome::Failed, "{}", rule.id);
    }

    // Where nothing else is left to judge, a test does not apply, and says so offline too.
    fn only<K, T>(pages: &mut HashMap<K, Answer<Page<T>>>, trial: impl Fn(&T) -> bool) {
        for page in pages.values_mut().flatten() {
            page.items.retain(&trial);
        }
    }
    let is_trial = |id: &str| id == TRIAL || id == function || id == "trial-cluster";
    only(&mut fake.ec2_instances, |server| is_trial(&server.id));
    only(&mut fake.managed_instances, |server| is_trial(&server.id));
    only(&mut fake.inspector_findings, |finding| {
        finding.resource_id.as_deref().is_some_and(is_trial)
    });
    only(&mut fake.inspector_coverage, |row| {
        is_trial(&row.resource_id)
    });
    only(&mut fake.guardduty_coverage, |row| {
        is_trial(&row.resource_id)
    });
    only(&mut fake.security_hub_runtime_findings, |finding| {
        finding
            .resource_arn
            .as_deref()
            .is_some_and(|arn| arn.contains(ACCOUNT) && arn.contains("trial-"))
    });
    // A closed finding is judged by no deadline.
    let mut closed = fake.inspector_findings[&key()].as_ref().unwrap().items[0].clone();
    closed.status = Some("CLOSED".to_owned());
    closed.resource_id = Some("i-0ccc3333dddd4444e".to_owned());
    add(&mut fake.inspector_findings, key(), closed);
    let here = [EU.to_owned()];
    for rule in [
        rules::INSPECTOR_VULNERABILITY_SLA,
        rules::INSPECTOR_SCANNING_COVERAGE,
        rules::SSM_WINDOWS_FEATURE_INVENTORY,
        rules::SSM_APP_CONTROL_COMPLIANCE,
        rules::SSM_OS_VERSION_AND_EOL,
        rules::SSM_OS_RELEASE_CURRENCY,
        rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
        rules::UNSUPPORTED_ONLINE_SERVICE_RUNTIMES,
        rules::CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
    ] {
        // What it fails on without the decisions is known as theirs, so leaving them out ends that.
        fake.left_out = Arc::default();
        let failed = names_failed(&evaluated_in(&fake, rule, &here).await);
        fake.left_out = Arc::new(LeftOut::new(decisions.clone()));
        let alone = evaluated_in(&fake, rule, &here).await;
        assert_eq!(names_left_out(&fake, rule, &failed), failed, "{}", rule.id);
        let said = details(&alone);
        assert_eq!(alone.outcome, Outcome::NotApplicable, "{} {said}", rule.id);
        assert!(!said.to_lowercase().contains("no running ec2"), "{said}");
        assert_eq!(
            replay_eval_in(&fake, &here, rule, alone, fake.now_utc).unwrap(),
            Outcome::NotApplicable,
            "{}",
            rule.id
        );
    }
    // An image Inspector scans without a finding is something left to judge.
    let covered = fake.inspector_coverage[&key()].as_ref().unwrap().clone();
    add(
        &mut fake.inspector_coverage,
        key(),
        InspectorCoveredResource {
            resource_type: Some("AWS_ECR_CONTAINER_IMAGE".to_owned()),
            ..fixtures::inspector_ec2_coverage("orders-image", "ACTIVE", None, None)
        },
    );
    let deadlines = evaluated_in(&fake, rules::INSPECTOR_VULNERABILITY_SLA, &here).await;
    assert_eq!(deadlines.outcome, Outcome::Passed);
    // One it can't read leaves that open.
    fake.inspector_coverage
        .insert(key(), Err(CallError::Denied));
    let rule = rules::INSPECTOR_VULNERABILITY_SLA;
    let deadlines = evaluated_in(&fake, rule, &here).await;
    assert_eq!(
        replay_eval_in(&fake, &here, rule, deadlines, fake.now_utc).unwrap(),
        Outcome::InsufficientEvidence
    );
    fake.inspector_coverage.insert(key(), Ok(covered));
    // No server log group is right only while no server runs, a left-out one included.
    let logs = rules::CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS;
    let none = EssentialEightSettings::defaults().with_no_server_log_groups();
    let (unlogged, finished_at) = eval_rule_in(&fake, &here, &none, logs).await;
    assert_eq!(unlogged.outcome, Outcome::Failed);
    assert_eq!(
        replay_eval_in(&fake, &here, logs, unlogged, finished_at).unwrap(),
        Outcome::Failed
    );
    // A server left out still needs the services it runs under: what is wrong with one stands.
    for detector in fake.guardduty_detector.values_mut().flatten() {
        for feature in &mut detector.features {
            feature.status = Some("DISABLED".to_owned());
        }
    }
    for status in fake.inspector_account_status.values_mut().flatten() {
        status.ec2_status = Some("DISABLED".to_owned());
    }
    for associations in fake.ssm_associations.values_mut().flatten() {
        associations.items.clear();
    }
    for (rule, outcome) in [
        (
            rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE,
            Outcome::Failed,
        ),
        (rules::SSM_APP_CONTROL_COMPLIANCE, Outcome::Failed),
        (
            rules::CLOUDWATCH_SERVER_LOG_FORWARDING_AND_ALERTS,
            Outcome::Failed,
        ),
        (
            rules::INSPECTOR_VULNERABILITY_SLA,
            Outcome::InsufficientEvidence,
        ),
        (
            rules::INSPECTOR_SCANNING_COVERAGE,
            Outcome::InsufficientEvidence,
        ),
    ] {
        // The record of a failure says that it was about the service, unless a server was judged.
        let servers = fake.ec2_instances[&key()].clone();
        for alone in [true, false] {
            fake.left_out = Arc::new(LeftOut::new(decisions.clone()));
            if !alone {
                let mut other = servers.as_ref().unwrap().items[0].clone();
                other.id = "i-0ccc3333dddd4444e".to_owned();
                add(&mut fake.ec2_instances, key(), other);
            }
            let service = evaluated_in(&fake, rule, &here).await;
            assert_eq!(service.outcome, outcome, "{}", rule.id);
            let recorded = fake.left_out.recorded(rule.id, &[]);
            assert!(!recorded.is_empty(), "{}", rule.id);
            assert!(
                recorded.iter().all(|asset| asset.alone == alone),
                "{} {alone}",
                rule.id
            );
        }
        fake.ec2_instances.insert(key(), servers);
    }
    // A stopped server is left out too: once it starts again it would fail as before.
    for page in fake.ec2_instances.values_mut().flatten() {
        for server in &mut page.items {
            server.running = false;
        }
    }
    // GuardDuty may still list a stopped server, which leaves nothing to judge: neither a pass nor
    // a run that judged the services a left-out one needs.
    let mut stopped = fake.ec2_instances[&key()].as_ref().unwrap().items[0].clone();
    stopped.id = "i-0ccc3333dddd4444e".to_owned();
    add(&mut fake.ec2_instances, key(), stopped);
    for page in fake.guardduty_coverage.values_mut().flatten() {
        page.items.retain(|row| row.resource_id == TRIAL);
        if let Some(mut row) = page.items.first().cloned() {
            row.resource_id = "i-0ccc3333dddd4444e".to_owned();
            page.items.push(row);
        }
    }
    fake.left_out = Arc::new(LeftOut::new(decisions[..1].to_vec()));
    let rule = rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE;
    let idle = evaluated_in(&fake, rule, &here).await;
    assert_eq!(idle.outcome, Outcome::NotApplicable, "{}", details(&idle));
    assert!(!fake.left_out.recorded(rule.id, &[])[0].alone);
    let trial = fake.left_out.of(rules::SSM_OS_VERSION_AND_EOL.id)[0].clone();
    fake.managed_instances.clear();
    fake.managed_instances.insert(key(), page(Vec::new()));
    fake.left_out = Arc::new(LeftOut::new(vec![trial]));
    evaluated_in(&fake, rules::SSM_OS_VERSION_AND_EOL, &here).await;
    assert_eq!(fake.left_out.of(rules::SSM_OS_VERSION_AND_EOL.id).len(), 1);
}

fn details(evaluation: &collect::Evaluation) -> String {
    evaluation
        .facts
        .iter()
        .map(|fact| fact.detail.as_str())
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Exercise discovery and offline replay together for the Identity Center HTTP error test.
pub(super) async fn check_identity_center_absence(
    parse_instances: fn(&serde_json::Value) -> Answer<Page<IdentityCenterInstance>>,
) {
    let mut fake = healthy();
    let settings = essential_eight::healthy_settings();
    fake.sso_instances
        .insert((US.to_owned(), None), page(Vec::new()));
    use OrganizationStatus::{Management, Member, Standalone};
    use Outcome::{InsufficientEvidence, NotApplicable};
    let checks = [
        rules::IDENTITY_CENTER_PRIVILEGED_ACCESS_APPROVED,
        rules::IDENTITY_CENTER_LEAVERS_DEACTIVATED,
        rules::IDENTITY_CENTER_SESSION_DURATION,
    ];
    for (organization, roles, expected) in [
        (Ok(Standalone), Err(CallError::Unavailable), NotApplicable),
        (Ok(Management), Ok(false), InsufficientEvidence),
        (Ok(Member), Ok(false), NotApplicable),
        (Ok(Member), Ok(true), InsufficientEvidence),
        (Ok(Member), Err(CallError::Denied), InsufficientEvidence),
        (
            Ok(Member),
            Err(CallError::Unavailable),
            InsufficientEvidence,
        ),
        (Err(CallError::Denied), Ok(false), InsufficientEvidence),
        (Err(CallError::Unavailable), Ok(false), InsufficientEvidence),
    ] {
        fake.organization = organization.map(|status| membership(status, None));
        fake.identity_center_roles = roles;
        for rule in checks {
            let (eval, finished) = eval_rule(&fake, &settings, rule).await;
            assert_eq!(eval.outcome, expected, "{}", rule.id);
            assert_eq!(replay_eval(&fake, rule, eval, finished).unwrap(), expected);
        }
    }
    // Legacy empty listings carry no proof that the account has no provisioned roles.
    fake.organization = Ok(membership(Member, None));
    fake.identity_center_roles = Ok(true);
    for historical in rules::identity_center_history() {
        let (eval, finished) = eval_rule(&fake, &settings, historical).await;
        assert_eq!(
            replay_eval(&fake, historical, eval, finished).unwrap(),
            InsufficientEvidence
        );
    }
    fake.identity_center_roles = Ok(false);
    fake.sso_instances
        .insert((EU.to_owned(), None), Err(CallError::Denied));
    for rule in checks {
        assert_eq!(outcome(&fake, rule).await, InsufficientEvidence);
    }

    // The delegated administrator sees the management account's instance even
    // when no permission set is provisioned in the administrator's own account.
    identity_center::healthy_account(&mut fake);
    let key = (US.to_owned(), None);
    let instance = &fake.sso_instances[&key].as_ref().unwrap().items[0];
    let delegated = parse_instances(&serde_json::json!({"Instances": [{
        "OwnerAccountId": PARTNER_ACCOUNT,
        "InstanceArn": instance.arn,
        "IdentityStoreId": instance.identity_store_id,
        "PrimaryRegion": US,
        "Status": "ACTIVE"
    }]}))
    .unwrap();
    fake.sso_instances.insert(key, Ok(delegated));
    let reading_instances = fake.sso_instances.clone();
    for rule in checks {
        let (eval, finished) = eval_rule(&fake, &settings, rule).await;
        assert_eq!(eval.outcome, Outcome::Passed, "{}", rule.id);
        assert_eq!(
            replay_eval(&fake, rule, eval, finished).unwrap(),
            Outcome::Passed
        );
    }

    // A member account the instance is not visible in: only the same run's full read of the same
    // organization's instance, by AWS's own organization ID, makes the three tests not apply.
    const SHARED: &str = "o-exampleorg1";
    let reader = |organization: Option<&str>, users: Option<CallError>| {
        let mut fake = healthy();
        identity_center::healthy_account(&mut fake);
        fake.sso_instances.clone_from(&reading_instances);
        fake.organization = Ok(membership(Management, organization));
        if let Some(error) = users {
            for read in fake.identity_store_users.values_mut() {
                *read = Err(error);
            }
        }
        fake
    };
    let member = |organization: Option<&str>, listed: Answer<Page<IdentityCenterInstance>>| {
        let mut fake = healthy();
        fake.sso_instances
            .insert((US.to_owned(), None), page(Vec::new()));
        fake.sso_instances.insert((EU.to_owned(), None), listed);
        fake.organization = Ok(membership(Member, organization));
        fake.identity_center_roles = Ok(true);
        fake
    };
    // Its own instance in a Region that is not selected, or a refused answer for all Regions.
    let elsewhere = |answer: Answer<Vec<IdentityCenterInstance>>| {
        let mut fake = member(Some(SHARED), page(Vec::new()));
        fake.sso_instances_elsewhere = answer;
        fake
    };
    let own = reading_instances[&(US.to_owned(), None)]
        .as_ref()
        .unwrap()
        .items
        .clone();
    for (reader, member, expected) in [
        (
            reader(Some(SHARED), None),
            member(Some(SHARED), page(Vec::new())),
            NotApplicable,
        ),
        (
            reader(Some(SHARED), None),
            elsewhere(Ok(own)),
            InsufficientEvidence,
        ),
        (
            reader(Some(SHARED), None),
            elsewhere(Err(CallError::Denied)),
            InsufficientEvidence,
        ),
        (
            reader(Some("o-exampleorg2"), None),
            member(Some(SHARED), page(Vec::new())),
            InsufficientEvidence,
        ),
        (
            reader(None, None),
            member(None, page(Vec::new())),
            InsufficientEvidence,
        ),
        (
            reader(Some(SHARED), Some(CallError::Denied)),
            member(Some(SHARED), page(Vec::new())),
            InsufficientEvidence,
        ),
        (
            reader(Some(SHARED), None),
            member(Some(SHARED), Err(CallError::Denied)),
            InsufficientEvidence,
        ),
    ] {
        for rule in checks {
            let (read, _) = eval_rule(&reader, &settings, rule).await;
            let (eval, finished) = eval_rule(&member, &settings, rule).await;
            let read_outcome = read.outcome;
            let mut accounts = [vec![(rule, read)], vec![(rule, eval)]];
            // Without the other account in the run nothing changes.
            collect::identity_center::settle_members(accounts.iter_mut().skip(1));
            assert_eq!(accounts[1][0].1.outcome, InsufficientEvidence);
            collect::identity_center::settle_members(&mut accounts);
            assert_eq!(accounts[0][0].1.outcome, read_outcome);
            let (_, eval) = accounts[1].remove(0);
            assert_eq!(eval.outcome, expected, "{}", rule.id);
            assert_eq!(
                replay_eval(&member, rule, eval, finished).unwrap(),
                expected
            );
        }
    }
}

/// What DescribeOrganization answered, in the organization `id` whose management account is
/// [`PARTNER_ACCOUNT`].
fn membership(status: OrganizationStatus, id: Option<&str>) -> AccountOrganization {
    AccountOrganization {
        status,
        organization: id.map(|id| Organization {
            id: id.to_owned(),
            management_account: PARTNER_ACCOUNT.to_owned(),
        }),
    }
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
        let result = collect::result(
            ACCOUNT,
            &regions(),
            rule,
            evaluation,
            fake.now_utc,
            fake.now_utc,
        );
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        let record = serde_json::to_value(result).unwrap();
        assert!(record.get("finding").is_none());
    }
}

fn region_fact<'a>(evaluation: &'a collect::Evaluation, region: &str) -> &'a str {
    evaluation
        .facts
        .iter()
        .find(|fact| fact.key == format!("region-{region}"))
        .map(|fact| fact.detail.as_str())
        .unwrap()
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
    .replay_judged(
        rules::ALL.into_iter().chain(rules::permission_history()),
        &judges,
    )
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
    async fn prefix_list_entries(
        &self,
        region: &str,
        list: &str,
        version: Option<i64>,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0
            .prefix_list_entries(region, list, version, token)
            .await
    }
    async fn prefix_list_version(&self, region: &str, list: &str) -> Answer<Option<i64>> {
        self.0.prefix_list_version(region, list).await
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
    async fn security_hub_product_names(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0.security_hub_product_names(region, token).await
    }
    async fn security_hub_has_findings_of(&self, region: &str, product: &str) -> Answer<bool> {
        self.0.security_hub_has_findings_of(region, product).await
    }
    async fn organization_status(&self) -> Answer<AccountOrganization> {
        self.0.organization.clone()
    }
    async fn has_identity_center_roles(&self) -> Answer<bool> {
        self.0.identity_center_roles
    }
    async fn sso_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Answer<Page<IdentityCenterInstance>> {
        self.0.sso_instances(region, token).await
    }
    async fn sso_instances_all_regions(&self, region: &str) -> Answer<Vec<IdentityCenterInstance>> {
        self.0.sso_instances_all_regions(region).await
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
    async fn kms_key(&self, region: &str, key: &str) -> Answer<KmsKey> {
        self.0.kms_key(region, key).await
    }
    async fn kms_key_rotation(&self, region: &str, key: &str) -> Answer<bool> {
        self.0.kms_key_rotation(region, key).await
    }
    async fn vpcs(&self, region: &str, token: Option<String>) -> Answer<Page<Vpc>> {
        self.0.vpcs(region, token).await
    }
    async fn flow_logs(&self, region: &str, token: Option<String>) -> Answer<Page<FlowLog>> {
        self.0.flow_logs(region, token).await
    }
    async fn vpc_interfaces(
        &self,
        region: &str,
        vpc: &str,
        token: Option<String>,
    ) -> Answer<Page<String>> {
        self.0.vpc_interfaces(region, vpc, token).await
    }
    async fn certificates(
        &self,
        region: &str,
        roots: CertificateRoots,
        token: Option<String>,
    ) -> Answer<Page<Certificate>> {
        self.0.certificates(region, roots, token).await
    }
    async fn distributions(
        &self,
        token: Option<String>,
    ) -> Answer<RegionalService<Page<Distribution>>> {
        self.0.distributions(token).await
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

/// A credential report that never answers ends with the run's budget: its six tests are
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
            rules::ACCESS_KEYS_ROTATED.id,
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
    ) -> Result<bool, ConfigError> {
        Config::from_settings(
            |key| values.get(key).map(|value| (*value).to_owned()),
            public_demo,
        )
        .map(|config| config.is_some())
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
            Config::from_settings(|key| values.get(key).cloned(), false)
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
            load(&values, false),
            Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_EXTERNAL_ID"))
        );
        let mut values = complete();
        values.insert(
            "OPEN_COMPLIANCE_AWS_ROLE_ARN",
            "arn:aws:iam::444455556666:role/OpenComplianceReadOnly",
        );
        assert_eq!(
            load(&values, false),
            Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_ROLE_ARN"))
        );
        let mut values = complete();
        values.insert("OPEN_COMPLIANCE_AWS_REGIONS", "eu-west-1, not a region");
        assert_eq!(
            load(&values, false),
            Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_REGIONS"))
        );
    }
}

mod lease {
    mod inspector_feed;

    use std::{collections::HashMap, sync::Arc};

    use chrono::{DateTime, Utc};
    use sqlx::PgPool;

    use super::{
        ACCOUNT, EU, Fake, US, db_instance, db_resource, details, evaluated_in,
        fixtures::{LINUX_INSTANCE_ID, WIN_INSTANCE_ID, ec2_instance, gd_ec2_coverage},
        healthy, kms, lease, page, regions, stored,
    };
    use crate::{
        access,
        asset_inventory::Observed,
        aws_connector::{
            AccountReading, Claim, Collected, Config, Failure, PasswordStandard, Reading, RunError,
            Trigger, accounts, claim_due, collect,
            left_out::{self, LeftOut},
            record_claimed, release, rules, run_health,
            sdk::inventory::Listing,
            source::CallError,
            store_run,
        },
        connector_contract::{
            Outcome, Provider, RuleIdentity,
            health::{self, HealthChange, HealthState},
        },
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
        Config::from_settings(|key| values.get(key).cloned(), false)
            .unwrap()
            .unwrap()
    }

    /// What a run read of the healthy account behind the connection, ready to store.
    async fn collected(config: &Config) -> Collected {
        collected_from(config, &healthy(), healthy().now_utc).await
    }

    /// What a run that began at `started_at` read of the account `fake` answers for.
    async fn collected_from(config: &Config, fake: &Fake, started_at: DateTime<Utc>) -> Collected {
        Collected {
            started_at,
            accounts: vec![read_account(fake, config.clone(), None, started_at).await],
        }
    }

    async fn healthy_account(
        config: Config,
        added_at: Option<DateTime<Utc>>,
        started_at: DateTime<Utc>,
    ) -> AccountReading {
        read_account(&healthy(), config, added_at, started_at).await
    }

    async fn read_account(
        fake: &Fake,
        config: Config,
        added_at: Option<DateTime<Utc>>,
        started_at: DateTime<Utc>,
    ) -> AccountReading {
        let regions = regions();
        let (evaluations, finished_at) = collect::run_all(
            fake,
            &regions,
            &PasswordStandard::default(),
            &super::essential_eight::healthy_settings(),
            &super::identity_center::healthy_settings(),
            &super::identity_center::healthy_roster(),
            started_at,
            lease(),
        )
        .await;
        AccountReading {
            config,
            added_at,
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
                left_out: Arc::clone(&fake.left_out),
                inspector_feed: Arc::clone(&fake.inspector_feed),
            },
        }
    }

    /// What a run records of an account whose role it could not assume.
    fn refused_account(
        config: Config,
        added_at: Option<DateTime<Utc>>,
        started_at: DateTime<Utc>,
    ) -> AccountReading {
        let evaluations = collect::not_read(
            CallError::Denied,
            "STS AssumeRole",
            &super::essential_eight::healthy_settings(),
            &super::identity_center::healthy_settings(),
        );
        AccountReading {
            config,
            added_at,
            finished_at: started_at,
            reading: Reading {
                inventory: Vec::new(),
                regions: Vec::new(),
                health: run_health(
                    Some((Failure::AssumeRoleFailed, CallError::Denied)),
                    &evaluations,
                ),
                evaluations,
                failure: Some(Failure::AssumeRoleFailed),
                left_out: Arc::default(),
                inspector_feed: Arc::default(),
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
            collected(&config).await,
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
            collected(&config).await,
        )
        .await
        .unwrap();
        assert!(lease_until(&pool, &workspace).await.is_none());
        assert_eq!(count(&pool, "aws_runs", &workspace).await, 1);
        assert_eq!(
            count(&pool, "connector_check_records", &workspace).await,
            i64::try_from(crate::aws_connector::rules::ALL.len()).unwrap()
        );

        // An account added beside the first is read at once, not at the next due time, and one it
        // cannot read neither hides behind the first nor stops the first from being recorded.
        sqlx::query(
            "INSERT INTO aws_accounts
                 (workspace_id, account_id, name, role_arn, external_id, added_by_member_id)
             VALUES ($1, '444455556666', 'Production',
                     'arn:aws:iam::444455556666:role/OpenComplianceRead', 'synthetic-id', 'priya')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        let third = claim_due(&pool, &workspace).await.unwrap().unwrap();
        let mut connection = pool.acquire().await.unwrap();
        let mut configs = accounts::configs(&mut connection, &config).await.unwrap();
        let (production, added_at) = configs.pop().unwrap();
        assert_eq!(production.account_id(), "444455556666");
        let started_at = Utc::now();
        let both = Collected {
            started_at,
            accounts: vec![
                healthy_account(config.as_ref().clone(), None, started_at).await,
                refused_account(production, added_at, started_at),
            ],
        };
        record_claimed(&pool, &config, &third, Trigger::Scheduled, None, both)
            .await
            .unwrap();
        assert!(claim_due(&pool, &workspace).await.unwrap().is_none());
        let runs: Vec<(String, bool, Option<bool>)> = sqlx::query_as(
            "SELECT account_id, complete, collection_complete FROM aws_runs
             WHERE workspace_id = $1 ORDER BY id DESC LIMIT 2",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            runs.iter()
                .map(|(account, _, all)| (account.as_str(), *all))
                .collect::<Vec<_>>(),
            [("444455556666", Some(false)), (ACCOUNT, Some(false))]
        );
        assert_eq!(
            health::current(&mut connection, &workspace, Provider::Aws)
                .await
                .unwrap(),
            HealthState::Degraded
        );
        let production_results: Vec<(String, String)> = sqlx::query_as(
            "SELECT DISTINCT record.target_name, checks.status::text
             FROM connector_check_records record
             JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
             WHERE record.workspace_id = $1 AND record.target_id = '444455556666'",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            production_results,
            [(
                "Production (AWS account 444455556666)".to_owned(),
                "insufficient_evidence".to_owned()
            )]
        );

        // A result of the other accounts may have rested on a removed one, so they are read again
        // once, also while the schedule is off.
        save_schedule(&pool, &workspace, false).await;
        assert!(claim_due(&pool, &workspace).await.unwrap().is_none());
        assert!(
            accounts::stop_reading(&mut connection, &workspace, "priya", "444455556666")
                .await
                .unwrap()
        );
        let fourth = claim_due(&pool, &workspace).await.unwrap().unwrap();
        let rest = Collected {
            started_at: Utc::now(),
            ..collected(&config).await
        };
        record_claimed(&pool, &config, &fourth, Trigger::Scheduled, None, rest)
            .await
            .unwrap();
        assert!(claim_due(&pool, &workspace).await.unwrap().is_none());

        a_resource_left_out_proves_nothing_fixed(&pool, &config, &workspace).await;
        super::a_server_a_function_and_a_cluster_left_out().await;
        a_pass_proves_only_what_it_tested_again(&pool, &config, &workspace).await;
        inspector_feed::only_a_scanned_absence_closes(&pool, &config, &workspace).await;
    }

    /// A database fails, then a member leaves it out: the next run passes on the others, names it,
    /// and does not close the task on the failure, which a member may then close without proof.
    /// A pass that tests everything again is the proof.
    async fn a_resource_left_out_proves_nothing_fixed(
        pool: &PgPool,
        config: &Config,
        workspace: &str,
    ) {
        let region = regions()[0].clone();
        let mut fake = healthy();
        fake.db_instances.insert(
            (region.clone(), None),
            page(vec![db_instance(
                "trial-db",
                Some(false),
                stored(None, Some(false)),
            )]),
        );
        let failure = record_encryption(pool, config, &fake, 1).await;
        assert_eq!(failure.1, "failed");
        sqlx::query(
            "INSERT INTO workspace_members (workspace_id, member_id, role)
             VALUES ($1, 'priya', 'operator')",
        )
        .bind(workspace)
        .execute(pool)
        .await
        .unwrap();
        open_task(pool, workspace, &failure.0).await;
        sqlx::query(
            "WITH listed AS (
                 INSERT INTO assets (workspace_id, kind, provider, source, provider_id, name, state,
                                     details, first_seen_at, last_seen_at, changed_at)
                 VALUES ($1, 'system', 'aws', $2 || '/' || $3 || '/RDS',
                         'arn:aws:rds:' || $3 || ':' || $2 || ':db:trial-db', 'trial-db', 'active',
                         jsonb_build_object('service', 'RDS', 'region', $3), now(), now(), now())
                 RETURNING id
             )
             INSERT INTO asset_events (workspace_id, asset_id, at, event, after, member_id)
             SELECT $1, id, now(), 'left_out_of_tests',
                    jsonb_build_object('reason', 'A trial.'), 'priya' FROM listed",
        )
        .bind(workspace)
        .bind(ACCOUNT)
        .bind(&region)
        .execute(pool)
        .await
        .unwrap();
        sqlx::query(
            "WITH receipt AS (
                 INSERT INTO review_evidence_receipts
                     (workspace_id, check_id, evidence_revision_digest, evidence)
                 VALUES ($1, $2, 'sha256:' || repeat('b', 64), '{}')
                 RETURNING evidence_revision_digest
             ), proposal AS (
                 INSERT INTO check_exception_proposals
                     (workspace_id, check_id, evidence_revision_digest, owner_member_id, reason,
                      expires_at, proposed_by_member_id, request_id)
                 SELECT $1, $2, evidence_revision_digest, 'priya', 'Accepted for now.',
                        now() + interval '30 days', 'priya', 'propose' FROM receipt
                 RETURNING id
             )
             INSERT INTO check_exception_decisions
                 (workspace_id, check_id, exception_id, decision, reason, decided_by_member_id, request_id)
             SELECT $1, $2, id, 'approved', 'Accepted.', 'sam', 'approve' FROM proposal",
        )
        .bind(workspace)
        .bind(&failure.0)
        .execute(pool)
        .await
        .unwrap();
        let mut connection = pool.acquire().await.unwrap();
        let left_out = left_out::read(&mut connection, workspace).await.unwrap();
        assert_eq!(left_out.len(), 1);

        fake.left_out = Arc::new(LeftOut::new(left_out.clone()));
        let public = evaluated_in(&fake, rules::RDS_NOT_PUBLIC, &regions()[..1]).await;
        assert_eq!(public.outcome, Outcome::NotApplicable);
        assert!(details(&public).contains("RDS trial-db"));
        // Its backups are left out too, and a cluster takes the backups of its instances with it.
        let mut cluster = fake.left_out.of(rules::RDS_NOT_PUBLIC.id)[0].clone();
        cluster.service = "RDS cluster".to_owned();
        cluster.id = "trial-cluster".to_owned();
        let mut backups = healthy();
        let mut node = db_instance("trial-node", Some(false), kms());
        node.engine = Some("aurora-mysql".to_owned());
        node.cluster = Some(cluster.id.clone());
        let mut trial = db_resource(&cluster.id, "aurora-mysql", stored(None, Some(false)));
        trial.backup_days = Some(0);
        backups
            .db_instances
            .insert((region.clone(), None), page(vec![node]));
        backups
            .db_clusters
            .insert((region.clone(), None, None), page(vec![trial]));
        let mut failed = HashMap::new();
        for (left_out, outcome) in [
            (Vec::new(), Outcome::Failed),
            (vec![cluster], Outcome::NotApplicable),
        ] {
            backups.left_out = Arc::new(LeftOut::new(left_out));
            for rule in [rules::RDS_BACKUPS, rules::RDS_ENCRYPTED] {
                let judged = evaluated_in(&backups, rule, &regions()[..1]).await;
                assert_eq!(judged.outcome, outcome);
                match outcome {
                    Outcome::Failed => {
                        failed.insert(rule.id, super::names_failed(&judged));
                    }
                    _ => assert_eq!(
                        super::names_left_out(&backups, rule, &failed[rule.id]),
                        failed[rule.id]
                    ),
                }
            }
        }
        assert_eq!(failed[rules::RDS_ENCRYPTED.id].len(), 2);
        // With no other database the test has nothing to judge; with others it passes on them.
        let mut alone = healthy();
        alone.left_out = fake.left_out.clone();
        alone
            .db_instances
            .values_mut()
            .for_each(|listing| *listing = page(Vec::new()));
        alone
            .db_clusters
            .values_mut()
            .for_each(|listing| *listing = page(Vec::new()));
        alone.db_instances.insert(
            (region.clone(), None),
            page(vec![db_instance(
                "trial-db",
                Some(false),
                stored(None, Some(false)),
            )]),
        );
        for (minutes, listed, status) in [(2, &alone, "not_applicable"), (3, &fake, "passed")] {
            let run = record_encryption(pool, config, listed, minutes).await;
            assert_eq!(run.1, status);
            assert_eq!(
                proof_of(pool, workspace, &failure.0, &run.0).await,
                (None, true, 1)
            );
            let over: bool = sqlx::query_scalar("SELECT connector_check_over($1, $2)")
                .bind(workspace)
                .bind(&failure.0)
                .fetch_one(pool)
                .await
                .unwrap();
            assert!(over, "{status}");
            if status == "not_applicable" {
                // One that left out no more than the failed run ends a failure of the service only,
                // where that run judged no single resource and this one judged the service again.
                // One that left out more, but not what failed, doesn't end the failure either.
                for (known, alone, judged, over) in [
                    (false, false, true, false),
                    (true, false, true, false),
                    (true, true, false, false),
                    (true, true, true, true),
                ] {
                    let mut same = pool.begin().await.unwrap();
                    sqlx::query(
                        "INSERT INTO connector_check_left_out
                             (workspace_id, check_id, asset_id, event_id, alone)
                         SELECT $1, $2, asset_id, event_id, $4 FROM connector_check_left_out
                         WHERE (workspace_id, check_id) = ($1, $3) AND $5",
                    )
                    .bind(workspace)
                    .bind(&failure.0)
                    .bind(&run.0)
                    .bind(alone)
                    .bind(known)
                    .execute(&mut *same)
                    .await
                    .unwrap();
                    sqlx::query(
                        "UPDATE connector_check_left_out SET alone = $3, failed = '[]'
                         WHERE (workspace_id, check_id) = ($1, $2)",
                    )
                    .bind(workspace)
                    .bind(&run.0)
                    .bind(judged)
                    .execute(&mut *same)
                    .await
                    .unwrap();
                    let ended: (bool, bool) = sqlx::query_as(
                        "SELECT connector_check_over($1, $2),
                                connector_check_fixed_by($1, $2) IS NULL",
                    )
                    .bind(workspace)
                    .bind(&failure.0)
                    .fetch_one(&mut *same)
                    .await
                    .unwrap();
                    assert_eq!(ended, (over, true));
                }
            }
        }

        // Another database that fails while the first is left out is a new failure, which the
        // exception accepted for the first does not cover and which is told after a pass although
        // the task on the first is still open. That holds too while the first is left out but a run
        // does not meet it, and once it is deleted, unless its listing failed and no earlier one
        // lacked it. Once the first is tested again, its own failure was never over.
        let trial = || db_instance("trial-db", Some(false), stored(None, Some(false)));
        let orders = || db_instance("orders-db", Some(false), stored(None, Some(false)));
        let known = || Observed {
            provider_id: format!("arn:aws:rds:{region}:{ACCOUNT}:db:trial-db"),
            name: "trial-db".into(),
            details: serde_json::from_value(
                serde_json::json!({"service": "RDS", "region": region}),
            )
            .unwrap(),
        };
        for (minutes, listed, inventory, held, over, told) in [
            (
                4,
                vec![trial(), orders()],
                Some(vec![known()]),
                true,
                true,
                true,
            ),
            (6, vec![orders()], Some(Vec::new()), true, true, true),
            (7, vec![orders()], None, true, true, false),
            (8, vec![orders()], None, false, true, false),
            (9, vec![orders()], Some(Vec::new()), false, true, false),
            (
                10,
                vec![trial(), orders()],
                Some(vec![known()]),
                false,
                false,
                false,
            ),
            (11, vec![orders()], None, false, false, false),
        ] {
            if minutes == 6 {
                // A pass that does not meet the first proves nothing about it.
                fake.db_instances
                    .insert((region.clone(), None), page(Vec::new()));
                fake.left_out = Arc::new(LeftOut::new(left_out.clone()));
                let passed = record_encryption(pool, config, &fake, 5).await;
                assert_eq!(
                    proof_of(pool, workspace, &failure.0, &passed.0).await,
                    (None, true, 1)
                );
                assert_eq!(passed.1, "passed");
                // One that left out a part the others did not leave out proves nothing either.
                let more = "SELECT bool_or(connector_check_leaves_out_more($1, $2, check_id))
                            FROM connector_check_left_out WHERE workspace_id = $1 AND check_id <> $2
                              AND parts = '[]'";
                let mut changed = pool.begin().await.unwrap();
                for (parts, expected) in [("[]", false), (r#"["ebs-volume/x"]"#, true)] {
                    sqlx::query(
                        "UPDATE connector_check_left_out SET parts = $3::jsonb
                         WHERE (workspace_id, check_id) = ($1, $2)",
                    )
                    .bind(workspace)
                    .bind(&passed.0)
                    .bind(parts)
                    .execute(&mut *changed)
                    .await
                    .unwrap();
                    let left_out_more: bool = sqlx::query_scalar(more)
                        .bind(workspace)
                        .bind(&passed.0)
                        .fetch_one(&mut *changed)
                        .await
                        .unwrap();
                    assert_eq!(left_out_more, expected, "{parts}");
                }
            }
            fake.db_instances
                .insert((region.clone(), None), page(listed));
            fake.left_out = if held {
                Arc::new(LeftOut::new(left_out.clone()))
            } else {
                Arc::default()
            };
            let listing = Listing {
                region: region.clone(),
                service: "RDS",
                rows: inventory,
            };
            let failed = record_encryption_with(pool, config, &fake, minutes, Some(listing)).await;
            assert_eq!(failed.1, "failed");
            let found: (bool, bool, bool) = sqlx::query_as(
                "SELECT connector_check_fixed_before($1, $2, $3) AND connector_check_over($1, $2),
                        EXISTS (SELECT 1 FROM check_exception_coverage
                                WHERE (workspace_id, covered_check_id) = ($1, $3)),
                        EXISTS (SELECT 1 FROM notification_events
                                WHERE (workspace_id, dedupe_key) = ($1, $4))",
            )
            .bind(workspace)
            .bind(&failure.0)
            .bind(&failed.0)
            .bind(crate::connector_contract::store::check_failed_dedupe_key(
                &failed.0,
            ))
            .fetch_one(pool)
            .await
            .unwrap();
            assert_eq!(found, (over, !over, told), "{minutes}");
            // The task on the first can be closed without proof as long as its failure is over.
            let (_, closable, _) = proof_of(pool, workspace, &failure.0, &failed.0).await;
            assert_eq!(closable, over);
        }

        let proof = record_encryption(pool, config, &healthy(), 11).await;
        assert_eq!(
            proof_of(pool, workspace, &failure.0, &proof.0).await,
            (Some(proof.0), false, 0)
        );
    }

    /// The proof of a failure, whether its task may be closed without one, and how many resources
    /// the check `latest` left out.
    async fn proof_of(
        pool: &PgPool,
        workspace: &str,
        failure: &str,
        latest: &str,
    ) -> (Option<String>, bool, i64) {
        sqlx::query_as(
            "SELECT connector_check_fixed_by($1, $2),
                    EXISTS (SELECT 1 FROM removed_connector_check_records
                            WHERE (workspace_id, check_id) = ($1, $2)),
                    (SELECT count(*) FROM connector_check_left_out
                     WHERE (workspace_id, check_id) = ($1, $3) AND NOT gone)",
        )
        .bind(workspace)
        .bind(failure)
        .bind(latest)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// Records a run of `fake` that began `minutes` from now, and returns the check of the test on
    /// encryption at rest with its result.
    async fn record_encryption(
        pool: &PgPool,
        config: &Config,
        fake: &Fake,
        minutes: i64,
    ) -> (String, String) {
        record_encryption_with(pool, config, fake, minutes, None).await
    }

    /// Like [`record_encryption`], for a run that also listed resources for the inventory.
    async fn record_encryption_with(
        pool: &PgPool,
        config: &Config,
        fake: &Fake,
        minutes: i64,
        inventory: Option<Listing>,
    ) -> (String, String) {
        let started_at = Utc::now() + chrono::Duration::minutes(minutes);
        let mut read = collected_from(config, fake, started_at).await;
        read.accounts[0].reading.inventory.extend(inventory);
        let mut connection = pool.acquire().await.unwrap();
        store_run(
            &mut connection,
            config,
            Trigger::Manual,
            Some("priya"),
            read,
        )
        .await
        .unwrap();
        latest_check(pool, &config.workspace, rules::RDS_ENCRYPTED).await
    }

    /// The latest check of the test `rule` with its result.
    async fn latest_check(pool: &PgPool, workspace: &str, rule: RuleIdentity) -> (String, String) {
        sqlx::query_as(
            "SELECT checks.id, checks.status::text FROM connector_check_records record
             JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
             WHERE record.workspace_id = $1 AND record.rule_id = $2 AND record.target_id = $3
             ORDER BY checks.checked_at DESC LIMIT 1",
        )
        .bind(workspace)
        .bind(rule.id)
        .bind(ACCOUNT)
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// Opens a task on the failed check `failure`.
    async fn open_task(pool: &PgPool, workspace: &str, failure: &str) {
        sqlx::query(
            "INSERT INTO remediation_tasks
                (workspace_id, source_kind, source_id, failure_check_id, first_failure_check_id,
                 owner_member_id, opened_by, assigned_by, severity, default_due_on, due_on)
             VALUES ($1, 'connector_check', connector_check_subject($1, $2), $2, $2,
                     'priya', 'priya', 'priya', 'medium', current_date, current_date)",
        )
        .bind(workspace)
        .bind(failure)
        .execute(pool)
        .await
        .unwrap();
    }

    /// A pass closes the task on a failure only when its run tested again what had failed: not while
    /// the server is stopped, nor while a service is judged in another Region alone. A member may
    /// close it by decision until a run tests it again, or no longer finds the server.
    async fn a_pass_proves_only_what_it_tested_again(
        pool: &PgPool,
        config: &Config,
        workspace: &str,
    ) {
        let rule = rules::GUARDDUTY_RUNTIME_AND_SERVER_COVERAGE;
        let servers = |region: &str, running: [bool; 2]| {
            let ids = [LINUX_INSTANCE_ID, WIN_INSTANCE_ID];
            let listed = ids.into_iter().zip(running);
            let listed = listed.map(|(id, running)| ec2_instance(id, running, false, false));
            ((region.to_owned(), None), page(listed.collect()))
        };
        let mut monitoring_off = healthy();
        let detector = (EU.to_owned(), format!("detector-{EU}"));
        let off = monitoring_off
            .guardduty_detector
            .get_mut(&detector)
            .unwrap();
        off.as_mut().unwrap().features.pop();
        let mut idle_region = monitoring_off.clone();
        idle_region.ec2_instances.extend([servers(EU, [false; 2])]);

        let mut unhealthy = healthy();
        let sick = gd_ec2_coverage(LINUX_INSTANCE_ID, "UNHEALTHY", None, None, None);
        let well = gd_ec2_coverage(WIN_INSTANCE_ID, "HEALTHY", None, None, None);
        unhealthy.guardduty_coverage.insert(
            (US.to_owned(), format!("detector-{US}"), None),
            page(vec![sick, well.clone()]),
        );
        let mut stopped = unhealthy.clone();
        stopped.ec2_instances.extend([servers(US, [false, true])]);
        let mut deleted = unhealthy.clone();
        let remaining = page(vec![ec2_instance(WIN_INSTANCE_ID, true, false, false)]);
        deleted
            .ec2_instances
            .insert((US.to_owned(), None), remaining);
        deleted.guardduty_coverage.insert(
            (US.to_owned(), format!("detector-{US}"), None),
            page(vec![well]),
        );

        /// After the runs of the test on what a member left out.
        const FIRST_RUN_MINUTES: i64 = 20;
        let both = regions();
        let us_only = vec![US.to_owned()];
        let mut failure = String::new();
        for (minutes, (run, fake, read_regions, status, proves)) in (FIRST_RUN_MINUTES..).zip([
            ("monitoring off", &monitoring_off, &both, "failed", false),
            ("no server runs there", &idle_region, &both, "passed", false),
            ("Region not read", &healthy(), &us_only, "passed", false),
            ("monitoring on", &healthy(), &both, "passed", true),
            ("server unhealthy", &unhealthy, &both, "failed", false),
            ("server stopped", &stopped, &both, "passed", false),
            ("server deleted", &deleted, &both, "passed", true),
        ]) {
            let started_at = Utc::now() + chrono::Duration::minutes(minutes);
            let mut read = collected_from(config, fake, started_at).await;
            read.accounts[0].reading.regions.clone_from(read_regions);
            let mut connection = pool.acquire().await.unwrap();
            store_run(
                &mut connection,
                config,
                Trigger::Manual,
                Some("priya"),
                read,
            )
            .await
            .unwrap();
            let check = latest_check(pool, workspace, rule).await;
            assert_eq!(check.1, status, "{run}");
            if status == "failed" {
                failure = check.0;
                open_task(pool, workspace, &failure).await;
                continue;
            }
            let (proof, closable, _) = proof_of(pool, workspace, &failure, &check.0).await;
            assert_eq!(proof, proves.then_some(check.0), "{run}");
            assert_eq!(closable, !proves, "{run}");
        }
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
                    owner_account_id: None,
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
