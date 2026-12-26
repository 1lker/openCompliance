//! The live [`Source`]: the official AWS SDK for Rust on rustls, reading with the role the
//! run assumed. Only read calls are made.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Arc, Mutex, PoisonError},
};

use aws_config::{BehaviorVersion, Region, SdkConfig, timeout::TimeoutConfig};
use aws_sdk_ec2::operation::{
    describe_images::{DescribeImagesOutput, builders::DescribeImagesFluentBuilder},
    describe_network_interfaces::builders::DescribeNetworkInterfacesFluentBuilder,
    describe_security_group_rules::builders::DescribeSecurityGroupRulesFluentBuilder,
    describe_snapshots::{DescribeSnapshotsOutput, builders::DescribeSnapshotsFluentBuilder},
    describe_volumes::{DescribeVolumesOutput, builders::DescribeVolumesFluentBuilder},
    get_managed_prefix_list_entries::builders::GetManagedPrefixListEntriesFluentBuilder,
};
use aws_sdk_rds::operation::{
    describe_db_cluster_snapshot_attributes::{
        DescribeDbClusterSnapshotAttributesOutput,
        builders::DescribeDBClusterSnapshotAttributesFluentBuilder,
    },
    describe_db_cluster_snapshots::builders::DescribeDBClusterSnapshotsFluentBuilder,
    describe_db_clusters::builders::DescribeDBClustersFluentBuilder,
    describe_db_instances::builders::DescribeDBInstancesFluentBuilder,
    describe_db_snapshot_attributes::{
        DescribeDbSnapshotAttributesOutput, builders::DescribeDBSnapshotAttributesFluentBuilder,
    },
    describe_db_snapshots::builders::DescribeDBSnapshotsFluentBuilder,
};
use aws_sdk_sts::{
    config::Credentials, error::ProvideErrorMetadata, operation::assume_role::AssumeRoleError,
};
use aws_smithy_http_client::{
    Builder,
    tls::{Provider as TlsProvider, rustls_provider::CryptoMode},
};
use chrono::{DateTime, Utc};

use super::{
    Config,
    essential_eight_constants::GUARDDUTY_LIST_MAX_RESULTS,
    inspector_feed::InspectorFeed,
    left_out::LeftOut,
    source::{
        AccessKey, AccountOrganization, AccountSummary, AgentBrowserDetails, AgentBrowserSummary,
        AgentCodeInterpreterDetails, AgentCodeInterpreterSummary, AgentGatewayDetails,
        AgentGatewaySummary, AgentRuntimeDetails, AgentRuntimeSummary, Analyzer, AnalyzerKind,
        AnalyzerStatus, AtRest, Authorization, BackupJob, BackupPlan, BackupSelection,
        BackupVaultDetails, BlockPublicAccess, CallError, Certificate, CertificateRoots,
        ClassicLoadBalancer, CloudWatchCompositeAlarm, CloudWatchMetricAlarm, CodeBuildBatch,
        ConfigRecorder, ConfigState, ConsolePasswords, CredentialReport, CredentialRow, DaxCluster,
        DbInstance, DbResource, Distribution, DmsReplicationInstance, Domain, DomainDetails,
        Ec2Instance, ElbTarget, ElbV2LoadBalancer, ElbV2TargetGroup, EmrBlockPublicAccess,
        EmrClusterDetails, EmrClusterSummary, EmrInstance, EmrInstanceCollection, FileSystem,
        FlowLog, FunctionUrl, GuardDutyCoverageResource, GuardDutyDetector, GuardDutyFinding,
        IdentityCenterAssignment, IdentityCenterCustomerManagedPolicyRef, IdentityCenterGroup,
        IdentityCenterGroupMembership, IdentityCenterInstance, IdentityCenterInstanceDetails,
        IdentityCenterManagedPolicy, IdentityCenterPermissionSet, IdentityCenterUser, InlinePolicy,
        InspectorAccountStatus, InspectorConfiguration, InspectorCoveredResource, InspectorFinding,
        KmsKey, LaunchConfiguration, LogEventsPage, LogGroup, LogMetricFilter,
        LogSubscriptionFilter, ManagedInstance, ManagedPolicy, ManagementEvents, MskCluster,
        NetworkInterface, Page, PasswordPolicy, PolicyRead, PolicyResource, Principal,
        ProtectedResource, PublicAccessBlock, RecorderLastStatus, RecoveryPoint, RedshiftCluster,
        RegionalService, ReplicationGroup, RestoreJob, S3Bucket, S3BucketAclRead,
        S3BucketPolicyRead, S3BucketPolicyStatusRead, S3BucketPublicAccessBlockRead,
        S3BucketVersioningRead, S3ObjectLockRead, SageMakerNotebookDetails,
        SecurityAlternateContact, SecurityGroupRule, SecurityHubControlStatus,
        SecurityHubRuntimeFinding, SecurityHubThreatFinding, Snapshots, Source, SsmAssociation,
        SsmComplianceItem, StandardStatus, Trail, TrailStatus, UserCredentials, Volume, Vpc,
        Workgroup,
    },
};
use open_compliance_core::http_defaults::REQUEST_TIMEOUT;

mod account;
mod cloudwatch_server_logs;
mod critical;
mod elb;
mod essential_eight;
mod identity_center;
pub(super) mod inventory;
mod log_protection;
pub(super) mod organizations;
pub(super) mod posture;
mod resources;
mod sigv4;
mod storage;
mod threat_detection;
mod xml;

#[cfg(test)]
pub(crate) use threat_detection::{parse_guardduty_finding, parse_security_hub_threat_finding};

const DENIED: &[&str] = &[
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "UnauthorizedAccess",
    "AuthFailure",
    "OptInRequired",
    "InvalidClientTokenId",
    "UnrecognizedClientException",
    "AuthorizationError",
    // SQS and SNS answer a request that was not signed as they require (HTTPS, Signature
    // Version 4) with InvalidSecurity, and refuse a caller with NotAuthorized. An expired
    // session (ExpiredToken, ExpiredTokenException) is not here: it is a credential problem,
    // not a missing permission, so it reads as a source that did not answer.
    // https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_GetQueueAttributes.html
    // https://docs.aws.amazon.com/sns/latest/api/API_GetTopicAttributes.html
    // https://docs.aws.amazon.com/sns/latest/api/CommonErrors.html
    "InvalidSecurity",
    "NotAuthorized",
    // Amazon MSK (kafka:ListClustersV2) refuses unauthorized callers with ForbiddenException or
    // UnauthorizedException.
    // https://docs.aws.amazon.com/msk/1.0/apireference/api-v2-clusters.html
    "ForbiddenException",
    "UnauthorizedException",
];
const THROTTLED: &[&str] = &[
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "RequestLimitExceeded",
    "SlowDown",
    // SQS answers a throttled request with RequestThrottled (RequestThrottledException in some
    // SDK models), SNS with Throttled or ThrottledException, and KMS, ECR and Lambda answer a
    // request over a limit with LimitExceededException.
    // https://docs.aws.amazon.com/AWSSimpleQueueService/latest/APIReference/API_GetQueueAttributes.html
    // https://docs.aws.amazon.com/sns/latest/api/API_Publish.html
    "RequestThrottled",
    "RequestThrottledException",
    "Throttled",
    "ThrottledException",
    "LimitExceededException",
];

/// The largest page DescribeSecurityGroupRules documents for MaxResults ("between 5 and
/// 1000"). Without MaxResults EC2 returns every rule at once.
/// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSecurityGroupRules.html
const SECURITY_GROUP_RULES_PAGE: i32 = 1000;
/// The largest page GetManagedPrefixListEntries documents for MaxResults ("Minimum value of 1.
/// Maximum value of 100").
/// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetManagedPrefixListEntries.html
const PREFIX_LIST_ENTRIES_PAGE: i32 = 100;
/// The prefix list the permission probe asks for, in the form EC2 documents. No list is expected
/// to carry it.
const PROBE_PREFIX_LIST: &str = "pl-00000000000000000";
/// The largest page DescribeNetworkInterfaces documents for MaxResults ("Minimum value of 5.
/// Maximum value of 1000").
/// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNetworkInterfaces.html
const NETWORK_INTERFACES_PAGE: i32 = 1000;
/// The page size DescribeVolumes, DescribeSnapshots and DescribeImages ask for. None of the
/// three API Reference pages gives a range for MaxResults; the EC2 Developer Guide lists not
/// setting MaxResults as a common pagination issue and shows 1000 as the fix.
/// https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-pagination.html
/// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeVolumes.html
/// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSnapshots.html
/// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeImages.html
const EC2_PAGE: i32 = 1000;
/// The largest page the RDS Describe listings document for MaxRecords ("Minimum 20, maximum
/// 100"), the same on DescribeDBInstances, DescribeDBClusters, DescribeDBSnapshots and
/// DescribeDBClusterSnapshots.
/// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBInstances.html
/// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBClusterSnapshots.html
const RDS_PAGE: i32 = 100;
/// The name a probe gives the one resource it asks for. No resource of the account is expected
/// to carry it, so a probe that is allowed reads nothing: the service answers that it does not
/// exist.
const PROBE_NAME: &str = "open-compliance-permission-probe";
/// IAM Identity Center creates permission set roles under this path, including regional subpaths.
const IDENTITY_CENTER_ROLE_PATH: &str = "/aws-reserved/sso.amazonaws.com/";
/// The RDS filter that narrows a listing to one engine.
const ENGINE_FILTER: &str = "engine";
/// What EC2 answers a DryRun request with when the caller holds the permission; without it
/// EC2 answers UnauthorizedOperation.
/// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/Query-Requests.html
/// https://docs.aws.amazon.com/AWSEC2/latest/APIReference/errors-overview.html
const DRY_RUN_GRANTED: &str = "DryRunOperation";

fn classify(error: &impl ProvideErrorMetadata) -> CallError {
    match error.code() {
        Some(code) if DENIED.contains(&code) => CallError::Denied,
        Some(code) if THROTTLED.contains(&code) => CallError::Throttled,
        _ => CallError::Unavailable,
    }
}

fn code(error: &impl ProvideErrorMetadata) -> Option<&str> {
    error.code()
}

/// Every AWS call, Verify connection's included, ends within the per-request timeout the other
/// connectors' clients use, retries included.
fn timeouts() -> TimeoutConfig {
    TimeoutConfig::builder()
        .operation_timeout(REQUEST_TIMEOUT)
        .build()
}

/// A Region every account of the role's partition has enabled, where STS can always issue it a
/// session. STS answers RegionDisabledException where the role's account has not enabled a Region.
/// https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
/// https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_enable-regions.html
fn always_enabled_region(role_arn: &str) -> &'static str {
    match role_arn.split(':').nth(1) {
        Some("aws-us-gov") => "us-gov-west-1",
        Some("aws-cn") => "cn-north-1",
        _ => "us-east-1",
    }
}

/// Why a run could not start reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// No Region came from the settings, the profile or the environment.
    NoRegion,
    AssumeRole(CallError),
    Identity(CallError),
    /// The credentials belong to another account than the one configured.
    AccountMismatch,
}

/// Per-Region cache of resolved IAM Identity Center probe targets on one [`Session`], avoiding
/// redundant `sso:ListInstances` lookups across the 10 parameterized Identity Center probes.
#[derive(Default)]
struct ProbeTargetCache(Mutex<HashMap<String, identity_center::ProbeTarget>>);

impl ProbeTargetCache {
    fn get(&self, region: &str) -> Option<identity_center::ProbeTarget> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(region)
            .cloned()
    }

    fn insert(&self, region: &str, target: identity_center::ProbeTarget) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(region.to_owned(), target);
    }
}

/// What DescribeKey said about each key on one [`Session`], by Region and key ID: the test of key
/// policies and the test of key rotation both need it, and a run asks once. Only an answer is
/// kept, never an error.
#[derive(Default)]
struct DescribedKeys(Mutex<HashMap<(String, String), KmsKey>>);

impl DescribedKeys {
    fn get(&self, region: &str, key: &str) -> Option<KmsKey> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(region.to_owned(), key.to_owned()))
            .cloned()
    }

    fn insert(&self, region: &str, key: &str, described: KmsKey) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((region.to_owned(), key.to_owned()), described);
    }
}

/// Credentials of one run, checked against the configured account.
pub struct Session {
    config: SdkConfig,
    account: String,
    home_region: String,
    http: reqwest::Client,
    identity_center_probe_targets: ProbeTargetCache,
    agentcore_unavailable_regions: Mutex<HashSet<String>>,
    described_keys: DescribedKeys,
    left_out: Arc<LeftOut>,
    inspector_feed: Arc<InspectorFeed>,
}

impl Session {
    /// Loads the source credentials, assumes the configured role (again for every run) and
    /// confirms the account before anything is read.
    pub async fn open(config: &Config) -> Result<Self, SessionError> {
        if let Some(key) = &config.access_key {
            let active = open_compliance_connectors::saved_settings::credential_pair(
                crate::connector_contract::Provider::Aws,
                "OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE",
                "OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID",
                &key.file,
                &key.id,
                |id, value| {
                    Some(super::AccessKey {
                        id: id.to_owned(),
                        secret: super::parse_secret(value)?,
                        file: key.file.clone(),
                    })
                },
            )
            .await
            .ok_or(SessionError::Identity(CallError::Denied))?;
            let mut current = config.clone();
            current.access_key = Some(active);
            return Self::open_configured(&current).await;
        }
        Self::open_configured(config).await
    }

    pub(super) async fn open_configured(config: &Config) -> Result<Self, SessionError> {
        let mut loader = aws_config::defaults(BehaviorVersion::latest())
            .http_client(
                Builder::new()
                    .tls_provider(TlsProvider::Rustls(CryptoMode::AwsLc))
                    .build_https(),
            )
            .timeout_config(timeouts());
        if let Some(profile) = &config.profile {
            loader = loader.profile_name(profile);
        }
        if let Some(key) = &config.access_key {
            // A key saved for the server replaces the default chain, so the host's own identity
            // never stands in for it.
            loader = loader.credentials_provider(Credentials::new(
                &key.id,
                &key.secret,
                None,
                None,
                "open-compliance-access-key",
            ));
        }
        let mut base = loader.load().await;
        if base.region().is_none() {
            let region = config
                .regions
                .as_ref()
                .and_then(|regions| regions.first())
                .or(config.sign_in_region.as_ref())
                .ok_or(SessionError::NoRegion)?;
            base = base
                .to_builder()
                .region(Region::new(region.clone()))
                .build();
        }
        let config_for_reads = match &config.role {
            None => base,
            Some(role) => {
                let assume = |base: &SdkConfig| {
                    aws_sdk_sts::Client::new(base)
                        .assume_role()
                        .role_arn(&role.arn)
                        .external_id(&role.external_id)
                        .role_session_name(config.session_name())
                        .send()
                };
                let mut assumed = assume(&base).await;
                // The role's account may not have enabled the Region this server signs in to.
                if assumed.as_ref().is_err_and(|error| {
                    error
                        .as_service_error()
                        .is_some_and(AssumeRoleError::is_region_disabled_exception)
                }) {
                    base = base
                        .to_builder()
                        .region(Region::new(always_enabled_region(&role.arn)))
                        .build();
                    assumed = assume(&base).await;
                }
                let assumed =
                    assumed.map_err(|error| SessionError::AssumeRole(classify(&error)))?;
                let credentials = assumed
                    .credentials()
                    .ok_or(SessionError::AssumeRole(CallError::Unavailable))?;
                let expiry = std::time::SystemTime::try_from(*credentials.expiration()).ok();
                let credentials = Credentials::new(
                    credentials.access_key_id(),
                    credentials.secret_access_key(),
                    Some(credentials.session_token().to_owned()),
                    expiry,
                    "open-compliance-assumed-role",
                );
                base.to_builder()
                    .credentials_provider(aws_sdk_sts::config::SharedCredentialsProvider::new(
                        credentials,
                    ))
                    .build()
            }
        };
        let identity = aws_sdk_sts::Client::new(&config_for_reads)
            .get_caller_identity()
            .send()
            .await
            .map_err(|error| SessionError::Identity(classify(&error)))?;
        if identity.account() != Some(config.account_id.as_str()) {
            return Err(SessionError::AccountMismatch);
        }
        let home_region = config_for_reads
            .region()
            .map(|r| r.as_ref().to_owned())
            .ok_or(SessionError::NoRegion)?;
        let http = sigv4::http_client().map_err(SessionError::Identity)?;
        Ok(Self {
            config: config_for_reads,
            account: config.account_id.clone(),
            home_region,
            http,
            identity_center_probe_targets: ProbeTargetCache::default(),
            agentcore_unavailable_regions: Mutex::new(HashSet::new()),
            described_keys: DescribedKeys::default(),
            left_out: Arc::default(),
            inspector_feed: Arc::default(),
        })
    }

    /// The session of a run that leaves these resources out of its tests.
    pub(crate) fn leaving_out(self, left_out: Arc<LeftOut>) -> Self {
        Self { left_out, ..self }
    }

    /// The session of a run that keeps Inspector's findings for the vulnerability register.
    pub(crate) fn feeding(self, inspector_feed: Arc<InspectorFeed>) -> Self {
        Self {
            inspector_feed,
            ..self
        }
    }

    pub(super) fn http(&self) -> &reqwest::Client {
        &self.http
    }

    pub(super) fn home_region(&self) -> &str {
        &self.home_region
    }

    fn identity_center_probe_cache(&self) -> &ProbeTargetCache {
        &self.identity_center_probe_targets
    }

    pub(super) fn is_agentcore_unavailable_in(&self, region: &str) -> bool {
        self.agentcore_unavailable_regions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(region)
    }

    pub(super) fn mark_agentcore_unavailable_in(&self, region: &str) {
        self.agentcore_unavailable_regions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(region.to_owned());
    }

    /// Probes one `bedrock-agentcore:*` action in `region`, distinguishing Regions where Bedrock
    /// AgentCore is not deployed (`NotAvailableInRegion`) from real auth/availability failures.
    pub(crate) async fn probe_bedrock_agentcore(
        &self,
        action: &str,
        region: &str,
    ) -> Result<RegionalService<()>, CallError> {
        let Some(probe) = critical::CriticalProbe::of(action) else {
            return Err(CallError::Unavailable);
        };
        critical::probe_bedrock_agentcore(self, probe, region).await
    }

    /// Discovers IAM Identity Center instances across all Regions (`RegionScope: "ALL_REGIONS"`).
    pub(crate) async fn probe_sso_list_instances(
        &self,
        region: &str,
    ) -> Result<Vec<IdentityCenterInstance>, CallError> {
        identity_center::sso_instances_all_regions(self, region).await
    }

    /// Probes `sso:DescribeInstance` against a live IAM Identity Center instance in `region`.
    pub(crate) async fn probe_sso_describe_instance(
        &self,
        region: &str,
        instance_arn: &str,
    ) -> Result<IdentityCenterInstanceDetails, CallError> {
        identity_center::sso_describe_instance(self, region, instance_arn).await
    }

    /// Probes one parameterized IAM Identity Center or Identity Store action against a live
    /// instance/store in its authoritative Region (`PrimaryRegion`).
    pub(crate) async fn probe_identity_center_action(
        &self,
        action: &str,
        region: &str,
        instance_arn: &str,
        identity_store_id: &str,
    ) -> Option<CallError> {
        let Some(probe) = identity_center::IdentityCenterProbe::of(action) else {
            return Some(CallError::Unavailable);
        };
        let target =
            identity_center::probe_target_for_region(region, instance_arn, identity_store_id);
        identity_center::probe_for_target(self, probe, &target)
            .await
            .err()
    }

    async fn signing_credentials(&self) -> Result<sigv4::SigningCredentials, CallError> {
        use aws_sdk_sts::config::ProvideCredentials;
        let provider = self
            .config
            .credentials_provider()
            .ok_or(CallError::Unavailable)?;
        let creds = provider
            .provide_credentials()
            .await
            .map_err(|_| CallError::Unavailable)?;
        Ok(sigv4::SigningCredentials {
            access_key_id: creds.access_key_id().to_owned(),
            secret_access_key: creds.secret_access_key().to_owned(),
            session_token: creds.session_token().map(str::to_owned),
        })
    }

    fn regional(&self, region: &str) -> SdkConfig {
        self.config
            .to_builder()
            .region(Region::new(region.to_owned()))
            .build()
    }

    /// Regions enabled for the account.
    pub(crate) async fn enabled_regions(&self) -> Result<Vec<String>, CallError> {
        let output = aws_sdk_ec2::Client::new(&self.config)
            .describe_regions()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let mut regions: Vec<String> = output
            .regions()
            .iter()
            .map(|region| named(region.region_name()))
            .collect::<Result<_, _>>()?;
        if regions.is_empty()
            || regions
                .iter()
                .any(|region| !sigv4::is_valid_aws_region(region))
        {
            return Err(CallError::Unavailable);
        }
        regions.sort();
        Ok(regions)
    }

    /// Probes one permission with a harmless read. `None` means granted.
    pub(crate) async fn probe(&self, action: &str, region: &str) -> Option<CallError> {
        let Some(probe) = Probe::of(action) else {
            return Some(CallError::Unavailable);
        };
        let config = self.regional(region);
        let result: Result<(), CallError> = match probe {
            Probe::AccountPublicAccessBlock => self.public_access_block().await.map(drop),
            Probe::DescribeOrganization => self.organization_status().await.map(drop),
            Probe::ListRoles => self.has_identity_center_roles().await.map(drop),
            Probe::Regions => self.enabled_regions().await.map(drop),
            Probe::EbsEncryptionByDefault => self.ebs_encryption_by_default(region).await.map(drop),
            Probe::Trails => self.trails(region).await.map(drop),
            Probe::TrailStatus => aws_sdk_cloudtrail::Client::new(&config)
                .get_trail_status()
                .name(PROBE_NAME)
                .send()
                .await
                .map(drop)
                .or_else(|error| allowed_unless_denied(&error)),
            Probe::EventSelectors => aws_sdk_cloudtrail::Client::new(&config)
                .get_event_selectors()
                .trail_name(PROBE_NAME)
                .send()
                .await
                .map(drop)
                .or_else(|error| allowed_unless_denied(&error)),
            Probe::GenerateCredentialReport => aws_sdk_iam::Client::new(&self.config)
                .generate_credential_report()
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error)),
            Probe::CredentialReport => aws_sdk_iam::Client::new(&self.config)
                .get_credential_report()
                .send()
                .await
                .map(drop)
                .or_else(|error| allowed_unless_denied(&error)),
            Probe::AccountSummary => self.account_summary().await.map(drop),
            Probe::PasswordPolicy => self.password_policy().await.map(drop),
            Probe::AuthorizationDetails => aws_sdk_iam::Client::new(&self.config)
                .get_account_authorization_details()
                .max_items(1)
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error)),
            Probe::Detectors => self.guardduty_detectors(region, None).await.map(drop),
            Probe::Detector => aws_sdk_guardduty::Client::new(&config)
                .get_detector()
                .detector_id("00000000000000000000000000000000")
                .send()
                .await
                .map(drop)
                .or_else(|error| allowed_unless_denied(&error)),
            Probe::Analyzers => self.analyzers(region, None).await.map(drop),
            Probe::ConfigRecorders => aws_sdk_config::Client::new(&config)
                .describe_configuration_recorders()
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error)),
            Probe::ConfigRecorderStatus => aws_sdk_config::Client::new(&config)
                .describe_configuration_recorder_status()
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error)),
            Probe::DeliveryChannels => aws_sdk_config::Client::new(&config)
                .describe_delivery_channels()
                .send()
                .await
                .map(drop)
                .map_err(|error| classify(&error)),
            Probe::Hub => self.security_hub(region).await.map(drop),
            Probe::EnabledStandards => aws_sdk_securityhub::Client::new(&config)
                .get_enabled_standards()
                .send()
                .await
                .map(drop)
                .or_else(|error| allowed_unless_denied(&error)),
            Probe::SecurityGroupRules => granted_by_dry_run(
                security_group_rules_dry_run(&aws_sdk_ec2::Client::new(&config))
                    .send()
                    .await,
            ),
            // EC2 needs the ID of a list here, so an answer that it does not exist also shows the
            // permission.
            Probe::PrefixListEntries => aws_sdk_ec2::Client::new(&config)
                .get_managed_prefix_list_entries()
                .prefix_list_id(PROBE_PREFIX_LIST)
                .dry_run(true)
                .send()
                .await
                .map(drop)
                .or_else(|error| allowed_unless_denied(&error)),
            Probe::PrefixLists => granted_by_dry_run(
                aws_sdk_ec2::Client::new(&config)
                    .describe_managed_prefix_lists()
                    .dry_run(true)
                    .send()
                    .await,
            ),
            Probe::NetworkInterfaces => granted_by_dry_run(
                network_interfaces_dry_run(&aws_sdk_ec2::Client::new(&config))
                    .send()
                    .await,
            ),
            Probe::Volumes => granted_by_dry_run(
                volumes_dry_run(&aws_sdk_ec2::Client::new(&config))
                    .send()
                    .await,
            ),
            Probe::Snapshots => granted_by_dry_run(
                snapshots_dry_run(&aws_sdk_ec2::Client::new(&config))
                    .send()
                    .await,
            ),
            Probe::SnapshotBlockPublicAccess => {
                self.snapshot_block_public_access(region).await.map(drop)
            }
            Probe::Images => granted_by_dry_run(
                images_dry_run(&aws_sdk_ec2::Client::new(&config))
                    .send()
                    .await,
            ),
            Probe::ImageBlockPublicAccess => self.image_block_public_access(region).await.map(drop),
            Probe::DbInstances => granted_by_not_found(
                db_instances_probe(&aws_sdk_rds::Client::new(&config))
                    .send()
                    .await,
                probe,
            ),
            Probe::DbClusters => granted_by_not_found(
                db_clusters_probe(&aws_sdk_rds::Client::new(&config))
                    .send()
                    .await,
                probe,
            ),
            Probe::DbSnapshots => granted_by_not_found(
                db_snapshots_probe(&aws_sdk_rds::Client::new(&config))
                    .send()
                    .await,
                probe,
            ),
            Probe::DbSnapshotAttributes => granted_by_not_found(
                db_snapshot_attributes_probe(&aws_sdk_rds::Client::new(&config))
                    .send()
                    .await,
                probe,
            ),
            Probe::DbClusterSnapshots => granted_by_not_found(
                db_cluster_snapshots_probe(&aws_sdk_rds::Client::new(&config))
                    .send()
                    .await,
                probe,
            ),
            Probe::DbClusterSnapshotAttributes => granted_by_not_found(
                db_cluster_snapshot_attributes_probe(&aws_sdk_rds::Client::new(&config))
                    .send()
                    .await,
                probe,
            ),
            Probe::Resource(probe) => resources::probe(self, probe, region).await,
            Probe::Storage(probe) => storage::probe(self, probe, region).await,
            Probe::EssentialEight(probe) => essential_eight::probe(self, probe, region).await,
            Probe::AccountAlternateContact => account::probe_security_alternate_contact(self).await,
            Probe::S3BucketVersioning => {
                log_protection::probe_s3_bucket_versioning(self, region).await
            }
            Probe::S3BucketPublicAccessBlock => {
                log_protection::probe_s3_bucket_public_access_block(self, region).await
            }
            Probe::S3BucketPolicyStatus => {
                log_protection::probe_s3_bucket_policy_status(self, region).await
            }
            Probe::S3BucketPolicy => log_protection::probe_s3_bucket_policy(self, region).await,
            Probe::S3BucketAcl => log_protection::probe_s3_bucket_acl(self, region).await,
            Probe::LogMetricFilters => {
                cloudwatch_server_logs::probe_log_metric_filters(self, region).await
            }
            Probe::LogSubscriptionFilters => {
                cloudwatch_server_logs::probe_log_subscription_filters(self, region).await
            }
            Probe::CloudWatchAlarms => {
                cloudwatch_server_logs::probe_cloudwatch_metric_alarms(self, region).await
            }
            Probe::GuardDutyCoverage => threat_detection::probe_guardduty_coverage(&config).await,
            Probe::GuardDutyListFindings => {
                threat_detection::probe_guardduty_list_findings(&config).await
            }
            Probe::GuardDutyGetFindings => {
                threat_detection::probe_guardduty_get_findings(&config).await
            }
            Probe::ElbDescribeLoadBalancers => elb::probe_elb_load_balancers(self, region).await,
            Probe::ElbDescribeTargetGroups => elb::probe_elb_target_groups(self, region).await,
            Probe::ElbDescribeTargetHealth => elb::probe_elb_target_health(self, region).await,
            Probe::IdentityCenter(probe) => identity_center::probe(self, probe, region).await,
            Probe::Critical(probe) => critical::probe(self, probe, region).await,
            Probe::Posture(probe) => posture::probe(self, probe, region).await,
        };
        result.err()
    }

    /// Probes `ssm:GetParameter` against the workspace's configured SSM parameter and returns its
    /// value when present (`Ok(None)` when IAM allowed the read and SSM answered ParameterNotFound).
    pub(crate) async fn probe_ssm_parameter(
        &self,
        region: &str,
        name: &str,
    ) -> Result<Option<String>, CallError> {
        essential_eight::ssm_parameter(&self.regional(region), name).await
    }

    /// Probes `logs:FilterLogEvents` against one configured CloudWatch Logs group.
    pub(crate) async fn probe_filter_log_events(
        &self,
        region: &str,
        log_group: &str,
    ) -> Option<CallError> {
        essential_eight::probe_filter_log_events(self, region, log_group)
            .await
            .err()
    }

    pub(crate) fn account(&self) -> &str {
        &self.account
    }
}

/// The harmless read that probes one action a rule names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Probe {
    AccountPublicAccessBlock,
    Regions,
    DescribeOrganization,
    ListRoles,
    EbsEncryptionByDefault,
    Trails,
    TrailStatus,
    EventSelectors,
    GenerateCredentialReport,
    CredentialReport,
    AccountSummary,
    PasswordPolicy,
    AuthorizationDetails,
    Detectors,
    Detector,
    Analyzers,
    ConfigRecorders,
    ConfigRecorderStatus,
    DeliveryChannels,
    Hub,
    EnabledStandards,
    SecurityGroupRules,
    PrefixListEntries,
    PrefixLists,
    NetworkInterfaces,
    Volumes,
    Snapshots,
    SnapshotBlockPublicAccess,
    Images,
    ImageBlockPublicAccess,
    DbInstances,
    DbClusters,
    DbSnapshots,
    DbSnapshotAttributes,
    DbClusterSnapshots,
    DbClusterSnapshotAttributes,
    /// A read of the resource policy and sharing tests.
    Resource(resources::ResourceProbe),
    /// A read of the data at rest tests.
    Storage(storage::StorageProbe),
    /// A read of the Essential Eight tests.
    EssentialEight(essential_eight::EssentialEightProbe),
    AccountAlternateContact,
    S3BucketVersioning,
    S3BucketPublicAccessBlock,
    S3BucketPolicyStatus,
    S3BucketPolicy,
    S3BucketAcl,
    LogMetricFilters,
    LogSubscriptionFilters,
    CloudWatchAlarms,
    GuardDutyCoverage,
    GuardDutyListFindings,
    GuardDutyGetFindings,
    ElbDescribeLoadBalancers,
    ElbDescribeTargetGroups,
    ElbDescribeTargetHealth,
    /// A read of the IAM Identity Center tests.
    IdentityCenter(identity_center::IdentityCenterProbe),
    /// A read of the remaining critical AWS tests.
    Critical(critical::CriticalProbe),
    /// A read of the key rotation, flow log, certificate and CloudFront tests.
    Posture(posture::PostureProbe),
}

impl Probe {
    /// The probe of an action; None for an action no probe reads, which Verify connection
    /// reports as not granted.
    fn of(action: &str) -> Option<Self> {
        Some(match action {
            "s3:GetAccountPublicAccessBlock" => Self::AccountPublicAccessBlock,
            "ec2:DescribeRegions" => Self::Regions,
            super::rules::LIST_ROLES => Self::ListRoles,
            super::rules::DESCRIBE_ORGANIZATION => Self::DescribeOrganization,
            "ec2:GetEbsEncryptionByDefault" => Self::EbsEncryptionByDefault,
            "cloudtrail:DescribeTrails" => Self::Trails,
            "cloudtrail:GetTrailStatus" => Self::TrailStatus,
            "cloudtrail:GetEventSelectors" => Self::EventSelectors,
            "iam:GenerateCredentialReport" => Self::GenerateCredentialReport,
            "iam:GetCredentialReport" => Self::CredentialReport,
            "iam:GetAccountSummary" => Self::AccountSummary,
            "iam:GetAccountPasswordPolicy" => Self::PasswordPolicy,
            "iam:GetAccountAuthorizationDetails" => Self::AuthorizationDetails,
            "guardduty:ListDetectors" => Self::Detectors,
            "guardduty:GetDetector" => Self::Detector,
            "access-analyzer:ListAnalyzers" => Self::Analyzers,
            "config:DescribeConfigurationRecorders" => Self::ConfigRecorders,
            "config:DescribeConfigurationRecorderStatus" => Self::ConfigRecorderStatus,
            "config:DescribeDeliveryChannels" => Self::DeliveryChannels,
            "securityhub:DescribeHub" => Self::Hub,
            "securityhub:GetEnabledStandards" => Self::EnabledStandards,
            "ec2:DescribeSecurityGroupRules" => Self::SecurityGroupRules,
            "ec2:GetManagedPrefixListEntries" => Self::PrefixListEntries,
            "ec2:DescribeManagedPrefixLists" => Self::PrefixLists,
            "ec2:DescribeNetworkInterfaces" => Self::NetworkInterfaces,
            "ec2:DescribeVolumes" => Self::Volumes,
            "ec2:DescribeSnapshots" => Self::Snapshots,
            "ec2:GetSnapshotBlockPublicAccessState" => Self::SnapshotBlockPublicAccess,
            "ec2:DescribeImages" => Self::Images,
            "ec2:GetImageBlockPublicAccessState" => Self::ImageBlockPublicAccess,
            "rds:DescribeDBInstances" => Self::DbInstances,
            "rds:DescribeDBClusters" => Self::DbClusters,
            "rds:DescribeDBSnapshots" => Self::DbSnapshots,
            "rds:DescribeDBSnapshotAttributes" => Self::DbSnapshotAttributes,
            "rds:DescribeDBClusterSnapshots" => Self::DbClusterSnapshots,
            "rds:DescribeDBClusterSnapshotAttributes" => Self::DbClusterSnapshotAttributes,
            "account:GetAlternateContact" => Self::AccountAlternateContact,
            "s3:GetBucketVersioning" => Self::S3BucketVersioning,
            "s3:GetBucketPublicAccessBlock" => Self::S3BucketPublicAccessBlock,
            "s3:GetBucketPolicyStatus" => Self::S3BucketPolicyStatus,
            "s3:GetBucketPolicy" => Self::S3BucketPolicy,
            "s3:GetBucketAcl" => Self::S3BucketAcl,
            "logs:DescribeMetricFilters" => Self::LogMetricFilters,
            "logs:DescribeSubscriptionFilters" => Self::LogSubscriptionFilters,
            "cloudwatch:DescribeAlarms" => Self::CloudWatchAlarms,
            "guardduty:ListCoverage" => Self::GuardDutyCoverage,
            "guardduty:ListFindings" => Self::GuardDutyListFindings,
            "guardduty:GetFindings" => Self::GuardDutyGetFindings,
            "elasticloadbalancing:DescribeLoadBalancers" => Self::ElbDescribeLoadBalancers,
            "elasticloadbalancing:DescribeTargetGroups" => Self::ElbDescribeTargetGroups,
            "elasticloadbalancing:DescribeTargetHealth" => Self::ElbDescribeTargetHealth,
            _ => {
                return resources::ResourceProbe::of(action)
                    .map(Self::Resource)
                    .or_else(|| storage::StorageProbe::of(action).map(Self::Storage))
                    .or_else(|| {
                        essential_eight::EssentialEightProbe::of(action).map(Self::EssentialEight)
                    })
                    .or_else(|| {
                        identity_center::IdentityCenterProbe::of(action).map(Self::IdentityCenter)
                    })
                    .or_else(|| critical::CriticalProbe::of(action).map(Self::Critical))
                    .or_else(|| posture::PostureProbe::of(action).map(Self::Posture));
            }
        })
    }

    /// The error the operation of an RDS probe documents for a resource that does not exist,
    /// the one answer that shows its permission is granted. None for the probes of every other
    /// service, which a not found answer never grants.
    /// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBInstances.html
    /// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBClusters.html
    /// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBSnapshots.html
    /// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBSnapshotAttributes.html
    /// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBClusterSnapshots.html
    /// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBClusterSnapshotAttributes.html
    fn not_found(self) -> Option<&'static str> {
        match self {
            Self::DbInstances => Some("DBInstanceNotFound"),
            Self::DbClusters => Some("DBClusterNotFoundFault"),
            Self::DbSnapshots | Self::DbSnapshotAttributes => Some("DBSnapshotNotFound"),
            Self::DbClusterSnapshots | Self::DbClusterSnapshotAttributes => {
                Some("DBClusterSnapshotNotFoundFault")
            }
            _ => None,
        }
    }
}

/// The answer to an EC2 probe sent with DryRun: EC2 checks the permission without reading
/// anything, and only DryRunOperation shows it is granted. A refusal names the missing
/// permission; any other answer, a plain success included, does not prove the permission.
fn granted_by_dry_run<T, E: ProvideErrorMetadata>(answer: Result<T, E>) -> Result<(), CallError> {
    match answer {
        Err(error) if error.code() == Some(DRY_RUN_GRANTED) => Ok(()),
        Err(error) => Err(classify(&error)),
        Ok(_) => Err(CallError::Unavailable),
    }
}

/// The DescribeSecurityGroupRules probe: DryRun only, so EC2 checks the permission and reads
/// nothing.
fn security_group_rules_dry_run(
    client: &aws_sdk_ec2::Client,
) -> DescribeSecurityGroupRulesFluentBuilder {
    client.describe_security_group_rules().dry_run(true)
}

/// The DescribeNetworkInterfaces probe: DryRun only.
fn network_interfaces_dry_run(
    client: &aws_sdk_ec2::Client,
) -> DescribeNetworkInterfacesFluentBuilder {
    client.describe_network_interfaces().dry_run(true)
}

/// The DescribeVolumes probe: DryRun only.
fn volumes_dry_run(client: &aws_sdk_ec2::Client) -> DescribeVolumesFluentBuilder {
    client.describe_volumes().dry_run(true)
}

/// The DescribeSnapshots probe: DryRun only.
fn snapshots_dry_run(client: &aws_sdk_ec2::Client) -> DescribeSnapshotsFluentBuilder {
    client.describe_snapshots().dry_run(true)
}

/// The DescribeImages probe: DryRun only.
fn images_dry_run(client: &aws_sdk_ec2::Client) -> DescribeImagesFluentBuilder {
    client.describe_images().dry_run(true)
}

/// The answer to an RDS probe: granted by the not found error its operation documents
/// ([`Probe::not_found`]), or by a success, which an account that holds a resource named
/// [`PROBE_NAME`] gets. A refusal names the missing permission and throttling stays throttling;
/// any other answer, an answer with no code included, does not prove the permission.
fn granted_by_not_found<T, E: ProvideErrorMetadata>(
    answer: Result<T, E>,
    probe: Probe,
) -> Result<(), CallError> {
    match answer {
        Ok(_) => Ok(()),
        Err(error)
            if probe
                .not_found()
                .is_some_and(|found| error.code() == Some(found)) =>
        {
            Ok(())
        }
        Err(error) => Err(classify(&error)),
    }
}

/// The RDS probes name one resource by [`PROBE_NAME`] and set no filter or page, so a probe
/// that is allowed reads nothing: RDS answers that no such resource exists.
fn db_instances_probe(client: &aws_sdk_rds::Client) -> DescribeDBInstancesFluentBuilder {
    client
        .describe_db_instances()
        .db_instance_identifier(PROBE_NAME)
}

fn db_clusters_probe(client: &aws_sdk_rds::Client) -> DescribeDBClustersFluentBuilder {
    client
        .describe_db_clusters()
        .db_cluster_identifier(PROBE_NAME)
}

fn db_snapshots_probe(client: &aws_sdk_rds::Client) -> DescribeDBSnapshotsFluentBuilder {
    client
        .describe_db_snapshots()
        .db_snapshot_identifier(PROBE_NAME)
}

fn db_snapshot_attributes_probe(
    client: &aws_sdk_rds::Client,
) -> DescribeDBSnapshotAttributesFluentBuilder {
    client
        .describe_db_snapshot_attributes()
        .db_snapshot_identifier(PROBE_NAME)
}

fn db_cluster_snapshots_probe(
    client: &aws_sdk_rds::Client,
) -> DescribeDBClusterSnapshotsFluentBuilder {
    client
        .describe_db_cluster_snapshots()
        .db_cluster_snapshot_identifier(PROBE_NAME)
}

fn db_cluster_snapshot_attributes_probe(
    client: &aws_sdk_rds::Client,
) -> DescribeDBClusterSnapshotAttributesFluentBuilder {
    client
        .describe_db_cluster_snapshot_attributes()
        .db_cluster_snapshot_identifier(PROBE_NAME)
}

/// A probe whose request reached the service's authorization: only a refusal means the
/// permission is missing.
fn allowed_unless_denied(error: &impl ProvideErrorMetadata) -> Result<(), CallError> {
    match classify(error) {
        CallError::Unavailable if error.code().is_some() => Ok(()),
        other => Err(other),
    }
}

/// A trail DescribeTrails listed. A trail without its ARN or its multi-Region flag is
/// unreadable, never single-Region.
fn listed_trail(
    trail: &aws_sdk_cloudtrail::types::Trail,
    region: &str,
) -> Result<Trail, CallError> {
    let arn = trail.trail_arn().ok_or(CallError::Unavailable)?;
    Ok(Trail {
        arn: arn.to_owned(),
        name: trail
            .name()
            .or_else(|| arn.rsplit('/').next())
            .unwrap_or(arn)
            .to_owned(),
        home_region: trail.home_region().unwrap_or(region).to_owned(),
        multi_region: trail
            .is_multi_region_trail()
            .ok_or(CallError::Unavailable)?,
        organization: trail.is_organization_trail().unwrap_or(false),
        log_file_validation_enabled: trail.log_file_validation_enabled(),
        s3_bucket_name: reported(trail.s3_bucket_name()),
        cloudwatch_logs_log_group_arn: reported(trail.cloud_watch_logs_log_group_arn()),
    })
}

/// A trail's status. A status without its logging flag is unreadable, never stopped.
fn trail_status(
    output: &aws_sdk_cloudtrail::operation::get_trail_status::GetTrailStatusOutput,
) -> Result<TrailStatus, CallError> {
    Ok(TrailStatus {
        logging: output.is_logging().ok_or(CallError::Unavailable)?,
        delivery_error: output
            .latest_delivery_error()
            .filter(|error| !error.is_empty())
            .map(str::to_owned),
    })
}

/// Reads a recorder's `lastStatus`: Success and Failure as such, anything else as no result yet.
fn last_status(status: Option<&aws_sdk_config::types::RecorderStatus>) -> RecorderLastStatus {
    use aws_sdk_config::types::RecorderStatus;
    match status {
        Some(RecorderStatus::Success) => RecorderLastStatus::Success,
        Some(RecorderStatus::Failure) => RecorderLastStatus::Failure,
        _ => RecorderLastStatus::NoResult,
    }
}

/// Reads the credential report as CSV, its columns by header name: the root row and whether
/// any other user has a console password. A row that does not parse is unreadable for that
/// user only; without a readable root row the report is unreadable.
fn parse_report(content: &[u8]) -> Option<CredentialReport> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(content);
    let header = reader.byte_headers().ok()?.clone();
    let column = |name: &str| header.iter().position(|field| field == name.as_bytes());
    let (user, password, mfa, key_1, key_2) = (
        column("user")?,
        column("password_enabled")?,
        column("mfa_active")?,
        column("access_key_1_active")?,
        column("access_key_2_active")?,
    );
    let last_used = column("password_last_used");
    let rotated = [
        column("access_key_1_last_rotated"),
        column("access_key_2_last_rotated"),
    ];
    let mut root = None;
    let mut present = false;
    let mut unreadable = false;
    let mut users = Vec::new();
    for record in reader.byte_records() {
        let record = match record {
            Ok(record) if record.len() == header.len() => record,
            _ => {
                unreadable = true;
                continue;
            }
        };
        let flag = |index: usize| {
            record
                .get(index)
                .is_some_and(|value| value.eq_ignore_ascii_case(b"true"))
        };
        let strict = |index: usize| match record.get(index) {
            Some(value) if value.eq_ignore_ascii_case(b"true") => Some(true),
            Some(value) if value.eq_ignore_ascii_case(b"false") => Some(false),
            _ => None,
        };
        let access_key = |active: usize, rotated: Option<usize>| match strict(active) {
            Some(false) => AccessKey::NotActive,
            Some(true) => rotated
                .and_then(|index| record.get(index))
                .and_then(|value| std::str::from_utf8(value).ok())
                .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
                .map_or(AccessKey::Unread, |at| {
                    AccessKey::Active(at.with_timezone(&Utc))
                }),
            None => AccessKey::Unread,
        };
        if record.get(user) == Some(b"<root_account>".as_slice()) {
            root = Some(CredentialRow {
                // The report says not_supported for a root user that has a password; only
                // false shows a root user without one.
                password_enabled: record
                    .get(password)
                    .is_none_or(|value| !value.eq_ignore_ascii_case(b"false")),
                mfa_active: flag(mfa),
                // A key state that is neither TRUE nor FALSE leaves the report unreadable: it
                // never shows a root user without access keys.
                access_key_1_active: strict(key_1)?,
                access_key_2_active: strict(key_2)?,
            });
        } else {
            // A user's flags are TRUE or FALSE; any other value, or no name, is unread.
            let (Some(name), Some(password_enabled), Some(mfa_active)) = (
                record
                    .get(user)
                    .and_then(|name| std::str::from_utf8(name).ok())
                    .filter(|name| !name.is_empty()),
                strict(password),
                strict(mfa),
            ) else {
                unreadable = true;
                continue;
            };
            present |= password_enabled;
            users.push(UserCredentials {
                name: name.to_owned(),
                password_enabled,
                mfa_active,
                password_last_used: last_used
                    .and_then(|index| record.get(index))
                    .and_then(|value| std::str::from_utf8(value).ok())
                    .unwrap_or("not reported")
                    .to_owned(),
                access_keys: [access_key(key_1, rotated[0]), access_key(key_2, rotated[1])],
            });
        }
    }
    Some(CredentialReport {
        root: root?,
        console_passwords: if present {
            ConsolePasswords::Present
        } else if unreadable {
            ConsolePasswords::Unknown
        } else {
            ConsolePasswords::Absent
        },
        users,
        unread_rows: unreadable,
    })
}

/// Decodes a policy document IAM returned URL-encoded (RFC 3986). None when an escape is
/// broken or the text is not UTF-8.
fn url_decoded(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            let escape = bytes.get(index + 1..index + 3)?;
            if !escape.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            decoded.push(u8::from_str_radix(std::str::from_utf8(escape).ok()?, 16).ok()?);
            index += 3;
        } else {
            decoded.push(byte);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

/// A name or ARN IAM must give; missing or empty, the page is unreadable.
fn named(value: Option<&str>) -> Result<String, CallError> {
    value
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or(CallError::Unavailable)
}

/// The inline policies of a principal. One without its name leaves the page unreadable; a
/// document that is missing or cannot be decoded is kept empty, so the test that reads it
/// reports it as unread.
fn inline_policies(
    list: &[aws_sdk_iam::types::PolicyDetail],
) -> Result<Vec<InlinePolicy>, CallError> {
    list.iter()
        .map(|policy| {
            Ok(InlinePolicy {
                name: named(policy.policy_name())?,
                document: policy
                    .policy_document()
                    .and_then(url_decoded)
                    .unwrap_or_default(),
            })
        })
        .collect()
}

/// The ARNs of the managed policies attached to a principal; one without its ARN leaves the
/// page unreadable.
fn attached(list: &[aws_sdk_iam::types::AttachedPolicy]) -> Result<Vec<String>, CallError> {
    list.iter()
        .map(|policy| named(policy.policy_arn()))
        .collect()
}

/// One page of GetAccountAuthorizationDetails. A principal or inline policy without its
/// name, a policy without its ARN, or a truncated page without its marker, is unreadable.
fn authorization_page(
    output: &aws_sdk_iam::operation::get_account_authorization_details::GetAccountAuthorizationDetailsOutput,
) -> Result<Page<Authorization>, CallError> {
    let mut items = Vec::new();
    for user in output.user_detail_list() {
        items.push(Authorization::User(Principal {
            name: named(user.user_name())?,
            attached: attached(user.attached_managed_policies())?,
            inline: inline_policies(user.user_policy_list())?,
            groups: user.group_list().to_vec(),
        }));
    }
    for group in output.group_detail_list() {
        items.push(Authorization::Group(Principal {
            name: named(group.group_name())?,
            attached: attached(group.attached_managed_policies())?,
            inline: inline_policies(group.group_policy_list())?,
            groups: Vec::new(),
        }));
    }
    for role in output.role_detail_list() {
        items.push(Authorization::Role(Principal {
            name: named(role.role_name())?,
            attached: attached(role.attached_managed_policies())?,
            inline: inline_policies(role.role_policy_list())?,
            groups: Vec::new(),
        }));
    }
    for policy in output.policies() {
        items.push(Authorization::Policy(ManagedPolicy {
            arn: named(policy.arn())?,
            name: policy.policy_name().unwrap_or_default().to_owned(),
            attachment_count: policy.attachment_count(),
            document: policy
                .policy_version_list()
                .iter()
                .find(|version| version.is_default_version())
                .and_then(|version| version.document())
                .and_then(url_decoded),
        }));
    }
    let next = if output.is_truncated() {
        Some(
            output
                .marker()
                .filter(|marker| !marker.is_empty())
                .ok_or(CallError::Unavailable)?
                .to_owned(),
        )
    } else {
        None
    };
    Ok(Page { items, next })
}

/// One page of a Region's security group rules, at the largest page EC2 documents.
fn security_group_rules_page(
    client: &aws_sdk_ec2::Client,
    token: Option<String>,
) -> DescribeSecurityGroupRulesFluentBuilder {
    client
        .describe_security_group_rules()
        .max_results(SECURITY_GROUP_RULES_PAGE)
        .set_next_token(token)
}

/// One page of the entries of a prefix list, at the largest page EC2 documents.
fn prefix_list_entries_page(
    client: &aws_sdk_ec2::Client,
    list: &str,
    version: Option<i64>,
    token: Option<String>,
) -> GetManagedPrefixListEntriesFluentBuilder {
    client
        .get_managed_prefix_list_entries()
        .prefix_list_id(list)
        .max_results(PREFIX_LIST_ENTRIES_PAGE)
        .set_target_version(version)
        .set_next_token(token)
}

/// One page of the network interfaces that use a security group, at the largest page EC2
/// documents.
fn group_interfaces_page(
    client: &aws_sdk_ec2::Client,
    group: &str,
    token: Option<String>,
) -> DescribeNetworkInterfacesFluentBuilder {
    use aws_sdk_ec2::types::Filter;
    client
        .describe_network_interfaces()
        .filters(Filter::builder().name("group-id").values(group).build())
        .max_results(NETWORK_INTERFACES_PAGE)
        .set_next_token(token)
}

/// One page of a Region's EBS volumes, asking for [`EC2_PAGE`] items with `VolumeIds` unset so
/// pagination is valid.
fn volumes_page(
    client: &aws_sdk_ec2::Client,
    token: Option<String>,
) -> DescribeVolumesFluentBuilder {
    client
        .describe_volumes()
        .max_results(EC2_PAGE)
        .set_next_token(token)
}

/// One page of the account's own EBS snapshots that every AWS account may restore, asking for
/// [`EC2_PAGE`] items with `SnapshotIds` unset so pagination is valid.
fn public_snapshots_page(
    client: &aws_sdk_ec2::Client,
    token: Option<String>,
) -> DescribeSnapshotsFluentBuilder {
    client
        .describe_snapshots()
        .owner_ids("self")
        .restorable_by_user_ids("all")
        .max_results(EC2_PAGE)
        .set_next_token(token)
}

/// One page of the account's own AMIs that every AWS account may launch, deprecated and disabled
/// images included, asking for [`EC2_PAGE`] items with `ImageIds` unset so pagination is valid.
fn public_images_page(
    client: &aws_sdk_ec2::Client,
    token: Option<String>,
) -> DescribeImagesFluentBuilder {
    client
        .describe_images()
        .owners("self")
        .executable_users("all")
        .include_deprecated(true)
        .include_disabled(true)
        .max_results(EC2_PAGE)
        .set_next_token(token)
}

/// The token of the next page, when the response names one.
fn next_page(token: Option<&str>) -> Option<String> {
    token.filter(|token| !token.is_empty()).map(str::to_owned)
}

/// A security group rule. A rule without its group, its direction, its protocol or any of
/// the four fields that name its peer is unreadable, never an outbound or closed rule.
fn group_rule(
    rule: &aws_sdk_ec2::types::SecurityGroupRule,
) -> Result<SecurityGroupRule, CallError> {
    if rule.cidr_ipv4().is_none()
        && rule.cidr_ipv6().is_none()
        && rule.prefix_list_id().is_none()
        && rule.referenced_group_info().is_none()
    {
        return Err(CallError::Unavailable);
    }
    Ok(SecurityGroupRule {
        group_id: rule.group_id().ok_or(CallError::Unavailable)?.to_owned(),
        rule_id: rule.security_group_rule_id().unwrap_or_default().to_owned(),
        egress: rule.is_egress().ok_or(CallError::Unavailable)?,
        protocol: rule.ip_protocol().ok_or(CallError::Unavailable)?.to_owned(),
        from_port: rule.from_port(),
        to_port: rule.to_port(),
        cidr_ipv4: rule.cidr_ipv4().map(str::to_owned),
        cidr_ipv6: rule.cidr_ipv6().map(str::to_owned),
        prefix_list: rule.prefix_list_id().map(str::to_owned),
    })
}

/// An EBS volume. A volume without its ID, or with no state or a state EC2 does not
/// document, is unreadable, never detached.
fn listed_volume(volume: &aws_sdk_ec2::types::Volume) -> Result<Volume, CallError> {
    use aws_sdk_ec2::types::VolumeState;
    let in_use = match volume.state().ok_or(CallError::Unavailable)? {
        VolumeState::InUse => true,
        VolumeState::Available
        | VolumeState::Creating
        | VolumeState::Deleted
        | VolumeState::Deleting
        | VolumeState::Error => false,
        _ => return Err(CallError::Unavailable),
    };
    Ok(Volume {
        id: named(volume.volume_id())?,
        in_use,
        encrypted: volume.encrypted(),
        instances: volume
            .attachments()
            .iter()
            .filter_map(|attachment| attachment.instance_id().map(str::to_owned))
            .collect(),
    })
}

/// The volumes and next-page token of one page of DescribeVolumes.
fn volumes_listing(output: &DescribeVolumesOutput) -> Result<Page<Volume>, CallError> {
    Ok(Page {
        items: output
            .volumes()
            .iter()
            .map(listed_volume)
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

/// The snapshot IDs and next-page token of one page of DescribeSnapshots. A snapshot without its
/// ID, or with an empty one, leaves the page unreadable.
fn public_snapshots_listing(output: &DescribeSnapshotsOutput) -> Result<Page<String>, CallError> {
    Ok(Page {
        items: output
            .snapshots()
            .iter()
            .map(|snapshot| named(snapshot.snapshot_id()))
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

/// The image IDs and next-page token of one page of DescribeImages. An image without its ID, or
/// with an empty one, leaves the page unreadable.
fn public_images_listing(output: &DescribeImagesOutput) -> Result<Page<String>, CallError> {
    Ok(Page {
        items: output
            .images()
            .iter()
            .map(|image| named(image.image_id()))
            .collect::<Result<_, _>>()?,
        next: next_page(output.next_token()),
    })
}

/// One page of a Region's DB instances, every engine, at the largest page RDS documents.
fn db_instances_page(
    client: &aws_sdk_rds::Client,
    token: Option<String>,
) -> DescribeDBInstancesFluentBuilder {
    client
        .describe_db_instances()
        .max_records(RDS_PAGE)
        .set_marker(token)
}

/// The filter that narrows an RDS listing to one engine, when one is named.
fn engine_filter(engine: Option<&str>) -> Option<Vec<aws_sdk_rds::types::Filter>> {
    engine.map(|engine| {
        vec![
            aws_sdk_rds::types::Filter::builder()
                .name(ENGINE_FILTER)
                .values(engine)
                .build(),
        ]
    })
}

/// One page of a Region's DB clusters, of one engine or all, at the largest page RDS
/// documents.
fn db_clusters_page(
    client: &aws_sdk_rds::Client,
    engine: Option<&str>,
    token: Option<String>,
) -> DescribeDBClustersFluentBuilder {
    client
        .describe_db_clusters()
        .set_filters(engine_filter(engine))
        .max_records(RDS_PAGE)
        .set_marker(token)
}

/// The SnapshotType of a listing: none for automated and manual snapshots. Neither
/// IncludeShared nor IncludePublic is set, so only the account's own snapshots come back.
fn snapshot_type(kind: Snapshots) -> Option<String> {
    match kind {
        Snapshots::AutomatedAndManual => None,
        Snapshots::Manual => Some("manual".to_owned()),
    }
}

/// One page of a Region's own DB snapshots at the largest page RDS documents.
fn db_snapshots_page(
    client: &aws_sdk_rds::Client,
    kind: Snapshots,
    token: Option<String>,
) -> DescribeDBSnapshotsFluentBuilder {
    client
        .describe_db_snapshots()
        .set_snapshot_type(snapshot_type(kind))
        .max_records(RDS_PAGE)
        .set_marker(token)
}

/// One page of a Region's own DB cluster snapshots, of every engine, at the largest page RDS
/// documents. No engine filter is sent: the DocumentDB and Neptune references of this call
/// say it does not support filters yet, so a test that wants one engine keeps it from the
/// listing.
/// https://docs.aws.amazon.com/documentdb/latest/developerguide/API_DescribeDBClusterSnapshots.html
fn db_cluster_snapshots_page(
    client: &aws_sdk_rds::Client,
    kind: Snapshots,
    token: Option<String>,
) -> DescribeDBClusterSnapshotsFluentBuilder {
    client
        .describe_db_cluster_snapshots()
        .set_snapshot_type(snapshot_type(kind))
        .max_records(RDS_PAGE)
        .set_marker(token)
}

/// What RDS says about a resource's encryption at rest, the encryption type by the value RDS
/// sends.
fn at_rest(
    encryption_type: Option<&aws_sdk_rds::types::StorageEncryptionType>,
    encrypted: Option<bool>,
) -> AtRest {
    AtRest {
        encryption_type: encryption_type.map(|kind| kind.as_str().to_owned()),
        encrypted,
    }
}

/// A value RDS reported; an empty one is none.
fn reported(value: Option<&str>) -> Option<String> {
    value.filter(|value| !value.is_empty()).map(str::to_owned)
}

/// A backup retention period RDS reported; a negative one is no answer.
fn retention(days: Option<i32>) -> Option<u32> {
    days.and_then(|days| u32::try_from(days).ok())
}

/// A DB instance. One without its identifier is unreadable; a missing PubliclyAccessible,
/// engine or encryption state is kept unknown, never false.
fn listed_instance(instance: &aws_sdk_rds::types::DbInstance) -> Result<DbInstance, CallError> {
    Ok(DbInstance {
        id: named(instance.db_instance_identifier())?,
        engine: reported(instance.engine()),
        cluster: reported(instance.db_cluster_identifier()),
        publicly_accessible: instance.publicly_accessible(),
        backup_days: retention(instance.backup_retention_period()),
        read_replica: instance
            .read_replica_source_db_instance_identifier()
            .or(instance.read_replica_source_db_cluster_identifier())
            .is_some_and(|source| !source.is_empty()),
        at_rest: at_rest(
            instance.storage_encryption_type(),
            instance.storage_encrypted(),
        ),
    })
}

fn listed_cluster(cluster: &aws_sdk_rds::types::DbCluster) -> Result<DbResource, CallError> {
    Ok(DbResource {
        id: named(cluster.db_cluster_identifier())?,
        engine: reported(cluster.engine()),
        backup_days: retention(cluster.backup_retention_period()),
        at_rest: at_rest(
            cluster.storage_encryption_type(),
            cluster.storage_encrypted(),
        ),
    })
}

fn listed_snapshot(snapshot: &aws_sdk_rds::types::DbSnapshot) -> Result<DbResource, CallError> {
    Ok(DbResource {
        id: named(snapshot.db_snapshot_identifier())?,
        engine: reported(snapshot.engine()),
        backup_days: None,
        at_rest: at_rest(snapshot.storage_encryption_type(), snapshot.encrypted()),
    })
}

fn listed_cluster_snapshot(
    snapshot: &aws_sdk_rds::types::DbClusterSnapshot,
) -> Result<DbResource, CallError> {
    Ok(DbResource {
        id: named(snapshot.db_cluster_snapshot_identifier())?,
        engine: reported(snapshot.engine()),
        backup_days: None,
        at_rest: at_rest(
            snapshot.storage_encryption_type(),
            snapshot.storage_encrypted(),
        ),
    })
}

/// The name of the attribute that lists who may copy or restore a manual snapshot.
const RESTORE_ATTRIBUTE: &str = "restore";

/// The restore attribute's values of a DB snapshot; None when the answer has none.
fn snapshot_restore(output: &DescribeDbSnapshotAttributesOutput) -> Option<Vec<String>> {
    output
        .db_snapshot_attributes_result()?
        .db_snapshot_attributes()
        .iter()
        .find(|attribute| attribute.attribute_name() == Some(RESTORE_ATTRIBUTE))
        .map(|attribute| attribute.attribute_values().to_vec())
}

/// The restore attribute's values of a DB cluster snapshot; None when the answer has none.
fn cluster_snapshot_restore(
    output: &DescribeDbClusterSnapshotAttributesOutput,
) -> Option<Vec<String>> {
    output
        .db_cluster_snapshot_attributes_result()?
        .db_cluster_snapshot_attributes()
        .iter()
        .find(|attribute| attribute.attribute_name() == Some(RESTORE_ATTRIBUTE))
        .map(|attribute| attribute.attribute_values().to_vec())
}

/// A Region's block public access state, by the values EC2 documents; any other value, or
/// none, is unknown.
fn block_state(value: Option<&str>) -> BlockPublicAccess {
    match value {
        Some("block-all-sharing") => BlockPublicAccess::BlockAllSharing,
        Some("block-new-sharing") => BlockPublicAccess::BlockNewSharing,
        Some("unblocked") => BlockPublicAccess::Unblocked,
        other => BlockPublicAccess::Unknown(other.unwrap_or("none").to_owned()),
    }
}

impl Source for Session {
    fn left_out(&self) -> &LeftOut {
        &self.left_out
    }
    fn inspector_feed(&self) -> &InspectorFeed {
        &self.inspector_feed
    }
    async fn public_access_block(&self) -> Result<Option<PublicAccessBlock>, CallError> {
        match aws_sdk_s3control::Client::new(&self.config)
            .get_public_access_block()
            .account_id(&self.account)
            .send()
            .await
        {
            Ok(output) => {
                Ok(output
                    .public_access_block_configuration()
                    .map(|block| PublicAccessBlock {
                        block_public_acls: block.block_public_acls().unwrap_or(false),
                        ignore_public_acls: block.ignore_public_acls().unwrap_or(false),
                        block_public_policy: block.block_public_policy().unwrap_or(false),
                        restrict_public_buckets: block.restrict_public_buckets().unwrap_or(false),
                    }))
            }
            Err(error) if code(&error) == Some("NoSuchPublicAccessBlockConfiguration") => Ok(None),
            Err(error) => Err(classify(&error)),
        }
    }

    async fn trails(&self, region: &str) -> Result<Vec<Trail>, CallError> {
        let output = aws_sdk_cloudtrail::Client::new(&self.regional(region))
            .describe_trails()
            .include_shadow_trails(true)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        output
            .trail_list()
            .iter()
            .map(|trail| listed_trail(trail, region))
            .collect()
    }

    async fn trail_status(&self, region: &str, arn: &str) -> Result<TrailStatus, CallError> {
        let output = aws_sdk_cloudtrail::Client::new(&self.regional(region))
            .get_trail_status()
            .name(arn)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        trail_status(&output)
    }

    async fn management_events(
        &self,
        region: &str,
        arn: &str,
    ) -> Result<ManagementEvents, CallError> {
        use aws_sdk_cloudtrail::types::ReadWriteType;
        let output = aws_sdk_cloudtrail::Client::new(&self.regional(region))
            .get_event_selectors()
            .trail_name(arn)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let classic = output.event_selectors().iter().any(|selector| {
            selector.include_management_events().unwrap_or(false)
                && selector.read_write_type() == Some(&ReadWriteType::All)
                && selector.exclude_management_event_sources().is_empty()
        });
        let advanced = output.advanced_event_selectors().iter().any(|selector| {
            let fields = selector.field_selectors();
            let management = fields.iter().any(|field| {
                field.field() == "eventCategory"
                    && field.equals().iter().any(|value| value == "Management")
            });
            let narrowed = fields
                .iter()
                .any(|field| field.field() == "readOnly" || field.field() == "eventSource");
            management && !narrowed
        });
        Ok(ManagementEvents {
            all_read_write: classic || advanced,
        })
    }

    async fn request_credential_report(&self) -> Result<bool, CallError> {
        use aws_sdk_iam::types::ReportStateType;
        let generated = aws_sdk_iam::Client::new(&self.config)
            .generate_credential_report()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(generated.state() == Some(&ReportStateType::Complete))
    }

    async fn credential_report(&self) -> Result<CredentialReport, CallError> {
        let iam = aws_sdk_iam::Client::new(&self.config);
        let report = match iam.get_credential_report().send().await {
            Ok(report) => report,
            Err(error)
                if matches!(
                    code(&error),
                    Some("ReportNotPresent" | "ReportExpired" | "ReportInProgress")
                ) =>
            {
                return Err(CallError::NotReady);
            }
            Err(error) => return Err(classify(&error)),
        };
        let content = report.content().ok_or(CallError::Unavailable)?;
        parse_report(content.as_ref()).ok_or(CallError::Unavailable)
    }

    async fn account_summary(&self) -> Result<AccountSummary, CallError> {
        use aws_sdk_iam::types::SummaryKeyType;
        let output = aws_sdk_iam::Client::new(&self.config)
            .get_account_summary()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let map = output.summary_map();
        let flag = |key: SummaryKeyType| map.and_then(|map| map.get(&key)).map(|value| *value > 0);
        Ok(AccountSummary {
            mfa_enabled: flag(SummaryKeyType::AccountMfaEnabled),
            access_keys_present: flag(SummaryKeyType::AccountAccessKeysPresent),
        })
    }

    async fn password_policy(&self) -> Result<Option<PasswordPolicy>, CallError> {
        match aws_sdk_iam::Client::new(&self.config)
            .get_account_password_policy()
            .send()
            .await
        {
            Ok(output) => Ok(output.password_policy().map(|policy| PasswordPolicy {
                require_uppercase: policy.require_uppercase_characters(),
                require_lowercase: policy.require_lowercase_characters(),
                require_symbols: policy.require_symbols(),
                require_numbers: policy.require_numbers(),
                minimum_length: policy.minimum_password_length(),
                reuse_prevention: policy.password_reuse_prevention(),
                max_age_days: policy.max_password_age(),
            })),
            Err(error) if code(&error) == Some("NoSuchEntity") => Ok(None),
            Err(error) => Err(classify(&error)),
        }
    }

    async fn guardduty_detectors(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        let output = aws_sdk_guardduty::Client::new(&self.regional(region))
            .list_detectors()
            .max_results(GUARDDUTY_LIST_MAX_RESULTS)
            .set_next_token(token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output.detector_ids().to_vec(),
            next: output
                .next_token()
                .filter(|token| !token.is_empty())
                .map(str::to_owned),
        })
    }

    async fn ebs_encryption_by_default(&self, region: &str) -> Result<bool, CallError> {
        let output = aws_sdk_ec2::Client::new(&self.regional(region))
            .get_ebs_encryption_by_default()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        output
            .ebs_encryption_by_default()
            .ok_or(CallError::Unavailable)
    }

    async fn analyzers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<Analyzer>, CallError> {
        use aws_sdk_accessanalyzer::types::{AnalyzerStatus as Status, Type};
        let output = aws_sdk_accessanalyzer::Client::new(&self.regional(region))
            .list_analyzers()
            .set_next_token(token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output
                .analyzers()
                .iter()
                .map(|analyzer| Analyzer {
                    name: analyzer.name().to_owned(),
                    kind: match analyzer.r#type() {
                        Type::Account | Type::Organization => AnalyzerKind::ExternalAccess,
                        _ => AnalyzerKind::Other,
                    },
                    status: match analyzer.status() {
                        Status::Active => AnalyzerStatus::Active,
                        Status::Creating => AnalyzerStatus::Creating,
                        Status::Disabled => AnalyzerStatus::Disabled,
                        _ => AnalyzerStatus::Failed,
                    },
                })
                .collect(),
            next: output
                .next_token()
                .filter(|token| !token.is_empty())
                .map(str::to_owned),
        })
    }

    async fn config_state(&self, region: &str) -> Result<ConfigState, CallError> {
        let client = aws_sdk_config::Client::new(&self.regional(region));
        let recorders = client
            .describe_configuration_recorders()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let statuses = client
            .describe_configuration_recorder_status()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let channels = client
            .describe_delivery_channels()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        let recorder = recorders.configuration_recorders().first().map(|recorder| {
            let name = recorder.name().unwrap_or_default().to_owned();
            let status = statuses
                .configuration_recorders_status()
                .iter()
                .find(|status| status.name() == Some(name.as_str()));
            ConfigRecorder {
                recording: status.is_some_and(|status| status.recording()),
                last_status: last_status(status.and_then(|status| status.last_status())),
                all_supported: recorder
                    .recording_group()
                    .is_some_and(|group| group.all_supported()),
                role_arn: recorder.role_arn().unwrap_or_default().to_owned(),
                name,
            }
        });
        Ok(ConfigState {
            recorder,
            delivery_channel: !channels.delivery_channels().is_empty(),
        })
    }

    async fn security_hub(&self, region: &str) -> Result<bool, CallError> {
        match aws_sdk_securityhub::Client::new(&self.regional(region))
            .describe_hub()
            .send()
            .await
        {
            Ok(_) => Ok(true),
            Err(error)
                if matches!(
                    code(&error),
                    Some("InvalidAccessException" | "ResourceNotFoundException")
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(classify(&error)),
        }
    }

    async fn enabled_standards(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<StandardStatus>, CallError> {
        use aws_sdk_securityhub::types::StandardsStatus;
        let output = aws_sdk_securityhub::Client::new(&self.regional(region))
            .get_enabled_standards()
            .set_next_token(token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output
                .standards_subscriptions()
                .iter()
                .map(|subscription| {
                    if subscription.standards_status() == Some(&StandardsStatus::Ready) {
                        StandardStatus::Ready
                    } else {
                        StandardStatus::NotReady
                    }
                })
                .collect(),
            next: output
                .next_token()
                .filter(|token| !token.is_empty())
                .map(str::to_owned),
        })
    }

    async fn authorization_details(
        &self,
        token: Option<String>,
    ) -> Result<Page<Authorization>, CallError> {
        let output = aws_sdk_iam::Client::new(&self.config)
            .get_account_authorization_details()
            .set_marker(token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        authorization_page(&output)
    }

    async fn security_group_rules(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<SecurityGroupRule>, CallError> {
        let output =
            security_group_rules_page(&aws_sdk_ec2::Client::new(&self.regional(region)), token)
                .send()
                .await
                .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output
                .security_group_rules()
                .iter()
                .map(group_rule)
                .collect::<Result<_, _>>()?,
            next: next_page(output.next_token()),
        })
    }

    async fn prefix_list_version(
        &self,
        region: &str,
        list: &str,
    ) -> Result<Option<i64>, CallError> {
        let output = aws_sdk_ec2::Client::new(&self.regional(region))
            .describe_managed_prefix_lists()
            .prefix_list_ids(list)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        output
            .prefix_lists()
            .iter()
            .find(|listed| listed.prefix_list_id() == Some(list))
            .map(aws_sdk_ec2::types::ManagedPrefixList::version)
            .ok_or(CallError::Unavailable)
    }

    async fn prefix_list_entries(
        &self,
        region: &str,
        list: &str,
        version: Option<i64>,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        let output = prefix_list_entries_page(
            &aws_sdk_ec2::Client::new(&self.regional(region)),
            list,
            version,
            token,
        )
        .send()
        .await
        .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output
                .entries()
                .iter()
                // An entry without its range is unreadable, never an empty one.
                .map(|entry| {
                    entry
                        .cidr()
                        .map(str::to_owned)
                        .ok_or(CallError::Unavailable)
                })
                .collect::<Result<_, _>>()?,
            next: next_page(output.next_token()),
        })
    }

    async fn group_interfaces(
        &self,
        region: &str,
        group: &str,
        token: Option<String>,
    ) -> Result<Page<NetworkInterface>, CallError> {
        let output = group_interfaces_page(
            &aws_sdk_ec2::Client::new(&self.regional(region)),
            group,
            token,
        )
        .send()
        .await
        .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output
                .network_interfaces()
                .iter()
                .map(|interface| {
                    Ok(NetworkInterface {
                        id: interface
                            .network_interface_id()
                            .ok_or(CallError::Unavailable)?
                            .to_owned(),
                        instance: interface
                            .attachment()
                            .and_then(|attachment| attachment.instance_id())
                            .map(str::to_owned),
                    })
                })
                .collect::<Result<_, CallError>>()?,
            next: next_page(output.next_token()),
        })
    }

    async fn volumes(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<Volume>, CallError> {
        let client = aws_sdk_ec2::Client::new(&self.regional(region));
        let output = volumes_page(&client, token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        volumes_listing(&output)
    }

    async fn public_snapshots(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        let client = aws_sdk_ec2::Client::new(&self.regional(region));
        let output = public_snapshots_page(&client, token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        public_snapshots_listing(&output)
    }

    async fn snapshot_block_public_access(
        &self,
        region: &str,
    ) -> Result<BlockPublicAccess, CallError> {
        let output = aws_sdk_ec2::Client::new(&self.regional(region))
            .get_snapshot_block_public_access_state()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(block_state(output.state().map(|state| state.as_str())))
    }

    async fn public_images(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        let client = aws_sdk_ec2::Client::new(&self.regional(region));
        let output = public_images_page(&client, token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        public_images_listing(&output)
    }

    async fn image_block_public_access(
        &self,
        region: &str,
    ) -> Result<BlockPublicAccess, CallError> {
        let output = aws_sdk_ec2::Client::new(&self.regional(region))
            .get_image_block_public_access_state()
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(block_state(output.image_block_public_access_state()))
    }

    async fn db_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<DbInstance>, CallError> {
        let output = db_instances_page(&aws_sdk_rds::Client::new(&self.regional(region)), token)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output
                .db_instances()
                .iter()
                .map(listed_instance)
                .collect::<Result<_, _>>()?,
            next: next_page(output.marker()),
        })
    }

    async fn db_clusters(
        &self,
        region: &str,
        engine: Option<&'static str>,
        token: Option<String>,
    ) -> Result<Page<DbResource>, CallError> {
        let output = db_clusters_page(
            &aws_sdk_rds::Client::new(&self.regional(region)),
            engine,
            token,
        )
        .send()
        .await
        .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output
                .db_clusters()
                .iter()
                .map(listed_cluster)
                .collect::<Result<_, _>>()?,
            next: next_page(output.marker()),
        })
    }

    async fn db_snapshots(
        &self,
        region: &str,
        kind: Snapshots,
        token: Option<String>,
    ) -> Result<Page<DbResource>, CallError> {
        let output = db_snapshots_page(
            &aws_sdk_rds::Client::new(&self.regional(region)),
            kind,
            token,
        )
        .send()
        .await
        .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output
                .db_snapshots()
                .iter()
                .map(listed_snapshot)
                .collect::<Result<_, _>>()?,
            next: next_page(output.marker()),
        })
    }

    async fn db_cluster_snapshots(
        &self,
        region: &str,
        kind: Snapshots,
        token: Option<String>,
    ) -> Result<Page<DbResource>, CallError> {
        let output = db_cluster_snapshots_page(
            &aws_sdk_rds::Client::new(&self.regional(region)),
            kind,
            token,
        )
        .send()
        .await
        .map_err(|error| classify(&error))?;
        Ok(Page {
            items: output
                .db_cluster_snapshots()
                .iter()
                .map(listed_cluster_snapshot)
                .collect::<Result<_, _>>()?,
            next: next_page(output.marker()),
        })
    }

    async fn db_snapshot_restore(
        &self,
        region: &str,
        snapshot: &str,
    ) -> Result<Option<Vec<String>>, CallError> {
        let output = aws_sdk_rds::Client::new(&self.regional(region))
            .describe_db_snapshot_attributes()
            .db_snapshot_identifier(snapshot)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(snapshot_restore(&output))
    }

    async fn db_cluster_snapshot_restore(
        &self,
        region: &str,
        snapshot: &str,
    ) -> Result<Option<Vec<String>>, CallError> {
        let output = aws_sdk_rds::Client::new(&self.regional(region))
            .describe_db_cluster_snapshot_attributes()
            .db_cluster_snapshot_identifier(snapshot)
            .send()
            .await
            .map_err(|error| classify(&error))?;
        Ok(cluster_snapshot_restore(&output))
    }

    async fn policy_resources(
        &self,
        kind: PolicyResource,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        resources::listed(&self.regional(region), kind, token).await
    }

    async fn resource_policy(
        &self,
        kind: PolicyResource,
        region: &str,
        resource: &str,
    ) -> PolicyRead {
        resources::policy(self, kind, region, resource).await
    }

    async fn function_urls(
        &self,
        region: &str,
        function: &str,
        token: Option<String>,
    ) -> Result<Page<FunctionUrl>, CallError> {
        resources::function_urls(&self.regional(region), function, token).await
    }

    async fn documents(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        resources::documents(&self.regional(region), token).await
    }

    async fn document_shares(
        &self,
        region: &str,
        document: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        resources::document_shares(&self.regional(region), document, token).await
    }

    async fn file_systems(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<FileSystem>, CallError> {
        storage::file_systems(&self.regional(region), token).await
    }

    async fn replication_groups(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<ReplicationGroup>, CallError> {
        storage::replication_groups(&self.regional(region), token).await
    }

    async fn domains(&self, region: &str) -> Result<Vec<Domain>, CallError> {
        storage::domains(&self.regional(region)).await
    }

    async fn domain_details(&self, region: &str, domain: &str) -> Result<DomainDetails, CallError> {
        storage::domain_details(&self.regional(region), domain).await
    }

    async fn redshift_clusters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<RedshiftCluster>, CallError> {
        storage::redshift_clusters(&self.regional(region), token).await
    }

    async fn dax_clusters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<DaxCluster>, CallError> {
        storage::dax_clusters(&self.regional(region), token).await
    }

    async fn backup_vaults(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        storage::backup_vaults(&self.regional(region), token).await
    }

    async fn recovery_points(
        &self,
        region: &str,
        vault: &str,
        token: Option<String>,
    ) -> Result<Page<RecoveryPoint>, CallError> {
        storage::recovery_points(&self.regional(region), vault, token).await
    }

    async fn workgroups(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<Workgroup>, CallError> {
        storage::workgroups(&self.regional(region), token).await
    }

    async fn document_public_sharing(&self, region: &str) -> Result<Option<String>, CallError> {
        resources::document_public_sharing(&self.regional(region)).await
    }

    async fn ec2_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<Ec2Instance>, CallError> {
        essential_eight::ec2_instances(&self.regional(region), token).await
    }

    async fn inspector_account_status(
        &self,
        region: &str,
    ) -> Result<InspectorAccountStatus, CallError> {
        essential_eight::inspector_account_status(self, region).await
    }

    async fn inspector_findings(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<InspectorFinding>, CallError> {
        essential_eight::inspector_findings(self, region, token).await
    }

    async fn inspector_coverage(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<InspectorCoveredResource>, CallError> {
        essential_eight::inspector_coverage(self, region, token).await
    }

    async fn inspector_configuration(
        &self,
        region: &str,
    ) -> Result<InspectorConfiguration, CallError> {
        essential_eight::inspector_configuration(self, region).await
    }

    async fn backup_vault_details(
        &self,
        region: &str,
        vault: &str,
    ) -> Result<BackupVaultDetails, CallError> {
        essential_eight::backup_vault_details(&self.regional(region), vault).await
    }

    async fn backup_vault_access_policy(
        &self,
        region: &str,
        vault: &str,
    ) -> Result<Option<String>, CallError> {
        essential_eight::backup_vault_access_policy(&self.regional(region), vault).await
    }

    async fn backup_plan_ids(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        essential_eight::backup_plan_ids(&self.regional(region), token).await
    }

    async fn backup_plan(&self, region: &str, plan_id: &str) -> Result<BackupPlan, CallError> {
        essential_eight::backup_plan(&self.regional(region), plan_id).await
    }

    async fn backup_selection_ids(
        &self,
        region: &str,
        plan_id: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        essential_eight::backup_selection_ids(&self.regional(region), plan_id, token).await
    }

    async fn backup_selection(
        &self,
        region: &str,
        plan_id: &str,
        selection_id: &str,
    ) -> Result<BackupSelection, CallError> {
        essential_eight::backup_selection(&self.regional(region), plan_id, selection_id).await
    }

    async fn protected_resources(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<ProtectedResource>, CallError> {
        essential_eight::protected_resources(&self.regional(region), token).await
    }

    async fn backup_jobs(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<BackupJob>, CallError> {
        essential_eight::backup_jobs(&self.regional(region), token).await
    }

    async fn restore_jobs(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<RestoreJob>, CallError> {
        essential_eight::restore_jobs(&self.regional(region), token).await
    }

    async fn managed_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<ManagedInstance>, CallError> {
        essential_eight::managed_instances(&self.regional(region), token).await
    }

    async fn inventory_entries(
        &self,
        region: &str,
        instance_id: &str,
        type_name: &str,
        token: Option<String>,
    ) -> Result<Page<BTreeMap<String, String>>, CallError> {
        essential_eight::inventory_entries(&self.regional(region), instance_id, type_name, token)
            .await
    }

    async fn compliance_items(
        &self,
        region: &str,
        compliance_type: &str,
        token: Option<String>,
    ) -> Result<Page<SsmComplianceItem>, CallError> {
        essential_eight::compliance_items(&self.regional(region), compliance_type, token).await
    }

    async fn ssm_associations(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<SsmAssociation>, CallError> {
        essential_eight::ssm_associations(&self.regional(region), token).await
    }

    async fn describe_ssm_association(
        &self,
        region: &str,
        association_id: &str,
    ) -> Result<SsmAssociation, CallError> {
        essential_eight::describe_ssm_association(&self.regional(region), association_id).await
    }

    async fn ssm_parameter(&self, region: &str, name: &str) -> Result<Option<String>, CallError> {
        essential_eight::ssm_parameter(&self.regional(region), name).await
    }

    async fn log_groups(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<LogGroup>, CallError> {
        essential_eight::log_groups(self, region, token).await
    }

    async fn has_log_events(
        &self,
        region: &str,
        log_group: &str,
        start_ms: i64,
        end_ms: i64,
        token: Option<String>,
    ) -> Result<LogEventsPage, CallError> {
        essential_eight::has_log_events(self, region, log_group, start_ms, end_ms, token).await
    }

    async fn s3_buckets(&self, token: Option<String>) -> Result<Page<S3Bucket>, CallError> {
        essential_eight::s3_buckets(self, token).await
    }

    async fn s3_object_lock(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> Result<S3ObjectLockRead, CallError> {
        essential_eight::s3_object_lock(self, bucket, bucket_region).await
    }

    async fn security_hub_runtime_controls(
        &self,
        region: &str,
    ) -> Result<Vec<SecurityHubControlStatus>, CallError> {
        essential_eight::security_hub_runtime_controls(&self.regional(region)).await
    }

    async fn security_hub_runtime_findings(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<SecurityHubRuntimeFinding>, CallError> {
        essential_eight::security_hub_runtime_findings(
            &self.regional(region),
            self.account(),
            region,
            token,
        )
        .await
    }

    async fn security_alternate_contact(
        &self,
    ) -> Result<Option<SecurityAlternateContact>, CallError> {
        account::security_alternate_contact(self).await
    }

    async fn s3_bucket_versioning(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> Result<S3BucketVersioningRead, CallError> {
        log_protection::s3_bucket_versioning(self, bucket, bucket_region).await
    }

    async fn s3_bucket_public_access_block(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> Result<S3BucketPublicAccessBlockRead, CallError> {
        log_protection::s3_bucket_public_access_block(self, bucket, bucket_region).await
    }

    async fn s3_bucket_policy_status(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> Result<S3BucketPolicyStatusRead, CallError> {
        log_protection::s3_bucket_policy_status(self, bucket, bucket_region).await
    }

    async fn s3_bucket_policy(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> Result<S3BucketPolicyRead, CallError> {
        log_protection::s3_bucket_policy(self, bucket, bucket_region).await
    }

    async fn log_metric_filters(
        &self,
        region: &str,
        log_group: &str,
        token: Option<String>,
    ) -> Result<Page<LogMetricFilter>, CallError> {
        cloudwatch_server_logs::log_metric_filters(self, region, log_group, token).await
    }

    async fn log_subscription_filters(
        &self,
        region: &str,
        log_group: &str,
        token: Option<String>,
    ) -> Result<Page<LogSubscriptionFilter>, CallError> {
        cloudwatch_server_logs::log_subscription_filters(self, region, log_group, token).await
    }

    async fn cloudwatch_metric_alarms(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<CloudWatchMetricAlarm>, CallError> {
        cloudwatch_server_logs::cloudwatch_metric_alarms(self, region, token).await
    }

    async fn cloudwatch_composite_alarms(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<CloudWatchCompositeAlarm>, CallError> {
        cloudwatch_server_logs::cloudwatch_composite_alarms(self, region, token).await
    }

    async fn guardduty_detector(
        &self,
        region: &str,
        detector: &str,
    ) -> Result<GuardDutyDetector, CallError> {
        threat_detection::guardduty_detector(&self.regional(region), detector).await
    }

    async fn guardduty_coverage(
        &self,
        region: &str,
        detector: &str,
        token: Option<String>,
    ) -> Result<Page<GuardDutyCoverageResource>, CallError> {
        threat_detection::guardduty_coverage(
            &self.regional(region),
            self.account(),
            detector,
            token,
        )
        .await
    }

    async fn guardduty_finding_ids(
        &self,
        region: &str,
        detector: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        threat_detection::guardduty_finding_ids(
            &self.regional(region),
            self.account(),
            detector,
            token,
        )
        .await
    }

    async fn guardduty_findings(
        &self,
        region: &str,
        detector: &str,
        finding_ids: &[String],
    ) -> Result<Vec<GuardDutyFinding>, CallError> {
        threat_detection::guardduty_findings(
            &self.regional(region),
            self.account(),
            detector,
            finding_ids,
        )
        .await
    }

    async fn security_hub_threat_findings(
        &self,
        region: &str,
        products: &[String],
        token: Option<String>,
    ) -> Result<Page<SecurityHubThreatFinding>, CallError> {
        threat_detection::security_hub_threat_findings(
            &self.regional(region),
            self.account(),
            region,
            products,
            token,
        )
        .await
    }

    async fn security_hub_product_names(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        threat_detection::security_hub_product_names(&self.regional(region), token).await
    }

    async fn security_hub_has_findings_of(
        &self,
        region: &str,
        product: &str,
    ) -> Result<bool, CallError> {
        threat_detection::security_hub_has_findings_of(
            &self.regional(region),
            self.account(),
            region,
            product,
        )
        .await
    }

    async fn organization_status(&self) -> Result<AccountOrganization, CallError> {
        identity_center::organization_status(self).await
    }

    async fn has_identity_center_roles(&self) -> Result<bool, CallError> {
        let iam = aws_sdk_iam::Client::new(&self.config);
        let mut marker = None;
        let mut seen = HashSet::new();
        loop {
            let output = iam
                .list_roles()
                .path_prefix(IDENTITY_CENTER_ROLE_PATH)
                .set_marker(marker)
                .send()
                .await
                .map_err(|error| classify(&error))?;
            if !output.roles().is_empty() {
                return Ok(true);
            }
            if !output.is_truncated() {
                return Ok(false);
            }
            let next = next_page(output.marker()).ok_or(CallError::Unavailable)?;
            if !seen.insert(next.clone()) {
                return Err(CallError::Unavailable);
            }
            marker = Some(next);
        }
    }

    async fn sso_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<IdentityCenterInstance>, CallError> {
        identity_center::sso_instances(self, region, token).await
    }

    async fn sso_instances_all_regions(
        &self,
        region: &str,
    ) -> Result<Vec<IdentityCenterInstance>, CallError> {
        identity_center::sso_instances_all_regions(self, region).await
    }
    async fn sso_describe_instance(
        &self,
        region: &str,
        instance_arn: &str,
    ) -> Result<IdentityCenterInstanceDetails, CallError> {
        identity_center::sso_describe_instance(self, region, instance_arn).await
    }

    async fn sso_permission_sets(
        &self,
        region: &str,
        instance_arn: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        identity_center::sso_permission_sets(self, region, instance_arn, token).await
    }

    async fn sso_permission_set(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
    ) -> Result<IdentityCenterPermissionSet, CallError> {
        identity_center::sso_permission_set(self, region, instance_arn, permission_set_arn).await
    }

    async fn sso_managed_policies(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> Result<Page<IdentityCenterManagedPolicy>, CallError> {
        identity_center::sso_managed_policies(self, region, instance_arn, permission_set_arn, token)
            .await
    }

    async fn sso_inline_policy(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
    ) -> Result<Option<String>, CallError> {
        identity_center::sso_inline_policy(self, region, instance_arn, permission_set_arn).await
    }

    async fn sso_customer_managed_policy_refs(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> Result<Page<IdentityCenterCustomerManagedPolicyRef>, CallError> {
        identity_center::sso_customer_managed_policy_refs(
            self,
            region,
            instance_arn,
            permission_set_arn,
            token,
        )
        .await
    }

    async fn sso_provisioned_accounts(
        &self,
        region: &str,
        instance_arn: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        identity_center::sso_provisioned_accounts(
            self,
            region,
            instance_arn,
            permission_set_arn,
            token,
        )
        .await
    }

    async fn sso_account_assignments(
        &self,
        region: &str,
        instance_arn: &str,
        account_id: &str,
        permission_set_arn: &str,
        token: Option<String>,
    ) -> Result<Page<IdentityCenterAssignment>, CallError> {
        identity_center::sso_account_assignments(
            self,
            region,
            instance_arn,
            account_id,
            permission_set_arn,
            token,
        )
        .await
    }

    async fn identity_store_users(
        &self,
        region: &str,
        identity_store_id: &str,
        token: Option<String>,
    ) -> Result<Page<IdentityCenterUser>, CallError> {
        identity_center::identity_store_users(self, region, identity_store_id, token).await
    }

    async fn identity_store_groups(
        &self,
        region: &str,
        identity_store_id: &str,
        token: Option<String>,
    ) -> Result<Page<IdentityCenterGroup>, CallError> {
        identity_center::identity_store_groups(self, region, identity_store_id, token).await
    }

    async fn identity_store_group_memberships(
        &self,
        region: &str,
        identity_store_id: &str,
        group_id: &str,
        token: Option<String>,
    ) -> Result<Page<IdentityCenterGroupMembership>, CallError> {
        identity_center::identity_store_group_memberships(
            self,
            region,
            identity_store_id,
            group_id,
            token,
        )
        .await
    }
    async fn elb_v2_load_balancers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<ElbV2LoadBalancer>, CallError> {
        elb::elb_v2_load_balancers(self, region, token).await
    }

    async fn elb_v2_target_groups(
        &self,
        region: &str,
        load_balancer_arn: &str,
        token: Option<String>,
    ) -> Result<Page<ElbV2TargetGroup>, CallError> {
        elb::elb_v2_target_groups(self, region, load_balancer_arn, token).await
    }

    async fn elb_v2_target_health(
        &self,
        region: &str,
        target_group_arn: &str,
    ) -> Result<Vec<ElbTarget>, CallError> {
        elb::elb_v2_target_health(self, region, target_group_arn).await
    }

    async fn classic_load_balancers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<ClassicLoadBalancer>, CallError> {
        elb::classic_load_balancers(self, region, token).await
    }

    async fn s3_bucket_acl(
        &self,
        bucket: &str,
        bucket_region: Option<&str>,
    ) -> Result<S3BucketAclRead, CallError> {
        log_protection::s3_bucket_acl(self, bucket, bucket_region).await
    }

    async fn launch_configurations(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<LaunchConfiguration>, CallError> {
        critical::launch_configurations(self, region, token).await
    }

    async fn agent_runtimes(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<RegionalService<Page<AgentRuntimeSummary>>, CallError> {
        critical::agent_runtimes(self, region, token).await
    }

    async fn agent_runtime(
        &self,
        region: &str,
        runtime_id: &str,
    ) -> Result<AgentRuntimeDetails, CallError> {
        critical::agent_runtime(self, region, runtime_id).await
    }

    async fn agent_gateways(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<RegionalService<Page<AgentGatewaySummary>>, CallError> {
        critical::agent_gateways(self, region, token).await
    }

    async fn agent_gateway(
        &self,
        region: &str,
        gateway_id: &str,
    ) -> Result<AgentGatewayDetails, CallError> {
        critical::agent_gateway(self, region, gateway_id).await
    }

    async fn agent_browsers(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<RegionalService<Page<AgentBrowserSummary>>, CallError> {
        critical::agent_browsers(self, region, token).await
    }

    async fn agent_browser(
        &self,
        region: &str,
        browser_id: &str,
    ) -> Result<AgentBrowserDetails, CallError> {
        critical::agent_browser(self, region, browser_id).await
    }

    async fn agent_code_interpreters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<RegionalService<Page<AgentCodeInterpreterSummary>>, CallError> {
        critical::agent_code_interpreters(self, region, token).await
    }

    async fn agent_code_interpreter(
        &self,
        region: &str,
        code_interpreter_id: &str,
    ) -> Result<AgentCodeInterpreterDetails, CallError> {
        critical::agent_code_interpreter(self, region, code_interpreter_id).await
    }

    async fn codebuild_project_names(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        critical::codebuild_project_names(self, region, token).await
    }

    async fn codebuild_projects(
        &self,
        region: &str,
        names: &[String],
    ) -> Result<CodeBuildBatch, CallError> {
        critical::codebuild_projects(self, region, names).await
    }

    async fn kms_key(&self, region: &str, key: &str) -> Result<KmsKey, CallError> {
        posture::kms_key(self, region, key).await
    }

    async fn kms_key_rotation(&self, region: &str, key: &str) -> Result<bool, CallError> {
        posture::kms_key_rotation(self, region, key).await
    }

    async fn vpcs(&self, region: &str, token: Option<String>) -> Result<Page<Vpc>, CallError> {
        posture::vpcs(self, region, token).await
    }

    async fn flow_logs(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<FlowLog>, CallError> {
        posture::flow_logs(self, region, token).await
    }

    async fn vpc_interfaces(
        &self,
        region: &str,
        vpc: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        posture::vpc_interfaces(self, region, vpc, token).await
    }

    async fn certificates(
        &self,
        region: &str,
        roots: CertificateRoots,
        token: Option<String>,
    ) -> Result<Page<Certificate>, CallError> {
        posture::certificates(self, region, roots, token).await
    }

    async fn distributions(
        &self,
        token: Option<String>,
    ) -> Result<RegionalService<Page<Distribution>>, CallError> {
        posture::distributions(self, token).await
    }

    async fn dms_replication_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<DmsReplicationInstance>, CallError> {
        critical::dms_replication_instances(self, region, token).await
    }

    async fn emr_clusters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<EmrClusterSummary>, CallError> {
        critical::emr_clusters(self, region, token).await
    }

    async fn emr_cluster(
        &self,
        region: &str,
        cluster_id: &str,
    ) -> Result<EmrClusterDetails, CallError> {
        critical::emr_cluster(self, region, cluster_id).await
    }

    async fn emr_primary_instances(
        &self,
        region: &str,
        cluster_id: &str,
        collection: EmrInstanceCollection,
        token: Option<String>,
    ) -> Result<Page<EmrInstance>, CallError> {
        critical::emr_primary_instances(self, region, cluster_id, collection, token).await
    }

    async fn emr_block_public_access(
        &self,
        region: &str,
    ) -> Result<EmrBlockPublicAccess, CallError> {
        critical::emr_block_public_access(self, region).await
    }

    async fn msk_clusters(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<MskCluster>, CallError> {
        critical::msk_clusters(self, region, token).await
    }

    async fn sagemaker_notebook_names(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<String>, CallError> {
        critical::sagemaker_notebook_names(self, region, token).await
    }

    async fn sagemaker_notebook(
        &self,
        region: &str,
        name: &str,
    ) -> Result<SageMakerNotebookDetails, CallError> {
        critical::sagemaker_notebook(self, region, name).await
    }

    fn account_id(&self) -> &str {
        &self.account
    }
}

#[cfg(test)]
mod tests {

    use chrono::{TimeZone, Utc};

    use super::{AccessKey, ConsolePasswords, parse_report};

    #[test]
    fn the_credential_report_reads_the_root_row_and_password_users() {
        let report = parse_report(
            b"user,arn,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_2_active,access_key_2_last_rotated\n\
<root_account>,arn:aws:iam::111122223333:root,false,true,false,N/A,false,N/A\n\
priya,arn:aws:iam::111122223333:user/priya,true,true,true,2026-09-01T08:30:00+00:00,true,no_information\n",
        )
        .unwrap();
        assert!(report.root.mfa_active);
        assert!(!report.root.password_enabled);
        assert_eq!(report.console_passwords, ConsolePasswords::Present);
        assert_eq!(report.users.len(), 1);
        assert_eq!(report.users[0].name, "priya");
        assert!(report.users[0].password_enabled && report.users[0].mfa_active);
        assert_eq!(report.users[0].password_last_used, "not reported");
        let rotated = Utc.with_ymd_and_hms(2026, 9, 1, 8, 30, 0).unwrap();
        assert_eq!(
            report.users[0].access_keys,
            [AccessKey::Active(rotated), AccessKey::Unread]
        );
        assert!(!report.unread_rows);
        assert!(parse_report(b"user,arn\npriya,arn:aws:iam::111122223333:user/priya\n").is_none());
    }
}
