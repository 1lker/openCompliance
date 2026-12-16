//! The live [`Source`]: the official AWS SDK for Rust on rustls, reading with the role the
//! run assumed. Only read calls are made.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{Mutex, PoisonError},
};

use aws_config::{BehaviorVersion, Region, SdkConfig, timeout::TimeoutConfig};
use aws_sdk_ec2::operation::{
    describe_images::{DescribeImagesOutput, builders::DescribeImagesFluentBuilder},
    describe_network_interfaces::builders::DescribeNetworkInterfacesFluentBuilder,
    describe_security_group_rules::builders::DescribeSecurityGroupRulesFluentBuilder,
    describe_snapshots::{DescribeSnapshotsOutput, builders::DescribeSnapshotsFluentBuilder},
    describe_volumes::{DescribeVolumesOutput, builders::DescribeVolumesFluentBuilder},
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
use aws_sdk_sts::{config::Credentials, error::ProvideErrorMetadata};
use aws_smithy_http_client::{
    Builder,
    tls::{Provider as TlsProvider, rustls_provider::CryptoMode},
};

use super::{
    Config,
    essential_eight_constants::GUARDDUTY_LIST_MAX_RESULTS,
    source::{
        AccountSummary, AgentBrowserDetails, AgentBrowserSummary, AgentCodeInterpreterDetails,
        AgentCodeInterpreterSummary, AgentGatewayDetails, AgentGatewaySummary, AgentRuntimeDetails,
        AgentRuntimeSummary, Analyzer, AnalyzerKind, AnalyzerStatus, AtRest, Authorization,
        BackupJob, BackupPlan, BackupSelection, BackupVaultDetails, BlockPublicAccess, CallError,
        ClassicLoadBalancer, CloudWatchCompositeAlarm, CloudWatchMetricAlarm, CodeBuildBatch,
        ConfigRecorder, ConfigState, ConsolePasswords, CredentialReport, CredentialRow, DaxCluster,
        DbInstance, DbResource, DmsReplicationInstance, Domain, DomainDetails, Ec2Instance,
        ElbTarget, ElbV2LoadBalancer, ElbV2TargetGroup, EmrBlockPublicAccess, EmrClusterDetails,
        EmrClusterSummary, EmrInstance, EmrInstanceCollection, FileSystem, FunctionUrl,
        GuardDutyCoverageResource, GuardDutyDetector, GuardDutyFinding, IdentityCenterAssignment,
        IdentityCenterCustomerManagedPolicyRef, IdentityCenterGroup, IdentityCenterGroupMembership,
        IdentityCenterInstance, IdentityCenterInstanceDetails, IdentityCenterManagedPolicy,
        IdentityCenterPermissionSet, IdentityCenterUser, InlinePolicy, InspectorAccountStatus,
        InspectorConfiguration, InspectorCoveredResource, InspectorFinding, LaunchConfiguration,
        LogEventsPage, LogGroup, LogMetricFilter, LogSubscriptionFilter, ManagedInstance,
        ManagedPolicy, ManagementEvents, MskCluster, NetworkInterface, Page, PasswordPolicy,
        PolicyRead, PolicyResource, Principal, ProtectedResource, PublicAccessBlock,
        RecorderLastStatus, RecoveryPoint, RedshiftCluster, RegionalService, ReplicationGroup,
        RestoreJob, S3Bucket, S3BucketAclRead, S3BucketPolicyRead, S3BucketPolicyStatusRead,
        S3BucketPublicAccessBlockRead, S3BucketVersioningRead, S3ObjectLockRead,
        SageMakerNotebookDetails, SecurityAlternateContact, SecurityGroupRule,
        SecurityHubControlStatus, SecurityHubRuntimeFinding, SecurityHubThreatFinding, Snapshots,
        Source, SsmAssociation, SsmComplianceItem, StandardStatus, Trail, TrailStatus,
        UserCredentials, Volume, Workgroup,
    },
};
use crate::oidc_provider::REQUEST_TIMEOUT;

mod account;
mod cloudwatch_server_logs;
mod critical;
mod elb;
mod essential_eight;
mod identity_center;
pub(super) mod inventory;
mod log_protection;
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

/// Credentials of one run, checked against the configured account.
pub struct Session {
    config: SdkConfig,
    account: String,
    home_region: String,
    http: reqwest::Client,
    identity_center_probe_targets: ProbeTargetCache,
    agentcore_unavailable_regions: Mutex<HashSet<String>>,
}

impl Session {
    /// Loads the source credentials, assumes the configured role (again for every run) and
    /// confirms the account before anything is read.
    pub async fn open(config: &Config) -> Result<Self, SessionError> {
        let mut loader = aws_config::defaults(BehaviorVersion::latest())
            .http_client(
                Builder::new()
                    .tls_provider(TlsProvider::Rustls(CryptoMode::Ring))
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
                .ok_or(SessionError::NoRegion)?;
            base = base
                .to_builder()
                .region(Region::new(region.clone()))
                .build();
        }
        let config_for_reads = match &config.role {
            None => base,
            Some(role) => {
                let sts = aws_sdk_sts::Client::new(&base);
                let assumed = sts
                    .assume_role()
                    .role_arn(&role.arn)
                    .external_id(&role.external_id)
                    .role_session_name(config.session_name())
                    .send()
                    .await
                    .map_err(|error| SessionError::AssumeRole(classify(&error)))?;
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
        })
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
            .filter_map(|region| region.region_name().map(str::to_owned))
            .collect();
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
}

impl Probe {
    /// The probe of an action; None for an action no probe reads, which Verify connection
    /// reports as not granted.
    fn of(action: &str) -> Option<Self> {
        Some(match action {
            "s3:GetAccountPublicAccessBlock" => Self::AccountPublicAccessBlock,
            "ec2:DescribeRegions" => Self::Regions,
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
                    .or_else(|| critical::CriticalProbe::of(action).map(Self::Critical));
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
        if record.get(user) == Some(b"<root_account>".as_slice()) {
            root = Some(CredentialRow {
                // The report says not_supported for a root user that has a password; only
                // false shows a root user without one.
                password_enabled: record
                    .get(password)
                    .is_none_or(|value| !value.eq_ignore_ascii_case(b"false")),
                mfa_active: flag(mfa),
                access_key_1_active: flag(key_1),
                access_key_2_active: flag(key_2),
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

/// A DB instance. One without its identifier is unreadable; a missing PubliclyAccessible,
/// engine or encryption state is kept unknown, never false.
fn listed_instance(instance: &aws_sdk_rds::types::DbInstance) -> Result<DbInstance, CallError> {
    Ok(DbInstance {
        id: named(instance.db_instance_identifier())?,
        engine: reported(instance.engine()),
        cluster: reported(instance.db_cluster_identifier()),
        publicly_accessible: instance.publicly_accessible(),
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
        at_rest: at_rest(snapshot.storage_encryption_type(), snapshot.encrypted()),
    })
}

fn listed_cluster_snapshot(
    snapshot: &aws_sdk_rds::types::DbClusterSnapshot,
) -> Result<DbResource, CallError> {
    Ok(DbResource {
        id: named(snapshot.db_cluster_snapshot_identifier())?,
        engine: reported(snapshot.engine()),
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
        resources::policy(&self.regional(region), kind, resource).await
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

    async fn sso_instances(
        &self,
        region: &str,
        token: Option<String>,
    ) -> Result<Page<IdentityCenterInstance>, CallError> {
        identity_center::sso_instances(self, region, token).await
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
    use aws_sdk_config::types::RecorderStatus;

    use aws_sdk_cloudtrail::{
        operation::get_trail_status::GetTrailStatusOutput, types::Trail as ListedTrail,
    };

    use super::{
        BlockPublicAccess, CallError, ConsolePasswords, DescribeImagesOutput,
        DescribeSnapshotsOutput, DescribeVolumesOutput, EC2_PAGE, NETWORK_INTERFACES_PAGE,
        PROBE_NAME, Page, Probe, ProbeTargetCache, RDS_PAGE, RecorderLastStatus,
        SECURITY_GROUP_RULES_PAGE, Volume, authorization_page, block_state,
        cluster_snapshot_restore, db_cluster_snapshot_attributes_probe, db_cluster_snapshots_page,
        db_cluster_snapshots_probe, db_clusters_page, db_clusters_probe, db_instances_page,
        db_instances_probe, db_snapshot_attributes_probe, db_snapshots_page, db_snapshots_probe,
        granted_by_dry_run, granted_by_not_found, group_interfaces_page, group_rule,
        identity_center, images_dry_run, last_status, listed_cluster, listed_cluster_snapshot,
        listed_instance, listed_snapshot, listed_trail, listed_volume, network_interfaces_dry_run,
        parse_report, public_images_listing, public_images_page, public_snapshots_listing,
        public_snapshots_page, security_group_rules_dry_run, security_group_rules_page,
        snapshot_restore, snapshots_dry_run, trail_status, url_decoded, volumes_dry_run,
        volumes_listing, volumes_page,
    };
    use crate::aws_connector::{
        rules,
        source::{AtRest, Authorization, Snapshots},
    };

    /// An RDS client that builds requests and never sends one.
    fn rds_client() -> aws_sdk_rds::Client {
        aws_sdk_rds::Client::from_conf(
            aws_sdk_rds::Config::builder()
                .behavior_version(aws_sdk_rds::config::BehaviorVersion::latest())
                .region(aws_sdk_rds::config::Region::new("us-east-1"))
                .build(),
        )
    }

    /// The RDS listings a test pages through ask for the largest page RDS documents, pass the
    /// marker on, ask only for the account's own snapshots, and narrow DB clusters to an engine
    /// only when one is named.
    #[test]
    fn rds_listings_ask_for_the_page_size_rds_documents() {
        use aws_sdk_rds::types::Filter;
        let client = rds_client();
        let instances = db_instances_page(&client, Some("page-2".to_owned()));
        assert_eq!(*instances.as_input().get_max_records(), Some(RDS_PAGE));
        assert_eq!(instances.as_input().get_marker().as_deref(), Some("page-2"));
        assert!(instances.as_input().get_filters().is_none());
        let clusters = db_clusters_page(&client, None, None);
        assert_eq!(*clusters.as_input().get_max_records(), Some(RDS_PAGE));
        assert!(clusters.as_input().get_filters().is_none());
        assert!(clusters.as_input().get_marker().is_none());
        let next_clusters = db_clusters_page(&client, None, Some("page-2".to_owned()));
        assert_eq!(
            next_clusters.as_input().get_marker().as_deref(),
            Some("page-2")
        );
        let docdb = db_clusters_page(&client, Some("docdb"), None);
        assert_eq!(
            *docdb.as_input().get_filters(),
            Some(vec![
                Filter::builder().name("engine").values("docdb").build()
            ])
        );
        let mixed = db_snapshots_page(
            &client,
            Snapshots::AutomatedAndManual,
            Some("page-4".to_owned()),
        );
        assert_eq!(*mixed.as_input().get_max_records(), Some(RDS_PAGE));
        assert!(mixed.as_input().get_snapshot_type().is_none());
        assert_eq!(mixed.as_input().get_marker().as_deref(), Some("page-4"));
        let manual = db_snapshots_page(&client, Snapshots::Manual, Some("page-5".to_owned()));
        assert_eq!(*manual.as_input().get_max_records(), Some(RDS_PAGE));
        assert_eq!(manual.as_input().get_marker().as_deref(), Some("page-5"));
        assert_eq!(
            manual.as_input().get_snapshot_type().as_deref(),
            Some("manual")
        );
        assert!(manual.as_input().get_include_shared().is_none());
        assert!(manual.as_input().get_include_public().is_none());
        let every = db_cluster_snapshots_page(&client, Snapshots::AutomatedAndManual, None);
        assert_eq!(*every.as_input().get_max_records(), Some(RDS_PAGE));
        assert!(every.as_input().get_snapshot_type().is_none());
        assert!(every.as_input().get_filters().is_none());
        assert!(every.as_input().get_include_shared().is_none());
        assert!(every.as_input().get_include_public().is_none());
        let manual_clusters =
            db_cluster_snapshots_page(&client, Snapshots::Manual, Some("page-3".to_owned()));
        assert_eq!(
            manual_clusters.as_input().get_snapshot_type().as_deref(),
            Some("manual")
        );
        assert!(manual_clusters.as_input().get_filters().is_none());
        assert_eq!(
            manual_clusters.as_input().get_marker().as_deref(),
            Some("page-3")
        );
    }

    /// Every RDS probe of Verify connection names one resource that is not expected to exist
    /// and sets no filter or page, so an allowed probe reads nothing.
    #[test]
    fn every_rds_probe_names_one_resource_and_lists_nothing() {
        let client = rds_client();
        let instances = db_instances_probe(&client);
        assert_eq!(
            instances.as_input().get_db_instance_identifier().as_deref(),
            Some(PROBE_NAME)
        );
        assert!(instances.as_input().get_filters().is_none());
        assert!(instances.as_input().get_max_records().is_none());
        let clusters = db_clusters_probe(&client);
        assert_eq!(
            clusters.as_input().get_db_cluster_identifier().as_deref(),
            Some(PROBE_NAME)
        );
        assert!(clusters.as_input().get_filters().is_none());
        assert!(clusters.as_input().get_max_records().is_none());
        let snapshots = db_snapshots_probe(&client);
        assert_eq!(
            snapshots.as_input().get_db_snapshot_identifier().as_deref(),
            Some(PROBE_NAME)
        );
        assert!(snapshots.as_input().get_filters().is_none());
        assert!(snapshots.as_input().get_max_records().is_none());
        assert_eq!(
            db_snapshot_attributes_probe(&client)
                .as_input()
                .get_db_snapshot_identifier()
                .as_deref(),
            Some(PROBE_NAME)
        );
        let cluster_snapshots = db_cluster_snapshots_probe(&client);
        assert_eq!(
            cluster_snapshots
                .as_input()
                .get_db_cluster_snapshot_identifier()
                .as_deref(),
            Some(PROBE_NAME)
        );
        assert!(cluster_snapshots.as_input().get_filters().is_none());
        assert!(cluster_snapshots.as_input().get_max_records().is_none());
        assert_eq!(
            db_cluster_snapshot_attributes_probe(&client)
                .as_input()
                .get_db_cluster_snapshot_identifier()
                .as_deref(),
            Some(PROBE_NAME)
        );
    }

    /// An RDS probe is granted only by the not found error its operation documents, or by a
    /// success. A refusal, the one RDS documents as NotAuthorized included, names the missing
    /// permission; throttling stays throttling; any other answer, an answer with no code
    /// included, and the not found error of another operation do not prove the permission.
    #[test]
    fn an_rds_probe_is_granted_only_by_its_not_found_answer() {
        use aws_sdk_rds::{
            error::ErrorMetadata,
            operation::describe_db_instances::{
                DescribeDBInstancesError, DescribeDbInstancesOutput,
            },
        };
        let answer = |code: &str| {
            Err::<DescribeDbInstancesOutput, _>(DescribeDBInstancesError::generic(
                ErrorMetadata::builder().code(code).build(),
            ))
        };
        let probe = Probe::DbInstances;
        assert_eq!(
            granted_by_not_found(answer("DBInstanceNotFound"), probe),
            Ok(())
        );
        assert_eq!(
            granted_by_not_found(
                Ok::<_, DescribeDBInstancesError>(DescribeDbInstancesOutput::builder().build()),
                probe
            ),
            Ok(())
        );
        for code in [
            "AccessDenied",
            "AccessDeniedException",
            "NotAuthorized",
            "UnrecognizedClientException",
            "OptInRequired",
        ] {
            assert_eq!(
                granted_by_not_found(answer(code), probe),
                Err(CallError::Denied),
                "{code}"
            );
        }
        for code in ["Throttling", "ThrottlingException"] {
            assert_eq!(
                granted_by_not_found(answer(code), probe),
                Err(CallError::Throttled),
                "{code}"
            );
        }
        for code in [
            "ServiceUnavailable",
            "InternalFailure",
            "InvalidParameterValue",
            "ValidationError",
            "ExpiredTokenException",
            "MissingAuthenticationToken",
            "DBClusterNotFoundFault",
            "DBSnapshotNotFound",
            "DBClusterSnapshotNotFoundFault",
        ] {
            assert_eq!(
                granted_by_not_found(answer(code), probe),
                Err(CallError::Unavailable),
                "{code}"
            );
        }
        // An error with no code, as a timeout or a dispatch failure gives.
        assert_eq!(
            granted_by_not_found(
                Err::<DescribeDbInstancesOutput, _>(DescribeDBInstancesError::generic(
                    ErrorMetadata::builder().build()
                )),
                probe
            ),
            Err(CallError::Unavailable)
        );
        // The not found error of another service's probe grants nothing.
        assert_eq!(
            granted_by_not_found(answer("DBInstanceNotFound"), Probe::Volumes),
            Err(CallError::Unavailable)
        );
    }

    /// Every RDS action a rule names is probed, and each probe knows the not found error its
    /// own operation documents.
    #[test]
    fn each_rds_probe_names_the_not_found_error_its_operation_documents() {
        for (action, code) in [
            ("rds:DescribeDBInstances", "DBInstanceNotFound"),
            ("rds:DescribeDBClusters", "DBClusterNotFoundFault"),
            ("rds:DescribeDBSnapshots", "DBSnapshotNotFound"),
            ("rds:DescribeDBSnapshotAttributes", "DBSnapshotNotFound"),
            (
                "rds:DescribeDBClusterSnapshots",
                "DBClusterSnapshotNotFoundFault",
            ),
            (
                "rds:DescribeDBClusterSnapshotAttributes",
                "DBClusterSnapshotNotFoundFault",
            ),
        ] {
            assert_eq!(
                Probe::of(action).and_then(Probe::not_found),
                Some(code),
                "{action}"
            );
        }
        for action in rules::ALL
            .iter()
            .flat_map(|rule| rule.permissions.iter().copied())
            .filter(|action| action.starts_with("rds:"))
        {
            assert!(
                Probe::of(action).and_then(Probe::not_found).is_some(),
                "{action}"
            );
        }
        for action in [
            "ec2:DescribeVolumes",
            "cloudtrail:GetTrailStatus",
            "guardduty:GetDetector",
        ] {
            assert_eq!(
                Probe::of(action).and_then(Probe::not_found),
                None,
                "{action}"
            );
        }
    }

    /// RDS fields AWS may leave out stay unknown, never public, private or unencrypted: a
    /// resource without its identifier is unreadable, and an attribute answer without the
    /// restore attribute is no answer.
    #[test]
    fn rds_fields_that_are_missing_are_unknown_not_safe() {
        use aws_sdk_rds::{
            operation::{
                describe_db_cluster_snapshot_attributes::DescribeDbClusterSnapshotAttributesOutput,
                describe_db_snapshot_attributes::DescribeDbSnapshotAttributesOutput,
            },
            types::{
                DbClusterSnapshot, DbClusterSnapshotAttribute, DbClusterSnapshotAttributesResult,
                DbInstance, DbSnapshot, DbSnapshotAttribute, DbSnapshotAttributesResult,
                StorageEncryptionType,
            },
        };
        let instance = listed_instance(
            &DbInstance::builder()
                .db_instance_identifier("orders")
                .engine("postgres")
                .storage_encrypted(false)
                .storage_encryption_type(StorageEncryptionType::from("sse-rds"))
                .build(),
        )
        .unwrap();
        assert_eq!(instance.publicly_accessible, None);
        assert_eq!(
            instance.at_rest,
            AtRest {
                encryption_type: Some("sse-rds".to_owned()),
                encrypted: Some(false),
            }
        );
        assert_eq!(
            listed_instance(&DbInstance::builder().publicly_accessible(false).build()),
            Err(CallError::Unavailable)
        );
        let snapshot =
            listed_snapshot(&DbSnapshot::builder().db_snapshot_identifier("s1").build()).unwrap();
        assert_eq!(
            snapshot.at_rest,
            AtRest {
                encryption_type: None,
                encrypted: None,
            }
        );
        assert_eq!(
            listed_cluster_snapshot(&DbClusterSnapshot::builder().engine("aurora-mysql").build()),
            Err(CallError::Unavailable)
        );

        let restore = |values: &[&str]| {
            let mut attribute = DbSnapshotAttribute::builder().attribute_name("restore");
            for value in values {
                attribute = attribute.attribute_values(*value);
            }
            DescribeDbSnapshotAttributesOutput::builder()
                .db_snapshot_attributes_result(
                    DbSnapshotAttributesResult::builder()
                        .db_snapshot_identifier("s1")
                        .db_snapshot_attributes(attribute.build())
                        .build(),
                )
                .build()
        };
        assert_eq!(
            snapshot_restore(&restore(&["all", "111122223333"])),
            Some(vec!["all".to_owned(), "111122223333".to_owned()])
        );
        assert_eq!(snapshot_restore(&restore(&[])), Some(Vec::new()));
        assert_eq!(
            snapshot_restore(&DescribeDbSnapshotAttributesOutput::builder().build()),
            None
        );
        let other_attribute = DescribeDbClusterSnapshotAttributesOutput::builder()
            .db_cluster_snapshot_attributes_result(
                DbClusterSnapshotAttributesResult::builder()
                    .db_cluster_snapshot_attributes(
                        DbClusterSnapshotAttribute::builder()
                            .attribute_name("copy")
                            .attribute_values("all")
                            .build(),
                    )
                    .build(),
            )
            .build();
        assert_eq!(cluster_snapshot_restore(&other_attribute), None);
    }

    /// Each RDS converter carries what RDS answers into what the tests judge: the identifier,
    /// the engine, the cluster of an instance, public access, the encryption type and the
    /// encryption flag, where each kind names its flag differently (StorageEncrypted on
    /// instances, clusters and cluster snapshots, Encrypted on DB snapshots).
    #[test]
    fn rds_responses_carry_their_identifier_engine_and_encryption_into_the_listing() {
        use aws_sdk_rds::types::{
            DbCluster, DbClusterSnapshot, DbInstance, DbSnapshot, StorageEncryptionType,
        };
        let kind = |value: &str| StorageEncryptionType::from(value);
        let instance = listed_instance(
            &DbInstance::builder()
                .db_instance_identifier("orders")
                .engine("postgres")
                .db_cluster_identifier("billing")
                .publicly_accessible(true)
                .storage_encrypted(true)
                .storage_encryption_type(kind("sse-kms"))
                .build(),
        )
        .unwrap();
        assert_eq!(instance.id, "orders");
        assert_eq!(instance.engine.as_deref(), Some("postgres"));
        assert_eq!(instance.cluster.as_deref(), Some("billing"));
        assert_eq!(instance.publicly_accessible, Some(true));
        assert_eq!(
            instance.at_rest,
            AtRest {
                encryption_type: Some("sse-kms".to_owned()),
                encrypted: Some(true),
            }
        );
        let private = listed_instance(
            &DbInstance::builder()
                .db_instance_identifier("reports")
                .publicly_accessible(false)
                .build(),
        )
        .unwrap();
        assert_eq!(private.publicly_accessible, Some(false));
        assert_eq!(private.cluster, None);
        let blank = listed_instance(
            &DbInstance::builder()
                .db_instance_identifier("blank")
                .db_cluster_identifier("")
                .build(),
        )
        .unwrap();
        assert_eq!(blank.cluster, None);

        let cluster = listed_cluster(
            &DbCluster::builder()
                .db_cluster_identifier("billing")
                .engine("aurora-postgresql")
                .storage_encrypted(false)
                .storage_encryption_type(kind("sse-rds"))
                .build(),
        )
        .unwrap();
        assert_eq!(cluster.id, "billing");
        assert_eq!(cluster.engine.as_deref(), Some("aurora-postgresql"));
        assert_eq!(
            cluster.at_rest,
            AtRest {
                encryption_type: Some("sse-rds".to_owned()),
                encrypted: Some(false),
            }
        );
        let unreported = DbCluster::builder().db_cluster_identifier("bare").build();
        let bare = listed_cluster(&unreported).unwrap();
        assert_eq!(bare.engine, None);
        assert_eq!(
            bare.at_rest,
            AtRest {
                encryption_type: None,
                encrypted: None,
            }
        );

        let snapshot = listed_snapshot(
            &DbSnapshot::builder()
                .db_snapshot_identifier("orders-manual")
                .engine("mysql")
                .encrypted(true)
                .storage_encryption_type(kind("sse-kms"))
                .build(),
        )
        .unwrap();
        assert_eq!(snapshot.id, "orders-manual");
        assert_eq!(snapshot.engine.as_deref(), Some("mysql"));
        assert_eq!(
            snapshot.at_rest,
            AtRest {
                encryption_type: Some("sse-kms".to_owned()),
                encrypted: Some(true),
            }
        );

        let cluster_snapshot = listed_cluster_snapshot(
            &DbClusterSnapshot::builder()
                .db_cluster_snapshot_identifier("billing-manual")
                .engine("aurora-mysql")
                .storage_encrypted(false)
                .storage_encryption_type(kind("none"))
                .build(),
        )
        .unwrap();
        assert_eq!(cluster_snapshot.id, "billing-manual");
        assert_eq!(cluster_snapshot.engine.as_deref(), Some("aurora-mysql"));
        assert_eq!(
            cluster_snapshot.at_rest,
            AtRest {
                encryption_type: Some("none".to_owned()),
                encrypted: Some(false),
            }
        );
    }

    /// A resource RDS lists without an identifier, or with an empty one, makes the page
    /// unreadable on every kind; it is never listed under no name.
    #[test]
    fn an_rds_resource_without_an_identifier_is_unreadable() {
        use aws_sdk_rds::types::{DbCluster, DbClusterSnapshot, DbInstance, DbSnapshot};
        assert_eq!(
            listed_instance(&DbInstance::builder().db_instance_identifier("").build()),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            listed_cluster(&DbCluster::builder().engine("docdb").build()),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            listed_cluster(&DbCluster::builder().db_cluster_identifier("").build()),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            listed_snapshot(&DbSnapshot::builder().engine("mysql").build()),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            listed_snapshot(&DbSnapshot::builder().db_snapshot_identifier("").build()),
            Err(CallError::Unavailable)
        );
        let unnamed = DbClusterSnapshot::builder()
            .db_cluster_snapshot_identifier("")
            .build();
        assert_eq!(
            listed_cluster_snapshot(&unnamed),
            Err(CallError::Unavailable)
        );
    }

    /// The restore attribute is found by its name among the snapshot's attributes and its
    /// values are kept whole, `all` and account IDs alike; an answer without it, or with only
    /// another attribute, is no answer, on a DB snapshot and on a DB cluster snapshot.
    #[test]
    fn rds_restore_attributes_are_found_by_name_and_kept_whole() {
        use aws_sdk_rds::{
            operation::{
                describe_db_cluster_snapshot_attributes::DescribeDbClusterSnapshotAttributesOutput,
                describe_db_snapshot_attributes::DescribeDbSnapshotAttributesOutput,
            },
            types::{
                DbClusterSnapshotAttribute, DbClusterSnapshotAttributesResult, DbSnapshotAttribute,
                DbSnapshotAttributesResult,
            },
        };
        type Attributes<'a> = Vec<(&'a str, Vec<&'a str>)>;
        fn db_answer(attributes: Attributes) -> DescribeDbSnapshotAttributesOutput {
            let mut result = DbSnapshotAttributesResult::builder().db_snapshot_identifier("s1");
            for (name, values) in &attributes {
                let mut attribute = DbSnapshotAttribute::builder().attribute_name(*name);
                for value in values {
                    attribute = attribute.attribute_values(*value);
                }
                result = result.db_snapshot_attributes(attribute.build());
            }
            DescribeDbSnapshotAttributesOutput::builder()
                .db_snapshot_attributes_result(result.build())
                .build()
        }
        fn cluster_answer(attributes: Attributes) -> DescribeDbClusterSnapshotAttributesOutput {
            let mut result =
                DbClusterSnapshotAttributesResult::builder().db_cluster_snapshot_identifier("c1");
            for (name, values) in &attributes {
                let mut attribute = DbClusterSnapshotAttribute::builder().attribute_name(*name);
                for value in values {
                    attribute = attribute.attribute_values(*value);
                }
                result = result.db_cluster_snapshot_attributes(attribute.build());
            }
            DescribeDbClusterSnapshotAttributesOutput::builder()
                .db_cluster_snapshot_attributes_result(result.build())
                .build()
        }
        let partner = "444455556666";
        let copy = ("copy", vec![partner]);
        let shared = ("restore", vec!["all", partner]);
        let kept = Some(vec!["all".to_owned(), partner.to_owned()]);

        assert_eq!(snapshot_restore(&db_answer(vec![shared.clone()])), kept);
        assert_eq!(
            snapshot_restore(&db_answer(vec![copy.clone(), shared.clone()])),
            kept
        );
        assert_eq!(
            snapshot_restore(&db_answer(vec![("restore", Vec::new())])),
            Some(Vec::new())
        );
        assert_eq!(snapshot_restore(&db_answer(vec![copy.clone()])), None);
        assert_eq!(snapshot_restore(&db_answer(vec![])), None);

        assert_eq!(
            cluster_snapshot_restore(&cluster_answer(vec![shared.clone()])),
            kept
        );
        assert_eq!(
            cluster_snapshot_restore(&cluster_answer(vec![copy.clone(), shared.clone()])),
            kept
        );
        assert_eq!(
            cluster_snapshot_restore(&cluster_answer(vec![("restore", Vec::new())])),
            Some(Vec::new())
        );
        assert_eq!(
            cluster_snapshot_restore(&cluster_answer(vec![copy.clone()])),
            None
        );
        assert_eq!(cluster_snapshot_restore(&cluster_answer(vec![])), None);
    }

    /// An engine RDS leaves empty is not reported, on a DB instance, a DB cluster, a DB snapshot
    /// and a DB cluster snapshot alike, so no test reads it as an engine.
    #[test]
    fn an_empty_rds_engine_is_not_reported() {
        use aws_sdk_rds::types::{DbCluster, DbClusterSnapshot, DbInstance, DbSnapshot};
        let engine = |engine: &str| {
            [
                listed_instance(
                    &DbInstance::builder()
                        .db_instance_identifier("orders")
                        .engine(engine)
                        .build(),
                )
                .unwrap()
                .engine,
                listed_cluster(
                    &DbCluster::builder()
                        .db_cluster_identifier("billing")
                        .engine(engine)
                        .build(),
                )
                .unwrap()
                .engine,
                listed_snapshot(
                    &DbSnapshot::builder()
                        .db_snapshot_identifier("orders-manual")
                        .engine(engine)
                        .build(),
                )
                .unwrap()
                .engine,
                listed_cluster_snapshot(
                    &DbClusterSnapshot::builder()
                        .db_cluster_snapshot_identifier("billing-manual")
                        .engine(engine)
                        .build(),
                )
                .unwrap()
                .engine,
            ]
        };
        assert_eq!(engine(""), [None, None, None, None]);
        assert_eq!(
            engine("docdb"),
            [
                Some("docdb".to_owned()),
                Some("docdb".to_owned()),
                Some("docdb".to_owned()),
                Some("docdb".to_owned()),
            ]
        );
    }

    /// A client that builds requests and never sends one.
    fn ec2_client() -> aws_sdk_ec2::Client {
        aws_sdk_ec2::Client::from_conf(
            aws_sdk_ec2::Config::builder()
                .behavior_version(aws_sdk_ec2::config::BehaviorVersion::latest())
                .region(aws_sdk_ec2::config::Region::new("us-east-1"))
                .build(),
        )
    }

    /// EC2 fields AWS may leave out are unreadable, never read as an outbound rule or a
    /// detached volume, and a block public access state EC2 does not document is unknown.
    #[test]
    fn ec2_fields_that_are_missing_are_unreadable_not_safe() {
        use aws_sdk_ec2::types::{SecurityGroupRule, Volume, VolumeAttachment, VolumeState};
        let rule = SecurityGroupRule::builder()
            .group_id("sg-0a1b2c3d4e5f60718")
            .security_group_rule_id("sgr-0123456789abcdef0")
            .is_egress(false)
            .ip_protocol("tcp")
            .from_port(22)
            .to_port(22)
            .cidr_ipv4("0.0.0.0/0")
            .build();
        let read = group_rule(&rule).unwrap();
        assert!(!read.egress);
        assert_eq!(read.from_port, Some(22));
        // The rule names its peer, so only the missing direction can make it unreadable.
        assert_eq!(
            group_rule(
                &SecurityGroupRule::builder()
                    .group_id("sg-1")
                    .ip_protocol("tcp")
                    .cidr_ipv4("0.0.0.0/0")
                    .build()
            ),
            Err(CallError::Unavailable)
        );
        let volume = Volume::builder()
            .volume_id("vol-0f1e2d3c4b5a69788")
            .state(VolumeState::InUse)
            .attachments(
                VolumeAttachment::builder()
                    .instance_id("i-0123456789abcdef0")
                    .build(),
            )
            .build();
        let read = listed_volume(&volume).unwrap();
        assert!(read.in_use);
        assert_eq!(read.encrypted, None);
        assert_eq!(read.instances, vec!["i-0123456789abcdef0".to_owned()]);
        assert_eq!(
            listed_volume(&Volume::builder().volume_id("vol-1").encrypted(true).build()),
            Err(CallError::Unavailable)
        );
        assert_eq!(
            block_state(Some("block-all-sharing")),
            BlockPublicAccess::BlockAllSharing
        );
        assert_eq!(block_state(Some("unblocked")), BlockPublicAccess::Unblocked);
        assert_eq!(
            block_state(Some("block-some-sharing")),
            BlockPublicAccess::Unknown("block-some-sharing".to_owned())
        );
        assert_eq!(
            block_state(None),
            BlockPublicAccess::Unknown("none".to_owned())
        );
    }

    /// The EC2 listings a test pages through ask for the page size EC2 documents, pass NextToken
    /// on, and never combine resource IDs with pagination.
    #[test]
    fn ec2_listings_ask_for_the_page_size_ec2_documents() {
        let client = ec2_client();
        let rules = security_group_rules_page(&client, Some("page-2".to_owned()));
        assert_eq!(
            *rules.as_input().get_max_results(),
            Some(SECURITY_GROUP_RULES_PAGE)
        );
        assert_eq!(rules.as_input().get_next_token().as_deref(), Some("page-2"));
        let interfaces = group_interfaces_page(&client, "sg-0a1b2c3d4e5f60718", None);
        assert_eq!(
            *interfaces.as_input().get_max_results(),
            Some(NETWORK_INTERFACES_PAGE)
        );
        // EC2 refuses MaxResults together with network interface IDs.
        assert!(interfaces.as_input().get_network_interface_ids().is_none());

        // DescribeVolumes, DescribeSnapshots and DescribeImages ask for EC2_PAGE (1000) per the
        // EC2 Developer Guide pagination page, forward NextToken, and leave resource IDs unset.
        let first_volumes = volumes_page(&client, None);
        assert_eq!(*first_volumes.as_input().get_max_results(), Some(EC2_PAGE));
        assert!(first_volumes.as_input().get_next_token().is_none());
        assert!(first_volumes.as_input().get_volume_ids().is_none());
        let next_volumes = volumes_page(&client, Some("vol-page-2".to_owned()));
        assert_eq!(*next_volumes.as_input().get_max_results(), Some(EC2_PAGE));
        assert_eq!(
            next_volumes.as_input().get_next_token().as_deref(),
            Some("vol-page-2")
        );

        let snapshots = public_snapshots_page(&client, Some("snap-page-2".to_owned()));
        assert_eq!(*snapshots.as_input().get_max_results(), Some(EC2_PAGE));
        assert_eq!(
            snapshots.as_input().get_next_token().as_deref(),
            Some("snap-page-2")
        );
        assert_eq!(
            snapshots.as_input().get_owner_ids().as_deref(),
            Some(&["self".to_owned()][..])
        );
        assert_eq!(
            snapshots.as_input().get_restorable_by_user_ids().as_deref(),
            Some(&["all".to_owned()][..])
        );
        assert!(snapshots.as_input().get_snapshot_ids().is_none());

        let images = public_images_page(&client, Some("ami-page-2".to_owned()));
        assert_eq!(*images.as_input().get_max_results(), Some(EC2_PAGE));
        assert_eq!(
            images.as_input().get_next_token().as_deref(),
            Some("ami-page-2")
        );
        assert_eq!(
            images.as_input().get_owners().as_deref(),
            Some(&["self".to_owned()][..])
        );
        assert_eq!(
            images.as_input().get_executable_users().as_deref(),
            Some(&["all".to_owned()][..])
        );
        assert_eq!(*images.as_input().get_include_deprecated(), Some(true));
        assert_eq!(*images.as_input().get_include_disabled(), Some(true));
        assert!(images.as_input().get_image_ids().is_none());
    }

    /// DescribeVolumes, DescribeSnapshots and DescribeImages pages carry their items and
    /// NextToken into `Page`; an empty NextToken ends pagination, and a volume, snapshot or AMI
    /// without a non-empty ID leaves the page unreadable.
    #[test]
    fn ec2_volume_snapshot_and_ami_pages_decode_items_and_next_token() {
        use aws_sdk_ec2::types::{
            Image, Snapshot, Volume as Ec2Volume, VolumeAttachment, VolumeState,
        };

        let volumes_output = DescribeVolumesOutput::builder()
            .volumes(
                Ec2Volume::builder()
                    .volume_id("vol-0f1e2d3c4b5a69788")
                    .state(VolumeState::InUse)
                    .encrypted(true)
                    .attachments(
                        VolumeAttachment::builder()
                            .instance_id("i-0123456789abcdef0")
                            .build(),
                    )
                    .build(),
            )
            .next_token("vol-page-2")
            .build();
        assert_eq!(
            volumes_listing(&volumes_output),
            Ok(Page {
                items: vec![Volume {
                    id: "vol-0f1e2d3c4b5a69788".to_owned(),
                    in_use: true,
                    encrypted: Some(true),
                    instances: vec!["i-0123456789abcdef0".to_owned()],
                }],
                next: Some("vol-page-2".to_owned()),
            })
        );
        let last_volumes = DescribeVolumesOutput::builder().next_token("").build();
        assert_eq!(
            volumes_listing(&last_volumes),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        let empty_volume_id = DescribeVolumesOutput::builder()
            .volumes(
                Ec2Volume::builder()
                    .volume_id("")
                    .state(VolumeState::Available)
                    .build(),
            )
            .build();
        assert_eq!(
            volumes_listing(&empty_volume_id),
            Err(CallError::Unavailable)
        );

        let snapshots_output = DescribeSnapshotsOutput::builder()
            .snapshots(
                Snapshot::builder()
                    .snapshot_id("snap-0123456789abcdef0")
                    .build(),
            )
            .next_token("snap-page-2")
            .build();
        assert_eq!(
            public_snapshots_listing(&snapshots_output),
            Ok(Page {
                items: vec!["snap-0123456789abcdef0".to_owned()],
                next: Some("snap-page-2".to_owned()),
            })
        );
        let last_snapshots = DescribeSnapshotsOutput::builder().next_token("").build();
        assert_eq!(
            public_snapshots_listing(&last_snapshots),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        for invalid in [
            DescribeSnapshotsOutput::builder()
                .snapshots(Snapshot::builder().build())
                .build(),
            DescribeSnapshotsOutput::builder()
                .snapshots(Snapshot::builder().snapshot_id("").build())
                .build(),
        ] {
            assert_eq!(
                public_snapshots_listing(&invalid),
                Err(CallError::Unavailable)
            );
        }

        let images_output = DescribeImagesOutput::builder()
            .images(Image::builder().image_id("ami-0123456789abcdef0").build())
            .next_token("ami-page-2")
            .build();
        assert_eq!(
            public_images_listing(&images_output),
            Ok(Page {
                items: vec!["ami-0123456789abcdef0".to_owned()],
                next: Some("ami-page-2".to_owned()),
            })
        );
        let last_images = DescribeImagesOutput::builder().next_token("").build();
        assert_eq!(
            public_images_listing(&last_images),
            Ok(Page {
                items: Vec::new(),
                next: None,
            })
        );
        for invalid in [
            DescribeImagesOutput::builder()
                .images(Image::builder().build())
                .build(),
            DescribeImagesOutput::builder()
                .images(Image::builder().image_id("").build())
                .build(),
        ] {
            assert_eq!(public_images_listing(&invalid), Err(CallError::Unavailable));
        }
    }

    /// An EC2 probe sent with DryRun is granted only on DryRunOperation: a refusal names the
    /// missing permission, and any other answer, an answer with no code and a plain success
    /// included, does not prove the permission.
    #[test]
    fn an_ec2_probe_is_granted_only_by_dry_run_operation() {
        use aws_sdk_ec2::{
            error::ErrorMetadata,
            operation::describe_volumes::{DescribeVolumesError, DescribeVolumesOutput},
        };
        let answer = |code: &str| {
            Err::<DescribeVolumesOutput, _>(DescribeVolumesError::generic(
                ErrorMetadata::builder().code(code).build(),
            ))
        };
        assert_eq!(granted_by_dry_run(answer("DryRunOperation")), Ok(()));
        assert_eq!(
            granted_by_dry_run(answer("UnauthorizedOperation")),
            Err(CallError::Denied)
        );
        assert_eq!(
            granted_by_dry_run(answer("RequestLimitExceeded")),
            Err(CallError::Throttled)
        );
        assert_eq!(
            granted_by_dry_run(answer("InvalidParameterValue")),
            Err(CallError::Unavailable)
        );
        // An error with no code, as a timeout or a dispatch failure gives.
        assert_eq!(
            granted_by_dry_run(Err::<DescribeVolumesOutput, _>(
                DescribeVolumesError::generic(ErrorMetadata::builder().build())
            )),
            Err(CallError::Unavailable)
        );
        // EC2 answers a DryRun request with an error either way; a success is not that answer.
        assert_eq!(
            granted_by_dry_run(Ok::<_, DescribeVolumesError>(
                DescribeVolumesOutput::builder().build()
            )),
            Err(CallError::Unavailable)
        );
    }

    /// Every EC2 probe of Verify connection is a DryRun request with no filter, so EC2 checks
    /// the permission and reads no Region.
    #[test]
    fn every_ec2_probe_sends_dry_run_and_no_filter() {
        let client = ec2_client();
        macro_rules! bare_dry_run {
            ($request:expr) => {{
                let request = $request;
                let input = request.as_input();
                assert_eq!(*input.get_dry_run(), Some(true), "{}", stringify!($request));
                assert!(input.get_filters().is_none(), "{}", stringify!($request));
            }};
        }
        bare_dry_run!(security_group_rules_dry_run(&client));
        bare_dry_run!(network_interfaces_dry_run(&client));
        bare_dry_run!(volumes_dry_run(&client));
        bare_dry_run!(snapshots_dry_run(&client));
        bare_dry_run!(images_dry_run(&client));
    }

    /// IAM leaving out a policy's attachment count leaves it unknown, never zero.
    #[test]
    fn a_policy_without_its_attachment_count_is_not_read_as_unattached() {
        use aws_sdk_iam::{
            operation::get_account_authorization_details::GetAccountAuthorizationDetailsOutput,
            types::ManagedPolicyDetail,
        };
        let output = GetAccountAuthorizationDetailsOutput::builder()
            .policies(
                ManagedPolicyDetail::builder()
                    .arn("arn:aws:iam::111122223333:policy/ops")
                    .policy_name("ops")
                    .build(),
            )
            .build();
        let page = authorization_page(&output).unwrap();
        let Authorization::Policy(policy) = &page.items[0] else {
            panic!("{:?}", page.items[0]);
        };
        assert_eq!(policy.attachment_count, None);
    }

    /// Verify connection probes every required action a test calls; an action with no probe would
    /// show as refused on every account. Opt-in resource-scoped actions (`ssm:GetParameter`,
    /// `logs:FilterLogEvents`) are intentionally absent from the placeholder probe table and are
    /// probed only against configured workspace resources.
    #[test]
    fn every_action_a_test_calls_has_a_probe() {
        for rule in rules::ALL {
            for action in rule.permissions {
                if rules::is_opt_in_permission(action) {
                    assert_eq!(
                        Probe::of(action),
                        None,
                        "{}: opt-in {action} must not use a placeholder probe",
                        rule.id
                    );
                } else {
                    assert!(Probe::of(action).is_some(), "{}: {action}", rule.id);
                }
            }
        }
        assert_eq!(Probe::of("iam:CreateUser"), None);
    }

    /// IAM returns policy documents URL-encoded; a broken escape is unreadable, never a
    /// policy with no statements.
    #[test]
    fn a_policy_document_is_url_decoded_and_a_broken_escape_is_unreadable() {
        assert_eq!(
            url_decoded("%7B%22Statement%22%3A%5B%5D%7D").as_deref(),
            Some(r#"{"Statement":[]}"#)
        );
        assert_eq!(url_decoded("plain").as_deref(), Some("plain"));
        assert_eq!(url_decoded("%7"), None);
        assert_eq!(url_decoded("%+1"), None);
        assert_eq!(url_decoded("%FF"), None);
    }

    #[test]
    fn an_authorization_page_reads_principals_and_default_policy_versions() {
        use aws_sdk_iam::{
            operation::get_account_authorization_details::GetAccountAuthorizationDetailsOutput,
            types::{AttachedPolicy, ManagedPolicyDetail, PolicyDetail, PolicyVersion, UserDetail},
        };
        let output = GetAccountAuthorizationDetailsOutput::builder()
            .user_detail_list(
                UserDetail::builder()
                    .user_name("priya")
                    .group_list("admins")
                    .attached_managed_policies(
                        AttachedPolicy::builder()
                            .policy_arn("arn:aws:iam::aws:policy/AdministratorAccess")
                            .build(),
                    )
                    .user_policy_list(
                        PolicyDetail::builder()
                            .policy_name("reports")
                            .policy_document("%7B%7D")
                            .build(),
                    )
                    .build(),
            )
            .policies(
                ManagedPolicyDetail::builder()
                    .arn("arn:aws:iam::111122223333:policy/ops")
                    .policy_name("ops")
                    .attachment_count(2)
                    .policy_version_list(
                        PolicyVersion::builder()
                            .document("old")
                            .is_default_version(false)
                            .build(),
                    )
                    .policy_version_list(
                        PolicyVersion::builder()
                            .document("%7B%22Statement%22%3A%5B%5D%7D")
                            .is_default_version(true)
                            .build(),
                    )
                    .build(),
            )
            .is_truncated(true)
            .marker("next-page")
            .build();
        let page = authorization_page(&output).unwrap();
        assert_eq!(page.next.as_deref(), Some("next-page"));
        let Authorization::User(user) = &page.items[0] else {
            panic!("{:?}", page.items[0]);
        };
        assert_eq!(user.groups, vec!["admins".to_owned()]);
        assert_eq!(user.inline[0].document, "{}");
        let Authorization::Policy(policy) = &page.items[1] else {
            panic!("{:?}", page.items[1]);
        };
        assert_eq!(policy.document.as_deref(), Some(r#"{"Statement":[]}"#));
        // A truncated page without its marker is a gap, never the last page.
        let output = GetAccountAuthorizationDetailsOutput::builder()
            .is_truncated(true)
            .build();
        assert_eq!(authorization_page(&output), Err(CallError::Unavailable));
    }

    /// An inline policy without its name leaves the page unreadable, never read under an empty
    /// name that another policy could share.
    #[test]
    fn an_inline_policy_without_its_name_is_unreadable() {
        use aws_sdk_iam::{
            operation::get_account_authorization_details::GetAccountAuthorizationDetailsOutput,
            types::{PolicyDetail, RoleDetail},
        };
        for policy in [
            PolicyDetail::builder().policy_document("%7B%7D").build(),
            PolicyDetail::builder()
                .policy_name("")
                .policy_document("%7B%7D")
                .build(),
        ] {
            let output = GetAccountAuthorizationDetailsOutput::builder()
                .role_detail_list(
                    RoleDetail::builder()
                        .role_name("ops")
                        .role_policy_list(policy)
                        .build(),
                )
                .build();
            assert_eq!(authorization_page(&output), Err(CallError::Unavailable));
        }
    }

    /// An attached policy without its ARN leaves the page unreadable, never dropped: dropped,
    /// AdministratorAccess would vanish from the user it makes an administrator.
    #[test]
    fn an_attached_policy_without_its_arn_is_unreadable() {
        use aws_sdk_iam::{
            operation::get_account_authorization_details::GetAccountAuthorizationDetailsOutput,
            types::{AttachedPolicy, UserDetail},
        };
        for policy in [
            AttachedPolicy::builder()
                .policy_name("AdministratorAccess")
                .build(),
            AttachedPolicy::builder()
                .policy_name("AdministratorAccess")
                .policy_arn("")
                .build(),
        ] {
            let output = GetAccountAuthorizationDetailsOutput::builder()
                .user_detail_list(
                    UserDetail::builder()
                        .user_name("priya")
                        .attached_managed_policies(policy)
                        .build(),
                )
                .build();
            assert_eq!(authorization_page(&output), Err(CallError::Unavailable));
        }
    }

    /// A volume state EC2 adds later, or a rule that names no source, is unreadable: never a
    /// detached volume or a rule closed to the internet.
    #[test]
    fn an_unknown_volume_state_or_a_rule_without_a_source_is_unreadable() {
        use aws_sdk_ec2::types::{ReferencedSecurityGroup, SecurityGroupRule, Volume, VolumeState};
        let volume = Volume::builder()
            .volume_id("vol-0f1e2d3c4b5a69788")
            .state(VolumeState::from("busy"))
            .encrypted(false)
            .build();
        assert_eq!(listed_volume(&volume), Err(CallError::Unavailable));
        let rule = || {
            SecurityGroupRule::builder()
                .group_id("sg-0a1b2c3d4e5f60718")
                .security_group_rule_id("sgr-0123456789abcdef0")
                .is_egress(false)
                .ip_protocol("tcp")
                .from_port(22)
                .to_port(22)
        };
        assert_eq!(group_rule(&rule().build()), Err(CallError::Unavailable));
        for read in [
            rule().cidr_ipv6("::/0").build(),
            rule().prefix_list_id("pl-0123456789abcdef0").build(),
            rule()
                .referenced_group_info(
                    ReferencedSecurityGroup::builder()
                        .group_id("sg-0fedcba9876543210")
                        .build(),
                )
                .build(),
        ] {
            assert!(group_rule(&read).is_ok(), "{read:?}");
        }
    }

    /// A user's row whose password or MFA flag is neither TRUE nor FALSE, or that names no
    /// user, is unread: never read as a user without a console password or without MFA.
    #[test]
    fn a_user_row_with_a_flag_that_is_not_true_or_false_is_unread() {
        const HEADER: &str = "user,arn,password_enabled,password_last_used,mfa_active,access_key_1_active,access_key_2_active\n";
        const ROOT: &str = "<root_account>,arn:aws:iam::111122223333:root,not_supported,no_information,true,false,false\n";
        let report = parse_report(
            format!(
                "{HEADER}{ROOT}alice,arn:aws:iam::111122223333:user/alice,unknown,N/A,false,false,false\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(report.unread_rows);
        assert!(report.users.is_empty());
        assert_eq!(report.console_passwords, ConsolePasswords::Unknown);

        let report = parse_report(
            format!(
                "{HEADER}{ROOT}bob,arn:aws:iam::111122223333:user/bob,true,no_information,N/A,false,false\n\
                 ,arn:aws:iam::111122223333:user/blank,false,N/A,false,false,false\n\
                 priya,arn:aws:iam::111122223333:user/priya,TRUE,2026-12-01T09:00:00+00:00,FALSE,false,false\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(report.unread_rows);
        assert_eq!(report.users.len(), 1, "{:?}", report.users);
        assert_eq!(report.users[0].name, "priya");
        assert!(report.users[0].password_enabled && !report.users[0].mfa_active);
        assert_eq!(
            report.users[0].password_last_used,
            "2026-12-01T09:00:00+00:00"
        );
    }

    /// CloudTrail fields AWS may leave out are unreadable, never read as off.
    #[test]
    fn a_trail_without_its_flags_is_unreadable_not_off() {
        const ARN: &str = "arn:aws:cloudtrail:us-east-1:111122223333:trail/organization-audit";
        let listed = listed_trail(
            &ListedTrail::builder()
                .trail_arn(ARN)
                .is_multi_region_trail(false)
                .build(),
            "us-east-1",
        )
        .unwrap();
        assert!(!listed.multi_region);
        assert_eq!(listed.name, "organization-audit");
        assert_eq!(
            listed_trail(&ListedTrail::builder().trail_arn(ARN).build(), "us-east-1"),
            Err(CallError::Unavailable)
        );
        assert!(
            !trail_status(&GetTrailStatusOutput::builder().is_logging(false).build())
                .unwrap()
                .logging
        );
        assert_eq!(
            trail_status(&GetTrailStatusOutput::builder().build()),
            Err(CallError::Unavailable)
        );
    }

    /// Each `lastStatus` AWS Config documents, a value it may add later and a missing one.
    #[test]
    fn a_recorder_last_status_other_than_success_or_failure_is_no_result() {
        for (value, expected) in [
            (Some("Success"), RecorderLastStatus::Success),
            (Some("Failure"), RecorderLastStatus::Failure),
            (Some("Pending"), RecorderLastStatus::NoResult),
            (Some("NotApplicable"), RecorderLastStatus::NoResult),
            (Some("Paused"), RecorderLastStatus::NoResult),
            (None, RecorderLastStatus::NoResult),
        ] {
            let status = value.map(RecorderStatus::from);
            assert_eq!(last_status(status.as_ref()), expected, "{value:?}");
        }
    }

    #[test]
    fn the_credential_report_reads_the_root_row_and_password_users() {
        let report = parse_report(
            b"user,arn,password_enabled,mfa_active,access_key_1_active,access_key_2_active\n\
<root_account>,arn:aws:iam::111122223333:root,false,true,false,false\n\
priya,arn:aws:iam::111122223333:user/priya,true,true,false,false\n",
        )
        .unwrap();
        assert!(report.root.mfa_active);
        assert!(!report.root.password_enabled);
        assert_eq!(report.console_passwords, ConsolePasswords::Present);
        assert_eq!(report.users.len(), 1);
        assert_eq!(report.users[0].name, "priya");
        assert!(report.users[0].password_enabled && report.users[0].mfa_active);
        assert_eq!(report.users[0].password_last_used, "not reported");
        assert!(!report.unread_rows);
        assert!(parse_report(b"user,arn\npriya,arn:aws:iam::111122223333:user/priya\n").is_none());
    }

    const HEADER: &str =
        "user,arn,password_enabled,mfa_active,access_key_1_active,access_key_2_active\n";
    const ROOT: &str =
        "<root_account>,arn:aws:iam::111122223333:root,not_supported,true,false,false\n";

    /// IAM user names may contain commas; quoted, the user's row reads in full.
    #[test]
    fn a_quoted_user_name_with_a_comma_reads_its_row() {
        let report = parse_report(
            format!(
                "{HEADER}{ROOT}\"ops,admin\",\"arn:aws:iam::111122223333:user/ops,admin\",true,true,false,false\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(report.root.mfa_active);
        assert_eq!(report.console_passwords, ConsolePasswords::Present);
    }

    /// A user's row that does not parse leaves only that user unread: the root row still
    /// reads, and whether any user has a console password is unknown.
    #[test]
    fn a_malformed_user_row_is_unreadable_for_that_user_only() {
        let report = parse_report(
            format!(
                "{HEADER}{ROOT}ops,admin,arn:aws:iam::111122223333:user/ops,admin,false,false,false,false\n\
                 priya,arn:aws:iam::111122223333:user/priya,false,false,false,false\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(report.root.password_enabled);
        assert!(report.root.mfa_active);
        assert_eq!(report.console_passwords, ConsolePasswords::Unknown);
        // A malformed root row leaves the report unreadable.
        assert!(
            parse_report(
                format!("{HEADER}<root_account>,arn:aws:iam::111122223333:root,true\n").as_bytes()
            )
            .is_none()
        );
    }

    /// The columns are found by their header names, in whatever order the report gives them.
    #[test]
    fn the_report_columns_are_read_by_header_name() {
        let report = parse_report(
            b"access_key_2_active,mfa_active,user,password_enabled,arn,access_key_1_active\n\
false,false,<root_account>,false,arn:aws:iam::111122223333:root,true\n\
false,true,priya,false,arn:aws:iam::111122223333:user/priya,false\n",
        )
        .unwrap();
        assert!(!report.root.mfa_active);
        assert!(!report.root.password_enabled);
        assert!(report.root.access_key_1_active);
        assert!(!report.root.access_key_2_active);
        assert_eq!(report.console_passwords, ConsolePasswords::Absent);
    }

    #[test]
    fn identity_center_probe_target_cache_stores_and_isolates_regions() {
        let cache = ProbeTargetCache::default();
        assert_eq!(cache.get("us-east-1"), None);

        let us_target = identity_center::ProbeTarget {
            region: "us-east-1".to_owned(),
            instance_arn: "arn:aws:sso:::instance/ssoins-1234567890abcdef".to_owned(),
            permission_set_arn:
                "arn:aws:sso:::permissionSet/ssoins-1234567890abcdef/ps-0000000000000000".to_owned(),
            identity_store_id: "d-1234567890".to_owned(),
        };
        let eu_target = identity_center::ProbeTarget {
            region: "eu-west-1".to_owned(),
            instance_arn: "arn:aws:sso:::instance/ssoins-0000000000000000".to_owned(),
            permission_set_arn:
                "arn:aws:sso:::permissionSet/ssoins-0000000000000000/ps-0000000000000000".to_owned(),
            identity_store_id: "d-0000000000".to_owned(),
        };

        cache.insert("us-east-1", us_target.clone());
        assert_eq!(cache.get("us-east-1"), Some(us_target.clone()));
        assert_eq!(cache.get("eu-west-1"), None);

        cache.insert("eu-west-1", eu_target.clone());
        assert_eq!(cache.get("us-east-1"), Some(us_target));
        assert_eq!(cache.get("eu-west-1"), Some(eu_target));
    }
}
