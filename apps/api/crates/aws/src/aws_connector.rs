//! AWS connector: reads one account through a read-only role and records each shipped AWS
//! test as a connector check, on the operator's schedule or on demand.
//!
//! The server takes its source credentials from the AWS default chain (or a named profile),
//! assumes the configured role with its external ID for every run, and refuses to read an
//! account other than the configured one.

pub(crate) mod collect;
pub(crate) mod essential_eight_constants;
pub mod routes;
pub mod rules;
pub mod sdk;
pub mod source;

#[cfg(test)]
mod tests;

use std::{collections::BTreeSet, fmt, ops::RangeInclusive, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use crate::{
    config::setting,
    connector_contract::{
        CoverageReason, CoverageState, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store,
    },
    connector_inventory,
};
use collect::Evaluation;
use essential_eight_constants::{
    AWS_BACKUP_JOB_HISTORY_WINDOW_DAYS, BackupResilienceMode, EssentialEightParameters,
    normalize_list, normalize_os_entry, normalize_token,
};
use sdk::{Session, SessionError};
use source::CallError;

/// The AWS SDKs' documented retry backoff, which spaces the checks of a credential report that
/// IAM is still generating: random(0, 1) x min(maximum, base x 2^retry), with the 1-second base
/// AWS gives for throttling and its 20-second maximum. AWS documents no generation time for the
/// report. https://docs.aws.amazon.com/sdkref/latest/guide/feature-retry-behavior.html
const REPORT_BACKOFF_BASE: Duration = Duration::from_secs(1);
const REPORT_BACKOFF_MAX: Duration = Duration::from_secs(20);
/// IAM's limits for an external ID: 2 to 1,224 characters.
const EXTERNAL_ID_LENGTH: RangeInclusive<usize> = 2..=1224;
/// STS limit for a role session name.
const SESSION_NAME_MAX: usize = 64;
/// Password standard defaults, from the research's sourced parameters: Security Hub IAM.7
/// (minimum length), IAM.16 (24 passwords remembered) and IAM.17 (expiry within 90 days).
const DEFAULT_PASSWORD_MINIMUM_LENGTH: i32 = 8;
const DEFAULT_PASSWORD_REUSE_PREVENTION: i32 = 24;
const DEFAULT_PASSWORD_MAX_AGE_DAYS: i32 = 90;

/// The operator's password standard the password policy test compares with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PasswordStandard {
    pub(crate) minimum_length: i32,
    pub(crate) reuse_prevention: i32,
    pub(crate) max_age_days: i32,
}

impl Default for PasswordStandard {
    fn default() -> Self {
        Self {
            minimum_length: DEFAULT_PASSWORD_MINIMUM_LENGTH,
            reuse_prevention: DEFAULT_PASSWORD_REUSE_PREVENTION,
            max_age_days: DEFAULT_PASSWORD_MAX_AGE_DAYS,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Role {
    arn: String,
    external_id: String,
}

/// The deployment's AWS settings. Secret material never passes through here: the source
/// credentials stay with the AWS SDK's default chain.
#[derive(Clone)]
pub struct Config {
    workspace: String,
    account_id: String,
    role: Option<Role>,
    profile: Option<String>,
    regions: Option<Vec<String>>,
    password: PasswordStandard,
    essential_eight: EssentialEightParameters,
}

/// Leaves out the role's external ID, so no debug output carries it.
impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("account_id", &self.account_id)
            .field("role_arn", &self.role.as_ref().map(|role| &role.arn))
            .field("profile", &self.profile)
            .field("regions", &self.regions)
            .field("password", &self.password)
            .field("essential_eight", &self.essential_eight)
            .finish_non_exhaustive()
    }
}

fn account_id_shape(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|byte| byte.is_ascii_digit())
}

fn role_arn_shape(value: &str, account: &str) -> bool {
    let Some(rest) = value.strip_prefix("arn:") else {
        return false;
    };
    let mut parts = rest.splitn(5, ':');
    let (Some(partition), Some("iam"), Some(""), Some(role_account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    partition.starts_with("aws")
        && role_account == account
        && resource
            .strip_prefix("role/")
            .is_some_and(|name| !name.is_empty())
}

fn external_id_shape(value: &str) -> bool {
    EXTERNAL_ID_LENGTH.contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+=,.@:/-_".contains(&byte))
}

fn region_shape(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    parts.len() >= 3
        && parts[0].len() == 2
        && parts.iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
        && parts
            .last()
            .is_some_and(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Why the AWS settings were refused. The server does not start with any of these, and
/// Setup check names which one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The public demo never holds provider credentials.
    PublicDemo,
    /// Shared OIDC sign-in must be configured before a connector reads an account.
    SignInRequired,
    /// A setting is missing or has the wrong shape; names the setting.
    Invalid(&'static str),
    /// One entry in a list setting has the wrong shape; names both the setting and the entry.
    InvalidEntry {
        setting: &'static str,
        entry: String,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicDemo => {
                formatter.write_str("the AWS connector is unavailable in public demo mode")
            }
            Self::SignInRequired => formatter
                .write_str("configure shared OIDC sign-in before enabling the AWS connector"),
            Self::Invalid(setting) => write!(formatter, "invalid AWS connector setting {setting}"),
            Self::InvalidEntry { setting, entry } => write!(
                formatter,
                "invalid AWS connector setting {setting}: malformed entry '{entry}' (expected <platform>:<version>)"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

fn optional_positive_u32(
    read: &impl Fn(&str) -> Option<String>,
    key: &'static str,
) -> Result<Option<u32>, ConfigError> {
    match read(key) {
        None => Ok(None),
        Some(value) => value
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|v| *v > 0)
            .map(Some)
            .ok_or(ConfigError::Invalid(key)),
    }
}

fn optional_bool_setting(
    read: &impl Fn(&str) -> Option<String>,
    key: &'static str,
) -> Result<Option<bool>, ConfigError> {
    match read(key) {
        None => Ok(None),
        Some(value) => match normalize_token(&value).as_str() {
            "true" | "1" | "yes" => Ok(Some(true)),
            "false" | "0" | "no" => Ok(Some(false)),
            _ => Err(ConfigError::Invalid(key)),
        },
    }
}

fn optional_trimmed(
    read: &impl Fn(&str) -> Option<String>,
    key: &'static str,
) -> Result<Option<String>, ConfigError> {
    match read(key) {
        None => Ok(None),
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Err(ConfigError::Invalid(key))
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
    }
}

fn optional_list_setting(
    read: &impl Fn(&str) -> Option<String>,
    key: &'static str,
    lowercase: bool,
) -> Result<Option<Vec<String>>, ConfigError> {
    match read(key) {
        None => Ok(None),
        Some(value) => {
            let items = normalize_list(&value, lowercase);
            if items.is_empty() {
                Err(ConfigError::Invalid(key))
            } else {
                Ok(Some(items))
            }
        }
    }
}

fn optional_os_version_list(
    read: &impl Fn(&str) -> Option<String>,
    key: &'static str,
) -> Result<Option<Vec<String>>, ConfigError> {
    match read(key) {
        None => Ok(None),
        Some(value) => {
            let mut normalized = BTreeSet::new();
            for raw in value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
            {
                let Some(canon) = normalize_os_entry(raw) else {
                    return Err(ConfigError::InvalidEntry {
                        setting: key,
                        entry: raw.to_owned(),
                    });
                };
                normalized.insert(canon);
            }
            if normalized.is_empty() {
                Err(ConfigError::Invalid(key))
            } else {
                Ok(Some(normalized.into_iter().collect()))
            }
        }
    }
}

fn essential_eight_settings(
    read: &impl Fn(&str) -> Option<String>,
) -> Result<EssentialEightParameters, ConfigError> {
    let backup_max_job_age_days =
        optional_positive_u32(read, "OPEN_COMPLIANCE_AWS_BACKUP_MAX_JOB_AGE_DAYS")?;
    if backup_max_job_age_days.is_some_and(|days| days > AWS_BACKUP_JOB_HISTORY_WINDOW_DAYS) {
        return Err(ConfigError::Invalid(
            "OPEN_COMPLIANCE_AWS_BACKUP_MAX_JOB_AGE_DAYS",
        ));
    }
    let backup_resilience_mode = match read("OPEN_COMPLIANCE_AWS_BACKUP_RESILIENCE_MODE") {
        None => None,
        Some(raw) => Some(
            BackupResilienceMode::parse(&raw).ok_or(ConfigError::Invalid(
                "OPEN_COMPLIANCE_AWS_BACKUP_RESILIENCE_MODE",
            ))?,
        ),
    };
    Ok(EssentialEightParameters {
        backup_admin_principals: optional_list_setting(
            read,
            "OPEN_COMPLIANCE_AWS_BACKUP_ADMIN_PRINCIPALS",
            false,
        )?,
        app_control_compliance_type: optional_trimmed(
            read,
            "OPEN_COMPLIANCE_AWS_APP_CONTROL_COMPLIANCE_TYPE",
        )?,
        app_control_association: optional_trimmed(
            read,
            "OPEN_COMPLIANCE_AWS_APP_CONTROL_ASSOCIATION",
        )?,
        supported_os_versions: optional_os_version_list(
            read,
            "OPEN_COMPLIANCE_AWS_SUPPORTED_OS_VERSIONS",
        )?,
        unsupported_os_versions: optional_os_version_list(
            read,
            "OPEN_COMPLIANCE_AWS_UNSUPPORTED_OS_VERSIONS",
        )?,
        backup_min_retention_days: optional_positive_u32(
            read,
            "OPEN_COMPLIANCE_AWS_BACKUP_MIN_RETENTION_DAYS",
        )?,
        backup_max_job_age_days,
        restore_test_interval_days: optional_positive_u32(
            read,
            "OPEN_COMPLIANCE_AWS_RESTORE_TEST_INTERVAL_DAYS",
        )?,
        backup_resilience_mode,
        backup_require_cmk: optional_bool_setting(read, "OPEN_COMPLIANCE_AWS_BACKUP_REQUIRE_CMK")?,
        cw_app_control_parameter: optional_trimmed(
            read,
            "OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_PARAMETER",
        )?,
        cw_app_control_event_window_hours: optional_positive_u32(
            read,
            "OPEN_COMPLIANCE_AWS_CW_APP_CONTROL_EVENT_WINDOW_HOURS",
        )?,
        s3_backup_buckets: optional_list_setting(
            read,
            "OPEN_COMPLIANCE_AWS_S3_BACKUP_BUCKETS",
            true,
        )?,
        s3_object_lock_min_retention_days: optional_positive_u32(
            read,
            "OPEN_COMPLIANCE_AWS_S3_OBJECT_LOCK_MIN_RETENTION_DAYS",
        )?,
    })
}

fn positive_setting(
    read: &impl Fn(&str) -> Option<String>,
    key: &'static str,
    default: i32,
) -> Result<i32, ConfigError> {
    match read(key) {
        None => Ok(default),
        Some(value) => value
            .parse::<i32>()
            .ok()
            .filter(|value| *value > 0)
            .ok_or(ConfigError::Invalid(key)),
    }
}

impl Config {
    /// Reads `OPEN_COMPLIANCE_AWS_*`. None when the connector is not set up. Like the GitHub
    /// and Google connectors it refuses the public demo and an install without shared OIDC
    /// sign-in, and any setting that is missing or of the wrong shape.
    pub fn load(public_demo: bool, shared_oidc: bool) -> Result<Option<Arc<Self>>, ConfigError> {
        Self::from_settings(setting, public_demo, shared_oidc)
    }

    /// [`Self::load`] over any source of settings.
    pub fn from_settings(
        read: impl Fn(&str) -> Option<String>,
        public_demo: bool,
        shared_oidc: bool,
    ) -> Result<Option<Arc<Self>>, ConfigError> {
        let workspace = read("OPEN_COMPLIANCE_AWS_WORKSPACE");
        let account = read("OPEN_COMPLIANCE_AWS_ACCOUNT_ID");
        let role = read("OPEN_COMPLIANCE_AWS_ROLE_ARN");
        let external_id = read("OPEN_COMPLIANCE_AWS_EXTERNAL_ID");
        if workspace.is_none() && account.is_none() && role.is_none() && external_id.is_none() {
            return Ok(None);
        }
        if public_demo {
            return Err(ConfigError::PublicDemo);
        }
        if !shared_oidc {
            return Err(ConfigError::SignInRequired);
        }
        let workspace = workspace
            .filter(|value| crate::valid_id(value) && value != crate::access::DEMO_WORKSPACE)
            .ok_or(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_WORKSPACE"))?;
        let account_id = account
            .filter(|value| account_id_shape(value))
            .ok_or(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_ACCOUNT_ID"))?;
        let role = match (role, external_id) {
            (None, None) => None,
            (Some(arn), Some(external_id)) => {
                if !role_arn_shape(&arn, &account_id) {
                    return Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_ROLE_ARN"));
                }
                if !external_id_shape(&external_id) {
                    return Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_EXTERNAL_ID"));
                }
                Some(Role { arn, external_id })
            }
            (Some(_), None) => return Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_EXTERNAL_ID")),
            (None, Some(_)) => return Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_ROLE_ARN")),
        };
        let regions = match read("OPEN_COMPLIANCE_AWS_REGIONS") {
            None => None,
            Some(list) => {
                let mut regions: Vec<String> = list
                    .split(',')
                    .map(|region| region.trim().to_owned())
                    .filter(|region| !region.is_empty())
                    .collect();
                regions.sort();
                regions.dedup();
                if regions.is_empty() || !regions.iter().all(|region| region_shape(region)) {
                    return Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_REGIONS"));
                }
                Some(regions)
            }
        };
        let password = PasswordStandard {
            minimum_length: positive_setting(
                &read,
                "OPEN_COMPLIANCE_AWS_PASSWORD_MINIMUM_LENGTH",
                DEFAULT_PASSWORD_MINIMUM_LENGTH,
            )?,
            reuse_prevention: positive_setting(
                &read,
                "OPEN_COMPLIANCE_AWS_PASSWORD_REUSE_PREVENTION",
                DEFAULT_PASSWORD_REUSE_PREVENTION,
            )?,
            max_age_days: positive_setting(
                &read,
                "OPEN_COMPLIANCE_AWS_PASSWORD_MAX_AGE_DAYS",
                DEFAULT_PASSWORD_MAX_AGE_DAYS,
            )?,
        };
        let essential_eight = essential_eight_settings(&read)?;
        Ok(Some(Arc::new(Self {
            workspace,
            account_id,
            role,
            profile: read("OPEN_COMPLIANCE_AWS_PROFILE"),
            regions,
            password,
            essential_eight,
        })))
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// The role's name, the last part of its ARN.
    pub(crate) fn role_name(&self) -> Option<&str> {
        self.role
            .as_ref()
            .and_then(|role| role.arn.rsplit('/').next())
    }

    /// Where the source credentials come from, named without any value.
    pub fn credential_source(&self) -> &'static str {
        if self.profile.is_some() {
            "OPEN_COMPLIANCE_AWS_PROFILE"
        } else {
            "AWS default credential chain"
        }
    }

    pub fn regions(&self) -> Option<&[String]> {
        self.regions.as_deref()
    }

    pub(crate) fn essential_eight(&self) -> &EssentialEightParameters {
        &self.essential_eight
    }

    /// The session name CloudTrail records for the reads: it names the workspace.
    fn session_name(&self) -> String {
        let mut name = format!("open-compliance-{}", self.workspace);
        name.truncate(SESSION_NAME_MAX);
        name
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AwsRunTrigger)]
pub(crate) enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run read nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = AwsRunFailure)]
pub(crate) enum Failure {
    AssumeRoleFailed,
    AccountMismatch,
    RegionsUnreadable,
}

impl Failure {
    fn as_str(self) -> &'static str {
        match self {
            Self::AssumeRoleFailed => "assume_role_failed",
            Self::AccountMismatch => "account_mismatch",
            Self::RegionsUnreadable => "regions_unreadable",
        }
    }
}

/// The check one test recorded in a run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = AwsRunCheck)]
pub(crate) struct RunCheck {
    pub(crate) rule_id: String,
    pub(crate) check_id: String,
    /// passed, failed, insufficient_evidence or not_applicable.
    pub(crate) outcome: String,
    pub(crate) coverage: CoverageState,
    pub(crate) coverage_reasons: Vec<CoverageReason>,
    /// Regions this test could not read.
    pub(crate) unread_regions: Vec<String>,
}

/// What a run read before it recorded its checks.
struct Reading {
    regions: Vec<String>,
    evaluations: Vec<(crate::connector_contract::RuleIdentity, Evaluation)>,
    failure: Option<Failure>,
    health: HealthChange,
}

fn session_failure(error: SessionError) -> (Failure, CallError, &'static str) {
    match error {
        SessionError::NoRegion => (
            Failure::RegionsUnreadable,
            CallError::Unavailable,
            "The AWS Region setting",
        ),
        SessionError::AssumeRole(error) => (Failure::AssumeRoleFailed, error, "STS AssumeRole"),
        SessionError::Identity(error) => {
            (Failure::AssumeRoleFailed, error, "STS GetCallerIdentity")
        }
        SessionError::AccountMismatch => (
            Failure::AccountMismatch,
            CallError::Denied,
            "STS GetCallerIdentity (another account)",
        ),
    }
}

/// Coverage reasons from one evaluation that should affect AWS connector health.
/// Opt-in log/parameter permissions (`ssm:GetParameter`, `logs:FilterLogEvents`) on
/// `aws-cloudwatch-app-control-event-logging` make only that test insufficient evidence; they
/// never degrade connector health.
fn health_reasons<'a>(
    rule_id: &str,
    evaluation: &'a Evaluation,
) -> impl Iterator<Item = CoverageReason> + 'a {
    let opt_in_only_denied = rule_id == rules::CLOUDWATCH_APP_CONTROL_EVENT_LOGGING.id
        && evaluation
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
        && evaluation.facts.iter().any(|fact| {
            fact.detail.contains("SSM GetParameter")
                || fact.detail.contains("CloudWatch Logs FilterLogEvents")
        })
        && !evaluation.facts.iter().any(|fact| {
            fact.detail.contains("SSM ListAssociations was denied.")
                || fact
                    .detail
                    .contains("CloudWatch Logs DescribeLogGroups was denied.")
                || fact.key == "call-failed"
        });
    evaluation
        .coverage
        .reasons()
        .iter()
        .copied()
        .filter(move |reason| !(opt_in_only_denied && *reason == CoverageReason::MissingPermission))
}

/// Health after a run: refused credentials revoke the connection, gaps degrade it.
pub(crate) fn run_health(
    failure: Option<(Failure, CallError)>,
    evaluations: &[(crate::connector_contract::RuleIdentity, Evaluation)],
) -> HealthChange {
    match failure {
        Some((Failure::AssumeRoleFailed | Failure::AccountMismatch, CallError::Denied)) => {
            HealthChange {
                state: HealthState::Revoked,
                reason: Some(CoverageReason::MissingPermission),
            }
        }
        Some((_, error)) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(error.reason()),
        },
        None => match evaluations
            .iter()
            .flat_map(|(rule, evaluation)| health_reasons(rule.id, evaluation))
            .min()
        {
            None => HealthChange {
                state: HealthState::Verified,
                reason: None,
            },
            Some(reason) => HealthChange {
                state: HealthState::Degraded,
                reason: Some(reason),
            },
        },
    }
}

/// Reads the account by the deadline: each test that does not finish by then is insufficient
/// evidence, and the tests read before it keep their results.
async fn read(config: &Config, deadline: tokio::time::Instant) -> Reading {
    let configured = config.regions.clone().unwrap_or_default();
    let opened = tokio::time::timeout_at(deadline, Session::open(config))
        .await
        .unwrap_or(Err(SessionError::AssumeRole(CallError::Unavailable)));
    let session = match opened {
        Ok(session) => session,
        Err(error) => {
            let (failure, call_error, call) = session_failure(error);
            let evaluations = collect::not_read(call_error, call);
            return Reading {
                health: run_health(Some((failure, call_error)), &evaluations),
                regions: configured,
                evaluations,
                failure: Some(failure),
            };
        }
    };
    let regions = match &config.regions {
        Some(regions) => regions.clone(),
        None => match tokio::time::timeout_at(deadline, session.enabled_regions())
            .await
            .unwrap_or(Err(CallError::Unavailable))
        {
            Ok(regions) => regions,
            Err(error) => {
                let evaluations = collect::not_read(error, "EC2 DescribeRegions");
                return Reading {
                    health: run_health(Some((Failure::RegionsUnreadable, error)), &evaluations),
                    regions: Vec::new(),
                    evaluations,
                    failure: Some(Failure::RegionsUnreadable),
                };
            }
        },
    };
    let evaluations = collect::run_all(
        &session,
        &regions,
        &config.password,
        &config.essential_eight,
        deadline,
    )
    .await;
    Reading {
        health: run_health(None, &evaluations),
        regions,
        evaluations,
        failure: None,
    }
}

/// Why a run stored nothing.
#[derive(Debug)]
pub(crate) enum RunError {
    /// The connector is disconnected in the inventory, or was disconnected during the run.
    Disconnected,
    /// A later run took the schedule's claim after this run's lease ended.
    Superseded,
    /// The run's results could not be stored.
    Store,
}

impl From<store::StoreError> for RunError {
    fn from(_: store::StoreError) -> Self {
        Self::Store
    }
}

impl From<sqlx::Error> for RunError {
    fn from(_: sqlx::Error) -> Self {
        Self::Store
    }
}

/// What a run read, with the times it read between, before it is stored.
pub(crate) struct Collected {
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    reading: Reading,
}

/// When a run that is about to take the lease must stop reading: its budget is the lease.
/// Taken before the claim, so it never ends after the lease.
pub(crate) fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// A run's hold on the workspace's schedule row: only the newest claim may record, so a run
/// that outlived its lease records nothing once another run has taken it.
#[derive(Clone, Debug)]
pub(crate) struct Claim {
    pub(crate) workspace: String,
    pub(crate) fence: i64,
}

/// Reads the account by the deadline and records every test, if the run still holds the
/// newest claim. A disconnected connector reads nothing, and a disconnect committed during the
/// run stops its results being stored. However the run ends, it releases only its own lease.
pub(crate) async fn run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: Trigger,
    member: Option<&str>,
) -> Result<i64, RunError> {
    let recorded = match collect_run(pool, config, deadline).await {
        Ok(collected) => record_claimed(pool, config, claim, trigger, member, collected).await,
        Err(error) => Err(error),
    };
    if recorded.is_err() {
        let released = match pool.acquire().await {
            Ok(mut connection) => release(&mut connection, claim).await,
            Err(error) => Err(error),
        };
        if released.is_err() {
            tracing::error!("AWS run lease could not be released");
        }
    }
    recorded
}

/// [`run`], with its outcome logged: a failed run is recorded and the schedule carries on.
pub(crate) async fn run_logged(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: Trigger,
    member: Option<&str>,
) {
    match run(pool, config, claim, deadline, trigger, member).await {
        Ok(_) | Err(RunError::Disconnected) => {}
        Err(RunError::Superseded) => {
            tracing::warn!(
                "AWS run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("AWS run could not be recorded"),
    }
}

/// Reads the account by the deadline with no transaction open, unless the connector is
/// disconnected.
pub(crate) async fn collect_run(
    pool: &PgPool,
    config: &Config,
    deadline: tokio::time::Instant,
) -> Result<Collected, RunError> {
    let mut connection = pool.acquire().await?;
    if connector_inventory::collection_state(
        &mut connection,
        &config.workspace,
        Provider::Aws,
        true,
    )
    .await?
        == connector_inventory::CollectionState::Disconnected
    {
        return Err(RunError::Disconnected);
    }
    drop(connection);
    let started_at = Utc::now();
    let reading = read(config, deadline).await;
    Ok(Collected {
        started_at,
        finished_at: Utc::now(),
        reading,
    })
}

/// Stores a run's checks and ends its lease in one transaction that holds the schedule row,
/// unless a later claim took the row.
pub(crate) async fn record_claimed(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    let mut tx = pool.begin().await?;
    if !lock_claim(&mut tx, claim).await? {
        return Err(RunError::Superseded);
    }
    let id = store_run(&mut tx, config, trigger, member, collected).await?;
    release(&mut tx, claim).await?;
    tx.commit().await?;
    Ok(id)
}

/// Stores a run's checks in the caller's transaction, unless the connector was disconnected
/// while the run read.
pub(crate) async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    if connector_inventory::disconnected_held(connection, &config.workspace, Provider::Aws).await? {
        return Err(RunError::Disconnected);
    }
    Ok(record(
        connection,
        config,
        trigger,
        member,
        collected.started_at,
        collected.finished_at,
        collected.reading,
    )
    .await?)
}

async fn record(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
    reading: Reading,
) -> Result<i64, store::StoreError> {
    let mut checks = Vec::new();
    let mut unread_regions: Vec<String> = Vec::new();
    let mut complete = reading.failure.is_none();
    for (rule, evaluation) in reading.evaluations {
        let unread = evaluation.unread.clone();
        let result = collect::recorded(
            &config.workspace,
            &config.account_id,
            &reading.regions,
            rule,
            evaluation,
            started_at,
            finished_at,
        );
        let check_id = store::record(connection, &config.workspace, &result).await?;
        let coverage = &result.collection().coverage;
        complete &= coverage.state() == CoverageState::Complete;
        for region in &unread {
            if !unread_regions.contains(region) {
                unread_regions.push(region.clone());
            }
        }
        checks.push(RunCheck {
            rule_id: rule.id.to_owned(),
            check_id,
            outcome: result.outcome().as_str().to_owned(),
            coverage: coverage.state(),
            coverage_reasons: coverage.reasons().to_vec(),
            unread_regions: unread,
        });
    }
    unread_regions.sort();
    health::record_change(connection, &config.workspace, Provider::Aws, reading.health).await?;
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO aws_runs (workspace_id, account_id, trigger, requested_by_member_id,
             started_at, finished_at, complete, regions, unread_regions, failure, checks)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(&config.account_id)
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(started_at)
    .bind(finished_at)
    .bind(complete)
    .bind(&reading.regions)
    .bind(&unread_regions)
    .bind(reading.failure.map(Failure::as_str))
    .bind(Json(&checks))
    .fetch_one(connection)
    .await?;
    Ok(id)
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = aws_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when a run is due and no run holds the lease: it moves
/// the next due time one interval on and takes the lease, so another server does not run it
/// too.
pub(crate) async fn claim_due(
    pool: &PgPool,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(&format!(
        "UPDATE aws_check_schedules
         SET {TAKE}, next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $2 AND enabled AND next_due_at <= statement_timestamp()
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING claim_fence"
    ))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(&mut *tx)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    });
    tx.commit().await?;
    Ok(claim)
}

/// Takes the lease for a run the operator asked for, with or without a saved schedule, in
/// the caller's transaction. None while another run holds it.
pub(crate) async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(&format!(
        "INSERT INTO aws_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE aws_check_schedules.lease_until IS NULL
            OR aws_check_schedules.lease_until <= statement_timestamp()
         RETURNING claim_fence"
    ))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(connection)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    }))
}

/// Locks the schedule row for the run that holds the newest claim. False when a later claim
/// took it, so the run must record nothing.
async fn lock_claim(connection: &mut PgConnection, claim: &Claim) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM aws_check_schedules
         WHERE workspace_id = $1 AND claim_fence = $2
         FOR UPDATE",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .fetch_optional(connection)
    .await?
    .is_some())
}

/// Ends the run's own lease; a lease a later claim took stays with that run.
pub(crate) async fn release(
    connection: &mut PgConnection,
    claim: &Claim,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE aws_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Runs the AWS tests whenever the schedule is due. A failed run is recorded and the
/// schedule carries on; nothing here turns it off.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    loop {
        tick.tick().await;
        let deadline = deadline();
        match claim_due(&pool, &config.workspace).await {
            Ok(Some(claim)) => {
                run_logged(&pool, &config, &claim, deadline, Trigger::Scheduled, None).await;
            }
            Ok(None) => {}
            Err(_) => tracing::error!("AWS schedule could not be read"),
        }
    }
}
