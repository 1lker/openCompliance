//! AWS connector: reads each connected account through its own read-only role and records each
//! shipped AWS test as a connector check per account, on the operator's schedule or on demand.
//!
//! The AWS settings name the connection's own account; [`accounts`] holds any added beside it.
//! The server takes its source credentials from the AWS default chain (or a named profile),
//! assumes each account's role with its external ID for every run, and refuses to read an
//! account other than the one the role was connected for.

pub mod accounts;
pub(crate) mod collect;
pub(crate) mod essential_eight_constants;
pub mod essential_eight_settings;
pub(crate) mod identity_center_constants;
pub mod identity_center_settings;
pub(crate) mod inspector_feed;
pub(crate) mod left_out;
pub mod organization;
pub mod posture_settings;
pub mod routes;
pub mod rules;
pub mod sdk;
pub mod source;
mod untested;

#[cfg(test)]
mod tests;

use std::{fmt, ops::RangeInclusive, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use open_compliance_connectors::vulnerability_feed_setting::{self, FeedSource};

use crate::{
    config::setting,
    connector_contract::{
        CoverageReason, CoverageState, Outcome, Provider, RuleIdentity,
        health::{self, HealthChange, HealthState},
        portable::Judge,
        schedule::{LEASE_SECONDS, POLL_INTERVAL, release_unrecorded},
        store, untested as contract_untested,
    },
    connector_inventory, hr_roster,
    test_settings::{RuleParameterInput, RuleParameters},
};
use collect::Evaluation;
use essential_eight_settings::EssentialEightSettings;
use identity_center_settings::IdentityCenterSettings;
use inspector_feed::InspectorFeed;
use left_out::LeftOut;
use sdk::{Session, SessionError};
use source::CallError;

/// Historical `@1` versions of the ten parameterized AWS Essential Eight rules kept for replay.
pub const ESSENTIAL_EIGHT_V1: [RuleIdentity; 10] = rules::ESSENTIAL_EIGHT_V1;
/// Per-workspace test parameters for the eighteen parameterized AWS rules.
pub const PARAMETERS: [RuleParameters; 19] = essential_eight_settings::PARAMETERS;
/// Input control metadata, bounds, and options for parameterized AWS settings.
pub const PARAMETER_INPUTS: &[RuleParameterInput] = essential_eight_settings::PARAMETER_INPUTS;
/// Offline replay judges for the eighteen judged AWS rules.
pub const JUDGES: [Judge; 19] = essential_eight_settings::JUDGES;

/// Historical `@1` AWS Essential Eight rules kept replayable alongside `@2`.
pub fn replayable_v1_rules() -> &'static [RuleIdentity] {
    &rules::ESSENTIAL_EIGHT_V1
}

/// Per-workspace test parameters for the eighteen parameterized AWS rules.
pub fn rule_parameters() -> &'static [RuleParameters] {
    &essential_eight_settings::PARAMETERS
}

/// Offline replay judges for the eighteen judged AWS rules (ten `@2` rules and eight `@1` rules).
pub fn replay_judges() -> &'static [Judge] {
    &essential_eight_settings::JUDGES
}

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

/// An IAM access key the operator gave the server, read from its secret file when the settings
/// load. Without one the source credentials stay with the AWS SDK's default chain.
#[derive(Clone)]
pub(crate) struct AccessKey {
    pub(crate) id: String,
    pub(crate) secret: String,
    file: std::path::PathBuf,
}

/// The deployment's AWS settings. The only secret material here is an access key's secret, which
/// no debug output shows.
#[derive(Clone)]
pub struct Config {
    workspace: String,
    account_id: String,
    /// The name an administrator gave an added account; none for the connection's own.
    account_name: Option<String>,
    access_key: Option<AccessKey>,
    role: Option<Role>,
    profile: Option<String>,
    regions: Option<Vec<String>>,
    /// Where an added account that selects no Region signs in when the source identity names none.
    sign_in_region: Option<String>,
    password: PasswordStandard,
}

/// Leaves out the role's external ID, so no debug output carries it.
impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("account_id", &self.account_id)
            .field(
                "access_key_id",
                &self.access_key.as_ref().map(|key| &key.id),
            )
            .field("role_arn", &self.role.as_ref().map(|role| &role.arn))
            .field("profile", &self.profile)
            .field("regions", &self.regions)
            .field("password", &self.password)
            .finish_non_exhaustive()
    }
}

fn account_id_shape(value: &str) -> bool {
    value.len() == 12 && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// The account a role ARN names, such as `111122223333` in
/// `arn:aws:iam::111122223333:role/OpenComplianceRead`.
fn role_account(arn: &str) -> Option<&str> {
    arn.split(':')
        .nth(4)
        .filter(|account| account_id_shape(account) && role_arn_shape(arn, account))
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

/// IAM's access key IDs: 16 to 128 characters, upper-case letters and digits. A temporary key
/// (`ASIA...`) also needs a session token, which the server never takes, so only long-term keys.
fn access_key_id_shape(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.starts_with("AKIA")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

/// The secret access key from its file: 40 characters of base64 in practice, checked loosely.
fn read_secret_access_key(path: &str) -> Option<String> {
    parse_secret(&std::fs::read_to_string(path).ok()?)
}

fn parse_secret(secret: &str) -> Option<String> {
    let secret = secret.trim();
    let shaped = (16..=128).contains(&secret.len())
        && secret
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte));
    shaped.then(|| secret.to_owned())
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

/// Why the AWS settings were refused. The connector stays off with any of these, the server logs
/// the setting that was refused, and Setup check fails with the reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The public demo never holds provider credentials.
    PublicDemo,
    /// A setting is missing or has the wrong shape; names the setting.
    Invalid(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicDemo => {
                formatter.write_str("the AWS connector is unavailable in public demo mode")
            }
            Self::Invalid(setting) => {
                write!(formatter, "{setting} is missing or has the wrong shape")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// Every setting the connector reads. Any one of them turns it on.
const SETTINGS: [&str; 11] = [
    "OPEN_COMPLIANCE_AWS_WORKSPACE",
    "OPEN_COMPLIANCE_AWS_ACCOUNT_ID",
    "OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID",
    "OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE",
    "OPEN_COMPLIANCE_AWS_ROLE_ARN",
    "OPEN_COMPLIANCE_AWS_EXTERNAL_ID",
    "OPEN_COMPLIANCE_AWS_PROFILE",
    "OPEN_COMPLIANCE_AWS_REGIONS",
    "OPEN_COMPLIANCE_AWS_PASSWORD_MINIMUM_LENGTH",
    "OPEN_COMPLIANCE_AWS_PASSWORD_REUSE_PREVENTION",
    "OPEN_COMPLIANCE_AWS_PASSWORD_MAX_AGE_DAYS",
];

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
    pub async fn accepts_replacement(
        &self,
        changes: &open_compliance_connectors::saved_settings::Candidate<'_>,
        id: &str,
    ) -> bool {
        let Some(previous) = &self.access_key else {
            return false;
        };
        let id_key = "OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID";
        let secret_key = "OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE";
        if !changes.only(&[id_key, secret_key]) {
            return false;
        }
        if !access_key_id_shape(id) {
            return false;
        }
        let Some(secret) = changes.get(secret_key).and_then(parse_secret) else {
            return false;
        };
        let mut candidate = self.clone();
        candidate.access_key = Some(AccessKey {
            id: id.to_owned(),
            secret,
            file: previous.file.clone(),
        });
        Session::open_configured(&candidate).await.is_ok()
    }

    /// Reads `OPEN_COMPLIANCE_AWS_*`. None when no such setting is set. It refuses the public
    /// demo and any setting that is missing or of the wrong shape: one setting alone, such as
    /// `OPEN_COMPLIANCE_AWS_REGIONS`, is refused for the settings it lacks.
    pub fn load(public_demo: bool) -> Result<Option<Arc<Self>>, ConfigError> {
        Self::from_settings(setting, public_demo)
    }

    /// [`Self::load`] over any source of settings.
    pub fn from_settings(
        read: impl Fn(&str) -> Option<String>,
        public_demo: bool,
    ) -> Result<Option<Arc<Self>>, ConfigError> {
        if SETTINGS.iter().all(|key| read(key).is_none()) {
            return Ok(None);
        }
        let workspace = read("OPEN_COMPLIANCE_AWS_WORKSPACE");
        let account = read("OPEN_COMPLIANCE_AWS_ACCOUNT_ID");
        let role = read("OPEN_COMPLIANCE_AWS_ROLE_ARN");
        let external_id = read("OPEN_COMPLIANCE_AWS_EXTERNAL_ID");
        if public_demo {
            return Err(ConfigError::PublicDemo);
        }
        let workspace = workspace
            .filter(|value| crate::valid_id(value) && value != crate::access::DEMO_WORKSPACE)
            .ok_or(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_WORKSPACE"))?;
        let account_id = account
            .filter(|value| account_id_shape(value))
            .ok_or(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_ACCOUNT_ID"))?;
        let access_key = match (
            read("OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID"),
            read("OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE"),
        ) {
            (None, None) => None,
            (Some(id), Some(file)) => {
                if !access_key_id_shape(&id) {
                    return Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID"));
                }
                let secret = read_secret_access_key(&file).ok_or(ConfigError::Invalid(
                    "OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE",
                ))?;
                Some(AccessKey {
                    id,
                    secret,
                    file: file.into(),
                })
            }
            (Some(_), None) => {
                return Err(ConfigError::Invalid(
                    "OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE",
                ));
            }
            (None, Some(_)) => {
                return Err(ConfigError::Invalid("OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID"));
            }
        };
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
        Ok(Some(Arc::new(Self {
            workspace,
            account_id,
            account_name: None,
            access_key,
            role,
            profile: read("OPEN_COMPLIANCE_AWS_PROFILE"),
            regions,
            sign_in_region: None,
            password,
        })))
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub(crate) fn role_arn(&self) -> Option<&str> {
        self.role.as_ref().map(|role| role.arn.as_str())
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
    inventory: Vec<sdk::inventory::Listing>,
    regions: Vec<String>,
    evaluations: Vec<(crate::connector_contract::RuleIdentity, Evaluation)>,
    failure: Option<Failure>,
    health: HealthChange,
    /// What members left out of the tests, with the tests that met each.
    left_out: Arc<LeftOut>,
    /// What Inspector found, for the vulnerability register.
    inspector_feed: Arc<InspectorFeed>,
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
        .filter(move |reason| {
            reason.is_connection_gap()
                && !(opt_in_only_denied && *reason == CoverageReason::MissingPermission)
        })
}

/// Health after every connected account was read: the connection is verified only when each account
/// was, and revoked only when each account refused it. Otherwise it is degraded, so one account
/// neither hides nor speaks for the others.
fn combined_health(accounts: &[HealthChange]) -> HealthChange {
    match accounts {
        [] => HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        },
        [first, rest @ ..] if rest.iter().all(|change| change.state == first.state) => {
            HealthChange {
                state: first.state,
                reason: accounts.iter().filter_map(|change| change.reason).min(),
            }
        }
        _ => HealthChange {
            state: HealthState::Degraded,
            reason: accounts.iter().filter_map(|change| change.reason).min(),
        },
    }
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
/// evidence, and the tests read before it keep their results. Returns the reading alongside the
/// exact `finished_at` instant used for time-sensitive evaluations.
#[allow(clippy::too_many_arguments)]
async fn read(
    config: &Config,
    essential_eight: &EssentialEightSettings,
    identity_center: &IdentityCenterSettings,
    hr_roster: &hr_roster::Latest,
    left_out: LeftOut,
    inspector_feed: InspectorFeed,
    started_at: DateTime<Utc>,
    deadline: tokio::time::Instant,
) -> (Reading, DateTime<Utc>) {
    let left_out = Arc::new(left_out);
    let inspector_feed = Arc::new(inspector_feed);
    let configured = config.regions.clone().unwrap_or_default();
    let opened = tokio::time::timeout_at(deadline, Session::open(config))
        .await
        .unwrap_or(Err(SessionError::AssumeRole(CallError::Unavailable)));
    let session = match opened {
        Ok(session) => session
            .leaving_out(Arc::clone(&left_out))
            .feeding(Arc::clone(&inspector_feed)),
        Err(error) => {
            let (failure, call_error, call) = session_failure(error);
            let evaluations = collect::not_read(call_error, call, essential_eight, identity_center);
            let finished_at = Utc::now().max(started_at);
            return (
                Reading {
                    inventory: Vec::new(),
                    health: run_health(Some((failure, call_error)), &evaluations),
                    regions: configured,
                    evaluations,
                    failure: Some(failure),
                    left_out,
                    inspector_feed,
                },
                finished_at,
            );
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
                let evaluations = collect::not_read(
                    error,
                    "EC2 DescribeRegions",
                    essential_eight,
                    identity_center,
                );
                let finished_at = Utc::now().max(started_at);
                return (
                    Reading {
                        inventory: Vec::new(),
                        health: run_health(Some((Failure::RegionsUnreadable, error)), &evaluations),
                        regions: Vec::new(),
                        evaluations,
                        failure: Some(Failure::RegionsUnreadable),
                        left_out,
                        inspector_feed,
                    },
                    finished_at,
                );
            }
        },
    };
    let checks = collect::run_all(
        &session,
        &regions,
        &config.password,
        essential_eight,
        identity_center,
        hr_roster,
        started_at,
        deadline,
    );
    let ((evaluations, finished_at), inventory) = tokio::join!(
        Box::pin(checks),
        Box::pin(sdk::inventory::read(&session, &regions, deadline))
    );
    (
        Reading {
            inventory,
            health: run_health(None, &evaluations),
            regions,
            evaluations,
            failure: None,
            left_out,
            inspector_feed,
        },
        finished_at,
    )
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

/// What a run read of every connected account, before it is stored. The accounts share one start,
/// so everything a collection listed is found by its time.
pub(crate) struct Collected {
    started_at: DateTime<Utc>,
    accounts: Vec<AccountReading>,
}

/// What a run read of one account, and when it was added; none for the connection's own.
struct AccountReading {
    config: Config,
    added_at: Option<DateTime<Utc>>,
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

/// Reads every connected account by the deadline and records every test, if the run still holds the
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
        release_unrecorded(pool, Provider::Aws, &claim.workspace, claim.fence).await;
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

/// Reads every connected account at the same time by the deadline with no transaction open, unless
/// the connector is disconnected.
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
    let essential_eight =
        EssentialEightSettings::resolve(&mut connection, &config.workspace).await?;
    let identity_center =
        IdentityCenterSettings::resolve(&mut connection, &config.workspace).await?;
    let hr_roster =
        hr_roster::latest_for_checks(&mut connection, &config.workspace, Utc::now()).await?;
    let configs = accounts::configs(&mut connection, config).await?;
    let left_out = left_out::read(&mut connection, &config.workspace).await?;
    let feeds_register = vulnerability_feed_setting::read(
        &mut connection,
        &config.workspace,
        FeedSource::AmazonInspector,
    )
    .await?
    .enabled;
    drop(connection);
    let started_at = Utc::now();
    let accounts = futures_util::future::join_all(configs.into_iter().map(|(config, added_at)| {
        let (essential_eight, identity_center, hr_roster) =
            (&essential_eight, &identity_center, &hr_roster);
        let left_out = LeftOut::new(
            left_out
                .iter()
                .filter(|resource| resource.account == config.account_id)
                .cloned()
                .collect(),
        );
        Box::pin(async move {
            let (reading, finished_at) = read(
                &config,
                essential_eight,
                identity_center,
                hr_roster,
                left_out,
                InspectorFeed::new(feeds_register),
                started_at,
                deadline,
            )
            .await;
            AccountReading {
                config,
                added_at,
                finished_at,
                reading,
            }
        })
    }))
    .await;
    Ok(Collected {
        started_at,
        accounts,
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
    Ok(record(connection, config, trigger, member, collected).await?)
}

/// One account's checks, ready for its run row.
struct AccountRun {
    config: Config,
    finished_at: DateTime<Utc>,
    complete: bool,
    regions: Vec<String>,
    unread_regions: Vec<String>,
    failure: Option<Failure>,
    checks: Vec<RunCheck>,
}

/// Stores what a run read of each account that is still connected, one run row per account, and
/// the connection's health over all of them. Returns the run of the connection's own account.
async fn record(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, store::StoreError> {
    let started_at = collected.started_at;
    // The AWS settings now name this account, so what was added or removed under it is over.
    let taken_over =
        sqlx::query("DELETE FROM aws_accounts WHERE workspace_id = $1 AND account_id = $2")
            .bind(&config.workspace)
            .bind(&config.account_id)
            .execute(&mut *connection)
            .await?
            .rows_affected()
            > 0;
    if taken_over {
        accounts::forget_removal(connection, &config.workspace, &config.account_id).await?;
    }
    let connected = accounts::connected(connection, config).await?;
    let connected_ids: Vec<&str> = connected
        .iter()
        .map(|account| account.account_id.as_str())
        .collect();
    // Failures and unread listings of accounts the workspace no longer reads say nothing about it.
    sqlx::query(
        "DELETE FROM asset_syncs WHERE workspace_id = $1 AND provider = 'aws'
         AND kind = 'system' AND attempted_at <= $2
         AND (strpos(source, '/') = 0 OR NOT complete)
         AND split_part(source, '/', 1) <> ALL($3)",
    )
    .bind(&config.workspace)
    .bind(started_at)
    .bind(&connected_ids)
    .execute(&mut *connection)
    .await?;
    let mut accounts = collected.accounts;
    // An account removed, or removed and added again, while the run read it records nothing and
    // says nothing about the others.
    accounts.retain(|account| {
        connected.iter().any(|current| {
            current.account_id == account.config.account_id && current.added_at == account.added_at
        })
    });
    collect::identity_center::settle_members(
        accounts
            .iter_mut()
            .map(|account| &mut account.reading.evaluations),
    );
    let mut runs = Vec::new();
    let mut read_ids = Vec::new();
    let mut health = Vec::new();
    let mut feeds = Vec::new();
    for account in accounts {
        if account.reading.inspector_feed.on() {
            feeds.push((
                account.config.account_id.clone(),
                account.reading.inspector_feed.settle(
                    &account.config.account_id,
                    &account.config.label().to_string(),
                    &account.reading.regions,
                    started_at,
                ),
            ));
        }
        read_ids.push(account.config.account_id.clone());
        health.push(account.reading.health);
        runs.push(record_account(connection, account, started_at).await?);
    }
    // An account added while the run read the others is a gap in the connection's health and in
    // what this collection listed.
    health.extend(
        connected_ids
            .iter()
            .filter(|id| !read_ids.iter().any(|read| read == *id))
            .map(|_| HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            }),
    );
    sqlx::query(
        "INSERT INTO asset_syncs (workspace_id, provider, source, kind, attempted_at, complete)
         SELECT $1, 'aws', account, 'system', $2, false FROM unnest($3::text[]) AS account
         WHERE account <> ALL($4)
         ON CONFLICT (workspace_id, provider, source, kind) DO UPDATE
         SET attempted_at = GREATEST(asset_syncs.attempted_at, EXCLUDED.attempted_at),
             complete = false",
    )
    .bind(&config.workspace)
    .bind(started_at)
    .bind(&connected_ids)
    .bind(&read_ids)
    .execute(&mut *connection)
    .await?;
    let every_account_read = runs.len() == connected.len() && runs.iter().all(|run| run.complete);
    health::record_change(
        connection,
        &config.workspace,
        Provider::Aws,
        combined_health(&health),
    )
    .await?;
    // Every account the connection reads now. One it read under earlier settings is read no more.
    let reads: Vec<String> = connected
        .iter()
        .map(|account| account.account_id.clone())
        .collect();
    open_compliance_connectors::checks::note_run_targets(
        connection,
        &config.workspace,
        Provider::Aws,
        &reads,
        started_at,
    )
    .await?;
    let mut own_run = None;
    for run in runs {
        let id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO aws_runs (workspace_id, account_id, trigger, requested_by_member_id,
                 started_at, finished_at, complete, regions, unread_regions, failure, checks,
                 collection_complete)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             RETURNING id",
        )
        .bind(&config.workspace)
        .bind(&run.config.account_id)
        .bind(match trigger {
            Trigger::Scheduled => "scheduled",
            Trigger::Manual => "manual",
        })
        .bind(member)
        .bind(started_at)
        .bind(run.finished_at)
        .bind(run.complete)
        .bind(&run.regions)
        .bind(&run.unread_regions)
        .bind(run.failure.map(Failure::as_str))
        .bind(Json(&run.checks))
        .bind(every_account_read)
        .fetch_one(&mut *connection)
        .await?;
        if run.config.account_id == config.account_id {
            own_run = Some(id);
        }
    }
    // Last, since it holds the register's rows: health and test results are written before them.
    if !feeds.is_empty() {
        inspector_feed::store(
            connection,
            &config.workspace,
            member,
            &feeds,
            feeds.len() == connected.len(),
            started_at,
        )
        .await?;
    }
    own_run.ok_or_else(|| sqlx::Error::RowNotFound.into())
}

/// Stores what a run read of one account.
async fn record_account(
    connection: &mut PgConnection,
    account: AccountReading,
    started_at: DateTime<Utc>,
) -> Result<AccountRun, store::StoreError> {
    let AccountReading {
        config,
        finished_at,
        reading,
        ..
    } = account;
    // An account failure has no listings to reconcile. Invalidate only this account's
    // coverage, including a first attempt before any regions could be enumerated.
    if reading.failure.is_some() {
        sqlx::query(
            "UPDATE asset_syncs SET complete = false, attempted_at = $3
             WHERE workspace_id = $1 AND provider = 'aws' AND kind = 'system'
               AND split_part(source, '/', 1) = $2 AND attempted_at <= $3",
        )
        .bind(&config.workspace)
        .bind(&config.account_id)
        .bind(started_at)
        .execute(&mut *connection)
        .await?;
        sqlx::query(
            "INSERT INTO asset_syncs (workspace_id, provider, source, kind, attempted_at, complete)
             VALUES ($1, 'aws', $2, 'system', $3, false)
             ON CONFLICT (workspace_id, provider, source, kind) DO UPDATE
             SET attempted_at = GREATEST(asset_syncs.attempted_at, EXCLUDED.attempted_at)",
        )
        .bind(&config.workspace)
        .bind(&config.account_id)
        .bind(started_at)
        .execute(&mut *connection)
        .await?;
    } else {
        // A successful account read supersedes this account's failures and its stale warnings
        // outside the current selection. Other accounts keep theirs.
        let mut listed_in = reading.regions.clone();
        listed_in.push(sdk::inventory::GLOBAL.to_owned());
        sqlx::query(
            "DELETE FROM asset_syncs WHERE workspace_id = $1 AND provider = 'aws'
             AND kind = 'system' AND attempted_at <= $3
             AND split_part(source, '/', 1) = $2
             AND (strpos(source, '/') = 0
                  OR (NOT complete AND split_part(source, '/', 2) <> ALL($4::text[])))",
        )
        .bind(&config.workspace)
        .bind(&config.account_id)
        .bind(started_at)
        .bind(&listed_in)
        .execute(&mut *connection)
        .await?;
    }
    let mut complete = reading.failure.is_none();
    for listing in reading.inventory {
        complete &= listing
            .store(
                connection,
                &config.workspace,
                &config.account_id,
                started_at,
            )
            .await?;
    }
    let mut checks = Vec::new();
    let mut unread_regions: Vec<String> = Vec::new();
    for (rule, evaluation) in reading.evaluations {
        let unread = evaluation.unread.clone();
        let passed_over = evaluation.passed_over.clone();
        let result = collect::recorded(
            &config.workspace,
            config.label(),
            &reading.regions,
            rule,
            evaluation,
            started_at,
            finished_at,
        );
        let failed = if result.outcome() == Outcome::NotApplicable && reading.left_out.any() {
            left_out::failed_before(connection, &config.workspace, result.collection()).await?
        } else {
            Vec::new()
        };
        let check_id = store::record_leaving_out(
            connection,
            &config.workspace,
            &result,
            &reading.left_out.recorded(rule.id, &failed),
            &reading.left_out.held(&failed),
        )
        .await?;
        if result.outcome() == Outcome::Passed {
            contract_untested::record(
                connection,
                &config.workspace,
                &check_id,
                &passed_over,
                Some(&reading.regions),
            )
            .await?;
        }
        contract_untested::follow(connection, &config.workspace, &check_id).await?;
        let coverage = &result.collection().coverage;
        complete &= coverage.complete_for_connection();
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
    Ok(AccountRun {
        config,
        finished_at,
        complete,
        regions: reading.regions,
        unread_regions,
        failure: reading.failure,
        checks,
    })
}

/// How long after an account was added or removed the schedule keeps trying to read the accounts
/// without waiting for the next due time. After that an added account shows as not read until the
/// next run.
const FIRST_READ_HOURS: i32 = 1;

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = aws_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when a run is due, an account just added was never read, or
/// nothing was read since an account was removed (a result of the others may have rested on it),
/// and no run holds the lease: it moves the next due time one interval on and takes the lease, so
/// another server does not run it too.
pub(crate) async fn claim_due(
    pool: &PgPool,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE aws_check_schedules
         SET {TAKE}, next_due_at = CASE WHEN enabled
             THEN statement_timestamp() + make_interval(hours => interval_hours)
             ELSE next_due_at END
         WHERE workspace_id = $2
           AND ((enabled AND next_due_at <= statement_timestamp()) OR EXISTS (
               SELECT 1 FROM aws_accounts account
               WHERE account.workspace_id = $2 AND account.removed_at IS NULL
                 AND account.added_at > statement_timestamp() - make_interval(hours => $3)
                 AND NOT EXISTS (
                     SELECT 1 FROM aws_runs run
                     WHERE run.workspace_id = $2 AND run.account_id = account.account_id
                       AND run.started_at >= account.added_at))
             OR EXISTS (
               SELECT 1 FROM aws_accounts account
               WHERE account.workspace_id = $2
                 AND account.removed_at > statement_timestamp() - make_interval(hours => $3)
                 AND NOT EXISTS (
                     SELECT 1 FROM aws_runs run
                     WHERE run.workspace_id = $2 AND run.started_at >= account.removed_at)))
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING claim_fence"
    )))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .bind(FIRST_READ_HOURS)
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
    Ok(crate::connector_contract::schedule::claim_manual(
        connection,
        crate::connector_contract::Provider::Aws,
        workspace,
    )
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

/// Every user of every connected account, or `None` when one account could not be read: a review
/// never starts from a list that leaves an account out. An error is our own database's. Added
/// accounts put their own account before the user, because two accounts can hold a user of the same
/// name.
pub async fn review_accounts(
    pool: &PgPool,
    config: &Config,
) -> Result<Option<Vec<open_compliance_connectors::ReviewIdentity>>, sqlx::Error> {
    let configs = accounts::configs_from(pool, config).await?;
    let read = futures_util::future::join_all(configs.iter().map(review_account)).await;
    let mut reviewed = Vec::new();
    for users in read {
        let Some(users) = users else {
            return Ok(None);
        };
        reviewed.extend(users);
    }
    Ok(Some(reviewed))
}

async fn review_account(
    config: &Config,
) -> Option<Vec<open_compliance_connectors::ReviewIdentity>> {
    use source::{Authorization, Source};
    let session = sdk::Session::open(config).await.ok()?;
    let requested = session.request_credential_report().await;
    let items = collect::all_pages(|token| session.authorization_details(token))
        .await
        .ok()?;
    let report = collect::report_when_ready(
        &session,
        requested,
        tokio::time::Instant::now() + std::time::Duration::from_secs(8),
    )
    .await
    .ok();
    let mut credentials: std::collections::HashMap<_, _> = report
        .into_iter()
        .flat_map(|r| r.users)
        .map(|u| (u.name.clone(), u))
        .collect();
    let mut accounts = Vec::new();
    for item in items {
        if let Authorization::User(user) = item {
            let row = credentials.remove(&user.name);
            accounts.push(open_compliance_connectors::ReviewIdentity {
                // The account's display name in `account` can be edited, its ID cannot.
                subject: Some(format!("{}/{}", config.account_id(), user.name)),
                account: match config.account_name {
                    None => user.name.clone(),
                    Some(_) => format!("{}: {}", config.label(), user.name),
                },
                user_name: Some(user.name),
                roles: user.groups,
                mfa: row.as_ref().map(|r| r.mfa_active),
                last_activity: row.and_then(|r| r.password_last_used.parse().ok()),
                ..Default::default()
            });
        }
    }
    Some(accounts)
}
