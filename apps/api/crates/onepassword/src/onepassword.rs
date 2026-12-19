//! 1Password connector: an OAuth 2.0 client-credentials API client with the `users.view` and
//! `audit-events.view` scopes lists active and suspended 1Password users and 120-day MFA and
//! sign-in audit event metadata, joins them against the workspace's recorded HR people roster, and
//! evaluates workforce enrolment and leaver suspension on demand and on the schedule an operator
//! enables. Every run keeps a full receipt that replays offline.

pub mod client;
pub mod mfa;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
#[cfg(any(test, feature = "test-support"))]
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{ClientSecret, LOOKBACK_DAYS, OnePassword, TokenFailure},
    rules::{AuditEventsSummary, Inputs, Outcome, Receipt, RosterSnapshot, SourceError},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CheckResult, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store,
    },
    connector_inventory::{self, CollectionState, SecretReference},
    hr_roster,
    test_settings::{self, Settings},
};

pub use self::rules::{
    ALL_PARAMETERS, CATALOG, JUDGE, JUDGE_V1, JUDGES, MFA_JUDGE, MFA_PARAMETERS, MFA_RULE,
    PARAMETER_INPUTS, PARAMETERS, RULE, RULE_V1, RULES, V1_RULES,
};

/// Connector provider identity for 1Password.
pub const PROVIDER: Provider = Provider::Onepassword;
/// Collector version recorded on every contract check run.
pub const COLLECTOR_VERSION: &str = rules::COLLECTOR_VERSION;

const WORKSPACE: &str = "OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE";
const BASE_URL: &str = "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL";
const ACCOUNT_ID: &str = "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE";

/// Every 1Password deployment setting; the connector is configured when any is set.
pub const SETTINGS: [&str; 5] = [
    WORKSPACE,
    BASE_URL,
    ACCOUNT_ID,
    CLIENT_ID,
    CLIENT_SECRET_FILE,
];

/// The Activity event recorded when an operator triggers a manual 1Password run.
pub const COLLECTED: &str = "onepassword_collected";

/// Deployment settings for one workspace's 1Password connection. The client secret file is read
/// fresh at run time so rotation requires no restart; neither the file path nor secret contents
/// ever print in `Debug`.
pub struct Config {
    workspace: String,
    base_url: String,
    region_label: String,
    account_id: String,
    client_id: String,
    client_secret_file: PathBuf,
    client: OnePassword,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("base_url", &self.base_url)
            .field("account_id", &self.account_id)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

fn valid_client_id(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b':')
}

impl Config {
    /// Read from the connected target without recording evidence or changing health.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = ClientSecret::new(value) else {
            return false;
        };
        let until = deadline();
        let Ok(access) = self.client.token(&self.client_id, &token, until).await else {
            return false;
        };
        self.client
            .users(&self.account_id, &access, until)
            .await
            .error
            .is_none()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Canonical 1Password regional HTTPS origin without trailing slash (for example
    /// `https://api.1password.com`).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// 1Password region label (for example `1Password.com (US)`).
    pub fn region_label(&self) -> &str {
        &self.region_label
    }

    /// The 26-character uppercase alphanumeric 1Password Account ID — canonical scope/target key.
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Human-readable target display name for contract checks.
    pub fn target_name(&self) -> String {
        format!("1Password ({})", self.region_label)
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Where the client secret is read from; the secret itself stays in memory only.
    pub fn client_secret_file(&self) -> String {
        self.client_secret_file.display().to_string()
    }

    /// Connector inventory secret reference for this deployment bootstrap.
    pub fn secret_reference(&self) -> SecretReference {
        SecretReference::file(self.client_secret_file())
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when none of the 1Password
    /// settings are present. Refuses public demo mode and refuses starting without shared OIDC.
    pub fn load(policy: &access::AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::from_settings(policy, shared_oidc, setting)
    }

    pub fn from_settings(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        read: impl Fn(&str) -> Option<String>,
    ) -> io::Result<Option<Arc<Self>>> {
        if SETTINGS.iter().all(|key| read(key).is_none()) {
            return Ok(None);
        }
        if policy.public_demo {
            return Err(io::Error::other(
                "the 1Password connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the 1Password connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let (origin, label) = read(BASE_URL)
            .as_deref()
            .and_then(client::parse_region_origin)
            .ok_or_else(|| {
                invalid_setting(
                    BASE_URL,
                    "must be one of the official 1Password regional HTTPS base URLs with no path",
                )
            })?;
        let account_id = read(ACCOUNT_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| client::valid_account_id(id))
            .ok_or_else(|| {
                invalid_setting(
                    ACCOUNT_ID,
                    "must be a 26-character uppercase alphanumeric 1Password Account ID",
                )
            })?;
        let client_id = read(CLIENT_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| valid_client_id(id))
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_ID,
                    "must be the 1Password OAuth client ID with no whitespace or ':'",
                )
            })?;
        let client_secret_file = read(CLIENT_SECRET_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_SECRET_FILE,
                    "must name the client secret file on the server",
                )
            })?;
        let base_url = client::canonical_base_url(&origin);
        let client = OnePassword::new(origin)
            .map_err(|_| io::Error::other("no HTTPS client for 1Password"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            base_url,
            region_label: label.to_owned(),
            account_id,
            client_id,
            client_secret_file,
            client,
        })))
    }

    /// A connector served from a local synthetic HTTP origin in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        origin: Url,
        account_id: &str,
        client_id: &str,
        client_secret_file: PathBuf,
    ) -> Arc<Self> {
        let base_url = client::canonical_base_url(&origin);
        let region_label = client::region_label(&origin)
            .map(str::to_owned)
            .unwrap_or_else(|| "1Password.com (US)".to_owned());
        Arc::new(Self {
            workspace: workspace.to_owned(),
            base_url,
            region_label,
            account_id: account_id.to_owned(),
            client_id: client_id.to_owned(),
            client_secret_file,
            client: OnePassword::new(origin).unwrap(),
        })
    }

    /// A fixture connector using a custom retry backoff unit so rate-limit tests run quickly.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_backoff(
        workspace: &str,
        origin: Url,
        account_id: &str,
        client_id: &str,
        client_secret_file: PathBuf,
        backoff_unit: Duration,
    ) -> Arc<Self> {
        let base_url = client::canonical_base_url(&origin);
        let region_label = client::region_label(&origin)
            .map(str::to_owned)
            .unwrap_or_else(|| "1Password.com (US)".to_owned());
        Arc::new(Self {
            workspace: workspace.to_owned(),
            base_url,
            region_label,
            account_id: account_id.to_owned(),
            client_id: client_id.to_owned(),
            client_secret_file,
            client: OnePassword::new(origin)
                .unwrap()
                .with_backoff_unit(backoff_unit),
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OnepasswordRunTrigger)]
pub enum RunTrigger {
    Scheduled,
    Manual,
}

/// Why a run failed before reading 1Password endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OnepasswordFailure)]
pub enum Failure {
    /// The client secret file could not be read or held no usable secret.
    SecretUnreadable,
    /// 1Password refused the client credentials (invalid, revoked or expired).
    TokenRefused,
    /// 1Password rate-limited token issuance beyond the retry budget.
    RateLimited,
    /// 1Password's token endpoint was unreachable or returned a transient error.
    TokenUnavailable,
}

impl Failure {
    fn as_str(self) -> &'static str {
        match self {
            Self::SecretUnreadable => "secret_unreadable",
            Self::TokenRefused => "token_refused",
            Self::RateLimited => "rate_limited",
            Self::TokenUnavailable => "token_unavailable",
        }
    }
}

/// Summary returned after storing one completed run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSummary {
    pub id: i64,
    pub check_id: String,
    pub mfa_check_id: String,
    pub outcome: Outcome,
    pub mfa_outcome: Outcome,
    pub complete: bool,
}

/// What one run read from 1Password before storing to PostgreSQL.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub settings: Settings,
    pub mfa_settings: Settings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Performs one 1Password collection without database access, joining against `roster` under
/// `settings` (using default unset settings for `onepassword-mfa-not-disabled`).
pub async fn observe(
    config: &Config,
    roster: Option<hr_roster::Recorded>,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let default_mfa = Settings::defaults(rules::MFA_PARAMETERS.parameters);
    observe_latest(
        config,
        roster.map_or(hr_roster::Latest::None, hr_roster::Latest::One),
        settings,
        &default_mfa,
        deadline,
    )
    .await
}

/// Performs one 1Password collection without database access under explicit enrolment and MFA
/// settings.
pub async fn observe_with_mfa(
    config: &Config,
    roster: Option<hr_roster::Recorded>,
    settings: &Settings,
    mfa_settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    observe_latest(
        config,
        roster.map_or(hr_roster::Latest::None, hr_roster::Latest::One),
        settings,
        mfa_settings,
        deadline,
    )
    .await
}

/// Same as [`observe_with_mfa`], accepting [`hr_roster::Latest`] so multi-HR conflicts fail closed.
pub async fn observe_latest(
    config: &Config,
    roster: hr_roster::Latest,
    settings: &Settings,
    mfa_settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let window_from = started_at - ChronoDuration::days(LOOKBACK_DAYS);
    let (roster, hr_roster_conflicts) = roster.into_parts();
    let mut inputs = Inputs {
        observed_at: started_at,
        window_from,
        roster: roster.map(RosterSnapshot::from_recorded),
        hr_roster_conflicts,
        token_scopes: None,
        users: Vec::new(),
        users_error: None,
        audit_events: AuditEventsSummary::default(),
        audit_events_error: None,
        missing_scopes: Vec::new(),
    };

    let secret = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Onepassword,
        CLIENT_SECRET_FILE,
        &config.client_secret_file,
        ClientSecret::new,
    )
    .await;

    let failure = match secret {
        None => {
            inputs.users_error = Some(SourceError::Authentication);
            inputs.audit_events_error = Some(SourceError::Authentication);
            Some(Failure::SecretUnreadable)
        }
        Some(secret) => match config
            .client
            .token(&config.client_id, &secret, deadline)
            .await
        {
            Ok(token) => {
                inputs.token_scopes = token
                    .granted_scopes()
                    .map(|scopes| scopes.iter().cloned().collect());
                let users_listing = config
                    .client
                    .users(&config.account_id, &token, deadline)
                    .await;
                if users_listing.error == Some(SourceError::ScopeDenied) {
                    inputs.missing_scopes.push(rules::USERS_SCOPE.to_owned());
                }
                inputs.users = users_listing.items;
                inputs.users_error = users_listing.error;

                // Independent endpoint execution: once token() succeeds, still call audit_events()
                // even if users() returned ScopeDenied or ScimUnsupported; stop early ONLY on
                // SourceError::Authentication.
                if inputs.users_error == Some(SourceError::Authentication) {
                    inputs.audit_events_error = Some(SourceError::Authentication);
                } else {
                    let events_listing = config
                        .client
                        .audit_events(
                            &config.account_id,
                            &token,
                            window_from,
                            started_at,
                            deadline,
                        )
                        .await;
                    if events_listing.error == Some(SourceError::ScopeDenied) {
                        inputs
                            .missing_scopes
                            .push(rules::AUDIT_EVENTS_SCOPE.to_owned());
                    }
                    inputs.audit_events = events_listing.summary;
                    inputs.audit_events_error = events_listing.error;
                }
                None
            }
            Err(TokenFailure::Refused) => {
                inputs.users_error = Some(SourceError::Authentication);
                inputs.audit_events_error = Some(SourceError::Authentication);
                Some(Failure::TokenRefused)
            }
            Err(TokenFailure::RateLimited) => {
                inputs.users_error = Some(SourceError::RateLimited);
                inputs.audit_events_error = Some(SourceError::RateLimited);
                Some(Failure::RateLimited)
            }
            Err(TokenFailure::Unavailable) => {
                inputs.users_error = Some(SourceError::Unavailable);
                inputs.audit_events_error = Some(SourceError::Unavailable);
                Some(Failure::TokenUnavailable)
            }
            Err(TokenFailure::ResponseTooLarge) => {
                inputs.users_error = Some(SourceError::ResponseTooLarge);
                inputs.audit_events_error = Some(SourceError::ResponseTooLarge);
                Some(Failure::TokenUnavailable)
            }
        },
    };

    inputs.observed_at = Utc::now().max(started_at);
    let health = rules::run_health(&inputs, failure);
    let receipt = Receipt::new_with_mfa(inputs, settings, mfa_settings);
    Collected {
        started_at,
        settings: settings.clone(),
        mfa_settings: mfa_settings.clone(),
        receipt,
        failure,
        health,
    }
}

/// Reads test settings for both 1Password rules and the latest HR people roster from PostgreSQL,
/// releases the connection, and performs the 1Password collection over HTTP.
pub async fn collect(
    pool: &PgPool,
    config: &Config,
    deadline: tokio::time::Instant,
) -> Result<Collected, sqlx::Error> {
    let (settings, mfa_settings, roster) = {
        let mut connection = pool.acquire().await?;
        let settings =
            test_settings::resolve(&mut connection, &config.workspace, &rules::PARAMETERS).await?;
        let mfa_settings =
            test_settings::resolve(&mut connection, &config.workspace, &rules::MFA_PARAMETERS)
                .await?;
        let roster = hr_roster::latest(&mut connection, &config.workspace).await?;
        (settings, mfa_settings, roster)
    };
    Ok(observe_latest(config, roster, &settings, &mfa_settings, deadline).await)
}

#[derive(Debug)]
pub enum RunError {
    Disconnected,
    Superseded,
    Store,
}

impl From<sqlx::Error> for RunError {
    fn from(_: sqlx::Error) -> Self {
        Self::Store
    }
}

impl From<store::StoreError> for RunError {
    fn from(_: store::StoreError) -> Self {
        Self::Store
    }
}

/// Deadline for a run holding the schedule lease.
pub fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// A run's hold on the workspace's schedule row; only the newest claim may record.
#[derive(Clone, Debug)]
pub struct Claim {
    workspace: String,
    fence: i64,
}

/// Whether a run finished without a connection or provider gap. A check left undecided only by
/// an unset test setting does not mark the run incomplete.
pub(crate) fn run_complete(
    collected: &Collected,
    enrolment: &CheckResult,
    mfa: &CheckResult,
) -> bool {
    collected.failure.is_none()
        && enrolment.collection().coverage.complete_for_connection()
        && mfa.collection().coverage.complete_for_connection()
}

/// Stores one run in the caller's transaction: both contract check records
/// (`onepassword-enrolment-and-leavers@2` and `onepassword-mfa-not-disabled@1`), connection
/// health, full receipt, and for a manual run its Activity event. Refuses recording if the
/// connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: RunTrigger,
    member: Option<&str>,
    mut collected: Collected,
) -> Result<RunSummary, RunError> {
    if connector_inventory::disconnected_held(connection, &config.workspace, PROVIDER).await? {
        return Err(RunError::Disconnected);
    }
    let target_name = config.target_name();
    let enrolment_result = rules::result(
        &config.workspace,
        config.account_id(),
        &target_name,
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    let mfa_assessment =
        collected.receipt.mfa_assessment.clone().unwrap_or_else(|| {
            rules::assess_mfa(&collected.receipt.inputs, &collected.mfa_settings)
        });
    let mfa_result = rules::mfa_result(
        &config.workspace,
        config.account_id(),
        &target_name,
        &collected.receipt.inputs,
        &mfa_assessment,
        &collected.mfa_settings,
        collected.started_at,
    );
    let check_id = store::record(connection, &config.workspace, &enrolment_result).await?;
    let mfa_check_id = store::record(connection, &config.workspace, &mfa_result).await?;
    collected.receipt.mfa_check_id = Some(mfa_check_id.clone());
    health::record_change(connection, &config.workspace, PROVIDER, collected.health).await?;
    let complete = run_complete(&collected, &enrolment_result, &mfa_result);
    let receipt = &collected.receipt;
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO onepassword_runs (workspace_id, account_id, base_url, trigger,
             requested_by_member_id, started_at, finished_at, outcome, complete, failure,
             check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(config.account_id())
    .bind(config.base_url())
    .bind(match trigger {
        RunTrigger::Scheduled => "scheduled",
        RunTrigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(enrolment_result.outcome().as_str())
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    if let Some(member) = member {
        access::event(
            connection,
            &config.workspace,
            member,
            COLLECTED,
            Some(&check_id),
        )
        .await?;
    }
    Ok(RunSummary {
        id,
        check_id,
        mfa_check_id,
        outcome: receipt.assessment.outcome,
        mfa_outcome: mfa_assessment.outcome,
        complete,
    })
}

/// Whether the latest recorded run for `(workspace, account_id, base_url)` reached a decided
/// outcome (`passed` or `failed`) for `onepassword-enrolment-and-leavers` AND replaying that
/// run's stored receipt under current resolved settings still reaches a decided outcome.
pub async fn latest_run_decided(
    connection: &mut PgConnection,
    workspace: &str,
    account_id: &str,
    base_url: &str,
    settings: &Settings,
) -> Result<bool, sqlx::Error> {
    rule_scope_decided(
        connection,
        workspace,
        account_id,
        base_url,
        rules::RULE.id,
        settings,
    )
    .await
}

/// Whether the latest recorded run for `(workspace, account_id, base_url)` reached a decided
/// outcome (`passed` or `failed`) for `rule_id` AND replaying that run's stored receipt under
/// `settings` still reaches a decided outcome (`passed` or `failed`).
///
/// For `onepassword-mfa-not-disabled`, `NotApplicable` (Unlock with SSO enforced) returns `false`
/// so connector coverage does not falsely claim 1Password covers MFA requirements.
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    account_id: &str,
    base_url: &str,
    rule_id: &str,
    settings: &Settings,
) -> Result<bool, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Json<serde_json::Value>)>(
        "SELECT outcome, receipt
         FROM onepassword_runs
         WHERE workspace_id = $1 AND account_id = $2 AND base_url = $3
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(account_id)
    .bind(base_url)
    .fetch_optional(connection)
    .await?;
    let Some((outcome, Json(raw_receipt))) = row else {
        return Ok(false);
    };
    let Ok(receipt) = serde_json::from_value::<Receipt>(raw_receipt) else {
        return Ok(false);
    };
    if rule_id == rules::RULE.id {
        if outcome != "passed" && outcome != "failed" {
            return Ok(false);
        }
        return Ok(matches!(
            receipt.replay(settings).outcome,
            Outcome::Passed | Outcome::Failed
        ));
    }
    if rule_id == rules::MFA_RULE.id {
        let recorded_decided = receipt.mfa_assessment.as_ref().is_some_and(|assessment| {
            matches!(assessment.outcome, Outcome::Passed | Outcome::Failed)
        });
        if !recorded_decided {
            return Ok(false);
        }
        return Ok(matches!(
            receipt.replay_mfa(settings).outcome,
            Outcome::Passed | Outcome::Failed
        ));
    }
    Ok(false)
}

/// The enabled schedule interval in hours for `workspace`, if any.
pub async fn interval_hours(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT interval_hours FROM onepassword_check_schedules
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Current recorded connection health for `workspace`.
pub async fn health(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<HealthState, sqlx::Error> {
    health::current(connection, workspace, PROVIDER).await
}

/// Executes one claimed run and records it if it still holds the newest claim fence; releases its
/// own lease on every exit path.
pub async fn run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: RunTrigger,
    member: Option<&str>,
) -> Result<RunSummary, RunError> {
    let recorded = async {
        let mut connection = pool.acquire().await?;
        let state = connector_inventory::collection_state(
            &mut connection,
            &config.workspace,
            PROVIDER,
            true,
        )
        .await?;
        if state == CollectionState::Disconnected {
            return Err(RunError::Disconnected);
        }
        drop(connection);
        let collected = collect(pool, config, deadline).await?;
        let mut tx = pool.begin().await?;
        if !lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        let summary = store_run(&mut tx, config, trigger, member, collected).await?;
        release(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(summary)
    }
    .await;
    if recorded.is_err() {
        let released = match pool.acquire().await {
            Ok(mut connection) => release(&mut connection, claim).await,
            Err(error) => Err(error),
        };
        if released.is_err() {
            tracing::error!("1Password run lease could not be released");
        }
    }
    recorded
}

/// Executes a claimed manual run on behalf of `member`.
pub async fn run_now(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    member: &str,
) -> Result<RunSummary, RunError> {
    run(
        pool,
        config,
        claim,
        deadline,
        RunTrigger::Manual,
        Some(member),
    )
    .await
}

/// Executes a claimed scheduled run.
pub async fn run_scheduled(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
) -> Result<RunSummary, RunError> {
    run(pool, config, claim, deadline, RunTrigger::Scheduled, None).await
}

/// Runs a claimed collection with failures logged; a failed run is recorded and the schedule
/// continues.
pub async fn run_logged(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: RunTrigger,
    member: Option<&str>,
) {
    match run(pool, config, claim, deadline, trigger, member).await {
        Ok(_) | Err(RunError::Disconnected) => {}
        Err(RunError::Superseded) => {
            tracing::warn!(
                "1Password run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("1Password run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = onepassword_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, not paused, and no run currently holds the
/// lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE onepassword_check_schedules
         SET {TAKE}, next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $2 AND enabled AND next_due_at <= statement_timestamp()
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING claim_fence"
    )))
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

/// Takes the lease for a manual run in the caller's transaction; returns `None` while another run
/// holds the lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO onepassword_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE onepassword_check_schedules.lease_until IS NULL
            OR onepassword_check_schedules.lease_until <= statement_timestamp()
         RETURNING claim_fence"
    )))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(connection)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    }))
}

async fn lock_claim(connection: &mut PgConnection, claim: &Claim) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM onepassword_check_schedules
         WHERE workspace_id = $1 AND claim_fence = $2
         FOR UPDATE",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .fetch_optional(connection)
    .await?
    .is_some())
}

async fn release(connection: &mut PgConnection, claim: &Claim) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE onepassword_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Background scheduler loop: polls the workspace's schedule and runs due checks while connected.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    loop {
        tick.tick().await;
        let disconnected = match pool.acquire().await {
            Ok(mut connection) => connector_inventory::collection_state(
                &mut connection,
                &config.workspace,
                PROVIDER,
                true,
            )
            .await
            .map(|state| state == CollectionState::Disconnected),
            Err(error) => Err(error),
        };
        match disconnected {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => {
                tracing::error!("1Password connection state could not be read");
                continue;
            }
        }
        let deadline = deadline();
        match claim_due(&pool, &config.workspace).await {
            Ok(Some(claim)) => {
                run_logged(
                    &pool,
                    &config,
                    &claim,
                    deadline,
                    RunTrigger::Scheduled,
                    None,
                )
                .await;
            }
            Ok(None) => {}
            Err(_) => tracing::error!("1Password schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
