//! Datadog connector: a read-only API client reads log indexes and retention periods, log archive
//! destinations and health states, Cloud SIEM security monitoring rules, and alerting monitors on
//! demand and on the schedule an operator enables. Every run keeps a full receipt that replays
//! offline.

pub mod client;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
#[cfg(any(test, feature = "test-support"))]
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{ApiKey, AppKey, Datadog, ValidateError},
    rules::{Inputs, Outcome, Receipt, SourceError},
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
    connector_inventory::{self, CollectionState, SecretReference, secret_reference},
    test_settings::{self, Settings},
};

pub use self::rules::{CATALOG, JUDGE, PARAMETER_INPUTS, PARAMETERS, RULE};

/// Connector provider identity for Datadog.
pub const PROVIDER: Provider = Provider::Datadog;
/// Collector version recorded on every contract check run.
pub const COLLECTOR_VERSION: &str = rules::COLLECTOR_VERSION;

const WORKSPACE: &str = "OPEN_COMPLIANCE_DATADOG_WORKSPACE";
const SITE: &str = "OPEN_COMPLIANCE_DATADOG_SITE";
const API_KEY_FILE: &str = "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE";
const APP_KEY_FILE: &str = "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE";

/// Every Datadog deployment setting; the connector is configured when any is set.
pub const SETTINGS: [&str; 4] = [WORKSPACE, SITE, API_KEY_FILE, APP_KEY_FILE];

/// The Activity event recorded when an operator triggers a manual Datadog run.
pub const COLLECTED: &str = "datadog_collected";

/// Deployment settings for one workspace's Datadog connection. Both key files are read fresh at
/// run time via `connector_inventory::secret_reference::read_path` so key rotation requires no
/// restart; neither key file paths nor key values ever print in `Debug`.
pub struct Config {
    workspace: String,
    site: String,
    site_label: String,
    api_key_file: PathBuf,
    app_key_file: PathBuf,
    datadog: Datadog,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("site", &self.site)
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Canonical Datadog site parameter (for example `datadoghq.com` or `datadoghq.eu`).
    pub fn site(&self) -> &str {
        &self.site
    }

    /// Official Datadog site label (for example `US1`, `EU1`, `US1-FED`).
    pub fn site_label(&self) -> &str {
        &self.site_label
    }

    /// Human-readable target display name for contract checks.
    pub fn target_name(&self) -> String {
        format!("Datadog {} ({})", self.site_label, self.site)
    }

    /// Where the Datadog API key is read from; the key itself stays in memory only.
    pub fn api_key_file(&self) -> String {
        self.api_key_file.display().to_string()
    }

    /// Where the Datadog Application key is read from; the key itself stays in memory only.
    pub fn app_key_file(&self) -> String {
        self.app_key_file.display().to_string()
    }

    /// Connector inventory secret reference for this deployment bootstrap.
    pub fn secret_reference(&self) -> SecretReference {
        SecretReference::file(self.app_key_file())
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when none of the Datadog settings
    /// are present. Refuses public demo mode and refuses starting without shared OIDC.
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
                "the Datadog connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Datadog connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let (site, site_label, origin) = read(SITE)
            .as_deref()
            .and_then(client::parse_site)
            .ok_or_else(|| {
                invalid_setting(
                    SITE,
                    "must be one of the nine official Datadog site parameters (for example datadoghq.com or datadoghq.eu)",
                )
            })?;
        let api_key_file = read(API_KEY_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(API_KEY_FILE, "must name the API key file on the server")
            })?;
        let app_key_file = read(APP_KEY_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    APP_KEY_FILE,
                    "must name the Application key file on the server",
                )
            })?;
        let datadog =
            Datadog::new(origin).map_err(|_| io::Error::other("no HTTPS client for Datadog"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            site: site.to_owned(),
            site_label: site_label.to_owned(),
            api_key_file,
            app_key_file,
            datadog,
        })))
    }

    /// A connector served from a local synthetic HTTP origin in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        origin: Url,
        api_key_file: PathBuf,
        app_key_file: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            site: "datadoghq.com".to_owned(),
            site_label: "US1".to_owned(),
            api_key_file,
            app_key_file,
            datadog: Datadog::new(origin).unwrap(),
        })
    }

    /// A fixture connector using a custom retry backoff unit so rate-limit tests run quickly.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_backoff(
        workspace: &str,
        origin: Url,
        api_key_file: PathBuf,
        app_key_file: PathBuf,
        backoff_unit: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            site: "datadoghq.com".to_owned(),
            site_label: "US1".to_owned(),
            api_key_file,
            app_key_file,
            datadog: Datadog::new(origin)
                .unwrap()
                .with_backoff_unit(backoff_unit),
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DatadogRunTrigger)]
pub enum RunTrigger {
    Scheduled,
    Manual,
}

/// Why a run failed before reading Datadog endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DatadogRunFailure)]
pub enum Failure {
    /// Either the API key file or Application key file could not be read or held no usable key.
    SecretUnreadable,
    /// Datadog refused the API key or Application key (invalid, revoked, or expired).
    CredentialsRefused,
    /// Datadog rate-limited API key validation beyond the retry budget or run deadline.
    RateLimited,
    /// Datadog could not be reached or returned a transient error during validation.
    SourceUnavailable,
}

impl Failure {
    fn as_str(self) -> &'static str {
        match self {
            Self::SecretUnreadable => "secret_unreadable",
            Self::CredentialsRefused => "credentials_refused",
            Self::RateLimited => "rate_limited",
            Self::SourceUnavailable => "source_unavailable",
        }
    }
}

/// Summary returned after storing one completed run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSummary {
    pub id: i64,
    pub check_id: String,
    pub outcome: Outcome,
    pub complete: bool,
}

/// What one run read from Datadog before storing to PostgreSQL.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub settings: Settings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

fn set_all_errors(inputs: &mut Inputs, error: SourceError) {
    inputs.indexes_error = Some(error);
    inputs.archives_error = Some(error);
    inputs.security_rules_error = Some(error);
    inputs.monitors_error = Some(error);
}

fn resolve_ambiguous_forbidden(
    error: Option<SourceError>,
    any_ok_or_explicit_permission: bool,
) -> Option<SourceError> {
    match error {
        Some(SourceError::ForbiddenAmbiguous) => Some(if any_ok_or_explicit_permission {
            SourceError::PermissionDenied
        } else {
            SourceError::Authentication
        }),
        other => other,
    }
}

/// Performs one Datadog collection without database access under `settings`.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        observed_at: started_at,
        indexes: Vec::new(),
        indexes_error: None,
        archives: Vec::new(),
        archives_error: None,
        security_rules: Vec::new(),
        security_rules_error: None,
        monitors: Vec::new(),
        monitors_error: None,
        missing_permissions: Vec::new(),
    };

    let api_key = secret_reference::read_path(&config.api_key_file)
        .await
        .ok()
        .and_then(|raw| ApiKey::new(&raw));
    let app_key = secret_reference::read_path(&config.app_key_file)
        .await
        .ok()
        .and_then(|raw| AppKey::new(&raw));

    let failure = match (api_key, app_key) {
        (Some(api_key), Some(app_key)) => {
            match config.datadog.validate_api_key(&api_key, deadline).await {
                Ok(()) => {
                    let indexes = config
                        .datadog
                        .list_indexes(&api_key, &app_key, deadline)
                        .await;
                    let archives = config
                        .datadog
                        .list_archives(&api_key, &app_key, deadline)
                        .await;
                    let security_rules = config
                        .datadog
                        .list_security_rules(&api_key, &app_key, deadline)
                        .await;
                    let monitors = config
                        .datadog
                        .list_monitors(&api_key, &app_key, deadline)
                        .await;

                    let any_ok = indexes.error.is_none()
                        || archives.error.is_none()
                        || security_rules.error.is_none()
                        || monitors.error.is_none()
                        || !security_rules.items.is_empty()
                        || !monitors.items.is_empty();
                    let any_explicit_permission = [
                        indexes.error,
                        archives.error,
                        security_rules.error,
                        monitors.error,
                    ]
                    .contains(&Some(SourceError::PermissionDenied));
                    let resolve_as_permission = any_ok || any_explicit_permission;

                    let indexes_error =
                        resolve_ambiguous_forbidden(indexes.error, resolve_as_permission);
                    let archives_error =
                        resolve_ambiguous_forbidden(archives.error, resolve_as_permission);
                    let security_rules_error =
                        resolve_ambiguous_forbidden(security_rules.error, resolve_as_permission);
                    let monitors_error =
                        resolve_ambiguous_forbidden(monitors.error, resolve_as_permission);

                    inputs.indexes = indexes.items;
                    inputs.indexes_error = indexes_error;
                    inputs.archives = archives.items;
                    inputs.archives_error = archives_error;
                    inputs.security_rules = security_rules.items;
                    inputs.security_rules_error = security_rules_error;
                    inputs.monitors = monitors.items;
                    inputs.monitors_error = monitors_error;

                    for (error, permission) in [
                        (inputs.indexes_error, rules::PERM_LOGS_READ_CONFIG),
                        (inputs.archives_error, rules::PERM_LOGS_READ_ARCHIVES),
                        (inputs.security_rules_error, rules::PERM_SECURITY_RULES_READ),
                        (inputs.monitors_error, rules::PERM_MONITORS_READ),
                    ] {
                        if error == Some(SourceError::PermissionDenied) {
                            inputs.missing_permissions.push(permission.to_owned());
                        }
                    }

                    let all_auth_failed = !any_ok
                        && [
                            inputs.indexes_error,
                            inputs.archives_error,
                            inputs.security_rules_error,
                            inputs.monitors_error,
                        ]
                        .into_iter()
                        .all(|error| error == Some(SourceError::Authentication));
                    if all_auth_failed {
                        Some(Failure::CredentialsRefused)
                    } else {
                        None
                    }
                }
                Err(ValidateError::CredentialsRefused) => {
                    set_all_errors(&mut inputs, SourceError::Authentication);
                    Some(Failure::CredentialsRefused)
                }
                Err(ValidateError::RateLimited) => {
                    set_all_errors(&mut inputs, SourceError::RateLimited);
                    Some(Failure::RateLimited)
                }
                Err(ValidateError::Unavailable) => {
                    set_all_errors(&mut inputs, SourceError::Unavailable);
                    Some(Failure::SourceUnavailable)
                }
            }
        }
        _ => {
            set_all_errors(&mut inputs, SourceError::Authentication);
            Some(Failure::SecretUnreadable)
        }
    };

    inputs.observed_at = Utc::now().max(started_at);
    let health = rules::run_health(&inputs, failure);
    let receipt = Receipt::new(inputs, settings);
    Collected {
        started_at,
        settings: settings.clone(),
        receipt,
        failure,
        health,
    }
}

/// Reads test settings from PostgreSQL, releases the connection, and performs the Datadog
/// collection over HTTP.
pub async fn collect(
    pool: &PgPool,
    config: &Config,
    deadline: tokio::time::Instant,
) -> Result<Collected, sqlx::Error> {
    let settings = {
        let mut connection = pool.acquire().await?;
        test_settings::resolve(&mut connection, &config.workspace, &rules::PARAMETERS).await?
    };
    Ok(observe(config, &settings, deadline).await)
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

/// Whether a run finished without a connection or provider gap. A check left undecided only by an
/// unset test setting does not mark the run incomplete.
pub(crate) fn run_complete(collected: &Collected, result: &CheckResult) -> bool {
    collected.failure.is_none() && result.collection().coverage.complete_for_connection()
}

/// Stores one run in the caller's transaction: the contract check record, connection health, full
/// receipt, and for a manual run its Activity event. Refuses recording if the connector was
/// disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: RunTrigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<RunSummary, RunError> {
    if connector_inventory::disconnected_held(connection, &config.workspace, PROVIDER).await? {
        return Err(RunError::Disconnected);
    }
    let receipt = &collected.receipt;
    let target_name = config.target_name();
    let result = rules::result(
        &config.workspace,
        config.site(),
        &target_name,
        &receipt.inputs,
        &receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    let check_id = store::record(connection, &config.workspace, &result).await?;
    health::record_change(connection, &config.workspace, PROVIDER, collected.health).await?;
    let complete = run_complete(&collected, &result);
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO datadog_runs (workspace_id, site, trigger,
             requested_by_member_id, started_at, finished_at, outcome, complete, failure,
             check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(config.site())
    .bind(match trigger {
        RunTrigger::Scheduled => "scheduled",
        RunTrigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(result.outcome().as_str())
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
        outcome: receipt.assessment.outcome,
        complete,
    })
}

/// Whether the latest recorded run for `(workspace, site)` reached a decided outcome (`passed` or
/// `failed`) AND replaying that run's stored receipt under current resolved settings still reaches
/// a decided outcome (`passed` or `failed`).
pub async fn latest_run_decided(
    connection: &mut PgConnection,
    workspace: &str,
    site: &str,
    settings: &Settings,
) -> Result<bool, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Json<serde_json::Value>)>(
        "SELECT outcome, receipt
         FROM datadog_runs
         WHERE workspace_id = $1 AND site = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(site)
    .fetch_optional(connection)
    .await?;
    let Some((outcome, Json(raw_receipt))) = row else {
        return Ok(false);
    };
    if outcome != "passed" && outcome != "failed" {
        return Ok(false);
    }
    let Ok(receipt) = serde_json::from_value::<Receipt>(raw_receipt) else {
        return Ok(false);
    };
    Ok(matches!(
        receipt.replay(settings).outcome,
        Outcome::Passed | Outcome::Failed
    ))
}

/// The enabled schedule interval in hours for `workspace`, if any.
pub async fn interval_hours(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT interval_hours FROM datadog_check_schedules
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
            tracing::error!("Datadog run lease could not be released");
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
                "Datadog run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Datadog run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = datadog_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, and no run currently holds the lease.
/// Keeps scheduled collection paused on restored installations until confirmed.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE datadog_check_schedules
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
        "INSERT INTO datadog_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE datadog_check_schedules.lease_until IS NULL
            OR datadog_check_schedules.lease_until <= statement_timestamp()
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
        "SELECT true FROM datadog_check_schedules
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
        "UPDATE datadog_check_schedules SET lease_until = NULL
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
                tracing::error!("Datadog connection state could not be read");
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
            Err(_) => tracing::error!("Datadog schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
