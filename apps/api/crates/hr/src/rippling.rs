//! Rippling connector: an API token with read-only scopes lists the company's workers, its
//! departments and the devices Rippling IT manages. One run gives the people roster, the disk
//! encryption check and the check that every worker who left has an end date, on the schedule an
//! operator enables for the workspace and on demand; every run keeps a receipt that replays
//! offline.

pub mod client;
pub mod leavers;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{Rippling, Token},
    rules::{Inputs, Parameters, Platform, Receipt, SourceError},
};
use crate::{
    access,
    config::setting,
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store,
    },
    connector_inventory, hr_roster,
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_RIPPLING_WORKSPACE";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE";
const PLATFORMS: &str = "OPEN_COMPLIANCE_RIPPLING_PLATFORMS";
const SYNC_WINDOW: &str = "OPEN_COMPLIANCE_RIPPLING_MAX_DAYS_SINCE_MDM_SYNC";
/// Every Rippling setting: the connector is configured when any of them is set.
const SETTINGS: [&str; 4] = [WORKSPACE, TOKEN_FILE, PLATFORMS, SYNC_WINDOW];
/// The Activity event of a run an operator started.
pub(crate) const COLLECTED: &str = "rippling_collected";

/// The Rippling connection settings of this installation. The token is read from its file when
/// a run starts, so a rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    token_file: PathBuf,
    parameters: Parameters,
    rippling: Rippling,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("parameters", &self.parameters)
            .finish_non_exhaustive()
    }
}

fn invalid(key: &str, problem: &str) -> io::Error {
    io::Error::other(format!("{key} {problem}"))
}

impl Config {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn parameters(&self) -> &Parameters {
        &self.parameters
    }

    /// Where the API token is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no Rippling setting is present. A connector
    /// that holds provider credentials refuses to start without shared OIDC sign-in or in
    /// public demo mode.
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
                "the Rippling connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Rippling connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| invalid(WORKSPACE, "must name the workspace that owns the connector"))?;
        let token_file = read(TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| invalid(TOKEN_FILE, "must name the API token file on the server"))?;
        let parameters = Parameters {
            platforms: read(PLATFORMS).map(|value| platforms(&value)).transpose()?,
            max_days_since_mdm_sync: read(SYNC_WINDOW)
                .map(|value| {
                    value
                        .trim()
                        .parse::<u32>()
                        .ok()
                        .filter(|days| *days > 0)
                        .ok_or_else(|| invalid(SYNC_WINDOW, "must be a whole number of days"))
                })
                .transpose()?,
        };
        let origin = Url::parse(client::API_ORIGIN).map_err(io::Error::other)?;
        let rippling =
            Rippling::new(origin).map_err(|_| io::Error::other("no HTTPS client for Rippling"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            token_file,
            parameters,
            rippling,
        })))
    }

    /// A connector served from `origin`, such as a synthetic Rippling in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        origin: Url,
        token_file: PathBuf,
        parameters: Parameters,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            token_file,
            parameters,
            rippling: Rippling::new(origin).unwrap(),
        })
    }
}

/// The platforms a setting lists, separated by commas, each once.
fn platforms(value: &str) -> io::Result<Vec<Platform>> {
    let mut platforms = Vec::new();
    for item in value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        let platform = Platform::parse(item).ok_or_else(|| {
            invalid(
                PLATFORMS,
                "must list platforms from MACOS, WINDOWS, IOS and IPADOS",
            )
        })?;
        if !platforms.contains(&platform) {
            platforms.push(platform);
        }
    }
    if platforms.is_empty() {
        return Err(invalid(PLATFORMS, "must list at least one platform"));
    }
    platforms.sort_unstable();
    Ok(platforms)
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RipplingRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run read nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RipplingRunFailure)]
pub enum Failure {
    /// The token file could not be read or holds no usable token.
    TokenUnreadable,
    /// Rippling refused the token: revoked, expired, or its owner was terminated.
    TokenRefused,
}

impl Failure {
    fn as_str(self) -> &'static str {
        match self {
            Self::TokenUnreadable => "token_unreadable",
            Self::TokenRefused => "token_refused",
        }
    }
}

/// What one run read, before it is stored.
pub struct Collected {
    started_at: DateTime<Utc>,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Health after a run: a token refused before anything was read is revoked; a run that stopped
/// part-way or lacks a scope is degraded.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure.is_some() {
        return HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    let error = inputs
        .workers_error
        .or(inputs.devices_error)
        .or(inputs.departments_error);
    match error {
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(rules::coverage_reason(error)),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// Reads the company for one run with no database: the token, then every listing.
pub async fn observe(config: &Config, deadline: tokio::time::Instant) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        observed_at: started_at,
        parameters: config.parameters.clone(),
        missing_scopes: Vec::new(),
        workers: Vec::new(),
        workers_error: None,
        departments: Vec::new(),
        departments_error: None,
        devices: Vec::new(),
        devices_error: None,
    };
    let token = tokio::fs::read_to_string(&config.token_file)
        .await
        .ok()
        .and_then(|value| Token::new(&value));
    let failure = match token {
        None => {
            inputs.workers_error = Some(SourceError::Authentication);
            inputs.departments_error = Some(SourceError::Authentication);
            inputs.devices_error = Some(SourceError::Authentication);
            Some(Failure::TokenUnreadable)
        }
        Some(token) => {
            let workers = config.rippling.workers(&token, deadline).await;
            if workers.error == Some(SourceError::Authentication) && workers.items.is_empty() {
                inputs.workers_error = Some(SourceError::Authentication);
                inputs.departments_error = Some(SourceError::Authentication);
                inputs.devices_error = Some(SourceError::Authentication);
                Some(Failure::TokenRefused)
            } else {
                let departments = config.rippling.departments(&token, deadline).await;
                let devices = config.rippling.devices(&token, deadline).await;
                // Refused when every listing failed, one of them for the token, and none read
                // anything: the token was revoked, perhaps while the run read. A listing that
                // answered, even with no record, read the company, so a run that read any
                // listing is recorded as it read.
                let errors = [workers.error, departments.error, devices.error];
                let refused = errors.iter().all(Option::is_some)
                    && errors.contains(&Some(SourceError::Authentication))
                    && workers.items.is_empty()
                    && departments.items.is_empty()
                    && devices.items.is_empty();
                for (scope, error) in [
                    (rules::WORKERS_SCOPE, workers.error),
                    (rules::DEPARTMENTS_SCOPE, departments.error),
                    (rules::DEVICES_SCOPE, devices.error),
                ] {
                    if error == Some(SourceError::ScopeDenied) {
                        inputs.missing_scopes.push(scope.to_owned());
                    }
                }
                inputs.workers = workers.items;
                inputs.workers_error = workers.error;
                inputs.departments = departments.items;
                inputs.departments_error = departments.error;
                inputs.devices = devices.items;
                inputs.devices_error = devices.error;
                refused.then_some(Failure::TokenRefused)
            }
        }
    };
    inputs.observed_at = Utc::now();
    let health = run_health(&inputs, failure);
    Collected {
        started_at,
        receipt: Receipt::new(inputs),
        failure,
        health,
    }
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

/// When a run that is about to take the lease must stop reading: its budget is the lease.
pub fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// A run's hold on the workspace's schedule row: only the newest claim may record.
#[derive(Clone, Debug)]
pub struct Claim {
    workspace: String,
    fence: i64,
}

/// Stores a run in the caller's transaction: its checks through the connector contract, health,
/// the receipt, the people roster the people tests of other connectors read and, for an
/// operator's run, its Activity event. Refused when the connector was disconnected while the run
/// read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    if connector_inventory::disconnected_held(connection, &config.workspace, Provider::Rippling)
        .await?
    {
        return Err(RunError::Disconnected);
    }
    let receipt = &collected.receipt;
    let result = rules::result(
        &config.workspace,
        &receipt.inputs,
        &receipt.assessment,
        collected.started_at,
    );
    let check_id = store::record(connection, &config.workspace, &result).await?;
    store::record(
        connection,
        &config.workspace,
        &leavers::end_date_result(&config.workspace, &receipt.inputs, collected.started_at),
    )
    .await?;
    health::record_change(
        connection,
        &config.workspace,
        Provider::Rippling,
        collected.health,
    )
    .await?;
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO rippling_runs (workspace_id, trigger, requested_by_member_id, started_at,
             finished_at, outcome, complete, roster_complete, failure, check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(result.outcome().as_str())
    .bind(
        result.collection().coverage.state() == crate::connector_contract::CoverageState::Complete,
    )
    .bind(rules::roster(&receipt.inputs).complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    hr_roster::record(
        connection,
        &config.workspace,
        Provider::Rippling,
        &rules::roster(&receipt.inputs),
    )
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
    Ok(id)
}

/// Whether the latest run recorded for `workspace` ran with both check parameters set. The run's
/// own receipt says so: a run made while one was unset decided no device, and it stays
/// undecided after the parameter is set, so only a run that was decided counts as coverage.
/// False before any run.
pub async fn latest_run_decided(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    let parameters = sqlx::query_scalar::<_, Json<Parameters>>(
        "SELECT receipt #> '{inputs,parameters}' FROM rippling_runs
         WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await?;
    Ok(parameters.is_some_and(|Json(parameters)| parameters.missing().is_empty()))
}

/// Reads the company by the deadline and records the run if it still holds the newest claim.
/// However the run ends, it releases only its own lease.
pub async fn run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: Trigger,
    member: Option<&str>,
) -> Result<i64, RunError> {
    let recorded = async {
        let mut connection = pool.acquire().await?;
        if connector_inventory::collection_state(
            &mut connection,
            &config.workspace,
            Provider::Rippling,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        drop(connection);
        let collected = observe(config, deadline).await;
        let mut tx = pool.begin().await?;
        if !lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        let id = store_run(&mut tx, config, trigger, member, collected).await?;
        release(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(id)
    }
    .await;
    if recorded.is_err() {
        let released = match pool.acquire().await {
            Ok(mut connection) => release(&mut connection, claim).await,
            Err(error) => Err(error),
        };
        if released.is_err() {
            tracing::error!("Rippling run lease could not be released");
        }
    }
    recorded
}

/// [`run`], with its outcome logged: a failed run is recorded and the schedule carries on.
pub async fn run_logged(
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
                "Rippling run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Rippling run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = rippling_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when an operator enabled it, a run is due and no run holds the
/// lease: it moves the next due time one interval on and takes the lease, so another server does
/// not run it too. A workspace whose schedule was never enabled is never due.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(&format!(
        "UPDATE rippling_check_schedules
         SET {TAKE}, next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $2 AND enabled AND next_due_at <= statement_timestamp()
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
         RETURNING claim_fence"
    ))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(pool)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    }))
}

/// Takes the lease for a run the operator asked for, with or without a saved schedule, in the
/// caller's transaction. None while another run holds it. The next scheduled run keeps its time.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(&format!(
        "INSERT INTO rippling_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE rippling_check_schedules.lease_until IS NULL
            OR rippling_check_schedules.lease_until <= statement_timestamp()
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

async fn lock_claim(connection: &mut PgConnection, claim: &Claim) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM rippling_check_schedules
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
        "UPDATE rippling_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Runs the check whenever the operator's schedule is due. A failed run is recorded and the
/// schedule carries on; only an operator turns it off.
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
            Err(_) => tracing::error!("Rippling schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
