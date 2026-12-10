//! Deel connector: reads an organization's unfiltered people listing (`GET /rest/people`) into
//! the shared `hr_roster`, evaluates `deel.roster-complete@1`, and keeps a full receipt that
//! replays offline. Reads the Organization API token fresh from its server file on every run.

pub mod client;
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

pub use self::rules::{CATALOG, COLLECTOR_VERSION, RULE};
use self::{
    client::{Deel, Token},
    rules::{Inputs, Receipt, SourceError},
};
use crate::{
    access,
    config::setting,
    connector_contract::{
        CheckResult, Provider,
        health::{self, HealthChange},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store,
    },
    connector_inventory::{self, CollectionState, SecretReference},
    hr_roster,
};

pub const PROVIDER: Provider = Provider::Deel;

const WORKSPACE: &str = "OPEN_COMPLIANCE_DEEL_WORKSPACE";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_DEEL_TOKEN_FILE";

/// Every Deel deployment setting: the connector is configured when any is set.
pub const SETTINGS: [&str; 2] = [WORKSPACE, TOKEN_FILE];

/// The Activity event recorded when an operator starts a manual Deel run.
pub const COLLECTED: &str = "deel_collected";

/// Deel deployment configuration for one workspace.
/// The Organization API token is read from its server file when each run starts so rotation needs
/// no restart; neither the file path nor token contents ever print in `Debug`.
pub struct Config {
    workspace: String,
    token_file: PathBuf,
    deel: Deel,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .finish_non_exhaustive()
    }
}

fn config_error(key: &str, problem: &str) -> io::Error {
    io::Error::other(format!("{key} {problem}"))
}

impl Config {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Where the Organization API token is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Connector inventory secret reference for this deployment bootstrap.
    pub fn secret_reference(&self) -> SecretReference {
        SecretReference::file(self.token_file())
    }

    /// Reads the Deel settings at startup. Returns `Ok(None)` when none are set.
    /// Refuses public demo mode and refuses startup without shared OIDC sign-in.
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
                "the Deel connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Deel connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                config_error(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let token_file = read(TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                config_error(TOKEN_FILE, "must name the API token file on the server")
            })?;
        let origin = Url::parse(client::API_ORIGIN).map_err(io::Error::other)?;
        let deel = Deel::new(origin).map_err(|_| io::Error::other("no HTTPS client for Deel"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            token_file,
            deel,
        })))
    }

    /// A connector pointed at `origin`, such as a synthetic Deel server in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, origin: Url, token_file: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            token_file,
            deel: Deel::new(origin)
                .unwrap()
                .with_request_spacing(Duration::ZERO)
                .with_backoff_unit(Duration::from_millis(5)),
        })
    }

    /// Fixture with a custom page limit for testing `MAX_PAGES` enforcement.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_max_pages(
        workspace: &str,
        origin: Url,
        token_file: PathBuf,
        max_pages: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            token_file,
            deel: Deel::new(origin)
                .unwrap()
                .with_request_spacing(Duration::ZERO)
                .with_backoff_unit(Duration::from_millis(5))
                .with_max_pages(max_pages),
        })
    }

    /// Fixture with custom inter-page request spacing for testing rate-limit pacing.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_request_spacing(
        workspace: &str,
        origin: Url,
        token_file: PathBuf,
        spacing: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            token_file,
            deel: Deel::new(origin)
                .unwrap()
                .with_request_spacing(spacing)
                .with_backoff_unit(Duration::from_millis(5)),
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DeelRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run read nothing before reaching Deel or on page 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DeelRunFailure)]
pub enum Failure {
    /// The API token file could not be read or held no usable bearer token.
    TokenUnreadable,
    /// Deel refused the API token with HTTP 401 on page 1.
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
    pub started_at: DateTime<Utc>,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Reads Deel for one run with no database: reads the Organization API token file fresh, lists
/// every person, and assesses the roster.
pub async fn observe(config: &Config, deadline: tokio::time::Instant) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        observed_at: started_at,
        people: Vec::new(),
        people_error: None,
        missing_scopes: Vec::new(),
        redacted_fields: Vec::new(),
    };

    let failure = match Token::read_from_file(&config.token_file).await {
        None => {
            inputs.people_error = Some(SourceError::Authentication);
            Some(Failure::TokenUnreadable)
        }
        Some(token) => {
            let listing = config.deel.people(&token, deadline).await;
            let refused =
                listing.error == Some(SourceError::Authentication) && listing.items.is_empty();
            if listing.error == Some(SourceError::ScopeDenied) {
                inputs
                    .missing_scopes
                    .extend(rules::SCOPES.iter().map(|scope| (*scope).to_owned()));
            }
            inputs.people = listing.items;
            inputs.people_error = listing.error;
            inputs.redacted_fields = listing.redacted_fields;
            refused.then_some(Failure::TokenRefused)
        }
    };

    inputs.observed_at = Utc::now();
    let health = rules::run_health(&inputs, failure);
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

/// A run's hold on the workspace's schedule row and its connector inventory change fence: only the
/// newest claim from the same connected session may record.
#[derive(Clone, Debug)]
pub struct Claim {
    workspace: String,
    fence: i64,
    inventory_fence: Option<DateTime<Utc>>,
}

/// Whether a run finished without a connection or provider gap.
pub(crate) fn run_complete(collected: &Collected, result: &CheckResult) -> bool {
    collected.failure.is_none() && result.collection().coverage.complete_for_connection()
}

/// Persists a run's check, health, receipt, shared `hr_roster`, and optional manual Activity event
/// in the caller's transaction after connection state and claim ownership are verified.
async fn write_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    let receipt = &collected.receipt;
    let result = rules::result(
        &config.workspace,
        &receipt.inputs,
        &receipt.assessment,
        collected.started_at,
    );
    let check_id = store::record(connection, &config.workspace, &result).await?;
    health::record_change(connection, &config.workspace, PROVIDER, collected.health).await?;
    let roster = rules::roster(&receipt.inputs);
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO deel_runs (workspace_id, trigger, requested_by_member_id,
             started_at, finished_at, outcome, complete, roster_complete, failure, check_id,
             receipt)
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
    .bind(run_complete(&collected, &result))
    .bind(roster.complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    hr_roster::record(connection, &config.workspace, PROVIDER, &roster).await?;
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

/// Stores a run in the caller's transaction: its check through the connector contract, health,
/// receipt, shared `hr_roster`, and (for a manual run) its Activity event. Refused when the
/// connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    hr_roster::lock(connection, &config.workspace, PROVIDER).await?;
    if connector_inventory::disconnected_held(connection, &config.workspace, PROVIDER).await? {
        return Err(RunError::Disconnected);
    }
    write_run(connection, config, trigger, member, collected).await
}

/// The enabled schedule interval in hours for `workspace`, or `None` when disabled or unset.
pub async fn interval_hours(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar::<_, i32>(
        "SELECT interval_hours FROM deel_check_schedules
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Reads Deel by the deadline and records the run if it still holds the newest claim.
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
        if connector_inventory::collection_state(&mut connection, &config.workspace, PROVIDER, true)
            .await?
            == CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        drop(connection);
        let collected = observe(config, deadline).await;
        let mut tx = pool.begin().await?;
        if !hr_roster::lock_connected_since(
            &mut tx,
            &config.workspace,
            PROVIDER,
            claim.inventory_fence,
        )
        .await?
        {
            return Err(RunError::Disconnected);
        }
        if !lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        let id = write_run(&mut tx, config, trigger, member, collected).await?;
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
            tracing::error!("Deel run lease could not be released");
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
                "Deel run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Deel run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = deel_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when an operator enabled it, the connector is connected, a run
/// is due, and no run holds the lease. A workspace whose schedule was never enabled is never due.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let connector_inventory::ConnectedFence::Connected(inventory_fence) =
        connector_inventory::connected_fence(&mut tx, workspace, PROVIDER).await?
    else {
        return Ok(None);
    };
    let claim = sqlx::query_scalar::<_, i64>(&format!(
        "UPDATE deel_check_schedules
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
        inventory_fence,
    });
    tx.commit().await?;
    Ok(claim)
}

pub(crate) async fn claim_now_with_fence(
    connection: &mut PgConnection,
    workspace: &str,
    inventory_fence: Option<DateTime<Utc>>,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(&format!(
        "INSERT INTO deel_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE deel_check_schedules.lease_until IS NULL
            OR deel_check_schedules.lease_until <= statement_timestamp()
         RETURNING claim_fence"
    ))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(connection)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
        inventory_fence,
    }))
}

/// Takes the lease for a run the operator asked for, with or without a saved schedule, in the
/// caller's transaction. Returns `None` while another run holds the lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    let inventory_fence = connector_inventory::changed_at(connection, workspace, PROVIDER).await?;
    claim_now_with_fence(connection, workspace, inventory_fence).await
}

async fn lock_claim(connection: &mut PgConnection, claim: &Claim) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM deel_check_schedules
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
        "UPDATE deel_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Runs the check whenever the operator's schedule is due.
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
            Err(_) => tracing::error!("Deel schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
