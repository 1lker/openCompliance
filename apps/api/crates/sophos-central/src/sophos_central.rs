//! Sophos Central connector: an OAuth2 client-credentials API client using the built-in
//! `Service Principal Read-Only` role discovers the tenant via `GET /whoami/v1`, lists every
//! endpoint in the tenant (`GET /endpoint/v1/endpoints`), joins them against the workspace's
//! recorded device roster, and evaluates endpoint sensor coverage on demand and on the schedule an
//! operator enables. Every run keeps a full receipt that replays offline.

pub mod client;
mod roster_join;
pub mod routes;
mod rule_support;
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
    client::{ClientSecret, SophosCentral, TokenFailure},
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
    connector_inventory::{self, CollectionState, SecretReference},
    device_roster,
    test_settings::{self, Settings},
};

pub use self::rules::{CATALOG, JUDGE, PARAMETER_INPUTS, PARAMETERS, RULE, TARGET_ID, TARGET_NAME};

/// Connector provider identity for Sophos Central.
pub const PROVIDER: Provider = Provider::SophosCentral;
/// Collector version recorded on every contract check run.
pub const COLLECTOR_VERSION: &str = rules::COLLECTOR_VERSION;

const WORKSPACE: &str = "OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE";

/// Every Sophos Central deployment setting; the connector is configured when any is set.
pub const SETTINGS: [&str; 3] = [WORKSPACE, CLIENT_ID, CLIENT_SECRET_FILE];

/// The Activity event recorded when an operator triggers a manual Sophos Central run.
pub const COLLECTED: &str = "sophos_central_collected";

/// Deployment settings for one workspace's Sophos Central connection. The client secret file is
/// read fresh at run time so rotation requires no restart; neither the file path nor secret
/// contents ever print in `Debug`.
pub struct Config {
    workspace: String,
    client_id: String,
    client_secret_file: PathBuf,
    sophos: SophosCentral,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

fn valid_client_id(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_graphic())
}

impl Config {
    /// Check the submitted credential with the configured client and target only.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = ClientSecret::new(value) else {
            return false;
        };
        let until = deadline();
        let Ok(access) = self.sophos.token(&self.client_id, &token, until).await else {
            return false;
        };
        let Ok(tenant) = self.sophos.whoami(&access, until).await else {
            return false;
        };
        self.sophos
            .endpoints(&tenant, &access, until)
            .await
            .error
            .is_none()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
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

    /// Reads deployment settings at startup. Returns `Ok(None)` when none of the Sophos Central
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
                "the Sophos Central connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Sophos Central connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let client_id = read(CLIENT_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| valid_client_id(id))
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_ID,
                    "must be the Sophos Central API client ID with no whitespace",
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
        let sophos = SophosCentral::production()
            .map_err(|_| io::Error::other("no HTTPS client for Sophos Central"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            client_id,
            client_secret_file,
            sophos,
        })))
    }

    /// A connector served from a local synthetic HTTP origin in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        origin: Url,
        client_id: &str,
        client_secret_file: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            client_id: client_id.to_owned(),
            client_secret_file,
            sophos: SophosCentral::fixture(origin).unwrap(),
        })
    }

    /// A fixture connector using a custom retry backoff unit so rate-limit tests run quickly.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_backoff(
        workspace: &str,
        origin: Url,
        client_id: &str,
        client_secret_file: PathBuf,
        backoff_unit: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            client_id: client_id.to_owned(),
            client_secret_file,
            sophos: SophosCentral::fixture(origin)
                .unwrap()
                .with_backoff_unit(backoff_unit),
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SophosCentralRunTrigger)]
pub enum RunTrigger {
    Scheduled,
    Manual,
}

/// Why a run failed before reading endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SophosCentralRunFailure)]
pub enum Failure {
    /// The client secret file could not be read or held no usable secret.
    SecretUnreadable,
    /// Sophos Identity refused the client credentials (invalid, revoked, or expired).
    TokenRefused,
    /// Sophos Identity rate-limited token issuance beyond the retry budget.
    RateLimited,
    /// Sophos Identity's token endpoint was unreachable or returned a transient error.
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
    pub outcome: Outcome,
    pub complete: bool,
}

/// What one run read from Sophos Central before storing to PostgreSQL.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub settings: Settings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Performs one Sophos Central collection without database access, joining against `roster` under
/// `settings`.
pub async fn observe(
    config: &Config,
    roster: Option<device_roster::Recorded>,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs::empty(started_at);
    inputs.roster = roster;

    let secret = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::SophosCentral,
        CLIENT_SECRET_FILE,
        &config.client_secret_file,
        ClientSecret::new,
    )
    .await;

    let failure = match secret {
        None => {
            inputs.endpoints_error = Some(SourceError::Authentication);
            Some(Failure::SecretUnreadable)
        }
        Some(secret) => match config
            .sophos
            .token(&config.client_id, &secret, deadline)
            .await
        {
            Ok(token) => match config.sophos.whoami(&token, deadline).await {
                Ok(whoami) => {
                    inputs.tenant_id = Some(whoami.tenant_id.clone());
                    inputs.data_region = Some(client::canonical_origin(&whoami.data_region_url));
                    let listing = config.sophos.endpoints(&whoami, &token, deadline).await;
                    if listing.error == Some(SourceError::RoleDenied) {
                        inputs
                            .missing_roles
                            .push(rules::SERVICE_PRINCIPAL_READ_ONLY_ROLE.to_owned());
                    }
                    inputs.endpoints = listing.items;
                    inputs.endpoints_error = listing.error;
                    None
                }
                Err(error) => {
                    if error == SourceError::RoleDenied {
                        inputs
                            .missing_roles
                            .push(rules::SERVICE_PRINCIPAL_READ_ONLY_ROLE.to_owned());
                    }
                    inputs.endpoints_error = Some(error);
                    None
                }
            },
            Err(TokenFailure::Refused) => {
                inputs.endpoints_error = Some(SourceError::Authentication);
                Some(Failure::TokenRefused)
            }
            Err(TokenFailure::ScopeDenied) => {
                inputs.endpoints_error = Some(SourceError::RoleDenied);
                inputs
                    .missing_roles
                    .push(rules::SERVICE_PRINCIPAL_READ_ONLY_ROLE.to_owned());
                None
            }
            Err(TokenFailure::RateLimited) => {
                inputs.endpoints_error = Some(SourceError::RateLimited);
                Some(Failure::RateLimited)
            }
            Err(TokenFailure::Unavailable) => {
                inputs.endpoints_error = Some(SourceError::Unavailable);
                Some(Failure::TokenUnavailable)
            }
            Err(TokenFailure::ResponseTooLarge) => {
                inputs.endpoints_error = Some(SourceError::ResponseTooLarge);
                Some(Failure::TokenUnavailable)
            }
        },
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

/// Reads the test settings and the latest device roster from PostgreSQL, releases the connection,
/// and performs the Sophos Central collection over HTTP.
pub async fn collect(
    pool: &PgPool,
    config: &Config,
    deadline: tokio::time::Instant,
) -> Result<Collected, sqlx::Error> {
    let (settings, roster) = {
        let mut connection = pool.acquire().await?;
        let settings =
            test_settings::resolve(&mut connection, &config.workspace, &PARAMETERS).await?;
        let roster = device_roster::latest(&mut connection, &config.workspace).await?;
        (settings, roster)
    };
    Ok(observe(config, roster, &settings, deadline).await)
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

/// A run's hold on the workspace's schedule row and its connector inventory change fence:
/// only the newest claim from the same connected session may record.
#[derive(Clone, Debug)]
pub struct Claim {
    workspace: String,
    fence: i64,
    pub(crate) inventory_fence: Option<DateTime<Utc>>,
}

pub(crate) fn run_complete(collected: &Collected, result: &CheckResult) -> bool {
    collected.failure.is_none() && result.collection().coverage.complete_for_connection()
}

/// Persists the contract check record, connection health, full receipt, and (for a manual run) its
/// Activity event inside the caller's transaction after connection state and claim ownership are
/// verified.
pub(crate) async fn write_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: RunTrigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<RunSummary, RunError> {
    let receipt = &collected.receipt;
    let result = rules::result(
        &config.workspace,
        &receipt.inputs,
        &receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    let check_id = store::record(connection, &config.workspace, &result).await?;
    health::record_change(connection, &config.workspace, PROVIDER, collected.health).await?;
    let complete = run_complete(&collected, &result);
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO sophos_central_runs (workspace_id, tenant_id, data_region, trigger,
             requested_by_member_id, started_at, finished_at, outcome, complete, failure,
             check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(receipt.inputs.tenant_id.as_deref())
    .bind(receipt.inputs.data_region.as_deref())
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

/// Stores one run in the caller's transaction: serializes with concurrent first-ever disconnects,
/// refuses recording if the connector is disconnected, and writes the contract check record,
/// connection health, full receipt, and (for a manual run) its Activity event.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: RunTrigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<RunSummary, RunError> {
    connector_inventory::lock_provider(&mut *connection, &config.workspace, PROVIDER).await?;
    if connector_inventory::disconnected_held(connection, &config.workspace, PROVIDER).await? {
        return Err(RunError::Disconnected);
    }
    write_run(connection, config, trigger, member, collected).await
}

/// Whether the latest recorded run for `workspace` reached a decided outcome (`passed` or `failed`)
/// AND replaying that run's stored receipt under `settings` still reaches a decided outcome.
pub async fn latest_run_decided(
    connection: &mut PgConnection,
    workspace: &str,
    settings: &Settings,
) -> Result<bool, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Json<serde_json::Value>)>(
        "SELECT outcome, receipt
         FROM sophos_central_runs
         WHERE workspace_id = $1
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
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
        "SELECT interval_hours FROM sophos_central_check_schedules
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
        if !connector_inventory::lock_connected_since(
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
        let summary = write_run(&mut tx, config, trigger, member, collected).await?;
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
            tracing::error!("Sophos Central run lease could not be released");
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
                "Sophos Central run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Sophos Central run could not be recorded"),
    }
}

const TAKE: &str = "claim_fence = sophos_central_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, connected, collection is not paused, and no
/// run currently holds the lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let connector_inventory::ConnectedFence::Connected(inventory_fence) =
        connector_inventory::lock_connected_fence(&mut tx, workspace, PROVIDER).await?
    else {
        return Ok(None);
    };
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE sophos_central_check_schedules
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
    Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO sophos_central_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE sophos_central_check_schedules.lease_until IS NULL
            OR sophos_central_check_schedules.lease_until <= statement_timestamp()
         RETURNING claim_fence"
    )))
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

/// Takes the lease for a manual run in the caller's transaction; returns `None` while another run
/// holds the lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    connector_inventory::lock_provider(&mut *connection, workspace, PROVIDER).await?;
    let inventory_fence = connector_inventory::changed_at(connection, workspace, PROVIDER).await?;
    claim_now_with_fence(connection, workspace, inventory_fence).await
}

async fn lock_claim(connection: &mut PgConnection, claim: &Claim) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM sophos_central_check_schedules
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
        "UPDATE sophos_central_check_schedules SET lease_until = NULL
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
                tracing::error!("Sophos Central connection state could not be read");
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
            Err(_) => tracing::error!("Sophos Central schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
