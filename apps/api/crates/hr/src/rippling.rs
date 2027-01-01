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
use open_compliance_connectors::{device_roster, saved_settings::Candidate};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{Rippling, Token},
    rules::{Inputs, Parameters, Receipt, SourceError},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CheckResult, CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::LEASE_SECONDS,
        store,
    },
    connector_inventory, hr_roster,
    test_settings::{self, Settings},
    token_account::{self, Claim, TokenAccount, TokenSource},
};

pub(crate) const WORKSPACE: &str = "OPEN_COMPLIANCE_RIPPLING_WORKSPACE";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE";
/// Every Rippling setting: the connector is configured when any of them is set.
const SETTINGS: [&str; 2] = [WORKSPACE, TOKEN_FILE];
/// The Activity event of a run an operator started.
pub(crate) const COLLECTED: &str = "rippling_collected";

/// The Rippling company that one workspace reads. The token is read when each run starts, so a
/// replaced one needs no restart; it never prints.
pub struct Config {
    workspace: String,
    /// See [`TokenAccount::ACCOUNT`]: no setting names the company.
    connected_since: String,
    secret: TokenSource,
    rippling: Rippling,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .finish_non_exhaustive()
    }
}

/// The Rippling connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Rippling;

    const PROVIDER: Provider = Provider::Rippling;
    const ACCOUNT: &'static str = TOKEN_FILE;
    const TOKEN: &'static str = TOKEN_FILE;
    const ORIGIN: &'static str = client::API_ORIGIN;

    fn client(origin: Url) -> Option<Rippling> {
        Rippling::new(origin).ok()
    }

    fn valid_account(token: &str) -> bool {
        Token::new(token).is_some()
    }

    fn new(
        workspace: String,
        connected_since: String,
        secret: TokenSource,
        rippling: Rippling,
    ) -> Self {
        Self {
            workspace,
            connected_since,
            secret,
            rippling,
        }
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The same for every company: the checks name none.
    fn target(&self) -> &str {
        rules::TARGET
    }

    fn account(&self) -> &str {
        &self.connected_since
    }

    fn token(&self) -> &TokenSource {
        &self.secret
    }

    async fn named_by_provider(&self) -> Option<String> {
        let token = self.read_token(Token::new).await?;
        self.rippling.company_id(&token, deadline()).await
    }

    async fn run_scheduled(
        &self,
        pool: &PgPool,
        claim: &Claim,
        deadline: tokio::time::Instant,
    ) -> bool {
        run_logged(pool, self, claim, deadline, Trigger::Scheduled, None).await
    }
}

impl Config {
    /// Whether the proposed token opens the Rippling company with the ID `expected`.
    pub async fn accepts_replacement(&self, candidate: &Candidate<'_>, expected: &str) -> bool {
        let Some(token) = candidate.get(TOKEN_FILE).and_then(Token::new) else {
            return false;
        };
        let id = self.rippling.company_id(&token, deadline()).await;
        id.as_deref() == Some(expected)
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
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let token_file = read(TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(TOKEN_FILE, "must name the API token file on the server")
            })?;
        let secret = TokenSource::File(token_file);
        let client = Self::production()?;
        Ok(Some(Arc::new(Self::new(
            workspace,
            String::new(),
            secret,
            client,
        ))))
    }

    /// A connector served from `origin`, such as a synthetic Rippling in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, origin: Url, token_file: PathBuf) -> Arc<Self> {
        let rippling = Rippling::new(origin).unwrap();
        Arc::new(Self::new(
            workspace.to_owned(),
            String::new(),
            TokenSource::File(token_file),
            rippling,
        ))
    }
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
    pub settings: Settings,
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

/// Reads the company for one run with no database: the token, then every listing, judged with
/// `settings` as read when the run started.
pub async fn observe(
    config: &Config,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        observed_at: started_at,
        parameters: Parameters::from_settings(settings),
        missing_scopes: Vec::new(),
        workers: Vec::new(),
        workers_error: None,
        departments: Vec::new(),
        departments_error: None,
        devices: Vec::new(),
        devices_error: None,
    };
    let token = config.read_token(Token::new).await;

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
        settings: settings.clone(),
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

/// Whether a run finished without a connection or provider gap. A check left undecided only by
/// an unset test setting does not mark the run incomplete.
pub(crate) fn run_complete(collected: &Collected, result: &CheckResult) -> bool {
    collected.failure.is_none() && result.collection().coverage.complete_for_connection()
}

/// Persists a run's checks, health, receipt, people and device rosters, and optional manual
/// Activity event in the caller's transaction after connection state and claim ownership are
/// verified.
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
        &collected.settings,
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
    .bind(run_complete(&collected, &result))
    .bind(rules::roster(&receipt.inputs).complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    if !hr_roster::record_unless_erased(
        connection,
        &config.workspace,
        Provider::Rippling,
        &rules::roster(&receipt.inputs),
        collected.started_at,
    )
    .await?
    {
        return Err(RunError::Superseded);
    }
    device_roster::record(
        connection,
        &config.workspace,
        Provider::Rippling,
        &rules::device_roster(&receipt.inputs),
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

/// Stores a run in the caller's transaction: its checks through the connector contract, health,
/// the receipt, the people and device rosters the tests of other connectors read and, for an
/// operator's run, its Activity event. Refused when the connector was disconnected while the run
/// read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    device_roster::lock(connection, &config.workspace, Provider::Rippling).await?;
    hr_roster::lock(connection, &config.workspace, Provider::Rippling).await?;
    if connector_inventory::disconnected_held(connection, &config.workspace, Provider::Rippling)
        .await?
    {
        return Err(RunError::Disconnected);
    }
    write_run(connection, config, trigger, member, collected).await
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
    Ok(parameters.is_some_and(|Json(parameters)| parameters.decided()))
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
        let settings =
            test_settings::resolve(&mut connection, &config.workspace, &rules::PARAMETERS).await?;
        let started_at = hr_roster::run_start(&mut connection).await?;
        drop(connection);
        let mut collected = observe(config, &settings, deadline).await;
        collected.started_at = started_at;
        let mut tx = pool.begin().await?;
        device_roster::lock(&mut tx, &config.workspace, Provider::Rippling).await?;
        if !hr_roster::lock_connected_since(
            &mut tx,
            &config.workspace,
            Provider::Rippling,
            claim.connected_at,
        )
        .await?
        {
            return Err(RunError::Disconnected);
        }
        if !token_account::lock_claim::<Config>(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        if !config.still_set_up(&mut tx).await? {
            return Err(RunError::Disconnected);
        }
        let id = write_run(&mut tx, config, trigger, member, collected).await?;
        token_account::release::<Config>(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(id)
    }
    .await;
    if recorded.is_err() {
        token_account::release_unrecorded::<Config>(pool, claim).await;
    }
    recorded
}

/// [`run`], with its outcome logged: a failed run is recorded and the schedule carries on. Returns
/// whether the database took what the run had to say.
pub async fn run_logged(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: Trigger,
    member: Option<&str>,
) -> bool {
    match run(pool, config, claim, deadline, trigger, member).await {
        Ok(_) | Err(RunError::Disconnected) => true,
        Err(RunError::Superseded) => {
            tracing::warn!(
                workspace = %claim.workspace,
                "Rippling run recorded nothing: a later run took its lease, or its people roster was erased while it read"
            );
            true
        }
        Err(RunError::Store) => {
            tracing::error!(workspace = %claim.workspace, "Rippling run could not be recorded");
            false
        }
    }
}

#[cfg(test)]
mod tests;
