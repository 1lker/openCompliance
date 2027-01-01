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
use open_compliance_connectors::saved_settings::Candidate;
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
    config::{invalid_setting, setting},
    connector_contract::{
        CheckResult, Provider,
        health::{self, HealthChange},
        schedule::LEASE_SECONDS,
        store,
    },
    connector_inventory::{self, CollectionState},
    hr_roster,
    token_account::{self, Claim, TokenAccount, TokenSource},
};

pub const PROVIDER: Provider = Provider::Deel;

pub(crate) const WORKSPACE: &str = "OPEN_COMPLIANCE_DEEL_WORKSPACE";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_DEEL_TOKEN_FILE";

/// Every Deel deployment setting: the connector is configured when any is set.
pub const SETTINGS: [&str; 2] = [WORKSPACE, TOKEN_FILE];

/// The Activity event recorded when an operator starts a manual Deel run.
pub const COLLECTED: &str = "deel_collected";

/// The Deel organization that one workspace reads. The token is read when each run starts, so a
/// replaced one needs no restart; it never prints.
pub struct Config {
    workspace: String,
    /// See [`TokenAccount::ACCOUNT`]: no setting names the organization.
    connected_since: String,
    secret: TokenSource,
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

/// The Deel connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = Deel;

    const PROVIDER: Provider = Provider::Deel;
    const ACCOUNT: &'static str = TOKEN_FILE;
    const TOKEN: &'static str = TOKEN_FILE;
    const ORIGIN: &'static str = client::API_ORIGIN;

    fn client(origin: Url) -> Option<Deel> {
        Deel::new(origin).ok()
    }

    fn valid_account(token: &str) -> bool {
        Token::new(token).is_some()
    }

    fn new(workspace: String, connected_since: String, secret: TokenSource, deel: Deel) -> Self {
        Self {
            workspace,
            connected_since,
            secret,
            deel,
        }
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The same for every organization: the checks name none.
    fn target(&self) -> &str {
        rules::TARGET_ID
    }

    fn account(&self) -> &str {
        &self.connected_since
    }

    fn token(&self) -> &TokenSource {
        &self.secret
    }

    async fn named_by_provider(&self) -> Option<String> {
        let token = self.read_token(Token::new).await?;
        self.deel.organization_id(&token, deadline()).await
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
    /// Whether the proposed token opens the Deel organization with the ID `expected`.
    pub async fn accepts_replacement(&self, candidate: &Candidate<'_>, expected: &str) -> bool {
        let Some(token) = candidate.get(TOKEN_FILE).and_then(Token::new) else {
            return false;
        };
        let id = self.deel.organization_id(&token, deadline()).await;
        id.as_deref() == Some(expected)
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

    /// A connector pointed at `origin`, such as a synthetic Deel server in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, origin: Url, token_file: PathBuf) -> Arc<Self> {
        let deel = Deel::new(origin)
            .unwrap()
            .with_request_spacing(Duration::ZERO)
            .with_backoff_unit(Duration::from_millis(1));
        Arc::new(Self::new(
            workspace.to_owned(),
            String::new(),
            TokenSource::File(token_file),
            deel,
        ))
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

    let failure = match config.read_token(Token::new).await {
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
    if !hr_roster::record_unless_erased(
        connection,
        &config.workspace,
        PROVIDER,
        &roster,
        collected.started_at,
    )
    .await?
    {
        return Err(RunError::Superseded);
    }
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
        let started_at = hr_roster::run_start(&mut connection).await?;
        drop(connection);
        let mut collected = observe(config, deadline).await;
        collected.started_at = started_at;
        let mut tx = pool.begin().await?;
        if !hr_roster::lock_connected_since(
            &mut tx,
            &config.workspace,
            PROVIDER,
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
                "Deel run recorded nothing: a later run took its lease, or its people roster was erased while it read"
            );
            true
        }
        Err(RunError::Store) => {
            tracing::error!(workspace = %claim.workspace, "Deel run could not be recorded");
            false
        }
    }
}

#[cfg(test)]
mod tests;
