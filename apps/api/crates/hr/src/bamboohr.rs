//! BambooHR connector: reads one company's unfiltered employee directory (`GET /api/v1/employees`)
//! into the shared `hr_roster`, evaluates `bamboohr.roster-complete@1`, and keeps a full receipt
//! that replays offline. Supports either a BambooHR API key (HTTP Basic Auth) or an OAuth 2.0
//! access token (Bearer), read fresh on every run.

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

pub use self::{
    client::CredentialSource,
    rules::{CATALOG, COLLECTOR_VERSION, RULE},
};
use self::{
    client::{AuthHeader, BambooHr, valid_subdomain},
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

pub const PROVIDER: Provider = Provider::Bamboohr;

pub(crate) const WORKSPACE: &str = "OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE";
const SUBDOMAIN: &str = "OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN";
const API_KEY_FILE: &str = "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE";
const ACCESS_TOKEN_FILE: &str = "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE";

/// Every BambooHR deployment setting: the connector is configured when any is set.
pub const SETTINGS: [&str; 4] = [WORKSPACE, SUBDOMAIN, API_KEY_FILE, ACCESS_TOKEN_FILE];

/// The Activity event recorded when an operator starts a manual BambooHR run.
pub const COLLECTED: &str = "bamboohr_collected";

/// Credential file choice for [`Config::fixture`] in tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub enum FixtureCredentials {
    ApiKey(PathBuf),
    AccessToken(PathBuf),
}

/// The BambooHR company that one workspace reads. The API key or OAuth access token is read when
/// each run starts, so a replaced one needs no restart; it never prints, nor does its file's path.
pub struct Config {
    workspace: String,
    subdomain: String,
    source: CredentialSource,
    secret: TokenSource,
    bamboohr: BambooHr,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("subdomain", &self.subdomain)
            .field("credential_source", &self.source)
            .finish_non_exhaustive()
    }
}

/// The BambooHR connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = BambooHr;

    const PROVIDER: Provider = Provider::Bamboohr;
    const ACCOUNT: &'static str = SUBDOMAIN;
    const TOKEN: &'static str = API_KEY_FILE;
    const TOKENS: &'static [&'static str] = &[API_KEY_FILE, ACCESS_TOKEN_FILE];
    const ORIGIN: &'static str = "https://bamboohr.com/";

    fn client(origin: Url) -> Option<BambooHr> {
        BambooHr::new(origin).ok()
    }

    fn valid_account(subdomain: &str) -> bool {
        valid_subdomain(subdomain).is_some()
    }

    fn named(subdomain: String) -> Option<String> {
        valid_subdomain(&subdomain)
    }

    fn new(workspace: String, subdomain: String, secret: TokenSource, bamboohr: BambooHr) -> Self {
        let bamboohr = bamboohr.at(&subdomain);
        Self {
            workspace,
            subdomain,
            source: CredentialSource::ApiKey,
            secret,
            bamboohr,
        }
    }

    fn with_token_in(self, setting: &'static str) -> Self {
        let source = if setting == ACCESS_TOKEN_FILE {
            CredentialSource::AccessToken
        } else {
            CredentialSource::ApiKey
        };
        Self { source, ..self }
    }

    fn token_setting(&self) -> &'static str {
        match self.source {
            CredentialSource::ApiKey => API_KEY_FILE,
            CredentialSource::AccessToken => ACCESS_TOKEN_FILE,
        }
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    fn target(&self) -> &str {
        &self.subdomain
    }

    fn token(&self) -> &TokenSource {
        &self.secret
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

/// The one credential file the settings name, and the setting that names it.
fn credential_file(
    api_key_file: Option<String>,
    access_token_file: Option<String>,
) -> io::Result<(&'static str, PathBuf)> {
    let parse_path = |key: &str, value: String| {
        let trimmed = value.trim();
        (!trimmed.is_empty())
            .then(|| PathBuf::from(trimmed))
            .ok_or_else(|| invalid_setting(key, "must name a credential file on the server"))
    };
    match (api_key_file, access_token_file) {
        (Some(_), Some(_)) => Err(invalid_setting(
            API_KEY_FILE,
            "and OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE are both set; set only one",
        )),
        (Some(path), None) => Ok((API_KEY_FILE, parse_path(API_KEY_FILE, path)?)),
        (None, Some(path)) => Ok((ACCESS_TOKEN_FILE, parse_path(ACCESS_TOKEN_FILE, path)?)),
        (None, None) => Err(invalid_setting(
            API_KEY_FILE,
            "or OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE must name a credential file on the server",
        )),
    }
}

impl Config {
    /// Check the submitted credential with the configured client and target only.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(auth) = AuthHeader::new(self.source, value) else {
            return false;
        };
        self.bamboohr
            .employees(&auth, deadline())
            .await
            .error
            .is_none()
    }

    /// The API key or access token as it stands now, if it can be read and used.
    pub async fn read_credential(&self) -> Option<AuthHeader> {
        self.read_token(|value| AuthHeader::new(self.source, value))
            .await
    }

    pub fn subdomain(&self) -> &str {
        &self.subdomain
    }

    pub fn target_name(&self) -> String {
        format!("BambooHR ({})", self.subdomain)
    }

    pub fn credential_source(&self) -> CredentialSource {
        self.source
    }

    /// Reads the BambooHR settings at startup. Returns `Ok(None)` when none are set.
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
                "the BambooHR connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the BambooHR connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let subdomain = read(SUBDOMAIN)
            .as_deref()
            .and_then(valid_subdomain)
            .ok_or_else(|| {
                invalid_setting(
                    SUBDOMAIN,
                    "must be a valid BambooHR company subdomain (letters, digits, and hyphens)",
                )
            })?;
        let (setting, path) = credential_file(read(API_KEY_FILE), read(ACCESS_TOKEN_FILE))?;
        let secret = TokenSource::File(path);
        let account = Self::new(workspace, subdomain, secret, Self::production()?);
        Ok(Some(Arc::new(account.with_token_in(setting))))
    }

    /// A connector pointed at `origin`, such as a synthetic BambooHR server in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        subdomain: &str,
        origin: Url,
        credentials: FixtureCredentials,
    ) -> Arc<Self> {
        let (setting, path) = match credentials {
            FixtureCredentials::ApiKey(path) => (API_KEY_FILE, path),
            FixtureCredentials::AccessToken(path) => (ACCESS_TOKEN_FILE, path),
        };
        let subdomain = valid_subdomain(subdomain).expect("valid fixture subdomain");
        let bamboohr = BambooHr::new(origin)
            .unwrap()
            .with_backoff_unit(Duration::from_millis(1));
        let secret = TokenSource::File(path);
        let account = Self::new(workspace.to_owned(), subdomain, secret, bamboohr);
        Arc::new(account.with_token_in(setting))
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BamboohrRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run read nothing before reaching BambooHR or on page 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BamboohrRunFailure)]
pub enum Failure {
    /// The API key or OAuth access token could not be read or cannot be one.
    CredentialUnreadable,
    /// BambooHR refused the credential with HTTP 401 on page 1.
    CredentialRefused,
}

impl Failure {
    fn as_str(self) -> &'static str {
        match self {
            Self::CredentialUnreadable => "credential_unreadable",
            Self::CredentialRefused => "credential_refused",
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

/// Reads the BambooHR company for one run with no database: reads the credential fresh,
/// lists every employee, and assesses the roster.
pub async fn observe(config: &Config, deadline: tokio::time::Instant) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        observed_at: started_at,
        employees: Vec::new(),
        employees_error: None,
        missing_scopes: Vec::new(),
        restricted_fields: Vec::new(),
    };

    let failure = match config.read_credential().await {
        None => {
            inputs.employees_error = Some(SourceError::Authentication);
            Some(Failure::CredentialUnreadable)
        }
        Some(auth) => {
            let listing = config.bamboohr.employees(&auth, deadline).await;
            let refused =
                listing.error == Some(SourceError::Authentication) && listing.items.is_empty();
            if listing.error == Some(SourceError::ScopeDenied) {
                inputs.missing_scopes.push(rules::EMPLOYEE_SCOPE.to_owned());
            }
            inputs.employees = listing.items;
            inputs.employees_error = listing.error;
            inputs.restricted_fields = listing.restricted_fields;
            refused.then_some(Failure::CredentialRefused)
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
    let target_name = config.target_name();
    let result = rules::result(
        &config.workspace,
        config.subdomain(),
        &target_name,
        &receipt.inputs,
        &receipt.assessment,
        collected.started_at,
    );
    let check_id = store::record(connection, &config.workspace, &result).await?;
    health::record_change(connection, &config.workspace, PROVIDER, collected.health).await?;
    let roster = rules::roster(&receipt.inputs);
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO bamboohr_runs (workspace_id, subdomain, trigger, requested_by_member_id,
             started_at, finished_at, outcome, complete, roster_complete, failure, check_id,
             receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(config.subdomain())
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
        "SELECT interval_hours FROM bamboohr_check_schedules
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Reads BambooHR by the deadline and records the run if it still holds the newest claim.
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
                "BambooHR run recorded nothing: a later run took its lease, or its people roster was erased while it read"
            );
            true
        }
        Err(RunError::Store) => {
            tracing::error!(workspace = %claim.workspace, "BambooHR run could not be recorded");
            false
        }
    }
}

#[cfg(test)]
mod tests;
