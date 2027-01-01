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
pub mod schedule;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{fmt, io, path::PathBuf, sync::Arc};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use url::Url;
use utoipa::ToSchema;

pub use self::schedule::{deadline, run, run_logged, run_now, run_scheduled};
use self::{
    client::{ClientSecret, SophosCentral, TokenFailure},
    rules::{Inputs, Outcome, Receipt, SourceError},
};
use open_compliance_connectors::saved_settings::Candidate;

use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CheckResult, Provider,
        health::{self, HealthChange, HealthState},
        store,
    },
    connector_inventory, device_roster,
    test_settings::{self, Settings},
    token_account::{self, Claim, TokenAccount, TokenSource},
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

/// The Sophos Central tenant that one workspace reads. The client secret is read when each run
/// starts, so a rotated one needs no restart; it never prints.
pub struct Config {
    workspace: String,
    client_id: String,
    secret: TokenSource,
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

/// The Sophos Central connector of this server.
pub type Connector = token_account::Connector<Config>;

impl TokenAccount for Config {
    type Client = SophosCentral;

    const PROVIDER: Provider = PROVIDER;
    const ACCOUNT: &'static str = CLIENT_ID;
    const TOKEN: &'static str = CLIENT_SECRET_FILE;
    const ORIGIN: &'static str = client::AUTH_ORIGIN;

    fn client(origin: Url) -> Option<SophosCentral> {
        SophosCentral::at(origin)
    }

    fn valid_account(account: &str) -> bool {
        valid_client_id(account.trim())
    }

    fn new(
        workspace: String,
        client_id: String,
        secret: TokenSource,
        sophos: SophosCentral,
    ) -> Self {
        Self {
            workspace,
            client_id,
            secret,
            sophos,
        }
    }

    fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The same for every tenant: no setting names it, and a run records the one it read.
    fn target(&self) -> &str {
        TARGET_ID
    }

    fn account(&self) -> &str {
        &self.client_id
    }

    fn token(&self) -> &TokenSource {
        &self.secret
    }

    /// The ID of the tenant the client belongs to. Sophos gives a new client ID with every new
    /// secret, so the client ID does not say whether two credentials open the same tenant.
    async fn named_by_provider(&self) -> Option<String> {
        let secret = self.read_token(ClientSecret::new).await?;
        let until = deadline();
        let access = self.sophos.token(&self.client_id, &secret, until).await;
        let tenant = self.sophos.whoami(&access.ok()?, until).await;
        Some(tenant.ok()?.tenant_id)
    }

    async fn run_scheduled(
        &self,
        pool: &PgPool,
        claim: &Claim,
        deadline: tokio::time::Instant,
    ) -> bool {
        run_logged(pool, self, claim, deadline, RunTrigger::Scheduled, None).await
    }
}

impl Config {
    /// Whether the proposed secret, with the client ID proposed along with it or else the one in
    /// use, opens the tenant with the ID `expected` and may list its endpoints.
    pub async fn accepts_replacement(&self, candidate: &Candidate<'_>, expected: &str) -> bool {
        let client_id = candidate.get(CLIENT_ID).unwrap_or(&self.client_id).trim();
        let Some(secret) = candidate
            .get(CLIENT_SECRET_FILE)
            .and_then(ClientSecret::new)
        else {
            return false;
        };
        if !valid_client_id(client_id) {
            return false;
        }
        let until = deadline();
        let Ok(access) = self.sophos.token(client_id, &secret, until).await else {
            return false;
        };
        let Ok(tenant) = self.sophos.whoami(&access, until).await else {
            return false;
        };
        tenant.tenant_id == expected
            && self
                .sophos
                .endpoints(&tenant, &access, until)
                .await
                .error
                .is_none()
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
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
        Ok(Some(Arc::new(Self {
            workspace,
            client_id,
            secret: TokenSource::File(client_secret_file),
            sophos: Self::production()?,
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
            secret: TokenSource::File(client_secret_file),
            sophos: SophosCentral::at(origin).unwrap(),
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
    /// The client secret could not be read or is not a usable one.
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

    let secret = config.read_token(ClientSecret::new).await;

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
        let roster =
            device_roster::latest_for_checks(&mut connection, &config.workspace, Utc::now())
                .await?;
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

/// Current recorded connection health for `workspace`.
pub async fn health(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<HealthState, sqlx::Error> {
    health::current(connection, workspace, PROVIDER).await
}

#[cfg(test)]
mod tests;
