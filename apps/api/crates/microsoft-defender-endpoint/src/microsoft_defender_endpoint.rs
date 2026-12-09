//! Microsoft Defender for Endpoint connector: authenticates with its own Microsoft Entra app
//! registration, lists machines of one tenant through `GET /api/machines`, joins them with the
//! workspace's recorded device roster, and records one sensor-coverage check per run with an
//! offline-replayable receipt.

pub mod auth;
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

pub use self::rules::{CATALOG, COLLECTOR_VERSION, JUDGE, PARAMETERS, PROVIDER, RULE};
use self::{
    auth::{AuthError, CredentialSource, Credentials},
    client::DefenderClient,
    rules::{Inputs, Outcome, Receipt, SourceError},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CheckResult,
        health::{self, HealthChange},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store,
    },
    connector_inventory::{self, CollectionState, SecretReference},
    device_roster, test_settings,
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE";
const TENANT_ID: &str = "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE";
const CLIENT_CERTIFICATE_FILE: &str =
    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE";

/// Every deployment setting recognized by the Microsoft Defender for Endpoint connector.
pub const SETTINGS: [&str; 5] = [
    WORKSPACE,
    TENANT_ID,
    CLIENT_ID,
    CLIENT_SECRET_FILE,
    CLIENT_CERTIFICATE_FILE,
];

/// Activity event recorded when an operator triggers a manual Defender collection run.
pub const COLLECTED: &str = "microsoft_defender_endpoint_collected";

/// Validates a canonical Microsoft GUID (`8-4-4-4-12` ASCII hex characters).
pub fn valid_guid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, length)| group.len() == length)
        && groups
            .iter()
            .all(|group| group.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Credential file choice for [`Config::fixture`] in tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub enum FixtureCredentials {
    ClientSecret(PathBuf),
    ClientCertificate(PathBuf),
}

/// Microsoft Defender for Endpoint deployment configuration for one workspace and tenant.
/// Secrets and private keys are read from their server files when a run starts and never print.
pub struct Config {
    workspace: String,
    tenant_id: String,
    credentials: Credentials,
    defender: DefenderClient,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("tenant_id", &self.tenant_id)
            .field("credential_source", &self.credentials.source())
            .finish_non_exhaustive()
    }
}

fn build_credentials(
    client_id: Option<String>,
    secret_file: Option<String>,
    certificate_file: Option<String>,
) -> io::Result<Credentials> {
    let file = |key: &str, value: String| {
        let trimmed = value.trim();
        (!trimmed.is_empty())
            .then(|| PathBuf::from(trimmed))
            .ok_or_else(|| invalid_setting(key, "must name a file on the server"))
    };
    let client_id = client_id
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| valid_guid(value))
        .ok_or_else(|| {
            invalid_setting(
                CLIENT_ID,
                "must be the application (client) ID of the Entra app registration, a GUID",
            )
        })?;
    match (secret_file, certificate_file) {
        (Some(_), Some(_)) => Err(invalid_setting(
            CLIENT_SECRET_FILE,
            "and OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE are both set; set only one",
        )),
        (Some(secret), None) => Ok(Credentials::ClientSecret {
            client_id,
            file: file(CLIENT_SECRET_FILE, secret)?,
        }),
        (None, Some(certificate)) => Ok(Credentials::ClientCertificate {
            client_id,
            file: file(CLIENT_CERTIFICATE_FILE, certificate)?,
        }),
        (None, None) => Err(invalid_setting(
            CLIENT_SECRET_FILE,
            "or OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE must name the app's credential file",
        )),
    }
}

impl Config {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn client_id(&self) -> &str {
        self.credentials.client_id()
    }

    pub fn credential_source(&self) -> CredentialSource {
        self.credentials.source()
    }

    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// File reference displayed in the connector inventory; the file contents stay in memory only.
    pub fn secret_reference(&self) -> SecretReference {
        SecretReference::file(self.credentials.file_path())
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when none of the 5 settings is
    /// set; refuses public demo mode, missing shared OIDC sign-in, or malformed settings.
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
                "the Microsoft Defender for Endpoint connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Microsoft Defender for Endpoint connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let tenant_id = read(TENANT_ID)
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| valid_guid(value))
            .ok_or_else(|| {
                invalid_setting(TENANT_ID, "must be the Microsoft Entra tenant ID, a GUID")
            })?;
        let credentials = build_credentials(
            read(CLIENT_ID),
            read(CLIENT_SECRET_FILE),
            read(CLIENT_CERTIFICATE_FILE),
        )?;
        let login_origin = Url::parse(auth::LOGIN_ORIGIN).map_err(io::Error::other)?;
        let api_origin = Url::parse(client::API_ORIGIN).map_err(io::Error::other)?;
        let defender = DefenderClient::new(login_origin, api_origin)
            .map_err(|_| io::Error::other("no HTTPS client for Microsoft Defender for Endpoint"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            tenant_id,
            credentials,
            defender,
        })))
    }

    /// Builds a connector targeting synthetic local HTTP token and API origins for tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        tenant_id: &str,
        client_id: &str,
        token_origin: Url,
        api_origin: Url,
        credentials: FixtureCredentials,
    ) -> Arc<Self> {
        let credentials = match credentials {
            FixtureCredentials::ClientSecret(file) => Credentials::ClientSecret {
                client_id: client_id.to_ascii_lowercase(),
                file,
            },
            FixtureCredentials::ClientCertificate(file) => Credentials::ClientCertificate {
                client_id: client_id.to_ascii_lowercase(),
                file,
            },
        };
        let defender = DefenderClient::new(token_origin, api_origin).unwrap();
        Arc::new(Self {
            workspace: workspace.to_owned(),
            tenant_id: tenant_id.to_ascii_lowercase(),
            credentials,
            defender,
        })
    }

    /// Same as [`Self::fixture`] with a custom exponential backoff base unit for fast 429 tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_backoff(
        workspace: &str,
        tenant_id: &str,
        client_id: &str,
        token_origin: Url,
        api_origin: Url,
        credentials: FixtureCredentials,
        backoff_unit: Duration,
    ) -> Arc<Self> {
        let credentials = match credentials {
            FixtureCredentials::ClientSecret(file) => Credentials::ClientSecret {
                client_id: client_id.to_ascii_lowercase(),
                file,
            },
            FixtureCredentials::ClientCertificate(file) => Credentials::ClientCertificate {
                client_id: client_id.to_ascii_lowercase(),
                file,
            },
        };
        let defender = DefenderClient::new(token_origin, api_origin)
            .unwrap()
            .with_backoff_unit(backoff_unit);
        Arc::new(Self {
            workspace: workspace.to_owned(),
            tenant_id: tenant_id.to_ascii_lowercase(),
            credentials,
            defender,
        })
    }
}

/// Who initiated a collection run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MicrosoftDefenderEndpointRunTrigger)]
pub enum RunTrigger {
    Scheduled,
    Manual,
}

/// Alias matching sibling connectors' trigger naming.
pub type Trigger = RunTrigger;

/// Why token acquisition failed before the Defender API could be called.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MicrosoftDefenderEndpointRunFailure)]
pub enum Failure {
    CredentialUnreadable,
    NotRsaKey,
    ConsentMissing,
    TokenRefused,
    RateLimited,
    TokenUnavailable,
}

impl Failure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CredentialUnreadable => "credential_unreadable",
            Self::NotRsaKey => "not_rsa_key",
            Self::ConsentMissing => "consent_missing",
            Self::TokenRefused => "token_refused",
            Self::RateLimited => "rate_limited",
            Self::TokenUnavailable => "token_unavailable",
        }
    }
}

/// Observed inputs, receipt, and computed health for one run prior to database persistence.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub test_settings: test_settings::Settings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Persisted summary returned after a run is recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSummary {
    pub run_id: i64,
    pub check_id: String,
    pub outcome: Outcome,
    pub complete: bool,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Executes one Defender collection against the HTTP endpoints without touching the database.
pub async fn observe(
    config: &Config,
    roster: Option<device_roster::Recorded>,
    settings: &test_settings::Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let rule_settings = rules::Settings::from_test_settings(settings).unwrap_or_default();
    let (machines, machines_error, missing_permissions, failure) = match config
        .defender
        .token(&config.tenant_id, &config.credentials, deadline)
        .await
    {
        Ok(token) => {
            let listing = config.defender.machines(&token, deadline).await;
            let mut missing_permissions = Vec::new();
            if matches!(
                listing.error,
                Some(SourceError::PermissionDenied | SourceError::WrongAudience)
            ) {
                missing_permissions.push(rules::MACHINE_READ_ALL_PERMISSION.to_owned());
            }
            (listing.items, listing.error, missing_permissions, None)
        }
        Err(auth_error) => {
            let (failure, source_error, missing_permissions) = match auth_error {
                AuthError::Unreadable => (
                    Failure::CredentialUnreadable,
                    SourceError::Authentication,
                    Vec::new(),
                ),
                AuthError::NotRsaKey => {
                    (Failure::NotRsaKey, SourceError::Authentication, Vec::new())
                }
                AuthError::ConsentMissing => (
                    Failure::ConsentMissing,
                    SourceError::ConsentMissing,
                    vec![rules::MACHINE_READ_ALL_PERMISSION.to_owned()],
                ),
                AuthError::Refused => (
                    Failure::TokenRefused,
                    SourceError::Authentication,
                    Vec::new(),
                ),
                AuthError::RateLimited => {
                    (Failure::RateLimited, SourceError::RateLimited, Vec::new())
                }
                AuthError::Unavailable => (
                    Failure::TokenUnavailable,
                    SourceError::Unavailable,
                    Vec::new(),
                ),
            };
            (
                Vec::new(),
                Some(source_error),
                missing_permissions,
                Some(failure),
            )
        }
    };
    let observed_at = Utc::now().max(started_at);
    let inputs = Inputs {
        observed_at,
        roster,
        machines,
        machines_error,
        missing_permissions,
    };
    let health = rules::run_health(&inputs, failure);
    let receipt = Receipt::new(inputs, rule_settings);
    Collected {
        started_at,
        test_settings: settings.clone(),
        receipt,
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

/// Deadline for a run taking a fresh schedule lease.
pub fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Lease token fencing concurrent runs on the workspace's schedule row.
#[derive(Clone, Debug)]
pub struct Claim {
    workspace: String,
    fence: i64,
}

/// Whether a run finished without a connection or provider gap. A check left undecided only by
/// an unset test setting does not mark the run incomplete.
pub(crate) fn run_complete(collected: &Collected, check_result: &CheckResult) -> bool {
    collected.failure.is_none() && check_result.collection().coverage.complete_for_connection()
}

/// Persists a collected Defender run inside the caller's transaction: connector-contract check
/// record, connection health transition, full receipt row, and manual-run Activity event.
/// Refuses to record if the connector was disconnected while the run executed.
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
    let check_result = rules::result(
        &config.workspace,
        &config.tenant_id,
        &receipt.inputs,
        &receipt.assessment,
        &collected.test_settings,
        collected.started_at,
    );
    let check_id = store::record(connection, &config.workspace, &check_result).await?;
    health::record_change(connection, &config.workspace, PROVIDER, collected.health).await?;
    let complete = run_complete(&collected, &check_result);
    let run_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO microsoft_defender_endpoint_runs (
             workspace_id, tenant_id, trigger, requested_by_member_id, started_at,
             finished_at, outcome, complete, failure, check_id, receipt
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(&config.tenant_id)
    .bind(match trigger {
        RunTrigger::Scheduled => "scheduled",
        RunTrigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(check_result.outcome().as_str())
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
        run_id,
        check_id,
        outcome: receipt.assessment.outcome,
        complete,
        failure: collected.failure,
        health: collected.health,
    })
}

/// Runs one collection against Microsoft Defender for Endpoint within `deadline` and records the
/// result only if `claim` is still the newest fence. Always releases its own lease.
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
        if connector_inventory::collection_state(&mut connection, &config.workspace, PROVIDER, true)
            .await?
            == CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let settings =
            test_settings::resolve(&mut connection, &config.workspace, &rules::PARAMETERS).await?;
        let roster = device_roster::latest(&mut connection, &config.workspace).await?;
        drop(connection);
        let collected = observe(config, roster, &settings, deadline).await;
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
            tracing::error!("Microsoft Defender for Endpoint run lease could not be released");
        }
    }
    recorded
}

/// Executes an operator-triggered manual run under `claim`.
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

/// Executes a scheduled run under `claim`.
pub async fn run_scheduled(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
) -> Result<RunSummary, RunError> {
    run(pool, config, claim, deadline, RunTrigger::Scheduled, None).await
}

/// Runs [`run`] and logs non-fatal operational failures without interrupting the schedule.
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
                "Microsoft Defender for Endpoint run outlived its lease and was superseded; it recorded nothing"
            );
        }
        Err(RunError::Store) => {
            tracing::error!("Microsoft Defender for Endpoint run could not be recorded");
        }
    }
}

/// Whether the latest run recorded for `workspace` and `tenant_id` decided the test (`passed` or
/// `failed`) and still replays to a decided outcome under current resolved `settings`. False
/// before any run for that tenant.
pub async fn latest_run_decided(
    connection: &mut PgConnection,
    workspace: &str,
    tenant_id: &str,
    settings: &test_settings::Settings,
) -> Result<bool, sqlx::Error> {
    if !settings.conforms(rules::PARAMETERS.parameters) {
        return Ok(false);
    }
    let Some(rule_settings) = rules::Settings::from_test_settings(settings) else {
        return Ok(false);
    };
    let row = sqlx::query_as::<_, (String, Json<Receipt>)>(
        "SELECT outcome, receipt FROM microsoft_defender_endpoint_runs
         WHERE workspace_id = $1 AND tenant_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(tenant_id)
    .fetch_optional(connection)
    .await?;
    let Some((outcome, Json(receipt))) = row else {
        return Ok(false);
    };
    if !matches!(outcome.as_str(), "passed" | "failed") {
        return Ok(false);
    }
    Ok(matches!(
        receipt.replay(&rule_settings).outcome,
        Outcome::Passed | Outcome::Failed
    ))
}

/// Enabled schedule cadence in hours for `workspace`, if any.
pub async fn interval_hours(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar::<_, i32>(
        "SELECT interval_hours FROM microsoft_defender_endpoint_check_schedules
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

const TAKE: &str = "claim_fence = microsoft_defender_endpoint_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims a due scheduled run for `workspace`, advancing `next_due_at` by one interval.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(&format!(
        "UPDATE microsoft_defender_endpoint_check_schedules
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
    });
    tx.commit().await?;
    Ok(claim)
}

/// Claims the lease for a manual run in the caller's transaction; returns `None` while another
/// run holds an active lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(&format!(
        "INSERT INTO microsoft_defender_endpoint_check_schedules
             (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE microsoft_defender_endpoint_check_schedules.lease_until IS NULL
            OR microsoft_defender_endpoint_check_schedules.lease_until <= statement_timestamp()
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
        "SELECT true FROM microsoft_defender_endpoint_check_schedules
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
        "UPDATE microsoft_defender_endpoint_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Background scheduler polling at [`POLL_INTERVAL`] and running due checks while connected.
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
                tracing::error!(
                    "Microsoft Defender for Endpoint connection state could not be read"
                );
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
            Err(_) => {
                tracing::error!("Microsoft Defender for Endpoint schedule could not be read");
            }
        }
    }
}

#[cfg(test)]
mod tests;
