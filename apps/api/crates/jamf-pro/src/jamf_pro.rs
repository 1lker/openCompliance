//! Jamf Pro connector: a read-only API client using OAuth2 client credentials with only the
//! `Read Computers` privilege reads managed Mac inventory for FileVault disk encryption and
//! approved anti-malware or EDR installation. One run records both checks through the connector
//! contract and stores a receipt that replays offline.

pub mod client;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use open_compliance_connectors::device_roster;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use url::{Host, Url};
use utoipa::ToSchema;

use self::{
    client::{ClientSecret, JamfPro, TokenFailure},
    rules::{
        ANTIMALWARE_PARAMETERS, ANTIMALWARE_RULE, AntimalwareParameters, FILEVAULT_PARAMETERS,
        FILEVAULT_RULE, FileVaultParameters, Inputs, READ_COMPUTERS_PRIVILEGE, Receipt,
        SourceError,
    },
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CheckResult, CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store,
    },
    connector_inventory,
    test_settings::{self, Settings},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE";
const SERVER_URL: &str = "OPEN_COMPLIANCE_JAMF_PRO_URL";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE";

/// Every Jamf Pro deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 4] = [WORKSPACE, SERVER_URL, CLIENT_ID, CLIENT_SECRET_FILE];

/// The Activity event of a run an operator started.
pub const COLLECTED: &str = "jamf_pro_collected";

const MAX_CLIENT_ID_LENGTH: usize = 128;

/// The Jamf Pro connection settings of this installation. The client secret is read from its file
/// when each run starts, so a rotated secret needs no restart; it never prints.
pub struct Config {
    workspace: String,
    server_host: String,
    client_id: String,
    secret_file: PathBuf,
    jamf: JamfPro,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("server_host", &self.server_host)
            .finish_non_exhaustive()
    }
}

/// Validates a production Jamf Pro server base URL: strict `https://` origin with a DNS hostname
/// (no userinfo, path, query, fragment, localhost, or IP literals to prevent SSRF).
pub(crate) fn server_origin(value: &str) -> Option<Url> {
    let url = Url::parse(value.trim()).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let Host::Domain(domain) = url.host()? else {
        return None;
    };
    let lower = domain.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || !lower.contains('.')
    {
        return None;
    }
    Some(url)
}

fn valid_client_id(value: &str) -> bool {
    (1..=MAX_CLIENT_ID_LENGTH).contains(&value.len())
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

impl Config {
    /// Check the submitted credential with the configured client and target only.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = ClientSecret::new(value) else {
            return false;
        };
        self.jamf
            .list_computers(&self.client_id, &token, deadline())
            .await
            .is_ok_and(|listing| listing.error.is_none())
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The Jamf Pro server hostname, such as `northwind.jamfcloud.com`.
    pub fn server_host(&self) -> &str {
        &self.server_host
    }

    /// Where the API client secret is read from; the secret itself stays in memory only.
    pub fn secret_file(&self) -> String {
        self.secret_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no Jamf Pro setting is present. Refuses to
    /// start without shared OIDC sign-in or in public demo mode.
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
                "the Jamf Pro connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Jamf Pro connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let origin = read(SERVER_URL)
            .as_deref()
            .and_then(server_origin)
            .ok_or_else(|| {
                invalid_setting(
                    SERVER_URL,
                    "must be the Jamf Pro server's https:// hostname with no path",
                )
            })?;
        let client_id = read(CLIENT_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| valid_client_id(id))
            .ok_or_else(|| invalid_setting(CLIENT_ID, "must be the Jamf Pro API client ID"))?;
        let secret_file = read(CLIENT_SECRET_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_SECRET_FILE,
                    "must name the Jamf Pro client secret file on the server",
                )
            })?;
        let server_host = origin.host_str().unwrap_or_default().to_ascii_lowercase();
        let jamf =
            JamfPro::new(origin).map_err(|_| io::Error::other("no HTTPS client for Jamf Pro"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            server_host,
            client_id,
            secret_file,
            jamf,
        })))
    }

    /// A connector served from `origin`, such as a synthetic Jamf Pro server in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, origin: Url, secret_file: PathBuf) -> Arc<Self> {
        let server_host = origin.host_str().unwrap_or("jamf.fixture").to_owned();
        let jamf = JamfPro::new(origin)
            .unwrap()
            .with_backoff_unit(Duration::from_millis(1));
        Self::fixture_with_client(
            workspace,
            &server_host,
            "jamf-fixture-client",
            secret_file,
            jamf,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_client(
        workspace: &str,
        server_host: &str,
        client_id: &str,
        secret_file: PathBuf,
        jamf: JamfPro,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            server_host: server_host.to_owned(),
            client_id: client_id.to_owned(),
            secret_file,
            jamf,
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JamfProRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run read nothing before listing computers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = JamfProRunFailure)]
pub enum Failure {
    /// The client secret file could not be read or holds no usable secret.
    SecretUnreadable,
    /// Jamf Pro refused the client credentials or bearer token.
    CredentialsRefused,
    /// Jamf Pro's token endpoint could not be reached or timed out.
    Unavailable,
}

impl Failure {
    fn as_str(self) -> &'static str {
        match self {
            Self::SecretUnreadable => "secret_unreadable",
            Self::CredentialsRefused => "credentials_refused",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What one run read, before it is stored.
pub struct Collected {
    started_at: DateTime<Utc>,
    pub filevault_settings: Settings,
    pub antimalware_settings: Settings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Connection health after a run: refused credentials revoke the connection with no permission
/// reason (keeping credential refusal separate from missing permissions); an unreadable secret
/// file, missing `Read Computers`, rate limit, or incomplete inventory degrades the connection.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if let Some(failure) = failure {
        return match failure {
            Failure::CredentialsRefused => HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
            Failure::SecretUnreadable | Failure::Unavailable => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            },
        };
    }
    match inputs.computers_error {
        Some(SourceError::Authentication) if inputs.computers.is_empty() => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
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

/// Reads the Jamf Pro server for one run with no database: exchanges client credentials for a
/// short-lived bearer token, pages through computer inventory, and evaluates both critical tests
/// under the resolved settings.
pub async fn observe(
    config: &Config,
    filevault_settings: &Settings,
    antimalware_settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut inputs = Inputs {
        server_host: config.server_host.clone(),
        observed_at: started_at,
        filevault_parameters: FileVaultParameters::from_settings(filevault_settings),
        antimalware_parameters: AntimalwareParameters::from_settings(antimalware_settings),
        missing_privileges: Vec::new(),
        expected_total_computers: None,
        computers: Vec::new(),
        computers_error: None,
    };
    let secret = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::JamfPro,
        CLIENT_SECRET_FILE,
        &config.secret_file,
        ClientSecret::new,
    )
    .await;
    let failure = match secret {
        None => {
            inputs.computers_error = Some(SourceError::SecretUnreadable);
            Some(Failure::SecretUnreadable)
        }
        Some(secret) => match config
            .jamf
            .list_computers(&config.client_id, &secret, deadline)
            .await
        {
            Ok(listing) => {
                if listing.error == Some(SourceError::PrivilegeDenied) {
                    inputs
                        .missing_privileges
                        .push(READ_COMPUTERS_PRIVILEGE.to_owned());
                }
                let refused =
                    listing.error == Some(SourceError::Authentication) && listing.items.is_empty();
                inputs.expected_total_computers = listing.expected_total;
                inputs.computers = listing.items;
                inputs.computers_error = listing.error;
                refused.then_some(Failure::CredentialsRefused)
            }
            Err(TokenFailure::Refused) => {
                inputs.computers_error = Some(SourceError::Authentication);
                Some(Failure::CredentialsRefused)
            }
            Err(TokenFailure::UnsupportedVersion) => {
                inputs.computers_error = Some(SourceError::UnsupportedVersion);
                Some(Failure::Unavailable)
            }
            Err(TokenFailure::Unavailable) => {
                inputs.computers_error = Some(SourceError::Unavailable);
                Some(Failure::Unavailable)
            }
            Err(TokenFailure::ResponseTooLarge) => {
                inputs.computers_error = Some(SourceError::ResponseTooLarge);
                Some(Failure::Unavailable)
            }
        },
    };
    inputs.observed_at = Utc::now();
    let health = run_health(&inputs, failure);
    Collected {
        started_at,
        filevault_settings: filevault_settings.clone(),
        antimalware_settings: antimalware_settings.clone(),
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

/// Whether a run finished without a connection or provider gap. Checks left undecided only by an
/// unset test setting do not mark the run incomplete.
pub(crate) fn run_complete(
    collected: &Collected,
    filevault: &CheckResult,
    antimalware: &CheckResult,
) -> bool {
    collected.failure.is_none()
        && filevault.collection().coverage.complete_for_connection()
        && antimalware.collection().coverage.complete_for_connection()
}

/// Persists a run's checks, health, receipt, device roster, and optional manual Activity event in
/// the caller's transaction after connection state and claim ownership are verified.
async fn write_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    let receipt = &collected.receipt;
    let filevault = rules::filevault_result(
        &config.workspace,
        &receipt.inputs,
        &receipt.filevault,
        &collected.filevault_settings,
        collected.started_at,
    );
    let antimalware = rules::antimalware_result(
        &config.workspace,
        &receipt.inputs,
        &receipt.antimalware,
        &collected.antimalware_settings,
        collected.started_at,
    );
    let check_id = store::record(connection, &config.workspace, &filevault).await?;
    store::record(connection, &config.workspace, &antimalware).await?;
    health::record_change(
        connection,
        &config.workspace,
        Provider::JamfPro,
        collected.health,
    )
    .await?;
    let complete = run_complete(&collected, &filevault, &antimalware);
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO jamf_pro_runs (workspace_id, server_host, trigger, requested_by_member_id,
             started_at, finished_at, outcome, complete, failure, check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(&config.server_host)
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(receipt.overall_outcome().as_str())
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    device_roster::record_with_postures(
        connection,
        &config.workspace,
        Provider::JamfPro,
        &rules::device_roster(&receipt.inputs),
        &rules::device_postures(&receipt.inputs),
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

/// Stores a run in the caller's transaction: both critical checks through the connector contract,
/// connection health, the receipt, and (for manual runs) an Activity event. Refused when the
/// connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    device_roster::lock(connection, &config.workspace, Provider::JamfPro).await?;
    if connector_inventory::disconnected_held(connection, &config.workspace, Provider::JamfPro)
        .await?
    {
        return Err(RunError::Disconnected);
    }
    write_run(connection, config, trigger, member, collected).await
}

/// Whether both the current test settings and the latest recorded run for `(workspace, server_host)`
/// had the required parameters decided for `rule_id`, so the rule counts toward connector coverage.
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    server_host: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    if rule_id == FILEVAULT_RULE.id {
        let settings = test_settings::resolve(connection, workspace, &FILEVAULT_PARAMETERS).await?;
        if !FileVaultParameters::from_settings(&settings).decided() {
            return Ok(false);
        }
        let latest = sqlx::query_scalar::<_, Option<Json<FileVaultParameters>>>(
            "SELECT receipt #> '{inputs,filevaultParameters}' FROM jamf_pro_runs
             WHERE workspace_id = $1 AND server_host = $2 ORDER BY id DESC LIMIT 1",
        )
        .bind(workspace)
        .bind(server_host)
        .fetch_optional(connection)
        .await?;
        Ok(latest
            .flatten()
            .is_some_and(|Json(parameters)| parameters.decided()))
    } else if rule_id == ANTIMALWARE_RULE.id {
        let settings =
            test_settings::resolve(connection, workspace, &ANTIMALWARE_PARAMETERS).await?;
        if !AntimalwareParameters::from_settings(&settings).decided() {
            return Ok(false);
        }
        let latest = sqlx::query_scalar::<_, Option<Json<AntimalwareParameters>>>(
            "SELECT receipt #> '{inputs,antimalwareParameters}' FROM jamf_pro_runs
             WHERE workspace_id = $1 AND server_host = $2 ORDER BY id DESC LIMIT 1",
        )
        .bind(workspace)
        .bind(server_host)
        .fetch_optional(connection)
        .await?;
        Ok(latest
            .flatten()
            .is_some_and(|Json(parameters)| parameters.decided()))
    } else {
        Ok(false)
    }
}

/// Reads the Jamf Pro server by the deadline and records the run if it still holds the newest
/// claim. However the run ends, it releases only its own lease.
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
            Provider::JamfPro,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let filevault_settings =
            test_settings::resolve(&mut connection, &config.workspace, &FILEVAULT_PARAMETERS)
                .await?;
        let antimalware_settings =
            test_settings::resolve(&mut connection, &config.workspace, &ANTIMALWARE_PARAMETERS)
                .await?;
        drop(connection);
        let collected = observe(config, &filevault_settings, &antimalware_settings, deadline).await;
        let mut tx = pool.begin().await?;
        if !device_roster::lock_connected_since(
            &mut tx,
            &config.workspace,
            Provider::JamfPro,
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
            tracing::error!("Jamf Pro run lease could not be released");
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
                "Jamf Pro run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Jamf Pro run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = jamf_pro_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, connected, and no run holds the lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let connector_inventory::ConnectedFence::Connected(inventory_fence) =
        connector_inventory::connected_fence(&mut tx, workspace, Provider::JamfPro).await?
    else {
        return Ok(None);
    };
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE jamf_pro_check_schedules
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
        "INSERT INTO jamf_pro_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE jamf_pro_check_schedules.lease_until IS NULL
            OR jamf_pro_check_schedules.lease_until <= statement_timestamp()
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

/// Takes the lease for a manual run in the caller's transaction. Returns `None` while another
/// run holds the lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    let inventory_fence =
        connector_inventory::changed_at(connection, workspace, Provider::JamfPro).await?;
    claim_now_with_fence(connection, workspace, inventory_fence).await
}

async fn lock_claim(connection: &mut PgConnection, claim: &Claim) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM jamf_pro_check_schedules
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
        "UPDATE jamf_pro_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Runs the checks whenever the operator's schedule is due.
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
            Err(_) => tracing::error!("Jamf Pro schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
