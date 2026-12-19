//! Microsoft Intune connector: a read-only Microsoft Entra app registration reads managed
//! devices, compliance policies, per-device policy statuses, and Windows Defender protection
//! states over Microsoft Graph v1.0 for one standalone Intune tenant.
//!
//! One run evaluates all four critical device checks (`IAN-221`, `IAN-524`), records each check
//! through the connector contract with its operator settings and replayable judged inputs, and
//! keeps a full receipt that replays offline without network or database access. Secrets,
//! certificate keys, tokens, and BitLocker/FileVault recovery keys never enter logs, responses, or
//! receipts.

pub mod collect;
pub mod constants;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{collections::BTreeSet, fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use open_compliance_connectors::{
    device_roster,
    microsoft_graph::{
        Credentials, Fetch, Graph,
        auth::{self, AuthError, CredentialSource as GraphCredentialSource},
        http_client as graph_client, valid_guid,
    },
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use self::{
    collect::{CollectScope, Snapshot, SourceError},
    rules::{AllParameters, Receipt, RuleSettings},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store,
    },
    connector_inventory, test_settings,
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_INTUNE_WORKSPACE";
const TENANT_ID: &str = "OPEN_COMPLIANCE_INTUNE_TENANT_ID";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_INTUNE_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE";
const CLIENT_CERTIFICATE_FILE: &str = "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE";

/// Every Intune deployment setting, as Setup check names them.
pub const SETTINGS: [&str; 5] = [
    WORKSPACE,
    TENANT_ID,
    CLIENT_ID,
    CLIENT_SECRET_FILE,
    CLIENT_CERTIFICATE_FILE,
];

/// The Activity event recorded when an operator starts an Intune collection run.
pub const COLLECTED: &str = "intune_collected";

/// Which credential type the Intune app registration uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = IntuneCredentialSource)]
pub enum CredentialSource {
    ClientSecret,
    ClientCertificate,
}

impl From<GraphCredentialSource> for CredentialSource {
    fn from(source: GraphCredentialSource) -> Self {
        match source {
            GraphCredentialSource::ClientSecret => Self::ClientSecret,
            GraphCredentialSource::ClientCertificate => Self::ClientCertificate,
        }
    }
}

/// The Microsoft Intune connection settings of this installation. The client secret or certificate
/// file is read only when a run starts and never prints or leaves memory.
pub struct Config {
    workspace: String,
    tenant_id: String,
    credentials: Credentials,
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

impl Config {
    /// Request access using the fixed tenant and application from this connection.
    pub async fn verify_credential(&self) -> bool {
        let Ok(client) = graph_client() else {
            return false;
        };
        auth::graph_token(&client, &self.tenant_id, &self.credentials)
            .await
            .is_ok_and(|token| !token.trim().is_empty())
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// Server-side path of the secret or certificate file; the file's contents stay in memory
    /// only.
    pub fn credential_file(&self) -> String {
        match &self.credentials {
            Credentials::ClientSecret { file, .. }
            | Credentials::ClientCertificate { file, .. } => file.display().to_string(),
        }
    }

    /// Reads deployment settings at startup. `None` when no Intune setting is present. Refuses to
    /// start in public demo mode or without shared OIDC sign-in.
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
                "the Microsoft Intune connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Microsoft Intune connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let tenant_id = read(TENANT_ID)
            .map(|tenant| tenant.trim().to_ascii_lowercase())
            .filter(|tenant| valid_guid(tenant))
            .ok_or_else(|| invalid_setting(TENANT_ID, "must be the tenant ID, a GUID"))?;
        let client_id = read(CLIENT_ID)
            .map(|client| client.trim().to_ascii_lowercase())
            .filter(|client| valid_guid(client))
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_ID,
                    "must be the application (client) ID of the app registration, a GUID",
                )
            })?;
        let file = |key: &str, value: String| {
            let trimmed = value.trim();
            (!trimmed.is_empty())
                .then(|| PathBuf::from(trimmed))
                .ok_or_else(|| invalid_setting(key, "must name a file on the server"))
        };
        let credentials = match (read(CLIENT_SECRET_FILE), read(CLIENT_CERTIFICATE_FILE)) {
            (Some(_), Some(_)) => {
                return Err(invalid_setting(
                    CLIENT_SECRET_FILE,
                    "and OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE are both set; set only one",
                ));
            }
            (Some(secret), None) => Credentials::ClientSecret {
                client_id,
                file: file(CLIENT_SECRET_FILE, secret)?,
            },
            (None, Some(certificate)) => Credentials::ClientCertificate {
                client_id,
                file: file(CLIENT_CERTIFICATE_FILE, certificate)?,
            },
            (None, None) => {
                return Err(invalid_setting(
                    CLIENT_SECRET_FILE,
                    "or OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE must name the app's credential file",
                ));
            }
        };
        Ok(Some(Arc::new(Self {
            workspace,
            tenant_id,
            credentials,
        })))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, tenant_id: &str, credentials: Credentials) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            tenant_id: tenant_id.to_ascii_lowercase(),
            credentials,
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = IntuneRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run could not authenticate with Microsoft Entra ID or Microsoft Graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = IntuneRunFailure)]
pub enum Failure {
    /// The secret or certificate file could not be read on the server.
    Unreadable,
    /// The certificate file's private key is not an RSA key (Microsoft requires PS256).
    NotRsaKey,
    /// Microsoft Entra ID refused the credential (for example an expired secret or certificate).
    Refused,
    /// The token endpoint could not be reached or returned an unexpected response.
    Unavailable,
}

impl Failure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable",
            Self::NotRsaKey => "not_rsa_key",
            Self::Refused => "refused",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "unreadable" => Some(Self::Unreadable),
            "not_rsa_key" => Some(Self::NotRsaKey),
            "refused" => Some(Self::Refused),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

impl From<AuthError> for Failure {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::Unreadable => Self::Unreadable,
            AuthError::NotRsaKey => Self::NotRsaKey,
            AuthError::Refused => Self::Refused,
            AuthError::Unavailable | AuthError::ResponseTooLarge => Self::Unavailable,
        }
    }
}

/// What one Intune run collected and assessed, before it is stored.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub settings: RuleSettings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

fn first_source_error(inputs: &Snapshot) -> Option<SourceError> {
    inputs
        .managed_devices_error
        .or(inputs.compliance_policies_error)
        .or(inputs.protection_states_error)
        .or_else(|| {
            inputs.selected_policies.iter().find_map(|policy| {
                policy
                    .device_statuses_error
                    .or(policy.setting_summaries_error)
            })
        })
}

fn observed_any(inputs: &Snapshot) -> bool {
    !inputs.managed_devices.is_empty()
        || !inputs.compliance_policies.is_empty()
        || !inputs.protection_states.is_empty()
        || inputs.managed_devices_error.is_none()
        || inputs.compliance_policies_error.is_none()
}

/// Derives connection health from one run's observations and sign-in failure.
///
/// An expired or refused credential (either Entra token refusal or an initial Graph HTTP 401
/// before any Graph read succeeds) marks the connection `Revoked` with no `MissingPermission`
/// reason (keeping credential refusal separate from missing permissions). Missing permissions,
/// HTTP 429 rate limits, failed pages, mid-run 401 expiry, deadline cutoffs, or transient errors
/// mark the connection `Degraded` with their specific coverage reason.
pub fn run_health(inputs: &Snapshot, failure: Option<Failure>) -> HealthChange {
    if let Some(failure) = failure {
        return match failure {
            Failure::Refused => HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
            Failure::Unreadable | Failure::NotRsaKey | Failure::Unavailable => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            },
        };
    }
    match first_source_error(inputs) {
        Some(SourceError::ExpiredCredential) if !observed_any(inputs) => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(error.coverage_reason()),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// Collects and evaluates all four critical checks against any [`Fetch`] implementation until
/// `deadline`.
pub async fn observe_with_fetch_until(
    fetch: &impl Fetch,
    tenant_id: &str,
    settings: &RuleSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let parameters = settings.parameters();
    let scope: CollectScope = parameters.collect_scope();
    let mut inputs = collect::snapshot(fetch, tenant_id, &scope, deadline).await;
    if inputs.observed_at < started_at {
        inputs.observed_at = started_at;
    }
    let failure = (!observed_any(&inputs)
        && first_source_error(&inputs) == Some(SourceError::ExpiredCredential))
    .then_some(Failure::Refused);
    let health = run_health(&inputs, failure);
    let receipt = Receipt::new(inputs, parameters);
    Collected {
        started_at,
        settings: settings.clone(),
        receipt,
        failure,
        health,
    }
}

/// Collects and evaluates all four critical checks against any [`Fetch`] implementation (such as
/// [`Graph`] in production or a synthetic fixture in tests) within one lease budget.
pub async fn observe_with_fetch(
    fetch: &impl Fetch,
    tenant_id: &str,
    settings: &RuleSettings,
) -> Collected {
    observe_with_fetch_until(fetch, tenant_id, settings, deadline()).await
}

/// Obtains a short-lived Microsoft Graph token via Entra's OAuth 2.0 client credentials flow and
/// collects all Intune evidence with `client` until `deadline`.
pub async fn observe_with_client(
    client: &reqwest::Client,
    config: &Config,
    settings: &RuleSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let token = match tokio::time::timeout_at(
        deadline,
        auth::graph_token(client, &config.tenant_id, &config.credentials),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(AuthError::Unavailable),
    };
    match token {
        Ok(token) => {
            let graph = Graph::new(client.clone(), token)
                .with_deadline(deadline)
                .allow_no_content();
            observe_with_fetch_until(&graph, &config.tenant_id, settings, deadline).await
        }
        Err(error) => {
            let failure = Failure::from(error);
            let source_error = match error {
                AuthError::Refused => SourceError::ExpiredCredential,
                AuthError::ResponseTooLarge => SourceError::ResponseTooLarge,
                AuthError::Unreadable | AuthError::NotRsaKey | AuthError::Unavailable => {
                    SourceError::Unavailable
                }
            };
            let finished_at = Utc::now().max(started_at);
            let inputs = collect::unread_snapshot(&config.tenant_id, source_error, finished_at);
            let health = run_health(&inputs, Some(failure));
            let receipt = Receipt::new(inputs, settings.parameters());
            Collected {
                started_at,
                settings: settings.clone(),
                receipt,
                failure: Some(failure),
                health,
            }
        }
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

/// Persists one Intune run's checks, health, receipt, device roster, and optional manual Activity
/// event in the caller's transaction after connection state and claim ownership are verified.
async fn write_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    let receipt = &collected.receipt;
    let checks = rules::results(
        &config.workspace,
        receipt,
        &collected.settings,
        collected.started_at,
    );
    let primary_check_id =
        store::record(connection, &config.workspace, &checks.disk_encryption).await?;
    store::record(connection, &config.workspace, &checks.antimalware_policy).await?;
    store::record(
        connection,
        &config.workspace,
        &checks.defender_protection_state,
    )
    .await?;
    store::record(
        connection,
        &config.workspace,
        &checks.defender_tamper_protection,
    )
    .await?;
    health::record_change(
        connection,
        &config.workspace,
        Provider::Intune,
        collected.health,
    )
    .await?;

    let complete = collected.failure.is_none() && receipt.coverage_complete();
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO intune_runs
             (workspace_id, tenant_id, trigger, requested_by_member_id, started_at, finished_at,
              outcome, complete, failure, check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(&config.tenant_id)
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
    .bind(&primary_check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    device_roster::record_with_postures(
        connection,
        &config.workspace,
        Provider::Intune,
        &rules::device_roster(&receipt.inputs),
        &rules::device_postures(receipt),
    )
    .await?;

    if let Some(member) = member {
        access::event(
            connection,
            &config.workspace,
            member,
            COLLECTED,
            Some(&primary_check_id),
        )
        .await?;
    }
    Ok(id)
}

/// Stores one Intune run in the caller's transaction: all four connector checks, health, the
/// run record with its offline-replayable receipt, and (for manual runs) the Activity event.
/// Refused if the connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    device_roster::lock(connection, &config.workspace, Provider::Intune).await?;
    if connector_inventory::disconnected_held(connection, &config.workspace, Provider::Intune)
        .await?
    {
        return Err(RunError::Disconnected);
    }
    write_run(connection, config, trigger, member, collected).await
}

/// Whether both the workspace's current test settings for `rule_id` and the latest Intune run for
/// `(workspace, tenant_id)` had every required parameter decided. False before any run or for an
/// unknown rule.
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    tenant_id: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    let Some(rule_params) = rules::parameters_for(rule_id) else {
        return Ok(false);
    };
    let resolved = test_settings::resolve(connection, workspace, rule_params).await?;
    let current_decided = rules::settings_decided(rule_id, &resolved);
    if !current_decided {
        return Ok(false);
    }
    let latest = sqlx::query_scalar::<_, Json<AllParameters>>(
        "SELECT receipt #> '{parameters}' FROM intune_runs
         WHERE workspace_id = $1 AND tenant_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(tenant_id)
    .fetch_optional(connection)
    .await?;
    Ok(latest.is_some_and(|Json(parameters)| parameters.decided_for(rule_id)))
}

/// Every shipped Intune rule ID for which both the workspace's current test settings and the
/// latest Intune run for `(workspace, tenant_id)` had every required parameter decided.
///
/// Loads the latest `intune_runs` receipt parameters at most once across all four Intune rules
/// (and skips querying `intune_runs` altogether when no rule has decided current settings).
pub async fn decided_rules(
    connection: &mut PgConnection,
    workspace: &str,
    tenant_id: &str,
) -> Result<BTreeSet<&'static str>, sqlx::Error> {
    let settings = RuleSettings::resolve(connection, workspace).await?;
    let current = settings.parameters();
    let currently_decided: Vec<&'static str> = rules::RULES
        .iter()
        .map(|rule| rule.id)
        .filter(|rule_id| current.decided_for(rule_id))
        .collect();
    if currently_decided.is_empty() {
        return Ok(BTreeSet::new());
    }
    let latest = sqlx::query_scalar::<_, Json<AllParameters>>(
        "SELECT receipt #> '{parameters}' FROM intune_runs
         WHERE workspace_id = $1 AND tenant_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(tenant_id)
    .fetch_optional(connection)
    .await?;
    let Some(Json(parameters)) = latest else {
        return Ok(BTreeSet::new());
    };
    Ok(currently_decided
        .into_iter()
        .filter(|rule_id| parameters.decided_for(rule_id))
        .collect())
}

/// Executes one claimed run using `client` until `deadline`, recording its checks and receipt if
/// it still holds the newest claim. Always releases its own lease on failure.
pub async fn run_with_client(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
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
            Provider::Intune,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let settings = RuleSettings::resolve(&mut connection, &config.workspace).await?;
        drop(connection);
        let collected = observe_with_client(client, config, &settings, deadline).await;
        let mut tx = pool.begin().await?;
        if !device_roster::lock_connected_since(
            &mut tx,
            &config.workspace,
            Provider::Intune,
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
            tracing::error!("Intune run lease could not be released");
        }
    }
    recorded
}

/// [`run_with_client`] with outcome logging for scheduled and background manual runs.
pub async fn run_logged(
    pool: &PgPool,
    config: &Config,
    client: &reqwest::Client,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: Trigger,
    member: Option<&str>,
) {
    match run_with_client(pool, config, client, claim, deadline, trigger, member).await {
        Ok(_) | Err(RunError::Disconnected) => {}
        Err(RunError::Superseded) => {
            tracing::warn!(
                "Intune run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Intune run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = intune_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, connected, and no run currently holds the
/// lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let connector_inventory::ConnectedFence::Connected(inventory_fence) =
        connector_inventory::connected_fence(&mut tx, workspace, Provider::Intune).await?
    else {
        return Ok(None);
    };
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE intune_check_schedules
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
        "INSERT INTO intune_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE intune_check_schedules.lease_until IS NULL
            OR intune_check_schedules.lease_until <= statement_timestamp()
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

/// Claims the lease for an on-demand operator run, with or without a saved schedule.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    let inventory_fence =
        connector_inventory::changed_at(connection, workspace, Provider::Intune).await?;
    claim_now_with_fence(connection, workspace, inventory_fence).await
}

async fn lock_claim(connection: &mut PgConnection, claim: &Claim) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM intune_check_schedules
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
        "UPDATE intune_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Background scheduler loop for the Microsoft Intune connector.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    let client = match graph_client() {
        Ok(client) => client,
        Err(_) => {
            tracing::error!("Intune schedule could not start its HTTP client");
            return;
        }
    };
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    loop {
        tick.tick().await;
        let deadline = deadline();
        match claim_due(&pool, &config.workspace).await {
            Ok(Some(claim)) => {
                run_logged(
                    &pool,
                    &config,
                    &client,
                    &claim,
                    deadline,
                    Trigger::Scheduled,
                    None,
                )
                .await;
            }
            Ok(None) => {}
            Err(_) => tracing::error!("Intune schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
