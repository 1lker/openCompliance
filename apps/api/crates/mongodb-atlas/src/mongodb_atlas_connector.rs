//! MongoDB Atlas connector: strictly read-only OAuth 2.0 Service Account (`ORG_READ_ONLY`)
//! integration whose client secret is sealed at rest with `Purpose::MongodbAtlasSecret`,
//! collecting organization and project configuration across 25 compliance rules on schedule and
//! on demand.

pub mod client;
pub mod routes;
pub mod rules;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

use std::{fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use tokio::time::Instant;
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{ClientSecret, MongodbAtlas},
    rules::{Inputs, Parameters, Receipt, SourceError},
    store::{Claim, NewRun, Stored, TestResult},
};
use crate::{
    access,
    config::{Lookup, setting},
    connector_contract::{
        CheckResult, CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store as check_store,
    },
    connector_inventory, hr_roster,
    server_secret::{self, EncryptionSecret, Purpose},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE";
const ORG_ID: &str = "OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE";

/// Every MongoDB Atlas deployment setting.
pub const SETTINGS: [&str; 4] = [WORKSPACE, ORG_ID, CLIENT_ID, CLIENT_SECRET_FILE];

/// Activity event kinds recorded in `access_events` (matching `0157_platform_connectors_b.sql`).
pub const CONNECTED: &str = "mongodb_atlas_connected";
pub const DISCONNECTED: &str = "mongodb_atlas_disconnected";
pub const COLLECTED: &str = "mongodb_atlas_collected";
pub const SCHEDULE_CONFIGURED: &str = "mongodb_atlas_schedule_configured";

/// The derived AES-256-GCM key that seals MongoDB Atlas OAuth client secrets at rest.
/// Its bytes never print.
pub struct TokenSeal(LessSafeKey);

impl fmt::Debug for TokenSeal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenSeal(..)")
    }
}

fn aad(workspace: &str, org_id: &str) -> Vec<u8> {
    let mut out = workspace.as_bytes().to_vec();
    out.push(0);
    out.extend_from_slice(org_id.as_bytes());
    out
}

impl TokenSeal {
    pub fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::MongodbAtlasSecret))
    }

    pub fn seal(&self, workspace: &str, org_id: &str, secret: &ClientSecret) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &aad(workspace, org_id), secret.sealable()).ok()
    }

    pub fn open(&self, workspace: &str, org_id: &str, sealed: &[u8]) -> Option<ClientSecret> {
        server_secret::open(
            &self.0,
            &aad(workspace, org_id),
            sealed,
            ClientSecret::from_opened,
        )
    }
}

/// Validates a MongoDB Atlas organization or project identifier (24-char hex in production;
/// 1..=64 ASCII alphanumeric, hyphen, or underscore characters).
pub(crate) fn valid_atlas_id(value: &str) -> bool {
    let trimmed = value.trim();
    (1..=64).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Validates a MongoDB Atlas Service Account client ID.
pub(crate) fn valid_client_id(value: &str) -> bool {
    let trimmed = value.trim();
    (1..=256).contains(&trimmed.len()) && trimmed.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Deployment-level configuration for the MongoDB Atlas connector.
pub struct Config {
    workspace: String,
    org_id: Option<String>,
    client_id: Option<String>,
    secret_file: Option<PathBuf>,
    seal: TokenSeal,
    atlas: MongodbAtlas,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("org_id", &self.org_id)
            .field("has_secret_file", &self.secret_file.is_some())
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Reads deployment settings at startup. Returns `Ok(None)` when no Atlas env var is set.
    /// Refuses startup in public demo mode, without shared OIDC sign-in, or without
    /// `OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE`.
    pub fn load(policy: &access::AccessPolicy, shared_oidc: bool) -> io::Result<Option<Arc<Self>>> {
        Self::load_with(policy, shared_oidc, &setting, server_secret::configure)
    }

    pub fn load_with(
        policy: &access::AccessPolicy,
        shared_oidc: bool,
        lookup: Lookup<'_>,
        secret: impl FnOnce() -> io::Result<Option<EncryptionSecret>>,
    ) -> io::Result<Option<Arc<Self>>> {
        if SETTINGS.iter().all(|key| lookup(key).is_none()) {
            return Ok(None);
        }
        let invalid = |reason: &str| {
            io::Error::other(format!(
                "Invalid MongoDB Atlas connector configuration: {reason}"
            ))
        };
        if policy.public_demo {
            return Err(invalid(
                "the public demo cannot hold MongoDB Atlas credentials",
            ));
        }
        if !shared_oidc {
            return Err(invalid("shared OIDC sign-in is required"));
        }
        let workspace = lookup(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid("OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE must name a private workspace")
            })?;
        let org_id = match lookup(ORG_ID) {
            None => None,
            Some(value) => {
                let trimmed = value.trim().to_owned();
                if !valid_atlas_id(&trimmed) {
                    return Err(invalid(
                        "OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID is not a valid Atlas organization ID",
                    ));
                }
                Some(trimmed)
            }
        };
        let client_id = match lookup(CLIENT_ID) {
            None => None,
            Some(value) => {
                let trimmed = value.trim().to_owned();
                if !valid_client_id(&trimmed) {
                    return Err(invalid(
                        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID is not a valid client ID",
                    ));
                }
                Some(trimmed)
            }
        };
        let secret_file = match lookup(CLIENT_SECRET_FILE) {
            None => None,
            Some(value) => {
                let trimmed = value.trim().to_owned();
                if trimmed.is_empty() {
                    return Err(invalid(
                        "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE must name a file path",
                    ));
                }
                Some(PathBuf::from(trimmed))
            }
        };
        let Some(encryption_secret) = secret()? else {
            return Err(invalid(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE is required to seal the MongoDB Atlas client secret",
            ));
        };
        let atlas = MongodbAtlas::production().map_err(|_| invalid("no HTTPS client"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            org_id,
            client_id,
            secret_file,
            seal: TokenSeal::new(&encryption_secret),
            atlas,
        })))
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn org_id(&self) -> Option<&str> {
        self.org_id.as_deref()
    }

    pub(crate) fn client_id(&self) -> Option<&str> {
        self.client_id.as_deref()
    }

    pub fn has_secret_file(&self) -> bool {
        self.secret_file.is_some()
    }

    pub fn secret_reference_label(&self) -> String {
        match &self.secret_file {
            Some(path) => path.display().to_string(),
            None => "Stored encrypted OAuth 2.0 Service Account secret".to_owned(),
        }
    }

    pub(crate) async fn read_secret_file(&self) -> Option<ClientSecret> {
        let path = self.secret_file.as_ref()?;
        let raw = tokio::fs::read_to_string(path).await.ok()?;
        ClientSecret::parse(&raw)
    }

    pub(crate) fn seal(&self) -> &TokenSeal {
        &self.seal
    }

    pub(crate) fn atlas(&self) -> &MongodbAtlas {
        &self.atlas
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        origin: Url,
        org_id: Option<&str>,
        client_id: Option<&str>,
        secret_file: Option<PathBuf>,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            org_id: org_id.map(str::to_owned),
            client_id: client_id.map(str::to_owned),
            secret_file,
            seal: TokenSeal::new(&EncryptionSecret::from_bytes(&[11; 32])),
            atlas: MongodbAtlas::new(origin).unwrap(),
        })
    }
}

/// Who started a MongoDB Atlas run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MongodbAtlasRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

impl Trigger {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Manual => "manual",
        }
    }
}

/// Why a run failed before reading Atlas (matches `mongodb_atlas_runs.failure` CHECK constraint).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MongodbAtlasRunFailure)]
pub enum Failure {
    /// Sealed secret could not be opened.
    TokenUnreadable,
    /// Atlas refused the OAuth 2.0 Service Account credentials (HTTP 401/400).
    TokenRefused,
    /// Atlas refused the Service Account permissions (HTTP 403 on token or org check).
    NoScope,
    /// Atlas token endpoint could not be reached or was rate-limited.
    Unavailable,
}

impl Failure {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::TokenUnreadable => "token_unreadable",
            Self::TokenRefused => "token_refused",
            Self::NoScope => "no_scope",
            Self::Unavailable => "unavailable",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "token_unreadable" => Some(Self::TokenUnreadable),
            "token_refused" => Some(Self::TokenRefused),
            "no_scope" => Some(Self::NoScope),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// Result of one collection run prior to persistence.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub target_id: String,
    pub target_name: String,
    pub receipt: Receipt,
    pub results: Vec<CheckResult>,
    pub complete: bool,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Lease-bounded run deadline.
pub fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Computes connection health for a run. An expected HTTP 403 on M10+ dedicated `backup/restoreJobs`
/// (which requires the elevated `Project Backup Manager` role that we intentionally omit) leaves
/// connection health verified while Rule 22 records `MissingPermission`.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> (HealthChange, bool) {
    if let Some(failure) = failure {
        let change = match failure {
            Failure::Unavailable => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            },
            Failure::TokenUnreadable | Failure::TokenRefused => HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
            Failure::NoScope => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::MissingPermission),
            },
        };
        return (change, false);
    }

    let unexpected_error = first_unexpected_read_only_error(inputs);
    match unexpected_error {
        None => (
            HealthChange {
                state: HealthState::Verified,
                reason: None,
            },
            true,
        ),
        Some(SourceError::Authentication) if !inputs.observed_any() => (
            HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
            false,
        ),
        Some(error) => (
            HealthChange {
                state: HealthState::Degraded,
                reason: Some(rules::coverage_reason(error)),
            },
            false,
        ),
    }
}

/// Finds any read error other than expected HTTP 403 on M10+ `backup/restoreJobs`.
fn first_unexpected_read_only_error(inputs: &Inputs) -> Option<SourceError> {
    inputs
        .org_settings_error
        .or(inputs.mfa_events_error)
        .or(inputs.org_users_error)
        .or(inputs.org_api_keys_error)
        .or(inputs.org_service_accounts_error)
        .or(inputs.org_security_events_error)
        .or(inputs.resource_policies_error)
        .or(inputs.non_compliant_resources_error)
        .or(inputs.groups_error)
        .or_else(|| {
            inputs
                .org_api_keys
                .iter()
                .find_map(|key| key.access_list_error)
        })
        .or_else(|| {
            inputs
                .org_service_accounts
                .iter()
                .find_map(|sa| sa.access_list_error)
        })
        .or_else(|| {
            inputs.groups.iter().find_map(|group| {
                group
                    .users_error
                    .or(group.service_accounts_error)
                    .or(group.database_users_error)
                    .or(group.custom_db_roles_error)
                    .or_else(|| group.user_certs_errors.values().next().copied())
                    .or(group.ip_access_list_error)
                    .or(group.events_error)
                    .or(group.clusters_error)
                    .or(group.flex_clusters_error)
                    .or(group.supported_mongodb_versions_error)
                    .or(group.private_endpoints_error)
                    .or(group.network_peers_error)
                    .or(group.encryption_at_rest_error)
                    .or(group.alert_configs_error)
                    .or(group.open_alerts_error)
                    .or(group.settings_error)
                    .or_else(|| {
                        group
                            .service_accounts
                            .iter()
                            .find_map(|sa| sa.access_list_error)
                    })
                    .or_else(|| {
                        group.clusters.iter().find_map(|cluster| {
                            let restore_err = cluster
                                .restore_jobs_error
                                .filter(|&err| err != SourceError::PermissionDenied);
                            cluster
                                .process_args_error
                                .or(cluster.backup_snapshots_error)
                                .or(cluster.backup_schedule_error)
                                .or(restore_err)
                        })
                    })
                    .or_else(|| {
                        group.flex_clusters.iter().find_map(|flex| {
                            flex.backup_snapshots_error.or(flex.restore_jobs_error)
                        })
                    })
            })
        })
}

/// Runs one collection against MongoDB Atlas with no database transaction held.
pub async fn observe(
    config: &Config,
    stored: &Stored,
    roster: Option<hr_roster::Recorded>,
    deadline: Instant,
) -> Collected {
    let secret = config.seal.open(
        config.workspace(),
        &stored.target_id,
        &stored.sealed_client_secret,
    );
    observe_with_secret(
        config,
        &stored.target_id,
        &stored.target_name,
        &stored.client_id,
        secret,
        stored.config_json.0.clone(),
        roster,
        deadline,
    )
    .await
}

/// Runs one collection directly with a decrypted secret (also usable in unit tests without DB).
#[allow(clippy::too_many_arguments)]
pub async fn observe_with_secret(
    config: &Config,
    org_id: &str,
    org_name: &str,
    client_id: &str,
    secret: Option<ClientSecret>,
    parameters: Parameters,
    roster: Option<hr_roster::Recorded>,
    deadline: Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut resolved_org_name = org_name.to_owned();
    let (mut inputs, failure) = match secret {
        None => {
            let mut inputs = Inputs::empty(org_id, org_name, Utc::now())
                .with_fatal_error(SourceError::Authentication);
            inputs.parameters = parameters.normalized();
            (inputs, Some(Failure::TokenUnreadable))
        }
        Some(secret) => match config
            .atlas
            .exchange_token(client_id, &secret, deadline)
            .await
        {
            Ok(token) => {
                if let Ok(identity) = config.atlas.verify_org(&token, org_id, deadline).await {
                    resolved_org_name = identity.name;
                }
                let inputs = config
                    .atlas
                    .collect(
                        &token,
                        org_id,
                        &resolved_org_name,
                        parameters,
                        roster,
                        deadline,
                    )
                    .await;
                (inputs, None)
            }
            Err(error) => {
                let failure = match error {
                    SourceError::Authentication => Failure::TokenRefused,
                    SourceError::PermissionDenied => Failure::NoScope,
                    _ => Failure::Unavailable,
                };
                let mut inputs =
                    Inputs::empty(org_id, org_name, Utc::now()).with_fatal_error(error);
                inputs.parameters = parameters.normalized();
                (inputs, Some(failure))
            }
        },
    };

    inputs.observed_at = inputs.observed_at.max(started_at);
    let finished_at = inputs.observed_at;
    let (health, complete) = run_health(&inputs, failure);
    let results = rules::evaluate_all(&inputs, started_at, finished_at);
    let receipt = Receipt::new(inputs);

    Collected {
        started_at,
        finished_at,
        target_id: org_id.to_owned(),
        target_name: resolved_org_name,
        receipt,
        results,
        complete,
        failure,
        health,
    }
}

#[derive(Debug)]
pub enum RunError {
    NotConnected,
    Disconnected,
    Superseded,
    Store,
}

impl From<sqlx::Error> for RunError {
    fn from(_: sqlx::Error) -> Self {
        Self::Store
    }
}

impl From<check_store::StoreError> for RunError {
    fn from(_: check_store::StoreError) -> Self {
        Self::Store
    }
}

/// Persists a completed collection inside the caller's transaction: records every `CheckResult`
/// through the connector contract, updates health, inserts the `mongodb_atlas_runs` row, and
/// emits `mongodb_atlas_collected` for manual runs.
pub async fn store_run(
    connection: &mut PgConnection,
    workspace: &str,
    stored_fence: i64,
    trigger: Trigger,
    member: Option<&str>,
    collected: &Collected,
) -> Result<(i64, Vec<TestResult>), RunError> {
    if connector_inventory::disconnected_held(connection, workspace, Provider::MongodbAtlas).await?
    {
        return Err(RunError::Disconnected);
    }
    if !store::still_connected(connection, workspace, stored_fence).await? {
        return Err(RunError::NotConnected);
    }
    store::refresh_target_name(
        connection,
        workspace,
        &collected.target_id,
        &collected.target_name,
    )
    .await?;

    let mut summaries = Vec::with_capacity(collected.results.len());
    for result in &collected.results {
        let check_id = check_store::record(connection, workspace, result).await?;
        summaries.push(TestResult {
            rule_id: result.collection().rule.id.to_owned(),
            check_id,
            outcome: result.outcome(),
            description: result.description().to_owned(),
        });
    }

    health::record_change(
        connection,
        workspace,
        Provider::MongodbAtlas,
        collected.health,
    )
    .await?;

    let run_id = store::record_run(
        connection,
        workspace,
        NewRun {
            target_id: &collected.target_id,
            trigger,
            requested_by: member,
            started_at: collected.started_at,
            finished_at: collected.finished_at,
            complete: collected.complete,
            failure: collected.failure,
            checks: &summaries,
            receipt: &collected.receipt,
        },
    )
    .await?;

    if let Some(member_id) = member {
        let first_check_id = summaries.first().map(|item| item.check_id.as_str());
        access::event(connection, workspace, member_id, COLLECTED, first_check_id).await?;
    }

    Ok((run_id, summaries))
}

/// Runs one scheduled collection under an already-taken lease claim, releasing the lease on both
/// success and error.
async fn run_scheduled(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: Instant,
) -> Result<i64, RunError> {
    let outcome = async {
        let (stored, roster) = {
            let mut connection = pool.acquire().await?;
            if connector_inventory::collection_state(
                &mut connection,
                config.workspace(),
                Provider::MongodbAtlas,
                true,
            )
            .await?
                == connector_inventory::CollectionState::Disconnected
            {
                return Err(RunError::Disconnected);
            }
            let Some(stored) =
                store::connection(&mut connection, config.workspace(), false).await?
            else {
                return Err(RunError::NotConnected);
            };
            let roster = hr_roster::latest(&mut connection, config.workspace()).await?;
            (stored, roster)
        };

        let collected = observe(config, &stored, roster, deadline).await;

        let mut tx = pool.begin().await?;
        if !store::lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        let (run_id, _) = store_run(
            &mut tx,
            config.workspace(),
            stored.claim_fence,
            Trigger::Scheduled,
            None,
            &collected,
        )
        .await?;
        store::release(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(run_id)
    }
    .await;

    if outcome.is_err() {
        let released = match pool.acquire().await {
            Ok(mut connection) => store::release(&mut connection, claim).await,
            Err(error) => Err(error),
        };
        if released.is_err() {
            tracing::error!("MongoDB Atlas run lease could not be released");
        }
    }
    outcome
}

/// Background polling loop that executes due MongoDB Atlas schedules for `config.workspace()`.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let run_deadline = deadline();
        match store::claim_due(&pool, config.workspace()).await {
            Ok(Some(claim)) => match run_scheduled(&pool, &config, &claim, run_deadline).await {
                Ok(_) | Err(RunError::Disconnected | RunError::NotConnected) => {}
                Err(RunError::Superseded) => {
                    tracing::warn!(
                        "MongoDB Atlas scheduled run outlived its lease and recorded nothing"
                    );
                }
                Err(RunError::Store) => {
                    tracing::error!("MongoDB Atlas scheduled run could not be recorded");
                }
            },
            Ok(None) => {}
            Err(_) => tracing::error!("MongoDB Atlas schedule could not be read"),
        }
    }
}
