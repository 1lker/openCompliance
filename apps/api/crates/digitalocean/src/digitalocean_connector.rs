//! DigitalOcean read-only connector: custom-scoped Personal Access Token sealing, API v2
//! collection, 32 automated posture checks, offline receipt replay, and scheduled runs.

mod assets;
pub(crate) mod client;
pub mod routes;
pub mod rules;
pub(crate) mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

use std::{
    fmt, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use chrono::{DateTime, Utc};
use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use tokio::time::Instant;
#[cfg(any(test, feature = "test-support"))]
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{AccessToken, DigitaloceanClient},
    rules::{Inputs, Plan, Receipt, RuleOutcome, SourceError},
    store::{Claim, NewRun, RunCheck, StoredConnection},
};
use crate::{
    access,
    asset_inventory::systems::{Account, keep_accounts, note_unread_accounts, reconcile_systems},
    config::{Lookup, setting},
    connector_contract::{
        CoverageReason, CoverageState, LiveProbeOutcome, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL, release_unrecorded},
        store as contract_store,
    },
    connector_inventory::{
        self, CollectionState, SecretReference,
        secret_reference::{self, ReferenceError},
    },
    saved_settings::{self, WorkspaceSecrets},
    server_secret::{self, EncryptionSecret, Purpose},
};

pub const WORKSPACE_SETTING: &str = "OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE";
pub const TOKEN_FILE_SETTING: &str = "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE";
pub const SETTINGS: [&str; 2] = [WORKSPACE_SETTING, TOKEN_FILE_SETTING];

pub(crate) const CONNECTED_EVENT: &str = "digitalocean_connected";
pub(crate) const DISCONNECTED_EVENT: &str = "digitalocean_disconnected";
pub(crate) const COLLECTED_EVENT: &str = "digitalocean_collected";
pub(crate) const SCHEDULE_CONFIGURED_EVENT: &str = "digitalocean_schedule_configured";

/// Seals DigitalOcean PATs at rest under `Purpose::DigitaloceanToken`. Key bytes never print.
pub(crate) struct TokenSeal(LessSafeKey);

impl fmt::Debug for TokenSeal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenSeal(..)")
    }
}

fn token_aad(workspace: &str, target_id: &str) -> Vec<u8> {
    let mut aad = workspace.as_bytes().to_vec();
    aad.push(0);
    aad.extend_from_slice(target_id.as_bytes());
    aad
}

impl TokenSeal {
    pub(crate) fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::DigitaloceanToken))
    }

    pub(crate) fn seal(
        &self,
        workspace: &str,
        target_id: &str,
        token: &AccessToken,
    ) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &token_aad(workspace, target_id), token.sealable()).ok()
    }

    pub(crate) fn open(
        &self,
        workspace: &str,
        target_id: &str,
        sealed: &[u8],
    ) -> Option<AccessToken> {
        server_secret::open(
            &self.0,
            &token_aad(workspace, target_id),
            sealed,
            AccessToken::from_opened,
        )
    }
}

/// Which workspaces a server collects for, and where a workspace's token is read when an
/// administrator connects it.
enum Serves {
    /// `single` mode: the workspace the connector's settings name, and the file with its token.
    Workspace { id: String, token_file: PathBuf },
    /// `multi` mode: every workspace that saved a token of its own.
    EachWorkspace(Box<WorkspaceSecrets>),
}

/// DigitalOcean connector configuration of this server.
pub struct Config {
    serves: Serves,
    seal: TokenSeal,
    client: DigitaloceanClient,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = formatter.debug_struct("Config");
        if let Serves::Workspace { id, token_file } = &self.serves {
            shown.field("workspace", id).field("token_file", token_file);
        }
        shown.finish_non_exhaustive()
    }
}

impl Config {
    /// The one workspace a server in `single` mode collects for; none in `multi` mode.
    pub fn workspace(&self) -> Option<&str> {
        match &self.serves {
            Serves::Workspace { id, .. } => Some(id),
            Serves::EachWorkspace(_) => None,
        }
    }

    /// Whether `workspace` has DigitalOcean set up on this server now: it is the one the settings
    /// name, or it saved a token of its own and did not turn the connector off.
    pub(crate) async fn set_up_for(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<bool, sqlx::Error> {
        match &self.serves {
            Serves::Workspace { id, .. } => Ok(id == workspace),
            Serves::EachWorkspace(_) => {
                saved_settings::in_use(
                    connection,
                    workspace,
                    Provider::Digitalocean,
                    &[TOKEN_FILE_SETTING],
                )
                .await
            }
        }
    }

    /// Safe metadata describing where the PAT is read from; never contains a secret.
    pub fn secret_reference(&self) -> SecretReference {
        match self.token_file() {
            Some(path) => SecretReference::file(path),
            None => SecretReference::setting(TOKEN_FILE_SETTING),
        }
    }

    /// The path of the operator's PAT file; none when each workspace saves its own token.
    pub(crate) fn token_file(&self) -> Option<String> {
        match &self.serves {
            Serves::Workspace { token_file, .. } => Some(token_file.display().to_string()),
            Serves::EachWorkspace(_) => None,
        }
    }

    pub(crate) fn seal(&self) -> &TokenSeal {
        &self.seal
    }

    pub(crate) fn client(&self) -> &DigitaloceanClient {
        &self.client
    }

    /// The PAT to connect `workspace` with: from the operator's file, or the one the workspace
    /// saved for itself. `None` when there is none that can be read.
    pub(crate) async fn read_token<'e>(
        &self,
        executor: impl sqlx::PgExecutor<'e>,
        workspace: &str,
    ) -> Result<Option<AccessToken>, sqlx::Error> {
        match &self.serves {
            Serves::Workspace { token_file, .. } => {
                saved_settings::credential_or(
                    executor,
                    Provider::Digitalocean,
                    TOKEN_FILE_SETTING,
                    token_file,
                    AccessToken::parse,
                    read_token_file(token_file),
                )
                .await
            }
            Serves::EachWorkspace(secrets) => {
                secrets
                    .read(
                        executor,
                        workspace,
                        Provider::Digitalocean,
                        TOKEN_FILE_SETTING,
                        AccessToken::parse,
                    )
                    .await
            }
        }
    }

    /// Whether `token`, read before the network call, is still the one `workspace` connects with.
    /// A token the workspace saved stays locked until the caller's transaction ends, so removing
    /// or replacing it waits and then finds this connection.
    pub(crate) async fn still_connects_with(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
        token: &AccessToken,
    ) -> Result<bool, sqlx::Error> {
        if let Serves::Workspace { .. } = self.serves {
            return Ok(true);
        }
        Ok(self
            .read_token(&mut *connection, workspace)
            .await?
            .is_some_and(|saved| saved.sealable() == token.sealable())
            && self.set_up_for(connection, workspace).await?)
    }

    /// Probes the configured PAT file and performs a read-only `GET /v2/account` identity check.
    /// The tokens workspaces save for themselves are not the operator's to probe.
    pub async fn probe_live(&self) -> LiveProbeOutcome {
        let Serves::Workspace { token_file, .. } = &self.serves else {
            return LiveProbeOutcome::Configured;
        };
        let Some(token) = read_token_file(token_file).await else {
            return LiveProbeOutcome::CredentialUnreadable;
        };
        match self
            .client
            .verify_account(&token, client::request_deadline())
            .await
        {
            Ok(_) => LiveProbeOutcome::Verified,
            Err(SourceError::Authentication | SourceError::PermissionDenied) => {
                LiveProbeOutcome::CredentialRefused
            }
            Err(_) => LiveProbeOutcome::Unreachable,
        }
    }

    /// Loads DigitalOcean connector configuration from process environment variables.
    /// Returns `Ok(None)` when no DigitalOcean setting is present.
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
                "Invalid DigitalOcean connector configuration: {reason}"
            ))
        };
        if policy.public_demo {
            return Err(invalid(
                "the DigitalOcean connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(invalid(
                "configure shared OIDC sign-in before enabling the DigitalOcean connector",
            ));
        }
        let workspace = lookup(WORKSPACE_SETTING)
            .map(|w| w.trim().to_owned())
            .filter(|w| crate::valid_id(w) && w != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid("OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE must name a private workspace")
            })?;
        let token_file = lookup(TOKEN_FILE_SETTING)
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty() && !p.contains('\0'))
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid(
                    "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE must name the DigitalOcean token file on the server",
                )
            })?;
        let raw_token = match secret_reference::read_path_blocking(&token_file) {
            Ok(raw) => raw,
            Err(ReferenceError::Unreadable) => {
                return Err(invalid(
                    "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE could not be read",
                ));
            }
            Err(ReferenceError::Refused) => {
                return Err(invalid(
                    "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE must name a regular file within the size limit",
                ));
            }
        };
        let parsed = AccessToken::parse(&raw_token);
        raw_token.into_bytes().fill(0);
        if parsed.is_none() {
            return Err(invalid(
                "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE does not hold a valid credential",
            ));
        }
        let Some(encryption_secret) = secret()? else {
            return Err(invalid(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE is required to seal the DigitalOcean token",
            ));
        };
        let client = DigitaloceanClient::production()
            .map_err(|_| invalid("could not build HTTPS client for DigitalOcean"))?;
        Ok(Some(Arc::new(Self {
            serves: Serves::Workspace {
                id: workspace,
                token_file,
            },
            seal: TokenSeal::new(&encryption_secret),
            client,
        })))
    }

    /// The configuration of a server in `multi` mode: each workspace's administrator saves that
    /// workspace's own token, and no environment setting or file is read.
    pub fn for_each_workspace(secret: &EncryptionSecret) -> io::Result<Arc<Self>> {
        let client = DigitaloceanClient::production().map_err(|_| {
            io::Error::other("The HTTPS client for DigitalOcean could not be built")
        })?;
        Ok(Self::each_workspace(secret, client))
    }

    fn each_workspace(secret: &EncryptionSecret, client: DigitaloceanClient) -> Arc<Self> {
        Arc::new(Self {
            serves: Serves::EachWorkspace(Box::new(WorkspaceSecrets::new(secret))),
            seal: TokenSeal::new(secret),
            client,
        })
    }

    /// Test helper: builds a [`Config`] pointing at a synthetic DigitalOcean origin.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, origin: Url, token_file: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            serves: Serves::Workspace {
                id: workspace.to_owned(),
                token_file,
            },
            seal: TokenSeal::new(&EncryptionSecret::from_bytes(&[19; 32])),
            client: DigitaloceanClient::new(origin).expect("valid fixture DigitalOcean origin"),
        })
    }

    /// Test helper: [`Config::for_each_workspace`] pointing at a synthetic DigitalOcean origin.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_for_each_workspace(origin: Url, secret: &EncryptionSecret) -> Arc<Self> {
        let client = DigitaloceanClient::new(origin).expect("valid fixture DigitalOcean origin");
        Self::each_workspace(secret, client)
    }
}

/// Reads the operator-configured PAT with the shared non-following regular-file secret reader.
async fn read_token_file(path: &Path) -> Option<AccessToken> {
    let raw = secret_reference::read_path(path).await.ok()?;
    let parsed = AccessToken::parse(&raw);
    raw.into_bytes().fill(0);
    parsed
}

/// Disconnects DigitalOcean inside an open transaction: locks `connector_inventory` before
/// `digitalocean_connections` and `digitalocean_check_schedules`, deletes the stored sealed
/// credential, disables any schedule and invalidates in-flight leases, marks `connector_inventory`
/// disconnected when a connection or inventory row exists, records `NotConfigured` health, and
/// emits [`DISCONNECTED_EVENT`] whenever a connection was deleted or an active inventory row
/// transitioned to disconnected.
pub async fn disconnect_from_inventory(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
) -> Result<(), sqlx::Error> {
    // Lock `connector_inventory` before `digitalocean_connections` and
    // `digitalocean_check_schedules` whenever a row exists so all writers share one canonical
    // lock order. When neither a connection nor an inventory row exists, skip inserting a
    // synthetic inventory row (only disable any schedule and record health).
    let existing_inventory =
        connector_inventory::store::read(&mut *connection, workspace, Provider::Digitalocean)
            .await?;
    let mut locked_row = if let Some(existing) = existing_inventory {
        Some(
            connector_inventory::store::lock(
                &mut *connection,
                workspace,
                Provider::Digitalocean,
                &existing.resources,
                member_id,
            )
            .await?,
        )
    } else {
        None
    };

    let existing_connection = store::connection(&mut *connection, workspace, true).await?;

    if locked_row.is_none()
        && let Some(conn) = &existing_connection
    {
        locked_row = Some(
            connector_inventory::store::lock(
                &mut *connection,
                workspace,
                Provider::Digitalocean,
                std::slice::from_ref(&conn.target_id),
                member_id,
            )
            .await?,
        );
    }

    let mut was_connected_inventory = false;
    if let Some(row) = locked_row {
        if let Some(conn) = &existing_connection {
            connector_inventory::store::set_resources(
                &mut *connection,
                workspace,
                Provider::Digitalocean,
                std::slice::from_ref(&conn.target_id),
                member_id,
            )
            .await?;
        }
        was_connected_inventory = row.disconnected_at.is_none();
        if was_connected_inventory {
            connector_inventory::store::set_connected(
                &mut *connection,
                workspace,
                Provider::Digitalocean,
                false,
                member_id,
            )
            .await?;
        }
    }

    let deleted_connection = store::disconnect(&mut *connection, workspace).await?;

    health::record_change(
        &mut *connection,
        workspace,
        Provider::Digitalocean,
        HealthChange {
            state: HealthState::NotConfigured,
            reason: None,
        },
    )
    .await?;

    if deleted_connection || was_connected_inventory {
        access::event(connection, workspace, member_id, DISCONNECTED_EVENT, None).await?;
    }
    Ok(())
}

/// Who started a DigitalOcean collection run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DigitaloceanRunTrigger)]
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

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "scheduled" => Some(Self::Scheduled),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

/// Top-level failure preventing DigitalOcean collection, matching `digitalocean_runs.failure`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = DigitaloceanRunFailure)]
pub enum Failure {
    TokenUnreadable,
    TokenRefused,
    NoScope,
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

/// Output of one network collection run, before persistence.
pub(crate) struct Collected {
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) receipt: Receipt,
    pub(crate) failure: Option<Failure>,
    pub(crate) health: HealthChange,
    pub(crate) detected_plan: Option<Plan>,
}

/// Run budget bound to the schedule lease duration.
pub(crate) fn budget() -> Duration {
    Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

pub(crate) fn deadline() -> Instant {
    Instant::now()
        .checked_add(budget())
        .unwrap_or_else(Instant::now)
}

/// Performs all read-only DigitalOcean HTTP reads with NO database transaction open.
/// Every HTTP request inside [`DigitaloceanClient::collect`] is bounded by `timeout_at(deadline, ...)`,
/// so collection stops cleanly at `deadline` while preserving all partial evidence collected so far.
pub(crate) async fn collect_for_stored(
    config: &Config,
    workspace: &str,
    stored: &StoredConnection,
    deadline: Instant,
) -> Collected {
    let started_at = Utc::now();
    let Some(token) = config
        .seal
        .open(workspace, &stored.target_id, &stored.sealed_token)
    else {
        let mut inputs = Inputs::empty(&stored.target_id, &stored.target_name, Utc::now());
        inputs.parameters = stored.config_json.0.clone().normalized();
        inputs.set_all_errors(SourceError::Authentication);
        let finished_at = inputs.observed_at.max(started_at);
        return Collected {
            started_at,
            finished_at,
            receipt: Receipt::new(inputs),
            failure: Some(Failure::TokenUnreadable),
            health: HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
            detected_plan: None,
        };
    };

    let inputs = config
        .client
        .collect(
            &token,
            &stored.target_id,
            &stored.target_name,
            stored.config_json.0.clone(),
            deadline,
        )
        .await;

    let failure = if inputs.target_mismatch.is_some() {
        Some(Failure::TokenRefused)
    } else if !inputs.observed_any() {
        let primary = inputs.primary_errors();
        if !primary.is_empty() && primary.iter().all(|&e| e == SourceError::Authentication) {
            Some(Failure::TokenRefused)
        } else if !primary.is_empty() && primary.iter().all(|&e| e == SourceError::PermissionDenied)
        {
            Some(Failure::NoScope)
        } else if !primary.is_empty()
            && primary
                .iter()
                .all(|&e| matches!(e, SourceError::Unavailable | SourceError::RateLimited))
        {
            Some(Failure::Unavailable)
        } else {
            None
        }
    } else {
        None
    };

    let health = match failure {
        Some(Failure::TokenUnreadable | Failure::TokenRefused) => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        Some(Failure::NoScope) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        },
        Some(Failure::Unavailable) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::SourceUnavailable),
        },
        None => inputs.health(),
    };

    let detected_plan = inputs
        .cspm_settings
        .as_ref()
        .filter(|s| s.has_basic_tier_coverage)
        .map(|_| Plan::CspmBasic);

    let finished_at = inputs.observed_at.max(started_at);
    let receipt = Receipt::new(inputs);

    Collected {
        started_at,
        finished_at,
        receipt,
        failure,
        health,
        detected_plan,
    }
}

#[derive(Debug)]
pub(crate) enum RunError {
    NotConnected,
    Disconnected,
    Superseded,
    ConnectionChanged,
    TargetChanged { stored: String, observed: String },
    Store,
}

impl From<sqlx::Error> for RunError {
    fn from(_: sqlx::Error) -> Self {
        Self::Store
    }
}

impl From<contract_store::StoreError> for RunError {
    fn from(_: contract_store::StoreError) -> Self {
        Self::Store
    }
}

/// Metadata describing a collected run being persisted.
pub(crate) struct RunWrite<'a> {
    pub(crate) config: &'a Config,
    pub(crate) workspace: &'a str,
    pub(crate) claim: &'a Claim,
    pub(crate) connection_fence: i64,
    pub(crate) trigger: Trigger,
    pub(crate) requested_by: Option<&'a str>,
}

/// Persists one collected run inside the caller's transaction after confirming the connector
/// remains set up and connected, the schedule lease claim is still current, and the connection row
/// fence matches.
///
/// On [`RunError::TargetChanged`], this function records `HealthState::Revoked` (with `reason: None`)
/// and releases the schedule lease on `conn` without writing foreign checks or mutating `target_id`;
/// the caller must commit the transaction before surfacing the error.
pub(crate) async fn store_collected_run(
    conn: &mut PgConnection,
    write: RunWrite<'_>,
    collected: &Collected,
) -> Result<i64, RunError> {
    if !write.config.set_up_for(conn, write.workspace).await?
        || connector_inventory::disconnected_held(conn, write.workspace, Provider::Digitalocean)
            .await?
    {
        return Err(RunError::Disconnected);
    }
    if !store::connection_fence_matches(conn, write.workspace, write.connection_fence).await? {
        return Err(RunError::ConnectionChanged);
    }
    if !store::lock_claim(conn, write.claim).await? {
        return Err(RunError::Superseded);
    }

    if let Some(mismatch) = collected.receipt.inputs.target_mismatch.as_ref() {
        health::record_change(
            conn,
            write.workspace,
            Provider::Digitalocean,
            HealthChange {
                state: HealthState::Revoked,
                reason: None,
            },
        )
        .await?;
        store::release(conn, write.claim).await?;
        return Err(RunError::TargetChanged {
            stored: mismatch.stored_target_id.clone(),
            observed: mismatch.observed_target_id.clone(),
        });
    }

    let results = rules::evaluate_all(
        write.workspace,
        &collected.receipt.inputs,
        collected.started_at,
        collected.finished_at,
    );
    let mut recorded_checks = Vec::with_capacity(results.len());
    let minimal_starting_scope = collected.receipt.inputs.is_minimal_starting_scope();
    let mut all_complete = collected.failure.is_none();

    for result in &results {
        let check_id = contract_store::record(conn, write.workspace, result).await?;
        let cov = &result.collection().coverage;
        if cov.state() != CoverageState::Complete
            && !cov.reasons().iter().all(|r| {
                matches!(
                    r,
                    CoverageReason::OutOfLicence
                        | CoverageReason::UnconfirmedRoster
                        | CoverageReason::SettingNotSet
                ) || (minimal_starting_scope && *r == CoverageReason::MissingPermission)
            })
        {
            all_complete = false;
        }
        recorded_checks.push(RunCheck {
            rule_id: result.collection().rule.id.to_owned(),
            check_id,
            outcome: RuleOutcome::from_contract(result.outcome()),
            description: result.description().to_owned(),
        });
    }

    if collected.failure.is_none() {
        store::refresh_target_name(
            conn,
            write.workspace,
            &collected.receipt.inputs.target_id,
            &collected.receipt.inputs.target_name,
            collected.detected_plan,
        )
        .await?;
        let inputs = &collected.receipt.inputs;
        reconcile_systems(
            conn,
            write.workspace,
            Provider::Digitalocean,
            Account {
                id: &inputs.target_id,
                name: &inputs.target_name,
            },
            collected.started_at,
            &assets::listings(inputs),
        )
        .await?;
        keep_accounts(
            conn,
            write.workspace,
            Provider::Digitalocean,
            std::slice::from_ref(&inputs.target_id),
        )
        .await?;
    } else {
        note_unread_accounts(
            conn,
            write.workspace,
            Provider::Digitalocean,
            &[],
            collected.started_at,
        )
        .await?;
    }

    health::record_change(
        conn,
        write.workspace,
        Provider::Digitalocean,
        collected.health,
    )
    .await?;

    let run_id = store::record_run(
        conn,
        write.workspace,
        NewRun {
            target_id: &collected.receipt.inputs.target_id,
            trigger: write.trigger,
            requested_by: write.requested_by,
            started_at: collected.started_at,
            finished_at: collected.finished_at,
            complete: all_complete,
            failure: collected.failure,
            checks: &recorded_checks,
            receipt: &collected.receipt,
        },
    )
    .await?;

    if let Some(member_id) = write.requested_by {
        let first_check_id = recorded_checks.first().map(|c| c.check_id.as_str());
        access::event(
            conn,
            write.workspace,
            member_id,
            COLLECTED_EVENT,
            first_check_id,
        )
        .await?;
    }

    store::release(conn, write.claim).await?;
    Ok(run_id)
}

/// Runs one scheduled collection if a due schedule is claimed, releasing the lease on every path.
/// With several workspaces it serves the one due longest, with that workspace's own token. A run
/// that records nothing is logged here, where its workspace is known.
pub(crate) async fn run_scheduled_once(pool: &PgPool, config: &Config) -> Result<bool, RunError> {
    let deadline = deadline();
    let Some(claim) = store::claim_due(pool, config.workspace())
        .await
        .inspect_err(|_| tracing::error!("Could not claim a due DigitalOcean run"))?
    else {
        return Ok(false);
    };
    let workspace = claim.workspace.as_str();

    let outcome = async {
        let stored = {
            let mut conn = pool.acquire().await?;
            if connector_inventory::collection_state(
                &mut conn,
                workspace,
                Provider::Digitalocean,
                true,
            )
            .await?
                == CollectionState::Disconnected
            {
                return Err(RunError::Disconnected);
            }
            store::connection(&mut conn, workspace, false)
                .await?
                .ok_or(RunError::NotConnected)?
        };

        let collected = collect_for_stored(config, workspace, &stored, deadline).await;

        let mut tx = pool.begin().await?;
        match store_collected_run(
            &mut tx,
            RunWrite {
                config,
                workspace,
                claim: &claim,
                connection_fence: stored.claim_fence,
                trigger: Trigger::Scheduled,
                requested_by: None,
            },
            &collected,
        )
        .await
        {
            Ok(_run_id) => {
                tx.commit().await?;
                Ok(true)
            }
            Err(err @ RunError::TargetChanged { .. }) => {
                tx.commit().await?;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }
    .await;

    if let Err(error) = &outcome {
        log_unrecorded(workspace, error);
        if matches!(error, RunError::Store) {
            release_unrecorded(pool, Provider::Digitalocean, &claim.workspace, claim.fence).await;
        } else if let Ok(mut conn) = pool.acquire().await {
            let _ = store::release(&mut conn, &claim).await;
        }
    }
    outcome
}

fn log_unrecorded(workspace: &str, error: &RunError) {
    match error {
        RunError::NotConnected | RunError::Disconnected => {}
        RunError::Superseded | RunError::ConnectionChanged => tracing::warn!(
            workspace = %workspace,
            "Scheduled DigitalOcean run was superseded or connection changed; recorded nothing"
        ),
        RunError::TargetChanged { stored, observed } => tracing::warn!(
            workspace = %workspace,
            stored_target_id = %stored,
            observed_target_id = %observed,
            "Scheduled DigitalOcean run refused: token target changed; reconnect required"
        ),
        RunError::Store => tracing::error!(
            workspace = %workspace,
            "Scheduled DigitalOcean run could not be recorded"
        ),
    }
}

/// Polls the DigitalOcean schedule every [`POLL_INTERVAL`] for as long as the server runs.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut more = false;
    loop {
        // A claim moves its schedule on, so every workspace that is due gets its turn before the
        // next wait. A failure to record waits: the next claim would meet the same database.
        if !more {
            tick.tick().await;
        }
        let ran = run_scheduled_once(&pool, &config).await;
        more = config.workspace().is_none() && !matches!(ran, Ok(false) | Err(RunError::Store));
    }
}
