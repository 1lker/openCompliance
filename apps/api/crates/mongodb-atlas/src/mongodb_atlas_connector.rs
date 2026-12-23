//! MongoDB Atlas connector: strictly read-only OAuth 2.0 Service Account (`ORG_READ_ONLY`)
//! integration whose client secret is sealed at rest with `Purpose::MongodbAtlasSecret`,
//! collecting organization and project configuration across 25 compliance rules on schedule and
//! on demand.

pub(crate) mod client;
pub mod routes;
pub mod rules;
pub(crate) mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

pub use self::store::{Run, TestResult};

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
    client::{ClientSecret, MongodbAtlas},
    rules::{Inputs, Parameters, Receipt, RuleOutcome, SourceError},
    store::{Claim, NewRun, Stored},
};
use crate::{
    access,
    config::{Lookup, invalid_setting, setting},
    connector_contract::{
        CheckResult, CoverageReason, LiveProbeOutcome, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store as check_store,
    },
    connector_inventory::{
        self, SecretReference,
        secret_reference::{self, ReferenceError},
    },
    hr_roster,
    http_defaults::REQUEST_TIMEOUT,
    saved_settings::{self, Candidate, WorkspaceSecrets},
    server_secret::{self, EncryptionSecret, Purpose},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE";
const ORG_ID: &str = "OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE";

/// Every MongoDB Atlas deployment setting.
pub const SETTINGS: [&str; 4] = [WORKSPACE, ORG_ID, CLIENT_ID, CLIENT_SECRET_FILE];

/// Activity event kinds recorded in `access_events` (matching `0160_platform_connectors_b.sql`).
pub(crate) const CONNECTED: &str = "mongodb_atlas_connected";
pub(crate) const DISCONNECTED: &str = "mongodb_atlas_disconnected";
pub(crate) const COLLECTED: &str = "mongodb_atlas_collected";
pub(crate) const SCHEDULE_CONFIGURED: &str = "mongodb_atlas_schedule_configured";

/// The derived AES-256-GCM key that seals MongoDB Atlas OAuth client secrets at rest.
/// Its bytes never print.
pub(crate) struct TokenSeal(LessSafeKey);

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
    pub(crate) fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::MongodbAtlasSecret))
    }

    pub(crate) fn seal(
        &self,
        workspace: &str,
        org_id: &str,
        secret: &ClientSecret,
    ) -> Option<Vec<u8>> {
        server_secret::seal(&self.0, &aad(workspace, org_id), secret.sealable()).ok()
    }

    pub(crate) fn open(
        &self,
        workspace: &str,
        org_id: &str,
        sealed: &[u8],
    ) -> Option<ClientSecret> {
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
///
/// RFC 7617 Section 2 (<https://www.rfc-editor.org/rfc/rfc7617#section-2>): HTTP Basic
/// authentication frames credentials as `user-id:password`, so `user-id` (`client_id`) must not
/// contain `:`.
pub(crate) fn valid_client_id(value: &str) -> bool {
    let trimmed = value.trim();
    (1..=256).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b':')
}

/// Which workspaces a server collects for, and where a workspace's Service Account is read when an
/// administrator connects it.
enum Serves {
    /// `single` mode: the workspace the connector's settings name, its default organization and
    /// client ID, and the file with the client secret.
    Workspace {
        id: String,
        org_id: Option<String>,
        client_id: Option<String>,
        secret_file: PathBuf,
    },
    /// `multi` mode: every workspace that saved a Service Account of its own.
    EachWorkspace(Box<WorkspaceSecrets>),
}

/// Configuration of the MongoDB Atlas connector on this server.
/// The OAuth 2.0 Service Account client secret is read from a file on the server or from the
/// settings a workspace saved, and is never accepted in a connect request.
pub struct Config {
    serves: Serves,
    seal: TokenSeal,
    atlas: MongodbAtlas,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = formatter.debug_struct("Config");
        if let Serves::Workspace { id, org_id, .. } = &self.serves {
            shown.field("workspace", id).field("org_id", org_id);
        }
        shown.finish_non_exhaustive()
    }
}

/// What a workspace connects MongoDB Atlas with. A client secret that cannot be read is absent.
#[derive(PartialEq, Eq)]
pub(crate) struct Credentials {
    pub(crate) org_id: Option<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) secret: Option<ClientSecret>,
}

/// Whether the organization and client ID in `candidate`, where it changes them, can be ones.
pub fn valid_ids(candidate: &Candidate<'_>) -> bool {
    candidate.get(ORG_ID).is_none_or(valid_atlas_id)
        && candidate.get(CLIENT_ID).is_none_or(valid_client_id)
}

impl Config {
    /// Reads deployment settings at startup. Returns `Ok(None)` when no Atlas env var is set.
    /// Refuses startup in public demo mode, without shared OIDC sign-in, without a readable
    /// regular `OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE`, or without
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
        if policy.public_demo {
            return Err(io::Error::other(
                "the MongoDB Atlas connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the MongoDB Atlas connector",
            ));
        }
        let workspace = lookup(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| invalid_setting(WORKSPACE, "must name a private workspace"))?;
        let org_id = match lookup(ORG_ID) {
            None => None,
            Some(value) => {
                let trimmed = value.trim().to_owned();
                if !valid_atlas_id(&trimmed) {
                    return Err(invalid_setting(
                        ORG_ID,
                        "is not a valid Atlas organization ID",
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
                    return Err(invalid_setting(CLIENT_ID, "is not a valid client ID"));
                }
                Some(trimmed)
            }
        };
        let secret_file = lookup(CLIENT_SECRET_FILE)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_SECRET_FILE,
                    "is required when the MongoDB Atlas connector is enabled",
                )
            })?;
        let raw_secret =
            secret_reference::read_path_blocking(&secret_file).map_err(|error| match error {
                ReferenceError::Unreadable => {
                    invalid_setting(CLIENT_SECRET_FILE, "could not be read")
                }
                ReferenceError::Refused => invalid_setting(
                    CLIENT_SECRET_FILE,
                    "must name a regular file within the size limit",
                ),
            })?;
        let parsed = ClientSecret::parse(&raw_secret);
        let mut raw_bytes = raw_secret.into_bytes();
        raw_bytes.fill(0);
        if parsed.is_none() {
            return Err(invalid_setting(
                CLIENT_SECRET_FILE,
                "does not hold a valid credential",
            ));
        }
        drop(parsed);

        let Some(encryption_secret) = secret()? else {
            return Err(invalid_setting(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE",
                "is required to seal the MongoDB Atlas client secret",
            ));
        };
        let atlas = MongodbAtlas::production()
            .map_err(|_| io::Error::other("no HTTPS client for MongoDB Atlas"))?;
        Ok(Some(Arc::new(Self {
            serves: Serves::Workspace {
                id: workspace,
                org_id,
                client_id,
                secret_file,
            },
            seal: TokenSeal::new(&encryption_secret),
            atlas,
        })))
    }

    /// The configuration of a server in `multi` mode: each workspace's administrator saves that
    /// workspace's own Service Account, and no environment setting or file is read.
    pub fn for_each_workspace(secret: &EncryptionSecret) -> io::Result<Arc<Self>> {
        let atlas = MongodbAtlas::production()
            .map_err(|_| io::Error::other("no HTTPS client for MongoDB Atlas"))?;
        Ok(Self::each_workspace(secret, atlas))
    }

    fn each_workspace(secret: &EncryptionSecret, atlas: MongodbAtlas) -> Arc<Self> {
        Arc::new(Self {
            serves: Serves::EachWorkspace(Box::new(WorkspaceSecrets::new(secret))),
            seal: TokenSeal::new(secret),
            atlas,
        })
    }

    /// The one workspace a server in `single` mode collects for; none in `multi` mode.
    pub fn workspace(&self) -> Option<&str> {
        match &self.serves {
            Serves::Workspace { id, .. } => Some(id),
            Serves::EachWorkspace(_) => None,
        }
    }

    /// Whether `workspace` has MongoDB Atlas set up on this server now: it is the one the settings
    /// name, or it saved a client secret of its own and did not turn the connector off.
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
                    Provider::MongodbAtlas,
                    CLIENT_SECRET_FILE,
                )
                .await
            }
        }
    }

    /// The organization `workspace` connects when its administrator names no other.
    pub(crate) async fn default_org_id(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Option<String>, sqlx::Error> {
        match &self.serves {
            Serves::Workspace { org_id, .. } => Ok(org_id.clone()),
            Serves::EachWorkspace(_) => {
                saved_settings::own_value(connection, workspace, Provider::MongodbAtlas, ORG_ID)
                    .await
            }
        }
    }

    /// The path of the operator's client secret file; none when each workspace saves its own
    /// secret.
    pub(crate) fn secret_file(&self) -> Option<String> {
        match &self.serves {
            Serves::Workspace { secret_file, .. } => Some(secret_file.display().to_string()),
            Serves::EachWorkspace(_) => None,
        }
    }

    /// Where the OAuth 2.0 Service Account client secret is kept, never the secret itself.
    pub fn secret_reference(&self) -> SecretReference {
        match self.secret_file() {
            Some(path) => SecretReference::file(path),
            None => SecretReference::setting(CLIENT_SECRET_FILE),
        }
    }

    /// What to connect `workspace` with: the operator's settings and file, or the settings the
    /// workspace saved for itself.
    pub(crate) async fn read_credentials(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Credentials, sqlx::Error> {
        match &self.serves {
            Serves::Workspace {
                org_id,
                client_id,
                secret_file,
                ..
            } => Ok(Credentials {
                org_id: org_id.clone(),
                client_id: client_id.clone(),
                secret: read_secret_file(secret_file).await,
            }),
            Serves::EachWorkspace(secrets) => {
                let provider = Provider::MongodbAtlas;
                let secret = secrets
                    .read(
                        &mut *connection,
                        workspace,
                        provider,
                        CLIENT_SECRET_FILE,
                        ClientSecret::parse,
                    )
                    .await?;
                let org_id =
                    saved_settings::own_value(&mut *connection, workspace, provider, ORG_ID)
                        .await?;
                let client_id =
                    saved_settings::own_value(&mut *connection, workspace, provider, CLIENT_ID)
                        .await?;
                Ok(Credentials {
                    org_id,
                    client_id,
                    secret,
                })
            }
        }
    }

    /// Whether `credentials`, read before the network calls, are still what `workspace` connects
    /// with. The settings the workspace saved stay locked until the caller's transaction ends, so
    /// changing them waits and then finds this connection.
    pub(crate) async fn still_connects_with(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
        credentials: &Credentials,
    ) -> Result<bool, sqlx::Error> {
        if let Serves::Workspace { .. } = self.serves {
            return Ok(true);
        }
        saved_settings::lock_own(&mut *connection, workspace, Provider::MongodbAtlas).await?;
        Ok(
            self.read_credentials(&mut *connection, workspace).await? == *credentials
                && self.set_up_for(connection, workspace).await?,
        )
    }

    /// Re-reads the server-side secret file and, when `OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID`
    /// is configured, verifies credentials via read-only OAuth 2.0 token exchange (and
    /// `GET /api/atlas/v2/orgs/{orgId}` when `OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID` is also set).
    /// The secrets workspaces save for themselves are not the operator's to probe.
    pub async fn probe_live(&self) -> LiveProbeOutcome {
        let Serves::Workspace {
            org_id,
            client_id,
            secret_file,
            ..
        } = &self.serves
        else {
            return LiveProbeOutcome::Configured;
        };
        let Some(secret) = read_secret_file(secret_file).await else {
            return LiveProbeOutcome::CredentialUnreadable;
        };
        let Some(client_id) = client_id.as_deref() else {
            return LiveProbeOutcome::Configured;
        };
        let probe_deadline = Instant::now() + REQUEST_TIMEOUT;
        match self
            .atlas
            .exchange_token(client_id, &secret, probe_deadline)
            .await
        {
            Ok(token) => match org_id.as_deref() {
                Some(org_id) => match self.atlas.verify_org(&token, org_id, probe_deadline).await {
                    Ok(_) => LiveProbeOutcome::Verified,
                    Err(SourceError::Authentication | SourceError::PermissionDenied) => {
                        LiveProbeOutcome::CredentialRefused
                    }
                    Err(_) => LiveProbeOutcome::Unreachable,
                },
                None => LiveProbeOutcome::Verified,
            },
            Err(SourceError::Authentication | SourceError::PermissionDenied) => {
                LiveProbeOutcome::CredentialRefused
            }
            Err(_) => LiveProbeOutcome::Unreachable,
        }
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
        secret_file: PathBuf,
    ) -> Arc<Self> {
        #[cfg(test)]
        let atlas = MongodbAtlas::new(origin)
            .unwrap()
            .with_backoff_unit(std::time::Duration::from_millis(1));
        #[cfg(not(test))]
        let atlas = MongodbAtlas::new(origin).unwrap();
        Arc::new(Self {
            serves: Serves::Workspace {
                id: workspace.to_owned(),
                org_id: org_id.map(str::to_owned),
                client_id: client_id.map(str::to_owned),
                secret_file,
            },
            seal: TokenSeal::new(&EncryptionSecret::from_bytes(&[11; 32])),
            atlas,
        })
    }

    /// Test helper: [`Config::for_each_workspace`] reading MongoDB Atlas from `origin`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_for_each_workspace(origin: Url, secret: &EncryptionSecret) -> Arc<Self> {
        Self::each_workspace(secret, MongodbAtlas::new(origin).unwrap())
    }
}

/// Reads the operator's client secret file with the shared non-following regular-file reader.
async fn read_secret_file(path: &Path) -> Option<ClientSecret> {
    let raw = secret_reference::read_path(path).await.ok()?;
    let parsed = ClientSecret::parse(&raw);
    raw.into_bytes().fill(0);
    parsed
}

/// Returns the stored MongoDB Atlas organization ID (`target_id`) when the workspace is connected.
pub async fn connected_target(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<String>, sqlx::Error> {
    Ok(store::connection(connection, workspace, false)
        .await?
        .map(|stored| stored.target_id))
}

/// Ends MongoDB Atlas collection inside the caller's transaction following the Google Workspace
/// disconnect pattern: deletes the sealed client secret, disables and fences the schedule,
/// records the disconnect in `connector_inventory`, records `NotConfigured` health on change, and
/// emits `mongodb_atlas_disconnected` once when state changed.
pub async fn disconnect_from_inventory(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
) -> Result<(), sqlx::Error> {
    // Lock `connector_inventory` before `mongodb_atlas_connections` whenever a row exists so all
    // writers share the same lock order. When neither a connection nor an inventory row exists,
    // skip inserting a synthetic inventory row (only disable any schedule and record health).
    let existing_inventory =
        connector_inventory::store::read(&mut *connection, workspace, Provider::MongodbAtlas)
            .await?;
    let mut locked_row = if let Some(existing) = existing_inventory {
        Some(
            connector_inventory::store::lock(
                &mut *connection,
                workspace,
                Provider::MongodbAtlas,
                &existing.resources,
                member_id,
            )
            .await?,
        )
    } else {
        None
    };

    let stored = store::connection(&mut *connection, workspace, true).await?;

    if locked_row.is_none()
        && let Some(stored) = &stored
    {
        locked_row = Some(
            connector_inventory::store::lock(
                &mut *connection,
                workspace,
                Provider::MongodbAtlas,
                std::slice::from_ref(&stored.target_id),
                member_id,
            )
            .await?,
        );
    }

    let mut was_connected_inventory = false;
    if let Some(row) = locked_row {
        if let Some(stored) = &stored {
            connector_inventory::store::set_resources(
                &mut *connection,
                workspace,
                Provider::MongodbAtlas,
                std::slice::from_ref(&stored.target_id),
                member_id,
            )
            .await?;
        }
        was_connected_inventory = row.disconnected_at.is_none();
        if was_connected_inventory {
            connector_inventory::store::set_connected(
                &mut *connection,
                workspace,
                Provider::MongodbAtlas,
                false,
                member_id,
            )
            .await?;
        }
    }

    store::disconnect(&mut *connection, workspace).await?;

    health::record_change(
        &mut *connection,
        workspace,
        Provider::MongodbAtlas,
        HealthChange {
            state: HealthState::NotConfigured,
            reason: None,
        },
    )
    .await?;

    if stored.is_some() || was_connected_inventory {
        access::event(connection, workspace, member_id, DISCONNECTED, None).await?;
    }
    Ok(())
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
pub(crate) struct Collected {
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) target_id: String,
    pub(crate) target_name: String,
    pub(crate) receipt: Receipt,
    pub(crate) results: Vec<CheckResult>,
    pub(crate) complete: bool,
    pub(crate) failure: Option<Failure>,
    pub(crate) health: HealthChange,
}

/// Lease-bounded run deadline.
pub(crate) fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Computes connection health for a run. An expected HTTP 403 on M10+ dedicated `backup/restoreJobs`
/// (which requires the elevated `Project Backup Manager` role that we intentionally omit) and
/// `SourceError::PlanNotIncluded` tier gates on M0/Flex endpoints leave connection health verified
/// and `complete = true`, while individual checks preserve exact `connector_check_records.coverage`
/// gaps. Absent external HR rosters likewise keep `complete = true` and `HealthState::Verified`.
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

/// Finds any read error other than expected HTTP 403 on M10+ `backup/restoreJobs` or
/// `SourceError::PlanNotIncluded` on M0/Flex tier-gated endpoints.
fn first_unexpected_read_only_error(inputs: &Inputs) -> Option<SourceError> {
    let non_tier = |err: Option<SourceError>| err.filter(|&e| e != SourceError::PlanNotIncluded);
    inputs
        .org_settings_error
        .or(inputs.mfa_events_error)
        .or(inputs.org_users_error)
        .or(inputs.org_api_keys_error)
        .or(inputs.org_service_accounts_error)
        .or(inputs.org_security_events_error)
        .or_else(|| non_tier(inputs.resource_policies_error))
        .or_else(|| non_tier(inputs.non_compliant_resources_error))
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
                    .or(group.clusters_error)
                    .or(group.flex_clusters_error)
                    .or(group.supported_mongodb_versions_error)
                    .or_else(|| non_tier(group.private_endpoints_error))
                    .or_else(|| non_tier(group.network_peers_error))
                    .or_else(|| non_tier(group.encryption_at_rest_error))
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
                            let restore_err = cluster.restore_jobs_error.filter(|&err| {
                                err != SourceError::PermissionDenied
                                    && err != SourceError::PlanNotIncluded
                            });
                            non_tier(cluster.process_args_error)
                                .or_else(|| non_tier(cluster.backup_snapshots_error))
                                .or_else(|| non_tier(cluster.backup_schedule_error))
                                .or(restore_err)
                        })
                    })
                    .or_else(|| {
                        group.flex_clusters.iter().find_map(|flex| {
                            non_tier(flex.backup_snapshots_error)
                                .or_else(|| non_tier(flex.restore_jobs_error))
                        })
                    })
            })
        })
}

/// Runs one collection against MongoDB Atlas with no database transaction held.
pub(crate) async fn observe(
    config: &Config,
    workspace: &str,
    stored: &Stored,
    roster: hr_roster::Latest,
    deadline: Instant,
) -> Collected {
    let secret = config
        .seal
        .open(workspace, &stored.target_id, &stored.sealed_client_secret);
    observe_with_secret_latest(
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
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn observe_with_secret(
    config: &Config,
    org_id: &str,
    org_name: &str,
    client_id: &str,
    secret: Option<ClientSecret>,
    parameters: Parameters,
    roster: Option<hr_roster::Recorded>,
    deadline: Instant,
) -> Collected {
    let latest = match roster {
        Some(recorded) => hr_roster::Latest::One(recorded),
        None => hr_roster::Latest::None,
    };
    observe_with_secret_latest(
        config, org_id, org_name, client_id, secret, parameters, latest, deadline,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn observe_with_secret_latest(
    config: &Config,
    org_id: &str,
    org_name: &str,
    client_id: &str,
    secret: Option<ClientSecret>,
    parameters: Parameters,
    roster: hr_roster::Latest,
    deadline: Instant,
) -> Collected {
    let started_at = Utc::now();
    let mut resolved_org_name = org_name.to_owned();
    let (mut inputs, failure) = match secret {
        None => {
            let mut inputs = Inputs::empty(org_id, org_name, Utc::now())
                .with_fatal_error(SourceError::Authentication);
            inputs.parameters = parameters.normalized();
            inputs.hr_roster_conflicts = roster.conflicting_providers().to_vec();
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
                inputs.hr_roster_conflicts = roster.conflicting_providers().to_vec();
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
pub(crate) enum RunError {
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
pub(crate) async fn store_run(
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
            outcome: RuleOutcome::from(result.outcome()),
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

/// Whether a run that has finished reading may no longer be recorded: the connector was
/// disconnected in the inventory, or `workspace` removed its own secret or turned the connector off.
pub(crate) async fn disconnected_or_turned_off(
    connection: &mut PgConnection,
    config: &Config,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    Ok(
        connector_inventory::disconnected_held(&mut *connection, workspace, Provider::MongodbAtlas)
            .await?
            || !config.set_up_for(connection, workspace).await?,
    )
}

/// Runs one scheduled collection under an already-taken lease claim, releasing the lease on both
/// success and error.
pub(crate) async fn run_scheduled(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: Instant,
) -> Result<i64, RunError> {
    let workspace = claim.workspace.as_str();
    let outcome = async {
        let (stored, roster) = {
            let mut connection = pool.acquire().await?;
            if connector_inventory::collection_state(
                &mut connection,
                workspace,
                Provider::MongodbAtlas,
                true,
            )
            .await?
                == connector_inventory::CollectionState::Disconnected
            {
                return Err(RunError::Disconnected);
            }
            let Some(stored) = store::connection(&mut connection, workspace, false).await? else {
                return Err(RunError::NotConnected);
            };
            let roster =
                hr_roster::latest_for_checks(&mut connection, workspace, Utc::now()).await?;
            (stored, roster)
        };

        let collected = observe(config, workspace, &stored, roster, deadline).await;

        let mut tx = pool.begin().await?;
        if disconnected_or_turned_off(&mut tx, config, workspace).await? {
            return Err(RunError::Disconnected);
        }
        // Follow the canonical lock order:
        // `connector_inventory` -> `mongodb_atlas_connections` -> `mongodb_atlas_check_schedules`.
        if !store::still_connected(&mut tx, workspace, stored.claim_fence).await? {
            return Err(RunError::NotConnected);
        }
        if !store::lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        let (run_id, _) = store_run(
            &mut tx,
            workspace,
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
            tracing::error!(workspace = %workspace, "MongoDB Atlas run lease could not be released");
        }
    }
    outcome
}

/// Background polling loop that executes due MongoDB Atlas schedules. With several workspaces it
/// serves the one due longest first, each with its own connection.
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
        let run_deadline = deadline();
        more = match store::claim_due(&pool, config.workspace()).await {
            Ok(Some(claim)) => {
                let run = run_scheduled(&pool, &config, &claim, run_deadline).await;
                match &run {
                    Ok(_) | Err(RunError::Disconnected | RunError::NotConnected) => {}
                    Err(RunError::Superseded) => {
                        tracing::warn!(
                            workspace = %claim.workspace,
                            "MongoDB Atlas scheduled run outlived its lease and recorded nothing"
                        );
                    }
                    Err(RunError::Store) => {
                        tracing::error!(
                            workspace = %claim.workspace,
                            "MongoDB Atlas scheduled run could not be recorded"
                        );
                    }
                }
                config.workspace().is_none() && !matches!(run, Err(RunError::Store))
            }
            Ok(None) => false,
            Err(_) => {
                tracing::error!("MongoDB Atlas schedule could not be read");
                false
            }
        };
    }
}
