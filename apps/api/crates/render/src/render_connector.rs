//! Render connector: read-only scoped API key integration, sealed token
//! storage, scheduled and manual collection runs, and 29 offline-replayable compliance rules.
//! The connector never reads or stores secrets (never calls `/v1/webhooks`, `/env-vars`,
//! `/secret-files`, `/connection-info`, or `/exports`), though Render bundles `View webhooks`
//! (`webhook.secret`) under the required Workspaces Read scope.

mod assets;
pub(crate) mod client;
pub mod routes;
pub mod rules;
pub(crate) mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

pub use store::{Run, TestResult};

use std::{
    fmt, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use chrono::{DateTime, TimeDelta, Utc};
use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use tokio::time::Instant;
#[cfg(any(test, feature = "test-support"))]
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{ApiKey, Render},
    rules::{
        CustomDomainsRead, DiskSnapshotsRead, HeadersRead, Inputs, OwnerLogStream, Parameters,
        Plan, PostgresCredentialsRead, PostgresRecoveryRead, RENDER_AUDIT_LOG_MAX_RETENTION_DAYS,
        Receipt, RuleOutcome, SourceError, TARGET_DEFAULT, coverage_reason,
    },
    store::{NewRun, Stored},
};
use crate::{
    access,
    asset_inventory::systems::{Account, keep_accounts, reconcile_systems},
    config::{Lookup, setting},
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, LiveProbeOutcome, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL, release_unrecorded},
        store as check_store,
    },
    connector_inventory::{
        self, CollectionState, SecretReference,
        secret_reference::{self, ReferenceError},
    },
    hr_roster,
    http_defaults::REQUEST_TIMEOUT,
    saved_settings::{self, Candidate, Change, Current, WorkspaceSecrets},
    server_secret::{self, EncryptionSecret, Purpose},
};

const WORKSPACE_ENV: &str = "OPEN_COMPLIANCE_RENDER_WORKSPACE";
const TOKEN_FILE_ENV: &str = "OPEN_COMPLIANCE_RENDER_TOKEN_FILE";
const ORG_AUDIT_TOKEN_FILE_ENV: &str = "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE";
const ORG_ID_ENV: &str = "OPEN_COMPLIANCE_RENDER_ORG_ID";

/// Every Render deployment setting; setting any one enables configuration validation.
pub const SETTINGS: [&str; 4] = [
    WORKSPACE_ENV,
    TOKEN_FILE_ENV,
    ORG_AUDIT_TOKEN_FILE_ENV,
    ORG_ID_ENV,
];

/// Activity event names recorded in `access_events` (matching `0160_platform_connectors_b.sql`).
pub(crate) const EVENT_CONNECTED: &str = "render_connected";
pub(crate) const EVENT_DISCONNECTED: &str = "render_disconnected";
pub(crate) const EVENT_COLLECTED: &str = "render_collected";
pub(crate) const EVENT_SCHEDULE_CONFIGURED: &str = "render_schedule_configured";

/// AES-256-GCM key derived via HKDF-SHA256 (`Purpose::RenderToken`) that seals Render API keys
/// at rest in `render_connections`. Its key bytes never leave this type.
pub(crate) struct TokenSeal(LessSafeKey);

impl fmt::Debug for TokenSeal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TokenSeal(..)")
    }
}

fn aad(workspace: &str, subject: &str, kind: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(workspace.len() + subject.len() + kind.len() + 2);
    out.extend_from_slice(workspace.as_bytes());
    out.push(0);
    out.extend_from_slice(subject.as_bytes());
    out.push(0);
    out.extend_from_slice(kind.as_bytes());
    out
}

impl TokenSeal {
    pub(crate) fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::RenderToken))
    }

    pub(crate) fn seal_workspace_token(
        &self,
        workspace: &str,
        target_id: &str,
        token: &ApiKey,
    ) -> Option<Vec<u8>> {
        server_secret::seal(
            &self.0,
            &aad(workspace, target_id, "workspace"),
            token.sealable(),
        )
        .ok()
    }

    pub(crate) fn open_workspace_token(
        &self,
        workspace: &str,
        target_id: &str,
        sealed: &[u8],
    ) -> Option<ApiKey> {
        server_secret::open(
            &self.0,
            &aad(workspace, target_id, "workspace"),
            sealed,
            ApiKey::from_opened,
        )
    }

    pub(crate) fn seal_org_audit_token(
        &self,
        workspace: &str,
        org_id: &str,
        token: &ApiKey,
    ) -> Option<Vec<u8>> {
        server_secret::seal(
            &self.0,
            &aad(workspace, org_id, "org_audit"),
            token.sealable(),
        )
        .ok()
    }

    pub(crate) fn open_org_audit_token(
        &self,
        workspace: &str,
        org_id: &str,
        sealed: &[u8],
    ) -> Option<ApiKey> {
        server_secret::open(
            &self.0,
            &aad(workspace, org_id, "org_audit"),
            sealed,
            ApiKey::from_opened,
        )
    }
}

/// Which workspaces a server collects for, and where a workspace's API keys are read when an
/// administrator connects it.
enum Serves {
    /// `single` mode: the workspace the connector's settings name, the file with its API key and,
    /// for organization audit logs, the organization and the file with its own key.
    Workspace {
        id: String,
        token_file: PathBuf,
        org_audit: Option<(String, PathBuf)>,
    },
    /// `multi` mode: every workspace that saved an API key of its own.
    EachWorkspace(Box<WorkspaceSecrets>),
}

/// Render connector configuration of this server.
pub struct Config {
    serves: Serves,
    seal: TokenSeal,
    render: Render,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = formatter.debug_struct("Config");
        if let Serves::Workspace { id, org_audit, .. } = &self.serves {
            shown
                .field("workspace", id)
                .field("has_org_audit_config", &org_audit.is_some());
        }
        shown.finish_non_exhaustive()
    }
}

/// What a workspace connects Render with. A key that cannot be read is absent.
#[derive(PartialEq, Eq)]
pub(crate) struct Credentials {
    pub(crate) token: Option<ApiKey>,
    pub(crate) org_audit: Option<OrgAudit>,
}

/// The organization whose audit logs are read, and the key for them.
#[derive(PartialEq, Eq)]
pub(crate) struct OrgAudit {
    pub(crate) org_id: String,
    pub(crate) token: Option<ApiKey>,
}

/// Whether a workspace can connect with its own settings once `changes` are saved over `fields`.
/// No start of the server would report that the organization ID is not one, or that it or its audit
/// log key is missing.
pub fn valid_setup(fields: &[Current], changes: &[(String, Change)]) -> bool {
    let set = |key| saved_settings::set_after(fields, changes, key);
    Candidate(changes).get(ORG_ID_ENV).is_none_or(valid_org_id)
        && set(ORG_ID_ENV) == set(ORG_AUDIT_TOKEN_FILE_ENV)
}

pub(crate) fn valid_org_id(value: &str) -> bool {
    let trimmed = value.trim();
    (1..=128).contains(&trimmed.len())
        && trimmed != "."
        && trimmed != ".."
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'/')
}

fn read_key_file_blocking(path: &Path, env_name: &str) -> Result<ApiKey, String> {
    let raw = secret_reference::read_path_blocking(path).map_err(|error| match error {
        ReferenceError::Refused => {
            format!("{env_name} must name a regular file within the size limit")
        }
        ReferenceError::Unreadable => format!("{env_name} could not be read"),
    })?;
    let parsed = ApiKey::parse(&raw);
    let mut bytes = raw.into_bytes();
    bytes.fill(0);
    drop(bytes);
    parsed.ok_or_else(|| format!("{env_name} does not hold a valid credential"))
}

async fn read_key_file(path: &Path) -> Result<ApiKey, ReferenceError> {
    let raw = secret_reference::read_path(path).await?;
    let parsed = ApiKey::parse(&raw);
    let mut bytes = raw.into_bytes();
    bytes.fill(0);
    drop(bytes);
    parsed.ok_or(ReferenceError::Unreadable)
}

impl Config {
    /// The one workspace a server in `single` mode collects for; none in `multi` mode.
    pub fn workspace(&self) -> Option<&str> {
        match &self.serves {
            Serves::Workspace { id, .. } => Some(id),
            Serves::EachWorkspace(_) => None,
        }
    }

    /// Whether `workspace` has Render set up on this server now: it is the one the settings name,
    /// or it saved an API key of its own and did not turn the connector off.
    pub(crate) async fn set_up_for(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<bool, sqlx::Error> {
        match &self.serves {
            Serves::Workspace { id, .. } => Ok(id == workspace),
            Serves::EachWorkspace(_) => {
                saved_settings::in_use(connection, workspace, Provider::Render, &[TOKEN_FILE_ENV])
                    .await
            }
        }
    }

    /// Safe secret reference metadata for connector inventory and operator responses (never exposes
    /// token bytes).
    pub fn secret_reference(&self) -> SecretReference {
        match self.token_file() {
            Some(path) => SecretReference::file(path),
            None => SecretReference::setting(TOKEN_FILE_ENV),
        }
    }

    /// The path of the operator's API key file; none when each workspace saves its own key.
    pub(crate) fn token_file(&self) -> Option<String> {
        match &self.serves {
            Serves::Workspace { token_file, .. } => Some(token_file.display().to_string()),
            Serves::EachWorkspace(_) => None,
        }
    }

    pub(crate) fn render(&self) -> &Render {
        &self.render
    }

    pub(crate) fn seal(&self) -> &TokenSeal {
        &self.seal
    }

    /// What to connect `workspace` with: from the operator's files, or the settings the workspace
    /// saved for itself.
    pub(crate) async fn read_credentials(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Credentials, sqlx::Error> {
        match &self.serves {
            Serves::Workspace {
                token_file,
                org_audit,
                ..
            } => Ok(Credentials {
                token: saved_settings::credential_or(
                    &mut *connection,
                    Provider::Render,
                    TOKEN_FILE_ENV,
                    token_file,
                    ApiKey::parse,
                    async { read_key_file(token_file).await.ok() },
                )
                .await?,
                org_audit: match org_audit {
                    Some((org_id, path)) => Some(OrgAudit {
                        org_id: org_id.clone(),
                        token: saved_settings::credential_or(
                            &mut *connection,
                            Provider::Render,
                            ORG_AUDIT_TOKEN_FILE_ENV,
                            path,
                            ApiKey::parse,
                            async { read_key_file(path).await.ok() },
                        )
                        .await?,
                    }),
                    None => None,
                },
            }),
            Serves::EachWorkspace(secrets) => {
                let provider = Provider::Render;
                let token = secrets
                    .read(
                        &mut *connection,
                        workspace,
                        provider,
                        TOKEN_FILE_ENV,
                        ApiKey::parse,
                    )
                    .await?;
                let org_id =
                    saved_settings::own_value(&mut *connection, workspace, provider, ORG_ID_ENV)
                        .await?;
                let org_audit = match org_id {
                    Some(org_id) => Some(OrgAudit {
                        org_id,
                        token: secrets
                            .read(
                                &mut *connection,
                                workspace,
                                provider,
                                ORG_AUDIT_TOKEN_FILE_ENV,
                                ApiKey::parse,
                            )
                            .await?,
                    }),
                    None => None,
                };
                Ok(Credentials { token, org_audit })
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
        saved_settings::lock_own(&mut *connection, workspace, Provider::Render).await?;
        Ok(
            self.read_credentials(&mut *connection, workspace).await? == *credentials
                && self.set_up_for(connection, workspace).await?,
        )
    }

    /// Live startup / deployment check against Render using the configured secret file(s). The keys
    /// workspaces save for themselves are not the operator's to probe.
    pub async fn probe_live(&self) -> LiveProbeOutcome {
        let Serves::Workspace {
            token_file,
            org_audit,
            ..
        } = &self.serves
        else {
            return LiveProbeOutcome::Configured;
        };
        let Ok(token) = read_key_file(token_file).await else {
            return LiveProbeOutcome::CredentialUnreadable;
        };
        let org_audit = match org_audit {
            Some((oid, path)) => match read_key_file(path).await {
                Ok(tok) => Some((oid.as_str(), tok)),
                Err(_) => return LiveProbeOutcome::CredentialUnreadable,
            },
            None => None,
        };
        let probe_deadline = Instant::now() + REQUEST_TIMEOUT;
        let owners = self.render.owners(&token, probe_deadline).await;
        if let Some(error) = owners.error {
            return match error {
                SourceError::Authentication | SourceError::PermissionDenied => {
                    LiveProbeOutcome::CredentialRefused
                }
                SourceError::PlanNotIncluded
                | SourceError::RateLimited
                | SourceError::PaginationGap
                | SourceError::Unavailable
                | SourceError::InvalidResponse
                | SourceError::ResponseTooLarge => LiveProbeOutcome::Unreachable,
            };
        }
        if let Some((oid, org_tok)) = org_audit {
            match self
                .render
                .probe_org_audit_logs(&org_tok, oid, probe_deadline)
                .await
            {
                Ok(()) | Err(SourceError::PlanNotIncluded) => {}
                Err(SourceError::Authentication | SourceError::PermissionDenied) => {
                    return LiveProbeOutcome::CredentialRefused;
                }
                Err(
                    SourceError::RateLimited
                    | SourceError::PaginationGap
                    | SourceError::Unavailable
                    | SourceError::InvalidResponse
                    | SourceError::ResponseTooLarge,
                ) => return LiveProbeOutcome::Unreachable,
            }
        }
        LiveProbeOutcome::Verified
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when no Render setting is present.
    /// Refuses public demo mode, missing shared OIDC sign-in, missing or unreadable regular secret
    /// files, or missing encryption secret.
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
            io::Error::other(format!("Invalid Render connector configuration: {reason}"))
        };
        if policy.public_demo {
            return Err(invalid(
                "the Render connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(invalid(
                "configure shared OIDC sign-in before enabling the Render connector",
            ));
        }
        let workspace = lookup(WORKSPACE_ENV)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid("OPEN_COMPLIANCE_RENDER_WORKSPACE must name a private workspace")
            })?;
        let token_file = match lookup(TOKEN_FILE_ENV) {
            Some(path) if !path.trim().is_empty() => PathBuf::from(path.trim()),
            _ => {
                return Err(invalid(
                    "OPEN_COMPLIANCE_RENDER_TOKEN_FILE must name the API key file on the server",
                ));
            }
        };
        let _workspace_key =
            read_key_file_blocking(&token_file, TOKEN_FILE_ENV).map_err(|msg| invalid(&msg))?;

        let raw_org_id = lookup(ORG_ID_ENV);
        let raw_org_token_file = lookup(ORG_AUDIT_TOKEN_FILE_ENV);
        if raw_org_id.is_some() != raw_org_token_file.is_some() {
            return Err(invalid(
                "OPEN_COMPLIANCE_RENDER_ORG_ID and OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE must be set together",
            ));
        }
        let org_id = match raw_org_id {
            None => None,
            Some(id) => {
                let trimmed = id.trim();
                if !valid_org_id(trimmed) {
                    return Err(invalid(
                        "OPEN_COMPLIANCE_RENDER_ORG_ID must be a non-empty Render organization ID",
                    ));
                }
                Some(trimmed.to_owned())
            }
        };
        let org_audit_token_file = match raw_org_token_file {
            None => None,
            Some(path) => {
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    return Err(invalid(
                        "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE must name the organization audit log API key file",
                    ));
                }
                let path = PathBuf::from(trimmed);
                let _org_key = read_key_file_blocking(&path, ORG_AUDIT_TOKEN_FILE_ENV)
                    .map_err(|msg| invalid(&msg))?;
                Some(path)
            }
        };
        let Some(encryption_secret) = secret()? else {
            return Err(invalid(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE is required to seal Render API keys",
            ));
        };
        let render = Render::production().map_err(|_| invalid("no HTTPS client for Render"))?;
        Ok(Some(Arc::new(Self {
            serves: Serves::Workspace {
                id: workspace,
                token_file,
                org_audit: org_id.zip(org_audit_token_file),
            },
            seal: TokenSeal::new(&encryption_secret),
            render,
        })))
    }

    /// The configuration of a server in `multi` mode: each workspace's administrator saves that
    /// workspace's own keys, and no environment setting or file is read.
    pub fn for_each_workspace(secret: &EncryptionSecret) -> io::Result<Arc<Self>> {
        let render = Render::production()
            .map_err(|_| io::Error::other("The HTTPS client for Render could not be built"))?;
        Ok(Self::each_workspace(secret, render))
    }

    fn each_workspace(secret: &EncryptionSecret, render: Render) -> Arc<Self> {
        Arc::new(Self {
            serves: Serves::EachWorkspace(Box::new(WorkspaceSecrets::new(secret))),
            seal: TokenSeal::new(secret),
            render,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        origin: Url,
        token_file: PathBuf,
        org_id: Option<String>,
        org_audit_token_file: Option<PathBuf>,
    ) -> Arc<Self> {
        Arc::new(Self {
            serves: Serves::Workspace {
                id: workspace.to_owned(),
                token_file,
                org_audit: org_id.zip(org_audit_token_file),
            },
            seal: TokenSeal::new(&EncryptionSecret::from_bytes(&[11; 32])),
            render: Render::new(origin).expect("valid Render test origin"),
        })
    }

    /// Test helper: [`Config::for_each_workspace`] reading Render from `origin`.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_for_each_workspace(origin: Url, secret: &EncryptionSecret) -> Arc<Self> {
        Self::each_workspace(
            secret,
            Render::new(origin).expect("valid Render test origin"),
        )
    }
}

/// Who started a Render collection run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RenderRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

impl Trigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Manual => "manual",
        }
    }
}

/// Why a run read nothing at all (values match `render_runs.failure` CHECK constraint).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = RenderRunFailure)]
pub enum Failure {
    TokenUnreadable,
    TokenRefused,
    NoScope,
    Unavailable,
}

impl Failure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TokenUnreadable => "token_unreadable",
            Self::TokenRefused => "token_refused",
            Self::NoScope => "no_scope",
            Self::Unavailable => "unavailable",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "token_unreadable" => Some(Self::TokenUnreadable),
            "token_refused" => Some(Self::TokenRefused),
            "no_scope" => Some(Self::NoScope),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// A run's lease fence on `render_check_schedules`.
#[derive(Clone, Debug)]
pub(crate) struct Claim {
    pub(crate) workspace: String,
    pub(crate) fence: i64,
}

/// Deadline for one run: bounded by the schedule lease.
pub(crate) fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Output of one collection pass prior to database persistence.
pub(crate) struct Collected {
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) target_id: String,
    pub(crate) target_name: Option<String>,
    pub(crate) receipt: Receipt,
    pub(crate) failure: Option<Failure>,
    pub(crate) health: HealthChange,
}

fn mark_all_primary_errors(inputs: &mut Inputs, error: SourceError) {
    inputs.owner_error = Some(error);
    inputs.members_error = Some(error);
    inputs.workspace_audit_logs_error = Some(error);
    inputs.projects_error = Some(error);
    inputs.environments_error = Some(error);
    inputs.services_error = Some(error);
    inputs.postgres_error = Some(error);
    inputs.key_value_error = Some(error);
    inputs.disks_error = Some(error);
    inputs.env_groups_error = Some(error);
    inputs.owner_log_stream = OwnerLogStream::Error(error);
    inputs.resource_log_streams_error = Some(error);
}

fn compute_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if let Some(failure) = failure {
        return match failure {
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
    }
    match inputs.collection_error() {
        Some(SourceError::Authentication) => HealthChange {
            state: HealthState::Revoked,
            reason: None,
        },
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(coverage_reason(error)),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// Collects Render configuration evidence (never reading secrets) using in-memory API key(s), with no database connection open.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn observe_with_tokens(
    render: &Render,
    expected_owner_id: Option<&str>,
    plan: Plan,
    parameters: &Parameters,
    hr_roster: Option<hr_roster::Recorded>,
    token: Option<&ApiKey>,
    org_id: Option<&str>,
    org_audit_token: Option<&ApiKey>,
    deadline: Instant,
) -> Collected {
    let latest = match hr_roster {
        Some(recorded) => hr_roster::Latest::One(recorded),
        None => hr_roster::Latest::None,
    };
    observe_with_tokens_latest(
        render,
        expected_owner_id,
        plan,
        parameters,
        latest,
        token,
        org_id,
        org_audit_token,
        deadline,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn observe_with_tokens_latest(
    render: &Render,
    expected_owner_id: Option<&str>,
    plan: Plan,
    parameters: &Parameters,
    hr_roster: hr_roster::Latest,
    token: Option<&ApiKey>,
    org_id: Option<&str>,
    org_audit_token: Option<&ApiKey>,
    deadline: Instant,
) -> Collected {
    let started_at = Utc::now();
    let params = parameters.normalized();
    let mut inputs = Inputs::empty(started_at, plan, params.clone());
    inputs.expected_owner_id = expected_owner_id.map(str::to_owned);
    let (single_roster, conflicts) = hr_roster.into_parts();
    if let Some(recorded) = single_roster {
        inputs.hr_roster_provider = Some(recorded.provider);
        inputs.hr_roster = Some(recorded.roster);
    }
    inputs.hr_roster_conflicts = conflicts;
    inputs.org_id = org_id.map(str::to_owned);
    inputs.org_audit_token_configured = org_id.is_some() && org_audit_token.is_some();

    let Some(token) = token else {
        mark_all_primary_errors(&mut inputs, SourceError::Authentication);
        let finished_at = Utc::now().max(started_at);
        inputs.observed_at = finished_at;
        let failure = Some(Failure::TokenUnreadable);
        let health = compute_health(&inputs, failure);
        return Collected {
            started_at,
            finished_at,
            target_id: expected_owner_id.unwrap_or(TARGET_DEFAULT).to_owned(),
            target_name: None,
            receipt: Receipt::new(inputs),
            failure,
            health,
        };
    };

    let owners_listing = render.owners(token, deadline).await;
    if owners_listing.error == Some(SourceError::Authentication) && owners_listing.items.is_empty()
    {
        mark_all_primary_errors(&mut inputs, SourceError::Authentication);
        let finished_at = Utc::now().max(started_at);
        inputs.observed_at = finished_at;
        let failure = Some(Failure::TokenRefused);
        let health = compute_health(&inputs, failure);
        return Collected {
            started_at,
            finished_at,
            target_id: expected_owner_id.unwrap_or(TARGET_DEFAULT).to_owned(),
            target_name: None,
            receipt: Receipt::new(inputs),
            failure,
            health,
        };
    }

    // Source: https://api-docs.render.com/openapi/render-public-api-1.json
    // When a specific `expected_owner_id` is configured, never fall back to a different owner
    // returned by GET /v1/owners. Look up `expected_owner_id` directly via GET /v1/owners/{id}
    // if absent from the listing; if still unavailable, stop immediately without reading any
    // workspace resources.
    let selected_owner = match expected_owner_id {
        Some(wanted) => {
            if let Some(found) = owners_listing
                .items
                .iter()
                .find(|owner| owner.id == wanted)
                .cloned()
            {
                Some(found)
            } else if owners_listing.items.is_empty()
                && let Some(error) = owners_listing.error
            {
                inputs.owner_error = Some(error);
                None
            } else {
                match render.owner(token, wanted, deadline).await {
                    Ok(Some(owner)) if owner.id == wanted => Some(owner),
                    Ok(None) => {
                        inputs.owner_not_found = true;
                        inputs.owner_error = Some(SourceError::PermissionDenied);
                        None
                    }
                    Ok(Some(_)) => {
                        inputs.owner_error = Some(SourceError::InvalidResponse);
                        None
                    }
                    Err(error) => {
                        inputs.owner_error = Some(error);
                        None
                    }
                }
            }
        }
        None => match owners_listing.items.into_iter().next() {
            Some(owner) => {
                inputs.owner_error = owners_listing.error;
                Some(owner)
            }
            None => {
                inputs.owner_error = Some(owners_listing.error.unwrap_or(SourceError::Unavailable));
                None
            }
        },
    };

    let Some(owner) = selected_owner else {
        let error = inputs.owner_error.unwrap_or(SourceError::Unavailable);
        mark_all_primary_errors(&mut inputs, error);
        let finished_at = Utc::now().max(started_at);
        inputs.observed_at = finished_at;
        let failure = Some(match error {
            SourceError::Authentication => Failure::TokenRefused,
            SourceError::PermissionDenied => Failure::NoScope,
            _ => Failure::Unavailable,
        });
        let health = compute_health(&inputs, failure);
        return Collected {
            started_at,
            finished_at,
            target_id: expected_owner_id.unwrap_or(TARGET_DEFAULT).to_owned(),
            target_name: None,
            receipt: Receipt::new(inputs),
            failure,
            health,
        };
    };

    let target_name = Some(owner.name.clone());
    let owner_id = owner.id.clone();
    let is_personal = owner.owner_type.eq_ignore_ascii_case("user");
    inputs.owner = Some(owner);

    // Keep fetching `/members` for non-personal (`tea-`) workspaces even when `plan == Plan::Hobby`:
    // Render OpenAPI only populates `owner.twoFactorAuthEnabled` on `type == "user"`, so `tea-`
    // Hobby workspaces still need `/members` to evaluate single-owner MFA checks.
    if !is_personal {
        let members = render.members(token, &owner_id, deadline).await;
        inputs.members = members.items;
        inputs.members_error = members.error;
    }

    if plan != Plan::Hobby
        && !is_personal
        && let Some(days) = params.audit_log_lookback_days
        && (1..=RENDER_AUDIT_LOG_MAX_RETENTION_DAYS).contains(&days)
    {
        let end_time = Utc::now();
        if let Some(delta) = TimeDelta::try_days(i64::from(days))
            && let Some(start_time) = end_time.checked_sub_signed(delta)
        {
            match (
                render
                    .workspace_audit_logs(token, &owner_id, start_time, end_time, deadline)
                    .await,
                org_audit_token,
            ) {
                (Ok(window), _) => inputs.workspace_audit_logs = Some(window),
                (Err(SourceError::PermissionDenied), Some(org_tok)) => {
                    match render
                        .workspace_audit_logs(org_tok, &owner_id, start_time, end_time, deadline)
                        .await
                    {
                        Ok(window) => inputs.workspace_audit_logs = Some(window),
                        Err(error) => inputs.workspace_audit_logs_error = Some(error),
                    }
                }
                (Err(error), _) => inputs.workspace_audit_logs_error = Some(error),
            }
        }
    }

    inputs.owner_log_stream = render.owner_log_stream(token, &owner_id, deadline).await;
    let resource_streams = render
        .resource_log_streams(token, &owner_id, deadline)
        .await;
    inputs.resource_log_streams = resource_streams.items;
    inputs.resource_log_streams_error = resource_streams.error;

    if !matches!(plan, Plan::Hobby | Plan::Pro)
        && !is_personal
        && let (Some(oid), Some(org_tok), Some(days)) =
            (org_id, org_audit_token, params.org_audit_log_lookback_days)
        && (1..=RENDER_AUDIT_LOG_MAX_RETENTION_DAYS).contains(&days)
    {
        let end_time = Utc::now();
        if let Some(delta) = TimeDelta::try_days(i64::from(days))
            && let Some(start_time) = end_time.checked_sub_signed(delta)
        {
            match render
                .org_audit_logs(org_tok, oid, start_time, end_time, deadline)
                .await
            {
                Ok(window) => inputs.org_audit_logs = Some(window),
                Err(error) => inputs.org_audit_logs_error = Some(error),
            }
        }
    }

    // Source: https://api-docs.render.com/openapi/render-public-api-1.json
    // Filter every workspace-filterable list endpoint by `ownerId` so multi-owner API keys
    // never mix resources from another Render workspace into this target's evidence.
    let projects = render.projects(token, &owner_id, deadline).await;
    inputs.projects = projects.items;
    inputs.projects_error = projects.error;

    // Source: https://api-docs.render.com/reference/list-environments.md
    // `GET /v1/environments` requires `projectId`. Skip cleanly when the workspace has no
    // projects and the projects listing succeeded; propagate any projects listing error.
    let project_ids: Vec<&str> = inputs.projects.iter().map(|p| p.id.as_str()).collect();
    if project_ids.is_empty() {
        inputs.environments_error = inputs.projects_error;
    } else {
        let environments = render
            .environments(token, &owner_id, &project_ids, deadline)
            .await;
        inputs.environments = environments.items;
        inputs.environments_error = environments.error.or(inputs.projects_error);
    }

    let include_previews = params.include_previews.unwrap_or(false);
    let services = render
        .services(token, &owner_id, include_previews, deadline)
        .await;
    inputs.services = services.items;
    inputs.services_error = services.error;

    let web_or_static: Vec<(String, bool)> = inputs
        .services
        .iter()
        .filter(|svc| svc.is_active() && svc.has_custom_domains())
        .map(|svc| {
            (
                svc.id.clone(),
                svc.service_type.eq_ignore_ascii_case("static_site"),
            )
        })
        .collect();
    for (service_id, is_static) in web_or_static {
        let domains = render.custom_domains(token, &service_id, deadline).await;
        inputs.service_custom_domains.insert(
            service_id.clone(),
            CustomDomainsRead {
                domains: domains.items,
                error: domains.error,
            },
        );
        if is_static {
            let headers = render.service_headers(token, &service_id, deadline).await;
            inputs.service_headers.insert(
                service_id,
                HeadersRead {
                    headers: headers.items,
                    error: headers.error,
                },
            );
        }
    }

    let postgres = render.postgres(token, &owner_id, deadline).await;
    inputs.postgres = postgres.items;
    inputs.postgres_error = postgres.error;

    let active_primaries: Vec<(String, bool)> = inputs
        .postgres
        .iter()
        .filter(|pg| pg.is_active() && pg.is_primary())
        .map(|pg| {
            let is_free = pg
                .plan
                .as_deref()
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("free"));
            (pg.id.clone(), is_free)
        })
        .collect();
    for (pg_id, is_free) in active_primaries {
        if !is_free {
            match render.postgres_recovery(token, &pg_id, deadline).await {
                Ok(recovery) => {
                    inputs.postgres_recovery.insert(
                        pg_id.clone(),
                        PostgresRecoveryRead {
                            recovery: Some(recovery),
                            error: None,
                        },
                    );
                }
                Err(error) => {
                    inputs.postgres_recovery.insert(
                        pg_id.clone(),
                        PostgresRecoveryRead {
                            recovery: None,
                            error: Some(error),
                        },
                    );
                }
            }
        }
        let creds = render.postgres_credentials(token, &pg_id, deadline).await;
        inputs.postgres_credentials.insert(
            pg_id,
            PostgresCredentialsRead {
                credentials: creds.items,
                error: creds.error,
            },
        );
    }

    let key_value = render.key_value(token, &owner_id, deadline).await;
    inputs.key_value = key_value.items;
    inputs.key_value_error = key_value.error;

    let disks = render.disks(token, &owner_id, deadline).await;
    inputs.disks = disks.items;
    inputs.disks_error = disks.error;

    let active_disk_ids: Vec<String> = inputs
        .disks
        .iter()
        .filter(|disk| {
            disk.service_id.as_deref().is_none_or(|svc_id| {
                !inputs
                    .services
                    .iter()
                    .any(|svc| svc.id == svc_id && !svc.is_active())
            })
        })
        .map(|disk| disk.id.clone())
        .collect();
    for disk_id in active_disk_ids {
        let snapshots = render.disk_snapshots(token, &disk_id, deadline).await;
        inputs.disk_snapshots.insert(
            disk_id,
            DiskSnapshotsRead {
                snapshots: snapshots.items,
                error: snapshots.error,
            },
        );
    }

    let env_groups = render.env_groups(token, &owner_id, deadline).await;
    inputs.env_groups = env_groups.items;
    inputs.env_groups_error = env_groups.error;

    // The domains of a suspended service are read only to tell which ones a pass passed over, so a
    // read that fails is no gap in the run. They come last, so that they never use up the rate limit
    // the reads a test needs depend on.
    let suspended: Vec<String> = inputs
        .services
        .iter()
        .filter(|svc| !svc.is_active() && svc.has_custom_domains())
        .map(|svc| svc.id.clone())
        .collect();
    for service_id in suspended {
        let domains = render.custom_domains(token, &service_id, deadline).await;
        if domains.error.is_none() {
            inputs.service_custom_domains.insert(
                service_id,
                CustomDomainsRead {
                    domains: domains.items,
                    error: None,
                },
            );
        }
    }

    let primary_errors = [
        inputs.owner_error,
        inputs.projects_error,
        inputs.environments_error,
        inputs.services_error,
        inputs.postgres_error,
        inputs.key_value_error,
        inputs.disks_error,
        inputs.env_groups_error,
    ];
    let nothing_collected = inputs.owner.is_none()
        && inputs.members.is_empty()
        && inputs.projects.is_empty()
        && inputs.environments.is_empty()
        && inputs.services.is_empty()
        && inputs.postgres.is_empty()
        && inputs.key_value.is_empty()
        && inputs.disks.is_empty()
        && inputs.env_groups.is_empty();
    let failure = if nothing_collected && primary_errors.iter().all(Option::is_some) {
        if primary_errors.contains(&Some(SourceError::Authentication)) {
            Some(Failure::TokenRefused)
        } else if primary_errors
            .iter()
            .all(|e| *e == Some(SourceError::PermissionDenied))
        {
            Some(Failure::NoScope)
        } else {
            Some(Failure::Unavailable)
        }
    } else {
        None
    };

    let finished_at = Utc::now().max(started_at);
    inputs.observed_at = finished_at;
    let health = compute_health(&inputs, failure);
    Collected {
        started_at,
        finished_at,
        target_id: owner_id,
        target_name,
        receipt: Receipt::new(inputs),
        failure,
        health,
    }
}

/// Unseals stored tokens for `stored` and runs one network collection pass (no DB transaction).
pub(crate) async fn observe_stored(
    config: &Config,
    workspace: &str,
    stored: &Stored,
    hr_roster: hr_roster::Latest,
    deadline: Instant,
) -> Collected {
    let token =
        config
            .seal
            .open_workspace_token(workspace, &stored.target_id, &stored.sealed_token);
    let org_audit_token = match (&stored.org_id, &stored.sealed_org_audit_token) {
        (Some(org_id), Some(sealed)) => config.seal.open_org_audit_token(workspace, org_id, sealed),
        _ => None,
    };
    observe_with_tokens_latest(
        &config.render,
        Some(&stored.target_id),
        stored.parsed_plan(),
        &stored.config_json.0,
        hr_roster,
        token.as_ref(),
        stored.org_id.as_deref(),
        org_audit_token.as_ref(),
        deadline,
    )
    .await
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

/// Returns `true` when a check's coverage gap reflects only non-Render prerequisites, tier gates,
/// unset operator parameters, or an empty workspace rather than a Render collection error.
/// Per-check `connector_check_records.coverage` gaps are always preserved verbatim.
fn is_expected_non_failure_gap(inputs: &Inputs, result: &CheckResult) -> bool {
    let cov = &result.collection().coverage;
    if cov.state() == CoverageState::Complete {
        return true;
    }
    if !cov.reasons().is_empty()
        && cov.reasons().iter().all(|reason| {
            matches!(
                reason,
                CoverageReason::OutOfLicence
                    | CoverageReason::UnconfirmedRoster
                    | CoverageReason::SettingNotSet
            )
        })
    {
        return true;
    }
    let rule_id = result.collection().rule.id;
    let org_audit_unconfigured = inputs
        .org_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .is_none()
        || !inputs.org_audit_token_configured;
    if rule_id == rules::ORG_AUDIT_LOGS_ACTIVE.id
        && !cov.reasons().is_empty()
        && cov
            .reasons()
            .iter()
            .all(|reason| *reason == CoverageReason::MissingPermission)
        && org_audit_unconfigured
        && inputs.org_audit_logs_error.is_none()
        && !inputs.owner_not_found
        && inputs.owner_error.is_none()
    {
        return true;
    }
    let pg_creds_only_permission_denied = inputs
        .postgres_credentials
        .values()
        .any(|read| read.error == Some(SourceError::PermissionDenied))
        && inputs
            .postgres_credentials
            .values()
            .all(|read| matches!(read.error, None | Some(SourceError::PermissionDenied)));
    if rule_id == rules::POSTGRES_CREDENTIAL_ROTATION.id
        && cov.reasons().contains(&CoverageReason::MissingPermission)
        && cov.reasons().iter().all(|reason| {
            matches!(
                reason,
                CoverageReason::MissingPermission
                    | CoverageReason::UnconfirmedRoster
                    | CoverageReason::SettingNotSet
            )
        })
        && !inputs.owner_not_found
        && inputs.owner_error.is_none()
        && inputs.postgres_error.is_none()
        && pg_creds_only_permission_denied
    {
        return true;
    }
    if cov.reasons().is_empty()
        || !cov
            .reasons()
            .iter()
            .all(|reason| *reason == CoverageReason::SourceUnavailable)
    {
        return false;
    }
    let hr_roster_missing = inputs.hr_roster.as_ref().is_none_or(|r| !r.complete);
    if (rule_id == rules::LEAVERS_REMOVED.id || rule_id == rules::MEMBERS_LINKED_TO_PEOPLE.id)
        && hr_roster_missing
        && inputs.owner_error.is_none()
        && inputs.members_error.is_none()
        && !inputs.members.is_empty()
    {
        return true;
    }
    if (rule_id == rules::PRODUCTION_ENVIRONMENTS_PROTECTED.id
        || rule_id == rules::ENVIRONMENT_NETWORK_ISOLATION.id
        || rule_id == rules::ENV_GROUPS_SCOPED_TO_ENVIRONMENTS.id)
        && inputs.projects_error.is_none()
        && inputs.environments_error.is_none()
        && inputs.environments.is_empty()
    {
        return true;
    }
    false
}

/// Persists all 29 check results, connection health, `render_runs` row, and optional activity
/// event inside the caller's already-guarded write transaction.
pub(crate) async fn persist_run(
    connection: &mut PgConnection,
    workspace: &str,
    trigger: Trigger,
    member_id: Option<&str>,
    collected: &Collected,
) -> Result<i64, RunError> {
    let results = rules::evaluate_all(
        &collected.receipt.inputs,
        collected.started_at,
        collected.finished_at,
    );
    let mut recorded_checks = Vec::with_capacity(results.len());
    let mut all_complete =
        collected.failure.is_none() && collected.receipt.inputs.collection_error().is_none();
    for result in &results {
        let check_id = check_store::record(connection, workspace, result).await?;
        if !is_expected_non_failure_gap(&collected.receipt.inputs, result) {
            all_complete = false;
        }
        recorded_checks.push(TestResult {
            rule_id: result.collection().rule.id.to_owned(),
            check_id,
            outcome: RuleOutcome::from_contract(result.outcome()),
            description: result.description().to_owned(),
        });
    }
    health::record_change(connection, workspace, Provider::Render, collected.health).await?;
    reconcile_systems(
        connection,
        workspace,
        Provider::Render,
        Account {
            id: &collected.target_id,
            name: collected.target_name.as_deref().map_or("", str::trim),
        },
        collected.started_at,
        &assets::listings(&collected.receipt.inputs),
    )
    .await?;
    keep_accounts(
        connection,
        workspace,
        Provider::Render,
        std::slice::from_ref(&collected.target_id),
    )
    .await?;
    let run_id = store::record_run(
        connection,
        workspace,
        NewRun {
            target_id: &collected.target_id,
            trigger,
            requested_by: member_id,
            started_at: collected.started_at,
            finished_at: collected.finished_at,
            complete: all_complete,
            failure: collected.failure,
            checks: &recorded_checks,
            receipt: &collected.receipt,
        },
    )
    .await?;
    if let Some(target_name) = &collected.target_name {
        store::refresh_target_name(connection, workspace, &collected.target_id, target_name)
            .await?;
    }
    if let Some(member_id) = member_id {
        let first_check = recorded_checks.first().map(|c| c.check_id.as_str());
        access::event(
            connection,
            workspace,
            member_id,
            EVENT_COLLECTED,
            first_check,
        )
        .await?;
    }
    Ok(run_id)
}

/// Whether a run that has finished reading may no longer be recorded: the connector was
/// disconnected in the inventory, or `workspace` removed its own key or turned the connector off.
pub(crate) async fn disconnected_or_turned_off(
    connection: &mut PgConnection,
    config: &Config,
    workspace: &str,
) -> Result<bool, sqlx::Error> {
    Ok(
        connector_inventory::disconnected_held(&mut *connection, workspace, Provider::Render)
            .await?
            || !config.set_up_for(connection, workspace).await?,
    )
}

async fn run_scheduled_claim(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: Instant,
) -> Result<i64, RunError> {
    let workspace = claim.workspace.as_str();
    let outcome = async {
        let (stored, roster) = {
            let mut conn = pool.acquire().await?;
            if connector_inventory::collection_state(&mut conn, workspace, Provider::Render, true)
                .await?
                == CollectionState::Disconnected
            {
                return Err(RunError::Disconnected);
            }
            let Some(stored) = store::connection(&mut conn, workspace, false).await? else {
                return Err(RunError::NotConnected);
            };
            let roster = hr_roster::latest_for_checks(&mut conn, workspace, Utc::now()).await?;
            (stored, roster)
        };
        let collected = observe_stored(config, workspace, &stored, roster, deadline).await;
        let mut tx = pool.begin().await?;
        if disconnected_or_turned_off(&mut tx, config, workspace).await? {
            return Err(RunError::Disconnected);
        }
        if !store::still_connected(&mut tx, workspace, stored.claim_fence).await? {
            return Err(RunError::NotConnected);
        }
        if !store::lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        let id = persist_run(&mut tx, workspace, Trigger::Scheduled, None, &collected).await?;
        store::release(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(id)
    }
    .await;
    if outcome.is_err() {
        release_unrecorded(pool, Provider::Render, &claim.workspace, claim.fence).await;
    }
    outcome
}

/// Disconnects the Render connector inside the caller's transaction: deletes any sealed
/// `render_connections` row, disables the schedule, marks any existing inventory row
/// disconnected (preserving its resources and without inserting a synthetic inventory row when
/// never connected), records `NotConfigured` health, and records the disconnect activity event.
pub(crate) async fn disconnect_inner(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
) -> Result<bool, sqlx::Error> {
    // Lock `connector_inventory` before `render_connections` and `render_check_schedules`
    // whenever an inventory row exists so all write transactions share one lock order.
    let existing_inventory =
        connector_inventory::store::read(&mut *connection, workspace, Provider::Render).await?;
    let mut locked_row = if let Some(existing) = existing_inventory {
        Some(
            connector_inventory::store::lock(
                &mut *connection,
                workspace,
                Provider::Render,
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
        && let Some(row) = &stored
    {
        locked_row = Some(
            connector_inventory::store::lock(
                &mut *connection,
                workspace,
                Provider::Render,
                std::slice::from_ref(&row.target_id),
                member_id,
            )
            .await?,
        );
    }

    let had_connection = stored.is_some();
    let had_inventory = locked_row.is_some();
    let mut was_connected_inventory = false;
    if let Some(inv) = locked_row {
        if let Some(row) = &stored {
            connector_inventory::store::set_resources(
                &mut *connection,
                workspace,
                Provider::Render,
                std::slice::from_ref(&row.target_id),
                member_id,
            )
            .await?;
        }
        was_connected_inventory = inv.disconnected_at.is_none();
        if was_connected_inventory {
            connector_inventory::store::set_connected(
                &mut *connection,
                workspace,
                Provider::Render,
                false,
                member_id,
            )
            .await?;
        }
    }
    if had_connection {
        store::disconnect(&mut *connection, workspace).await?;
    }
    store::disable_schedule(&mut *connection, workspace).await?;
    health::record_change(
        &mut *connection,
        workspace,
        Provider::Render,
        HealthChange {
            state: HealthState::NotConfigured,
            reason: None,
        },
    )
    .await?;
    if had_connection || was_connected_inventory {
        access::event(connection, workspace, member_id, EVENT_DISCONNECTED, None).await?;
    }
    Ok(had_connection || had_inventory)
}

/// Disconnects Render when triggered from `POST /api/connectors/inventory/render/disconnect`.
pub async fn disconnect_from_inventory(
    connection: &mut PgConnection,
    workspace: &str,
    member_id: &str,
) -> Result<(), sqlx::Error> {
    disconnect_inner(connection, workspace, member_id)
        .await
        .map(|_| ())
}

/// Test helper: claims and runs one due scheduled collection, returning the recorded run ID.
#[cfg(any(test, feature = "test-support"))]
pub async fn run_due_once(pool: &PgPool, config: &Config) -> Result<Option<i64>, &'static str> {
    let Some(claim) = store::claim_due(pool, config.workspace())
        .await
        .map_err(|_| "store_error")?
    else {
        return Ok(None);
    };
    let run_deadline = deadline();
    match run_scheduled_claim(pool, config, &claim, run_deadline).await {
        Ok(id) => Ok(Some(id)),
        Err(RunError::NotConnected) => Err("not_connected"),
        Err(RunError::Disconnected) => Err("disconnected"),
        Err(RunError::Superseded) => Err("superseded"),
        Err(RunError::Store) => Err("store_error"),
    }
}

/// Polls `render_check_schedules` on `POLL_INTERVAL`, running due scheduled collections while the
/// connector is connected and an active `render_connections` row exists. With several workspaces it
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
                let run = run_scheduled_claim(&pool, &config, &claim, run_deadline).await;
                match &run {
                    Ok(_) | Err(RunError::Disconnected | RunError::NotConnected) => {}
                    Err(RunError::Superseded) => {
                        tracing::warn!(
                            workspace = %claim.workspace,
                            "Render scheduled run outlived its lease and was superseded; nothing recorded"
                        );
                    }
                    Err(RunError::Store) => {
                        tracing::error!(
                            workspace = %claim.workspace,
                            "Render scheduled run could not be recorded"
                        );
                    }
                }
                config.workspace().is_none() && !matches!(run, Err(RunError::Store))
            }
            Ok(None) => false,
            Err(_) => {
                tracing::error!("Render schedule could not be read");
                false
            }
        };
    }
}
