//! Render connector: strictly non-secret read-only scoped API key integration, sealed token
//! storage, scheduled and manual collection runs, and 29 offline-replayable compliance rules.

pub mod client;
pub mod routes;
pub mod rules;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
#[cfg(test)]
mod tests;

use std::{fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use ring::aead::LessSafeKey;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use tokio::time::Instant;
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{ApiKey, Render},
    rules::{
        CustomDomainsRead, DiskSnapshotsRead, HeadersRead, Inputs, OwnerLogStream, Parameters,
        Plan, PostgresCredentialsRead, PostgresRecoveryRead, RENDER_AUDIT_LOG_MAX_RETENTION_DAYS,
        Receipt, RuleOutcome, SourceError, TARGET_DEFAULT, coverage_reason,
    },
    store::{NewRun, Stored, TestResult},
};
use crate::{
    access,
    config::{Lookup, setting},
    connector_contract::{
        CoverageReason, CoverageState, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store as check_store,
    },
    connector_inventory::{self, CollectionState},
    hr_roster,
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

/// Activity event names recorded in `access_events` (matching `0157_platform_connectors_b.sql`).
pub(crate) const EVENT_CONNECTED: &str = "render_connected";
pub(crate) const EVENT_DISCONNECTED: &str = "render_disconnected";
pub(crate) const EVENT_COLLECTED: &str = "render_collected";
pub(crate) const EVENT_SCHEDULE_CONFIGURED: &str = "render_schedule_configured";

/// AES-256-GCM key derived via HKDF-SHA256 (`Purpose::RenderToken`) that seals Render API keys
/// at rest in `render_connections`. Its key bytes never leave this type.
pub struct TokenSeal(LessSafeKey);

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
    pub fn new(secret: &EncryptionSecret) -> Self {
        Self(secret.key(Purpose::RenderToken))
    }

    pub fn seal_workspace_token(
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

    pub fn open_workspace_token(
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

    pub fn seal_org_audit_token(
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

    pub fn open_org_audit_token(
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

/// Render connector deployment configuration for one private workspace.
pub struct Config {
    workspace: String,
    token_file: Option<PathBuf>,
    org_id: Option<String>,
    org_audit_token_file: Option<PathBuf>,
    seal: TokenSeal,
    render: Render,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("has_token_file", &self.token_file.is_some())
            .field("has_org_audit_config", &self.org_id.is_some())
            .finish_non_exhaustive()
    }
}

pub(crate) fn valid_org_id(value: &str) -> bool {
    let trimmed = value.trim();
    (1..=128).contains(&trimmed.len())
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'/')
}

impl Config {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Safe human-readable secret reference label (never exposes token bytes).
    pub fn secret_reference_label(&self) -> String {
        match &self.token_file {
            Some(path) => path.display().to_string(),
            None => "Sealed workspace API key (OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE)".to_owned(),
        }
    }

    pub fn has_token_file(&self) -> bool {
        self.token_file.is_some()
    }

    pub(crate) fn render(&self) -> &Render {
        &self.render
    }

    pub(crate) fn seal(&self) -> &TokenSeal {
        &self.seal
    }

    pub(crate) fn default_org_id(&self) -> Option<&str> {
        self.org_id.as_deref()
    }

    pub(crate) async fn read_bootstrap_token(&self) -> Option<ApiKey> {
        let path = self.token_file.as_ref()?;
        let raw = tokio::fs::read_to_string(path).await.ok()?;
        ApiKey::parse(&raw)
    }

    pub(crate) async fn read_bootstrap_org_audit_token(&self) -> Option<ApiKey> {
        let path = self.org_audit_token_file.as_ref()?;
        let raw = tokio::fs::read_to_string(path).await.ok()?;
        ApiKey::parse(&raw)
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when no Render setting is present.
    /// Refuses public demo mode, missing shared OIDC sign-in, or missing encryption secret.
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
            return Err(invalid("the public demo cannot hold Render credentials"));
        }
        if !shared_oidc {
            return Err(invalid("shared OIDC sign-in is required"));
        }
        let workspace = lookup(WORKSPACE_ENV)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid("OPEN_COMPLIANCE_RENDER_WORKSPACE must name a private workspace")
            })?;
        let token_file = match lookup(TOKEN_FILE_ENV) {
            None => None,
            Some(path) => {
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    return Err(invalid("OPEN_COMPLIANCE_RENDER_TOKEN_FILE cannot be empty"));
                }
                Some(PathBuf::from(trimmed))
            }
        };
        let org_id = match lookup(ORG_ID_ENV) {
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
        let org_audit_token_file = match lookup(ORG_AUDIT_TOKEN_FILE_ENV) {
            None => None,
            Some(path) => {
                let trimmed = path.trim();
                if trimmed.is_empty() {
                    return Err(invalid(
                        "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE cannot be empty",
                    ));
                }
                Some(PathBuf::from(trimmed))
            }
        };
        if org_id.is_some() != org_audit_token_file.is_some() {
            return Err(invalid(
                "OPEN_COMPLIANCE_RENDER_ORG_ID and OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE must be set together",
            ));
        }
        let Some(encryption_secret) = secret()? else {
            return Err(invalid(
                "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE is required to seal Render API keys",
            ));
        };
        let render = Render::production().map_err(|_| invalid("no HTTPS client for Render"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            token_file,
            org_id,
            org_audit_token_file,
            seal: TokenSeal::new(&encryption_secret),
            render,
        })))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, origin: Url, token_file: Option<PathBuf>) -> Arc<Self> {
        Self::fixture_with_org(workspace, origin, token_file, None, None)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_org(
        workspace: &str,
        origin: Url,
        token_file: Option<PathBuf>,
        org_id: Option<String>,
        org_audit_token_file: Option<PathBuf>,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            token_file,
            org_id,
            org_audit_token_file,
            seal: TokenSeal::new(&EncryptionSecret::from_bytes(&[11; 32])),
            render: Render::new(origin).expect("valid Render test origin"),
        })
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
pub struct Claim {
    pub(crate) workspace: String,
    pub(crate) fence: i64,
}

/// Deadline for one run: bounded by the schedule lease.
pub fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Output of one collection pass prior to database persistence.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub target_id: String,
    pub target_name: Option<String>,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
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
    match inputs.primary_error() {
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

/// Collects non-secret Render evidence using in-memory API key(s), with no database connection open.
#[allow(clippy::too_many_arguments)]
pub async fn observe_with_tokens(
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
    let started_at = Utc::now();
    let params = parameters.normalized();
    let mut inputs = Inputs::empty(started_at, plan, params.clone());
    if let Some(recorded) = hr_roster {
        inputs.hr_roster_provider = Some(recorded.provider);
        inputs.hr_roster = Some(recorded.roster);
    }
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

    let selected_owner = expected_owner_id.and_then(|wanted| {
        owners_listing
            .items
            .iter()
            .find(|owner| owner.id == wanted)
            .cloned()
    });
    let selected_owner = selected_owner.or_else(|| owners_listing.items.into_iter().next());

    let selected_owner = match selected_owner {
        Some(owner) => {
            inputs.owner_error = owners_listing.error;
            Some(owner)
        }
        None => {
            if let Some(owner_id) = expected_owner_id {
                match render.owner(token, owner_id, deadline).await {
                    Ok(owner) => Some(owner),
                    Err(error) => {
                        inputs.owner_error = Some(error);
                        None
                    }
                }
            } else {
                inputs.owner_error = Some(owners_listing.error.unwrap_or(SourceError::Unavailable));
                None
            }
        }
    };

    let target_name = selected_owner.as_ref().map(|owner| owner.name.clone());
    let effective_owner_id = selected_owner
        .as_ref()
        .map(|owner| owner.id.clone())
        .or_else(|| expected_owner_id.map(str::to_owned));
    let is_personal = selected_owner
        .as_ref()
        .is_some_and(|owner| owner.owner_type.eq_ignore_ascii_case("user"));
    inputs.owner = selected_owner;

    if let Some(owner_id) = effective_owner_id.as_deref() {
        if !is_personal {
            let members = render.members(token, owner_id, deadline).await;
            inputs.members = members.items;
            inputs.members_error = members.error;
        }

        if plan != Plan::Hobby
            && !is_personal
            && let Some(days) = params.audit_log_lookback_days
            && (1..=RENDER_AUDIT_LOG_MAX_RETENTION_DAYS).contains(&days)
        {
            let end_time = Utc::now();
            let start_time = end_time - ChronoDuration::days(i64::from(days));
            match (
                render
                    .workspace_audit_logs(token, owner_id, start_time, end_time, deadline)
                    .await,
                org_audit_token,
            ) {
                (Ok(window), _) => inputs.workspace_audit_logs = Some(window),
                (Err(SourceError::PermissionDenied), Some(org_tok)) => {
                    match render
                        .workspace_audit_logs(org_tok, owner_id, start_time, end_time, deadline)
                        .await
                    {
                        Ok(window) => inputs.workspace_audit_logs = Some(window),
                        Err(error) => inputs.workspace_audit_logs_error = Some(error),
                    }
                }
                (Err(error), _) => inputs.workspace_audit_logs_error = Some(error),
            }
        }

        inputs.owner_log_stream = render.owner_log_stream(token, owner_id, deadline).await;
        let resource_streams = render.resource_log_streams(token, owner_id, deadline).await;
        inputs.resource_log_streams = resource_streams.items;
        inputs.resource_log_streams_error = resource_streams.error;
    }

    if !matches!(plan, Plan::Hobby | Plan::Pro)
        && !is_personal
        && let (Some(oid), Some(org_tok), Some(days)) =
            (org_id, org_audit_token, params.org_audit_log_lookback_days)
        && (1..=RENDER_AUDIT_LOG_MAX_RETENTION_DAYS).contains(&days)
    {
        let end_time = Utc::now();
        let start_time = end_time - ChronoDuration::days(i64::from(days));
        match render
            .org_audit_logs(org_tok, oid, start_time, end_time, deadline)
            .await
        {
            Ok(window) => inputs.org_audit_logs = Some(window),
            Err(error) => inputs.org_audit_logs_error = Some(error),
        }
    }

    let projects = render.projects(token, deadline).await;
    inputs.projects = projects.items;
    inputs.projects_error = projects.error;

    let environments = render.environments(token, deadline).await;
    inputs.environments = environments.items;
    inputs.environments_error = environments.error;

    let include_previews = params.include_previews.unwrap_or(false);
    let services = render.services(token, include_previews, deadline).await;
    inputs.services = services.items;
    inputs.services_error = services.error;

    let active_web_or_static: Vec<(String, bool)> = inputs
        .services
        .iter()
        .filter(|svc| {
            svc.is_active()
                && (svc.service_type.eq_ignore_ascii_case("web_service")
                    || svc.service_type.eq_ignore_ascii_case("static_site"))
        })
        .map(|svc| {
            (
                svc.id.clone(),
                svc.service_type.eq_ignore_ascii_case("static_site"),
            )
        })
        .collect();
    for (service_id, is_static) in active_web_or_static {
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

    let postgres = render.postgres(token, deadline).await;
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

    let key_value = render.key_value(token, deadline).await;
    inputs.key_value = key_value.items;
    inputs.key_value_error = key_value.error;

    let disks = render.disks(token, deadline).await;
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

    let env_groups = render.env_groups(token, deadline).await;
    inputs.env_groups = env_groups.items;
    inputs.env_groups_error = env_groups.error;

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
        target_id: effective_owner_id.unwrap_or_else(|| TARGET_DEFAULT.to_owned()),
        target_name,
        receipt: Receipt::new(inputs),
        failure,
        health,
    }
}

/// Unseals stored tokens for `stored` and runs one network collection pass (no DB transaction).
pub async fn observe_stored(
    config: &Config,
    stored: &Stored,
    hr_roster: Option<hr_roster::Recorded>,
    deadline: Instant,
) -> Collected {
    let token = config.seal.open_workspace_token(
        &config.workspace,
        &stored.target_id,
        &stored.sealed_token,
    );
    let org_audit_token = match (&stored.org_id, &stored.sealed_org_audit_token) {
        (Some(org_id), Some(sealed)) => {
            config
                .seal
                .open_org_audit_token(&config.workspace, org_id, sealed)
        }
        _ => None,
    };
    observe_with_tokens(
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
    let mut all_complete = collected.failure.is_none();
    for result in &results {
        let check_id = check_store::record(connection, workspace, result).await?;
        let cov = &result.collection().coverage;
        if cov.state() != CoverageState::Complete
            && !cov.reasons().iter().all(|r| {
                matches!(
                    r,
                    CoverageReason::OutOfLicence | CoverageReason::UnconfirmedRoster
                )
            })
        {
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

async fn run_scheduled_claim(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: Instant,
) -> Result<i64, RunError> {
    let outcome = async {
        let (stored, roster) = {
            let mut conn = pool.acquire().await?;
            if connector_inventory::collection_state(
                &mut conn,
                &config.workspace,
                Provider::Render,
                true,
            )
            .await?
                == CollectionState::Disconnected
            {
                return Err(RunError::Disconnected);
            }
            let Some(stored) = store::connection(&mut conn, &config.workspace, false).await? else {
                return Err(RunError::NotConnected);
            };
            let roster = hr_roster::latest(&mut conn, &config.workspace).await?;
            (stored, roster)
        };
        let collected = observe_stored(config, &stored, roster, deadline).await;
        let mut tx = pool.begin().await?;
        if connector_inventory::disconnected_held(&mut tx, &config.workspace, Provider::Render)
            .await?
        {
            return Err(RunError::Disconnected);
        }
        if !store::lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        if !store::still_connected(&mut tx, &config.workspace, stored.claim_fence).await? {
            return Err(RunError::NotConnected);
        }
        let id = persist_run(
            &mut tx,
            &config.workspace,
            Trigger::Scheduled,
            None,
            &collected,
        )
        .await?;
        store::release(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(id)
    }
    .await;
    if outcome.is_err() {
        let released = match pool.acquire().await {
            Ok(mut conn) => store::release(&mut conn, claim).await,
            Err(error) => Err(error),
        };
        if released.is_err() {
            tracing::error!("Render scheduled run lease could not be released");
        }
    }
    outcome
}

/// Polls `render_check_schedules` on `POLL_INTERVAL`, running due scheduled collections while the
/// connector is connected and an active `render_connections` row exists.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let run_deadline = deadline();
        match store::claim_due(&pool, &config.workspace).await {
            Ok(Some(claim)) => {
                match run_scheduled_claim(&pool, &config, &claim, run_deadline).await {
                    Ok(_) | Err(RunError::Disconnected | RunError::NotConnected) => {}
                    Err(RunError::Superseded) => {
                        tracing::warn!(
                            "Render scheduled run outlived its lease and was superseded; nothing recorded"
                        );
                    }
                    Err(RunError::Store) => {
                        tracing::error!("Render scheduled run could not be recorded");
                    }
                }
            }
            Ok(None) => {}
            Err(_) => tracing::error!("Render schedule could not be read"),
        }
    }
}
