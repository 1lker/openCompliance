//! Okta connector: an API service app signs in with a private key JWT and reads, with read-only
//! scopes, who holds an admin role, their factors and the Admin Console policy. The
//! administrator multi-factor rule and the checks on how the whole org signs in ([`posture`]) run on the schedule an operator enables for the workspace and
//! on demand, over the operator-confirmed roster, and every run keeps a receipt that replays
//! offline.

mod apps;
pub mod client;
pub mod collect;
pub mod log_streams;
pub mod posture;
pub mod roster;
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

use open_compliance_connectors::{
    saved_settings,
    vendor_apps::{self, AppsRead},
};
use open_compliance_core::net_guard::has_forbidden_server_ip;

use self::{
    client::{Okta, PrivateKey, TokenFailure},
    rules::{Inputs, Receipt, SourceError},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CheckResult, CoverageReason, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL, release_unrecorded},
        store,
    },
    connector_inventory, hr_roster,
    test_settings::{self, Settings},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_OKTA_WORKSPACE";
const ORG_URL: &str = "OPEN_COMPLIANCE_OKTA_ORG_URL";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_OKTA_CLIENT_ID";
const PRIVATE_KEY_FILE: &str = "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE";
const KEY_ID: &str = "OPEN_COMPLIANCE_OKTA_KEY_ID";
/// Every Okta setting, as Setup check names them.
pub const SETTINGS: [&str; 5] = [WORKSPACE, ORG_URL, CLIENT_ID, PRIVATE_KEY_FILE, KEY_ID];
/// The longest Okta ID the connector accepts: the length `valid_id` in core accepts.
pub(crate) const MAX_ID_LENGTH: usize = 64;
/// The Activity event of a run an operator started.
pub(crate) const COLLECTED: &str = "okta_collected";
/// Sub-budget for the optional `okta.log-streaming-enabled` listing, kept well below the 180s run
/// lease so a stalled log-stream listing cannot expire the lease and supersede `okta.admin-mfa`.
const LOG_STREAMS_BUDGET: Duration = Duration::from_secs(30);

/// The Okta connection settings of this installation. The private key is read from its file
/// when a run starts, so a rotated key needs no restart; it never prints.
pub struct Config {
    workspace: String,
    org: String,
    client_id: String,
    key_file: PathBuf,
    key_id: Option<String>,
    okta: Okta,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("org", &self.org)
            .finish_non_exhaustive()
    }
}

/// The org's base URL, `https://` with a host other than this machine and nothing after it.
fn org_origin(value: &str) -> Option<Url> {
    let url = Url::parse(value.trim()).ok()?;
    (url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && matches!(url.path(), "" | "/")
        && url.query().is_none()
        && url.fragment().is_none()
        && !has_forbidden_server_ip(&url))
    .then_some(url)
}

/// The domains Okta itself serves orgs from. Each org's Admin Console answers on the same name
/// with `-admin` after the subdomain.
const OKTA_DOMAINS: [&str; 5] = [
    "okta.com",
    "okta-emea.com",
    "oktapreview.com",
    "okta-gov.com",
    "okta.mil",
];
/// What the Admin Console adds to an org's subdomain.
const ADMIN_SUFFIX: &str = "-admin";

/// The org address behind an Admin Console address; `None` for any other value.
fn without_admin_console(value: &str) -> Option<String> {
    let mut url = org_origin(value)?;
    let (subdomain, domain) = url.host_str()?.split_once('.')?;
    let org = subdomain
        .strip_suffix(ADMIN_SUFFIX)
        .filter(|org| !org.is_empty() && OKTA_DOMAINS.contains(&domain))?;
    let host = format!("{org}.{domain}");
    url.set_host(Some(&host)).ok()?;
    Some(url.as_str().trim_end_matches('/').to_owned())
}

/// Saves the org's own address when an administrator entered the Admin Console's, which is the one
/// their browser shows while they set the app up.
pub fn use_org_address(changes: &mut [(String, saved_settings::Change)]) {
    for (key, change) in changes {
        if key == ORG_URL
            && let saved_settings::Change::Set(value) = change
            && let Some(org) = without_admin_console(value)
        {
            *value = org;
        }
    }
}

/// Whether a private key among the entered settings signs as Okta needs it: RSA or P-256, in PEM.
/// Settings that carry no key pass, as when only the address changes.
pub fn valid_private_key(changes: &[(String, saved_settings::Change)]) -> bool {
    use saved_settings::Change;

    changes.iter().all(|(key, change)| match change {
        Change::Set(pem) if key == PRIVATE_KEY_FILE => {
            PrivateKey::new(pem.trim().to_owned()).signs()
        }
        _ => true,
    })
}

impl Config {
    /// Check the submitted credential with the configured client and target only.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let token = PrivateKey::new(value.to_owned());
        self.okta
            .token(&token, &self.client_id, self.key_id.as_deref())
            .await
            .is_ok_and(|access| !access.granted.is_empty())
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The org's host, such as `northwind.okta.com`.
    pub fn org(&self) -> &str {
        &self.org
    }

    /// Where the private key is read from; the key itself stays in memory only.
    pub fn key_file(&self) -> String {
        self.key_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no Okta setting is present. A connector that
    /// holds provider credentials refuses to start without shared OIDC sign-in or in public
    /// demo mode.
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
                "the Okta connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Okta connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let origin = read(ORG_URL)
            .as_deref()
            .and_then(org_origin)
            .ok_or_else(|| {
                invalid_setting(ORG_URL, "must be the org's https:// address with no path")
            })?;
        let client_id = read(CLIENT_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| collect::valid_okta_id(id))
            .ok_or_else(|| invalid_setting(CLIENT_ID, "must be the service app's client ID"))?;
        let key_file = read(PRIVATE_KEY_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    PRIVATE_KEY_FILE,
                    "must name the private key file on the server",
                )
            })?;
        let key_id = match read(KEY_ID) {
            None => None,
            Some(id) => Some(
                Some(id.trim().to_owned())
                    .filter(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_graphic()))
                    .ok_or_else(|| {
                        invalid_setting(KEY_ID, "must be the key ID Okta shows for the key")
                    })?,
            ),
        };
        let org = origin.host_str().unwrap_or_default().to_owned();
        let okta = Okta::new(origin).map_err(|_| io::Error::other("no HTTPS client for Okta"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            org,
            client_id,
            key_file,
            key_id,
            okta,
        })))
    }

    /// A connector served from `origin`, such as a synthetic Okta in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, origin: Url, key_file: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            org: origin.host_str().unwrap_or_default().to_owned(),
            client_id: "0oanorthwind0service".to_owned(),
            key_file,
            key_id: Some("northwind-key-1".to_owned()),
            okta: Okta::new(origin).unwrap(),
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OktaRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why no token was issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OktaRunFailure)]
pub enum Failure {
    /// The private key file could not be read or holds no usable key.
    KeyUnreadable,
    /// Okta refused the service app or its key, such as an expired or removed key.
    KeyRefused,
    /// The app is granted none of the scopes.
    NoScope,
    /// Okta's token endpoint could not be reached.
    Unavailable,
}

impl Failure {
    fn as_str(self) -> &'static str {
        match self {
            Self::KeyUnreadable => "key_unreadable",
            Self::KeyRefused => "key_refused",
            Self::NoScope => "no_scope",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What one run read, before it is stored.
pub struct Collected {
    started_at: DateTime<Utc>,
    pub receipt: Receipt,
    pub log_streams_check: CheckResult,
    /// The org's apps for vendor suggestions, never part of a check or of the receipt.
    pub(crate) apps: AppsRead,
    pub posture_checks: Vec<CheckResult>,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Health after a run: a key refused before anything was read is revoked; a run that stopped
/// part-way or lacks a scope is degraded.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    let observed_any = !inputs.accounts.is_empty()
        || inputs
            .administrators
            .as_ref()
            .is_some_and(|found| !found.is_empty());
    if let Some(failure) = failure {
        return match failure {
            Failure::Unavailable => HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::SourceUnavailable),
            },
            _ => HealthChange {
                state: HealthState::Revoked,
                reason: Some(CoverageReason::MissingPermission),
            },
        };
    }
    let error = inputs
        .discovery_error
        .or(inputs.accounts_error)
        .or(inputs.policy_error);
    match error {
        Some(SourceError::Authentication) if !observed_any => HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        },
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(rules::coverage_reason(error)),
        },
        None if !inputs.missing_scopes.is_empty() => HealthChange {
            state: HealthState::Degraded,
            reason: Some(CoverageReason::MissingPermission),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// What the rules beside `okta.admin-mfa` judge with, read before the run.
pub struct RunSettings {
    pub log_streams: Settings,
    pub posture: posture::RuleSettings,
    /// The workspace's people list, for the accounts of people who left.
    pub people: hr_roster::Latest,
}

impl RunSettings {
    /// Every setting at its default or unset, as in a workspace that set nothing.
    pub fn defaults() -> Self {
        Self {
            log_streams: Settings::defaults(log_streams::PARAMETERS.parameters),
            posture: posture::RuleSettings::defaults(),
            people: hr_roster::Latest::None,
        }
    }

    async fn resolve(connection: &mut PgConnection, workspace: &str) -> Result<Self, sqlx::Error> {
        Ok(Self {
            log_streams: test_settings::resolve(connection, workspace, &log_streams::PARAMETERS)
                .await?,
            posture: posture::RuleSettings::resolve(connection, workspace).await?,
            people: hr_roster::latest_for_checks(connection, workspace, Utc::now()).await?,
        })
    }
}

/// Reads the org for one run: the token, then every part the granted scopes allow. The roster,
/// exclusions, and rule settings are read first, with no transaction held across the network calls.
pub async fn collect(
    pool: &PgPool,
    config: &Config,
    deadline: tokio::time::Instant,
) -> Result<Collected, sqlx::Error> {
    let (decisions, settings) = {
        let mut connection = pool.acquire().await?;
        let decisions = roster::read(&mut connection, &config.workspace).await?;
        let settings = RunSettings::resolve(&mut connection, &config.workspace).await?;
        (decisions, settings)
    };
    Ok(observe_with_settings(config, &decisions, &settings, deadline).await)
}

/// Reads the org for one run against `decisions` with default rule settings, with no database.
pub async fn observe(
    config: &Config,
    decisions: &roster::Decisions,
    deadline: tokio::time::Instant,
) -> Collected {
    observe_with_settings(config, decisions, &RunSettings::defaults(), deadline).await
}

/// Reads the org for one run against `decisions` and resolved `settings`, with no database.
pub async fn observe_with_settings(
    config: &Config,
    decisions: &roster::Decisions,
    settings: &RunSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let roster_user_ids = decisions.expected();
    let excluded: Vec<String> = decisions
        .exclusions
        .iter()
        .map(|exclusion| exclusion.user_id.clone())
        .collect();
    let mut inputs = Inputs {
        org: config.org.clone(),
        observed_at: started_at,
        roster_user_ids: roster_user_ids.clone(),
        exclusions: decisions.exclusions.clone(),
        missing_scopes: Vec::new(),
        engine: None,
        administrators: None,
        discovery_error: None,
        accounts: Vec::new(),
        accounts_error: None,
        policy: None,
        policy_error: None,
    };
    let key = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Okta,
        PRIVATE_KEY_FILE,
        &config.key_file,
        |pem| Some(PrivateKey::new(pem.to_owned())),
    )
    .await;
    let token = match key.as_ref() {
        None => Err(TokenFailure::Key),
        Some(key) => {
            config
                .okta
                .token(key, &config.client_id, config.key_id.as_deref())
                .await
        }
    };
    let readings;
    let failure = match token {
        Ok(token) => {
            inputs.missing_scopes = rules::SCOPES
                .iter()
                .filter(|scope| !token.granted.iter().any(|granted| granted == *scope))
                .map(|scope| (*scope).to_owned())
                .collect();
            // Both reads judge by the engine, so it is read once, before either.
            let engine = config.okta.engine(deadline).await;
            let (collection, posture) = tokio::join!(
                config
                    .okta
                    .collect(&token, engine, &roster_user_ids, &excluded, deadline),
                config.okta.posture(&token, engine, deadline),
            );
            readings = posture;
            inputs.administrators = collection.administrators;
            inputs.discovery_error = collection.discovery_error;
            inputs.engine = collection.engine;
            inputs.accounts = collection.accounts;
            inputs.accounts_error = collection.accounts_error;
            inputs.policy = collection.policy;
            inputs.policy_error = collection.policy_error;
            None
        }
        Err(failure) => {
            let (failure, error) = match failure {
                TokenFailure::Key => (Failure::KeyUnreadable, SourceError::Authentication),
                TokenFailure::Refused => (Failure::KeyRefused, SourceError::Authentication),
                TokenFailure::Scope => (Failure::NoScope, SourceError::ScopeDenied),
                TokenFailure::Unavailable => (Failure::Unavailable, SourceError::Unavailable),
                TokenFailure::ResponseTooLarge => {
                    (Failure::Unavailable, SourceError::ResponseTooLarge)
                }
            };
            if failure == Failure::NoScope {
                inputs.missing_scopes = rules::SCOPES.iter().map(|s| (*s).to_owned()).collect();
            }
            readings = posture::Readings::unread(error);
            inputs.discovery_error = Some(error);
            inputs.accounts_error = Some(error);
            inputs.policy_error = Some(error);
            Some(failure)
        }
    };
    // Optional `okta.logStreams.read` check acquires its own scoped token so omitting it degrades
    // only `okta.log-streaming-enabled` and never affects `okta.admin-mfa` or connector health.
    let (streams, streams_error) = match (key.as_ref(), failure) {
        (None, _) | (_, Some(Failure::KeyUnreadable | Failure::KeyRefused)) => {
            (Vec::new(), Some(SourceError::Authentication))
        }
        (_, Some(Failure::Unavailable)) => (
            Vec::new(),
            Some(inputs.discovery_error.unwrap_or(SourceError::Unavailable)),
        ),
        (Some(key), None | Some(Failure::NoScope)) => {
            let log_streams_deadline =
                deadline.min(tokio::time::Instant::now() + LOG_STREAMS_BUDGET);
            match tokio::time::timeout_at(
                log_streams_deadline,
                config.okta.token_for_scope(
                    key,
                    &config.client_id,
                    config.key_id.as_deref(),
                    log_streams::SCOPE,
                ),
            )
            .await
            {
                Ok(Ok(ls_token)) => match config
                    .okta
                    .list_log_streams(&ls_token, log_streams_deadline)
                    .await
                {
                    Ok(streams) => (streams, None),
                    Err(error) => (Vec::new(), Some(error)),
                },
                Ok(Err(TokenFailure::Scope)) => (Vec::new(), Some(SourceError::ScopeDenied)),
                Ok(Err(TokenFailure::Key | TokenFailure::Refused)) => {
                    (Vec::new(), Some(SourceError::Authentication))
                }
                Ok(Err(TokenFailure::ResponseTooLarge)) => {
                    (Vec::new(), Some(SourceError::ResponseTooLarge))
                }
                Ok(Err(TokenFailure::Unavailable)) | Err(_) => {
                    (Vec::new(), Some(SourceError::Unavailable))
                }
            }
        }
    };
    // Optional too, and no check reads it: the vendor register suggests vendors from it.
    let apps = match (key.as_ref(), failure) {
        (Some(key), None | Some(Failure::NoScope)) => apps::read(config, key, deadline).await,
        _ => AppsRead::Failed,
    };
    let observed_at = Utc::now();
    inputs.observed_at = observed_at;
    let log_streams_inputs = log_streams::Inputs {
        org: config.org.clone(),
        observed_at,
        streams,
        error: streams_error,
    };
    let log_streams_check = log_streams::result(
        &config.workspace,
        &log_streams_inputs,
        &settings.log_streams,
        started_at,
    );
    let posture_checks = posture::results(
        &posture::Run {
            workspace: &config.workspace,
            org: &config.org,
            started_at,
            finished_at: observed_at,
        },
        &readings,
        &inputs,
        &settings.people,
        &settings.posture,
    );
    let health = run_health(&inputs, failure);
    Collected {
        apps,
        started_at,
        receipt: Receipt::new(inputs),
        log_streams_check,
        posture_checks,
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

/// A run's hold on the workspace's schedule row: only the newest claim may record.
#[derive(Clone, Debug)]
pub struct Claim {
    pub(crate) workspace: String,
    pub(crate) fence: i64,
}

/// Stores a run in the caller's transaction: its checks through the connector contract, health,
/// the receipt and, for an operator's run, its Activity event. Refused when the connector was
/// disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    if connector_inventory::disconnected_held(connection, &config.workspace, Provider::Okta).await?
    {
        return Err(RunError::Disconnected);
    }
    let receipt = &collected.receipt;
    let result = rules::result(&receipt.inputs, &receipt.assessment, collected.started_at);
    let check_id = store::record(connection, &config.workspace, &result).await?;
    store::record(connection, &config.workspace, &collected.log_streams_check).await?;
    for check in &collected.posture_checks {
        store::record(connection, &config.workspace, check).await?;
    }
    health::record_change(
        connection,
        &config.workspace,
        Provider::Okta,
        collected.health,
    )
    .await?;
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO okta_runs (workspace_id, org, trigger, requested_by_member_id, started_at,
             finished_at, outcome, complete, failure, check_id, receipt,
             administrators_read_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(&config.org)
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(result.outcome().as_str())
    .bind(
        result.collection().coverage.state() == crate::connector_contract::CoverageState::Complete,
    )
    .bind(collected.failure.map(Failure::as_str))
    .bind(&check_id)
    .bind(Json(receipt))
    .bind(receipt.inputs.administrators_read_at())
    .fetch_one(&mut *connection)
    .await?;
    roster::record_accounts(
        &mut *connection,
        &config.workspace,
        &receipt.inputs.accounts,
    )
    .await?;
    vendor_apps::record(
        &mut *connection,
        &config.workspace,
        Provider::Okta,
        &collected.apps,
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

/// Reads the org by the deadline and records the run if it still holds the newest claim. However
/// the run ends, it releases only its own lease.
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
            Provider::Okta,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        drop(connection);
        let collected = collect(pool, config, deadline).await?;
        let mut tx = pool.begin().await?;
        if !lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        let id = store_run(&mut tx, config, trigger, member, collected).await?;
        release(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(id)
    }
    .await;
    if recorded.is_err() {
        release_unrecorded(pool, Provider::Okta, &claim.workspace, claim.fence).await;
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
                "Okta run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Okta run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = okta_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when an operator enabled it, a run is due and no run holds the
/// lease: it moves the next due time one interval on and takes the lease, so another server does
/// not run it too. A workspace whose schedule was never enabled is never due.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE okta_check_schedules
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
    });
    tx.commit().await?;
    Ok(claim)
}

/// Takes the lease for a run the operator asked for, with or without a saved schedule, in the
/// caller's transaction. None while another run holds it. The next scheduled run keeps its time.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(crate::connector_contract::schedule::claim_manual(
        connection,
        crate::connector_contract::Provider::Okta,
        workspace,
    )
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    }))
}

async fn lock_claim(connection: &mut PgConnection, claim: &Claim) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM okta_check_schedules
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
        "UPDATE okta_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Runs the check whenever the operator's schedule is due. A failed run is recorded and the
/// schedule carries on; only an operator turns it off.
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
            Err(_) => tracing::error!("Okta schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;

pub use collect::{directory_people, review_accounts};
