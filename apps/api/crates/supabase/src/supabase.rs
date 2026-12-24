//! Supabase connector: a read-only Scoped Personal Access Token reads one Supabase organization,
//! its members, non-branch projects, database network restrictions, SSL enforcement, backups,
//! Security Advisor findings, Storage buckets and project Auth MFA settings. One run evaluates all
//! 15 checks on the schedule an operator enables or on demand, keeping a receipt that replays
//! offline.

mod assets;
pub mod client;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{Supabase, Token, valid_path_segment},
    rules::{
        ADVISORS_READ, AUTH_CONFIG_READ, BACKUPS_READ, HrRosterSnapshot, Inputs,
        LEAVERS_PARAMETERS, MEMBERS_READ, NETWORK_RESTRICTIONS_READ, ORGANIZATION_ADMIN_READ,
        ORGANIZATION_PROJECTS_READ, ProjectSnapshot, Receipt, SSL_CONFIG_READ,
        STORAGE_BUCKETS_PARAMETERS, STORAGE_READ, SourceError,
    },
};
use crate::{
    access,
    asset_inventory::systems::{Account, keep_accounts, reconcile_systems},
    config::{invalid_setting, setting},
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL, release_unrecorded},
        store,
    },
    connector_inventory, hr_roster,
    test_settings::{self, Settings},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_SUPABASE_WORKSPACE";
const ORG_SLUG: &str = "OPEN_COMPLIANCE_SUPABASE_ORG_SLUG";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE";
/// Every Supabase deployment setting: the connector is configured when any of them is set.
pub const SETTINGS: [&str; 3] = [WORKSPACE, ORG_SLUG, TOKEN_FILE];
/// The Activity event of a run an operator started.
pub(crate) const COLLECTED: &str = "supabase_collected";

/// The Supabase connection settings of this installation. The Scoped PAT is read from its file
/// when a run starts, so rotating the token needs no restart; neither path nor token prints.
pub struct Config {
    workspace: String,
    target: String,
    token_file: PathBuf,
    supabase: Supabase,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Probe only the configured target. This read does not record a run or health event.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = Token::new(value) else {
            return false;
        };
        self.supabase
            .organization(self.target(), &token, deadline())
            .await
            .is_ok_and(|org| org.slug == self.target())
    }

    /// Every Supabase deployment setting, as startup checks name them.
    pub const SETTINGS: [&str; 3] = SETTINGS;

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The configured Supabase organization slug.
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Where the Scoped PAT is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no Supabase setting is present. Refuses to start
    /// without shared OIDC sign-in or in public demo mode.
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
                "the Supabase connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Supabase connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let target = read(ORG_SLUG)
            .map(|slug| slug.trim().to_owned())
            .filter(|slug| valid_path_segment(slug))
            .ok_or_else(|| {
                invalid_setting(
                    ORG_SLUG,
                    "must be a non-empty organization slug of ASCII letters, digits, '-' or '_' (at most 128 characters)",
                )
            })?;
        let token_file = read(TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(TOKEN_FILE, "must name the API token file on the server")
            })?;
        let origin = Url::parse(client::API_ORIGIN).map_err(io::Error::other)?;
        let supabase =
            Supabase::new(origin).map_err(|_| io::Error::other("no HTTPS client for Supabase"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            target,
            token_file,
            supabase,
        })))
    }

    /// A connector served from `origin`, such as a synthetic Supabase API in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, target: &str, origin: Url, token_file: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            target: target.to_owned(),
            token_file,
            supabase: Supabase::new(origin).unwrap(),
        })
    }

    /// A fixture connector with a custom rate-limit backoff unit for fast unit tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_backoff(
        workspace: &str,
        target: &str,
        origin: Url,
        token_file: PathBuf,
        backoff_unit: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            target: target.to_owned(),
            token_file,
            supabase: Supabase::new(origin)
                .unwrap()
                .with_backoff_unit(backoff_unit),
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SupabaseRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run read nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = SupabaseRunFailure)]
pub enum Failure {
    /// The token file could not be read or holds no usable token.
    TokenUnreadable,
    /// Supabase refused the token with HTTP 401 before any endpoint could be read.
    TokenRefused,
}

impl Failure {
    fn as_str(self) -> &'static str {
        match self {
            Self::TokenUnreadable => "token_unreadable",
            Self::TokenRefused => "token_refused",
        }
    }
}

/// Resolved test settings for the parameterized Supabase rules.
#[derive(Clone, Debug)]
pub struct RunSettings {
    pub leavers: Settings,
    pub storage_buckets: Settings,
}

impl RunSettings {
    /// All parameterized settings unset, as in a workspace that has set nothing yet.
    pub fn defaults() -> Self {
        Self {
            leavers: Settings::defaults(LEAVERS_PARAMETERS.parameters),
            storage_buckets: Settings::defaults(STORAGE_BUCKETS_PARAMETERS.parameters),
        }
    }
}

/// What one run read and evaluated, before it is stored.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub receipt: Receipt,
    pub results: Vec<CheckResult>,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

fn operational_error_priority(error: SourceError) -> Option<(u8, CoverageReason)> {
    match error {
        SourceError::PlanGated => None,
        SourceError::Authentication | SourceError::PermissionDenied => {
            Some((0, CoverageReason::MissingPermission))
        }
        SourceError::RateLimited => Some((1, CoverageReason::RateLimit)),
        SourceError::PaginationGap => Some((2, CoverageReason::PaginationGap)),
        SourceError::Unavailable | SourceError::InvalidResponse | SourceError::ResponseTooLarge => {
            Some((3, CoverageReason::SourceUnavailable))
        }
    }
}

/// Connection health after a run: a refused or unreadable token is revoked; any operational error
/// (missing permission, rate limit, pagination gap, 5xx) degrades health; plan-gated responses on
/// Free/unprovisioned projects do not degrade connection health.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure.is_some() {
        return HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    let mut best: Option<(u8, CoverageReason)> = None;
    let mut consider = |error: Option<SourceError>| {
        if let Some(candidate) = error.and_then(operational_error_priority)
            && best.is_none_or(|current| candidate.0 < current.0)
        {
            best = Some(candidate);
        }
    };
    consider(inputs.organization_error);
    consider(inputs.members_error);
    consider(inputs.projects_error);
    for snapshot in inputs.project_snapshots.values() {
        consider(snapshot.network_restrictions_error);
        consider(snapshot.ssl_enforcement_error);
        consider(snapshot.backups_error);
        consider(snapshot.security_advisors_error);
        consider(snapshot.storage_buckets_error);
        consider(snapshot.auth_config_error);
    }
    match best {
        Some((_, reason)) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(reason),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// Reads the Supabase organization and its active non-branch projects with no database access,
/// evaluating all 15 checks with `roster` and `settings`.
pub async fn observe(
    config: &Config,
    roster: Option<hr_roster::Recorded>,
    settings: &RunSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let latest = match roster {
        Some(recorded) => hr_roster::Latest::One(recorded),
        None => hr_roster::Latest::None,
    };
    observe_latest(config, latest, settings, deadline).await
}

/// Same as [`observe`], accepting the full [`hr_roster::Latest`] state so multi-HR conflicts fail
/// closed.
pub async fn observe_latest(
    config: &Config,
    roster: hr_roster::Latest,
    settings: &RunSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let (roster, hr_roster_conflicts) = roster.into_parts();
    let mut inputs = Inputs {
        target: config.target.clone(),
        started_at,
        observed_at: started_at,
        missing_permissions: Vec::new(),
        organization: None,
        organization_error: None,
        members: Vec::new(),
        members_error: None,
        projects: Vec::new(),
        projects_error: None,
        project_snapshots: BTreeMap::new(),
        hr_roster: roster.map(|recorded| HrRosterSnapshot {
            provider: recorded.provider,
            roster: recorded.roster,
        }),
        hr_roster_conflicts,
        leaver_settings: settings.leavers.all().to_vec(),
        storage_settings: settings.storage_buckets.all().to_vec(),
    };
    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Supabase,
        TOKEN_FILE,
        &config.token_file,
        Token::new,
    )
    .await;
    let mut missing: BTreeSet<&'static str> = BTreeSet::new();
    let failure = match token {
        None => {
            inputs.organization_error = Some(SourceError::Authentication);
            inputs.members_error = Some(SourceError::Authentication);
            inputs.projects_error = Some(SourceError::Authentication);
            Some(Failure::TokenUnreadable)
        }
        Some(token) => {
            let org = config
                .supabase
                .organization(&config.target, &token, deadline)
                .await;
            if org == Err(SourceError::Authentication) {
                inputs.organization_error = Some(SourceError::Authentication);
                inputs.members_error = Some(SourceError::Authentication);
                inputs.projects_error = Some(SourceError::Authentication);
                Some(Failure::TokenRefused)
            } else {
                match org {
                    Ok(organization) => inputs.organization = Some(organization),
                    Err(error) => {
                        if error == SourceError::PermissionDenied {
                            missing.insert(ORGANIZATION_ADMIN_READ);
                        }
                        inputs.organization_error = Some(error);
                    }
                }
                let members = config
                    .supabase
                    .members(&config.target, &token, deadline)
                    .await;
                if members.error == Some(SourceError::PermissionDenied) {
                    missing.insert(MEMBERS_READ);
                }
                inputs.members = members.items;
                inputs.members_error = members.error;

                let projects = config
                    .supabase
                    .projects(&config.target, &token, deadline)
                    .await;
                if projects.error == Some(SourceError::PermissionDenied) {
                    missing.insert(ORGANIZATION_PROJECTS_READ);
                }
                inputs.projects = projects.items;
                inputs.projects_error = projects.error;

                let errors = [
                    inputs.organization_error,
                    inputs.members_error,
                    inputs.projects_error,
                ];
                let refused = errors.iter().all(Option::is_some)
                    && errors.contains(&Some(SourceError::Authentication))
                    && inputs.organization.is_none()
                    && inputs.members.is_empty()
                    && inputs.projects.is_empty();
                if refused {
                    Some(Failure::TokenRefused)
                } else {
                    let active_refs: BTreeSet<String> = inputs
                        .projects
                        .iter()
                        .filter(|project| {
                            project.is_branch != Some(true)
                                && project
                                    .status
                                    .as_deref()
                                    .map(str::trim)
                                    .is_some_and(|s| s.eq_ignore_ascii_case("ACTIVE_HEALTHY"))
                        })
                        .map(|project| project.ref_id.clone())
                        .collect();
                    for project_ref in active_refs {
                        let mut snapshot = ProjectSnapshot::default();
                        match config
                            .supabase
                            .network_restrictions(&project_ref, &token, deadline)
                            .await
                        {
                            Ok(nr) => snapshot.network_restrictions = Some(nr),
                            Err(err) => {
                                if err == SourceError::PermissionDenied {
                                    missing.insert(NETWORK_RESTRICTIONS_READ);
                                }
                                snapshot.network_restrictions_error = Some(err);
                            }
                        }
                        match config
                            .supabase
                            .ssl_enforcement(&project_ref, &token, deadline)
                            .await
                        {
                            Ok(ssl) => snapshot.ssl_enforcement = Some(ssl),
                            Err(err) => {
                                if err == SourceError::PermissionDenied {
                                    missing.insert(SSL_CONFIG_READ);
                                }
                                snapshot.ssl_enforcement_error = Some(err);
                            }
                        }
                        match config
                            .supabase
                            .backups(&project_ref, &token, deadline)
                            .await
                        {
                            Ok(backups) => snapshot.backups = Some(backups),
                            Err(err) => {
                                if err == SourceError::PermissionDenied {
                                    missing.insert(BACKUPS_READ);
                                }
                                snapshot.backups_error = Some(err);
                            }
                        }
                        match config
                            .supabase
                            .security_advisors(&project_ref, &token, deadline)
                            .await
                        {
                            Ok(report) => snapshot.security_advisors = Some(report),
                            Err(err) => {
                                if err == SourceError::PermissionDenied {
                                    missing.insert(ADVISORS_READ);
                                }
                                snapshot.security_advisors_error = Some(err);
                            }
                        }
                        match config
                            .supabase
                            .storage_buckets(&project_ref, &token, deadline)
                            .await
                        {
                            Ok(buckets) => snapshot.storage_buckets = Some(buckets),
                            Err(err) => {
                                if err == SourceError::PermissionDenied {
                                    missing.insert(STORAGE_READ);
                                }
                                snapshot.storage_buckets_error = Some(err);
                            }
                        }
                        match config
                            .supabase
                            .auth_config(&project_ref, &token, deadline)
                            .await
                        {
                            Ok(auth) => snapshot.auth_config = Some(auth),
                            Err(err) => {
                                if err == SourceError::PermissionDenied {
                                    missing.insert(AUTH_CONFIG_READ);
                                }
                                snapshot.auth_config_error = Some(err);
                            }
                        }
                        inputs.project_snapshots.insert(project_ref, snapshot);
                    }
                    None
                }
            }
        }
    };
    inputs.missing_permissions = missing.into_iter().map(str::to_owned).collect();
    inputs.observed_at = Utc::now().max(started_at);
    let health = run_health(&inputs, failure);
    let (receipt, results) = Receipt::build(&config.workspace, inputs);
    Collected {
        started_at,
        receipt,
        results,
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

/// Stores a run in the caller's transaction: all 15 checks through the connector contract,
/// health, the run row with its check summaries and receipt, and (for manual runs) its Activity
/// event. Refused when the connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    if connector_inventory::disconnected_held(connection, &config.workspace, Provider::Supabase)
        .await?
    {
        return Err(RunError::Disconnected);
    }
    let mut complete = collected.failure.is_none();
    let mut first_check_id = None;
    for result in &collected.results {
        let check_id = store::record(connection, &config.workspace, result).await?;
        if first_check_id.is_none() {
            first_check_id = Some(check_id);
        }
        let coverage = &result.collection().coverage;
        let check_complete = coverage.state() == CoverageState::Complete
            || (!coverage.reasons().is_empty()
                && coverage.reasons().iter().all(|reason| {
                    matches!(
                        reason,
                        CoverageReason::OutOfLicence | CoverageReason::SettingNotSet
                    )
                }));
        complete &= check_complete;
    }
    health::record_change(
        connection,
        &config.workspace,
        Provider::Supabase,
        collected.health,
    )
    .await?;
    let inputs = &collected.receipt.inputs;
    reconcile_systems(
        connection,
        &config.workspace,
        Provider::Supabase,
        Account {
            id: &config.target,
            name: inputs
                .organization
                .as_ref()
                .and_then(|organization| organization.name.as_deref())
                .map_or("", str::trim),
        },
        collected.started_at,
        &assets::listings(inputs),
    )
    .await?;
    keep_accounts(
        connection,
        &config.workspace,
        Provider::Supabase,
        std::slice::from_ref(&config.target),
    )
    .await?;
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO supabase_runs (workspace_id, target, trigger, requested_by_member_id,
             started_at, finished_at, complete, failure, checks, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(&config.target)
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(collected.receipt.inputs.observed_at)
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(Json(&collected.receipt.checks))
    .bind(Json(&collected.receipt))
    .fetch_one(&mut *connection)
    .await?;
    if let Some(member) = member {
        access::event(
            connection,
            &config.workspace,
            member,
            COLLECTED,
            first_check_id.as_deref(),
        )
        .await?;
    }
    Ok(id)
}

/// Reads the Supabase organization by the deadline and records the run if it still holds the
/// newest claim. However the run ends, it releases only its own lease.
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
            Provider::Supabase,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let roster =
            hr_roster::latest_for_checks(&mut connection, &config.workspace, Utc::now()).await?;
        let settings = RunSettings {
            leavers: test_settings::resolve(
                &mut connection,
                &config.workspace,
                &LEAVERS_PARAMETERS,
            )
            .await?,
            storage_buckets: test_settings::resolve(
                &mut connection,
                &config.workspace,
                &STORAGE_BUCKETS_PARAMETERS,
            )
            .await?,
        };
        drop(connection);
        let collected = observe_latest(config, roster, &settings, deadline).await;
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
        release_unrecorded(pool, Provider::Supabase, &claim.workspace, claim.fence).await;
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
                "Supabase run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Supabase run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = supabase_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when an operator enabled it, a run is due, the connector is
/// connected and no run holds the lease. A workspace whose schedule was never enabled is never
/// due.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE supabase_check_schedules
         SET {TAKE}, next_due_at = statement_timestamp() + make_interval(hours => interval_hours)
         WHERE workspace_id = $2 AND enabled AND next_due_at <= statement_timestamp()
           AND (lease_until IS NULL OR lease_until <= statement_timestamp())
           AND NOT EXISTS (
               SELECT 1 FROM connector_inventory
               WHERE workspace_id = $2 AND provider = $3 AND disconnected_at IS NOT NULL
           )
         RETURNING claim_fence"
    )))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .bind(Provider::Supabase.as_str())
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
        crate::connector_contract::Provider::Supabase,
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
        "SELECT true FROM supabase_check_schedules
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
        "UPDATE supabase_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Runs the checks whenever the operator's schedule is due. A failed run is recorded and the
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
            Err(_) => tracing::error!("Supabase schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
