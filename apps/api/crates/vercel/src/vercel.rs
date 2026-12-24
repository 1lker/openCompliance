//! Vercel connector: a Team-scoped Access Token of a read-only Viewer service account reads
//! team settings, team members, Audit Log Drains, projects, active WAF configurations, custom
//! domains, TLS certificates and environment variable metadata (metadata-only decoding, never
//! storing secret values). Every run records all ten Vercel security checks through the shared
//! connector contract and keeps a receipt that replays offline.

mod assets;
pub mod client;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{collections::BTreeSet, fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{Token, Vercel},
    rules::{
        CheckSummary, Inputs, Outcome, ProjectDomainsRead, ProjectEnvRead, ProjectFirewallRead,
        Receipt, RosterSnapshot, RuleSettings, SourceError,
    },
};
use crate::{
    access,
    asset_inventory::systems::{Account, keep_accounts, reconcile_systems},
    config::{invalid_setting, setting},
    connector_contract::{
        CoverageReason, CoverageState, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL, release_unrecorded},
        store,
    },
    connector_inventory, hr_roster,
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_VERCEL_WORKSPACE";
const TEAM_ID: &str = "OPEN_COMPLIANCE_VERCEL_TEAM_ID";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_VERCEL_TOKEN_FILE";
/// Every Vercel deployment setting: the connector is configured when any of them is set.
pub const SETTINGS: [&str; 3] = [WORKSPACE, TEAM_ID, TOKEN_FILE];
/// The Activity event of a run an operator started.
pub(crate) const COLLECTED: &str = "vercel_collected";

/// Whether `value` is a valid Vercel team identifier: non-empty ASCII alphanumeric, `-` or `_`,
/// up to 128 characters.
pub(crate) fn valid_team_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// The Vercel connection settings of this installation. The Access Token is read from its file
/// when each run starts, so rotating the token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    team_id: String,
    token_file: PathBuf,
    vercel: Vercel,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("team_id", &self.team_id)
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Probe only the configured target. This read does not record a run or health event.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = Token::new(value) else {
            return false;
        };
        self.vercel
            .team(self.target(), &token, deadline())
            .await
            .is_ok_and(|team| team.id == self.target())
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The Vercel team ID this connection reads.
    pub fn target(&self) -> &str {
        &self.team_id
    }

    /// Where the Access Token is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no Vercel setting is present. Refuses to start
    /// in public demo mode or without shared OIDC sign-in.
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
                "the Vercel connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Vercel connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let team_id = read(TEAM_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| valid_team_id(id))
            .ok_or_else(|| {
                invalid_setting(
                    TEAM_ID,
                    "must be a Vercel team ID (ASCII letters, digits, '-' or '_', up to 128 chars)",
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
        let vercel =
            Vercel::new(origin).map_err(|_| io::Error::other("no HTTPS client for Vercel"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            team_id,
            token_file,
            vercel,
        })))
    }

    /// A connector served from `origin`, such as a synthetic Vercel API in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, target: &str, origin: Url, token_file: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            team_id: target.to_owned(),
            token_file,
            vercel: Vercel::new(origin).unwrap(),
        })
    }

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
            team_id: target.to_owned(),
            token_file,
            vercel: Vercel::new(origin).unwrap().with_backoff_unit(backoff_unit),
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = VercelRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run read nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = VercelRunFailure)]
pub enum Failure {
    /// The token file could not be read or holds no usable token.
    TokenUnreadable,
    /// Vercel refused the token (HTTP 401 or HTTP 403 `invalidToken` / `missingToken`) before any
    /// resource could be read.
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

/// What one run read, before it is stored.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub settings: RuleSettings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Health after a run: a token refused before anything was read or on any endpoint mid-run is
/// revoked; a non-plan-gated read error or HTTP-200 permission omission
/// (`team.limited == Some(true)` or `hiddenProductionEnvCount > 0`) degrades
/// health while plan-gated Enterprise features on Hobby/Pro do not.
/// References:
/// - https://openapi.vercel.sh/ (`GET /v2/teams/{teamId}` `limited: true`, `GET /v10/projects/{idOrName}/env` `hiddenProductionEnvCount`)
/// - https://vercel.com/api/v5/user/all-permissions (`samlConfig` omitted for Viewer roles)
/// - https://vercel.com/docs/accounts/access-tokens (HTTP 403 `invalidToken` / `missingToken`)
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure.is_some() {
        return HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    // SAML is optional even on a full team response. Its absence alone
    // says nothing about the token's permissions.
    let team_permission_omission = inputs
        .team
        .as_ref()
        .filter(|team| team.limited == Some(true))
        .map(|_| SourceError::PermissionDenied);
    let errors = [
        inputs.team_error,
        team_permission_omission,
        inputs.members_error,
        inputs.drains_error,
        inputs.projects_error,
        inputs.certs_error,
        inputs.shared_envs_error,
    ]
    .into_iter()
    .flatten()
    .chain(inputs.firewalls.iter().filter_map(|entry| entry.error))
    .chain(
        inputs
            .project_domains
            .iter()
            .filter_map(|entry| entry.error),
    )
    .chain(inputs.project_envs.iter().filter_map(|entry| {
        entry.error.or_else(|| {
            (entry.hidden_production_env_count > 0).then_some(SourceError::PermissionDenied)
        })
    }));

    let mut first_error = None;
    for error in errors {
        if error == SourceError::Authentication {
            return HealthChange {
                state: HealthState::Revoked,
                reason: Some(CoverageReason::MissingPermission),
            };
        }
        if error != SourceError::PlanGated && first_error.is_none() {
            first_error = Some(error);
        }
    }

    match first_error {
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

/// Reads the Vercel team for one run with no database: the token, then every read-only endpoint,
/// judged with `settings` and the latest `roster` snapshot.
pub async fn observe(
    config: &Config,
    settings: &RuleSettings,
    roster: Option<&hr_roster::Recorded>,
    deadline: tokio::time::Instant,
) -> Collected {
    observe_latest(
        config,
        settings,
        hr_roster::LatestRef::from(roster),
        deadline,
    )
    .await
}

/// Same as [`observe`], accepting [`hr_roster::LatestRef`] so multi-HR conflicts fail closed.
pub async fn observe_latest<'a>(
    config: &Config,
    settings: &RuleSettings,
    roster: impl Into<hr_roster::LatestRef<'a>>,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let roster = roster.into();
    let mut inputs = Inputs {
        team_id: config.team_id.clone(),
        observed_at: started_at,
        settings: settings.recorded(),
        hr_roster: roster.single().map(RosterSnapshot::from),
        hr_roster_conflicts: roster.conflicting_providers().to_vec(),
        team: None,
        team_error: None,
        members: Vec::new(),
        email_invites: Vec::new(),
        members_error: None,
        drains: Vec::new(),
        drains_error: None,
        projects: Vec::new(),
        projects_error: None,
        firewalls: Vec::new(),
        project_domains: Vec::new(),
        certs: Vec::new(),
        certs_error: None,
        project_envs: Vec::new(),
        shared_envs: Vec::new(),
        shared_envs_error: None,
    };
    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Vercel,
        TOKEN_FILE,
        &config.token_file,
        Token::new,
    )
    .await;
    let failure = match token {
        None => {
            inputs.team_error = Some(SourceError::Authentication);
            inputs.members_error = Some(SourceError::Authentication);
            inputs.drains_error = Some(SourceError::Authentication);
            inputs.projects_error = Some(SourceError::Authentication);
            inputs.certs_error = Some(SourceError::Authentication);
            inputs.shared_envs_error = Some(SourceError::Authentication);
            Some(Failure::TokenUnreadable)
        }
        Some(token) => match config.vercel.team(&config.team_id, &token, deadline).await {
            Err(SourceError::Authentication) => {
                inputs.team_error = Some(SourceError::Authentication);
                inputs.members_error = Some(SourceError::Authentication);
                inputs.drains_error = Some(SourceError::Authentication);
                inputs.projects_error = Some(SourceError::Authentication);
                inputs.certs_error = Some(SourceError::Authentication);
                inputs.shared_envs_error = Some(SourceError::Authentication);
                Some(Failure::TokenRefused)
            }
            team_result => {
                match team_result {
                    Ok(team) => inputs.team = Some(team),
                    Err(error) => inputs.team_error = Some(error),
                }
                let plan = inputs
                    .team
                    .as_ref()
                    .and_then(|team| team.plan.as_deref())
                    .map(|plan| plan.trim().to_ascii_lowercase());

                if plan.as_deref() != Some("hobby") {
                    let members = config
                        .vercel
                        .members(&config.team_id, &token, deadline)
                        .await;
                    inputs.members = members.members;
                    inputs.email_invites = members.email_invites;
                    inputs.members_error = members.error;
                }
                if plan.as_deref() == Some("enterprise") {
                    match config
                        .vercel
                        .drains(&config.team_id, &token, deadline)
                        .await
                    {
                        Ok(drains) => inputs.drains = drains,
                        Err(error) => inputs.drains_error = Some(error),
                    }
                }
                let projects = config
                    .vercel
                    .projects(&config.team_id, &token, deadline)
                    .await;
                inputs.projects = projects.items;
                inputs.projects_error = projects.error;

                let certs = config.vercel.certs(&config.team_id, &token, deadline).await;
                inputs.certs = certs.items;
                inputs.certs_error = certs.error;

                let shared_envs = config
                    .vercel
                    .shared_envs(&config.team_id, &token, deadline)
                    .await;
                inputs.shared_envs = shared_envs.items;
                inputs.shared_envs_error = shared_envs.error;

                let mut seen_projects = BTreeSet::new();
                let unique_projects: Vec<(String, String)> = inputs
                    .projects
                    .iter()
                    .filter(|project| seen_projects.insert(project.id.clone()))
                    .map(|project| (project.id.clone(), project.name.clone()))
                    .collect();

                for (project_id, project_name) in unique_projects {
                    let fw = config
                        .vercel
                        .active_firewall(&config.team_id, &project_id, &token, deadline)
                        .await;
                    inputs.firewalls.push(match fw {
                        Ok(config) => ProjectFirewallRead {
                            project_id: project_id.clone(),
                            project_name: project_name.clone(),
                            config: Some(config),
                            error: None,
                        },
                        Err(error) => ProjectFirewallRead {
                            project_id: project_id.clone(),
                            project_name: project_name.clone(),
                            config: None,
                            error: Some(error),
                        },
                    });

                    let domains = config
                        .vercel
                        .project_domains(&config.team_id, &project_id, &token, deadline)
                        .await;
                    inputs.project_domains.push(ProjectDomainsRead {
                        project_id: project_id.clone(),
                        project_name: project_name.clone(),
                        domains: domains.items,
                        error: domains.error,
                    });

                    let envs = config
                        .vercel
                        .project_envs(&config.team_id, &project_id, &token, deadline)
                        .await;
                    inputs.project_envs.push(ProjectEnvRead {
                        project_id,
                        project_name,
                        envs: envs.envs,
                        hidden_production_env_count: envs.hidden_production_env_count,
                        error: envs.error,
                    });
                }

                let top_errors = [
                    inputs.team_error,
                    inputs.members_error,
                    inputs.projects_error,
                    inputs.certs_error,
                    inputs.shared_envs_error,
                ];
                let refused = inputs.team.is_none()
                    && inputs.members.is_empty()
                    && inputs.projects.is_empty()
                    && inputs.certs.is_empty()
                    && inputs.shared_envs.is_empty()
                    && top_errors.iter().all(Option::is_some)
                    && top_errors.contains(&Some(SourceError::Authentication));
                refused.then_some(Failure::TokenRefused)
            }
        },
    };
    inputs.observed_at = Utc::now().max(started_at);
    let health = run_health(&inputs, failure);
    Collected {
        started_at,
        settings: settings.clone(),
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

/// A run's hold on the workspace's schedule row: only the newest claim may record.
#[derive(Clone, Debug)]
pub struct Claim {
    pub(crate) workspace: String,
    pub(crate) fence: i64,
}

/// Stores a run in the caller's transaction: all ten checks through the connector contract,
/// health, the receipt and, for an operator's run, its Activity event. Refused when the
/// connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    if connector_inventory::disconnected_held(connection, &config.workspace, Provider::Vercel)
        .await?
    {
        return Err(RunError::Disconnected);
    }
    let receipt = &collected.receipt;
    let results = rules::evaluate_all(
        &config.workspace,
        &receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let mut checks = Vec::with_capacity(results.len());
    for result in &results {
        let check_id = store::record(connection, &config.workspace, result).await?;
        let collection = result.collection();
        checks.push(CheckSummary {
            rule_id: collection.rule.id.to_owned(),
            title: collection.rule.title.to_owned(),
            check_id,
            outcome: Outcome::from_contract(result.outcome()),
            coverage: collection.coverage.state(),
            coverage_reasons: collection.coverage.reasons().to_vec(),
        });
    }
    let complete = collected.failure.is_none()
        && results.iter().all(|result| {
            let coverage = &result.collection().coverage;
            coverage.state() == CoverageState::Complete
                || (!coverage.reasons().is_empty()
                    && coverage.reasons().iter().all(|reason| {
                        matches!(
                            reason,
                            CoverageReason::OutOfLicence | CoverageReason::SettingNotSet
                        )
                    }))
        });
    health::record_change(
        connection,
        &config.workspace,
        Provider::Vercel,
        collected.health,
    )
    .await?;
    let inputs = &receipt.inputs;
    reconcile_systems(
        connection,
        &config.workspace,
        Provider::Vercel,
        Account {
            id: &config.team_id,
            name: inputs
                .team
                .as_ref()
                .and_then(|team| team.name.as_deref())
                .map_or("", str::trim),
        },
        collected.started_at,
        &assets::listings(inputs),
    )
    .await?;
    keep_accounts(
        connection,
        &config.workspace,
        Provider::Vercel,
        std::slice::from_ref(&config.team_id),
    )
    .await?;
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO vercel_runs (workspace_id, target, trigger, requested_by_member_id,
             started_at, finished_at, complete, failure, checks, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(&config.team_id)
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(Json(&checks))
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    if let Some(member) = member {
        access::event(
            connection,
            &config.workspace,
            member,
            COLLECTED,
            checks.first().map(|check| check.check_id.as_str()),
        )
        .await?;
    }
    Ok(id)
}

/// Reads the Vercel team by the deadline and records the run if it still holds the newest claim.
/// However the run ends, it releases only its own lease.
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
            Provider::Vercel,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let settings = RuleSettings::resolve(&mut connection, &config.workspace).await?;
        let roster =
            hr_roster::latest_for_checks(&mut connection, &config.workspace, Utc::now()).await?;
        drop(connection);
        let collected = observe_latest(config, &settings, &roster, deadline).await;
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
        release_unrecorded(pool, Provider::Vercel, &claim.workspace, claim.fence).await;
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
                "Vercel run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Vercel run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = vercel_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when an operator enabled it, a run is due and no run holds the
/// lease. A workspace whose schedule was never enabled is never due.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE vercel_check_schedules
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
/// caller's transaction. None while another run holds it.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(crate::connector_contract::schedule::claim_manual(
        connection,
        crate::connector_contract::Provider::Vercel,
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
        "SELECT true FROM vercel_check_schedules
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
        "UPDATE vercel_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Runs the Vercel checks whenever the operator's schedule is due.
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
            Err(_) => tracing::error!("Vercel schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
