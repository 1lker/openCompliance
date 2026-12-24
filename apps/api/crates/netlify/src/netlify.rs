//! Netlify connector: a Personal Access Token reads one Netlify team over the public REST API
//! v2.65.0 with strictly read-only GET calls and evaluates ten critical security posture rules
//! on demand and on the operator's schedule. Every run records checks through the shared
//! connector contract and keeps a receipt that replays offline.

mod assets;
pub mod client;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{collections::BTreeMap, fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{Netlify, Token},
    rules::{
        CertificateRead, CheckSummary, DatabaseRead, HrRosterInput, Inputs, Outcome, Receipt,
        ScanOverrides, SiteEnvRead, SourceError,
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
    test_settings::{self, Settings},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_NETLIFY_WORKSPACE";
const ACCOUNT_SLUG: &str = "OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE";

/// Every Netlify deployment setting: the connector is configured when any of them is set.
pub const SETTINGS: [&str; 3] = [WORKSPACE, ACCOUNT_SLUG, TOKEN_FILE];

/// The Activity event of a run started manually by an operator.
pub(crate) const COLLECTED: &str = "netlify_collected";

/// Validates `OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG`: non-empty ASCII alphanumeric, `-`, or `_`,
/// up to 128 characters.
pub(crate) fn valid_account_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 128
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// The Netlify connection settings of this installation. One token is configured per
/// `account_slug` (matching Netlify's single-SSO-team-per-token limit). The token file is read
/// when each run starts so rotation needs no restart, and the token never prints.
pub struct Config {
    workspace: String,
    account_slug: String,
    token_file: PathBuf,
    netlify: Netlify,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("account_slug", &self.account_slug)
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Probe only the configured target. This read does not record a run or health event.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = Token::new(value) else {
            return false;
        };
        let until = deadline();
        let accounts = self.netlify.accounts(&token, until).await;
        if accounts.error.is_some() {
            return false;
        }
        let id = accounts
            .items
            .iter()
            .find(|a| a.slug.eq_ignore_ascii_case(self.target()))
            .map(|a| a.id.as_str())
            .unwrap_or(self.target());
        self.netlify
            .account(id, &token, until)
            .await
            .is_ok_and(|a| a.slug.eq_ignore_ascii_case(self.target()))
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The configured Netlify team `account_slug`.
    pub fn target(&self) -> &str {
        &self.account_slug
    }

    /// Where the API token is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no Netlify setting is present. Refuses to start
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
                "the Netlify connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Netlify connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let account_slug = read(ACCOUNT_SLUG)
            .map(|slug| slug.trim().to_owned())
            .filter(|slug| valid_account_slug(slug))
            .ok_or_else(|| {
                invalid_setting(
                    ACCOUNT_SLUG,
                    "must be a non-empty Netlify account slug (ASCII letters, digits, '-' or '_', at most 128 characters)",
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
        let netlify =
            Netlify::new(origin).map_err(|_| io::Error::other("no HTTPS client for Netlify"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            account_slug,
            token_file,
            netlify,
        })))
    }

    /// A connector served from `origin`, such as a synthetic Netlify API in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, target: &str, origin: Url, token_file: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            account_slug: target.to_owned(),
            token_file,
            netlify: Netlify::new(origin).unwrap(),
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = NetlifyRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run read nothing from Netlify.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = NetlifyRunFailure)]
pub enum Failure {
    /// The token file could not be read or holds no usable token.
    TokenUnreadable,
    /// Netlify refused the token with HTTP 401 (revoked, expired, or invalid).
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

/// What one run collected, before it is stored.
pub struct Collected {
    started_at: DateTime<Utc>,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Connection health after one run. Plan-gating (`OutOfLicence`) does not degrade connection
/// health; refused tokens mark the connection `Revoked`; permission denials, rate limits,
/// pagination gaps, or transport errors mark it `Degraded`.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure.is_some() {
        return HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    let non_licence = |err: Option<SourceError>| err.filter(|e| *e != SourceError::OutOfLicence);
    let cert_error = inputs
        .site_certificates
        .values()
        .find_map(|read| match read {
            CertificateRead::Error { error } if *error != SourceError::OutOfLicence => Some(*error),
            _ => None,
        });
    let env_error = inputs
        .site_env
        .values()
        .find_map(|read| non_licence(read.error));
    let db_error = inputs.site_databases.values().find_map(|read| match read {
        DatabaseRead::Error { error } if *error != SourceError::OutOfLicence => Some(*error),
        _ => None,
    });
    let first_error = non_licence(inputs.account_error)
        .or_else(|| non_licence(inputs.members_error))
        .or_else(|| non_licence(inputs.audit_error))
        .or_else(|| non_licence(inputs.sites_error))
        .or_else(|| non_licence(inputs.team_env_error))
        .or(cert_error)
        .or(env_error)
        .or(db_error);
    match first_error {
        Some(error) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(rules::coverage_reason(error)),
        },
        // Netlify silently omits shared team env vars on HTTP 200 for non-Owner tokens:
        // https://docs.netlify.com/api-and-cli-guides/api-guides/get-started-with-api/#get-environment-variables
        None if inputs.plan_tier().supports_shared_env_vars() != Some(false)
            && !inputs.is_confirmed_team_owner() =>
        {
            HealthChange {
                state: HealthState::Degraded,
                reason: Some(CoverageReason::MissingPermission),
            }
        }
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// Reads the Netlify team for one run with no database held: reads the token file, queries every
/// required read-only Swagger v2.65.0 endpoint, and builds an offline-replayable [`Receipt`].
pub async fn observe(
    config: &Config,
    rule_settings: &BTreeMap<String, Settings>,
    hr_roster: Option<hr_roster::Recorded>,
    deadline: tokio::time::Instant,
) -> Collected {
    let latest = match hr_roster {
        Some(recorded) => hr_roster::Latest::One(recorded),
        None => hr_roster::Latest::None,
    };
    observe_latest(config, rule_settings, latest, deadline).await
}

/// Same as [`observe`], accepting [`hr_roster::Latest`] so multi-HR conflicts fail closed.
pub async fn observe_latest(
    config: &Config,
    rule_settings: &BTreeMap<String, Settings>,
    hr_roster: hr_roster::Latest,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let settings = rules::PARAMETERS
        .iter()
        .map(|rule| {
            let resolved = rule_settings
                .get(rule.rule_id)
                .filter(|saved| saved.conforms(rule.parameters))
                .cloned()
                .unwrap_or_else(|| Settings::defaults(rule.parameters));
            (rule.rule_id.to_owned(), resolved.into_vec())
        })
        .collect();
    let (hr_roster, hr_roster_conflicts) = hr_roster.into_parts();
    let hr_roster = hr_roster.map(|recorded| HrRosterInput {
        provider: recorded.provider,
        roster: recorded.roster,
    });
    let mut inputs = Inputs {
        account_slug: config.account_slug.clone(),
        observed_at: started_at,
        settings,
        account: None,
        account_error: None,
        current_user: None,
        current_user_error: None,
        members: Vec::new(),
        members_error: None,
        hr_roster,
        hr_roster_conflicts,
        audit_events: Vec::new(),
        audit_error: None,
        sites: Vec::new(),
        sites_error: None,
        site_certificates: BTreeMap::new(),
        team_env: Vec::new(),
        team_scan_overrides: ScanOverrides::default(),
        team_env_error: None,
        site_env: BTreeMap::new(),
        site_databases: BTreeMap::new(),
    };

    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Netlify,
        TOKEN_FILE,
        &config.token_file,
        Token::new,
    )
    .await;

    let failure = match token {
        None => {
            inputs.account_error = Some(SourceError::Authentication);
            inputs.current_user_error = Some(SourceError::Authentication);
            inputs.members_error = Some(SourceError::Authentication);
            inputs.audit_error = Some(SourceError::Authentication);
            inputs.sites_error = Some(SourceError::Authentication);
            inputs.team_env_error = Some(SourceError::Authentication);
            Some(Failure::TokenUnreadable)
        }
        Some(token) => collect_with_token(config, &token, &mut inputs, deadline).await,
    };

    inputs.observed_at = Utc::now();
    let health = run_health(&inputs, failure);
    Collected {
        started_at,
        receipt: Receipt::new(inputs),
        failure,
        health,
    }
}

async fn collect_with_token(
    config: &Config,
    token: &Token,
    inputs: &mut Inputs,
    deadline: tokio::time::Instant,
) -> Option<Failure> {
    let accounts = config.netlify.accounts(token, deadline).await;
    if accounts.error == Some(SourceError::Authentication) && accounts.items.is_empty() {
        inputs.account_error = Some(SourceError::Authentication);
        inputs.current_user_error = Some(SourceError::Authentication);
        inputs.members_error = Some(SourceError::Authentication);
        inputs.audit_error = Some(SourceError::Authentication);
        inputs.sites_error = Some(SourceError::Authentication);
        inputs.team_env_error = Some(SourceError::Authentication);
        return Some(Failure::TokenRefused);
    }

    let matched = accounts
        .items
        .into_iter()
        .find(|account| account.slug.eq_ignore_ascii_case(&config.account_slug));

    match matched {
        Some(found) => match config.netlify.account(&found.id, token, deadline).await {
            Ok(detailed) => inputs.account = Some(detailed),
            Err(SourceError::NotFound) => inputs.account = Some(found),
            Err(error) => {
                inputs.account = Some(found);
                inputs.account_error = Some(error);
            }
        },
        None if accounts.error.is_none() => {
            match config
                .netlify
                .account(&config.account_slug, token, deadline)
                .await
            {
                Ok(detailed) => inputs.account = Some(detailed),
                Err(error) => inputs.account_error = Some(error),
            }
        }
        None => {
            inputs.account_error = accounts.error;
        }
    }

    let account_id = inputs
        .account
        .as_ref()
        .map(|account| account.id.clone())
        .unwrap_or_else(|| config.account_slug.clone());
    let plan = inputs.plan_tier();

    let members = config
        .netlify
        .members(&config.account_slug, token, deadline)
        .await;
    inputs.members = members.items;
    inputs.members_error = members.error;

    if plan.supports_audit_log() == Some(false) {
        inputs.audit_error = Some(SourceError::OutOfLicence);
    } else {
        match config
            .netlify
            .audit_events(&account_id, token, deadline)
            .await
        {
            Ok(events) => inputs.audit_events = events,
            Err(error) => inputs.audit_error = Some(error),
        }
    }

    let sites = config
        .netlify
        .sites(&config.account_slug, token, deadline)
        .await;
    inputs.sites = sites.items;
    inputs.sites_error = sites.error;

    if plan.supports_shared_env_vars() != Some(false) {
        // Netlify's `GET /api/v1/accounts/{account_id}/env` silently omits shared team env vars
        // with HTTP 200 unless called by a Team Owner:
        // https://docs.netlify.com/api-and-cli-guides/api-guides/get-started-with-api/#get-environment-variables
        // Query `GET /api/v1/user` (`getCurrentUser` in https://open-api.netlify.com/swagger.json)
        // so the env rules can verify Team Owner status.
        match config.netlify.current_user(token, deadline).await {
            Ok(user) => inputs.current_user = Some(user),
            Err(error) => inputs.current_user_error = Some(error),
        }
        let team_env = config
            .netlify
            .env_vars(&account_id, None, token, deadline)
            .await;
        inputs.team_env = team_env.vars;
        inputs.team_scan_overrides = team_env.scan_overrides;
        inputs.team_env_error = team_env.error;
    }

    // Deduplicate active sites deterministically by ID for per-site reads.
    let mut active_sites: BTreeMap<String, bool> = BTreeMap::new();
    for site in &inputs.sites {
        if site.is_active() {
            active_sites.insert(site.id.clone(), !site.custom_domains().is_empty());
        }
    }

    let check_db = plan.supports_netlify_db() != Some(false);
    for (site_id, has_custom_domain) in active_sites {
        if has_custom_domain {
            let cert = config.netlify.site_ssl(&site_id, token, deadline).await;
            inputs.site_certificates.insert(site_id.clone(), cert);
        }
        let env = config
            .netlify
            .env_vars(&account_id, Some(&site_id), token, deadline)
            .await;
        inputs.site_env.insert(
            site_id.clone(),
            SiteEnvRead {
                vars: env.vars,
                scan_overrides: env.scan_overrides,
                error: env.error,
            },
        );
        if check_db {
            let db = config
                .netlify
                .database_snapshots(&site_id, token, deadline)
                .await;
            inputs.site_databases.insert(site_id, db);
        }
    }

    let core_errors = [
        inputs.account_error,
        inputs.members_error,
        inputs.sites_error,
    ];
    let refused = core_errors.iter().all(Option::is_some)
        && core_errors.contains(&Some(SourceError::Authentication))
        && inputs.account.is_none()
        && inputs.members.is_empty()
        && inputs.sites.is_empty()
        && inputs.audit_events.is_empty()
        && inputs.team_env.is_empty();
    refused.then_some(Failure::TokenRefused)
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

/// Run time budget equal to the schedule lease duration.
pub fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// A run's fenced lease on the workspace's schedule row: only the newest claim may record.
#[derive(Clone, Debug)]
pub struct Claim {
    pub(crate) workspace: String,
    pub(crate) fence: i64,
}

/// Stores a collected run in the caller's transaction: records all ten checks through the
/// connector contract, updates connection health, writes the `netlify_runs` row, and logs an
/// Activity event for manual operator runs. Refused if disconnected while collecting.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    if connector_inventory::disconnected_held(connection, &config.workspace, Provider::Netlify)
        .await?
    {
        return Err(RunError::Disconnected);
    }
    let receipt = &collected.receipt;
    let check_results = rules::results(&config.workspace, &receipt.inputs, collected.started_at);
    let mut summaries = Vec::with_capacity(check_results.len());
    let mut all_complete = collected.failure.is_none();
    for result in &check_results {
        let check_id = store::record(connection, &config.workspace, result).await?;
        let collection = result.collection();
        let check_complete = collection.coverage.state() == CoverageState::Complete
            || (!collection.coverage.reasons().is_empty()
                && collection.coverage.reasons().iter().all(|reason| {
                    matches!(
                        reason,
                        CoverageReason::OutOfLicence | CoverageReason::SettingNotSet
                    )
                }));
        if !check_complete {
            all_complete = false;
        }
        summaries.push(CheckSummary {
            rule_id: collection.rule.id.to_owned(),
            title: collection.rule.title.to_owned(),
            check_id,
            outcome: Outcome::from_contract(result.outcome()),
            coverage: collection.coverage.state(),
            coverage_reasons: collection.coverage.reasons().to_vec(),
        });
    }
    health::record_change(
        connection,
        &config.workspace,
        Provider::Netlify,
        collected.health,
    )
    .await?;
    let inputs = &receipt.inputs;
    reconcile_systems(
        connection,
        &config.workspace,
        Provider::Netlify,
        Account {
            id: &config.account_slug,
            name: inputs
                .account
                .as_ref()
                .and_then(|account| account.name.as_deref())
                .map_or("", str::trim),
        },
        collected.started_at,
        &assets::listings(inputs),
    )
    .await?;
    keep_accounts(
        connection,
        &config.workspace,
        Provider::Netlify,
        std::slice::from_ref(&config.account_slug),
    )
    .await?;
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO netlify_runs (workspace_id, target, trigger, requested_by_member_id,
             started_at, finished_at, complete, failure, checks, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(&config.account_slug)
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(all_complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(Json(&summaries))
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    if let Some(member) = member {
        let first_check_id = summaries.first().map(|summary| summary.check_id.as_str());
        access::event(
            connection,
            &config.workspace,
            member,
            COLLECTED,
            first_check_id,
        )
        .await?;
    }
    Ok(id)
}

/// Runs one Netlify collection within `deadline` and stores it if `claim` is still newest.
/// Always releases only its own lease.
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
            Provider::Netlify,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let mut rule_settings = BTreeMap::new();
        for rule in &rules::PARAMETERS {
            let resolved = test_settings::resolve(&mut connection, &config.workspace, rule).await?;
            rule_settings.insert(rule.rule_id.to_owned(), resolved);
        }
        let roster =
            hr_roster::latest_for_checks(&mut connection, &config.workspace, Utc::now()).await?;
        drop(connection);

        let collected = observe_latest(config, &rule_settings, roster, deadline).await;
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
        release_unrecorded(pool, Provider::Netlify, &claim.workspace, claim.fence).await;
    }
    recorded
}

/// [`run`] with error logging for background tasks and scheduled ticks.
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
                "Netlify run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Netlify run could not be recorded"),
    }
}

/// Takes the fenced claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = netlify_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims a workspace's schedule when enabled, due, and unleased.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE netlify_check_schedules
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

/// Claims a lease for a manual operator run in the caller's transaction. Returns `None` if a run
/// is already holding the lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(crate::connector_contract::schedule::claim_manual(
        connection,
        crate::connector_contract::Provider::Netlify,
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
        "SELECT true FROM netlify_check_schedules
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
        "UPDATE netlify_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Background loop polling for due Netlify schedules.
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
            Err(_) => tracing::error!("Netlify schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
