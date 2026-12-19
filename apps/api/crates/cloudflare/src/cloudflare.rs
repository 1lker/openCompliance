//! Cloudflare connector: a custom read-only Account API Token reads one Cloudflare account's
//! 2FA enforcement, members and IAM user groups, Audit Logs v2, active zones, zone SSL/TLS
//! settings, zone entitlements and WAF managed ruleset entrypoints. One run records all 10
//! Wave-1 checks on the schedule an operator enables for the workspace and on demand; every run
//! keeps a receipt that replays offline.

pub mod client;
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

use self::{
    client::{Cloudflare, Token},
    rules::{
        CheckSummary, GroupMembersListing, Inputs, Outcome, Receipt, RuleSettings, SourceError,
        StoredRoster, WafEntitlement, ZoneObservation,
    },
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
    connector_inventory,
    hr_roster::{self, Recorded},
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE";
const ACCOUNT_ID: &str = "OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID";
const TOKEN_FILE: &str = "OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE";
/// Every Cloudflare setting: the connector is configured when any of them is set.
pub const SETTINGS: [&str; 3] = [WORKSPACE, ACCOUNT_ID, TOKEN_FILE];
/// Default Audit Logs v2 lookback window in days when `require_events_in_days` is unset.
const DEFAULT_AUDIT_LOOKBACK_DAYS: i64 = 30;
/// Maximum account ID length accepted from environment configuration.
const MAX_ACCOUNT_ID_LENGTH: usize = 64;
/// The Activity event of a run an operator started.
pub(crate) const COLLECTED: &str = "cloudflare_collected";

/// Validates a Cloudflare Account ID: 32-char hex tag or ASCII alphanumeric/`-`/`_`, up to 64
/// characters.
pub fn valid_account_id(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= MAX_ACCOUNT_ID_LENGTH
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// The Cloudflare connection settings of this installation. The Account API Token is read from
/// its file when a run starts, so a rotated token needs no restart; it never prints.
pub struct Config {
    workspace: String,
    account_id: String,
    token_file: PathBuf,
    cloudflare: Cloudflare,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("target", &self.account_id)
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Probe only the configured target. This read does not record a run or health event.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = Token::new(value) else {
            return false;
        };
        self.cloudflare
            .account(self.target(), &token, deadline())
            .await
            .is_ok_and(|account| account.id == self.target())
    }

    /// Every Cloudflare setting name, as startup and setup checks inspect them.
    pub const SETTINGS: [&'static str; 3] = SETTINGS;

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// The configured Cloudflare Account ID this connector reads.
    pub fn target(&self) -> &str {
        &self.account_id
    }

    /// Where the Account API Token is read from; the token itself stays in memory only.
    pub fn token_file(&self) -> String {
        self.token_file.display().to_string()
    }

    /// Reads the settings at startup. `None` when no Cloudflare setting is present. A connector
    /// that holds provider credentials refuses to start without shared OIDC sign-in or in public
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
                "the Cloudflare connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Cloudflare connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let account_id = read(ACCOUNT_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| valid_account_id(id))
            .ok_or_else(|| {
                invalid_setting(
                    ACCOUNT_ID,
                    "must be a valid Cloudflare account ID (32-char hex or alphanumeric/-/_ up to 64 chars)",
                )
            })?;
        let token_file = read(TOKEN_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    TOKEN_FILE,
                    "must name the Cloudflare Account API Token file on the server",
                )
            })?;
        let origin = Url::parse(client::API_ORIGIN).map_err(io::Error::other)?;
        let cloudflare = Cloudflare::new(origin)
            .map_err(|_| io::Error::other("no HTTPS client for Cloudflare"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            account_id,
            token_file,
            cloudflare,
        })))
    }

    /// A connector served from `origin`, such as a synthetic Cloudflare API in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, target: &str, origin: Url, token_file: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            account_id: target.to_owned(),
            token_file,
            cloudflare: Cloudflare::new(origin)
                .unwrap()
                .with_backoff_unit(Duration::from_millis(1)),
        })
    }

    #[cfg(test)]
    pub(crate) fn origin(&self) -> &Url {
        self.cloudflare.origin()
    }

    #[cfg(test)]
    pub(crate) fn with_origin(&self, origin: Url) -> Arc<Self> {
        Arc::new(Self {
            workspace: self.workspace.clone(),
            account_id: self.account_id.clone(),
            token_file: self.token_file.clone(),
            cloudflare: self.cloudflare.with_origin(origin),
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CloudflareRunTrigger)]
pub enum Trigger {
    Scheduled,
    Manual,
}

/// Why a run read nothing from Cloudflare.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CloudflareRunFailure)]
pub enum Failure {
    /// The token file could not be read or holds no usable token.
    TokenUnreadable,
    /// Cloudflare refused the Account API Token (HTTP 401: invalid, expired, or revoked).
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
    started_at: DateTime<Utc>,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Connection health after one run: an unreadable or refused token is revoked; any non-plan-gate
/// API error degrades health; a clean run (including Free-tier `OutOfLicence` gates) is verified.
fn run_health(inputs: &Inputs, failure: Option<Failure>) -> HealthChange {
    if failure.is_some() {
        return HealthChange {
            state: HealthState::Revoked,
            reason: Some(CoverageReason::MissingPermission),
        };
    }
    match inputs
        .api_errors()
        .into_iter()
        .map(rules::coverage_reason)
        .min()
    {
        Some(reason) => HealthChange {
            state: HealthState::Degraded,
            reason: Some(reason),
        },
        None => HealthChange {
            state: HealthState::Verified,
            reason: None,
        },
    }
}

/// Reads the Cloudflare account for one run without holding a transaction: reads the token, then every
/// read-only endpoint in scope, judged with `settings` and `roster` as they stood at run start.
pub async fn observe(
    config: &Config,
    settings: &RuleSettings,
    roster: Option<&Recorded>,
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
    let lookback_days = settings
        .require_events_in_days()
        .filter(|&days| days > 0)
        .map(i64::from)
        .unwrap_or(DEFAULT_AUDIT_LOOKBACK_DAYS);
    let audit_window_before = started_at;
    let audit_window_since = started_at - chrono::Duration::days(lookback_days);

    let mut inputs = Inputs {
        account_id: config.account_id.clone(),
        started_at,
        observed_at: started_at,
        audit_window_since,
        audit_window_before,
        settings: settings.clone(),
        roster: roster.single().map(StoredRoster::from),
        hr_roster_conflicts: roster.conflicting_providers().to_vec(),
        account: None,
        account_error: None,
        members: Vec::new(),
        members_error: None,
        user_groups: Vec::new(),
        user_groups_error: None,
        group_members: Vec::new(),
        audit_logs: None,
        audit_logs_error: None,
        zones: Vec::new(),
        zones_error: None,
        account_waf_checked: false,
        account_waf_ruleset: None,
        account_waf_error: None,
    };

    let token = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::Cloudflare,
        TOKEN_FILE,
        &config.token_file,
        Token::new,
    )
    .await;

    let failure = match token {
        None => {
            inputs.account_error = Some(SourceError::Authentication);
            inputs.members_error = Some(SourceError::Authentication);
            inputs.user_groups_error = Some(SourceError::Authentication);
            inputs.audit_logs_error = Some(SourceError::Authentication);
            inputs.zones_error = Some(SourceError::Authentication);
            Some(Failure::TokenUnreadable)
        }
        Some(token) => {
            match config
                .cloudflare
                .account(&config.account_id, &token, deadline)
                .await
            {
                Err(SourceError::Authentication) => {
                    inputs.account_error = Some(SourceError::Authentication);
                    inputs.members_error = Some(SourceError::Authentication);
                    inputs.user_groups_error = Some(SourceError::Authentication);
                    inputs.audit_logs_error = Some(SourceError::Authentication);
                    inputs.zones_error = Some(SourceError::Authentication);
                    Some(Failure::TokenRefused)
                }
                account_result => {
                    match account_result {
                        Ok(account) => inputs.account = Some(account),
                        Err(error) => inputs.account_error = Some(error),
                    }

                    let members = config
                        .cloudflare
                        .members(&config.account_id, &token, deadline)
                        .await;
                    inputs.members = members.items;
                    inputs.members_error = members.error;

                    let groups = config
                        .cloudflare
                        .user_groups(&config.account_id, &token, deadline)
                        .await;
                    inputs.user_groups = groups.items;
                    inputs.user_groups_error = groups.error;

                    for group in rules::unique_user_groups(&inputs.user_groups) {
                        if rules::group_grants_admin(group) {
                            let listing = config
                                .cloudflare
                                .user_group_members(&config.account_id, &group.id, &token, deadline)
                                .await;
                            inputs.group_members.push(GroupMembersListing {
                                group_id: group.id.clone(),
                                group_name: group.name.clone(),
                                members: listing.items,
                                error: listing.error,
                            });
                        }
                    }

                    match config
                        .cloudflare
                        .audit_logs(
                            &config.account_id,
                            audit_window_since,
                            audit_window_before,
                            &token,
                            deadline,
                        )
                        .await
                    {
                        Ok(summary) => inputs.audit_logs = Some(summary),
                        Err(error) => inputs.audit_logs_error = Some(error),
                    }

                    let zones = config
                        .cloudflare
                        .zones(&config.account_id, &token, deadline)
                        .await;
                    inputs.zones_error = zones.error;

                    for zone in zones.items {
                        if !zone.in_scope() {
                            inputs.zones.push(ZoneObservation {
                                zone,
                                entitlements: Vec::new(),
                                entitlements_error: None,
                                ssl: None,
                                ssl_error: None,
                                always_use_https: None,
                                always_use_https_error: None,
                                min_tls_version: None,
                                min_tls_version_error: None,
                                waf_checked: false,
                                waf_ruleset: None,
                                waf_error: None,
                            });
                            continue;
                        }
                        let (entitlements, entitlements_error) = match config
                            .cloudflare
                            .zone_entitlements(&zone.id, &token, deadline)
                            .await
                        {
                            Ok(list) => (list, None),
                            Err(error) => (Vec::new(), Some(error)),
                        };
                        let (ssl, ssl_error) = match config
                            .cloudflare
                            .zone_setting(&zone.id, "ssl", &token, deadline)
                            .await
                        {
                            Ok(value) => (Some(value), None),
                            Err(error) => (None, Some(error)),
                        };
                        let (always_use_https, always_use_https_error) = match config
                            .cloudflare
                            .zone_setting(&zone.id, "always_use_https", &token, deadline)
                            .await
                        {
                            Ok(value) => (Some(value), None),
                            Err(error) => (None, Some(error)),
                        };
                        let (min_tls_version, min_tls_version_error) = match config
                            .cloudflare
                            .zone_setting(&zone.id, "min_tls_version", &token, deadline)
                            .await
                        {
                            Ok(value) => (Some(value), None),
                            Err(error) => (None, Some(error)),
                        };
                        let mut obs = ZoneObservation {
                            zone,
                            entitlements,
                            entitlements_error,
                            ssl,
                            ssl_error,
                            always_use_https,
                            always_use_https_error,
                            min_tls_version,
                            min_tls_version_error,
                            waf_checked: false,
                            waf_ruleset: None,
                            waf_error: None,
                        };
                        if rules::zone_waf_entitlement(&obs) == WafEntitlement::Entitled {
                            obs.waf_checked = true;
                            match config
                                .cloudflare
                                .zone_waf_entrypoint(&obs.zone.id, &token, deadline)
                                .await
                            {
                                Ok(ruleset) => obs.waf_ruleset = ruleset,
                                Err(error) => obs.waf_error = Some(error),
                            }
                        }
                        inputs.zones.push(obs);
                    }

                    // https://developers.cloudflare.com/waf/account/managed-rulesets/deploy-api/
                    // https://developers.cloudflare.com/api/resources/accounts/methods/get/
                    // Account-level WAF rulesets apply only to Enterprise-plan zones (which can
                    // live inside `standard` accounts via `enterprise_zone_quota` as well as
                    // `enterprise` accounts). Query the optional account entrypoint only when at
                    // least one Enterprise-plan zone lacks an enforcing zone-level paid WAF
                    // ruleset.
                    if inputs.needs_account_waf_fallback() {
                        inputs.account_waf_checked = true;
                        match config
                            .cloudflare
                            .account_waf_entrypoint(&config.account_id, &token, deadline)
                            .await
                        {
                            Ok(ruleset) => inputs.account_waf_ruleset = ruleset,
                            Err(error) => inputs.account_waf_error = Some(error),
                        }
                    }

                    let top_errors = [
                        inputs.account_error,
                        inputs.members_error,
                        inputs.user_groups_error,
                        inputs.audit_logs_error,
                        inputs.zones_error,
                    ];
                    let refused = top_errors.iter().all(Option::is_some)
                        && top_errors.contains(&Some(SourceError::Authentication))
                        && inputs.account.is_none()
                        && inputs.members.is_empty()
                        && inputs.user_groups.is_empty()
                        && inputs.audit_logs.is_none()
                        && inputs.zones.is_empty();
                    refused.then_some(Failure::TokenRefused)
                }
            }
        }
    };

    inputs.observed_at = Utc::now().max(started_at);
    let health = run_health(&inputs, failure);
    Collected {
        started_at,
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
    workspace: String,
    fence: i64,
}

/// Stores one run in the caller's transaction: all 10 checks through the connector contract,
/// connection health, the `cloudflare_runs` row with its receipt, and for a manual run an
/// Activity event. Refused when the connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: Trigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<i64, RunError> {
    if connector_inventory::disconnected_held(connection, &config.workspace, Provider::Cloudflare)
        .await?
    {
        return Err(RunError::Disconnected);
    }
    let receipt = &collected.receipt;
    let check_results = rules::results(&config.workspace, &receipt.inputs);
    let mut summaries = Vec::with_capacity(check_results.len());
    for result in &check_results {
        let check_id = store::record(connection, &config.workspace, result).await?;
        let collection = result.collection();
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
        Provider::Cloudflare,
        collected.health,
    )
    .await?;
    let complete = collected.failure.is_none() && receipt.inputs.cloudflare_complete();
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO cloudflare_runs (workspace_id, target, trigger, requested_by_member_id,
             started_at, finished_at, complete, failure, checks, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(&config.account_id)
    .bind(match trigger {
        Trigger::Scheduled => "scheduled",
        Trigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(Json(&summaries))
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    if let Some(member) = member {
        access::event(
            connection,
            &config.workspace,
            member,
            COLLECTED,
            summaries.first().map(|item| item.check_id.as_str()),
        )
        .await?;
    }
    Ok(id)
}

/// Reads the Cloudflare account by the deadline and records the run if it still holds the newest
/// claim. However the run ends, it releases only its own lease.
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
            Provider::Cloudflare,
            true,
        )
        .await?
            == connector_inventory::CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let settings = RuleSettings::resolve(&mut connection, &config.workspace).await?;
        let roster = hr_roster::latest(&mut connection, &config.workspace).await?;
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
        let released = match pool.acquire().await {
            Ok(mut connection) => release(&mut connection, claim).await,
            Err(error) => Err(error),
        };
        if released.is_err() {
            tracing::error!("Cloudflare run lease could not be released");
        }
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
                "Cloudflare run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("Cloudflare run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = cloudflare_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when an operator enabled it, a run is due and no run holds the
/// lease. A workspace whose schedule was never enabled is never due.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE cloudflare_check_schedules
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

/// Takes the lease for a manual run, with or without a saved schedule, in the caller's
/// transaction. Returns `None` while another run holds the lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO cloudflare_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE cloudflare_check_schedules.lease_until IS NULL
            OR cloudflare_check_schedules.lease_until <= statement_timestamp()
         RETURNING claim_fence"
    )))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(connection)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
    }))
}

async fn lock_claim(connection: &mut PgConnection, claim: &Claim) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM cloudflare_check_schedules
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
        "UPDATE cloudflare_check_schedules SET lease_until = NULL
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
            Err(_) => tracing::error!("Cloudflare schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
