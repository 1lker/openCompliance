//! KnowBe4 Reporting API connector: a read-only Bearer-token API client reads the account, users,
//! training campaigns, and non-archived training enrolments over HTTPS, joins them against the
//! workspace's recorded HR people roster, and evaluates security awareness training completion on
//! demand and on the schedule an operator enables. Every run keeps a full receipt that replays
//! offline.

pub mod client;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use open_compliance_connectors::training_roster;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
#[cfg(any(test, feature = "test-support"))]
use url::Url;
use utoipa::ToSchema;

use self::{
    client::KnowBe4,
    rules::{Endpoint, Inputs, Outcome, Receipt, RecordedRoster, SourceError},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CheckResult, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store,
    },
    connector_inventory::{self, CollectionState, SecretReference},
    hr_roster,
    test_settings::{self, Settings},
};

pub use self::rules::{CATALOG, JUDGE, PARAMETER_INPUTS, PARAMETERS, RULE};

/// Connector provider identity for KnowBe4.
pub const PROVIDER: Provider = Provider::Knowbe4;
/// Collector version recorded on every contract check run.
pub const COLLECTOR_VERSION: &str = rules::COLLECTOR_VERSION;

const WORKSPACE: &str = "OPEN_COMPLIANCE_KNOWBE4_WORKSPACE";
const BASE_URL: &str = "OPEN_COMPLIANCE_KNOWBE4_BASE_URL";
const API_KEY_FILE: &str = "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE";

/// Every KnowBe4 deployment setting; the connector is configured when any is set.
pub const SETTINGS: [&str; 3] = [WORKSPACE, BASE_URL, API_KEY_FILE];

/// The Activity event recorded when an operator triggers a manual KnowBe4 run.
pub const COLLECTED: &str = "knowbe4_collected";

/// Deployment settings for one workspace's KnowBe4 Reporting API connection. The API key file is
/// read fresh at run time so rotation requires no restart; neither the file path nor key contents
/// ever print in `Debug`.
pub struct Config {
    workspace: String,
    base_url: String,
    region_label: String,
    api_key_file: PathBuf,
    knowbe4: KnowBe4,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("base_url", &self.base_url)
            .field("region_label", &self.region_label)
            .finish_non_exhaustive()
    }
}

impl Config {
    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Canonical KnowBe4 regional origin without trailing slash (for example
    /// `https://us.api.knowbe4.com`).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// KnowBe4 regional label (`us`, `eu`, `ca`, `uk`, `de`).
    pub fn region_label(&self) -> &str {
        &self.region_label
    }

    /// Human-readable target display name for contract checks.
    pub fn target_name(&self) -> String {
        format!("KnowBe4 ({})", self.region_label)
    }

    /// Where the Reporting API Bearer token is read from; the token itself stays in memory only.
    pub fn api_key_file(&self) -> String {
        self.api_key_file.display().to_string()
    }

    /// Connector inventory secret reference for this deployment bootstrap.
    pub fn secret_reference(&self) -> SecretReference {
        SecretReference::file(self.api_key_file())
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when none of the KnowBe4 settings
    /// are present. Refuses public demo mode and refuses starting without shared OIDC.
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
                "the KnowBe4 connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the KnowBe4 connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let (origin, label) = read(BASE_URL)
            .as_deref()
            .and_then(client::parse_region_origin)
            .ok_or_else(|| {
                invalid_setting(
                    BASE_URL,
                    "must be one of the five official KnowBe4 HTTPS regional base URLs with no path",
                )
            })?;
        let api_key_file = read(API_KEY_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    API_KEY_FILE,
                    "must name the KnowBe4 Reporting API key file on the server",
                )
            })?;
        let base_url = client::canonical_base_url(&origin);
        let knowbe4 =
            KnowBe4::new(origin).map_err(|_| io::Error::other("no HTTPS client for KnowBe4"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            base_url,
            region_label: label.to_owned(),
            api_key_file,
            knowbe4,
        })))
    }

    /// A connector served from a local synthetic HTTP origin in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(workspace: &str, origin: Url, api_key_file: PathBuf) -> Arc<Self> {
        let base_url = client::canonical_base_url(&origin);
        let region_label = client::region_label(&origin)
            .map(str::to_owned)
            .unwrap_or_else(|| "us".to_owned());
        Arc::new(Self {
            workspace: workspace.to_owned(),
            base_url,
            region_label,
            api_key_file,
            knowbe4: KnowBe4::new(origin).unwrap().without_pacing(),
        })
    }

    /// A fixture connector using a custom retry backoff unit so rate-limit tests run quickly.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_backoff(
        workspace: &str,
        origin: Url,
        api_key_file: PathBuf,
        backoff_unit: Duration,
    ) -> Arc<Self> {
        let base_url = client::canonical_base_url(&origin);
        let region_label = client::region_label(&origin)
            .map(str::to_owned)
            .unwrap_or_else(|| "us".to_owned());
        Arc::new(Self {
            workspace: workspace.to_owned(),
            base_url,
            region_label,
            api_key_file,
            knowbe4: KnowBe4::new(origin)
                .unwrap()
                .with_backoff_unit(backoff_unit)
                .without_pacing(),
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Knowbe4RunTrigger)]
pub enum RunTrigger {
    Scheduled,
    Manual,
}

/// Why a run failed before calling KnowBe4.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = Knowbe4RunFailure)]
pub enum Failure {
    /// The Reporting API key file could not be read or held no usable token.
    SecretUnreadable,
}

impl Failure {
    fn as_str(self) -> &'static str {
        match self {
            Self::SecretUnreadable => "secret_unreadable",
        }
    }
}

/// Summary returned after storing one completed run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSummary {
    pub id: i64,
    pub check_id: String,
    pub outcome: Outcome,
    pub complete: bool,
}

/// What one run read from KnowBe4 before storing to PostgreSQL.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub settings: Settings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

/// Performs one KnowBe4 collection without database access, joining against `roster` under
/// `settings`. Calls `/v1/account`, `/v1/users`, `/v1/training/campaigns`, and
/// `/v1/training/enrollments` in order, stopping immediately on the first error.
pub async fn observe(
    config: &Config,
    roster: Option<hr_roster::Recorded>,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    observe_latest(
        config,
        roster.map_or(hr_roster::Latest::None, hr_roster::Latest::One),
        settings,
        deadline,
    )
    .await
}

/// Same as [`observe`], accepting [`hr_roster::Latest`] so multi-HR conflicts fail closed.
pub async fn observe_latest(
    config: &Config,
    roster: hr_roster::Latest,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let (roster, hr_roster_conflicts) = roster.into_parts();
    let mut inputs = Inputs {
        observed_at: started_at,
        roster: roster.map(RecordedRoster::from),
        hr_roster_conflicts,
        account: None,
        users: Vec::new(),
        campaigns: Vec::new(),
        enrollments: Vec::new(),
        source_error: None,
        failed_endpoint: None,
        observed_any: false,
    };

    let key = config.active_credential().await;

    let failure = match key {
        None => {
            inputs.source_error = Some(SourceError::Authentication);
            Some(Failure::SecretUnreadable)
        }
        Some(key) => {
            match config.knowbe4.account(&key, deadline).await {
                Ok(account) => {
                    inputs.account = Some(account);
                    inputs.observed_any = true;
                    let users = config.knowbe4.users(&key, deadline).await;
                    inputs.observed_any |= users.observed_any;
                    inputs.users = users.items;
                    if let Some(error) = users.error {
                        inputs.source_error = Some(error);
                        inputs.failed_endpoint = Some(Endpoint::Users);
                    } else {
                        let campaigns = config.knowbe4.campaigns(&key, deadline).await;
                        inputs.observed_any |= campaigns.observed_any;
                        inputs.campaigns = campaigns.items;
                        if let Some(error) = campaigns.error {
                            inputs.source_error = Some(error);
                            inputs.failed_endpoint = Some(Endpoint::Campaigns);
                        } else {
                            let enrollments = config.knowbe4.enrollments(&key, deadline).await;
                            inputs.observed_any |= enrollments.observed_any;
                            inputs.enrollments = enrollments.items;
                            if let Some(error) = enrollments.error {
                                inputs.source_error = Some(error);
                                inputs.failed_endpoint = Some(Endpoint::Enrollments);
                            }
                        }
                    }
                }
                Err(error) => {
                    inputs.source_error = Some(error);
                    inputs.failed_endpoint = Some(Endpoint::Account);
                }
            }
            None
        }
    };

    inputs.observed_at = Utc::now().max(started_at);
    let health = rules::run_health(&inputs, failure);
    let receipt = Receipt::new(inputs, settings);
    Collected {
        started_at,
        settings: settings.clone(),
        receipt,
        failure,
        health,
    }
}

/// Reads test settings and the latest HR people roster from PostgreSQL, releases the connection,
/// and performs the KnowBe4 collection over HTTP.
pub async fn collect(
    pool: &PgPool,
    config: &Config,
    deadline: tokio::time::Instant,
) -> Result<Collected, sqlx::Error> {
    let (settings, roster) = {
        let mut connection = pool.acquire().await?;
        let settings =
            test_settings::resolve(&mut connection, &config.workspace, &rules::PARAMETERS).await?;
        let roster = hr_roster::latest(&mut connection, &config.workspace).await?;
        (settings, roster)
    };
    Ok(observe_latest(config, roster, &settings, deadline).await)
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

/// Deadline for a run holding the schedule lease.
pub fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// A run's hold on the workspace's schedule row; only the newest claim may record, and a
/// disconnect or disconnect-and-reconnect after `inventory_fence` invalidates it.
#[derive(Clone, Debug)]
pub struct Claim {
    workspace: String,
    fence: i64,
    inventory_fence: Option<DateTime<Utc>>,
}

/// Whether a run finished without a connection or provider gap. A check left undecided only by
/// an unset test setting does not mark the run incomplete.
pub(crate) fn run_complete(collected: &Collected, result: &CheckResult) -> bool {
    collected.failure.is_none() && result.collection().coverage.complete_for_connection()
}

/// Projects a KnowBe4 collection run into the shared read-only training completion snapshot used
/// by `people-joins-training-completed-annually`. Errors, anonymized consoles, or unidentifiable
/// enrolments record an incomplete empty snapshot directly from `inputs` (even when no HR roster
/// is recorded yet) so downstream joins fail closed instead of trusting partial or stale data.
pub(crate) fn training_snapshot_from_run(
    collected: &Collected,
) -> training_roster::TrainingSnapshot {
    use std::collections::{BTreeMap, BTreeSet};

    use training_roster::{TrainingRecord, TrainingSnapshot, TrainingStatus};

    let inputs = &collected.receipt.inputs;
    let incomplete = || TrainingSnapshot {
        as_of: inputs.observed_at,
        complete: false,
        records: Vec::new(),
        users: Vec::new(),
    };
    if collected.failure.is_some() || inputs.source_error.is_some() {
        return incomplete();
    }

    // Deduplicate campaigns and compute cancelled campaign IDs + unique cancelled names
    // identically to `rules::evaluate_detailed`.
    let campaigns = rules::latest_by_key(&inputs.campaigns, |campaign| campaign.campaign_id);
    let campaigns_by_id: BTreeMap<i64, &rules::TrainingCampaign> = campaigns
        .iter()
        .map(|campaign| (campaign.campaign_id, *campaign))
        .collect();
    let cancelled_campaign_ids: BTreeSet<i64> = campaigns
        .iter()
        .filter(|campaign| rules::is_cancelled_status(campaign.status.as_deref()))
        .map(|campaign| campaign.campaign_id)
        .collect();
    let mut campaign_name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for campaign in &campaigns {
        if let Some(name) = rules::normalized_text(Some(campaign.name.as_str())) {
            *campaign_name_counts.entry(name).or_default() += 1;
        }
    }
    let unique_cancelled_names: BTreeSet<String> = campaigns
        .iter()
        .filter(|campaign| rules::is_cancelled_status(campaign.status.as_deref()))
        .filter_map(|campaign| rules::normalized_text(Some(campaign.name.as_str())))
        .filter(|name| campaign_name_counts.get(name).copied().unwrap_or(0) == 1)
        .collect();

    // Deduplicate users and detect anonymized/unidentifiable consoles directly from `inputs`,
    // without relying on `assessment.anonymized_console` (which is skipped when `roster` is absent
    // or incomplete).
    let users = rules::latest_by_key(&inputs.users, |user| user.id);
    let mut active_users = Vec::new();
    let mut unknown_status_user = false;
    for user in &users {
        match rules::normalized_text(user.status.as_deref()).as_deref() {
            Some("active") => active_users.push(*user),
            Some("archived") => {}
            _ => unknown_status_user = true,
        }
    }

    let enrollments: Vec<&rules::TrainingEnrollment> =
        rules::latest_by_key(&inputs.enrollments, |enrollment| enrollment.enrollment_id)
            .into_iter()
            .filter(|enrollment| {
                if let Some(cid) = enrollment.campaign_id {
                    !cancelled_campaign_ids.contains(&cid)
                } else {
                    !rules::normalized_text(enrollment.campaign_name.as_deref())
                        .is_some_and(|name| unique_cancelled_names.contains(&name))
                }
            })
            .collect();

    let active_user_missing_email = active_users
        .iter()
        .any(|user| rules::user_addresses(user).is_empty());
    let enrollment_unidentifiable = enrollments.iter().any(|enrollment| {
        enrollment.user_id.is_none()
            && rules::normalized_text(enrollment.user_email.as_deref()).is_none()
    });
    if unknown_status_user || active_user_missing_email || enrollment_unidentifiable {
        return incomplete();
    }

    let known_user_ids: BTreeSet<i64> = users.iter().map(|user| user.id).collect();
    let user_emails: BTreeMap<i64, String> = users
        .iter()
        .filter_map(|user| {
            let email = rules::normalized_text(user.email.as_deref()).or_else(|| {
                user.aliases
                    .iter()
                    .find_map(|alias| rules::normalized_text(Some(alias.as_str())))
            })?;
            Some((user.id, email))
        })
        .collect();

    let non_empty = |value: Option<&str>| {
        value
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    };

    let mut records = Vec::with_capacity(enrollments.len());
    for enrollment in enrollments {
        let work_email = match enrollment.user_id {
            Some(uid) => {
                if let Some(email) = user_emails.get(&uid) {
                    email.clone()
                } else if known_user_ids.contains(&uid) {
                    // Archived known user without email: never attribute to a stale or
                    // conflicting `enrollment.user_email` (matching `rules.rs`).
                    continue;
                } else if let Some(email) = rules::normalized_text(enrollment.user_email.as_deref())
                {
                    email
                } else {
                    return incomplete();
                }
            }
            None => {
                let Some(email) = rules::normalized_text(enrollment.user_email.as_deref()) else {
                    return incomplete();
                };
                email
            }
        };
        let status = match rules::normalized_text(enrollment.status.as_deref()).as_deref() {
            Some("completed" | "passed") => TrainingStatus::Completed,
            Some("past due" | "past_due" | "overdue") => TrainingStatus::PastDue,
            Some("not started" | "not_started" | "in progress" | "in_progress" | "enrolled") => {
                TrainingStatus::Incomplete
            }
            Some("cancelled" | "canceled") => TrainingStatus::Cancelled,
            _ => TrainingStatus::Unknown,
        };
        let content_name = non_empty(enrollment.campaign_name.as_deref())
            .or_else(|| {
                enrollment
                    .campaign_id
                    .and_then(|id| campaigns_by_id.get(&id))
                    .and_then(|campaign| non_empty(Some(campaign.name.as_str())))
            })
            .or_else(|| non_empty(enrollment.module_name.as_deref()));
        records.push(TrainingRecord {
            work_email,
            record_id: enrollment.enrollment_id.to_string(),
            content_name,
            status,
            completed_on: enrollment.completion_date.map(|dt| dt.date_naive()),
        });
    }
    records.sort_by(|a, b| {
        (&a.work_email, &a.record_id, &a.completed_on).cmp(&(
            &b.work_email,
            &b.record_id,
            &b.completed_on,
        ))
    });

    TrainingSnapshot {
        as_of: inputs.observed_at,
        complete: true,
        users: active_users
            .into_iter()
            .map(|user| {
                let primary = &user_emails[&user.id];
                let mut addresses = rules::user_addresses(user);
                addresses.remove(primary);
                std::iter::once(primary.clone()).chain(addresses).collect()
            })
            .collect(),
        records,
    }
}

async fn write_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: RunTrigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<RunSummary, RunError> {
    let receipt = &collected.receipt;
    let target_name = config.target_name();
    let result = rules::result(
        &config.workspace,
        config.base_url(),
        &target_name,
        &receipt.inputs,
        &receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    let check_id = store::record(connection, &config.workspace, &result).await?;
    health::record_change(connection, &config.workspace, PROVIDER, collected.health).await?;
    let training_snapshot = training_snapshot_from_run(&collected);
    training_roster::record(connection, &config.workspace, PROVIDER, &training_snapshot).await?;
    let complete = run_complete(&collected, &result);
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO knowbe4_runs (workspace_id, base_url, trigger,
             requested_by_member_id, started_at, finished_at, outcome, complete, failure,
             check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(config.base_url())
    .bind(match trigger {
        RunTrigger::Scheduled => "scheduled",
        RunTrigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(result.outcome().as_str())
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&check_id)
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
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
    Ok(RunSummary {
        id,
        check_id,
        outcome: receipt.assessment.outcome,
        complete,
    })
}

/// Stores one run in the caller's transaction: the contract check record, connection health, full
/// receipt, training completion snapshot, and for a manual run its Activity event. Refuses
/// recording if the connector was disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: RunTrigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<RunSummary, RunError> {
    training_roster::lock(connection, &config.workspace, PROVIDER).await?;
    if connector_inventory::disconnected_held(connection, &config.workspace, PROVIDER).await? {
        return Err(RunError::Disconnected);
    }
    write_run(connection, config, trigger, member, collected).await
}

/// Whether the latest recorded run for `(workspace, base_url)` reached a decided outcome
/// (`passed` or `failed`) AND replaying that run's stored receipt under current resolved settings
/// still reaches a decided outcome (`passed` or `failed`).
pub async fn latest_run_decided(
    connection: &mut PgConnection,
    workspace: &str,
    base_url: &str,
    settings: &Settings,
) -> Result<bool, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Json<serde_json::Value>)>(
        "SELECT outcome, receipt
         FROM knowbe4_runs
         WHERE workspace_id = $1 AND base_url = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(base_url)
    .fetch_optional(connection)
    .await?;
    let Some((outcome, Json(raw_receipt))) = row else {
        return Ok(false);
    };
    if outcome != "passed" && outcome != "failed" {
        return Ok(false);
    }
    let Ok(receipt) = serde_json::from_value::<Receipt>(raw_receipt) else {
        return Ok(false);
    };
    Ok(matches!(
        receipt.replay(settings).outcome,
        Outcome::Passed | Outcome::Failed
    ))
}

/// The enabled schedule interval in hours for `workspace`, if any.
pub async fn interval_hours(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT interval_hours FROM knowbe4_check_schedules
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Current recorded connection health for `workspace`.
pub async fn health(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<HealthState, sqlx::Error> {
    health::current(connection, workspace, PROVIDER).await
}

/// Executes one claimed run and records it if it still holds the newest claim fence; releases its
/// own lease on every exit path.
pub async fn run(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: RunTrigger,
    member: Option<&str>,
) -> Result<RunSummary, RunError> {
    let recorded = async {
        let mut connection = pool.acquire().await?;
        let state = connector_inventory::collection_state(
            &mut connection,
            &config.workspace,
            PROVIDER,
            true,
        )
        .await?;
        if state == CollectionState::Disconnected {
            return Err(RunError::Disconnected);
        }
        drop(connection);
        let collected = collect(pool, config, deadline).await?;
        let mut tx = pool.begin().await?;
        if !training_roster::lock_connected_since(
            &mut tx,
            &config.workspace,
            PROVIDER,
            claim.inventory_fence,
        )
        .await?
        {
            return Err(RunError::Disconnected);
        }
        if !lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        let summary = write_run(&mut tx, config, trigger, member, collected).await?;
        release(&mut tx, claim).await?;
        tx.commit().await?;
        Ok(summary)
    }
    .await;
    if recorded.is_err() {
        let released = match pool.acquire().await {
            Ok(mut connection) => release(&mut connection, claim).await,
            Err(error) => Err(error),
        };
        if released.is_err() {
            tracing::error!("KnowBe4 run lease could not be released");
        }
    }
    recorded
}

/// Executes a claimed manual run on behalf of `member`.
pub async fn run_now(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    member: &str,
) -> Result<RunSummary, RunError> {
    run(
        pool,
        config,
        claim,
        deadline,
        RunTrigger::Manual,
        Some(member),
    )
    .await
}

/// Executes a claimed scheduled run.
pub async fn run_scheduled(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
) -> Result<RunSummary, RunError> {
    run(pool, config, claim, deadline, RunTrigger::Scheduled, None).await
}

/// Runs a claimed collection with failures logged; a failed run is recorded and the schedule
/// continues.
pub async fn run_logged(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
    trigger: RunTrigger,
    member: Option<&str>,
) {
    match run(pool, config, claim, deadline, trigger, member).await {
        Ok(_) | Err(RunError::Disconnected) => {}
        Err(RunError::Superseded) => {
            tracing::warn!(
                "KnowBe4 run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("KnowBe4 run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = knowbe4_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, connected, due, and no run currently holds the
/// lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let connector_inventory::ConnectedFence::Connected(inventory_fence) =
        connector_inventory::connected_fence(&mut tx, workspace, PROVIDER).await?
    else {
        return Ok(None);
    };
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE knowbe4_check_schedules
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
        inventory_fence,
    });
    tx.commit().await?;
    Ok(claim)
}

pub(crate) async fn claim_now_with_fence(
    connection: &mut PgConnection,
    workspace: &str,
    inventory_fence: Option<DateTime<Utc>>,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO knowbe4_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE knowbe4_check_schedules.lease_until IS NULL
            OR knowbe4_check_schedules.lease_until <= statement_timestamp()
         RETURNING claim_fence"
    )))
    .bind(f64::from(LEASE_SECONDS))
    .bind(workspace)
    .fetch_optional(connection)
    .await?
    .map(|fence| Claim {
        workspace: workspace.to_owned(),
        fence,
        inventory_fence,
    }))
}

/// Takes the lease for a manual run in the caller's transaction; returns `None` while another run
/// holds the lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    let inventory_fence = connector_inventory::changed_at(connection, workspace, PROVIDER).await?;
    claim_now_with_fence(connection, workspace, inventory_fence).await
}

async fn lock_claim(connection: &mut PgConnection, claim: &Claim) -> Result<bool, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, bool>(
        "SELECT true FROM knowbe4_check_schedules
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
        "UPDATE knowbe4_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Background scheduler loop: polls the workspace's schedule and runs due checks while connected.
pub async fn schedule(pool: PgPool, config: Arc<Config>) {
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    loop {
        tick.tick().await;
        let deadline = deadline();
        match claim_due(&pool, &config.workspace).await {
            Ok(Some(claim)) => {
                run_logged(
                    &pool,
                    &config,
                    &claim,
                    deadline,
                    RunTrigger::Scheduled,
                    None,
                )
                .await;
            }
            Ok(None) => {}
            Err(_) => tracing::error!("KnowBe4 schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
