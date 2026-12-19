//! CrowdStrike Falcon connector: an OAuth2 client-credentials API client with the `Hosts: READ`
//! scope lists every host in the tenant, joins them against the workspace's recorded device
//! roster, and evaluates endpoint sensor coverage on demand and on the schedule an operator
//! enables. Every run keeps a full receipt that replays offline.

pub mod alerts_triaged;
pub mod client;
pub mod discover_asset_discovery;
pub mod edr_telemetry_coverage;
mod roster_join;
pub mod routes;
mod rule_support;
pub mod rules;
pub mod sensor_uninstall_protection;
pub mod spotlight_scanner_active;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{collections::BTreeSet, fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
#[cfg(any(test, feature = "test-support"))]
use url::Url;
use utoipa::ToSchema;

use self::{
    client::{ClientSecret, Falcon, TokenFailure},
    rules::{Inputs, Outcome, Receipt, SourceError},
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
    device_roster,
    test_settings::{self, Settings},
};

pub use self::rules::{
    ALL_PARAMETERS, CATALOG, CATALOGS, JUDGE, JUDGES, PARAMETER_INPUTS, PARAMETERS, RULE, RULES,
    RuleSettings,
};

/// Connector provider identity for CrowdStrike Falcon.
pub const PROVIDER: Provider = Provider::CrowdstrikeFalcon;
/// Collector version recorded on every contract check run.
pub const COLLECTOR_VERSION: &str = rules::COLLECTOR_VERSION;

const WORKSPACE: &str = "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE";
const BASE_URL: &str = "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE";

/// Every CrowdStrike Falcon deployment setting; the connector is configured when any is set.
pub const SETTINGS: [&str; 4] = [WORKSPACE, BASE_URL, CLIENT_ID, CLIENT_SECRET_FILE];

/// The Activity event recorded when an operator triggers a manual CrowdStrike Falcon run.
pub const COLLECTED: &str = "crowdstrike_falcon_collected";

/// Deployment settings for one workspace's CrowdStrike Falcon connection. The client secret file
/// is read fresh at run time so rotation requires no restart; neither the file path nor secret
/// contents ever print in `Debug`.
pub struct Config {
    workspace: String,
    base_url: String,
    cloud_label: String,
    client_id: String,
    client_secret_file: PathBuf,
    falcon: Falcon,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("base_url", &self.base_url)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

fn valid_client_id(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_graphic())
}

impl Config {
    /// Check the submitted credential with the configured client and target only.
    pub async fn accepts_replacement(&self, value: &str) -> bool {
        let Some(token) = ClientSecret::new(value) else {
            return false;
        };
        let until = deadline();
        let Ok(access) = self.falcon.token(&self.client_id, &token, until).await else {
            return false;
        };
        self.falcon.hosts(&access, until).await.error.is_none()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    /// Canonical CrowdStrike cloud origin without trailing slash (for example
    /// `https://api.crowdstrike.com`).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// CrowdStrike cloud region label (for example `us-1`, `us-2`, `eu-1`, `us-gov-1`).
    pub fn cloud_label(&self) -> &str {
        &self.cloud_label
    }

    /// Human-readable target display name for contract checks.
    pub fn target_name(&self) -> String {
        format!("CrowdStrike Falcon ({})", self.cloud_label)
    }

    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// Where the client secret is read from; the secret itself stays in memory only.
    pub fn client_secret_file(&self) -> String {
        self.client_secret_file.display().to_string()
    }

    /// Connector inventory secret reference for this deployment bootstrap.
    pub fn secret_reference(&self) -> SecretReference {
        SecretReference::file(self.client_secret_file())
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when none of the CrowdStrike Falcon
    /// settings are present. Refuses public demo mode and refuses starting without shared OIDC.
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
                "the CrowdStrike Falcon connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the CrowdStrike Falcon connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let (origin, label) = read(BASE_URL)
            .as_deref()
            .and_then(client::parse_cloud_origin)
            .ok_or_else(|| {
                invalid_setting(
                    BASE_URL,
                    "must be one of the official CrowdStrike Falcon HTTPS cloud base URLs with no path",
                )
            })?;
        let client_id = read(CLIENT_ID)
            .map(|id| id.trim().to_owned())
            .filter(|id| valid_client_id(id))
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_ID,
                    "must be the CrowdStrike Falcon API client ID with no whitespace",
                )
            })?;
        let client_secret_file = read(CLIENT_SECRET_FILE)
            .map(|file| file.trim().to_owned())
            .filter(|file| !file.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                invalid_setting(
                    CLIENT_SECRET_FILE,
                    "must name the client secret file on the server",
                )
            })?;
        let base_url = client::canonical_base_url(&origin);
        let falcon = Falcon::new(origin)
            .map_err(|_| io::Error::other("no HTTPS client for CrowdStrike Falcon"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            base_url,
            cloud_label: label.to_owned(),
            client_id,
            client_secret_file,
            falcon,
        })))
    }

    /// A connector served from a local synthetic HTTP origin in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        origin: Url,
        client_id: &str,
        client_secret_file: PathBuf,
    ) -> Arc<Self> {
        let base_url = client::canonical_base_url(&origin);
        let cloud_label = client::cloud_label(&origin)
            .map(str::to_owned)
            .unwrap_or_else(|| base_url.clone());
        Arc::new(Self {
            workspace: workspace.to_owned(),
            base_url,
            cloud_label,
            client_id: client_id.to_owned(),
            client_secret_file,
            falcon: Falcon::new(origin).unwrap(),
        })
    }

    /// A fixture connector using a custom retry backoff unit so rate-limit tests run quickly.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_backoff(
        workspace: &str,
        origin: Url,
        client_id: &str,
        client_secret_file: PathBuf,
        backoff_unit: Duration,
    ) -> Arc<Self> {
        let base_url = client::canonical_base_url(&origin);
        let cloud_label = client::cloud_label(&origin)
            .map(str::to_owned)
            .unwrap_or_else(|| base_url.clone());
        Arc::new(Self {
            workspace: workspace.to_owned(),
            base_url,
            cloud_label,
            client_id: client_id.to_owned(),
            client_secret_file,
            falcon: Falcon::new(origin).unwrap().with_backoff_unit(backoff_unit),
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CrowdstrikeFalconRunTrigger)]
pub enum RunTrigger {
    Scheduled,
    Manual,
}

/// Why a run failed before reading hosts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CrowdstrikeFalconRunFailure)]
pub enum Failure {
    /// The client secret file could not be read or held no usable secret.
    SecretUnreadable,
    /// CrowdStrike refused the client credentials (invalid, revoked or expired).
    TokenRefused,
    /// CrowdStrike rate-limited token issuance beyond the retry budget.
    RateLimited,
    /// CrowdStrike's token endpoint was unreachable or returned a transient error.
    TokenUnavailable,
}

impl Failure {
    fn as_str(self) -> &'static str {
        match self {
            Self::SecretUnreadable => "secret_unreadable",
            Self::TokenRefused => "token_refused",
            Self::RateLimited => "rate_limited",
            Self::TokenUnavailable => "token_unavailable",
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

/// What one run read from CrowdStrike Falcon before storing to PostgreSQL.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub settings: Settings,
    pub rule_settings: RuleSettings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

fn set_all_errors(inputs: &mut Inputs, error: SourceError) {
    inputs.hosts_error = Some(error);
    inputs.alerts_error = Some(error);
    inputs.discover_hosts_error = Some(error);
    inputs.netscan_error = Some(error);
    inputs.sensor_update_policies_error = Some(error);
    inputs.spotlight_vulnerabilities_error = Some(error);
}

fn push_missing_scope(inputs: &mut Inputs, scope: &str) {
    if !inputs
        .missing_scopes
        .iter()
        .any(|existing| existing == scope)
    {
        inputs.missing_scopes.push(scope.to_owned());
    }
}

/// Performs one CrowdStrike Falcon collection across all six checks without database access,
/// joining against `roster` under `settings`.
pub async fn observe_all(
    config: &Config,
    roster: Option<device_roster::Recorded>,
    settings: &RuleSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let require_network_scans = settings.require_network_scans();
    let mut inputs = Inputs::empty(started_at);
    inputs.roster = roster;

    let secret = open_compliance_connectors::saved_settings::credential(
        crate::connector_contract::Provider::CrowdstrikeFalcon,
        CLIENT_SECRET_FILE,
        &config.client_secret_file,
        ClientSecret::new,
    )
    .await;

    let failure = match secret {
        None => {
            set_all_errors(&mut inputs, SourceError::Authentication);
            Some(Failure::SecretUnreadable)
        }
        Some(secret) => match config
            .falcon
            .token(&config.client_id, &secret, deadline)
            .await
        {
            Ok(token) => {
                let mut auth_failed = false;

                let hosts = config.falcon.hosts(&token, deadline).await;
                if hosts.error == Some(SourceError::ScopeDenied) {
                    push_missing_scope(&mut inputs, rules::HOSTS_SCOPE);
                }
                inputs.hosts = hosts.items;
                inputs.hosts_error = hosts.error;
                if inputs.hosts_error == Some(SourceError::Authentication) {
                    auth_failed = true;
                }

                if auth_failed {
                    inputs.alerts_error = Some(SourceError::Authentication);
                } else {
                    let alerts = config.falcon.alerts(&token, deadline).await;
                    if alerts.error == Some(SourceError::ScopeDenied) {
                        push_missing_scope(&mut inputs, rules::ALERTS_SCOPE);
                    }
                    inputs.alerts = alerts.items;
                    inputs.alerts_error = alerts.error;
                    if inputs.alerts_error == Some(SourceError::Authentication) {
                        auth_failed = true;
                    }
                }

                if auth_failed {
                    inputs.discover_hosts_error = Some(SourceError::Authentication);
                } else {
                    let discover = config.falcon.discover_hosts(&token, deadline).await;
                    if discover.error == Some(SourceError::ScopeDenied) {
                        push_missing_scope(&mut inputs, rules::ASSETS_SCOPE);
                    }
                    inputs.discover_hosts = discover.items;
                    inputs.discover_hosts_error = discover.error;
                    if inputs.discover_hosts_error == Some(SourceError::Authentication) {
                        auth_failed = true;
                    }
                }

                if auth_failed {
                    inputs.netscan_error = Some(SourceError::Authentication);
                } else {
                    let netscan = config.falcon.netscan(&token, deadline).await;
                    if netscan.error == Some(SourceError::ScopeDenied) && require_network_scans {
                        push_missing_scope(&mut inputs, rules::NETWORK_SCANNING_SCOPE);
                    }
                    inputs.netscan_scans = netscan.scans;
                    inputs.netscan_runs = netscan.runs;
                    inputs.netscan_error = netscan.error;
                    if inputs.netscan_error == Some(SourceError::Authentication) {
                        auth_failed = true;
                    }
                }

                if auth_failed {
                    inputs.sensor_update_policies_error = Some(SourceError::Authentication);
                } else {
                    let policies = config.falcon.sensor_update_policies(&token, deadline).await;
                    if policies.error == Some(SourceError::ScopeDenied) {
                        push_missing_scope(&mut inputs, rules::SENSOR_UPDATE_POLICIES_SCOPE);
                    }
                    inputs.sensor_update_policies = policies.items;
                    inputs.sensor_update_policies_error = policies.error;
                    if inputs.sensor_update_policies_error == Some(SourceError::Authentication) {
                        auth_failed = true;
                    }
                }

                if auth_failed {
                    inputs.spotlight_vulnerabilities_error = Some(SourceError::Authentication);
                } else {
                    let spotlight = config
                        .falcon
                        .spotlight_vulnerabilities(&token, started_at, deadline)
                        .await;
                    if spotlight.error == Some(SourceError::ScopeDenied) {
                        push_missing_scope(&mut inputs, rules::VULNERABILITIES_SCOPE);
                    }
                    inputs.spotlight_summary = spotlight.summary;
                    inputs.spotlight_vulnerabilities_error = spotlight.error;
                }
                None
            }
            Err(TokenFailure::Refused) => {
                set_all_errors(&mut inputs, SourceError::Authentication);
                Some(Failure::TokenRefused)
            }
            Err(TokenFailure::ScopeDenied) => {
                set_all_errors(&mut inputs, SourceError::ScopeDenied);
                push_missing_scope(&mut inputs, rules::HOSTS_SCOPE);
                None
            }
            Err(TokenFailure::RateLimited) => {
                set_all_errors(&mut inputs, SourceError::RateLimited);
                Some(Failure::RateLimited)
            }
            Err(TokenFailure::Unavailable) => {
                set_all_errors(&mut inputs, SourceError::Unavailable);
                Some(Failure::TokenUnavailable)
            }
            Err(TokenFailure::ResponseTooLarge) => {
                set_all_errors(&mut inputs, SourceError::ResponseTooLarge);
                Some(Failure::TokenUnavailable)
            }
        },
    };

    inputs.observed_at = Utc::now().max(started_at);
    let health = rules::run_health(&inputs, failure, require_network_scans);
    let receipt = Receipt::new_all(inputs, settings);
    Collected {
        started_at,
        settings: settings.sensor_coverage.clone(),
        rule_settings: settings.clone(),
        receipt,
        failure,
        health,
    }
}

/// Performs one CrowdStrike Falcon collection without database access, joining against `roster`
/// under sensor-coverage `settings` (with default/unset settings for the remaining rules).
pub async fn observe(
    config: &Config,
    roster: Option<device_roster::Recorded>,
    settings: &Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    observe_all(
        config,
        roster,
        &RuleSettings::with_sensor_coverage(settings.clone()),
        deadline,
    )
    .await
}

/// Reads all CrowdStrike Falcon test settings and the latest device roster from PostgreSQL,
/// releases the connection, and performs the CrowdStrike Falcon collection over HTTP.
pub async fn collect(
    pool: &PgPool,
    config: &Config,
    deadline: tokio::time::Instant,
) -> Result<Collected, sqlx::Error> {
    let (settings, roster) = {
        let mut connection = pool.acquire().await?;
        let settings = RuleSettings::resolve(&mut connection, &config.workspace).await?;
        let roster = device_roster::latest(&mut connection, &config.workspace).await?;
        (settings, roster)
    };
    Ok(observe_all(config, roster, &settings, deadline).await)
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

/// A run's hold on the workspace's schedule row; only the newest claim may record.
#[derive(Clone, Debug)]
pub struct Claim {
    workspace: String,
    fence: i64,
}

/// Whether a multi-rule run finished without a connection or provider gap across all six checks.
/// Checks left undecided only by unset operator settings do not mark the run incomplete.
pub(crate) fn run_complete_all(collected: &Collected, results: &[&CheckResult]) -> bool {
    collected.failure.is_none()
        && results
            .iter()
            .all(|result| result.collection().coverage.complete_for_connection())
}

/// Stores one run in the caller's transaction: all six contract check records, connection health,
/// full receipt, and for a manual run its Activity event. Refuses recording if the connector was
/// disconnected while the run read.
pub async fn store_run(
    connection: &mut PgConnection,
    config: &Config,
    trigger: RunTrigger,
    member: Option<&str>,
    collected: Collected,
) -> Result<RunSummary, RunError> {
    if connector_inventory::disconnected_held(connection, &config.workspace, PROVIDER).await? {
        return Err(RunError::Disconnected);
    }
    let receipt = &collected.receipt;
    let target_name = config.target_name();
    let result = rules::result(
        &config.workspace,
        config.base_url(),
        &target_name,
        &receipt.inputs,
        &receipt.assessment,
        &collected.rule_settings.sensor_coverage,
        collected.started_at,
    );
    let alerts_assessment = receipt
        .alerts_triaged
        .as_ref()
        .map(|stored| stored.assessment.clone())
        .unwrap_or_else(|| {
            alerts_triaged::assess(&receipt.inputs, &collected.rule_settings.alerts_triaged)
        });
    let alerts_result = alerts_triaged::result(
        &config.workspace,
        config.base_url(),
        &target_name,
        &receipt.inputs,
        &alerts_assessment,
        &collected.rule_settings.alerts_triaged,
        collected.started_at,
    );
    let discover_assessment = receipt
        .discover_asset_discovery
        .as_ref()
        .map(|stored| stored.assessment.clone())
        .unwrap_or_else(|| {
            discover_asset_discovery::assess(
                &receipt.inputs,
                &collected.rule_settings.discover_asset_discovery,
            )
        });
    let discover_result = discover_asset_discovery::result(
        &config.workspace,
        config.base_url(),
        &target_name,
        &receipt.inputs,
        &discover_assessment,
        &collected.rule_settings.discover_asset_discovery,
        collected.started_at,
    );
    let edr_assessment = receipt
        .edr_telemetry_coverage
        .as_ref()
        .map(|stored| stored.assessment.clone())
        .unwrap_or_else(|| {
            edr_telemetry_coverage::assess(
                &receipt.inputs,
                &collected.rule_settings.edr_telemetry_coverage,
            )
        });
    let edr_result = edr_telemetry_coverage::result(
        &config.workspace,
        config.base_url(),
        &target_name,
        &receipt.inputs,
        &edr_assessment,
        &collected.rule_settings.edr_telemetry_coverage,
        collected.started_at,
    );
    let uninstall_assessment = receipt
        .sensor_uninstall_protection
        .as_ref()
        .map(|stored| stored.assessment.clone())
        .unwrap_or_else(|| sensor_uninstall_protection::assess(&receipt.inputs));
    let uninstall_result = sensor_uninstall_protection::result(
        &config.workspace,
        config.base_url(),
        &target_name,
        &receipt.inputs,
        &uninstall_assessment,
        collected.started_at,
    );
    let spotlight_assessment = receipt
        .spotlight_scanner_active
        .as_ref()
        .map(|stored| stored.assessment.clone())
        .unwrap_or_else(|| {
            spotlight_scanner_active::assess(
                &receipt.inputs,
                &collected.rule_settings.spotlight_scanner_active,
            )
        });
    let spotlight_result = spotlight_scanner_active::result(
        &config.workspace,
        config.base_url(),
        &target_name,
        &receipt.inputs,
        &spotlight_assessment,
        &collected.rule_settings.spotlight_scanner_active,
        collected.started_at,
    );

    let check_id = store::record(connection, &config.workspace, &result).await?;
    store::record(connection, &config.workspace, &alerts_result).await?;
    store::record(connection, &config.workspace, &discover_result).await?;
    store::record(connection, &config.workspace, &edr_result).await?;
    store::record(connection, &config.workspace, &uninstall_result).await?;
    store::record(connection, &config.workspace, &spotlight_result).await?;
    health::record_change(connection, &config.workspace, PROVIDER, collected.health).await?;
    let complete = run_complete_all(
        &collected,
        &[
            &result,
            &alerts_result,
            &discover_result,
            &edr_result,
            &uninstall_result,
            &spotlight_result,
        ],
    );
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO crowdstrike_falcon_runs (workspace_id, base_url, trigger,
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

/// Whether the latest recorded run for `(workspace, base_url)` reached a decided outcome
/// (`passed` or `failed`) for `rule_id` AND replaying that run's stored receipt under current
/// resolved settings for `rule_id` still reaches a decided outcome (`passed` or `failed`).
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    base_url: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    let resolved = match rules::parameters_for(rule_id) {
        Some(params) => Some(test_settings::resolve(connection, workspace, params).await?),
        None if rule_id == sensor_uninstall_protection::RULE_ID => None,
        None => return Ok(false),
    };
    let row = sqlx::query_as::<_, (Json<serde_json::Value>,)>(
        "SELECT receipt
         FROM crowdstrike_falcon_runs
         WHERE workspace_id = $1 AND base_url = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(base_url)
    .fetch_optional(connection)
    .await?;
    let Some((Json(raw_receipt),)) = row else {
        return Ok(false);
    };
    let Ok(receipt) = serde_json::from_value::<Receipt>(raw_receipt) else {
        return Ok(false);
    };
    let stored_decided = matches!(
        receipt.stored_outcome_for(rule_id),
        Some(Outcome::Passed | Outcome::Failed)
    );
    if !stored_decided {
        return Ok(false);
    }
    Ok(matches!(
        receipt.replay_rule(rule_id, resolved.as_ref()),
        Some(Outcome::Passed | Outcome::Failed)
    ))
}

/// Returns the subset of CrowdStrike Falcon rule IDs whose latest run for `(workspace, base_url)`
/// reached a decided outcome (`passed` or `failed`) AND replays to a decided outcome under current
/// settings. Loads and deserializes `crowdstrike_falcon_runs.receipt` at most once.
pub async fn decided_rules(
    connection: &mut PgConnection,
    workspace: &str,
    base_url: &str,
) -> Result<BTreeSet<&'static str>, sqlx::Error> {
    let row = sqlx::query_as::<_, (Json<serde_json::Value>,)>(
        "SELECT receipt
         FROM crowdstrike_falcon_runs
         WHERE workspace_id = $1 AND base_url = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(base_url)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((Json(raw_receipt),)) = row else {
        return Ok(BTreeSet::new());
    };
    let Ok(receipt) = serde_json::from_value::<Receipt>(raw_receipt) else {
        return Ok(BTreeSet::new());
    };
    let settings = RuleSettings::resolve(connection, workspace).await?;
    let mut decided = BTreeSet::new();
    for rule in RULES {
        let stored_decided = matches!(
            receipt.stored_outcome_for(rule.id),
            Some(Outcome::Passed | Outcome::Failed)
        );
        if !stored_decided {
            continue;
        }
        let rule_settings = match rule.id {
            rules::RULE_ID => Some(&settings.sensor_coverage),
            alerts_triaged::RULE_ID => Some(&settings.alerts_triaged),
            discover_asset_discovery::RULE_ID => Some(&settings.discover_asset_discovery),
            edr_telemetry_coverage::RULE_ID => Some(&settings.edr_telemetry_coverage),
            sensor_uninstall_protection::RULE_ID => None,
            spotlight_scanner_active::RULE_ID => Some(&settings.spotlight_scanner_active),
            _ => continue,
        };
        if matches!(
            receipt.replay_rule(rule.id, rule_settings),
            Some(Outcome::Passed | Outcome::Failed)
        ) {
            decided.insert(rule.id);
        }
    }
    Ok(decided)
}

/// Whether the latest recorded run for `(workspace, base_url)` reached a decided outcome
/// (`passed` or `failed`) for `crowdstrike-falcon-sensor-coverage` AND replaying that run's stored
/// receipt under `settings` still reaches a decided outcome (`passed` or `failed`).
pub async fn latest_run_decided(
    connection: &mut PgConnection,
    workspace: &str,
    base_url: &str,
    settings: &Settings,
) -> Result<bool, sqlx::Error> {
    let row = sqlx::query_as::<_, (String, Json<serde_json::Value>)>(
        "SELECT outcome, receipt
         FROM crowdstrike_falcon_runs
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
        "SELECT interval_hours FROM crowdstrike_falcon_check_schedules
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

/// Current recorded connection health for `workspace` (mapping `NotConfigured` to `Configured`
/// when the caller knows the deployment configures this workspace).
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
        if !lock_claim(&mut tx, claim).await? {
            return Err(RunError::Superseded);
        }
        let summary = store_run(&mut tx, config, trigger, member, collected).await?;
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
            tracing::error!("CrowdStrike Falcon run lease could not be released");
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
                "CrowdStrike Falcon run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("CrowdStrike Falcon run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = crowdstrike_falcon_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, and no run currently holds the lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE crowdstrike_falcon_check_schedules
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

/// Takes the lease for a manual run in the caller's transaction; returns `None` while another run
/// holds the lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO crowdstrike_falcon_check_schedules (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE crowdstrike_falcon_check_schedules.lease_until IS NULL
            OR crowdstrike_falcon_check_schedules.lease_until <= statement_timestamp()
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
        "SELECT true FROM crowdstrike_falcon_check_schedules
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
        "UPDATE crowdstrike_falcon_check_schedules SET lease_until = NULL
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
        let disconnected = match pool.acquire().await {
            Ok(mut connection) => connector_inventory::collection_state(
                &mut connection,
                &config.workspace,
                PROVIDER,
                true,
            )
            .await
            .map(|state| state == CollectionState::Disconnected),
            Err(error) => Err(error),
        };
        match disconnected {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => {
                tracing::error!("CrowdStrike Falcon connection state could not be read");
                continue;
            }
        }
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
            Err(_) => tracing::error!("CrowdStrike Falcon schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
