//! Microsoft Defender for Endpoint connector: authenticates with its own Microsoft Entra app
//! registration across both the WindowsDefenderATP REST API and Microsoft Graph Security API
//! (strictly read-only), evaluates six compliance checks (sensor coverage, alerts triage, asset
//! discovery and network scanning, incidents handling, EDR telemetry coverage, and vulnerability
//! scanner / database freshness), and persists offline-replayable receipts.

pub mod alerts_triaged;
pub mod asset_discovery;
pub mod auth;
pub mod client;
pub mod edr_telemetry;
pub mod incidents_handled;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
pub mod vuln_freshness;

use std::{fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use url::Url;
use utoipa::ToSchema;

pub use self::rules::{
    ALL_CATALOG, ALL_JUDGES, ALL_PARAMETERS, ALL_RULES, CATALOG, COLLECTOR_VERSION, JUDGE,
    PARAMETERS, PROVIDER, RULE,
};
use self::{
    auth::{AuthError, CredentialSource, Credentials},
    client::DefenderClient,
    rules::{Inputs, Outcome, Receipt, SourceError},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CheckResult, CoverageReason,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL},
        store,
    },
    connector_inventory::{self, CollectionState, SecretReference},
    device_roster, test_settings,
};

const WORKSPACE: &str = "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE";
const TENANT_ID: &str = "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID";
const CLIENT_ID: &str = "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE";
const CLIENT_CERTIFICATE_FILE: &str =
    "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE";

/// Every deployment setting recognized by the Microsoft Defender for Endpoint connector.
pub const SETTINGS: [&str; 5] = [
    WORKSPACE,
    TENANT_ID,
    CLIENT_ID,
    CLIENT_SECRET_FILE,
    CLIENT_CERTIFICATE_FILE,
];

/// Activity event recorded when an operator triggers a manual Defender collection run.
pub const COLLECTED: &str = "microsoft_defender_endpoint_collected";

/// Validates a canonical Microsoft GUID (`8-4-4-4-12` ASCII hex characters).
pub fn valid_guid(value: &str) -> bool {
    let groups: Vec<&str> = value.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(group, length)| group.len() == length)
        && groups
            .iter()
            .all(|group| group.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Credential file choice for [`Config::fixture`] in tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub enum FixtureCredentials {
    ClientSecret(PathBuf),
    ClientCertificate(PathBuf),
}

/// Microsoft Defender for Endpoint deployment configuration for one workspace and tenant.
/// Secrets and private keys are read from their server files when a run starts and never print.
pub struct Config {
    workspace: String,
    tenant_id: String,
    credentials: Credentials,
    defender: DefenderClient,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("tenant_id", &self.tenant_id)
            .field("credential_source", &self.credentials.source())
            .finish_non_exhaustive()
    }
}

fn build_credentials(
    client_id: Option<String>,
    secret_file: Option<String>,
    certificate_file: Option<String>,
) -> io::Result<Credentials> {
    let file = |key: &str, value: String| {
        let trimmed = value.trim();
        (!trimmed.is_empty())
            .then(|| PathBuf::from(trimmed))
            .ok_or_else(|| invalid_setting(key, "must name a file on the server"))
    };
    let client_id = client_id
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| valid_guid(value))
        .ok_or_else(|| {
            invalid_setting(
                CLIENT_ID,
                "must be the application (client) ID of the Entra app registration, a GUID",
            )
        })?;
    match (secret_file, certificate_file) {
        (Some(_), Some(_)) => Err(invalid_setting(
            CLIENT_SECRET_FILE,
            "and OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE are both set; set only one",
        )),
        (Some(secret), None) => Ok(Credentials::ClientSecret {
            client_id,
            file: file(CLIENT_SECRET_FILE, secret)?,
        }),
        (None, Some(certificate)) => Ok(Credentials::ClientCertificate {
            client_id,
            file: file(CLIENT_CERTIFICATE_FILE, certificate)?,
        }),
        (None, None) => Err(invalid_setting(
            CLIENT_SECRET_FILE,
            "or OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE must name the app's credential file",
        )),
    }
}

impl Config {
    /// Request access using the fixed tenant and application from this connection.
    pub async fn verify_credential(&self) -> bool {
        let until = deadline();
        let Ok(token) = self
            .defender
            .token(&self.tenant_id, &self.credentials, until)
            .await
        else {
            return false;
        };
        self.defender.machines(&token, until).await.error.is_none()
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn client_id(&self) -> &str {
        self.credentials.client_id()
    }

    pub fn credential_source(&self) -> CredentialSource {
        self.credentials.source()
    }

    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// File reference displayed in the connector inventory; the file contents stay in memory only.
    pub fn secret_reference(&self) -> SecretReference {
        SecretReference::file(self.credentials.file_path())
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when none of the 5 settings is
    /// set; refuses public demo mode, missing shared OIDC sign-in, or malformed settings.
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
                "the Microsoft Defender for Endpoint connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the Microsoft Defender for Endpoint connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;
        let tenant_id = read(TENANT_ID)
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| valid_guid(value))
            .ok_or_else(|| {
                invalid_setting(TENANT_ID, "must be the Microsoft Entra tenant ID, a GUID")
            })?;
        let credentials = build_credentials(
            read(CLIENT_ID),
            read(CLIENT_SECRET_FILE),
            read(CLIENT_CERTIFICATE_FILE),
        )?;
        let login_origin = Url::parse(auth::LOGIN_ORIGIN).map_err(io::Error::other)?;
        let api_origin = Url::parse(client::API_ORIGIN).map_err(io::Error::other)?;
        let graph_origin = Url::parse(client::GRAPH_ORIGIN).map_err(io::Error::other)?;
        let defender = DefenderClient::new_with_graph(login_origin, api_origin, graph_origin)
            .map_err(|_| io::Error::other("no HTTPS client for Microsoft Defender for Endpoint"))?;
        Ok(Some(Arc::new(Self {
            workspace,
            tenant_id,
            credentials,
            defender,
        })))
    }

    /// Builds a connector targeting synthetic local HTTP token and API origins for tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture(
        workspace: &str,
        tenant_id: &str,
        client_id: &str,
        token_origin: Url,
        api_origin: Url,
        credentials: FixtureCredentials,
    ) -> Arc<Self> {
        let credentials = match credentials {
            FixtureCredentials::ClientSecret(file) => Credentials::ClientSecret {
                client_id: client_id.to_ascii_lowercase(),
                file,
            },
            FixtureCredentials::ClientCertificate(file) => Credentials::ClientCertificate {
                client_id: client_id.to_ascii_lowercase(),
                file,
            },
        };
        let defender = DefenderClient::new(token_origin, api_origin).unwrap();
        Arc::new(Self {
            workspace: workspace.to_owned(),
            tenant_id: tenant_id.to_ascii_lowercase(),
            credentials,
            defender,
        })
    }

    /// Same as [`Self::fixture`] with a custom exponential backoff base unit for fast 429 tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_with_backoff(
        workspace: &str,
        tenant_id: &str,
        client_id: &str,
        token_origin: Url,
        api_origin: Url,
        credentials: FixtureCredentials,
        backoff_unit: Duration,
    ) -> Arc<Self> {
        let credentials = match credentials {
            FixtureCredentials::ClientSecret(file) => Credentials::ClientSecret {
                client_id: client_id.to_ascii_lowercase(),
                file,
            },
            FixtureCredentials::ClientCertificate(file) => Credentials::ClientCertificate {
                client_id: client_id.to_ascii_lowercase(),
                file,
            },
        };
        let defender = DefenderClient::new(token_origin, api_origin)
            .unwrap()
            .with_backoff_unit(backoff_unit);
        Arc::new(Self {
            workspace: workspace.to_owned(),
            tenant_id: tenant_id.to_ascii_lowercase(),
            credentials,
            defender,
        })
    }
}

/// Who initiated a collection run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MicrosoftDefenderEndpointRunTrigger)]
pub enum RunTrigger {
    Scheduled,
    Manual,
}

/// Alias matching sibling connectors' trigger naming.
pub type Trigger = RunTrigger;

/// Why token acquisition failed before the Defender API could be called.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = MicrosoftDefenderEndpointRunFailure)]
pub enum Failure {
    CredentialUnreadable,
    NotRsaKey,
    ConsentMissing,
    TokenRefused,
    RateLimited,
    TokenUnavailable,
}

impl Failure {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CredentialUnreadable => "credential_unreadable",
            Self::NotRsaKey => "not_rsa_key",
            Self::ConsentMissing => "consent_missing",
            Self::TokenRefused => "token_refused",
            Self::RateLimited => "rate_limited",
            Self::TokenUnavailable => "token_unavailable",
        }
    }
}

/// Resolved test settings for every Microsoft Defender for Endpoint rule evaluated in one run.
#[derive(Clone, Debug)]
pub struct RuleSettings {
    pub sensor_coverage: test_settings::Settings,
    pub alerts_triaged: test_settings::Settings,
    pub asset_discovery: test_settings::Settings,
    pub incidents_handled: test_settings::Settings,
    pub edr_telemetry: test_settings::Settings,
    pub vuln_freshness: test_settings::Settings,
}

impl RuleSettings {
    /// Default resolved settings for all six Microsoft Defender for Endpoint rules.
    pub fn defaults() -> Self {
        Self {
            sensor_coverage: test_settings::Settings::defaults(rules::PARAMETERS.parameters),
            alerts_triaged: test_settings::Settings::defaults(
                alerts_triaged::PARAMETERS.parameters,
            ),
            asset_discovery: test_settings::Settings::defaults(
                asset_discovery::PARAMETERS.parameters,
            ),
            incidents_handled: test_settings::Settings::defaults(
                incidents_handled::PARAMETERS.parameters,
            ),
            edr_telemetry: test_settings::Settings::defaults(edr_telemetry::PARAMETERS.parameters),
            vuln_freshness: test_settings::Settings::defaults(
                vuln_freshness::PARAMETERS.parameters,
            ),
        }
    }

    /// Default settings for the five companion rules with custom settings for `sensor-coverage`.
    pub fn with_sensor_coverage(sensor_coverage: test_settings::Settings) -> Self {
        Self {
            sensor_coverage,
            ..Self::defaults()
        }
    }

    /// Resolves operator and default test settings for all six rules in `workspace`.
    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        let sensor_coverage =
            test_settings::resolve(connection, workspace, &rules::PARAMETERS).await?;
        let alerts_triaged =
            test_settings::resolve(connection, workspace, &alerts_triaged::PARAMETERS).await?;
        let asset_discovery =
            test_settings::resolve(connection, workspace, &asset_discovery::PARAMETERS).await?;
        let incidents_handled =
            test_settings::resolve(connection, workspace, &incidents_handled::PARAMETERS).await?;
        let edr_telemetry =
            test_settings::resolve(connection, workspace, &edr_telemetry::PARAMETERS).await?;
        let vuln_freshness =
            test_settings::resolve(connection, workspace, &vuln_freshness::PARAMETERS).await?;
        Ok(Self {
            sensor_coverage,
            alerts_triaged,
            asset_discovery,
            incidents_handled,
            edr_telemetry,
            vuln_freshness,
        })
    }
}

/// Observed inputs, receipt, and computed health for one run prior to database persistence.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub test_settings: test_settings::Settings,
    pub rule_settings: RuleSettings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub graph_failure: Option<Failure>,
    pub health: HealthChange,
}

impl Collected {
    /// Builds connector-contract [`CheckResult`] records for every evaluated rule in this run
    /// (primary sensor-coverage first, followed by the five companion rules).
    pub fn check_results(&self, workspace: &str, tenant_id: &str) -> Vec<CheckResult> {
        let mut results = Vec::with_capacity(ALL_RULES.len());
        results.push(rules::result(
            workspace,
            tenant_id,
            &self.receipt.inputs,
            &self.receipt.assessment,
            &self.rule_settings.sensor_coverage,
            self.started_at,
        ));
        if let Some(sub) = &self.receipt.alerts_triaged {
            results.push(alerts_triaged::result(
                workspace,
                tenant_id,
                &sub.inputs,
                &sub.assessment,
                &self.rule_settings.alerts_triaged,
                self.started_at,
            ));
        }
        if let Some(sub) = &self.receipt.asset_discovery {
            results.push(asset_discovery::result(
                workspace,
                tenant_id,
                &sub.inputs,
                &sub.assessment,
                &self.rule_settings.asset_discovery,
                self.started_at,
            ));
        }
        if let Some(sub) = &self.receipt.incidents_handled {
            results.push(incidents_handled::result(
                workspace,
                tenant_id,
                &sub.inputs,
                &sub.assessment,
                &self.rule_settings.incidents_handled,
                self.started_at,
            ));
        }
        if let Some(sub) = &self.receipt.edr_telemetry {
            results.push(edr_telemetry::result(
                workspace,
                tenant_id,
                &sub.inputs,
                &sub.assessment,
                &self.rule_settings.edr_telemetry,
                self.started_at,
            ));
        }
        if let Some(sub) = &self.receipt.vuln_freshness {
            results.push(vuln_freshness::result(
                workspace,
                tenant_id,
                &sub.inputs,
                &sub.assessment,
                &self.rule_settings.vuln_freshness,
                self.started_at,
            ));
        }
        results
    }
}

/// Persisted summary returned after a run is recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunSummary {
    pub run_id: i64,
    pub check_id: String,
    pub outcome: Outcome,
    pub complete: bool,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

fn map_auth_error(auth_error: AuthError) -> (Failure, SourceError) {
    match auth_error {
        AuthError::Unreadable => (Failure::CredentialUnreadable, SourceError::Authentication),
        AuthError::NotRsaKey => (Failure::NotRsaKey, SourceError::Authentication),
        AuthError::ConsentMissing => (Failure::ConsentMissing, SourceError::ConsentMissing),
        AuthError::Refused => (Failure::TokenRefused, SourceError::Authentication),
        AuthError::RateLimited => (Failure::RateLimited, SourceError::RateLimited),
        AuthError::Unavailable => (Failure::TokenUnavailable, SourceError::Unavailable),
        AuthError::ResponseTooLarge => (Failure::TokenUnavailable, SourceError::ResponseTooLarge),
    }
}

fn is_permission_error(error: Option<SourceError>) -> bool {
    matches!(
        error,
        Some(
            SourceError::ConsentMissing
                | SourceError::PermissionDenied
                | SourceError::WrongAudience
        )
    )
}

fn push_unique_permission(list: &mut Vec<String>, permission: &'static str) {
    if !list.iter().any(|existing| existing == permission) {
        list.push(permission.to_owned());
    }
}

fn reason_priority(reason: CoverageReason) -> u8 {
    match reason {
        CoverageReason::MissingPermission => 0,
        CoverageReason::OutOfLicence => 1,
        CoverageReason::RateLimit => 2,
        CoverageReason::PaginationGap => 3,
        CoverageReason::SourceUnavailable => 4,
        _ => 5,
    }
}

fn run_health_all(
    receipt: &Receipt,
    defender_failure: Option<Failure>,
    graph_failure: Option<Failure>,
    hunting_auth_error: Option<SourceError>,
    require_authenticated_network_scans: Option<bool>,
) -> HealthChange {
    let mut degraded_reason: Option<CoverageReason> = None;
    let mut record_degraded = |reason: CoverageReason| {
        degraded_reason = match degraded_reason {
            None => Some(reason),
            Some(current) if reason_priority(reason) < reason_priority(current) => Some(reason),
            Some(current) => Some(current),
        };
    };

    for failure in [defender_failure, graph_failure].into_iter().flatten() {
        match failure {
            Failure::CredentialUnreadable | Failure::NotRsaKey | Failure::TokenRefused => {
                return HealthChange {
                    state: HealthState::Revoked,
                    reason: None,
                };
            }
            Failure::ConsentMissing => record_degraded(CoverageReason::MissingPermission),
            Failure::RateLimited => record_degraded(CoverageReason::RateLimit),
            Failure::TokenUnavailable => record_degraded(CoverageReason::SourceUnavailable),
        }
    }

    let mut endpoint_errors: Vec<SourceError> = Vec::new();
    if let Some(err) = hunting_auth_error
        && matches!(err, SourceError::Unauthorized | SourceError::Authentication)
    {
        endpoint_errors.push(err);
    }
    if let Some(err) = receipt.inputs.machines_error {
        endpoint_errors.push(err);
    }
    if let Some(sub) = &receipt.vuln_freshness {
        if let Some(err) = sub.inputs.software_vulnerabilities_error {
            endpoint_errors.push(err);
        }
        if let Some(err) = sub.inputs.vulnerabilities_error {
            endpoint_errors.push(err);
        }
    }
    if let Some(sub) = &receipt.alerts_triaged
        && let Some(err) = sub.inputs.alerts_error
    {
        endpoint_errors.push(err);
    }
    if let Some(sub) = &receipt.incidents_handled
        && let Some(err) = sub.inputs.incidents_error
    {
        endpoint_errors.push(err);
    }
    if let Some(sub) = &receipt.asset_discovery {
        if let Some(err) = sub.inputs.scan_definitions_error
            && (matches!(err, SourceError::Unauthorized | SourceError::Authentication)
                || require_authenticated_network_scans != Some(false))
        {
            endpoint_errors.push(err);
        }
        for def in &sub.inputs.scan_definitions {
            if let Some(err) = def.history_error
                && (matches!(err, SourceError::Unauthorized | SourceError::Authentication)
                    || require_authenticated_network_scans != Some(false))
            {
                endpoint_errors.push(err);
            }
        }
    }

    for err in endpoint_errors {
        if matches!(err, SourceError::Unauthorized | SourceError::Authentication) {
            return HealthChange {
                state: HealthState::Revoked,
                reason: None,
            };
        }
        record_degraded(rules::coverage_reason(err));
    }

    match degraded_reason {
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

/// Executes one Defender collection against the HTTP endpoints without touching the database,
/// using `settings` for `sensor-coverage` and default settings for the companion rules.
pub async fn observe(
    config: &Config,
    roster: Option<device_roster::Recorded>,
    settings: &test_settings::Settings,
    deadline: tokio::time::Instant,
) -> Collected {
    let all_settings = RuleSettings::with_sensor_coverage(settings.clone());
    observe_all(config, roster, &all_settings, deadline).await
}

/// Executes one full six-rule Defender + Microsoft Graph collection against the HTTP endpoints
/// without touching the database.
pub async fn observe_all(
    config: &Config,
    roster: Option<device_roster::Recorded>,
    settings: &RuleSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now();
    let sensor_settings =
        rules::Settings::from_test_settings(&settings.sensor_coverage).unwrap_or_default();
    let alerts_settings =
        alerts_triaged::Settings::from_test_settings(&settings.alerts_triaged).unwrap_or_default();
    let asset_settings = asset_discovery::Settings::from_test_settings(&settings.asset_discovery)
        .unwrap_or_default();
    let incidents_settings =
        incidents_handled::Settings::from_test_settings(&settings.incidents_handled)
            .unwrap_or_default();
    let telemetry_settings =
        edr_telemetry::Settings::from_test_settings(&settings.edr_telemetry).unwrap_or_default();
    let vuln_settings =
        vuln_freshness::Settings::from_test_settings(&settings.vuln_freshness).unwrap_or_default();

    let (
        defender_failure,
        defender_auth_error,
        machines,
        machines_error,
        scan_definitions,
        scan_definitions_error,
        software_vulnerabilities,
        software_vulnerabilities_error,
        vulnerabilities_queried_since,
        vulnerabilities,
        vulnerabilities_error,
    ) = match config
        .defender
        .token(&config.tenant_id, &config.credentials, deadline)
        .await
    {
        Ok(token) => {
            let listing = config.defender.machines(&token, deadline).await;
            let scans = config
                .defender
                .authenticated_scan_definitions(&token, deadline)
                .await;
            let sw_vulns = config
                .defender
                .software_vulnerabilities_by_machine(&token, deadline)
                .await;
            let (queried_since, recent_vulns, recent_vulns_err) = if let Some(days) =
                vuln_freshness::max_db_age_days(&settings.vuln_freshness)
                && days >= 1
                && let Some(window) = ChronoDuration::try_days(i64::from(days))
                && let Some(cutoff) = started_at.checked_sub_signed(window)
            {
                let recent = config
                    .defender
                    .recent_vulnerabilities(&token, cutoff, deadline)
                    .await;
                (Some(cutoff), recent.items, recent.error)
            } else {
                (None, Vec::new(), None)
            };
            (
                None,
                None,
                listing.items,
                listing.error,
                scans.items,
                scans.error,
                sw_vulns.summary,
                sw_vulns.error,
                queried_since,
                recent_vulns,
                recent_vulns_err,
            )
        }
        Err(auth_error) => {
            let (failure, source_error) = map_auth_error(auth_error);
            (
                Some(failure),
                Some(auth_error),
                Vec::new(),
                Some(source_error),
                Vec::new(),
                Some(source_error),
                None,
                Some(source_error),
                None,
                Vec::new(),
                None,
            )
        }
    };

    let mut graph_failure: Option<Failure> = None;
    let mut alerts = Vec::new();
    let mut alerts_error = None;
    let mut incidents = Vec::new();
    let mut incidents_error = None;
    let expand_alerts = incidents_settings.mde_only_incidents;
    let mut hunting_device_info = None;
    let mut kb_last_modified = None;
    let mut hunting_permission_granted = None;
    let mut hunting_auth_error: Option<SourceError> = None;

    // Only attempt a separate Graph token when Defender token succeeded OR failed solely due to
    // per-resource missing admin consent. Global credential / token-endpoint failures apply to
    // both audiences and should not issue a duplicate failing request.
    let should_request_graph =
        defender_auth_error.is_none() || defender_auth_error == Some(AuthError::ConsentMissing);
    if should_request_graph {
        match config
            .defender
            .graph_token(&config.tenant_id, &config.credentials, deadline)
            .await
        {
            Ok(graph_token) => {
                let alerts_listing = config.defender.alerts_v2(&graph_token, deadline).await;
                alerts = alerts_listing.items;
                alerts_error = alerts_listing.error;

                let incidents_listing = config
                    .defender
                    .incidents(&graph_token, expand_alerts, deadline)
                    .await;
                incidents = incidents_listing.items;
                incidents_error = incidents_listing.error;

                // Optional advanced hunting telemetry (`ThreatHunting.Read.All`): best-effort
                // enrichment; 403/404/429/5xx never degrades connector health or blocks any check,
                // while HTTP 401 (`Unauthorized`/`Authentication`) still surfaces as `Revoked`.
                let device_hunting = config
                    .defender
                    .run_hunting_device_info(
                        &graph_token,
                        asset_settings.max_discovery_age_days,
                        deadline,
                    )
                    .await;
                let tvm_hunting = config
                    .defender
                    .run_hunting_tvm_kb(&graph_token, deadline)
                    .await;
                hunting_device_info = device_hunting.value;
                kb_last_modified = tvm_hunting.value;
                hunting_auth_error = device_hunting.auth_error.or(tvm_hunting.auth_error);
                hunting_permission_granted = match (
                    device_hunting.permission_granted,
                    tvm_hunting.permission_granted,
                ) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    _ => None,
                };
            }
            Err(auth_error) => {
                let (failure, source_error) = map_auth_error(auth_error);
                graph_failure = Some(failure);
                alerts_error = Some(source_error);
                incidents_error = Some(source_error);
                if auth_error == AuthError::ConsentMissing {
                    hunting_permission_granted = Some(false);
                }
            }
        }
    } else if let Some(auth_error) = defender_auth_error {
        let (_, source_error) = map_auth_error(auth_error);
        alerts_error = Some(source_error);
        incidents_error = Some(source_error);
    }

    let observed_at = Utc::now().max(started_at);

    let mut sensor_missing_permissions = Vec::new();
    if is_permission_error(machines_error) {
        push_unique_permission(
            &mut sensor_missing_permissions,
            rules::MACHINE_READ_ALL_PERMISSION,
        );
    }
    let sensor_inputs = Inputs {
        observed_at,
        roster: roster.clone(),
        machines: machines.clone(),
        machines_error,
        missing_permissions: sensor_missing_permissions,
    };

    let mut alerts_missing_permissions = Vec::new();
    if is_permission_error(alerts_error) {
        push_unique_permission(
            &mut alerts_missing_permissions,
            rules::SECURITY_ALERT_READ_ALL_PERMISSION,
        );
    }
    let alerts_inputs = alerts_triaged::Inputs {
        observed_at,
        alerts,
        alerts_error,
        incidents: incidents_error.is_none().then(|| incidents.clone()),
        missing_permissions: alerts_missing_permissions,
    };

    let require_scans = asset_settings.require_authenticated_network_scans;
    let scan_permission_denied = require_scans != Some(false)
        && (is_permission_error(scan_definitions_error)
            || scan_definitions
                .iter()
                .any(|def| is_permission_error(def.history_error)));
    let mut asset_missing_permissions = Vec::new();
    if is_permission_error(machines_error) || scan_permission_denied {
        push_unique_permission(
            &mut asset_missing_permissions,
            rules::MACHINE_READ_ALL_PERMISSION,
        );
    }
    let asset_inputs = asset_discovery::Inputs {
        observed_at,
        machines: machines.clone(),
        machines_error,
        scan_definitions,
        scan_definitions_error,
        hunting_device_info,
        missing_permissions: asset_missing_permissions,
    };

    let mut incidents_missing_permissions = Vec::new();
    if is_permission_error(incidents_error) {
        push_unique_permission(
            &mut incidents_missing_permissions,
            rules::SECURITY_INCIDENT_READ_ALL_PERMISSION,
        );
    }
    let incidents_inputs = incidents_handled::Inputs {
        observed_at,
        incidents,
        incidents_error,
        alerts_expanded: expand_alerts,
        missing_permissions: incidents_missing_permissions,
    };

    let mut telemetry_missing_permissions = Vec::new();
    if is_permission_error(machines_error) {
        push_unique_permission(
            &mut telemetry_missing_permissions,
            rules::MACHINE_READ_ALL_PERMISSION,
        );
    }
    let telemetry_inputs = edr_telemetry::Inputs {
        observed_at,
        roster,
        machines: machines.clone(),
        machines_error,
        missing_permissions: telemetry_missing_permissions,
    };

    let mut vuln_missing_permissions = Vec::new();
    if is_permission_error(machines_error) {
        push_unique_permission(
            &mut vuln_missing_permissions,
            rules::MACHINE_READ_ALL_PERMISSION,
        );
    }
    if is_permission_error(software_vulnerabilities_error)
        || is_permission_error(vulnerabilities_error)
    {
        push_unique_permission(
            &mut vuln_missing_permissions,
            rules::VULNERABILITY_READ_ALL_PERMISSION,
        );
    }
    let vuln_inputs = vuln_freshness::Inputs {
        observed_at,
        machines,
        machines_error,
        software_vulnerabilities,
        software_vulnerabilities_error,
        vulnerabilities_queried_since,
        vulnerabilities,
        vulnerabilities_error,
        kb_last_modified,
        missing_permissions: vuln_missing_permissions,
    };

    let mut receipt = Receipt::new(sensor_inputs, sensor_settings);
    receipt.alerts_triaged = Some(alerts_triaged::Receipt::new(alerts_inputs, alerts_settings));
    receipt.asset_discovery = Some(asset_discovery::Receipt::new(asset_inputs, asset_settings));
    receipt.incidents_handled = Some(incidents_handled::Receipt::new(
        incidents_inputs,
        incidents_settings,
    ));
    receipt.edr_telemetry = Some(edr_telemetry::Receipt::new(
        telemetry_inputs,
        telemetry_settings,
    ));
    receipt.vuln_freshness = Some(vuln_freshness::Receipt::new(vuln_inputs, vuln_settings));
    receipt.hunting_permission_granted = hunting_permission_granted;
    receipt.graph_failure = graph_failure;

    let failure = defender_failure;
    let health = run_health_all(
        &receipt,
        defender_failure,
        graph_failure,
        hunting_auth_error,
        require_scans,
    );

    Collected {
        started_at,
        test_settings: settings.sensor_coverage.clone(),
        rule_settings: settings.clone(),
        receipt,
        failure,
        graph_failure,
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

/// Deadline for a run taking a fresh schedule lease.
pub fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(u64::from(LEASE_SECONDS.unsigned_abs()))
}

/// Lease token fencing concurrent runs on the workspace's schedule row.
#[derive(Clone, Debug)]
pub struct Claim {
    workspace: String,
    fence: i64,
}

/// Whether a run finished without a connection or provider gap across all recorded rules.
/// A check left undecided only by an unset test setting does not mark the run incomplete.
pub(crate) fn run_complete(collected: &Collected, check_results: &[CheckResult]) -> bool {
    collected.failure.is_none()
        && collected.graph_failure.is_none()
        && check_results
            .iter()
            .all(|result| result.collection().coverage.complete_for_connection())
}

/// Persists a collected Defender run inside the caller's transaction: connector-contract check
/// records for all six rules, connection health transition, full receipt row, and manual-run
/// Activity event. Refuses to record if the connector was disconnected while the run executed.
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
    let check_results = collected.check_results(&config.workspace, &config.tenant_id);
    let primary = check_results.first().ok_or(RunError::Store)?;
    let check_id = store::record(connection, &config.workspace, primary).await?;
    for companion in check_results.iter().skip(1) {
        store::record(connection, &config.workspace, companion).await?;
    }
    health::record_change(connection, &config.workspace, PROVIDER, collected.health).await?;
    let complete = run_complete(&collected, &check_results);
    let receipt = &collected.receipt;
    let run_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO microsoft_defender_endpoint_runs (
             workspace_id, tenant_id, trigger, requested_by_member_id, started_at,
             finished_at, outcome, complete, failure, check_id, receipt
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(&config.tenant_id)
    .bind(match trigger {
        RunTrigger::Scheduled => "scheduled",
        RunTrigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(receipt.inputs.observed_at)
    .bind(primary.outcome().as_str())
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
        run_id,
        check_id,
        outcome: receipt.assessment.outcome,
        complete,
        failure: collected.failure,
        health: collected.health,
    })
}

/// Runs one collection against Microsoft Defender for Endpoint within `deadline` and records the
/// result only if `claim` is still the newest fence. Always releases its own lease.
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
        if connector_inventory::collection_state(&mut connection, &config.workspace, PROVIDER, true)
            .await?
            == CollectionState::Disconnected
        {
            return Err(RunError::Disconnected);
        }
        let settings = RuleSettings::resolve(&mut connection, &config.workspace).await?;
        let roster = device_roster::latest(&mut connection, &config.workspace).await?;
        drop(connection);
        let collected = observe_all(config, roster, &settings, deadline).await;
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
            tracing::error!("Microsoft Defender for Endpoint run lease could not be released");
        }
    }
    recorded
}

/// Executes an operator-triggered manual run under `claim`.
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

/// Executes a scheduled run under `claim`.
pub async fn run_scheduled(
    pool: &PgPool,
    config: &Config,
    claim: &Claim,
    deadline: tokio::time::Instant,
) -> Result<RunSummary, RunError> {
    run(pool, config, claim, deadline, RunTrigger::Scheduled, None).await
}

/// Runs [`run`] and logs non-fatal operational failures without interrupting the schedule.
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
                "Microsoft Defender for Endpoint run outlived its lease and was superseded; it recorded nothing"
            );
        }
        Err(RunError::Store) => {
            tracing::error!("Microsoft Defender for Endpoint run could not be recorded");
        }
    }
}

/// Whether the latest run recorded for `workspace` and `tenant_id` decided the test (`passed` or
/// `failed`) and still replays to a decided outcome under current resolved `settings`. False
/// before any run for that tenant.
pub async fn latest_run_decided(
    connection: &mut PgConnection,
    workspace: &str,
    tenant_id: &str,
    settings: &test_settings::Settings,
) -> Result<bool, sqlx::Error> {
    if !settings.conforms(rules::PARAMETERS.parameters) {
        return Ok(false);
    }
    let Some(rule_settings) = rules::Settings::from_test_settings(settings) else {
        return Ok(false);
    };
    let row = sqlx::query_as::<_, (String, Json<Receipt>)>(
        "SELECT outcome, receipt FROM microsoft_defender_endpoint_runs
         WHERE workspace_id = $1 AND tenant_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(tenant_id)
    .fetch_optional(connection)
    .await?;
    let Some((outcome, Json(receipt))) = row else {
        return Ok(false);
    };
    if !matches!(outcome.as_str(), "passed" | "failed") {
        return Ok(false);
    }
    Ok(matches!(
        receipt.replay(&rule_settings).outcome,
        Outcome::Passed | Outcome::Failed
    ))
}

/// Whether the latest run recorded for `workspace` and `tenant_id` decided `rule_id` (`passed` or
/// `failed`) and still replays to a decided outcome under that rule's current resolved settings.
pub async fn rule_scope_decided(
    connection: &mut PgConnection,
    workspace: &str,
    tenant_id: &str,
    rule_id: &str,
) -> Result<bool, sqlx::Error> {
    if rule_id == rules::RULE.id {
        let resolved = test_settings::resolve(connection, workspace, &rules::PARAMETERS).await?;
        return latest_run_decided(connection, workspace, tenant_id, &resolved).await;
    }
    let Some(Json(receipt)) = sqlx::query_scalar::<_, Json<Receipt>>(
        "SELECT receipt FROM microsoft_defender_endpoint_runs
         WHERE workspace_id = $1 AND tenant_id = $2
         ORDER BY id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(tenant_id)
    .fetch_optional(&mut *connection)
    .await?
    else {
        return Ok(false);
    };

    if rule_id == alerts_triaged::RULE.id {
        let resolved =
            test_settings::resolve(connection, workspace, &alerts_triaged::PARAMETERS).await?;
        let Some(parsed) = alerts_triaged::Settings::from_test_settings(&resolved) else {
            return Ok(false);
        };
        let Some(sub) = receipt.alerts_triaged.as_ref() else {
            return Ok(false);
        };
        return Ok(
            matches!(sub.assessment.outcome, Outcome::Passed | Outcome::Failed)
                && matches!(
                    sub.replay(&parsed).outcome,
                    Outcome::Passed | Outcome::Failed
                ),
        );
    }
    if rule_id == asset_discovery::RULE.id {
        let resolved =
            test_settings::resolve(connection, workspace, &asset_discovery::PARAMETERS).await?;
        let Some(parsed) = asset_discovery::Settings::from_test_settings(&resolved) else {
            return Ok(false);
        };
        let Some(sub) = receipt.asset_discovery.as_ref() else {
            return Ok(false);
        };
        return Ok(
            matches!(sub.assessment.outcome, Outcome::Passed | Outcome::Failed)
                && matches!(
                    sub.replay(&parsed).outcome,
                    Outcome::Passed | Outcome::Failed
                ),
        );
    }
    if rule_id == incidents_handled::RULE.id {
        let resolved =
            test_settings::resolve(connection, workspace, &incidents_handled::PARAMETERS).await?;
        let Some(parsed) = incidents_handled::Settings::from_test_settings(&resolved) else {
            return Ok(false);
        };
        let Some(sub) = receipt.incidents_handled.as_ref() else {
            return Ok(false);
        };
        return Ok(
            matches!(sub.assessment.outcome, Outcome::Passed | Outcome::Failed)
                && matches!(
                    sub.replay(&parsed).outcome,
                    Outcome::Passed | Outcome::Failed
                ),
        );
    }
    if rule_id == edr_telemetry::RULE.id {
        let resolved =
            test_settings::resolve(connection, workspace, &edr_telemetry::PARAMETERS).await?;
        let Some(parsed) = edr_telemetry::Settings::from_test_settings(&resolved) else {
            return Ok(false);
        };
        let Some(sub) = receipt.edr_telemetry.as_ref() else {
            return Ok(false);
        };
        return Ok(
            matches!(sub.assessment.outcome, Outcome::Passed | Outcome::Failed)
                && matches!(
                    sub.replay(&parsed).outcome,
                    Outcome::Passed | Outcome::Failed
                ),
        );
    }
    if rule_id == vuln_freshness::RULE.id {
        let resolved =
            test_settings::resolve(connection, workspace, &vuln_freshness::PARAMETERS).await?;
        let Some(parsed) = vuln_freshness::Settings::from_test_settings(&resolved) else {
            return Ok(false);
        };
        let Some(sub) = receipt.vuln_freshness.as_ref() else {
            return Ok(false);
        };
        return Ok(
            matches!(sub.assessment.outcome, Outcome::Passed | Outcome::Failed)
                && matches!(
                    sub.replay(&parsed).outcome,
                    Outcome::Passed | Outcome::Failed
                ),
        );
    }
    Ok(false)
}

/// Enabled schedule cadence in hours for `workspace`, if any.
pub async fn interval_hours(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar::<_, i32>(
        "SELECT interval_hours FROM microsoft_defender_endpoint_check_schedules
         WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
}

const TAKE: &str = "claim_fence = microsoft_defender_endpoint_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims a due scheduled run for `workspace`, advancing `next_due_at` by one interval.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE microsoft_defender_endpoint_check_schedules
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

/// Claims the lease for a manual run in the caller's transaction; returns `None` while another
/// run holds an active lease.
pub async fn claim_now(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<Claim>, sqlx::Error> {
    Ok(sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO microsoft_defender_endpoint_check_schedules
             (workspace_id, lease_until, claim_fence)
         VALUES ($2, statement_timestamp() + make_interval(secs => $1), 1)
         ON CONFLICT (workspace_id) DO UPDATE SET {TAKE}
         WHERE microsoft_defender_endpoint_check_schedules.lease_until IS NULL
            OR microsoft_defender_endpoint_check_schedules.lease_until <= statement_timestamp()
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
        "SELECT true FROM microsoft_defender_endpoint_check_schedules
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
        "UPDATE microsoft_defender_endpoint_check_schedules SET lease_until = NULL
         WHERE workspace_id = $1 AND claim_fence = $2",
    )
    .bind(&claim.workspace)
    .bind(claim.fence)
    .execute(connection)
    .await?;
    Ok(())
}

/// Background scheduler polling at [`POLL_INTERVAL`] and running due checks while connected.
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
                tracing::error!(
                    "Microsoft Defender for Endpoint connection state could not be read"
                );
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
            Err(_) => {
                tracing::error!("Microsoft Defender for Endpoint schedule could not be read");
            }
        }
    }
}

#[cfg(test)]
mod tests;
