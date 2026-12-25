//! PagerDuty connector: a read-only REST API v2 client (supporting both Read-only General Access
//! API key files and Scoped OAuth 2.0 Private Apps across US and EU service regions) lists
//! services, escalation policies, schedules, active on-calls, and users, evaluating service
//! on-call coverage on demand and on the schedule an operator enables. Every run keeps a full
//! receipt that replays offline.

pub mod auth;
pub mod client;
pub mod routes;
pub mod rules;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use std::{fmt, io, path::PathBuf, sync::Arc, time::Duration};

use chrono::{DateTime, Duration as ChronoDuration, SubsecRound, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
#[cfg(any(test, feature = "test-support"))]
use url::Url;
use utoipa::ToSchema;

use self::{
    auth::{
        API_KEY_FILE, AuthHeader, AuthMode, CLIENT_ID, CLIENT_SECRET_FILE, CORE_OAUTH_SCOPES,
        Credentials, EU_API_ORIGIN, OAUTH_TOKEN_ORIGIN, REGION, Region, SCOPE_AUDIT_RECORDS,
        SCOPE_ESCALATION_POLICIES, SCOPE_INCIDENT_REVIEWS, SCOPE_INCIDENTS, SCOPE_ONCALLS,
        SCOPE_PRIORITIES, SCOPE_SCHEDULES, SCOPE_SERVICES, SCOPE_USERS, SUBDOMAIN, SecretValue,
        TokenFailure, US_API_ORIGIN, WORKSPACE, is_official_origin, oauth_token_origin,
        valid_client_id, valid_subdomain,
    },
    client::PagerdutyClient,
    rules::{Inputs, Outcome, Receipt, RuleSettings, SourceError},
};
use crate::{
    access,
    config::{invalid_setting, setting},
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Provider,
        health::{self, HealthChange, HealthState},
        schedule::{LEASE_SECONDS, POLL_INTERVAL, release_unrecorded},
        store,
    },
    connector_inventory::{self, CollectionState, SecretReference},
};

pub use self::{
    auth::SETTINGS,
    rules::{
        AUDIT_TRAIL, CATALOG, CATALOG_AUDIT_TRAIL, CATALOG_INCIDENT_TIMINGS,
        CATALOG_POST_INCIDENT_REVIEWS, CATALOG_SERVICE_ONCALL_COVERAGE, INCIDENT_TIMINGS, JUDGE,
        JUDGE_AUDIT_TRAIL, JUDGE_INCIDENT_TIMINGS, JUDGE_POST_INCIDENT_REVIEWS,
        JUDGE_SERVICE_ONCALL_COVERAGE, JUDGES, PARAMETER_INPUTS, PARAMETERS, POST_INCIDENT_REVIEWS,
        RULE, RULES, SERVICE_ONCALL_COVERAGE,
    },
};

/// Connector provider identity for PagerDuty.
pub const PROVIDER: Provider = Provider::Pagerduty;
/// Collector version recorded on every contract check run.
pub const COLLECTOR_VERSION: &str = rules::COLLECTOR_VERSION;

/// The Activity event recorded when an operator triggers a manual PagerDuty run.
pub const COLLECTED: &str = "pagerduty_collected";

/// Deployment settings for one workspace's PagerDuty connection. Credential files are read fresh
/// at run time so rotation requires no restart; neither file paths nor secrets ever print in
/// `Debug`.
pub struct Config {
    workspace: String,
    region: Region,
    subdomain: Option<String>,
    credentials: Credentials,
    client: PagerdutyClient,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("workspace", &self.workspace)
            .field("region", &self.region)
            .field("subdomain", &self.subdomain)
            .field("auth_mode", &self.credentials.mode())
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Only accept the account subdomain returned by the authenticated regional API.
    pub async fn verified_account(&self) -> Option<String> {
        self.account_for(self.active_credential().await?).await
    }

    fn secret_setting(&self) -> &'static str {
        match self.credentials {
            Credentials::ApiKey { .. } => API_KEY_FILE,
            Credentials::OauthApp { .. } => CLIENT_SECRET_FILE,
        }
    }

    async fn active_credential(&self) -> Option<SecretValue> {
        open_compliance_connectors::saved_settings::credential(
            Provider::Pagerduty,
            self.secret_setting(),
            self.credentials.file_path(),
            SecretValue::new,
        )
        .await
    }

    pub async fn accepts_replacement(
        &self,
        candidate: &open_compliance_connectors::saved_settings::Candidate<'_>,
        expected: &str,
    ) -> bool {
        let Some(secret) = candidate
            .get(self.secret_setting())
            .and_then(SecretValue::new)
        else {
            return false;
        };
        self.account_for(secret).await.as_deref() == Some(expected)
    }

    async fn account_for(&self, secret: SecretValue) -> Option<String> {
        let until = deadline();
        let auth = match &self.credentials {
            Credentials::ApiKey { .. } => AuthHeader::from_api_key(&secret)?,
            Credentials::OauthApp {
                subdomain,
                client_id,
                ..
            } => {
                self.client
                    .core_oauth_token(self.region, subdomain, client_id, &secret, until)
                    .await
                    .ok()?
                    .header
            }
        };
        let url = self.region.api_origin().join("/users?limit=1").ok()?;
        let bytes = self.client.get_json_bytes(url, &auth, until).await.ok()?;
        let data: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        let page = url::Url::parse(data.pointer("/users/0/html_url")?.as_str()?).ok()?;
        let name = page.domain()?.split('.').next()?;
        if !valid_subdomain(name)
            || self.subdomain().is_some_and(|expected| expected != name)
            || page.origin().ascii_serialization() != self.region.web_origin(name)
        {
            return None;
        }
        Some(page.domain()?.to_owned())
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub const fn region(&self) -> Region {
        self.region
    }

    pub fn subdomain(&self) -> Option<&str> {
        self.subdomain.as_deref()
    }

    pub const fn auth_mode(&self) -> AuthMode {
        self.credentials.mode()
    }

    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// Canonical PagerDuty account target identifier (`https://<subdomain>.pagerduty.com`,
    /// `https://<subdomain>.eu.pagerduty.com`, or the regional REST API origin when no subdomain
    /// label is configured).
    pub fn target_id(&self) -> String {
        match self.subdomain.as_deref() {
            Some(subdomain) => self.region.web_origin(subdomain),
            None => auth::canonical_origin(&self.region.api_origin()),
        }
    }

    /// Human-readable target display name for contract checks.
    pub fn target_name(&self) -> String {
        match self.subdomain.as_deref() {
            Some(subdomain) => format!("PagerDuty ({subdomain}, {})", self.region.display_label()),
            None => format!("PagerDuty ({})", self.region.display_label()),
        }
    }

    /// Connector inventory secret reference for this deployment bootstrap (internal only; never
    /// emitted over HTTP or in logs).
    pub fn secret_reference(&self) -> SecretReference {
        SecretReference::file(self.credentials.file_path_string())
    }

    /// Reads deployment settings at startup. Returns `Ok(None)` when none of the PagerDuty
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
                "the PagerDuty connector is unavailable in public demo mode",
            ));
        }
        if !shared_oidc {
            return Err(io::Error::other(
                "configure shared OIDC sign-in before enabling the PagerDuty connector",
            ));
        }
        let workspace = read(WORKSPACE)
            .filter(|id| crate::valid_id(id) && id != access::DEMO_WORKSPACE)
            .ok_or_else(|| {
                invalid_setting(WORKSPACE, "must name the workspace that owns the connector")
            })?;

        let region = match read(REGION) {
            None => Region::Us,
            Some(raw) => Region::parse(&raw)
                .ok_or_else(|| invalid_setting(REGION, "must be either \"us\" or \"eu\""))?,
        };

        let subdomain = match read(SUBDOMAIN) {
            None => None,
            Some(raw) => {
                let normalized = raw.trim().to_ascii_lowercase();
                if !valid_subdomain(&normalized) {
                    return Err(invalid_setting(
                        SUBDOMAIN,
                        "must be a valid PagerDuty account subdomain (lowercase letters, digits and hyphens)",
                    ));
                }
                Some(normalized)
            }
        };

        let api_key_raw = read(API_KEY_FILE);
        let client_id_raw = read(CLIENT_ID);
        let client_secret_raw = read(CLIENT_SECRET_FILE);

        let has_api_key = api_key_raw.is_some();
        let has_oauth = client_id_raw.is_some() || client_secret_raw.is_some();

        if has_api_key && has_oauth {
            return Err(io::Error::other(format!(
                "{API_KEY_FILE} and {CLIENT_ID}/{CLIENT_SECRET_FILE} are both set; configure either a Read-only API key file or a Scoped OAuth app, not both"
            )));
        }
        if !has_api_key && !has_oauth {
            return Err(io::Error::other(format!(
                "set {API_KEY_FILE} or both {CLIENT_ID} and {CLIENT_SECRET_FILE}"
            )));
        }

        let credentials = if let Some(raw_file) = api_key_raw {
            let file = raw_file.trim().to_owned();
            if file.is_empty() {
                return Err(invalid_setting(
                    API_KEY_FILE,
                    "must name the PagerDuty Read-only API key file on the server",
                ));
            }
            Credentials::ApiKey {
                file: PathBuf::from(file),
            }
        } else {
            let oauth_subdomain = subdomain.clone().ok_or_else(|| {
                invalid_setting(
                    SUBDOMAIN,
                    "is required when authenticating PagerDuty with Scoped OAuth",
                )
            })?;
            let client_id = client_id_raw
                .map(|id| id.trim().to_owned())
                .filter(|id| valid_client_id(id))
                .ok_or_else(|| {
                    invalid_setting(
                        CLIENT_ID,
                        "must be the PagerDuty Scoped OAuth app client ID with no whitespace",
                    )
                })?;
            let client_secret_file = client_secret_raw
                .map(|file| file.trim().to_owned())
                .filter(|file| !file.is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| {
                    invalid_setting(
                        CLIENT_SECRET_FILE,
                        "must name the PagerDuty OAuth client secret file on the server",
                    )
                })?;
            Credentials::OauthApp {
                subdomain: oauth_subdomain,
                client_id,
                client_secret_file,
            }
        };

        let api_origin = region.api_origin();
        let token_origin = oauth_token_origin();
        if !is_official_origin(&api_origin, &[US_API_ORIGIN, EU_API_ORIGIN])
            || !is_official_origin(&token_origin, &[OAUTH_TOKEN_ORIGIN])
        {
            return Err(io::Error::other(
                "PagerDuty production origins must be official HTTPS origins",
            ));
        }

        let client = PagerdutyClient::new(api_origin, token_origin)
            .map_err(|_| io::Error::other("no HTTPS client for PagerDuty"))?;

        Ok(Some(Arc::new(Self {
            workspace,
            region,
            subdomain,
            credentials,
            client,
        })))
    }

    /// A Read-only API key connector served from a local synthetic HTTP origin in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_api_key(
        workspace: &str,
        region: Region,
        subdomain: Option<&str>,
        api_origin: Url,
        api_key_file: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            region,
            subdomain: subdomain.map(str::to_owned),
            credentials: Credentials::ApiKey { file: api_key_file },
            client: PagerdutyClient::new(api_origin.clone(), api_origin).unwrap(),
        })
    }

    /// A Scoped OAuth connector served from local synthetic HTTP origins in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fixture_oauth(
        workspace: &str,
        region: Region,
        subdomain: &str,
        api_origin: Url,
        token_origin: Url,
        client_id: &str,
        client_secret_file: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            workspace: workspace.to_owned(),
            region,
            subdomain: Some(subdomain.to_owned()),
            credentials: Credentials::OauthApp {
                subdomain: subdomain.to_owned(),
                client_id: client_id.to_owned(),
                client_secret_file,
            },
            client: PagerdutyClient::new(api_origin, token_origin).unwrap(),
        })
    }
}

/// Who started a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PagerdutyRunTrigger)]
pub enum RunTrigger {
    Scheduled,
    Manual,
}

/// Why a run failed before reading PagerDuty resources.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = PagerdutyRunFailure)]
pub enum Failure {
    /// The API key or OAuth client secret file could not be read or held no usable secret.
    SecretUnreadable,
    /// PagerDuty refused the OAuth client credentials (invalid, revoked, or expired).
    TokenRefused,
    /// PagerDuty rate-limited OAuth token issuance beyond the retry budget.
    RateLimited,
    /// PagerDuty's OAuth token endpoint was unreachable or returned a transient error.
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
    pub service_coverage_check_id: String,
    pub service_coverage_outcome: Outcome,
    pub incident_timings_check_id: String,
    pub incident_timings_outcome: Outcome,
    pub post_incident_reviews_check_id: String,
    pub post_incident_reviews_outcome: Outcome,
    pub audit_trail_check_id: String,
    pub audit_trail_outcome: Outcome,
    pub complete: bool,
}

/// What one run read from PagerDuty before storing to PostgreSQL.
pub struct Collected {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub settings: RuleSettings,
    pub receipt: Receipt,
    pub failure: Option<Failure>,
    pub health: HealthChange,
}

fn mark_all_core_errors(inputs: &mut Inputs, error: SourceError) {
    inputs.services_error = Some(error);
    inputs.escalation_policies_error = Some(error);
    inputs.schedules_error = Some(error);
    inputs.oncalls_error = Some(error);
    inputs.users_error = Some(error);
    inputs.incidents_error = Some(error);
}

fn mark_all_errors(inputs: &mut Inputs, error: SourceError) {
    mark_all_core_errors(inputs, error);
    inputs.reviews_error = Some(error);
    inputs.action_items_error = Some(error);
    inputs.audit_records_error = Some(error);
}

fn record_missing_scope(inputs: &mut Inputs, scope: &str) {
    if !inputs
        .missing_scopes
        .iter()
        .any(|existing| existing == scope)
    {
        inputs.missing_scopes.push(scope.to_owned());
    }
}

fn scope_denied(denied_scopes: &[String], scope: &str) -> bool {
    denied_scopes.iter().any(|denied| denied == scope)
}

async fn fetch_core_resources(
    client: &PagerdutyClient,
    auth_header: &AuthHeader,
    denied_scopes: &[String],
    window_from: DateTime<Utc>,
    observed_at: DateTime<Utc>,
    deadline: tokio::time::Instant,
    inputs: &mut Inputs,
) {
    if scope_denied(denied_scopes, SCOPE_SERVICES) {
        inputs.services_error = Some(SourceError::ScopeDenied);
        record_missing_scope(inputs, SCOPE_SERVICES);
    } else {
        let services = client.services(auth_header, deadline).await;
        if services.error == Some(SourceError::ScopeDenied) {
            record_missing_scope(inputs, SCOPE_SERVICES);
        }
        inputs.services = services.items;
        inputs.services_error = services.error;

        if inputs.services_error == Some(SourceError::Authentication) {
            mark_all_errors(inputs, SourceError::Authentication);
            return;
        }
    }

    if scope_denied(denied_scopes, SCOPE_ESCALATION_POLICIES) {
        inputs.escalation_policies_error = Some(SourceError::ScopeDenied);
        record_missing_scope(inputs, SCOPE_ESCALATION_POLICIES);
    } else {
        let policies = client.escalation_policies(auth_header, deadline).await;
        if policies.error == Some(SourceError::ScopeDenied) {
            record_missing_scope(inputs, SCOPE_ESCALATION_POLICIES);
        }
        inputs.escalation_policies = policies.items;
        inputs.escalation_policies_error = policies.error;
    }

    if scope_denied(denied_scopes, SCOPE_SCHEDULES) {
        inputs.schedules_error = Some(SourceError::ScopeDenied);
        record_missing_scope(inputs, SCOPE_SCHEDULES);
    } else {
        let schedules = client.schedules(auth_header, deadline).await;
        if schedules.error == Some(SourceError::ScopeDenied) {
            record_missing_scope(inputs, SCOPE_SCHEDULES);
        }
        inputs.schedules = schedules.items;
        inputs.schedules_error = schedules.error;
    }

    if scope_denied(denied_scopes, SCOPE_ONCALLS) {
        inputs.oncalls_error = Some(SourceError::ScopeDenied);
        record_missing_scope(inputs, SCOPE_ONCALLS);
    } else {
        let oncalls = client.oncalls(auth_header, observed_at, deadline).await;
        if oncalls.error == Some(SourceError::ScopeDenied) {
            record_missing_scope(inputs, SCOPE_ONCALLS);
        }
        inputs.oncalls = oncalls.items;
        inputs.oncalls_error = oncalls.error;
    }

    if scope_denied(denied_scopes, SCOPE_USERS) {
        inputs.users_error = Some(SourceError::ScopeDenied);
        record_missing_scope(inputs, SCOPE_USERS);
    } else {
        let users = client.users(auth_header, deadline).await;
        if users.error == Some(SourceError::ScopeDenied) {
            record_missing_scope(inputs, SCOPE_USERS);
        }
        inputs.users = users.items;
        inputs.users_error = users.error;
    }

    if scope_denied(denied_scopes, SCOPE_INCIDENTS) {
        inputs.incidents_error = Some(SourceError::ScopeDenied);
        record_missing_scope(inputs, SCOPE_INCIDENTS);
    } else {
        let incidents = client
            .incidents(auth_header, window_from, observed_at, deadline)
            .await;
        if incidents.error == Some(SourceError::ScopeDenied) {
            record_missing_scope(inputs, SCOPE_INCIDENTS);
        }
        inputs.incidents = incidents.items;
        inputs.incidents_error = incidents.error;
    }

    // Also for a listing that broke off: an incident read before the gap can fail a test.
    let mut stopped = false;
    let mut denied = false;
    for incident in &mut inputs.incidents {
        let status_norm = incident.status.trim();
        let needs_logs = status_norm.eq_ignore_ascii_case("resolved")
            || (status_norm.eq_ignore_ascii_case("acknowledged")
                && incident.acknowledgements.is_empty());
        if !needs_logs {
            continue;
        }
        if !stopped && tokio::time::Instant::now() >= deadline {
            inputs.incident_logs_error = Some(SourceError::Unavailable);
            stopped = true;
        }
        if stopped {
            inputs.incident_logs_unread.insert(incident.id.clone());
            continue;
        }
        let logs = client
            .incident_log_entries(auth_header, &incident.id, deadline)
            .await;
        if let Some(error) = logs.error {
            denied |= error == SourceError::ScopeDenied;
            inputs.incident_logs_error = Some(error);
            inputs.incident_logs_unread.insert(incident.id.clone());
            // A gap in one incident's entries leaves the others readable.
            stopped = error != SourceError::PaginationGap;
            continue;
        }
        incident.log_acknowledged_at = logs
            .items
            .iter()
            .filter(|entry| client::is_acknowledge_log_entry(&entry.kind))
            .map(|entry| entry.created_at)
            .min();
        incident.log_resolved_at = logs
            .items
            .iter()
            .filter(|entry| client::is_resolve_log_entry(&entry.kind))
            .map(|entry| entry.created_at)
            .max();
    }
    if denied {
        record_missing_scope(inputs, SCOPE_INCIDENTS);
    }
}

async fn fetch_incident_reviews(
    client: &PagerdutyClient,
    auth_header: &AuthHeader,
    window_from: DateTime<Utc>,
    deadline: tokio::time::Instant,
    inputs: &mut Inputs,
) {
    let reviews = client
        .incident_reviews(auth_header, window_from, deadline)
        .await;
    if reviews.error == Some(SourceError::ScopeDenied) {
        record_missing_scope(inputs, SCOPE_INCIDENT_REVIEWS);
    }
    inputs.incident_reviews = reviews.items;
    inputs.reviews_error = reviews.error;

    if matches!(
        inputs.reviews_error,
        Some(SourceError::Authentication | SourceError::PlanNotIncluded | SourceError::ScopeDenied)
    ) {
        inputs.action_items_error = inputs.reviews_error;
    } else {
        let action_items = client
            .incident_review_action_items(auth_header, window_from, deadline)
            .await;
        if action_items.error == Some(SourceError::ScopeDenied) {
            record_missing_scope(inputs, SCOPE_INCIDENT_REVIEWS);
        }
        inputs.action_items = action_items.items;
        inputs.action_items_error = action_items.error;
    }
}

async fn fetch_oauth_incident_reviews(
    config: &Config,
    subdomain: &str,
    client_id: &str,
    secret: &auth::SecretValue,
    window_from: DateTime<Utc>,
    deadline: tokio::time::Instant,
    inputs: &mut Inputs,
) {
    match config
        .client
        .incident_reviews_oauth_token(config.region, subdomain, client_id, secret, deadline)
        .await
    {
        Ok(reviews_header) => {
            fetch_incident_reviews(
                &config.client,
                &reviews_header,
                window_from,
                deadline,
                inputs,
            )
            .await;
        }
        Err(TokenFailure::ScopeDenied) => {
            inputs.reviews_error = Some(SourceError::ScopeDenied);
            inputs.action_items_error = Some(SourceError::ScopeDenied);
            record_missing_scope(inputs, SCOPE_INCIDENT_REVIEWS);
        }
        Err(TokenFailure::Refused) => {
            inputs.reviews_error = Some(SourceError::Authentication);
            inputs.action_items_error = Some(SourceError::Authentication);
        }
        Err(TokenFailure::RateLimited) => {
            inputs.reviews_error = Some(SourceError::RateLimited);
            inputs.action_items_error = Some(SourceError::RateLimited);
        }
        Err(TokenFailure::Unavailable) => {
            inputs.reviews_error = Some(SourceError::Unavailable);
            inputs.action_items_error = Some(SourceError::Unavailable);
        }
        Err(TokenFailure::ResponseTooLarge) => {
            inputs.reviews_error = Some(SourceError::ResponseTooLarge);
            inputs.action_items_error = Some(SourceError::ResponseTooLarge);
        }
    }
}

/// Whether a run needs the account's priorities: a configured name is on none of its incidents, so
/// only PagerDuty can say whether the name exists.
fn needs_priorities(inputs: &Inputs, settings: &RuleSettings) -> bool {
    inputs.incidents_error.is_none()
        && inputs.reviews_error.is_none()
        && inputs.action_items_error.is_none()
        && !rules::priorities_no_incident_has(inputs, &settings.post_incident_reviews).is_empty()
}

async fn fetch_priorities(
    client: &PagerdutyClient,
    auth_header: &AuthHeader,
    deadline: tokio::time::Instant,
    inputs: &mut Inputs,
) {
    let priorities = client.priority_names(auth_header, deadline).await;
    match priorities.error {
        None => inputs.priority_names = Some(priorities.items),
        Some(error) => {
            if error == SourceError::ScopeDenied {
                record_missing_scope(inputs, SCOPE_PRIORITIES);
            }
            inputs.priorities_error = Some(error);
        }
    }
}

async fn fetch_oauth_priorities(
    config: &Config,
    subdomain: &str,
    client_id: &str,
    secret: &auth::SecretValue,
    deadline: tokio::time::Instant,
    inputs: &mut Inputs,
) {
    let error = match config
        .client
        .priorities_oauth_token(config.region, subdomain, client_id, secret, deadline)
        .await
    {
        Ok(header) => return fetch_priorities(&config.client, &header, deadline, inputs).await,
        Err(TokenFailure::ScopeDenied) => {
            record_missing_scope(inputs, SCOPE_PRIORITIES);
            SourceError::ScopeDenied
        }
        Err(TokenFailure::Refused) => SourceError::Authentication,
        Err(TokenFailure::RateLimited) => SourceError::RateLimited,
        Err(TokenFailure::Unavailable) => SourceError::Unavailable,
        Err(TokenFailure::ResponseTooLarge) => SourceError::ResponseTooLarge,
    };
    inputs.priorities_error = Some(error);
}

async fn fetch_oauth_audit_records(
    config: &Config,
    subdomain: &str,
    client_id: &str,
    secret: &auth::SecretValue,
    deadline: tokio::time::Instant,
    inputs: &mut Inputs,
) {
    match config
        .client
        .audit_oauth_token(config.region, subdomain, client_id, secret, deadline)
        .await
    {
        Ok(audit_header) => {
            let audit = config.client.audit_records(&audit_header, deadline).await;
            if audit.error == Some(SourceError::ScopeDenied) {
                record_missing_scope(inputs, SCOPE_AUDIT_RECORDS);
            }
            inputs.audit_records = audit.items;
            inputs.audit_records_error = audit.error;
        }
        Err(TokenFailure::ScopeDenied) => {
            inputs.audit_records_error = Some(SourceError::ScopeDenied);
            record_missing_scope(inputs, SCOPE_AUDIT_RECORDS);
        }
        Err(TokenFailure::Refused) => {
            inputs.audit_records_error = Some(SourceError::Authentication);
        }
        Err(TokenFailure::RateLimited) => {
            inputs.audit_records_error = Some(SourceError::RateLimited);
        }
        Err(TokenFailure::Unavailable) => {
            inputs.audit_records_error = Some(SourceError::Unavailable);
        }
        Err(TokenFailure::ResponseTooLarge) => {
            inputs.audit_records_error = Some(SourceError::ResponseTooLarge);
        }
    }
}

/// Performs one PagerDuty collection without database access under `settings`.
pub async fn observe(
    config: &Config,
    settings: &RuleSettings,
    deadline: tokio::time::Instant,
) -> Collected {
    let started_at = Utc::now().trunc_subsecs(0);
    let fetch_days = settings.fetch_lookback_days();
    let window_until = started_at;
    let window_from = window_until - ChronoDuration::days(i64::from(fetch_days));
    let mut inputs = Inputs::empty(started_at);
    inputs.window_from = Some(window_from);

    let failure = match &config.credentials {
        Credentials::ApiKey { .. } => match config.active_credential().await {
            Some(key) => match AuthHeader::from_api_key(&key) {
                Some(auth_header) => {
                    fetch_core_resources(
                        &config.client,
                        &auth_header,
                        &[],
                        window_from,
                        started_at,
                        deadline,
                        &mut inputs,
                    )
                    .await;
                    if !inputs
                        .source_errors()
                        .contains(&SourceError::Authentication)
                    {
                        fetch_incident_reviews(
                            &config.client,
                            &auth_header,
                            window_from,
                            deadline,
                            &mut inputs,
                        )
                        .await;
                        let audit = config.client.audit_records(&auth_header, deadline).await;
                        if audit.error == Some(SourceError::ScopeDenied) {
                            record_missing_scope(&mut inputs, SCOPE_AUDIT_RECORDS);
                        }
                        inputs.audit_records = audit.items;
                        inputs.audit_records_error = audit.error;
                        if needs_priorities(&inputs, settings) {
                            fetch_priorities(&config.client, &auth_header, deadline, &mut inputs)
                                .await;
                        }
                    } else {
                        inputs
                            .reviews_error
                            .get_or_insert(SourceError::Authentication);
                        inputs
                            .action_items_error
                            .get_or_insert(SourceError::Authentication);
                        inputs
                            .audit_records_error
                            .get_or_insert(SourceError::Authentication);
                    }
                    None
                }
                None => {
                    mark_all_errors(&mut inputs, SourceError::Authentication);
                    Some(Failure::SecretUnreadable)
                }
            },
            None => {
                mark_all_errors(&mut inputs, SourceError::Authentication);
                Some(Failure::SecretUnreadable)
            }
        },
        Credentials::OauthApp {
            subdomain,
            client_id,
            ..
        } => match config.active_credential().await {
            None => {
                mark_all_errors(&mut inputs, SourceError::Authentication);
                Some(Failure::SecretUnreadable)
            }
            Some(secret) => match config
                .client
                .core_oauth_token(config.region, subdomain, client_id, &secret, deadline)
                .await
            {
                Ok(core_token) => {
                    fetch_core_resources(
                        &config.client,
                        &core_token.header,
                        &core_token.missing_scopes,
                        window_from,
                        started_at,
                        deadline,
                        &mut inputs,
                    )
                    .await;
                    if !inputs
                        .source_errors()
                        .contains(&SourceError::Authentication)
                    {
                        fetch_oauth_incident_reviews(
                            config,
                            subdomain,
                            client_id,
                            &secret,
                            window_from,
                            deadline,
                            &mut inputs,
                        )
                        .await;
                        fetch_oauth_audit_records(
                            config,
                            subdomain,
                            client_id,
                            &secret,
                            deadline,
                            &mut inputs,
                        )
                        .await;
                        if needs_priorities(&inputs, settings) {
                            fetch_oauth_priorities(
                                config,
                                subdomain,
                                client_id,
                                &secret,
                                deadline,
                                &mut inputs,
                            )
                            .await;
                        }
                    } else {
                        inputs
                            .reviews_error
                            .get_or_insert(SourceError::Authentication);
                        inputs
                            .action_items_error
                            .get_or_insert(SourceError::Authentication);
                        inputs
                            .audit_records_error
                            .get_or_insert(SourceError::Authentication);
                    }
                    None
                }
                Err(TokenFailure::Refused) => {
                    mark_all_errors(&mut inputs, SourceError::Authentication);
                    Some(Failure::TokenRefused)
                }
                Err(TokenFailure::RateLimited) => {
                    mark_all_errors(&mut inputs, SourceError::RateLimited);
                    Some(Failure::RateLimited)
                }
                Err(TokenFailure::Unavailable) => {
                    mark_all_errors(&mut inputs, SourceError::Unavailable);
                    Some(Failure::TokenUnavailable)
                }
                Err(TokenFailure::ResponseTooLarge) => {
                    mark_all_errors(&mut inputs, SourceError::ResponseTooLarge);
                    Some(Failure::TokenUnavailable)
                }
                Err(TokenFailure::ScopeDenied) => {
                    mark_all_core_errors(&mut inputs, SourceError::ScopeDenied);
                    for scope in CORE_OAUTH_SCOPES {
                        record_missing_scope(&mut inputs, scope);
                    }
                    fetch_oauth_incident_reviews(
                        config,
                        subdomain,
                        client_id,
                        &secret,
                        window_from,
                        deadline,
                        &mut inputs,
                    )
                    .await;
                    fetch_oauth_audit_records(
                        config,
                        subdomain,
                        client_id,
                        &secret,
                        deadline,
                        &mut inputs,
                    )
                    .await;
                    None
                }
            },
        },
    };

    inputs.failure = failure;
    let finished_at = Utc::now().max(started_at);
    let health = rules::run_health(&inputs);
    let receipt = Receipt::new(inputs, settings);
    Collected {
        started_at,
        finished_at,
        settings: settings.clone(),
        receipt,
        failure,
        health,
    }
}

/// Resolves workspace PagerDuty test settings from PostgreSQL, releases the connection, and
/// performs collection over HTTP with no database transaction held open.
pub async fn collect(
    pool: &PgPool,
    config: &Config,
    deadline: tokio::time::Instant,
) -> Result<Collected, sqlx::Error> {
    let settings = {
        let mut connection = pool.acquire().await?;
        RuleSettings::resolve(&mut connection, &config.workspace).await?
    };
    Ok(observe(config, &settings, deadline).await)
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
    pub(crate) workspace: String,
    pub(crate) fence: i64,
}

/// Whether one check's coverage reflects no connection/permission gap (complete, or only
/// plan-gated `OutOfLicence` / unset-parameter `SettingNotSet`).
pub(crate) fn check_complete_for_run(result: &CheckResult) -> bool {
    let cov = &result.collection().coverage;
    cov.state() == CoverageState::Complete
        || (!cov.reasons().is_empty()
            && cov.reasons().iter().all(|reason| {
                matches!(
                    reason,
                    CoverageReason::OutOfLicence | CoverageReason::SettingNotSet
                )
            }))
}

/// Whether a run finished without a connection, permission, or provider gap. Plan-gated
/// `OutOfLicence` and unset operator parameters do not mark the run incomplete, whereas
/// `MissingPermission` (`ScopeDenied`), `PaginationGap`, `RateLimit`, and `SourceUnavailable`
/// always mark `complete = false`.
pub(crate) fn run_complete(collected: &Collected, results: &[&CheckResult]) -> bool {
    collected.failure.is_none() && results.iter().copied().all(check_complete_for_run)
}

/// Stores one run in the caller's transaction: all four contract check records, connection health,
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
    let target_id = config.target_id();
    let target_name = config.target_name();
    let service_result = rules::service_coverage_result(
        &config.workspace,
        &target_id,
        &target_name,
        &receipt.inputs,
        &receipt.assessments.service_coverage,
        collected.started_at,
    );
    let timings_result = rules::incident_timings_result(
        &config.workspace,
        &target_id,
        &target_name,
        &receipt.inputs,
        &receipt.assessments.incident_timings,
        &collected.settings.incident_timings,
        collected.started_at,
    );
    let reviews_result = rules::post_incident_reviews_result(
        &config.workspace,
        &target_id,
        &target_name,
        &receipt.inputs,
        &receipt.assessments.post_incident_reviews,
        &collected.settings.post_incident_reviews,
        collected.started_at,
    );
    let audit_result = rules::audit_trail_result(
        &config.workspace,
        &target_id,
        &target_name,
        &receipt.inputs,
        &receipt.assessments.audit_trail,
        collected.started_at,
    );
    let service_coverage_check_id =
        store::record(connection, &config.workspace, &service_result).await?;
    let incident_timings_check_id =
        store::record(connection, &config.workspace, &timings_result).await?;
    let post_incident_reviews_check_id =
        store::record(connection, &config.workspace, &reviews_result).await?;
    let audit_trail_check_id = store::record(connection, &config.workspace, &audit_result).await?;
    health::record_change(connection, &config.workspace, PROVIDER, collected.health).await?;
    let complete = run_complete(
        &collected,
        &[
            &service_result,
            &timings_result,
            &reviews_result,
            &audit_result,
        ],
    );
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO pagerduty_runs (workspace_id, target_id, trigger,
             requested_by_member_id, started_at, finished_at, complete, failure,
             service_coverage_check_id, incident_timings_check_id,
             post_incident_reviews_check_id, audit_trail_check_id, receipt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         RETURNING id",
    )
    .bind(&config.workspace)
    .bind(&target_id)
    .bind(match trigger {
        RunTrigger::Scheduled => "scheduled",
        RunTrigger::Manual => "manual",
    })
    .bind(member)
    .bind(collected.started_at)
    .bind(collected.finished_at)
    .bind(complete)
    .bind(collected.failure.map(Failure::as_str))
    .bind(&service_coverage_check_id)
    .bind(Some(&incident_timings_check_id))
    .bind(Some(&post_incident_reviews_check_id))
    .bind(Some(&audit_trail_check_id))
    .bind(Json(receipt))
    .fetch_one(&mut *connection)
    .await?;
    if let Some(member) = member {
        access::event(
            connection,
            &config.workspace,
            member,
            COLLECTED,
            Some(&service_coverage_check_id),
        )
        .await?;
    }
    Ok(RunSummary {
        id,
        service_coverage_check_id,
        service_coverage_outcome: receipt.assessments.service_coverage.outcome,
        incident_timings_check_id,
        incident_timings_outcome: receipt.assessments.incident_timings.outcome,
        post_incident_reviews_check_id,
        post_incident_reviews_outcome: receipt.assessments.post_incident_reviews.outcome,
        audit_trail_check_id,
        audit_trail_outcome: receipt.assessments.audit_trail.outcome,
        complete,
    })
}

/// The enabled schedule interval in hours for `workspace`, if any.
pub async fn interval_hours(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<i32>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT interval_hours FROM pagerduty_check_schedules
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
        release_unrecorded(pool, PROVIDER, &claim.workspace, claim.fence).await;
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
                "PagerDuty run outlived its lease and a later run took it; it recorded nothing"
            );
        }
        Err(RunError::Store) => tracing::error!("PagerDuty run could not be recorded"),
    }
}

/// Takes the claim and a fresh lease; `$1` is the lease in seconds.
const TAKE: &str = "claim_fence = pagerduty_check_schedules.claim_fence + 1,
     lease_until = statement_timestamp() + make_interval(secs => $1)";

/// Claims the workspace's schedule when enabled, due, and no run currently holds the lease.
pub async fn claim_due(pool: &PgPool, workspace: &str) -> Result<Option<Claim>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if open_compliance_core::installation_identity::is_paused_held(&mut tx).await? {
        return Ok(None);
    }
    let claim = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "UPDATE pagerduty_check_schedules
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
    Ok(crate::connector_contract::schedule::claim_manual(
        connection,
        crate::connector_contract::Provider::Pagerduty,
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
        "SELECT true FROM pagerduty_check_schedules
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
        "UPDATE pagerduty_check_schedules SET lease_until = NULL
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
                tracing::error!("PagerDuty connection state could not be read");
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
            Err(_) => tracing::error!("PagerDuty schedule could not be read"),
        }
    }
}

#[cfg(test)]
mod tests;
