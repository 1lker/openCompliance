//! Read-only calls to the Vercel REST API: GET endpoints only, with `Policy::none()` redirects
//! so tokens never leak across origins, and strict metadata-only decoding for environment
//! variables (values are never deserialized or stored).

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    time::Duration,
};

use chrono::{DateTime, Utc};
use open_compliance_connectors::http::retry_after_header;
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use tokio::time::Instant;
use url::Url;

use super::rules::{
    Certificate, Drain, DrainDeliveryStats, EmailInvite, EnvVarMetadata, FirewallConfig, Project,
    ProjectDomain, SamlConnection, SamlInfo, SourceError, TeamInfo, TeamMember,
};

/// The production Vercel REST API origin.
pub const API_ORIGIN: &str = "https://api.vercel.com";
/// Page size requested on paginated Vercel listings.
const PAGE_SIZE: &str = "100";
/// Upper bound on pages followed for one listing, guarding against cursor loops.
const MAX_PAGES: usize = 500;

/// The Vercel Access Token. Its value never prints and is marked sensitive on every request.
pub struct Token(header::HeaderValue);

impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Token(..)")
    }
}

impl Token {
    /// The token as read from its file, trimmed. `None` when empty or not a valid header value.
    pub fn new(value: &str) -> Option<Self> {
        let value = value.trim();
        if value.is_empty() {
            return None;
        }
        let mut header = header::HeaderValue::from_str(&format!("Bearer {value}")).ok()?;
        header.set_sensitive(true);
        Some(Self(header))
    }
}

/// One paginated listing as far as it was read: the collected items and any stopping error.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Result of paginating `GET /v3/teams/{teamId}/members`.
#[derive(Debug)]
pub struct MembersListing {
    pub members: Vec<TeamMember>,
    pub email_invites: Vec<EmailInvite>,
    pub error: Option<SourceError>,
}

/// Result of reading `GET /v10/projects/{idOrName}/env` (metadata only).
#[derive(Debug)]
pub struct ProjectEnvListing {
    pub envs: Vec<EnvVarMetadata>,
    pub hidden_production_env_count: u64,
    pub error: Option<SourceError>,
}

#[derive(Deserialize)]
struct ApiErrorEnvelope {
    #[serde(default)]
    error: Option<ApiErrorBody>,
}

#[derive(Deserialize)]
struct ApiErrorBody {
    #[serde(default)]
    code: Option<String>,
}

/// Per https://vercel.com/docs/accounts/access-tokens, Vercel returns HTTP 403 with
/// `"invalidToken": true` (wrong, expired, or deleted token) or `"missingToken": true`.
/// Checks both top-level fields and nested `error.*` objects.
fn is_invalid_token_response(bytes: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    let has_flag = |obj: &Value| {
        obj.get("invalidToken").and_then(Value::as_bool) == Some(true)
            || obj.get("missingToken").and_then(Value::as_bool) == Some(true)
    };
    has_flag(&value) || value.get("error").is_some_and(has_flag)
}

fn is_plan_gate_code(bytes: &[u8]) -> bool {
    let Ok(envelope) = serde_json::from_slice::<ApiErrorEnvelope>(bytes) else {
        return false;
    };
    let Some(code) = envelope.error.and_then(|err| err.code) else {
        return false;
    };
    let lower = code.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "enterprise_required"
            | "plan_required"
            | "forbidden_plan"
            | "upgrade_required"
            | "payment_required"
            | "feature_not_available"
    ) || lower.contains("plan_limit")
        || lower.contains("enterprise_only")
}

fn rate_limit_reset(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let secs = value.trim().parse::<i64>().ok()?;
    let reset = DateTime::from_timestamp(secs, 0)?;
    Some((reset - now).to_std().unwrap_or(Duration::ZERO))
}

/// Distinguishes Vercel numeric timestamp cursors (`until=<ms>`) from opaque string continuation
/// tokens (`from=<token>`), as returned by `GET /v10/projects` `oneOf` pagination schemas.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum NextCursor {
    Timestamp(String),
    Token(String),
}

#[derive(Deserialize)]
struct RawPagination {
    #[serde(default, rename = "hasNext")]
    has_next: Option<bool>,
    next: Value,
}

impl RawPagination {
    /// Extracts a typed next cursor when pagination indicates another page: numeric timestamps
    /// (`Value::Number`, paired with `until`) vs string continuation tokens (`Value::String`,
    /// paired with `from`). Returns `Err(SourceError::PaginationGap)` when `hasNext: true` is
    /// returned with no cursor.
    fn next_cursor_typed(&self) -> Result<Option<NextCursor>, SourceError> {
        let cursor = match &self.next {
            Value::Null => None,
            Value::Number(number) if number.is_u64() => {
                Some(NextCursor::Timestamp(number.to_string()))
            }
            Value::String(text) if !text.trim().is_empty() => {
                Some(NextCursor::Token(text.trim().to_owned()))
            }
            _ => return Err(SourceError::InvalidResponse),
        };
        match (self.has_next, cursor) {
            (Some(false), Some(_)) | (Some(true), None) => Err(SourceError::PaginationGap),
            (_, cursor) => Ok(cursor),
        }
    }

    /// Extracts the next cursor string when pagination indicates another page. Returns
    /// `Err(SourceError::PaginationGap)` when `hasNext: true` is returned with no cursor.
    fn next_cursor(&self) -> Result<Option<String>, SourceError> {
        self.next_cursor_typed().map(|cursor| {
            cursor.map(|cursor| match cursor {
                NextCursor::Timestamp(value) | NextCursor::Token(value) => value,
            })
        })
    }
}

fn parse_timestamp(value: &Value) -> Option<DateTime<Utc>> {
    match value {
        Value::Number(number) => {
            let raw = number.as_i64()?;
            DateTime::from_timestamp_millis(raw)
        }
        Value::String(text) => {
            let trimmed = text.trim();
            if let Ok(parsed) = DateTime::parse_from_rfc3339(trimmed) {
                return Some(parsed.with_timezone(&Utc));
            }
            trimmed
                .parse::<i64>()
                .ok()
                .and_then(DateTime::from_timestamp_millis)
        }
        _ => None,
    }
}

fn parse_targets(value: Option<Value>) -> Vec<String> {
    let mut targets: Vec<String> = match value {
        Some(Value::Array(items)) => items
            .into_iter()
            .filter_map(|item| item.as_str().map(|s| s.trim().to_ascii_lowercase()))
            .filter(|item| !item.is_empty())
            .collect(),
        Some(Value::String(single)) => {
            let trimmed = single.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed]
            }
        }
        _ => Vec::new(),
    };
    targets.sort_unstable();
    targets.dedup();
    targets
}

/// Deserializes optional wire fields so both omitted keys and explicit JSON `null` decode to
/// `T::default()`. Required collection wrappers never use this helper.
fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
struct RawTeam {
    id: String,
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    limited: Option<bool>,
    #[serde(default)]
    billing: Option<RawBilling>,
    #[serde(default)]
    saml: Option<RawSaml>,
    #[serde(default, rename = "defaultDeploymentProtection")]
    default_deployment_protection: Option<Value>,
    #[serde(default, rename = "disjunctiveProductionSecretPolicy")]
    disjunctive_production_secret_policy: Option<String>,
    #[serde(default, rename = "sensitiveEnvironmentVariablePolicy")]
    sensitive_environment_variable_policy: Option<String>,
}

#[derive(Deserialize)]
struct RawBilling {
    #[serde(default)]
    plan: Option<String>,
}

#[derive(Deserialize)]
struct RawSaml {
    #[serde(default)]
    enforced: Option<bool>,
    #[serde(default)]
    connection: Option<RawSamlConnection>,
}

#[derive(Deserialize)]
struct RawSamlConnection {
    #[serde(default, rename = "type")]
    connection_type: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

/// Per https://openapi.vercel.sh/ (`GET /v3/teams/{teamId}/members`), `members` is a required
/// top-level collection while `emailInviteCodes` is optional.
#[derive(Deserialize)]
struct RawMembersPage {
    members: Vec<RawMember>,
    #[serde(
        default,
        rename = "emailInviteCodes",
        deserialize_with = "deserialize_null_default"
    )]
    email_invite_codes: Vec<RawEmailInvite>,
    #[serde(default)]
    pagination: Option<RawPagination>,
}

#[derive(Deserialize)]
struct RawMember {
    uid: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    name: Option<String>,
    role: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    confirmed: bool,
    #[serde(default, rename = "membershipSource")]
    membership_source: Option<String>,
}

#[derive(Deserialize)]
struct RawEmailInvite {
    id: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    expired: Option<bool>,
}

/// Per https://openapi.vercel.sh/ (`GET /v1/drains`), `drains` is a required top-level array.
#[derive(Deserialize)]
struct RawDrainsResponse {
    drains: Vec<RawDrain>,
}

/// Decodes drain metadata only: delivery secrets, tokens, headers and endpoint URLs are ignored.
#[derive(Deserialize)]
struct RawDrain {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default, rename = "disabledReason")]
    disabled_reason: Option<String>,
    #[serde(default)]
    schemas: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    delivery: Option<RawDrainDelivery>,
    #[serde(default, rename = "deliveryStats")]
    delivery_stats: Option<RawDrainDeliveryStats>,
}

#[derive(Deserialize)]
struct RawDrainDelivery {
    #[serde(default, rename = "type")]
    delivery_type: Option<String>,
}

#[derive(Deserialize)]
struct RawDrainDeliveryStats {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    attempts: Option<u64>,
    #[serde(default)]
    failures: Option<u64>,
}

// Both project and project environment listings can be bare arrays. Match
// the envelope explicitly: a malformed object is never an empty list.
enum ListingResponse<Item, Page> {
    Array(Vec<Item>),
    Page(Page),
}

// Select the wire format before deserialization. An untagged enum would
// buffer every field (including discarded environment variable values).
fn listing<'a, Item: Deserialize<'a>, Page: Deserialize<'a>>(
    bytes: &'a [u8],
) -> serde_json::Result<ListingResponse<Item, Page>> {
    match bytes.iter().find(|b| !b.is_ascii_whitespace()) {
        Some(b'[') => serde_json::from_slice(bytes).map(ListingResponse::Array),
        _ => serde_json::from_slice(bytes).map(ListingResponse::Page),
    }
}

#[derive(Deserialize)]
struct RawProjectsPage {
    projects: Vec<RawProject>,
    pagination: RawPagination,
}

#[derive(Deserialize)]
struct RawProtection {
    #[serde(default, rename = "deploymentType")]
    deployment_type: Option<String>,
}

#[derive(Deserialize)]
struct RawProjectLink {
    #[serde(default, rename = "type")]
    link_type: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    org: Option<String>,
}

#[derive(Deserialize)]
struct RawProjectSecurity {
    #[serde(default, rename = "firewallEnabled")]
    firewall_enabled: Option<bool>,
}

#[derive(Deserialize)]
struct RawProject {
    id: String,
    name: String,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    link: Option<RawProjectLink>,
    #[serde(default, rename = "gitForkProtection")]
    git_fork_protection: Option<bool>,
    #[serde(default, rename = "ssoProtection")]
    sso_protection: Option<RawProtection>,
    #[serde(default, rename = "passwordProtection")]
    password_protection: Option<RawProtection>,
    #[serde(default)]
    passport: Option<RawProtection>,
    #[serde(default, rename = "trustedIps")]
    trusted_ips: Option<RawProtection>,
    #[serde(default)]
    security: Option<RawProjectSecurity>,
}

#[derive(Deserialize)]
struct RawManagedRule {
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    action: Option<String>,
}

#[derive(Deserialize)]
struct RawCrsRule {
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    action: Option<String>,
}

#[derive(Deserialize)]
struct RawFirewallRule {
    #[serde(default)]
    active: Option<bool>,
    #[serde(default)]
    action: Option<RawFirewallRuleAction>,
}

#[derive(Deserialize)]
struct RawFirewallRuleAction {
    #[serde(default)]
    mitigate: Option<RawFirewallMitigate>,
}

#[derive(Deserialize)]
struct RawFirewallRateLimit {
    #[serde(default)]
    action: Option<String>,
}

#[derive(Deserialize)]
struct RawFirewallMitigate {
    #[serde(default)]
    action: Option<String>,
    #[serde(default, rename = "rateLimit")]
    rate_limit: Option<RawFirewallRateLimit>,
}

#[derive(Deserialize)]
struct RawFirewallIp {
    #[serde(default)]
    action: Option<String>,
}

#[derive(Deserialize)]
struct RawFirewallConfig {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    version: Option<u64>,
    #[serde(default, rename = "firewallEnabled")]
    firewall_enabled: Option<bool>,
    #[serde(default, rename = "botIdEnabled")]
    bot_id_enabled: Option<bool>,
    #[serde(
        default,
        rename = "managedRules",
        deserialize_with = "deserialize_null_default"
    )]
    managed_rules: BTreeMap<String, Option<RawManagedRule>>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    crs: BTreeMap<String, Option<RawCrsRule>>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    rules: Vec<RawFirewallRule>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    ips: Vec<RawFirewallIp>,
}

fn normalized_action(action: Option<&str>) -> Option<String> {
    action
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
}

fn decode_firewall_config(raw: RawFirewallConfig) -> FirewallConfig {
    let has_crs = raw.crs.values().any(Option::is_some);
    let owasp_disabled = raw.managed_rules.iter().any(|(name, rule)| {
        name.trim().eq_ignore_ascii_case("owasp")
            && rule.as_ref().is_some_and(|rule| rule.active == Some(false))
    });

    let mut enforcing_managed_rules = Vec::new();
    let mut enforcing_crs_groups = Vec::new();
    let mut enforcing_rule_count: usize = 0;
    let mut enforcing_ip_count: usize = 0;
    let mut log_only_count: usize = 0;

    for (name, rule) in &raw.managed_rules {
        let Some(rule) = rule else {
            continue;
        };
        let normalized_name = name.trim().to_ascii_lowercase();
        if normalized_name.is_empty() || (normalized_name == "owasp" && has_crs) {
            continue;
        }
        if rule.active != Some(true) {
            continue;
        }
        match normalized_action(rule.action.as_deref()).as_deref() {
            Some("deny" | "challenge") => enforcing_managed_rules.push(normalized_name),
            Some("log") => log_only_count = log_only_count.saturating_add(1),
            _ => {}
        }
    }

    if !owasp_disabled {
        for (group, rule) in &raw.crs {
            let Some(rule) = rule else {
                continue;
            };
            let normalized_group = group.trim().to_ascii_lowercase();
            if normalized_group.is_empty() || rule.active != Some(true) {
                continue;
            }
            match normalized_action(rule.action.as_deref()).as_deref() {
                Some("deny") => enforcing_crs_groups.push(normalized_group),
                Some("log") => log_only_count = log_only_count.saturating_add(1),
                _ => {}
            }
        }
    }

    for rule in &raw.rules {
        if rule.active != Some(true) {
            continue;
        }
        let Some(mitigate) = rule
            .action
            .as_ref()
            .and_then(|action| action.mitigate.as_ref())
        else {
            continue;
        };
        match normalized_action(mitigate.action.as_deref()).as_deref() {
            Some("deny" | "challenge" | "redirect") => {
                enforcing_rule_count = enforcing_rule_count.saturating_add(1);
            }
            Some("rate_limit") => {
                let rate_limit_action = mitigate
                    .rate_limit
                    .as_ref()
                    .and_then(|rate_limit| rate_limit.action.as_deref());
                match rate_limit_action {
                    None => enforcing_rule_count = enforcing_rule_count.saturating_add(1),
                    Some(raw_action) => match raw_action.trim().to_ascii_lowercase().as_str() {
                        "log" => log_only_count = log_only_count.saturating_add(1),
                        "rate_limit" | "deny" | "challenge" => {
                            enforcing_rule_count = enforcing_rule_count.saturating_add(1);
                        }
                        _ => {}
                    },
                }
            }
            Some("log") => log_only_count = log_only_count.saturating_add(1),
            _ => {}
        }
    }

    for ip in &raw.ips {
        match normalized_action(ip.action.as_deref()).as_deref() {
            Some("deny" | "challenge") => {
                enforcing_ip_count = enforcing_ip_count.saturating_add(1);
            }
            Some("log") => log_only_count = log_only_count.saturating_add(1),
            _ => {}
        }
    }

    enforcing_managed_rules.sort_unstable();
    enforcing_managed_rules.dedup();
    enforcing_crs_groups.sort_unstable();
    enforcing_crs_groups.dedup();

    FirewallConfig {
        id: raw.id,
        version: raw.version,
        firewall_enabled: raw.firewall_enabled,
        bot_id_enabled: raw.bot_id_enabled,
        rule_count: raw.rules.len(),
        ip_count: raw.ips.len(),
        enforcing_managed_rules,
        enforcing_crs_groups,
        enforcing_rule_count,
        enforcing_ip_count,
        log_only_count,
    }
}

/// Per https://openapi.vercel.sh/ (`GET /v8/certs`), `certs` is a required top-level array.
#[derive(Deserialize)]
struct RawCertsPage {
    certs: Vec<RawCert>,
    #[serde(default)]
    pagination: Option<RawPagination>,
}

#[derive(Deserialize)]
struct RawCert {
    id: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    cns: Vec<String>,
    #[serde(default, rename = "createdAt")]
    created_at: Option<Value>,
    #[serde(rename = "expiresAt", alias = "expiration")]
    expires_at: Value,
    #[serde(default, rename = "autoRenew")]
    auto_renew: Option<bool>,
}

/// Per https://openapi.vercel.sh/ (`GET /v9/projects/{idOrName}/domains`), `domains` is a
/// required top-level array on every response variant.
#[derive(Deserialize)]
struct RawDomainsPage {
    domains: Vec<RawDomain>,
    #[serde(default)]
    pagination: Option<RawPagination>,
}

#[derive(Deserialize)]
struct RawDomain {
    name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    verified: bool,
}

/// Metadata-only decoding for environment variables. Intentionally omits any `value` field so
/// variable values are discarded during deserialization and never enter memory.
/// Per https://openapi.vercel.sh/ (`GET /v10/projects/{idOrName}/env`), `id` is optional
/// (`required: ["key", "securityIssues", "type", "value"]`), so omitted or `null` `id` is
/// accepted and preserved as `None`.
#[derive(Deserialize)]
struct RawEnvMetadata {
    #[serde(default)]
    id: Option<String>,
    key: String,
    #[serde(default, rename = "type")]
    env_type: Option<String>,
    #[serde(default)]
    visibility: Option<String>,
    #[serde(default)]
    target: Option<Value>,
    #[serde(default)]
    system: Option<bool>,
    #[serde(
        default,
        rename = "securityIssues",
        deserialize_with = "deserialize_null_default"
    )]
    security_issues: Vec<String>,
}

impl From<RawEnvMetadata> for EnvVarMetadata {
    fn from(raw: RawEnvMetadata) -> Self {
        let id = raw
            .id
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let mut issues: Vec<String> = raw
            .security_issues
            .into_iter()
            .map(|issue| issue.trim().to_ascii_lowercase())
            .filter(|issue| !issue.is_empty())
            .collect();
        issues.sort_unstable();
        issues.dedup();
        Self {
            id,
            key: raw.key,
            env_type: raw.env_type,
            visibility: raw.visibility,
            targets: parse_targets(raw.target),
            system: raw.system.unwrap_or(false),
            security_issues: issues,
        }
    }
}

// The two object variants carry pagination or a hidden production count.
#[derive(Deserialize)]
struct RawProjectEnvPage {
    envs: Vec<RawEnvMetadata>,
    #[serde(default, rename = "hiddenProductionEnvCount")]
    hidden_production_env_count: Option<u64>,
    #[serde(default)]
    pagination: Option<RawPagination>,
}

/// Per https://openapi.vercel.sh/ (`GET /v1/env`), `data` is a required top-level array.
#[derive(Deserialize)]
struct RawSharedEnvPage {
    data: Vec<RawEnvMetadata>,
    #[serde(default)]
    pagination: Option<RawPagination>,
}

/// The Vercel REST API at one origin.
pub struct Vercel {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Vercel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Vercel")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Vercel {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(open_compliance_google_workspace::REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn url(&self, segments: &[&str], query: &[(&str, &str)]) -> Result<Url, SourceError> {
        let mut url = self.origin.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| SourceError::InvalidResponse)?;
            path.clear();
            for segment in segments {
                path.push(segment);
            }
        }
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(url)
    }

    /// Issues one read-only HTTP GET, respecting `Retry-After` / `X-RateLimit-Reset` on HTTP 429
    /// within `deadline`.
    async fn fetch(
        &self,
        url: Url,
        token: &Token,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, token.0.clone());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            let status = response.status();
            match status {
                StatusCode::OK => {
                    return open_compliance_core::connector_response_limit::read_response_body(
                        response,
                        Some(deadline),
                        None,
                    )
                    .await
                    .map_err(|err| match err {
                        open_compliance_core::connector_response_limit::BodyReadError::TooLarge => {
                            SourceError::ResponseTooLarge
                        }
                        open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                            if rate_limited =>
                        {
                            SourceError::RateLimited
                        }
                        open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                        | open_compliance_core::connector_response_limit::BodyReadError::Transport => {
                            SourceError::Unavailable
                        }
                    });
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::PAYMENT_REQUIRED => return Err(SourceError::PlanGated),
                StatusCode::FORBIDDEN => {
                    let bytes = open_compliance_core::connector_response_limit::read_response_body(
                        response,
                        Some(deadline),
                        None,
                    )
                    .await
                    .unwrap_or_default();
                    return if is_invalid_token_response(&bytes) {
                        Err(SourceError::Authentication)
                    } else if is_plan_gate_code(&bytes) {
                        Err(SourceError::PlanGated)
                    } else {
                        Err(SourceError::PermissionDenied)
                    };
                }
                StatusCode::BAD_REQUEST => {
                    let bytes = open_compliance_core::connector_response_limit::read_response_body(
                        response,
                        Some(deadline),
                        None,
                    )
                    .await
                    .unwrap_or_default();
                    return if is_plan_gate_code(&bytes) {
                        Err(SourceError::PlanGated)
                    } else {
                        Err(SourceError::Unavailable)
                    };
                }
                StatusCode::NOT_FOUND => {
                    let bytes = open_compliance_core::connector_response_limit::read_response_body(
                        response,
                        Some(deadline),
                        None,
                    )
                    .await
                    .unwrap_or_default();
                    return if is_plan_gate_code(&bytes) {
                        Err(SourceError::PlanGated)
                    } else {
                        Err(SourceError::NotFound)
                    };
                }
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    let now = Utc::now();
                    let named = retry_after_header(response.headers(), now)
                        .or_else(|| {
                            response
                                .headers()
                                .get("x-ratelimit-reset")
                                .and_then(|value| value.to_str().ok())
                                .and_then(|value| rate_limit_reset(value, now))
                        })
                        .ok_or(SourceError::RateLimited)?;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    let wait = if named.is_zero() {
                        self.backoff_unit * 2u32.pow(retries)
                    } else {
                        named
                    };
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(SourceError::RateLimited);
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                _ => return Err(SourceError::Unavailable),
            }
        }
    }

    pub async fn team(
        &self,
        team_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<TeamInfo, SourceError> {
        let url = self.url(&["v2", "teams", team_id], &[])?;
        let bytes = self.fetch(url, token, deadline).await?;
        let raw: RawTeam =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        Ok(TeamInfo {
            id: raw.id,
            slug: raw.slug,
            name: raw.name,
            plan: raw.billing.and_then(|billing| billing.plan),
            limited: raw.limited,
            saml: raw.saml.map(|saml| SamlInfo {
                enforced: saml.enforced,
                connection: saml.connection.map(|conn| SamlConnection {
                    connection_type: conn.connection_type,
                    state: conn.state,
                    status: conn.status,
                }),
            }),
            has_default_deployment_protection: raw
                .default_deployment_protection
                .is_some_and(|value| !value.is_null()),
            disjunctive_production_secret_policy: raw.disjunctive_production_secret_policy,
            sensitive_environment_variable_policy: raw.sensitive_environment_variable_policy,
        })
    }

    pub async fn members(&self, team_id: &str, token: &Token, deadline: Instant) -> MembersListing {
        let mut members = Vec::new();
        let mut email_invites = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cursor: Option<String> = None;
        for page_index in 0..MAX_PAGES {
            let first = page_index == 0;
            let mut query = vec![("limit", PAGE_SIZE)];
            if let Some(until) = cursor.as_deref() {
                query.push(("until", until));
            }
            let url = match self.url(&["v3", "teams", team_id, "members"], &query) {
                Ok(url) => url,
                Err(error) => {
                    return MembersListing {
                        members,
                        email_invites,
                        error: Some(error),
                    };
                }
            };
            let error = match self.fetch(url, token, deadline).await {
                Ok(bytes) => match serde_json::from_slice::<RawMembersPage>(&bytes) {
                    Ok(page) => {
                        members.extend(page.members.into_iter().map(|member| TeamMember {
                            uid: member.uid,
                            email: member.email,
                            username: member.username,
                            name: member.name,
                            role: member.role,
                            confirmed: member.confirmed,
                            membership_source: member.membership_source,
                        }));
                        email_invites.extend(page.email_invite_codes.into_iter().map(|invite| {
                            EmailInvite {
                                id: invite.id,
                                email: invite.email,
                                role: invite.role,
                                expired: invite.expired.unwrap_or(false),
                            }
                        }));
                        match page
                            .pagination
                            .as_ref()
                            .map_or(Ok(None), RawPagination::next_cursor)
                        {
                            Ok(None) => {
                                return MembersListing {
                                    members,
                                    email_invites,
                                    error: None,
                                };
                            }
                            Ok(Some(next)) if seen.insert(next.clone()) => {
                                cursor = Some(next);
                                continue;
                            }
                            Ok(Some(_)) => SourceError::InvalidResponse,
                            Err(error) => error,
                        }
                    }
                    Err(_) => SourceError::InvalidResponse,
                },
                Err(error) if first => error,
                Err(SourceError::Authentication) => SourceError::Authentication,
                Err(SourceError::RateLimited) => SourceError::RateLimited,
                Err(SourceError::ResponseTooLarge) => SourceError::ResponseTooLarge,
                Err(_) => SourceError::PaginationGap,
            };
            return MembersListing {
                members,
                email_invites,
                error: Some(error),
            };
        }
        MembersListing {
            members,
            email_invites,
            error: Some(SourceError::PaginationGap),
        }
    }

    pub async fn drains(
        &self,
        team_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<Vec<Drain>, SourceError> {
        let url = self.url(
            &["v1", "drains"],
            &[("includeDeliveryStats", "true"), ("teamId", team_id)],
        )?;
        let bytes = self.fetch(url, token, deadline).await?;
        let raw: RawDrainsResponse =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        Ok(raw
            .drains
            .into_iter()
            .map(|drain| Drain {
                id: drain.id,
                name: drain.name,
                status: drain.status,
                disabled_reason: drain.disabled_reason,
                has_audit_log: drain.schemas.as_ref().is_some_and(|schemas| {
                    schemas
                        .get("audit_log")
                        .is_some_and(|value| !value.is_null())
                }),
                delivery_type: drain.delivery.and_then(|d| d.delivery_type),
                delivery_stats: drain.delivery_stats.map(|stats| DrainDeliveryStats {
                    state: stats.state,
                    attempts: stats.attempts,
                    failures: stats.failures,
                }),
            })
            .collect())
    }

    pub async fn projects(
        &self,
        team_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Listing<Project> {
        let mut items = Vec::new();
        let mut seen: BTreeSet<NextCursor> = BTreeSet::new();
        let mut cursor: Option<NextCursor> = None;
        for page_index in 0..MAX_PAGES {
            let first = page_index == 0;
            let mut query = vec![("teamId", team_id), ("limit", PAGE_SIZE)];
            match cursor.as_ref() {
                Some(NextCursor::Timestamp(until)) => query.push(("until", until.as_str())),
                Some(NextCursor::Token(from)) => query.push(("from", from.as_str())),
                None => {}
            }
            let url = match self.url(&["v10", "projects"], &query) {
                Ok(url) => url,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            let error = match self.fetch(url, token, deadline).await {
                Ok(bytes) => match listing::<RawProject, RawProjectsPage>(&bytes) {
                    Ok(response) => {
                        let (projects, pagination) = match response {
                            ListingResponse::Array(projects) => (projects, None),
                            ListingResponse::Page(page) => (page.projects, Some(page.pagination)),
                        };
                        items.extend(projects.into_iter().map(|project| {
                            let git_repo = project.link.map(|link| {
                                match (link.org, link.repo, link.link_type) {
                                    (Some(org), Some(repo), _) => {
                                        if repo.contains('/') {
                                            repo
                                        } else {
                                            format!("{org}/{repo}")
                                        }
                                    }
                                    (None, Some(repo), _) => repo,
                                    (_, None, Some(kind)) => kind,
                                    (Some(org), None, None) => org,
                                    (None, None, None) => "git".to_owned(),
                                }
                            });
                            Project {
                                id: project.id,
                                name: project.name,
                                tier: project.tier,
                                git_repo,
                                git_fork_protection: project.git_fork_protection,
                                sso_protection_type: project
                                    .sso_protection
                                    .and_then(|p| p.deployment_type),
                                password_protection_type: project
                                    .password_protection
                                    .and_then(|p| p.deployment_type),
                                passport_protection_type: project
                                    .passport
                                    .and_then(|p| p.deployment_type),
                                trusted_ips_protection_type: project
                                    .trusted_ips
                                    .and_then(|p| p.deployment_type),
                                security_firewall_enabled: project
                                    .security
                                    .and_then(|s| s.firewall_enabled),
                            }
                        }));
                        match pagination
                            .as_ref()
                            .map_or(Ok(None), RawPagination::next_cursor_typed)
                        {
                            Ok(None) => return Listing { items, error: None },
                            Ok(Some(next)) if seen.insert(next.clone()) => {
                                cursor = Some(next);
                                continue;
                            }
                            Ok(Some(_)) => SourceError::InvalidResponse,
                            Err(error) => error,
                        }
                    }
                    Err(_) => SourceError::InvalidResponse,
                },
                Err(error) if first => error,
                Err(SourceError::Authentication) => SourceError::Authentication,
                Err(SourceError::RateLimited) => SourceError::RateLimited,
                Err(SourceError::ResponseTooLarge) => SourceError::ResponseTooLarge,
                Err(_) => SourceError::PaginationGap,
            };
            return Listing {
                items,
                error: Some(error),
            };
        }
        Listing {
            items,
            error: Some(SourceError::PaginationGap),
        }
    }

    pub async fn active_firewall(
        &self,
        team_id: &str,
        project_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<FirewallConfig, SourceError> {
        let url = self.url(
            &["v1", "security", "firewall", "config", "active"],
            &[("projectId", project_id), ("teamId", team_id)],
        )?;
        let bytes = self.fetch(url, token, deadline).await?;
        let raw: RawFirewallConfig =
            serde_json::from_slice(&bytes).map_err(|_| SourceError::InvalidResponse)?;
        Ok(decode_firewall_config(raw))
    }

    /// Reads team TLS certificates. Per https://openapi.vercel.sh/ (`GET /v8/certs`), no cursor
    /// query parameter is documented; any non-null `pagination.next` fails closed with
    /// [`SourceError::PaginationGap`].
    pub async fn certs(
        &self,
        team_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Listing<Certificate> {
        let url = match self.url(&["v8", "certs"], &[("teamId", team_id)]) {
            Ok(url) => url,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };
        match self.fetch(url, token, deadline).await {
            Ok(bytes) => match serde_json::from_slice::<RawCertsPage>(&bytes) {
                Ok(page) => {
                    let mut items = Vec::with_capacity(page.certs.len());
                    for cert in page.certs {
                        let Some(expires_at) = parse_timestamp(&cert.expires_at) else {
                            return Listing {
                                items: Vec::new(),
                                error: Some(SourceError::InvalidResponse),
                            };
                        };
                        let created_at = cert.created_at.as_ref().and_then(parse_timestamp);
                        items.push(Certificate {
                            id: cert.id,
                            cns: cert.cns,
                            created_at,
                            expires_at,
                            auto_renew: cert.auto_renew,
                        });
                    }
                    let error = match page
                        .pagination
                        .as_ref()
                        .map_or(Ok(None), RawPagination::next_cursor)
                    {
                        Ok(None) => None,
                        Ok(Some(_)) => Some(SourceError::PaginationGap),
                        Err(error) => Some(error),
                    };
                    Listing { items, error }
                }
                Err(_) => Listing {
                    items: Vec::new(),
                    error: Some(SourceError::InvalidResponse),
                },
            },
            Err(error) => Listing {
                items: Vec::new(),
                error: Some(error),
            },
        }
    }

    pub async fn project_domains(
        &self,
        team_id: &str,
        project_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Listing<ProjectDomain> {
        let mut items = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cursor: Option<String> = None;
        for page_index in 0..MAX_PAGES {
            let first = page_index == 0;
            let mut query = vec![("teamId", team_id), ("limit", PAGE_SIZE)];
            if let Some(until) = cursor.as_deref() {
                query.push(("until", until));
            }
            let url = match self.url(&["v9", "projects", project_id, "domains"], &query) {
                Ok(url) => url,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            let error = match self.fetch(url, token, deadline).await {
                Ok(bytes) => match serde_json::from_slice::<RawDomainsPage>(&bytes) {
                    Ok(page) => {
                        items.extend(page.domains.into_iter().map(|domain| ProjectDomain {
                            name: domain.name,
                            verified: domain.verified,
                        }));
                        match page
                            .pagination
                            .as_ref()
                            .map_or(Ok(None), RawPagination::next_cursor)
                        {
                            Ok(None) => return Listing { items, error: None },
                            Ok(Some(next)) if seen.insert(next.clone()) => {
                                cursor = Some(next);
                                continue;
                            }
                            Ok(Some(_)) => SourceError::InvalidResponse,
                            Err(error) => error,
                        }
                    }
                    Err(_) => SourceError::InvalidResponse,
                },
                Err(error) if first => error,
                Err(SourceError::Authentication) => SourceError::Authentication,
                Err(SourceError::RateLimited) => SourceError::RateLimited,
                Err(SourceError::ResponseTooLarge) => SourceError::ResponseTooLarge,
                Err(_) => SourceError::PaginationGap,
            };
            return Listing {
                items,
                error: Some(error),
            };
        }
        Listing {
            items,
            error: Some(SourceError::PaginationGap),
        }
    }

    /// Reads project environment variable metadata only without sending the deprecated `decrypt`
    /// query parameter, and never deserializes or retains variable values.
    /// Per https://openapi.vercel.sh/ (`GET /v10/projects/{idOrName}/env`), no cursor query
    /// parameter is documented; any non-null `pagination.next` fails closed with
    /// [`SourceError::PaginationGap`].
    pub async fn project_envs(
        &self,
        team_id: &str,
        project_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> ProjectEnvListing {
        let url = match self.url(
            &["v10", "projects", project_id, "env"],
            &[("teamId", team_id)],
        ) {
            Ok(url) => url,
            Err(error) => {
                return ProjectEnvListing {
                    envs: Vec::new(),
                    hidden_production_env_count: 0,
                    error: Some(error),
                };
            }
        };
        match self.fetch(url, token, deadline).await {
            Ok(bytes) => match listing::<RawEnvMetadata, RawProjectEnvPage>(&bytes) {
                Ok(ListingResponse::Array(envs)) => ProjectEnvListing {
                    envs: envs.into_iter().map(EnvVarMetadata::from).collect(),
                    hidden_production_env_count: 0,
                    error: None,
                },
                Ok(ListingResponse::Page(page)) => {
                    let hidden_production_env_count = page.hidden_production_env_count.unwrap_or(0);
                    let envs: Vec<EnvVarMetadata> =
                        page.envs.into_iter().map(EnvVarMetadata::from).collect();
                    let error = match page
                        .pagination
                        .as_ref()
                        .map_or(Ok(None), RawPagination::next_cursor)
                    {
                        Ok(None)
                            if page.pagination.is_none()
                                && page.hidden_production_env_count.is_none() =>
                        {
                            Some(SourceError::InvalidResponse)
                        }
                        Ok(None) => None,
                        Ok(Some(_)) => Some(SourceError::PaginationGap),
                        Err(error) => Some(error),
                    };
                    ProjectEnvListing {
                        envs,
                        hidden_production_env_count,
                        error,
                    }
                }
                Err(_) => ProjectEnvListing {
                    envs: Vec::new(),
                    hidden_production_env_count: 0,
                    error: Some(SourceError::InvalidResponse),
                },
            },
            Err(error) => ProjectEnvListing {
                envs: Vec::new(),
                hidden_production_env_count: 0,
                error: Some(error),
            },
        }
    }

    /// Reads team shared environment variable metadata only. Never requests decryption and never
    /// deserializes or retains variable values.
    /// Per https://openapi.vercel.sh/ (`GET /v1/env`), no cursor query parameter is documented;
    /// any non-null `pagination.next` fails closed with [`SourceError::PaginationGap`].
    pub async fn shared_envs(
        &self,
        team_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Listing<EnvVarMetadata> {
        let url = match self.url(&["v1", "env"], &[("teamId", team_id)]) {
            Ok(url) => url,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };
        match self.fetch(url, token, deadline).await {
            Ok(bytes) => match serde_json::from_slice::<RawSharedEnvPage>(&bytes) {
                Ok(page) => {
                    let items: Vec<EnvVarMetadata> =
                        page.data.into_iter().map(EnvVarMetadata::from).collect();
                    let error = match page
                        .pagination
                        .as_ref()
                        .map_or(Ok(None), RawPagination::next_cursor)
                    {
                        Ok(None) => None,
                        Ok(Some(_)) => Some(SourceError::PaginationGap),
                        Err(error) => Some(error),
                    };
                    Listing { items, error }
                }
                Err(_) => Listing {
                    items: Vec::new(),
                    error: Some(SourceError::InvalidResponse),
                },
            },
            Err(error) => Listing {
                items: Vec::new(),
                error: Some(error),
            },
        }
    }
}
