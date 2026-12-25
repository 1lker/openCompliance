//! Read-only calls to the Cloudflare Client API v4: strictly HTTP GET requests using a custom
//! Account API Token that stays in memory and never prints, logs or persists.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, SecondsFormat, Utc};
use open_compliance_connectors::http::retry_after_header;
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT};
use reqwest::{Client, StatusCode, header, redirect};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;

use super::rules::{
    Account, AuditLogsSummary, GroupMember, Member, MemberRole, PermissionGroup, Policy,
    SourceError, UserGroup, WafRule, WafRuleOverride, WafRuleset, Zone, ZoneEntitlement,
    ZoneSettingValue,
};

/// The production Cloudflare Client API origin.
pub const API_ORIGIN: &str = "https://api.cloudflare.com";
/// Largest page size documented for `/members` and `/zones` (`per_page` 5..=50).
const STANDARD_PAGE_SIZE: u32 = 50;
/// Largest page size documented for `/iam/user_groups` and group `/members` (`per_page` 1..=500).
const GROUP_PAGE_SIZE: u32 = 500;
/// Sample size queried from Audit Logs v2 (`limit` 1..=1000).
const AUDIT_LOGS_LIMIT: &str = "100";
/// Safety cap on pages per listing to prevent runaway loops; hitting it records a pagination gap.
const MAX_PAGES: u32 = 200;
/// Maximum distinct `actor.context` values retained per Audit Logs v2 summary.
const MAX_ACTOR_CONTEXTS: usize = 20;

/// The Account API Token. Its value never prints or serializes.
pub struct Token(header::HeaderValue);

impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Token(..)")
    }
}

impl Token {
    /// Reads the token as stored in its secret file, trimming surrounding white space.
    /// `None` when empty or unsuitable for an HTTP header.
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

/// One paged listing as far as it was read: the items, and any error that stopped it early.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Deserializes an optional Cloudflare Client API v4 field where both an omitted key (via
/// `#[serde(default)]`) and an explicit JSON `null` resolve to `T::default()`. Cloudflare's Go
/// backend can serialize nil slices and optional strings as explicit `null`
/// (`https://developers.cloudflare.com/api/resources/accounts/subresources/members/methods/list/`,
/// `https://developers.cloudflare.com/api/resources/iam/subresources/user_groups/methods/list/`,
/// `https://developers.cloudflare.com/api/resources/rulesets/subresources/phases/methods/get/`).
fn null_or_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
struct ApiErrorItem {
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    #[serde(default, deserialize_with = "null_or_default")]
    errors: Vec<ApiErrorItem>,
}

#[derive(Deserialize)]
struct SuccessProbe {
    success: bool,
    #[serde(default, deserialize_with = "null_or_default")]
    errors: Vec<ApiErrorItem>,
}

#[derive(Deserialize)]
struct ResultInfo {
    #[serde(default)]
    total_count: Option<u64>,
    #[serde(default)]
    total_pages: Option<u32>,
}

/// Cloudflare Client API v4 success envelope (`https://developers.cloudflare.com/api/`).
/// `result` is required on `success: true` responses so a missing or `null` wrapper is always
/// rejected as `SourceError::InvalidResponse` instead of silently defaulting to an empty list.
#[derive(Deserialize)]
struct Envelope<T> {
    result: T,
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

/// Cloudflare error codes that mean the zone's plan does not include the feature.
const PLAN_GATE_CODES: [i64; 2] = [20001, 1207];

/// Cloudflare error codes that mean the token lacks a permission, or (told apart by the message)
/// that the token itself was refused.
const PERMISSION_CODES: [i64; 2] = [9109, 10000];

/// Cloudflare error codes that only ever mean the token itself was refused: 6003 from
/// `GET /accounts/{account_id}` and 9106 from `/members`, both for a malformed token.
const TOKEN_REFUSED_CODES: [i64; 2] = [6003, 9106];

/// Lowercase fragments of the messages Cloudflare sends with 9109 or 10000 when it refused the token
/// rather than a permission. Observed live; a reworded message falls back to a missing permission,
/// which never passes a check either.
const TOKEN_REFUSED_MESSAGES: [&str; 2] = [
    "invalid access token",
    "bearer token type is no longer supported",
];

fn has_code(item: &ApiErrorItem, codes: &[i64]) -> bool {
    item.code.is_some_and(|code| codes.contains(&code))
}

fn is_plan_gate_error(errors: &[ApiErrorItem]) -> bool {
    errors.iter().any(|item| {
        if has_code(item, &PLAN_GATE_CODES) {
            return true;
        }
        item.message.as_deref().is_some_and(|message| {
            let lower = message.to_ascii_lowercase();
            lower.contains("not entitled")
                || lower.contains("entitlement")
                || lower.contains("upgrade your plan")
                || lower.contains("plan does not include")
                || lower.contains("requires a paid")
                || lower.contains("only available on enterprise")
                || lower.contains("only available for pro")
        })
    })
}

fn is_permission_error_code(errors: &[ApiErrorItem]) -> bool {
    errors.iter().any(|item| has_code(item, &PERMISSION_CODES))
}

/// Whether Cloudflare refused the token itself rather than one resource. Only some endpoints answer
/// HTTP 401 for that: `GET /accounts/{account_id}` answers 400 (6003) to a malformed token and 403
/// (9109) to a deleted one, and `/members` answers 400 (9106) or 403 (10000) to a malformed one.
/// 9109 and 10000 also mean a missing permission, so those two are told apart by their message.
fn is_token_refused(errors: &[ApiErrorItem]) -> bool {
    errors.iter().any(|item| {
        has_code(item, &TOKEN_REFUSED_CODES)
            || item.message.as_deref().is_some_and(|message| {
                let lower = message.to_ascii_lowercase();
                TOKEN_REFUSED_MESSAGES
                    .iter()
                    .any(|fragment| lower.contains(fragment))
            })
    })
}

fn decode_errors(bytes: &[u8]) -> Vec<ApiErrorItem> {
    serde_json::from_slice::<ErrorEnvelope>(bytes)
        .map(|envelope| envelope.errors)
        .unwrap_or_default()
}

fn decode_envelope<T: DeserializeOwned>(bytes: &[u8]) -> Result<Envelope<T>, SourceError> {
    let probe: SuccessProbe =
        serde_json::from_slice(bytes).map_err(|_| SourceError::InvalidResponse)?;
    if !probe.success {
        if is_plan_gate_error(&probe.errors) {
            return Err(SourceError::OutOfLicence);
        }
        if is_permission_error_code(&probe.errors) {
            return Err(SourceError::PermissionDenied);
        }
        return Err(SourceError::InvalidResponse);
    }
    serde_json::from_slice(bytes).map_err(|_| SourceError::InvalidResponse)
}

fn split_comma_outside_quotes(value: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, ch) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                items.push(&value[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    items.push(&value[start..]);
    items
}

/// Parses the reset duration `t=<seconds>` from Cloudflare's `Ratelimit` header
/// (`https://developers.cloudflare.com/fundamentals/api/reference/limits/`), a comma-separated
/// list of structured-field items such as `"default";r=50;t=30, "burst";r=0;t=120`.
/// Selects the maximum `t=` among exhausted (`r=0`) items, falling back to the maximum `t=` across
/// all items when none reports `r=0`.
pub(crate) fn ratelimit_reset(value: &str) -> Option<Duration> {
    let mut exhausted_max: Option<u64> = None;
    let mut overall_max: Option<u64> = None;
    for item in split_comma_outside_quotes(value) {
        let mut remaining: Option<u64> = None;
        let mut reset: Option<u64> = None;
        for part in item.split(';') {
            let part = part.trim();
            if let Some(rest) = part.strip_prefix("r=").or_else(|| part.strip_prefix("R=")) {
                let digits = rest.trim();
                if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) {
                    remaining = digits.parse::<u64>().ok();
                }
            } else if let Some(rest) = part.strip_prefix("t=").or_else(|| part.strip_prefix("T=")) {
                let digits = rest.trim();
                if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) {
                    reset = digits.parse::<u64>().ok();
                }
            }
        }
        if let Some(secs) = reset {
            overall_max = Some(overall_max.map_or(secs, |cur| cur.max(secs)));
            if remaining == Some(0) {
                exhausted_max = Some(exhausted_max.map_or(secs, |cur| cur.max(secs)));
            }
        }
    }
    exhausted_max.or(overall_max).map(Duration::from_secs)
}

enum FetchOutcome {
    Ok(Vec<u8>),
    NotFound(Vec<u8>),
}

#[derive(Deserialize)]
struct RawAccount {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "type")]
    account_type: Option<String>,
    #[serde(default)]
    settings: Option<RawAccountSettings>,
}

#[derive(Deserialize)]
struct RawAccountSettings {
    #[serde(default)]
    enforce_twofactor: Option<bool>,
}

// https://developers.cloudflare.com/api/resources/accounts/subresources/members/methods/list/
#[derive(Deserialize)]
struct RawMember {
    id: String,
    #[serde(default, deserialize_with = "null_or_default")]
    status: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    user: Option<RawMemberUser>,
    #[serde(default, deserialize_with = "null_or_default")]
    roles: Vec<RawMemberRole>,
    #[serde(default, deserialize_with = "null_or_default")]
    policies: Vec<RawPolicy>,
}

#[derive(Deserialize)]
struct RawMemberUser {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    two_factor_authentication_enabled: Option<bool>,
}

#[derive(Deserialize)]
struct RawMemberRole {
    #[serde(default, deserialize_with = "null_or_default")]
    id: String,
    #[serde(default, deserialize_with = "null_or_default")]
    name: String,
}

#[derive(Deserialize)]
struct RawPolicy {
    #[serde(default, deserialize_with = "null_or_default")]
    id: String,
    #[serde(default)]
    access: Option<String>,
    #[serde(default, deserialize_with = "null_or_default")]
    permission_groups: Vec<RawPermissionGroup>,
}

#[derive(Deserialize)]
struct RawPermissionGroup {
    #[serde(default, deserialize_with = "null_or_default")]
    id: String,
    #[serde(default, deserialize_with = "null_or_default")]
    name: String,
}

// https://developers.cloudflare.com/api/resources/iam/subresources/user_groups/methods/list/
#[derive(Deserialize)]
struct RawUserGroup {
    id: String,
    #[serde(default, deserialize_with = "null_or_default")]
    name: String,
    #[serde(default, deserialize_with = "null_or_default")]
    policies: Vec<RawPolicy>,
}

#[derive(Deserialize)]
struct RawGroupMember {
    id: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    status: Option<String>,
}

#[derive(Deserialize)]
struct RawAuditLog {
    #[serde(default)]
    action: Option<RawAuditAction>,
    #[serde(default)]
    actor: Option<RawAuditActor>,
}

#[derive(Deserialize)]
struct RawAuditAction {
    #[serde(default)]
    time: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawAuditActor {
    #[serde(default)]
    context: Option<String>,
}

// https://developers.cloudflare.com/api/resources/zones/methods/list/
#[derive(Deserialize)]
struct RawZone {
    id: String,
    name: String,
    #[serde(default, deserialize_with = "null_or_default")]
    status: String,
    #[serde(default, deserialize_with = "null_or_default")]
    paused: bool,
    #[serde(default, rename = "type")]
    zone_type: Option<String>,
    #[serde(default)]
    plan: Option<RawZonePlan>,
}

#[derive(Deserialize)]
struct RawZonePlan {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    legacy_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

// https://developers.cloudflare.com/api/resources/zones/subresources/entitlements/methods/list/
// `feature.id` is an `int64` number and `deleted_date` is an ISO 8601 timestamp when deleted or
// empty string when active.
#[derive(Deserialize)]
struct RawZoneEntitlement {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    deleted_date: Option<String>,
    #[serde(default)]
    feature: Option<RawEntitlementFeature>,
    #[serde(default)]
    allocation: Option<RawEntitlementAllocation>,
}

#[derive(Deserialize)]
struct RawEntitlementFeature {
    #[serde(default)]
    id: Option<i64>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct RawEntitlementAllocation {
    #[serde(default)]
    value: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct RawZoneSetting {
    #[serde(default)]
    value: Option<serde_json::Value>,
    #[serde(default)]
    editable: Option<bool>,
    #[serde(default)]
    modified_on: Option<DateTime<Utc>>,
}

// https://developers.cloudflare.com/api/resources/rulesets/subresources/phases/methods/get/
#[derive(Deserialize)]
struct RawWafRuleset {
    #[serde(default, deserialize_with = "null_or_default")]
    id: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    last_updated: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "null_or_default")]
    rules: Vec<RawWafRule>,
}

#[derive(Deserialize)]
struct RawWafRule {
    #[serde(default, deserialize_with = "null_or_default")]
    id: String,
    #[serde(default, deserialize_with = "null_or_default")]
    action: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    expression: Option<String>,
    #[serde(default)]
    action_parameters: Option<RawWafActionParameters>,
}

#[derive(Deserialize)]
struct RawWafActionParameters {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    overrides: Option<RawWafOverrides>,
}

#[derive(Deserialize)]
struct RawWafRuleOverride {
    #[serde(default, deserialize_with = "null_or_default")]
    id: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    action: Option<String>,
}

#[derive(Deserialize)]
struct RawWafOverrides {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default, deserialize_with = "null_or_default")]
    rules: Vec<RawWafRuleOverride>,
}

fn convert_policies(raw: Vec<RawPolicy>) -> Vec<Policy> {
    raw.into_iter()
        .map(|policy| Policy {
            id: policy.id,
            access: policy.access,
            permission_groups: policy
                .permission_groups
                .into_iter()
                .map(|group| PermissionGroup {
                    id: group.id,
                    name: group.name,
                })
                .collect(),
        })
        .collect()
}

fn convert_waf_ruleset(raw: RawWafRuleset) -> WafRuleset {
    WafRuleset {
        id: raw.id,
        version: raw.version,
        last_updated: raw.last_updated,
        rules: raw
            .rules
            .into_iter()
            .map(|rule| {
                let (ruleset_id, override_enabled, override_action, override_rules) =
                    match rule.action_parameters {
                        Some(params) => {
                            let (override_enabled, override_action, override_rules) =
                                match params.overrides {
                                    Some(overrides) => (
                                        overrides.enabled,
                                        overrides.action,
                                        overrides
                                            .rules
                                            .into_iter()
                                            .map(|entry| WafRuleOverride {
                                                id: entry.id,
                                                enabled: entry.enabled,
                                                action: entry.action,
                                            })
                                            .collect(),
                                    ),
                                    None => (None, None, Vec::new()),
                                };
                            (params.id, override_enabled, override_action, override_rules)
                        }
                        None => (None, None, None, Vec::new()),
                    };
                WafRule {
                    id: rule.id,
                    action: rule.action,
                    enabled: rule.enabled,
                    expression: rule.expression,
                    ruleset_id,
                    override_enabled,
                    override_action,
                    override_rules,
                }
            })
            .collect(),
    }
}

/// The Cloudflare Client API v4 at one origin.
#[derive(Clone)]
pub struct Cloudflare {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Cloudflare {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Cloudflare")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl Cloudflare {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(redirect::Policy::none())
            .timeout(open_compliance_core::http_defaults::REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    /// Overrides the backoff unit for retry-after=0 tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    /// Reuses the underlying `reqwest::Client` against another local fixture origin inside a
    /// single test runtime to avoid rebuilding TLS roots on every fixture server.
    #[cfg(test)]
    pub(crate) fn with_origin(&self, origin: Url) -> Self {
        Self {
            client: self.client.clone(),
            origin,
            backoff_unit: self.backoff_unit,
        }
    }

    #[cfg(test)]
    pub(crate) fn origin(&self) -> &Url {
        &self.origin
    }

    fn url(&self, segments: &[&str]) -> Result<Url, SourceError> {
        let mut url = self.origin.clone();
        url.set_path("");
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| SourceError::Unavailable)?;
            path.push("client");
            path.push("v4");
            for segment in segments {
                path.push(segment);
            }
        }
        Ok(url)
    }

    /// Issues one read-only HTTP GET request. Handles HTTP 429 rate limits by waiting for
    /// `Retry-After` (or Cloudflare's `Ratelimit` reset `t=...`) while within `deadline`.
    async fn fetch(
        &self,
        url: Url,
        token: &Token,
        deadline: Instant,
    ) -> Result<FetchOutcome, SourceError> {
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
            match response.status() {
                StatusCode::OK => {
                    let bytes = open_compliance_core::connector_response_limit::read_response_body(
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
                    })?;
                    return Ok(FetchOutcome::Ok(bytes));
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::PAYMENT_REQUIRED => return Err(SourceError::OutOfLicence),
                StatusCode::FORBIDDEN => {
                    let bytes = open_compliance_core::connector_response_limit::read_response_body(
                        response,
                        Some(deadline),
                        None,
                    )
                    .await
                    .unwrap_or_default();
                    let errors = decode_errors(&bytes);
                    if is_plan_gate_error(&errors) {
                        return Err(SourceError::OutOfLicence);
                    }
                    if is_token_refused(&errors) {
                        return Err(SourceError::Authentication);
                    }
                    return Err(SourceError::PermissionDenied);
                }
                StatusCode::BAD_REQUEST => {
                    let bytes = open_compliance_core::connector_response_limit::read_response_body(
                        response,
                        Some(deadline),
                        None,
                    )
                    .await
                    .unwrap_or_default();
                    let errors = decode_errors(&bytes);
                    if is_plan_gate_error(&errors) {
                        return Err(SourceError::OutOfLicence);
                    }
                    if is_token_refused(&errors) {
                        return Err(SourceError::Authentication);
                    }
                    return Err(SourceError::InvalidResponse);
                }
                StatusCode::NOT_FOUND => {
                    let bytes = open_compliance_core::connector_response_limit::read_response_body(
                        response,
                        Some(deadline),
                        None,
                    )
                    .await
                    .unwrap_or_default();
                    return Ok(FetchOutcome::NotFound(bytes));
                }
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    let named = retry_after_header(response.headers(), Utc::now())
                        .or_else(|| {
                            let joined = response
                                .headers()
                                .get_all("ratelimit")
                                .iter()
                                .filter_map(|value| value.to_str().ok())
                                .collect::<Vec<_>>()
                                .join(", ");
                            ratelimit_reset(&joined)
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

    async fn fetch_json<T: DeserializeOwned>(
        &self,
        url: Url,
        token: &Token,
        deadline: Instant,
    ) -> Result<T, SourceError> {
        match self.fetch(url, token, deadline).await? {
            FetchOutcome::Ok(bytes) => {
                let envelope = decode_envelope::<T>(&bytes)?;
                Ok(envelope.result)
            }
            FetchOutcome::NotFound(bytes) => {
                let errors = decode_errors(&bytes);
                if is_plan_gate_error(&errors) {
                    Err(SourceError::OutOfLicence)
                } else {
                    Err(SourceError::NotFound)
                }
            }
        }
    }

    /// Reads every page of a Cloudflare page-numbered collection (`page=1..=total_pages`).
    /// Any error after page 1 keeps earlier items and records `PaginationGap` (or `RateLimited` /
    /// `PermissionDenied`) so partial listings never silently pass.
    async fn list_paged<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        extra_query: &[(&str, &str)],
        per_page: u32,
        token: &Token,
        deadline: Instant,
    ) -> Listing<T> {
        let mut page = 1u32;
        let mut items = Vec::new();
        let mut largest_count: Option<u64> = None;
        // A gap never stops the reading: the pages after it can still fail a test.
        let mut gap = false;
        let per_page_text = per_page.to_string();
        loop {
            let mut url = match self.url(segments) {
                Ok(url) => url,
                Err(error) => {
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            {
                let mut pairs = url.query_pairs_mut();
                for (key, value) in extra_query {
                    pairs.append_pair(key, value);
                }
                pairs.append_pair("page", &page.to_string());
                pairs.append_pair("per_page", &per_page_text);
            }
            let first = page == 1;
            let error = match self.fetch(url, token, deadline).await {
                Ok(FetchOutcome::Ok(bytes)) => match decode_envelope::<Vec<T>>(&bytes) {
                    Ok(envelope) => {
                        let page_items = envelope.result;
                        let page_empty = page_items.is_empty();
                        let page_full = page_items.len() >= per_page as usize;
                        items.extend(page_items);
                        // `total_count` ignores our filter on `/zones`, so there only its fall
                        // says something: a record deleted between pages moves one not read yet
                        // onto a page already read.
                        let stated_count =
                            envelope.result_info.as_ref().and_then(|i| i.total_count);
                        gap |= stated_count.is_some() && stated_count < largest_count;
                        largest_count = largest_count.max(stated_count);
                        // `/zones` returns `total_pages` + `total_count`; `/members`,
                        // `/iam/user_groups`, and `/iam/user_groups/{id}/members` return
                        // `result_info: { count, page, per_page, total_count }` without
                        // `total_pages`
                        // (`https://developers.cloudflare.com/api/resources/accounts/subresources/members/methods/list/`,
                        // `https://developers.cloudflare.com/api/resources/iam/subresources/user_groups/methods/list/`).
                        let done = match envelope.result_info {
                            Some(ResultInfo {
                                total_pages: Some(total_pages),
                                ..
                            }) => {
                                if total_pages == 0 || page >= total_pages {
                                    true
                                } else if page_empty {
                                    return Listing {
                                        items,
                                        error: Some(SourceError::PaginationGap),
                                    };
                                } else {
                                    false
                                }
                            }
                            Some(ResultInfo {
                                total_count: Some(total_count),
                                ..
                            }) => {
                                if u64::try_from(items.len()).unwrap_or(u64::MAX) >= total_count {
                                    true
                                } else if page_empty {
                                    return Listing {
                                        items,
                                        error: Some(SourceError::PaginationGap),
                                    };
                                } else {
                                    false
                                }
                            }
                            // A full page without a stated total may not be the last one.
                            _ if page_full => {
                                gap = true;
                                false
                            }
                            _ => true,
                        };
                        if done {
                            return Listing {
                                items,
                                error: gap.then_some(SourceError::PaginationGap),
                            };
                        }
                        if page >= MAX_PAGES {
                            SourceError::PaginationGap
                        } else {
                            page += 1;
                            continue;
                        }
                    }
                    Err(error) => error,
                },
                Ok(FetchOutcome::NotFound(bytes)) => {
                    let errors = decode_errors(&bytes);
                    if is_plan_gate_error(&errors) {
                        SourceError::OutOfLicence
                    } else if first {
                        SourceError::NotFound
                    } else {
                        SourceError::PaginationGap
                    }
                }
                Err(error) if first => error,
                Err(SourceError::RateLimited) => SourceError::RateLimited,
                Err(SourceError::PermissionDenied) => SourceError::PermissionDenied,
                Err(SourceError::OutOfLicence) => SourceError::OutOfLicence,
                Err(SourceError::ResponseTooLarge) => SourceError::ResponseTooLarge,
                Err(_) => SourceError::PaginationGap,
            };
            return Listing {
                items,
                error: Some(error),
            };
        }
    }

    pub async fn account(
        &self,
        account_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<Account, SourceError> {
        let url = self.url(&["accounts", account_id])?;
        let raw: RawAccount = self.fetch_json(url, token, deadline).await?;
        Ok(Account {
            id: raw.id,
            name: raw.name,
            account_type: raw.account_type,
            enforce_twofactor: raw.settings.and_then(|settings| settings.enforce_twofactor),
        })
    }

    pub async fn members(
        &self,
        account_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Listing<Member> {
        let listing = self
            .list_paged::<RawMember>(
                &["accounts", account_id, "members"],
                &[],
                STANDARD_PAGE_SIZE,
                token,
                deadline,
            )
            .await;
        Listing {
            items: listing
                .items
                .into_iter()
                .map(|member| {
                    let (user_id, user_email, two_factor_enabled) = match member.user {
                        Some(user) => (user.id, user.email, user.two_factor_authentication_enabled),
                        None => (None, None, None),
                    };
                    Member {
                        id: member.id,
                        status: member.status,
                        email: member.email,
                        user_id,
                        user_email,
                        two_factor_enabled,
                        roles: member
                            .roles
                            .into_iter()
                            .map(|item| MemberRole {
                                id: item.id,
                                name: item.name,
                            })
                            .collect(),
                        policies: convert_policies(member.policies),
                    }
                })
                .collect(),
            error: listing.error,
        }
    }

    pub async fn user_groups(
        &self,
        account_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Listing<UserGroup> {
        let listing = self
            .list_paged::<RawUserGroup>(
                &["accounts", account_id, "iam", "user_groups"],
                &[],
                GROUP_PAGE_SIZE,
                token,
                deadline,
            )
            .await;
        Listing {
            items: listing
                .items
                .into_iter()
                .map(|group| UserGroup {
                    id: group.id,
                    name: group.name,
                    policies: convert_policies(group.policies),
                })
                .collect(),
            error: listing.error,
        }
    }

    pub async fn user_group_members(
        &self,
        account_id: &str,
        group_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Listing<GroupMember> {
        let listing = self
            .list_paged::<RawGroupMember>(
                &[
                    "accounts",
                    account_id,
                    "iam",
                    "user_groups",
                    group_id,
                    "members",
                ],
                &[],
                GROUP_PAGE_SIZE,
                token,
                deadline,
            )
            .await;
        Listing {
            items: listing
                .items
                .into_iter()
                .map(|member| GroupMember {
                    id: member.id,
                    email: member.email,
                    status: member.status,
                })
                .collect(),
            error: listing.error,
        }
    }

    pub async fn audit_logs(
        &self,
        account_id: &str,
        since: DateTime<Utc>,
        before: DateTime<Utc>,
        token: &Token,
        deadline: Instant,
    ) -> Result<AuditLogsSummary, SourceError> {
        // https://developers.cloudflare.com/api/resources/accounts/subresources/logs/subresources/audit/methods/list/
        // Explicitly request `direction=desc` so bounded sampling (`limit=100`) captures the
        // newest audit events in the window.
        let mut url = self.url(&["accounts", account_id, "logs", "audit"])?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("since", &since.to_rfc3339_opts(SecondsFormat::Secs, true));
            pairs.append_pair("before", &before.to_rfc3339_opts(SecondsFormat::Secs, true));
            pairs.append_pair("direction", "desc");
            pairs.append_pair("limit", AUDIT_LOGS_LIMIT);
        }
        let entries = match self.fetch(url, token, deadline).await? {
            FetchOutcome::Ok(bytes) => decode_envelope::<Vec<RawAuditLog>>(&bytes)?.result,
            FetchOutcome::NotFound(bytes) => {
                let errors = decode_errors(&bytes);
                return Err(if is_plan_gate_error(&errors) {
                    SourceError::OutOfLicence
                } else {
                    SourceError::NotFound
                });
            }
        };
        let sample_count = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        let mut newest_action_time: Option<DateTime<Utc>> = None;
        let mut oldest_action_time: Option<DateTime<Utc>> = None;
        let mut contexts = BTreeSet::new();
        for entry in entries {
            if let Some(time) = entry.action.and_then(|action| action.time) {
                newest_action_time =
                    Some(newest_action_time.map_or(time, |newest| newest.max(time)));
                oldest_action_time =
                    Some(oldest_action_time.map_or(time, |oldest| oldest.min(time)));
            }
            if let Some(context) = entry
                .actor
                .and_then(|actor| actor.context)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                && contexts.len() < MAX_ACTOR_CONTEXTS
            {
                contexts.insert(context);
            }
        }
        Ok(AuditLogsSummary {
            window_since: since,
            window_before: before,
            sample_count,
            newest_action_time,
            oldest_action_time,
            actor_contexts: contexts.into_iter().collect(),
        })
    }

    pub async fn zones(&self, account_id: &str, token: &Token, deadline: Instant) -> Listing<Zone> {
        let listing = self
            .list_paged::<RawZone>(
                &["zones"],
                &[("account.id", account_id), ("status", "active")],
                STANDARD_PAGE_SIZE,
                token,
                deadline,
            )
            .await;
        Listing {
            items: listing
                .items
                .into_iter()
                .map(|zone| {
                    let (plan_id, plan_legacy_id, plan_name) = match zone.plan {
                        Some(plan) => (plan.id, plan.legacy_id, plan.name),
                        None => (None, None, None),
                    };
                    Zone {
                        id: zone.id,
                        name: zone.name,
                        status: zone.status,
                        paused: zone.paused,
                        zone_type: zone.zone_type,
                        plan_id,
                        plan_legacy_id,
                        plan_name,
                    }
                })
                .collect(),
            error: listing.error,
        }
    }

    pub async fn zone_entitlements(
        &self,
        zone_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<Vec<ZoneEntitlement>, SourceError> {
        let url = self.url(&["zones", zone_id, "entitlements"])?;
        let raw: Vec<RawZoneEntitlement> = self.fetch_json(url, token, deadline).await?;
        // https://developers.cloudflare.com/api/resources/zones/subresources/entitlements/methods/list/
        // Ignore deleted entitlements (`deleted_date` is non-empty when deleted, `""` when active).
        Ok(raw
            .into_iter()
            .filter(|entry| {
                entry
                    .deleted_date
                    .as_deref()
                    .is_none_or(|date| date.trim().is_empty())
            })
            .map(|entry| {
                let (feature_id, feature_key, feature_name) = match entry.feature {
                    Some(feature) => (feature.id, feature.key, feature.name),
                    None => (None, None, None),
                };
                let allocated = entry
                    .allocation
                    .and_then(|allocation| allocation.value)
                    .and_then(|value| match value {
                        serde_json::Value::Bool(enabled) => Some(enabled),
                        serde_json::Value::Number(number) => number
                            .as_u64()
                            .map(|count| count > 0)
                            .or_else(|| number.as_i64().map(|count| count > 0)),
                        _ => None,
                    });
                ZoneEntitlement {
                    id: entry.id,
                    feature_id,
                    feature_key,
                    feature_name,
                    allocated,
                }
            })
            .collect())
    }

    pub async fn zone_setting(
        &self,
        zone_id: &str,
        setting_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<ZoneSettingValue, SourceError> {
        let url = self.url(&["zones", zone_id, "settings", setting_id])?;
        let raw: RawZoneSetting = self.fetch_json(url, token, deadline).await?;
        let value = raw.value.and_then(|value| match value {
            serde_json::Value::String(text) => Some(text),
            _ => None,
        });
        Ok(ZoneSettingValue {
            value,
            editable: raw.editable,
            modified_on: raw.modified_on,
        })
    }

    async fn waf_entrypoint(
        &self,
        segments: &[&str],
        token: &Token,
        deadline: Instant,
    ) -> Result<Option<WafRuleset>, SourceError> {
        let url = self.url(segments)?;
        match self.fetch(url, token, deadline).await? {
            FetchOutcome::Ok(bytes) => {
                let envelope = decode_envelope::<RawWafRuleset>(&bytes)?;
                Ok(Some(convert_waf_ruleset(envelope.result)))
            }
            FetchOutcome::NotFound(bytes) => {
                let errors = decode_errors(&bytes);
                if is_plan_gate_error(&errors) {
                    Err(SourceError::OutOfLicence)
                } else {
                    Ok(None)
                }
            }
        }
    }

    pub async fn zone_waf_entrypoint(
        &self,
        zone_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<Option<WafRuleset>, SourceError> {
        self.waf_entrypoint(
            &[
                "zones",
                zone_id,
                "rulesets",
                "phases",
                "http_request_firewall_managed",
                "entrypoint",
            ],
            token,
            deadline,
        )
        .await
    }

    pub async fn account_waf_entrypoint(
        &self,
        account_id: &str,
        token: &Token,
        deadline: Instant,
    ) -> Result<Option<WafRuleset>, SourceError> {
        self.waf_entrypoint(
            &[
                "accounts",
                account_id,
                "rulesets",
                "phases",
                "http_request_firewall_managed",
                "entrypoint",
            ],
            token,
            deadline,
        )
        .await
    }
}
