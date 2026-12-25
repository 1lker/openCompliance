//! Read-only calls to the PagerDuty REST API v2: classic offset pagination (`limit=100`,
//! `offset`, `total=true`, 10,000-record ceiling) and cursor pagination (`limit=100`, `cursor`,
//! `next_cursor`, `more`), bounded by the run deadline and shared rate-limit backoff constants.

use std::{collections::HashSet, fmt, time::Duration};

use chrono::{DateTime, Utc};
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer};
use tokio::time::Instant;
use url::Url;

use super::{
    auth::{
        AuthHeader, CORE_OAUTH_SCOPES, OauthToken, Region, SCOPE_AUDIT_RECORDS,
        SCOPE_INCIDENT_REVIEWS, SCOPE_PRIORITIES, SecretValue, TokenFailure, canonical_origin,
        request_oauth_token, wait_for_retry,
    },
    rules::{
        ActionItem, AuditRecord, EscalationPolicy, EscalationRule, EscalationTarget, Incident,
        IncidentAcknowledgement, IncidentLogEntry, IncidentReview, Oncall, Schedule, Service,
        SourceError, User,
    },
};

/// Maximum page size documented by PagerDuty REST API v2 pagination (`limit=100`).
/// Reference: <https://docs.pagerduty.com/developer/pagination>
pub const PAGE_LIMIT: u32 = 100;

/// Classic pagination hard ceiling enforced by PagerDuty (`offset + limit <= 10,000`).
/// Reference: <https://docs.pagerduty.com/developer/pagination>
pub(crate) const CLASSIC_PAGINATION_MAX_RECORDS: u32 = 10_000;

/// Required REST API v2 Accept header.
const ACCEPT_V2: &str = "application/vnd.pagerduty+json;version=2";

const SERVICES_PATH: &str = "/services";
const ESCALATION_POLICIES_PATH: &str = "/escalation_policies";
const SCHEDULES_PATH: &str = "/schedules";
const ONCALLS_PATH: &str = "/oncalls";
const USERS_PATH: &str = "/users";
const INCIDENTS_PATH: &str = "/incidents";
const INCIDENT_REVIEWS_PATH: &str = "/incidents/reviews";
const INCIDENT_REVIEW_ACTION_ITEMS_PATH: &str = "/incidents/reviews/action_items";
const AUDIT_RECORDS_PATH: &str = "/audit/records";
const PRIORITIES_PATH: &str = "/priorities";

/// One paginated listing as far as it was read: the collected items and any error that stopped it.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
}

/// Decoded page of a PagerDuty classic offset-paginated endpoint.
#[derive(Debug)]
pub struct ClassicPage<T> {
    pub items: Vec<T>,
    pub more: bool,
    pub total: Option<u64>,
}

/// Decoded page of a PagerDuty cursor-paginated endpoint.
#[derive(Debug)]
pub struct CursorPage<T> {
    pub items: Vec<T>,
    pub more: Option<bool>,
    pub next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    #[serde(default)]
    error: Option<ErrorBody>,
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    errors: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct RawReference {
    id: String,
    #[serde(default)]
    summary: Option<String>,
}

#[derive(Deserialize)]
struct ServicesPage {
    services: Vec<RawService>,
    more: bool,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Deserialize)]
struct RawService {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    status: String,
    #[serde(default)]
    escalation_policy: Option<RawReference>,
}

#[derive(Deserialize)]
struct EscalationPoliciesPage {
    escalation_policies: Vec<RawEscalationPolicy>,
    more: bool,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Deserialize)]
struct RawEscalationPolicy {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    escalation_rules: Vec<RawEscalationRule>,
}

#[derive(Deserialize)]
struct RawEscalationRule {
    #[serde(default)]
    targets: Vec<RawEscalationTarget>,
}

#[derive(Deserialize)]
struct RawEscalationTarget {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    summary: Option<String>,
}

#[derive(Deserialize)]
struct SchedulesPage {
    schedules: Vec<RawSchedule>,
    more: bool,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Deserialize)]
struct RawSchedule {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    summary: Option<String>,
}

#[derive(Deserialize)]
struct OncallsPage {
    oncalls: Vec<RawOncall>,
    more: bool,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Deserialize)]
struct RawOncall {
    #[serde(default)]
    escalation_policy: Option<RawReference>,
    #[serde(default)]
    escalation_level: Option<u32>,
    #[serde(default)]
    schedule: Option<RawReference>,
    #[serde(default)]
    user: Option<RawReference>,
    #[serde(default)]
    start: Option<DateTime<Utc>>,
    #[serde(default)]
    end: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct UsersPage {
    users: Vec<RawUser>,
    more: bool,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Deserialize)]
struct RawUser {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    summary: Option<String>,
}

fn null_as_empty_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
struct RawPriority {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    summary: Option<String>,
}

/// Reference: <https://docs.pagerduty.com/developer/api/reference/rest/priorities/list-priorities>
#[derive(Deserialize)]
struct PrioritiesPage {
    priorities: Vec<RawPriority>,
    #[serde(default)]
    more: bool,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Deserialize)]
struct RawAcknowledgement {
    at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct IncidentsPage {
    incidents: Vec<RawIncident>,
    more: bool,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Deserialize)]
struct RawIncident {
    id: String,
    #[serde(default)]
    incident_number: Option<u64>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    status: String,
    urgency: String,
    #[serde(default)]
    priority: Option<RawPriority>,
    #[serde(default)]
    service: Option<RawReference>,
    created_at: DateTime<Utc>,
    #[serde(default)]
    resolved_at: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "null_as_empty_vec")]
    acknowledgements: Vec<RawAcknowledgement>,
    #[serde(default)]
    resolve_reason: Option<RawResolveReason>,
}

/// Why PagerDuty resolved an incident on its own; merging is the only documented reason.
#[derive(Deserialize)]
struct RawResolveReason {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    incident: Option<RawReference>,
}

/// The `resolve_reason` type of an incident merged into another one.
const MERGE_RESOLVE_REASON: &str = "merge_resolve_reason";

#[derive(Deserialize)]
struct LogEntriesPage {
    log_entries: Vec<RawLogEntry>,
    more: bool,
    #[serde(default)]
    total: Option<u64>,
}

#[derive(Deserialize)]
struct RawLogEntry {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    created_at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct IncidentReviewsPage {
    incident_reviews: Vec<RawIncidentReview>,
    #[serde(default)]
    more: Option<bool>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct RawIncidentReview {
    id: String,
    incident_id: String,
    status: String,
    #[serde(default)]
    completed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    action_item_count: u32,
    #[serde(default)]
    completed_action_item_count: u32,
}

#[derive(Deserialize)]
struct ActionItemsPage {
    action_items: Vec<RawActionItem>,
    #[serde(default)]
    more: Option<bool>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct RawActionItem {
    id: String,
    incident_id: String,
    status: String,
    #[serde(default)]
    completed_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct AuditRecordsPage {
    records: Vec<RawAuditRecord>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct RawAuditRecord {
    id: String,
    execution_time: DateTime<Utc>,
}

/// Primary live wire value (`acknowledge_log_entry`) plus defensive fallback alias
/// (`acknowledgement_log_entry`) from PagerDuty's OpenAPI sub-schema.
pub(crate) fn is_acknowledge_log_entry(kind: &str) -> bool {
    let trimmed = kind.trim();
    trimmed.eq_ignore_ascii_case("acknowledge_log_entry")
        || trimmed.eq_ignore_ascii_case("acknowledgement_log_entry")
}

/// PagerDuty incident resolution overview log entry type (`resolve_log_entry`).
pub(crate) fn is_resolve_log_entry(kind: &str) -> bool {
    kind.trim().eq_ignore_ascii_case("resolve_log_entry")
}

fn valid_path_segment(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id.chars().any(|ch| {
            ch.is_control() || ch.is_whitespace() || matches!(ch, '/' | '\\' | '?' | '#' | '%')
        })
}

fn rfc3339_utc(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn error_snippets(body: &[u8]) -> (Option<i64>, Vec<String>) {
    let Ok(envelope) = serde_json::from_slice::<ErrorEnvelope>(body) else {
        return (None, Vec::new());
    };
    let code = envelope
        .error
        .as_ref()
        .and_then(|e| e.code)
        .or(envelope.code);
    let mut snippets = Vec::new();
    if let Some(message) = envelope.message {
        snippets.push(message.to_ascii_lowercase());
    }
    if let Some(err) = envelope.error {
        if let Some(message) = err.message {
            snippets.push(message.to_ascii_lowercase());
        }
        if let Some(errors) = err.errors {
            for item in errors {
                snippets.push(item.to_ascii_lowercase());
            }
        }
    }
    (code, snippets)
}

fn mentions_plan_gating(snippets: &[String]) -> bool {
    const PHRASES: [&str; 5] = [
        "missing account ability",
        "not included in your plan",
        "pricing plan",
        "upgrade your plan",
        "does not have the abilities",
    ];
    snippets
        .iter()
        .any(|text| PHRASES.iter().any(|phrase| text.contains(phrase)))
}

fn mentions_pagination_ceiling(snippets: &[String]) -> bool {
    snippets.iter().any(|text| {
        text.contains("offset")
            && (text.contains("10000")
                || text.contains("10,000")
                || text.contains("limit")
                || text.contains("exceed")
                || text.contains("maximum"))
    })
}

/// Classifies a non-200 PagerDuty REST API v2 HTTP status and body into a [`SourceError`].
/// Reference: <https://docs.pagerduty.com/developer/errors>
pub(crate) fn classify_http_error(status: StatusCode, body: &[u8]) -> SourceError {
    let (code, snippets) = error_snippets(body);
    if status == StatusCode::UNAUTHORIZED || matches!(code, Some(2006 | 2012)) {
        return SourceError::Authentication;
    }
    if status == StatusCode::PAYMENT_REQUIRED || code == Some(2014) {
        return SourceError::PlanNotIncluded;
    }
    if status == StatusCode::TOO_MANY_REQUESTS || code == Some(2020) {
        return SourceError::RateLimited;
    }
    if status == StatusCode::FORBIDDEN {
        return if mentions_plan_gating(&snippets) {
            SourceError::PlanNotIncluded
        } else {
            SourceError::ScopeDenied
        };
    }
    if status == StatusCode::BAD_REQUEST {
        return if mentions_pagination_ceiling(&snippets) {
            SourceError::PaginationGap
        } else {
            SourceError::InvalidResponse
        };
    }
    SourceError::Unavailable
}

fn map_page_error(first: bool, error: SourceError) -> SourceError {
    match error {
        SourceError::Authentication
        | SourceError::ScopeDenied
        | SourceError::PlanNotIncluded
        | SourceError::RateLimited
        | SourceError::ResponseTooLarge => error,
        other if first => other,
        _ => SourceError::PaginationGap,
    }
}

fn non_empty_id(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn oncall_dedup_key(oncall: &Oncall) -> Option<String> {
    Some(format!(
        "{}|{}|{}|{}|{}|{}",
        oncall.escalation_policy_id.as_deref().unwrap_or(""),
        oncall
            .escalation_level
            .map(|level| level.to_string())
            .unwrap_or_default(),
        oncall.schedule_id.as_deref().unwrap_or(""),
        oncall.user_id.as_deref().unwrap_or(""),
        oncall.start.map(|ts| ts.to_rfc3339()).unwrap_or_default(),
        oncall.end.map(|ts| ts.to_rfc3339()).unwrap_or_default(),
    ))
}

/// Read-only PagerDuty REST API v2 and OAuth 2.0 HTTP client.
pub struct PagerdutyClient {
    client: Client,
    api_origin: Url,
    token_origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for PagerdutyClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PagerdutyClient")
            .field("api_origin", &canonical_origin(&self.api_origin))
            .field("token_origin", &canonical_origin(&self.token_origin))
            .finish_non_exhaustive()
    }
}

impl PagerdutyClient {
    pub fn new(api_origin: Url, token_origin: Url) -> Result<Self, SourceError> {
        let https_only = api_origin.scheme() == "https" && token_origin.scheme() == "https";
        let client = Client::builder()
            .https_only(https_only)
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            api_origin,
            token_origin,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    /// Obtains an OAuth 2.0 bearer token for the specified scopes.
    pub async fn oauth_token(
        &self,
        region: Region,
        subdomain: &str,
        client_id: &str,
        secret: &SecretValue,
        scopes: &[&str],
        deadline: Instant,
    ) -> Result<OauthToken, TokenFailure> {
        request_oauth_token(
            &self.client,
            &self.token_origin,
            region,
            subdomain,
            client_id,
            secret,
            scopes,
            self.backoff_unit,
            deadline,
        )
        .await
    }

    /// Obtains a short-lived bearer token carrying the six core read-only scopes.
    pub async fn core_oauth_token(
        &self,
        region: Region,
        subdomain: &str,
        client_id: &str,
        secret: &SecretValue,
        deadline: Instant,
    ) -> Result<OauthToken, TokenFailure> {
        self.oauth_token(
            region,
            subdomain,
            client_id,
            secret,
            &CORE_OAUTH_SCOPES,
            deadline,
        )
        .await
    }

    /// Obtains an isolated bearer token for the optional plan-gated `incident_reviews.read` scope
    /// so an OAuth app or plan without Post-Incident Reviews still completes core checks cleanly.
    pub async fn incident_reviews_oauth_token(
        &self,
        region: Region,
        subdomain: &str,
        client_id: &str,
        secret: &SecretValue,
        deadline: Instant,
    ) -> Result<AuthHeader, TokenFailure> {
        self.oauth_token(
            region,
            subdomain,
            client_id,
            secret,
            &[SCOPE_INCIDENT_REVIEWS],
            deadline,
        )
        .await
        .map(|token| token.header)
    }

    /// Obtains an isolated bearer token for the optional plan-gated `audit_records.read` scope so
    /// an OAuth app without Audit Trail access still completes Checks 1-3 cleanly.
    pub async fn audit_oauth_token(
        &self,
        region: Region,
        subdomain: &str,
        client_id: &str,
        secret: &SecretValue,
        deadline: Instant,
    ) -> Result<AuthHeader, TokenFailure> {
        self.oauth_token(
            region,
            subdomain,
            client_id,
            secret,
            &[SCOPE_AUDIT_RECORDS],
            deadline,
        )
        .await
        .map(|token| token.header)
    }

    /// Obtains an isolated bearer token for the `priorities.read` scope, so an OAuth app without it
    /// still completes every other read.
    pub async fn priorities_oauth_token(
        &self,
        region: Region,
        subdomain: &str,
        client_id: &str,
        secret: &SecretValue,
        deadline: Instant,
    ) -> Result<AuthHeader, TokenFailure> {
        self.oauth_token(
            region,
            subdomain,
            client_id,
            secret,
            &[SCOPE_PRIORITIES],
            deadline,
        )
        .await
        .map(|token| token.header)
    }

    fn build_url(&self, path: &str, query: &[(&str, &str)]) -> Url {
        let mut url = self.api_origin.clone();
        url.set_path(path);
        url.set_query(None);
        url.set_fragment(None);
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        url
    }

    /// Performs one read-only GET against the PagerDuty REST API v2 with bounded 429 retries.
    pub async fn get_json_bytes(
        &self,
        url: Url,
        auth: &AuthHeader,
        deadline: Instant,
    ) -> Result<Vec<u8>, SourceError> {
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, ACCEPT_V2)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, auth.header_value());
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            let status = response.status();
            if status == StatusCode::OK {
                return match open_compliance_core::connector_response_limit::read_response_body(
                    response,
                    Some(deadline),
                    None,
                )
                .await
                {
                    Ok(bytes) => Ok(bytes),
                    Err(
                        open_compliance_core::connector_response_limit::BodyReadError::TooLarge,
                    ) => Err(SourceError::ResponseTooLarge),
                    Err(
                        open_compliance_core::connector_response_limit::BodyReadError::TimedOut,
                    ) if rate_limited => Err(SourceError::RateLimited),
                    Err(
                        open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                        | open_compliance_core::connector_response_limit::BodyReadError::Transport,
                    ) => Err(SourceError::Unavailable),
                };
            }
            if status == StatusCode::TOO_MANY_REQUESTS {
                rate_limited = true;
                if retries > BACKOFF_DOUBLINGS {
                    return Err(SourceError::RateLimited);
                }
                let wait = wait_for_retry(response.headers(), self.backoff_unit, retries);
                if wait >= deadline.saturating_duration_since(Instant::now()) {
                    return Err(SourceError::RateLimited);
                }
                tokio::time::sleep(wait).await;
                retries += 1;
                continue;
            }
            if status == StatusCode::UNAUTHORIZED {
                return Err(SourceError::Authentication);
            }
            if status == StatusCode::PAYMENT_REQUIRED {
                return Err(SourceError::PlanNotIncluded);
            }
            let body = open_compliance_core::connector_response_limit::read_error_body(
                response,
                Some(deadline),
                None,
            )
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
            return Err(classify_http_error(status, &body));
        }
    }

    /// Reads every page of a classic offset-paginated endpoint (`limit=100`, `offset`, `total=true`)
    /// enforcing fail-closed completeness invariants and the 10,000-record classic ceiling.
    pub async fn paginate_classic<T, F, K>(
        &self,
        path: &str,
        extra_query: &[(&str, &str)],
        auth: &AuthHeader,
        deadline: Instant,
        parse_page: F,
        dedup_key: K,
    ) -> Listing<T>
    where
        F: Fn(&[u8]) -> Option<ClassicPage<T>>,
        K: Fn(&T) -> Option<String>,
    {
        let mut offset: u32 = 0;
        let mut collected = Vec::new();
        let mut seen_keys = HashSet::new();
        let mut raw_count: usize = 0;
        let mut expected_total: Option<u64> = None;
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            let page_limit = PAGE_LIMIT.min(CLASSIC_PAGINATION_MAX_RECORDS - offset);
            let limit_str = page_limit.to_string();
            let offset_str = offset.to_string();
            let mut query: Vec<(&str, &str)> = Vec::with_capacity(extra_query.len() + 3);
            query.push(("limit", &limit_str));
            query.push(("offset", &offset_str));
            query.push(("total", "true"));
            query.extend_from_slice(extra_query);
            let url = self.build_url(path, &query);

            let bytes = match self.get_json_bytes(url, auth, deadline).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Listing {
                        items: collected,
                        error: Some(map_page_error(first, error)),
                    };
                }
            };

            let Some(page) = parse_page(&bytes) else {
                return Listing {
                    items: collected,
                    error: Some(if first {
                        SourceError::InvalidResponse
                    } else {
                        SourceError::PaginationGap
                    }),
                };
            };

            if let Some(total) = page.total {
                if total > u64::from(CLASSIC_PAGINATION_MAX_RECORDS) {
                    return Listing {
                        items: collected,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                // The largest total stands: a record deleted between pages lowers the next one and
                // moves a record not read yet onto a page already read.
                expected_total = expected_total.max(Some(total));
            }

            let page_len = page.items.len();
            let Some(next_raw) = raw_count.checked_add(page_len) else {
                return Listing {
                    items: collected,
                    error: Some(SourceError::PaginationGap),
                };
            };
            raw_count = next_raw;

            for item in page.items {
                let Some(key) = dedup_key(&item) else {
                    return Listing {
                        items: collected,
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                };
                if seen_keys.insert(key) {
                    collected.push(item);
                }
            }

            if page.more {
                if page_len == 0 {
                    return Listing {
                        items: collected,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                let next_offset = u32::try_from(page_len)
                    .ok()
                    .and_then(|count| offset.checked_add(count));
                match next_offset {
                    Some(next) if next < CLASSIC_PAGINATION_MAX_RECORDS => {
                        offset = next;
                    }
                    _ => {
                        return Listing {
                            items: collected,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                }
            } else {
                if expected_total.is_some_and(|total| {
                    (collected.len() as u64) < total || (raw_count as u64) < total
                }) {
                    return Listing {
                        items: collected,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                return Listing {
                    items: collected,
                    error: None,
                };
            }
        }
    }

    /// Reads every page of a cursor-paginated endpoint (`limit=100`, `cursor`, `next_cursor`,
    /// optional `more`) with cursor-loop, blank-cursor, and `more==true && next_cursor==None`
    /// guards bounded by `deadline`.
    pub async fn paginate_cursor<T, F, K>(
        &self,
        path: &str,
        extra_query: &[(&str, &str)],
        auth: &AuthHeader,
        deadline: Instant,
        parse_page: F,
        dedup_key: K,
    ) -> Listing<T>
    where
        F: Fn(&[u8]) -> Option<CursorPage<T>>,
        K: Fn(&T) -> Option<String>,
    {
        let mut cursor: Option<String> = None;
        let mut seen_cursors = HashSet::new();
        let mut seen_keys = HashSet::new();
        let mut collected = Vec::new();
        let mut page_number = 0usize;

        loop {
            page_number += 1;
            let first = page_number == 1;
            let limit_str = PAGE_LIMIT.to_string();
            let mut query: Vec<(&str, &str)> = Vec::with_capacity(extra_query.len() + 2);
            query.push(("limit", &limit_str));
            query.extend_from_slice(extra_query);
            if let Some(current) = cursor.as_deref() {
                query.push(("cursor", current));
            }
            let url = self.build_url(path, &query);

            let bytes = match self.get_json_bytes(url, auth, deadline).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Listing {
                        items: collected,
                        error: Some(map_page_error(first, error)),
                    };
                }
            };

            let Some(page) = parse_page(&bytes) else {
                return Listing {
                    items: collected,
                    error: Some(if first {
                        SourceError::InvalidResponse
                    } else {
                        SourceError::PaginationGap
                    }),
                };
            };

            for item in page.items {
                let Some(key) = dedup_key(&item) else {
                    return Listing {
                        items: collected,
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                };
                if seen_keys.insert(key) {
                    collected.push(item);
                }
            }

            match page.next_cursor {
                Some(next) => {
                    if next.trim().is_empty() || !seen_cursors.insert(next.clone()) {
                        return Listing {
                            items: collected,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    cursor = Some(next);
                }
                None => {
                    if page.more == Some(true) {
                        return Listing {
                            items: collected,
                            error: Some(SourceError::PaginationGap),
                        };
                    }
                    return Listing {
                        items: collected,
                        error: None,
                    };
                }
            }
        }
    }

    /// Lists all PagerDuty services (`GET /services`, scope `services.read`).
    pub async fn services(&self, auth: &AuthHeader, deadline: Instant) -> Listing<Service> {
        self.paginate_classic(
            SERVICES_PATH,
            &[],
            auth,
            deadline,
            |bytes| {
                let page: ServicesPage = serde_json::from_slice(bytes).ok()?;
                let items = page
                    .services
                    .into_iter()
                    .map(|raw| Service {
                        id: raw.id,
                        name: raw.name,
                        summary: raw.summary,
                        status: raw.status,
                        escalation_policy_id: raw
                            .escalation_policy
                            .as_ref()
                            .map(|ep| ep.id.clone()),
                        escalation_policy_summary: raw.escalation_policy.and_then(|ep| ep.summary),
                    })
                    .collect();
                Some(ClassicPage {
                    items,
                    more: page.more,
                    total: page.total,
                })
            },
            |service| non_empty_id(&service.id),
        )
        .await
    }

    /// Lists all PagerDuty escalation policies (`GET /escalation_policies`, scope
    /// `escalation_policies.read`).
    pub async fn escalation_policies(
        &self,
        auth: &AuthHeader,
        deadline: Instant,
    ) -> Listing<EscalationPolicy> {
        self.paginate_classic(
            ESCALATION_POLICIES_PATH,
            &[],
            auth,
            deadline,
            |bytes| {
                let page: EscalationPoliciesPage = serde_json::from_slice(bytes).ok()?;
                let items = page
                    .escalation_policies
                    .into_iter()
                    .map(|raw| EscalationPolicy {
                        id: raw.id,
                        name: raw.name,
                        summary: raw.summary,
                        escalation_rules: raw
                            .escalation_rules
                            .into_iter()
                            .map(|rule| EscalationRule {
                                targets: rule
                                    .targets
                                    .into_iter()
                                    .map(|target| EscalationTarget {
                                        id: target.id,
                                        kind: target.kind,
                                        summary: target.summary,
                                    })
                                    .collect(),
                            })
                            .collect(),
                    })
                    .collect();
                Some(ClassicPage {
                    items,
                    more: page.more,
                    total: page.total,
                })
            },
            |policy| non_empty_id(&policy.id),
        )
        .await
    }

    /// Lists all PagerDuty v2 on-call schedules (`GET /schedules`, scope `schedules.read`).
    pub async fn schedules(&self, auth: &AuthHeader, deadline: Instant) -> Listing<Schedule> {
        self.paginate_classic(
            SCHEDULES_PATH,
            &[],
            auth,
            deadline,
            |bytes| {
                let page: SchedulesPage = serde_json::from_slice(bytes).ok()?;
                let items = page
                    .schedules
                    .into_iter()
                    .map(|raw| Schedule {
                        id: raw.id,
                        name: raw.name,
                        summary: raw.summary,
                    })
                    .collect();
                Some(ClassicPage {
                    items,
                    more: page.more,
                    total: page.total,
                })
            },
            |schedule| non_empty_id(&schedule.id),
        )
        .await
    }

    /// Lists active PagerDuty on-call entries at `observed_at` (`GET /oncalls` with `since`,
    /// `until`, and `time_zone=UTC`, scope `oncalls.read`).
    pub async fn oncalls(
        &self,
        auth: &AuthHeader,
        observed_at: DateTime<Utc>,
        deadline: Instant,
    ) -> Listing<Oncall> {
        let at = rfc3339_utc(observed_at);
        self.paginate_classic(
            ONCALLS_PATH,
            &[
                ("since", at.as_str()),
                ("until", at.as_str()),
                ("time_zone", "UTC"),
            ],
            auth,
            deadline,
            |bytes| {
                let page: OncallsPage = serde_json::from_slice(bytes).ok()?;
                let items = page
                    .oncalls
                    .into_iter()
                    .map(|raw| Oncall {
                        escalation_policy_id: raw.escalation_policy.map(|ep| ep.id),
                        escalation_level: raw.escalation_level,
                        schedule_id: raw.schedule.as_ref().map(|schedule| schedule.id.clone()),
                        schedule_summary: raw.schedule.and_then(|schedule| schedule.summary),
                        user_id: raw.user.as_ref().map(|user| user.id.clone()),
                        user_summary: raw.user.and_then(|user| user.summary),
                        start: raw.start,
                        end: raw.end,
                    })
                    .collect();
                Some(ClassicPage {
                    items,
                    more: page.more,
                    total: page.total,
                })
            },
            oncall_dedup_key,
        )
        .await
    }

    /// Lists all PagerDuty users (`GET /users`, scope `users.read`).
    pub async fn users(&self, auth: &AuthHeader, deadline: Instant) -> Listing<User> {
        self.paginate_classic(
            USERS_PATH,
            &[],
            auth,
            deadline,
            |bytes| {
                let page: UsersPage = serde_json::from_slice(bytes).ok()?;
                let items = page
                    .users
                    .into_iter()
                    .map(|raw| User {
                        id: raw.id,
                        name: raw.name,
                        summary: raw.summary,
                    })
                    .collect();
                Some(ClassicPage {
                    items,
                    more: page.more,
                    total: page.total,
                })
            },
            |user| non_empty_id(&user.id),
        )
        .await
    }

    /// Lists the names of the account's incident priorities (`GET /priorities`, scope
    /// `priorities.read`), each as an incident would state it: its name, or else its summary.
    pub async fn priority_names(&self, auth: &AuthHeader, deadline: Instant) -> Listing<String> {
        self.paginate_classic(
            PRIORITIES_PATH,
            &[],
            auth,
            deadline,
            |bytes| {
                let page: PrioritiesPage = serde_json::from_slice(bytes).ok()?;
                Some(ClassicPage {
                    items: page
                        .priorities
                        .into_iter()
                        .map(|priority| {
                            [priority.name, priority.summary]
                                .into_iter()
                                .flatten()
                                .find(|text| !text.trim().is_empty())
                                .unwrap_or_default()
                        })
                        .collect(),
                    more: page.more,
                    total: page.total,
                })
            },
            |name| non_empty_id(name),
        )
        .await
    }

    /// Lists all PagerDuty incidents in `[since, until]` (`GET /incidents` with `time_zone=UTC`
    /// and `include[]=priorities`, scope `incidents.read`).
    pub async fn incidents(
        &self,
        auth: &AuthHeader,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
        deadline: Instant,
    ) -> Listing<Incident> {
        let since_str = rfc3339_utc(since);
        let until_str = rfc3339_utc(until);
        self.paginate_classic(
            INCIDENTS_PATH,
            &[
                ("since", since_str.as_str()),
                ("until", until_str.as_str()),
                ("time_zone", "UTC"),
                ("include[]", "priorities"),
            ],
            auth,
            deadline,
            |bytes| {
                let page: IncidentsPage = serde_json::from_slice(bytes).ok()?;
                let items = page
                    .incidents
                    .into_iter()
                    .map(|raw| {
                        let (priority_name, priority_summary) = match raw.priority {
                            Some(priority) => (priority.name, priority.summary),
                            None => (None, None),
                        };
                        Incident {
                            id: raw.id,
                            incident_number: raw.incident_number,
                            title: raw.title,
                            summary: raw.summary,
                            status: raw.status,
                            urgency: raw.urgency,
                            priority_name,
                            priority_summary,
                            service_id: raw.service.as_ref().map(|s| s.id.clone()),
                            service_summary: raw.service.and_then(|s| s.summary),
                            created_at: raw.created_at,
                            resolved_at: raw.resolved_at,
                            acknowledgements: raw
                                .acknowledgements
                                .into_iter()
                                .map(|ack| IncidentAcknowledgement { at: ack.at })
                                .collect(),
                            log_acknowledged_at: None,
                            log_resolved_at: None,
                            merged_into: raw
                                .resolve_reason
                                .filter(|reason| {
                                    reason.kind.as_deref() == Some(MERGE_RESOLVE_REASON)
                                })
                                .and_then(|reason| reason.incident)
                                .map(|target| target.id),
                        }
                    })
                    .collect();
                Some(ClassicPage {
                    items,
                    more: page.more,
                    total: page.total,
                })
            },
            |incident| non_empty_id(&incident.id),
        )
        .await
    }

    /// Lists overview log entries for one PagerDuty incident (`GET /incidents/{id}/log_entries`
    /// with `is_overview=true` and `time_zone=UTC`, scope `incidents.read`).
    pub async fn incident_log_entries(
        &self,
        auth: &AuthHeader,
        incident_id: &str,
        deadline: Instant,
    ) -> Listing<IncidentLogEntry> {
        if !valid_path_segment(incident_id) {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::InvalidResponse),
            };
        }
        let path = format!("/incidents/{incident_id}/log_entries");
        self.paginate_classic(
            &path,
            &[("is_overview", "true"), ("time_zone", "UTC")],
            auth,
            deadline,
            |bytes| {
                let page: LogEntriesPage = serde_json::from_slice(bytes).ok()?;
                let items = page
                    .log_entries
                    .into_iter()
                    .map(|raw| IncidentLogEntry {
                        id: raw.id,
                        kind: raw.kind,
                        created_at: raw.created_at,
                    })
                    .collect();
                Some(ClassicPage {
                    items,
                    more: page.more,
                    total: page.total,
                })
            },
            |entry| non_empty_id(&entry.id),
        )
        .await
    }

    /// Lists PagerDuty Post-Incident Reviews created at or after `created_since`
    /// (`GET /incidents/reviews`, cursor-paginated, scope `incident_reviews.read`).
    pub async fn incident_reviews(
        &self,
        auth: &AuthHeader,
        created_since: DateTime<Utc>,
        deadline: Instant,
    ) -> Listing<IncidentReview> {
        let since_str = rfc3339_utc(created_since);
        self.paginate_cursor(
            INCIDENT_REVIEWS_PATH,
            &[("created_since", since_str.as_str())],
            auth,
            deadline,
            |bytes| {
                let page: IncidentReviewsPage = serde_json::from_slice(bytes).ok()?;
                let items = page
                    .incident_reviews
                    .into_iter()
                    .map(|raw| IncidentReview {
                        id: raw.id,
                        incident_id: raw.incident_id,
                        status: raw.status,
                        completed_at: raw.completed_at,
                        action_item_count: raw.action_item_count,
                        completed_action_item_count: raw.completed_action_item_count,
                    })
                    .collect();
                Some(CursorPage {
                    items,
                    more: page.more,
                    next_cursor: page.next_cursor,
                })
            },
            |review| non_empty_id(&review.id),
        )
        .await
    }

    /// Lists PagerDuty Post-Incident Review follow-up action items created at or after
    /// `created_since` (`GET /incidents/reviews/action_items`, cursor-paginated, scope
    /// `incident_reviews.read`).
    pub async fn incident_review_action_items(
        &self,
        auth: &AuthHeader,
        created_since: DateTime<Utc>,
        deadline: Instant,
    ) -> Listing<ActionItem> {
        let since_str = rfc3339_utc(created_since);
        self.paginate_cursor(
            INCIDENT_REVIEW_ACTION_ITEMS_PATH,
            &[("created_since", since_str.as_str())],
            auth,
            deadline,
            |bytes| {
                let page: ActionItemsPage = serde_json::from_slice(bytes).ok()?;
                let items = page
                    .action_items
                    .into_iter()
                    .map(|raw| ActionItem {
                        id: raw.id,
                        incident_id: raw.incident_id,
                        status: raw.status,
                        completed_at: raw.completed_at,
                    })
                    .collect();
                Some(CursorPage {
                    items,
                    more: page.more,
                    next_cursor: page.next_cursor,
                })
            },
            |item| non_empty_id(&item.id),
        )
        .await
    }

    /// Lists PagerDuty Admin Audit Records (`GET /audit/records`, cursor-paginated, default past
    /// 24-hour window, scope `audit_records.read` or Read-only General Access API key).
    pub async fn audit_records(
        &self,
        auth: &AuthHeader,
        deadline: Instant,
    ) -> Listing<AuditRecord> {
        self.paginate_cursor(
            AUDIT_RECORDS_PATH,
            &[],
            auth,
            deadline,
            |bytes| {
                let page: AuditRecordsPage = serde_json::from_slice(bytes).ok()?;
                let items = page
                    .records
                    .into_iter()
                    .map(|raw| AuditRecord {
                        id: raw.id,
                        execution_time: raw.execution_time,
                    })
                    .collect();
                Some(CursorPage {
                    items,
                    more: None,
                    next_cursor: page.next_cursor,
                })
            },
            |record| non_empty_id(&record.id),
        )
        .await
    }
}
