//! Read-only calls to the Deel REST API (`GET /rest/people?offset={offset}`): unfiltered
//! offset-paged people listings that keep only roster fields and discard all personal PII
//! (`personal` emails, `birth_date`, `addresses`, `payment`, `nationalities`, `additional_details`)
//! immediately at decode time. The Organization API token stays in memory only and never prints,
//! logs, or enters receipts.

use std::{collections::BTreeSet, fmt, path::Path, time::Duration};

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use open_compliance_connectors::http::retry_after_header;
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde_json::{Map, Value};
use tokio::time::Instant;
use url::Url;

use super::rules::{DeelPerson, SourceError, map_status};
use crate::hr_roster::Status;

/// Production Deel REST API origin (`https://developer.deel.com/api/stable/hris-endpoints/people/get-people.md`).
pub const API_ORIGIN: &str = "https://api.letsdeel.com";
/// Pinned Deel API date version sent via `X-Version` (`https://developer.deel.com/api/stable/api-versioning.md`).
pub const API_VERSION: &str = "2026-01-01";
/// Page-count ceiling matching existing pagination guards in `crates/gitlab` and `crates/supabase`.
pub const MAX_PAGES: usize = 1_000;
/// Minimum spacing between consecutive page requests derived from Deel's published organization
/// rate limit of 5 requests/second (`https://developer.deel.com/api/stable/rate-limits.md`).
pub(crate) const REQUEST_SPACING: Duration = Duration::from_millis(200);
/// Largest IEEE 754 `f64` integer with exact integer representation (`2^53`).
const MAX_EXACT_FLOAT_INT: f64 = 9_007_199_254_740_992.0;

/// Sensitive `Authorization: Bearer ...` header for a Deel Organization API token. Never prints.
pub struct Token(header::HeaderValue);

impl fmt::Debug for Token {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Token(..)")
    }
}

impl Token {
    /// Builds `Authorization: Bearer {token}`, rejecting empty strings and tokens containing
    /// whitespace or control characters.
    pub fn new(raw: &str) -> Option<Self> {
        let token = raw.trim();
        if token.is_empty()
            || token.bytes().any(|b| b <= 0x20 || b == 0x7F)
            || token.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return None;
        }
        let mut header = header::HeaderValue::from_str(&format!("Bearer {token}")).ok()?;
        header.set_sensitive(true);
        Some(Self(header))
    }

    /// Reads and validates the Organization API token from `path`.
    pub async fn read_from_file(path: &Path) -> Option<Self> {
        let raw = tokio::fs::read_to_string(path).await.ok()?;
        Self::new(&raw)
    }

    #[cfg(test)]
    pub(crate) fn as_str(&self) -> Option<&str> {
        self.0.to_str().ok()
    }
}

/// One people listing as far as it was read: items decoded, the stopping error (if any), and any
/// logical field names redacted by sentinels or omitted across every person in the listing.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
    pub redacted_fields: Vec<String>,
}

/// Tracks whether at least one person across the entire listing carried each required key group
/// (even as `null` or `[]`), so population-wide redaction is distinguished from per-person missing
/// fields.
#[derive(Default, Clone, Copy)]
struct KeyPresence {
    saw_status: bool,
    saw_start_date: bool,
    saw_email: bool,
}

impl KeyPresence {
    fn merge(&mut self, other: Self) {
        self.saw_status |= other.saw_status;
        self.saw_start_date |= other.saw_start_date;
        self.saw_email |= other.saw_email;
    }

    fn omitted_fields(self) -> Vec<String> {
        let mut omitted = Vec::new();
        if !self.saw_status {
            omitted.push("hiring_status/person_status".to_owned());
        }
        if !self.saw_start_date {
            omitted.push("start_date".to_owned());
        }
        if !self.saw_email {
            omitted.push("emails/work_email".to_owned());
        }
        omitted
    }
}

struct DecodedPage {
    people: Vec<DeelPerson>,
    total_rows: usize,
    page_offset: Option<usize>,
    presence: KeyPresence,
}

enum DecodeError {
    FieldsRedacted(Vec<String>),
    InvalidResponse,
}

enum DateError {
    Redacted,
    Invalid,
}

pub(crate) fn is_redaction_sentinel(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed == "***"
        || trimmed.eq_ignore_ascii_case("[REDACTED]")
        || trimmed.eq_ignore_ascii_case("REDACTED")
}

/// Validates a Deel OpenAPI `double` pagination counter (`total_rows`, `items_per_page`, `offset`)
/// as an exact non-negative integer-valued JSON number. Accepts JSON integers (`100`) and exact
/// integer floats (`100.0`); rejects negatives, fractions (`100.5`), NaN/infinite, strings, or
/// overflow.
pub(crate) fn parse_exact_non_negative_usize(value: &Value) -> Option<usize> {
    let number = value.as_number()?;
    if let Some(unsigned) = number.as_u64() {
        return usize::try_from(unsigned).ok();
    }
    let float = number.as_f64()?;
    if !float.is_finite()
        || float.is_sign_negative()
        || float.fract() != 0.0
        || float > MAX_EXACT_FLOAT_INT
    {
        return None;
    }
    usize::try_from(float as u64).ok()
}

fn parse_deel_date(raw: &str) -> Result<Option<NaiveDate>, DateError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if is_redaction_sentinel(trimmed) {
        return Err(DateError::Redacted);
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        return Ok(Some(date));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(Some(dt.date_naive()));
    }
    if let Ok(ndt) = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f") {
        return Ok(Some(ndt.date()));
    }
    if let Ok(dt) = DateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f%z") {
        return Ok(Some(dt.date_naive()));
    }
    Err(DateError::Invalid)
}

fn optional_trimmed_string(
    object: &Map<String, Value>,
    key: &str,
) -> Result<Option<String>, DecodeError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => {
            let trimmed = value.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        Some(_) => Err(DecodeError::InvalidResponse),
    }
}

fn optional_date(
    object: &Map<String, Value>,
    key: &str,
    logical_field: &str,
    redacted: &mut BTreeSet<String>,
) -> Result<Option<NaiveDate>, DecodeError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => match parse_deel_date(value) {
            Ok(date) => Ok(date),
            Err(DateError::Redacted) => {
                redacted.insert(logical_field.to_owned());
                Ok(None)
            }
            Err(DateError::Invalid) => Err(DecodeError::InvalidResponse),
        },
        Some(_) => Err(DecodeError::InvalidResponse),
    }
}

fn optional_bool(object: &Map<String, Value>, key: &str) -> Result<Option<bool>, DecodeError> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(DecodeError::InvalidResponse),
    }
}

struct Employment {
    is_ended_flag: Option<bool>,
    hiring_status: Option<String>,
    contract_status: Option<String>,
    start_date: Option<NaiveDate>,
    termination_last_day: Option<NaiveDate>,
    completion_date: Option<NaiveDate>,
    work_email: Option<String>,
    job_title: Option<String>,
}

impl Employment {
    fn is_ended(&self) -> bool {
        if let Some(ended) = self.is_ended_flag {
            return ended;
        }
        let hs_ended = self.hiring_status.as_deref().is_some_and(|status| {
            status.eq_ignore_ascii_case("inactive") || status.eq_ignore_ascii_case("terminated")
        });
        let cs_ended = self.contract_status.as_deref().is_some_and(|status| {
            status.eq_ignore_ascii_case("completed")
                || status.eq_ignore_ascii_case("cancelled")
                || status.eq_ignore_ascii_case("ended")
                || status.eq_ignore_ascii_case("terminated")
                || status.eq_ignore_ascii_case("user_cancelled")
        });
        if hs_ended || cs_ended {
            return true;
        }
        let explicitly_active = self.hiring_status.as_deref().is_some_and(|status| {
            status.eq_ignore_ascii_case("active")
                || status.eq_ignore_ascii_case("onboarded")
                || status.eq_ignore_ascii_case("offboarding")
        }) || self
            .contract_status
            .as_deref()
            .is_some_and(|status| status.eq_ignore_ascii_case("in_progress"));
        if explicitly_active {
            return false;
        }
        self.termination_last_day.is_some()
    }
}

fn decode_work_email_from_emails(
    object: &Map<String, Value>,
    redacted: &mut BTreeSet<String>,
) -> Result<Option<String>, DecodeError> {
    match object.get("emails") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if is_redaction_sentinel(value) => {
            redacted.insert("work_email".to_owned());
            Ok(None)
        }
        Some(Value::Array(entries)) => {
            let mut work_email = None;
            for entry in entries {
                let entry_obj = entry.as_object().ok_or(DecodeError::InvalidResponse)?;
                let kind = optional_trimmed_string(entry_obj, "type")?;
                // Only read work emails; discard personal and all other email types immediately.
                if !kind.is_some_and(|t| t.eq_ignore_ascii_case("work")) {
                    continue;
                }
                if let Some(value) = optional_trimmed_string(entry_obj, "value")? {
                    if is_redaction_sentinel(&value) {
                        redacted.insert("work_email".to_owned());
                    } else if work_email.is_none() {
                        work_email = Some(value);
                    }
                }
            }
            Ok(work_email)
        }
        Some(_) => Err(DecodeError::InvalidResponse),
    }
}

fn decode_employments(
    object: &Map<String, Value>,
    presence: &mut KeyPresence,
    redacted: &mut BTreeSet<String>,
) -> Result<Vec<Employment>, DecodeError> {
    match object.get("employments") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(entries)) => {
            let mut employments = Vec::with_capacity(entries.len());
            for entry in entries {
                let emp = entry.as_object().ok_or(DecodeError::InvalidResponse)?;
                if emp.contains_key("start_date") {
                    presence.saw_start_date = true;
                }
                if emp.contains_key("work_email") {
                    presence.saw_email = true;
                }
                let is_ended_flag = optional_bool(emp, "is_ended")?;
                let hiring_status = optional_trimmed_string(emp, "hiring_status")?;
                let contract_status = optional_trimmed_string(emp, "contract_status")?;
                let start_date = optional_date(emp, "start_date", "start_date", redacted)?;
                let termination_last_day =
                    optional_date(emp, "termination_last_day", "end_date", redacted)?;
                let completion_date = optional_date(emp, "completion_date", "end_date", redacted)?;
                // Only read explicit `work_email`; never read non-work `email`.
                let work_email = match optional_trimmed_string(emp, "work_email")? {
                    Some(email) if is_redaction_sentinel(&email) => {
                        redacted.insert("work_email".to_owned());
                        None
                    }
                    other => other,
                };
                let job_title = optional_trimmed_string(emp, "job_title")?;
                employments.push(Employment {
                    is_ended_flag,
                    hiring_status,
                    contract_status,
                    start_date,
                    termination_last_day,
                    completion_date,
                    work_email,
                    job_title,
                });
            }
            Ok(employments)
        }
        Some(_) => Err(DecodeError::InvalidResponse),
    }
}

fn decode_nested_string(
    object: &Map<String, Value>,
    outer_key: &str,
    inner_key: &str,
) -> Result<Option<String>, DecodeError> {
    match object.get(outer_key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(inner)) => optional_trimmed_string(inner, inner_key),
        Some(_) => Err(DecodeError::InvalidResponse),
    }
}

fn decode_page(bytes: &[u8]) -> Result<DecodedPage, DecodeError> {
    let root: Value = serde_json::from_slice(bytes).map_err(|_| DecodeError::InvalidResponse)?;
    let root_obj = root.as_object().ok_or(DecodeError::InvalidResponse)?;
    let data = root_obj
        .get("data")
        .and_then(Value::as_array)
        .ok_or(DecodeError::InvalidResponse)?;
    let page_obj = root_obj
        .get("page")
        .and_then(Value::as_object)
        .ok_or(DecodeError::InvalidResponse)?;

    let total_rows = page_obj
        .get("total_rows")
        .and_then(parse_exact_non_negative_usize)
        .ok_or(DecodeError::InvalidResponse)?;
    if page_obj
        .get("items_per_page")
        .filter(|value| !value.is_null())
        .is_some_and(|value| parse_exact_non_negative_usize(value).is_none())
    {
        return Err(DecodeError::InvalidResponse);
    }
    let page_offset = match page_obj.get("offset").filter(|value| !value.is_null()) {
        None => None,
        Some(value) => {
            Some(parse_exact_non_negative_usize(value).ok_or(DecodeError::InvalidResponse)?)
        }
    };

    let mut presence = KeyPresence::default();
    let mut redacted = BTreeSet::new();
    let mut people = Vec::with_capacity(data.len());

    for row in data {
        let obj = row.as_object().ok_or(DecodeError::InvalidResponse)?;
        let id = optional_trimmed_string(obj, "id")?.ok_or(DecodeError::InvalidResponse)?;

        if obj.contains_key("hiring_status") || obj.contains_key("person_status") {
            presence.saw_status = true;
        }
        if obj.contains_key("start_date") {
            presence.saw_start_date = true;
        }
        if obj.contains_key("emails") {
            presence.saw_email = true;
        }

        let hiring_status = match optional_trimmed_string(obj, "hiring_status")? {
            Some(value) if is_redaction_sentinel(&value) => {
                redacted.insert("status".to_owned());
                None
            }
            other => other,
        };
        let person_status = match optional_trimmed_string(obj, "person_status")? {
            Some(value) if is_redaction_sentinel(&value) => {
                redacted.insert("status".to_owned());
                None
            }
            other => other,
        };

        let (resolved_status, _) = map_status(hiring_status.as_deref(), person_status.as_deref());

        let top_work_email = decode_work_email_from_emails(obj, &mut redacted)?;
        let top_start_date = optional_date(obj, "start_date", "start_date", &mut redacted)?;
        let employments = decode_employments(obj, &mut presence, &mut redacted)?;
        let has_non_ended = employments.iter().any(|emp| !emp.is_ended());
        let all_employments_ended = !employments.is_empty() && !has_non_ended;

        // Check all 5 top-level termination/completion date fields so any sentinel or invalid date
        // is caught regardless of priority order.
        let end_1 = optional_date(
            obj,
            "direct_employee_termination_last_day",
            "end_date",
            &mut redacted,
        )?;
        let end_2 = optional_date(
            obj,
            "worker_termination_last_date_of_work",
            "end_date",
            &mut redacted,
        )?;
        let end_3 = optional_date(
            obj,
            "last_day_of_work_local_date",
            "end_date",
            &mut redacted,
        )?;
        let end_4 = optional_date(obj, "termination_last_day", "end_date", &mut redacted)?;
        let end_5 = optional_date(obj, "completion_date", "end_date", &mut redacted)?;
        let top_termination_date = end_1.or(end_2).or(end_3).or(end_4);
        // `completion_date` is a contract's scheduled end date, not a leaver end date unless the
        // person is a leaver or has an unrecognized status with every employment ended. An
        // unrecognized status with any non-ended employment (such as `is_ended: false`) never
        // produces a leaver `end_date`.
        let top_end_date = match resolved_status {
            Status::Leaver => top_termination_date.or(end_5),
            Status::Active | Status::NotStarted => top_termination_date,
            Status::Other if has_non_ended => None,
            Status::Other if all_employments_ended => top_termination_date.or(end_5),
            Status::Other => top_termination_date,
        };

        let work_email = top_work_email
            .or_else(|| {
                employments
                    .iter()
                    .find(|emp| !emp.is_ended() && emp.work_email.is_some())
                    .and_then(|emp| emp.work_email.clone())
            })
            .or_else(|| employments.iter().find_map(|emp| emp.work_email.clone()));

        let start_date = top_start_date.or_else(|| {
            if matches!(resolved_status, Status::Active | Status::NotStarted) {
                employments
                    .iter()
                    .filter(|emp| !emp.is_ended())
                    .filter_map(|emp| emp.start_date)
                    .min()
                    .or_else(|| employments.iter().filter_map(|emp| emp.start_date).min())
            } else {
                employments.iter().filter_map(|emp| emp.start_date).min()
            }
        });

        // Rehire-safe end_date extraction: active and not-started people never inherit historical
        // or scheduled employment end dates, and an explicit `is_ended: false` is authoritative.
        let end_date = top_end_date.or_else(|| {
            let allow_employment_end = resolved_status == Status::Leaver
                || (resolved_status == Status::Other && all_employments_ended);
            if !allow_employment_end {
                return None;
            }
            employments
                .iter()
                .filter(|emp| emp.is_ended())
                .filter_map(|emp| emp.termination_last_day)
                .max()
                .or_else(|| {
                    employments
                        .iter()
                        .filter(|emp| emp.is_ended())
                        .filter_map(|emp| emp.completion_date)
                        .max()
                })
                .or_else(|| {
                    employments
                        .iter()
                        .filter_map(|emp| emp.termination_last_day)
                        .max()
                })
                .or_else(|| {
                    employments
                        .iter()
                        .filter(|emp| emp.is_ended_flag != Some(false))
                        .filter_map(|emp| emp.completion_date)
                        .max()
                })
        });

        let manager_id = decode_nested_string(obj, "direct_manager", "id")?;
        let department = decode_nested_string(obj, "department", "name")?;
        let job_title = optional_trimmed_string(obj, "job_title")?
            .or_else(|| {
                employments
                    .iter()
                    .find(|emp| !emp.is_ended() && emp.job_title.is_some())
                    .and_then(|emp| emp.job_title.clone())
            })
            .or_else(|| employments.iter().find_map(|emp| emp.job_title.clone()));

        people.push(DeelPerson {
            id,
            hiring_status,
            person_status,
            start_date,
            end_date,
            work_email,
            manager_id,
            department,
            job_title,
        });
    }

    if !redacted.is_empty() {
        return Err(DecodeError::FieldsRedacted(redacted.into_iter().collect()));
    }
    if !people.is_empty() && total_rows < people.len() {
        return Err(DecodeError::InvalidResponse);
    }

    Ok(DecodedPage {
        people,
        total_rows,
        page_offset,
        presence,
    })
}

/// Deel REST API client pinned to one origin (`https://api.letsdeel.com` in production).
pub struct Deel {
    client: Client,
    origin: Url,
    request_spacing: Duration,
    backoff_unit: Duration,
    max_pages: usize,
}

impl fmt::Debug for Deel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Deel")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl super::Config {
    /// Best-effort account metadata only. Provider responses and credentials stay local.
    pub async fn verified_account(&self) -> Option<String> {
        self.account_for(self.active_credential().await?).await
    }

    pub(super) async fn active_credential(&self) -> Option<Token> {
        open_compliance_connectors::saved_settings::credential(
            open_compliance_connectors::connector_contract::Provider::Deel,
            super::TOKEN_FILE,
            &self.token_file,
            Token::new,
        )
        .await
    }

    pub async fn accepts_replacement(
        &self,
        candidate: &open_compliance_connectors::saved_settings::Candidate<'_>,
        expected: &str,
    ) -> bool {
        let Some(value) = candidate.get(super::TOKEN_FILE).and_then(Token::new) else {
            return false;
        };
        self.account_for(value).await.as_deref() == Some(expected)
    }

    async fn account_for(&self, token: Token) -> Option<String> {
        let until = super::deadline();
        let url = self.deel.origin.join("/rest/organizations").ok()?;
        let bytes = self.deel.fetch(url, &token, until).await.ok()?;
        let data: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
        let [org] = data["data"].as_array()?.as_slice() else {
            return None;
        };
        Some(org["id"].as_str()?.to_owned())
    }
}

impl Deel {
    pub fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(open_compliance_core::http_defaults::REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            request_spacing: REQUEST_SPACING,
            backoff_unit: BACKOFF_UNIT,
            max_pages: MAX_PAGES,
        })
    }

    /// Overrides the minimum spacing between consecutive page requests in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_request_spacing(mut self, spacing: Duration) -> Self {
        self.request_spacing = spacing;
        self
    }

    /// Overrides the backoff base unit in tests so retry tests stay fast.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    /// Overrides the page ceiling in tests so ceiling enforcement can be proven quickly.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_max_pages(mut self, max_pages: usize) -> Self {
        self.max_pages = max_pages;
        self
    }

    /// Builds `GET /rest/people?offset={offset}` without sending an invented `limit` query param.
    fn page_url(&self, offset: usize) -> Url {
        let mut url = self.origin.clone();
        url.set_path("/rest/people");
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("offset", &offset.to_string());
        }
        url
    }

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
                .header(header::AUTHORIZATION, token.0.clone())
                .header("X-Version", API_VERSION);
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(SourceError::Unavailable),
                Err(_) if rate_limited => return Err(SourceError::RateLimited),
                Err(_) => return Err(SourceError::Unavailable),
            };
            match response.status() {
                StatusCode::OK => {
                    return match open_compliance_core::connector_response_limit::read_response_body(
                        response,
                        Some(deadline),
                        None,
                    )
                    .await
                    {
                        Ok(bytes) => Ok(bytes),
                        Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
                            Err(SourceError::ResponseTooLarge)
                        }
                        Err(open_compliance_core::connector_response_limit::BodyReadError::Transport) => {
                            Err(SourceError::Unavailable)
                        }
                        Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut)
                            if rate_limited =>
                        {
                            Err(SourceError::RateLimited)
                        }
                        Err(open_compliance_core::connector_response_limit::BodyReadError::TimedOut) => {
                            Err(SourceError::Unavailable)
                        }
                    };
                }
                StatusCode::UNAUTHORIZED => return Err(SourceError::Authentication),
                StatusCode::FORBIDDEN => return Err(SourceError::ScopeDenied),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries > BACKOFF_DOUBLINGS {
                        return Err(SourceError::RateLimited);
                    }
                    // Deel does not return rate-limit headers on 429; honor a valid non-zero
                    // Retry-After if present, otherwise wait exponential backoff.
                    let wait = retry_after_header(response.headers(), Utc::now())
                        .filter(|delay| !delay.is_zero())
                        .unwrap_or_else(|| self.backoff_unit * 2u32.pow(retries));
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

    /// Reads the entire unfiltered Deel people listing via offset pagination (`offset={offset}`),
    /// pacing consecutive page requests by `self.request_spacing` (200 ms = 5 req/s in production).
    /// Detects redaction sentinels, population-wide omitted required keys, offset loops, page
    /// ceiling exhaustion, truncated totals (`deduplicated < max(seen_totals)`), and page 2+
    /// pagination gaps without ever echoing raw response bodies.
    pub async fn people(&self, token: &Token, deadline: Instant) -> Listing<DeelPerson> {
        let mut offset: usize = 0;
        let mut seen_offsets: BTreeSet<usize> = BTreeSet::new();
        let mut seen_response_offsets: BTreeSet<usize> = BTreeSet::new();
        let mut items: Vec<DeelPerson> = Vec::new();
        let mut max_seen_total: usize = 0;
        let mut pages_read: usize = 0;
        let mut presence = KeyPresence::default();
        let mut last_request_started: Option<Instant> = None;

        loop {
            if !seen_offsets.insert(offset) {
                return Listing {
                    items,
                    error: Some(SourceError::InvalidResponse),
                    redacted_fields: Vec::new(),
                };
            }

            if let Some(previous) = last_request_started.filter(|_| !self.request_spacing.is_zero())
            {
                let wait = self.request_spacing.saturating_sub(previous.elapsed());
                if !wait.is_zero() {
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Listing {
                            items,
                            error: Some(SourceError::PaginationGap),
                            redacted_fields: Vec::new(),
                        };
                    }
                    tokio::time::sleep(wait).await;
                }
            }

            let first = pages_read == 0;
            let url = self.page_url(offset);
            last_request_started = Some(Instant::now());
            let bytes = match self.fetch(url, token, deadline).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    let mapped = match error {
                        SourceError::Authentication
                        | SourceError::ScopeDenied
                        | SourceError::RateLimited
                        | SourceError::ResponseTooLarge => error,
                        other if first => other,
                        _ => SourceError::PaginationGap,
                    };
                    return Listing {
                        items,
                        error: Some(mapped),
                        redacted_fields: Vec::new(),
                    };
                }
            };

            let decoded = match decode_page(&bytes) {
                Ok(decoded) => decoded,
                Err(DecodeError::FieldsRedacted(redacted_fields)) => {
                    return Listing {
                        items,
                        error: Some(SourceError::FieldsRedacted),
                        redacted_fields,
                    };
                }
                Err(DecodeError::InvalidResponse) => {
                    let error = if first {
                        SourceError::InvalidResponse
                    } else {
                        SourceError::PaginationGap
                    };
                    return Listing {
                        items,
                        error: Some(error),
                        redacted_fields: Vec::new(),
                    };
                }
            };

            if let Some(response_offset) = decoded.page_offset
                && (response_offset != offset || !seen_response_offsets.insert(response_offset))
            {
                return Listing {
                    items,
                    error: Some(SourceError::InvalidResponse),
                    redacted_fields: Vec::new(),
                };
            }

            pages_read += 1;
            max_seen_total = max_seen_total.max(decoded.total_rows);
            presence.merge(decoded.presence);

            let page_len = decoded.people.len();
            items.extend(decoded.people);

            if page_len == 0 {
                break;
            }

            let Some(next_offset) = offset.checked_add(page_len) else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                    redacted_fields: Vec::new(),
                };
            };
            offset = next_offset;

            if offset >= decoded.total_rows {
                break;
            }
            if pages_read >= self.max_pages {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                    redacted_fields: Vec::new(),
                };
            }
        }

        let distinct_ids: BTreeSet<&str> = items.iter().map(|person| person.id.as_str()).collect();
        if distinct_ids.len() < max_seen_total {
            return Listing {
                items,
                error: Some(SourceError::PaginationGap),
                redacted_fields: Vec::new(),
            };
        }

        if !items.is_empty() {
            let omitted = presence.omitted_fields();
            if !omitted.is_empty() {
                return Listing {
                    items,
                    error: Some(SourceError::FieldsRedacted),
                    redacted_fields: omitted,
                };
            }
        }

        Listing {
            items,
            error: None,
            redacted_fields: Vec::new(),
        }
    }
}
