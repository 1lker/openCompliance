//! Read-only calls to the BambooHR REST API (`GET /api/v1/employees`): unfiltered cursor-paged
//! employee listings that keep only roster fields and never read or store personal PII.
//! Credentials stay in memory only and never print, log, or enter receipts.

use std::{
    collections::BTreeSet,
    fmt,
    path::{Path, PathBuf},
    time::Duration,
};

use chrono::{NaiveDate, Utc};
use open_compliance_connectors::http::retry_after;
use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use url::Url;
use utoipa::ToSchema;

use super::rules::{Employee, SourceError};

/// Unfiltered optional fields requested from `GET /api/v1/employees` (`list-employees.md`).
/// `employeeId`, `status`, `jobTitleName`, and `_restrictedFields` are returned by default.
/// Personal PII fields (`homeEmail`, `birthDate`, `addressLine1`, `payRate`, `ssn`) are never
/// requested.
pub(crate) const EMPLOYEE_FIELDS: &str =
    "workEmail,hireDate,terminationDate,departmentName,reportsToId";
/// Published maximum `page[limit]` in `https://documentation.bamboohr.com/reference/list-employees.md`
/// ("default 250, maximum 2500").
pub(crate) const PAGE_LIMIT: &str = "2500";
/// Page-count ceiling matching existing pagination guards in `crates/gitlab` and `crates/supabase`.
pub const MAX_PAGES: usize = 1_000;
/// Empty-date sentinel returned by BambooHR for unset dates.
const EMPTY_DATE_SENTINEL: &str = "0000-00-00";
/// The 8 employee fields watched in `_restrictedFields` on every row. Any other restricted field
/// (such as `"photoUrl"`) is safely ignored.
const WATCHED_FIELDS: [&str; 8] = [
    "employeeId",
    "status",
    "hireDate",
    "terminationDate",
    "workEmail",
    "departmentName",
    "jobTitleName",
    "reportsToId",
];

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Pure-Rust RFC 4648 standard Base64 encoder (zero extra dependencies).
pub(crate) fn encode_base64(input: &[u8]) -> String {
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        output.push(BASE64_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        output.push(BASE64_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            output.push(BASE64_TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(BASE64_TABLE[(triple & 0x3F) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

/// Validates and normalizes a BambooHR company subdomain as a strict DNS label (1–63 ASCII
/// alphanumeric characters or hyphens, no leading or trailing hyphen), preventing SSRF.
pub fn valid_subdomain(value: &str) -> Option<String> {
    let candidate = value.trim().to_ascii_lowercase();
    if candidate.is_empty() || candidate.len() > 63 {
        return None;
    }
    if candidate.starts_with('-') || candidate.ends_with('-') {
        return None;
    }
    if !candidate
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return None;
    }
    Some(candidate)
}

/// Production BambooHR origin for a validated company subdomain (`https://{subdomain}.bamboohr.com`).
pub(crate) fn origin_for_subdomain(subdomain: &str) -> Option<Url> {
    let normalized = valid_subdomain(subdomain)?;
    Url::parse(&format!("https://{normalized}.bamboohr.com")).ok()
}

/// Which BambooHR authentication mode is configured on the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = BamboohrCredentialSource)]
pub enum CredentialSource {
    ApiKey,
    AccessToken,
}

/// Configured credential file on disk; its path is not printed in `Debug`.
#[derive(Clone)]
pub enum Credentials {
    ApiKey(PathBuf),
    AccessToken(PathBuf),
}

impl fmt::Debug for Credentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Credentials")
            .field("source", &self.source())
            .finish_non_exhaustive()
    }
}

impl Credentials {
    pub fn source(&self) -> CredentialSource {
        match self {
            Self::ApiKey(_) => CredentialSource::ApiKey,
            Self::AccessToken(_) => CredentialSource::AccessToken,
        }
    }

    pub fn file(&self) -> &Path {
        match self {
            Self::ApiKey(path) | Self::AccessToken(path) => path.as_path(),
        }
    }

    pub fn file_display(&self) -> String {
        self.file().display().to_string()
    }
}

/// Sensitive `Authorization` header value (`Basic` or `Bearer`). Never prints.
pub struct AuthHeader(header::HeaderValue);

impl fmt::Debug for AuthHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AuthHeader(..)")
    }
}

impl AuthHeader {
    /// Builds HTTP Basic Auth `Authorization: Basic base64("{api_key}:x")` per BambooHR's docs.
    /// Rejects empty strings, `:`, whitespace, newlines, and control characters per RFC 7617.
    pub fn from_api_key(raw: &str) -> Option<Self> {
        let key = raw.trim();
        if key.is_empty()
            || key.bytes().any(|b| b == b':' || b <= 0x20 || b == 0x7F)
            || key.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return None;
        }
        let encoded = encode_base64(format!("{key}:x").as_bytes());
        let mut header = header::HeaderValue::from_str(&format!("Basic {encoded}")).ok()?;
        header.set_sensitive(true);
        Some(Self(header))
    }

    /// Builds OAuth 2.0 Bearer auth `Authorization: Bearer {access_token}`.
    /// Rejects empty tokens and tokens containing whitespace or control characters.
    pub fn from_access_token(raw: &str) -> Option<Self> {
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

    /// Reads and validates the configured credential file from disk.
    pub async fn read_from_credentials(credentials: &Credentials) -> Option<Self> {
        let (key, parse): (&str, fn(&str) -> Option<Self>) = match credentials {
            Credentials::ApiKey(_) => (super::API_KEY_FILE, Self::from_api_key),
            Credentials::AccessToken(_) => (super::ACCESS_TOKEN_FILE, Self::from_access_token),
        };
        open_compliance_connectors::saved_settings::credential(
            super::PROVIDER,
            key,
            credentials.file(),
            parse,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) fn as_str(&self) -> Option<&str> {
        self.0.to_str().ok()
    }
}

/// One employee listing as far as it was read: the items read, the error that stopped it (if any),
/// and any watched field names reported in `_restrictedFields`.
#[derive(Debug)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub error: Option<SourceError>,
    pub restricted_fields: Vec<String>,
}

#[derive(Deserialize)]
struct RawPage {
    data: Vec<serde_json::Value>,
    meta: Option<RawMeta>,
}

#[derive(Deserialize)]
struct RawMeta {
    total: Option<i64>,
    page: Option<RawPageMeta>,
}

#[derive(Deserialize)]
struct RawPageMeta {
    #[serde(rename = "nextCursor")]
    next_cursor: Option<String>,
}

struct DecodedPage {
    employees: Vec<Employee>,
    total: usize,
    next_cursor: Option<String>,
}

enum DecodeError {
    FieldsRedacted(Vec<String>),
    InvalidResponse,
}

fn watched_restricted_fields(rows: &[serde_json::Value]) -> Result<Vec<String>, DecodeError> {
    let mut restricted = BTreeSet::new();
    for row in rows {
        let Some(object) = row.as_object() else {
            return Err(DecodeError::InvalidResponse);
        };
        let Some(value) = object.get("_restrictedFields") else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        let Some(entries) = value.as_array() else {
            restricted.insert("(unrecognized restricted field entry)".to_owned());
            continue;
        };
        for entry in entries {
            match entry.as_str() {
                Some(name) => {
                    let leaf = name.rsplit('.').next().unwrap_or(name).trim();
                    if let Some(watched) = WATCHED_FIELDS
                        .iter()
                        .find(|field| field.eq_ignore_ascii_case(leaf))
                    {
                        restricted.insert((*watched).to_owned());
                    }
                }
                None => {
                    restricted.insert("(unrecognized restricted field entry)".to_owned());
                }
            }
        }
    }
    Ok(restricted.into_iter().collect())
}

fn optional_trimmed_string(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<String>, DecodeError> {
    match object.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(value)) => {
            let trimmed = value.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        Some(_) => Err(DecodeError::InvalidResponse),
    }
}

fn optional_date(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<NaiveDate>, DecodeError> {
    match object.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(value)) => {
            let trimmed = value.trim();
            if trimmed.is_empty() || trimmed == EMPTY_DATE_SENTINEL {
                return Ok(None);
            }
            NaiveDate::parse_from_str(trimmed, "%Y-%m-%d")
                .map(Some)
                .map_err(|_| DecodeError::InvalidResponse)
        }
        Some(_) => Err(DecodeError::InvalidResponse),
    }
}

fn decode_page(bytes: &[u8]) -> Result<DecodedPage, DecodeError> {
    let raw: RawPage = serde_json::from_slice(bytes).map_err(|_| DecodeError::InvalidResponse)?;
    let restricted = watched_restricted_fields(&raw.data)?;
    if !restricted.is_empty() {
        return Err(DecodeError::FieldsRedacted(restricted));
    }
    let meta = raw.meta.ok_or(DecodeError::InvalidResponse)?;
    let total_i64 = meta.total.ok_or(DecodeError::InvalidResponse)?;
    let total = usize::try_from(total_i64).map_err(|_| DecodeError::InvalidResponse)?;
    let page_meta = meta.page.ok_or(DecodeError::InvalidResponse)?;
    let next_cursor = page_meta
        .next_cursor
        .map(|cursor| cursor.trim().to_owned())
        .filter(|cursor| !cursor.is_empty());

    let mut employees = Vec::with_capacity(raw.data.len());
    for row in &raw.data {
        let object = row.as_object().ok_or(DecodeError::InvalidResponse)?;
        let id =
            optional_trimmed_string(object, "employeeId")?.ok_or(DecodeError::InvalidResponse)?;
        let status = optional_trimmed_string(object, "status")?;
        let hire_date = optional_date(object, "hireDate")?;
        let termination_date = optional_date(object, "terminationDate")?;
        let work_email = optional_trimmed_string(object, "workEmail")?;
        let department = optional_trimmed_string(object, "departmentName")?;
        let job_title = optional_trimmed_string(object, "jobTitleName")?;
        let manager_id = optional_trimmed_string(object, "reportsToId")?;
        employees.push(Employee {
            id,
            status,
            hire_date,
            termination_date,
            work_email,
            department,
            job_title,
            manager_id,
        });
    }
    if !employees.is_empty() && total < employees.len() {
        return Err(DecodeError::InvalidResponse);
    }
    Ok(DecodedPage {
        employees,
        total,
        next_cursor,
    })
}

/// BambooHR REST API client pinned to one validated company origin.
pub struct BambooHr {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
    max_pages: usize,
}

impl fmt::Debug for BambooHr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BambooHr")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

impl BambooHr {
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
            backoff_unit: BACKOFF_UNIT,
            max_pages: MAX_PAGES,
        })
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

    fn page_url(&self, cursor: Option<&str>) -> Url {
        let mut url = self.origin.clone();
        url.set_path("/api/v1/employees");
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("fields", EMPLOYEE_FIELDS);
            pairs.append_pair("page[limit]", PAGE_LIMIT);
            if let Some(cursor) = cursor {
                pairs.append_pair("page[after]", cursor);
            }
        }
        url
    }

    async fn fetch(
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
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, auth.0.clone());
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
                    let wait = match response
                        .headers()
                        .get(header::RETRY_AFTER)
                        .and_then(|value| value.to_str().ok())
                    {
                        Some(raw) => match retry_after(raw, Utc::now()) {
                            Some(delay) if !delay.is_zero() => delay,
                            Some(_) => self.backoff_unit * 2u32.pow(retries),
                            None => return Err(SourceError::RateLimited),
                        },
                        None => self.backoff_unit * 2u32.pow(retries),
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

    /// Reads the entire unfiltered employee listing, following `meta.page.nextCursor` until null.
    /// Detects restricted required fields, contradictory totals (`total < data.len()`), cursor
    /// loops, page ceiling exhaustion, truncated totals (`deduplicated < max(seen_totals)`), empty
    /// pages carrying `nextCursor`, and page 2+ pagination gaps without ever echoing raw response
    /// bodies.
    pub async fn employees(&self, auth: &AuthHeader, deadline: Instant) -> Listing<Employee> {
        let mut cursor: Option<String> = None;
        let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
        let mut items: Vec<Employee> = Vec::new();
        let mut max_seen_total: usize = 0;
        let mut pages_read: usize = 0;

        loop {
            let first = pages_read == 0;
            let url = self.page_url(cursor.as_deref());
            let bytes = match self.fetch(url, auth, deadline).await {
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
                        restricted_fields: Vec::new(),
                    };
                }
            };

            let decoded = match decode_page(&bytes) {
                Ok(decoded) => decoded,
                Err(DecodeError::FieldsRedacted(restricted_fields)) => {
                    return Listing {
                        items,
                        error: Some(SourceError::FieldsRedacted),
                        restricted_fields,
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
                        restricted_fields: Vec::new(),
                    };
                }
            };

            pages_read += 1;
            max_seen_total = max_seen_total.max(decoded.total);

            if decoded.employees.is_empty() && decoded.next_cursor.is_some() {
                let error = if first {
                    SourceError::InvalidResponse
                } else {
                    SourceError::PaginationGap
                };
                return Listing {
                    items,
                    error: Some(error),
                    restricted_fields: Vec::new(),
                };
            }

            items.extend(decoded.employees);

            let Some(next) = decoded.next_cursor else {
                let distinct_ids: BTreeSet<&str> = items.iter().map(|e| e.id.as_str()).collect();
                let error =
                    (distinct_ids.len() < max_seen_total).then_some(SourceError::PaginationGap);
                return Listing {
                    items,
                    error,
                    restricted_fields: Vec::new(),
                };
            };

            if !seen_cursors.insert(next.clone()) {
                return Listing {
                    items,
                    error: Some(SourceError::InvalidResponse),
                    restricted_fields: Vec::new(),
                };
            }
            if pages_read >= self.max_pages {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                    restricted_fields: Vec::new(),
                };
            }
            cursor = Some(next);
        }
    }
}
