//! Read-only Google Workspace Alert Center API v1beta1 client and opt-in service-account
//! domain-wide delegation (DWD) authentication.
//!
//! Unlike the Directory and Policy checks, the Alert Center API does not support Web OAuth2
//! consent and requires a Google Cloud service account authorized for domain-wide delegation with
//! strictly [`ALERT_CENTER_SCOPE`], impersonating a Workspace administrator who holds the Alert
//! Center view privilege:
//! <https://developers.google.com/workspace/admin/alertcenter/guides/prerequisites>
//! <https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/alerts/list>
//!
//! Private key material and minted bearer tokens live in memory only for the duration of one
//! collection, are redacted in `Debug`, and are wiped with volatile writes on `Drop`.

use std::{
    collections::BTreeSet,
    fmt, ptr,
    sync::atomic::{Ordering, compiler_fence},
    time::Duration,
};

use chrono::Utc;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use reqwest::{Client, header, redirect::Policy};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use url::Url;

use super::{
    BACKOFF_DOUBLINGS, COLLECTION_TIMEOUT, HttpFailure, MAX_BODY, MAX_TOKEN_LENGTH,
    REQUEST_TIMEOUT, bearer, is_auth_error, is_quota_error, read_body, valid_customer,
};

/// The sole OAuth2 scope authorized for Alert Center domain-wide delegation:
/// <https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/alerts/list>.
pub const ALERT_CENTER_SCOPE: &str = "https://www.googleapis.com/auth/apps.alerts";

/// Google Workspace Alert Center API v1beta1 origin:
/// <https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/alerts/list>.
pub const ALERT_CENTER_ORIGIN: &str = "https://alertcenter.googleapis.com/";

/// Google OAuth2 token endpoint for service-account JWT assertions:
/// <https://developers.google.com/identity/protocols/oauth2/service-account#creatingjwt>.
pub const TOKEN_URI: &str = "https://oauth2.googleapis.com/token";

/// Documented Google HTTPS OAuth2 token endpoints accepted in production service-account JSON key
/// files. Any other `token_uri` in a key file is refused to prevent SSRF.
const ALLOWED_TOKEN_URIS: [&str; 2] = [TOKEN_URI, "https://accounts.google.com/o/oauth2/token"];

/// Initial exponential backoff wait for Alert Center HTTP 503 quota errors, from Google's Alert
/// Center API limits guidance:
/// <https://developers.google.com/workspace/admin/alertcenter/guides/limits>.
pub const ALERT_CENTER_BACKOFF_UNIT: Duration = Duration::from_secs(5);

/// Google's maximum lifetime of a self-signed service-account JWT assertion (1 hour):
/// <https://developers.google.com/identity/protocols/oauth2/service-account#creatingjwt>.
pub const ASSERTION_LIFETIME_SECONDS: i64 = 3600;

/// Largest response body read for one Alert Center page (reusing the crate's existing
/// `200 * MAX_BODY` bound from `admins.rs` / `chrome_reports.rs`).
const MAX_PAGE_BYTES: usize = 200 * MAX_BODY;

/// Partial-response field selector limiting Alert Center responses strictly to the metadata and
/// timestamps required for triage SLA evaluation (excluding raw alert `data` payloads).
const FIELDS: &str = "alerts(alertId,customerId,source,type,createTime,updateTime,deleted,metadata(status,severity,assignee,updateTime)),nextPageToken";

fn wipe_bytes(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: `byte` is a valid, aligned, mutable reference to an initialized `u8`.
        unsafe {
            ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn wipe_string(value: &mut String) {
    // SAFETY: overwriting valid UTF-8 bytes with 0x00 (ASCII NUL) preserves UTF-8 validity.
    unsafe {
        wipe_bytes(value.as_bytes_mut());
    }
    value.clear();
}

/// String buffer whose bytes are overwritten with volatile zeroes on `Drop`, including when an
/// async future holding it is cancelled in flight.
struct WipedString(String);

impl WipedString {
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for WipedString {
    fn drop(&mut self) {
        wipe_string(&mut self.0);
    }
}

/// Byte buffer overwritten with volatile zeroes on `Drop`.
struct WipedBytes(Vec<u8>);

impl Drop for WipedBytes {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
        self.0.clear();
    }
}

/// Derives the Google Workspace Alert Center API v1beta1 `customerId` from a configured Google
/// Workspace customer ID by stripping a single leading `'C'` as required by Google's
/// `ListAlertsRequest` specification
/// (<https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/alerts/list>).
///
/// Returns `None` if `customer_id` is invalid (for example empty or `my_customer`) or if
/// stripping a leading `'C'` leaves an empty or invalid customer ID (for example `"C"`).
pub fn alert_center_customer_id(customer_id: &str) -> Option<&str> {
    if !valid_customer(customer_id) {
        return None;
    }
    let stripped = customer_id.strip_prefix('C').unwrap_or(customer_id);
    if stripped.is_empty() || !valid_customer(stripped) {
        return None;
    }
    Some(stripped)
}

/// Validates a Google Workspace email address (`local@domain`, no whitespace or control characters,
/// single `@`, dotted domain with no leading or trailing dot).
pub fn valid_email(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed != value || trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
        && !trimmed.chars().any(char::is_whitespace)
}

/// Why an Alert Center collection could not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlertCenterError {
    /// Service-account domain-wide delegation credentials are not configured.
    NotConfigured,
    /// Invalid connector configuration, customer ID, delegated admin email, or key file format.
    Configuration,
    /// Service-account JWT assertion or bearer token was rejected by Google (401 / `invalid_grant`).
    Authentication,
    /// Alert Center API is disabled, DWD `apps.alerts` scope is not granted (`unauthorized_client`),
    /// or the delegated administrator lacks Alert Center view privileges (403).
    ScopeDenied,
    /// Alert Center returned HTTP 503 / 429 / 403 quota errors past the retry budget or deadline.
    RateLimited,
    /// Pagination stopped after reading at least one page (truncated or cyclic `nextPageToken`, or
    /// failure while fetching a subsequent page).
    PaginationGap,
    /// Alert Center API or Google token endpoint could not be reached or answered unexpectedly.
    Unavailable,
    /// Malformed response, missing/duplicate `alertId`, or cross-customer mismatch.
    InvalidResponse,
    /// Provider response exceeded the deployment's configured size limit.
    ResponseTooLarge,
}

impl fmt::Display for AlertCenterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotConfigured => {
                "Google Workspace Alert Center service-account authentication is not configured"
            }
            Self::Configuration => {
                "invalid Google Workspace Alert Center service-account configuration"
            }
            Self::Authentication => "Google Workspace Alert Center authentication failed",
            Self::ScopeDenied => {
                "Google refused access to the Alert Center API (missing domain-wide delegation for apps.alerts, API disabled, or insufficient administrator privilege)"
            }
            Self::RateLimited => "Google Workspace Alert Center rate limited the collection",
            Self::PaginationGap => {
                "Google Workspace Alert Center pagination stopped before the last page"
            }
            Self::Unavailable => "Google Workspace Alert Center is unavailable",
            Self::InvalidResponse => {
                "Google Workspace Alert Center returned invalid or out-of-scope alert data"
            }
            Self::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            }
        })
    }
}

impl std::error::Error for AlertCenterError {}

/// Parsed Google Cloud service-account JSON key for Alert Center domain-wide delegation.
///
/// The private key PEM is never printed in `Debug` and is wiped with volatile writes on `Drop`.
pub struct ServiceAccountKey {
    client_email: String,
    private_key: String,
    token_uri: Option<String>,
}

impl fmt::Debug for ServiceAccountKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServiceAccountKey")
            .field("client_email", &self.client_email)
            .finish_non_exhaustive()
    }
}

impl Drop for ServiceAccountKey {
    fn drop(&mut self) {
        wipe_string(&mut self.private_key);
    }
}

#[derive(Deserialize)]
struct RawServiceAccountKey {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    client_email: String,
    private_key: String,
    #[serde(default)]
    token_uri: Option<String>,
}

impl Drop for RawServiceAccountKey {
    fn drop(&mut self) {
        wipe_string(&mut self.private_key);
    }
}

impl ServiceAccountKey {
    /// Parses and validates a Google Cloud service-account JSON key. Refuses non-service-account
    /// credential files, invalid emails, non-RSA private keys, and non-Google `token_uri` values.
    pub fn from_json(raw: &str) -> Result<Self, AlertCenterError> {
        let mut parsed: RawServiceAccountKey =
            serde_json::from_str(raw).map_err(|_| AlertCenterError::Configuration)?;
        if let Some(kind) = parsed.kind.as_deref()
            && kind != "service_account"
        {
            return Err(AlertCenterError::Configuration);
        }
        let client_email = parsed.client_email.trim().to_owned();
        if !valid_email(&client_email) {
            return Err(AlertCenterError::Configuration);
        }
        let token_uri = match parsed.token_uri.take() {
            None => None,
            Some(uri) => {
                let trimmed = uri.trim();
                if trimmed.is_empty() {
                    None
                } else if ALLOWED_TOKEN_URIS.contains(&trimmed) {
                    Some(trimmed.to_owned())
                } else {
                    return Err(AlertCenterError::Configuration);
                }
            }
        };
        if parsed.private_key.trim().is_empty()
            || EncodingKey::from_rsa_pem(parsed.private_key.as_bytes()).is_err()
        {
            return Err(AlertCenterError::Configuration);
        }
        let private_key = std::mem::take(&mut parsed.private_key);
        Ok(Self {
            client_email,
            private_key,
            token_uri,
        })
    }

    pub fn client_email(&self) -> &str {
        &self.client_email
    }
}

/// Short-lived OAuth2 bearer access token minted for Alert Center. Redacted in `Debug` and wiped
/// on `Drop`.
pub struct AccessToken(String);

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken(..)")
    }
}

impl Drop for AccessToken {
    fn drop(&mut self) {
        wipe_string(&mut self.0);
    }
}

impl AccessToken {
    pub fn new(mut token: String) -> Result<Self, AlertCenterError> {
        if !(1..=MAX_TOKEN_LENGTH).contains(&token.len())
            || !token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            wipe_string(&mut token);
            return Err(AlertCenterError::Authentication);
        }
        Ok(Self(token))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

/// Alert triage metadata returned in `Alert.metadata`:
/// <https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/alerts#AlertMetadata>.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AlertMetadata {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub assignee: Option<String>,
    #[serde(default)]
    pub update_time: Option<String>,
}

/// One alert returned by `GET https://alertcenter.googleapis.com/v1beta1/alerts`:
/// <https://developers.google.com/workspace/admin/alertcenter/reference/rest/v1beta1/alerts#Alert>.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Alert {
    #[serde(default)]
    pub customer_id: Option<String>,
    #[serde(default)]
    pub alert_id: String,
    #[serde(default)]
    pub create_time: Option<String>,
    #[serde(default)]
    pub update_time: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(rename = "type", default)]
    pub alert_type: Option<String>,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub metadata: Option<AlertMetadata>,
}

/// Result of attempting to collect Alert Center alerts for one Google Workspace run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AlertCenterReading {
    /// Alert Center service-account DWD authentication is not configured.
    NotConfigured,
    /// Alert Center collection ran using service-account DWD authentication.
    Attempted(Result<Vec<Alert>, AlertCenterError>),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AlertsPage {
    #[serde(default)]
    alerts: Vec<Alert>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Serialize)]
struct ServiceAccountClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    scope: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
}

#[derive(Deserialize)]
struct TokenSuccess {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
}

impl Drop for TokenSuccess {
    fn drop(&mut self) {
        wipe_string(&mut self.access_token);
    }
}

#[derive(Deserialize)]
struct TokenFailure {
    #[serde(default)]
    error: Option<String>,
}

/// Classifies a non-200 Alert Center API HTTP response.
///
/// Unlike Admin Directory and Cloud Identity Policy APIs, Google's Alert Center API uses HTTP 503
/// for quota and QPS rate limits
/// (<https://developers.google.com/workspace/admin/alertcenter/guides/limits>), so HTTP 503 is
/// retried with exponential backoff starting at [`ALERT_CENTER_BACKOFF_UNIT`] (5 seconds).
pub fn classify_alert_center_http_error(status: u16, body: Option<&[u8]>) -> HttpFailure {
    match status {
        401 => HttpFailure::Error(super::SourceError::Authentication),
        429 | 503 => HttpFailure::RetryableQuota,
        403 => {
            if body.is_some_and(is_auth_error) {
                HttpFailure::Error(super::SourceError::Authentication)
            } else if body.is_some_and(is_quota_error) {
                HttpFailure::RetryableQuota
            } else {
                HttpFailure::Error(super::SourceError::ScopeDenied)
            }
        }
        400 if body.is_some_and(is_auth_error) => {
            HttpFailure::Error(super::SourceError::Authentication)
        }
        _ => HttpFailure::Error(super::SourceError::Unavailable),
    }
}

fn map_source_error(error: super::SourceError) -> AlertCenterError {
    match error {
        super::SourceError::Configuration => AlertCenterError::Configuration,
        super::SourceError::Authentication => AlertCenterError::Authentication,
        super::SourceError::ScopeDenied => AlertCenterError::ScopeDenied,
        super::SourceError::RateLimited => AlertCenterError::RateLimited,
        super::SourceError::Unavailable => AlertCenterError::Unavailable,
        super::SourceError::InvalidResponse => AlertCenterError::InvalidResponse,
        super::SourceError::ResponseTooLarge => AlertCenterError::ResponseTooLarge,
    }
}

fn classify_token_error(status: u16, body: Option<&[u8]>) -> AlertCenterError {
    if let Some(error_code) = body
        .and_then(|bytes| serde_json::from_slice::<TokenFailure>(bytes).ok())
        .and_then(|parsed| parsed.error)
    {
        return match error_code.as_str() {
            "unauthorized_client" | "invalid_scope" => AlertCenterError::ScopeDenied,
            "invalid_grant" | "invalid_client" | "invalid_request" => {
                AlertCenterError::Authentication
            }
            _ if status == 429 || status == 503 => AlertCenterError::RateLimited,
            _ if status == 401 => AlertCenterError::Authentication,
            _ if status == 403 => AlertCenterError::ScopeDenied,
            _ => AlertCenterError::Unavailable,
        };
    }
    match status {
        401 => AlertCenterError::Authentication,
        403 => AlertCenterError::ScopeDenied,
        429 | 503 => AlertCenterError::RateLimited,
        _ => AlertCenterError::Unavailable,
    }
}

/// Read-only Google Workspace Alert Center API v1beta1 client.
#[derive(Clone)]
pub struct AlertCenterClient {
    client: Client,
    endpoint: Url,
    token_endpoint: Url,
    override_token_endpoint: bool,
    backoff_unit: Duration,
    page_size: Option<u32>,
}

impl fmt::Debug for AlertCenterClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AlertCenterClient")
            .field("endpoint", &self.endpoint.as_str())
            .field("backoff_unit", &self.backoff_unit)
            .field("page_size", &self.page_size)
            .finish_non_exhaustive()
    }
}

impl AlertCenterClient {
    /// Production client targeting `https://alertcenter.googleapis.com/` and
    /// `https://oauth2.googleapis.com/token` with 5-second initial exponential backoff and
    /// server-default `pageSize`.
    pub fn new() -> Result<Self, AlertCenterError> {
        let endpoint = Url::parse(ALERT_CENTER_ORIGIN).expect("valid Alert Center origin");
        let token_endpoint = Url::parse(TOKEN_URI).expect("valid Google OAuth2 token URL");
        let client = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| AlertCenterError::Configuration)?;
        Ok(Self {
            client,
            endpoint,
            token_endpoint,
            override_token_endpoint: false,
            backoff_unit: ALERT_CENTER_BACKOFF_UNIT,
            page_size: None,
        })
    }

    /// Client pointing at custom Alert Center and token endpoints (such as synthetic loopback
    /// servers in tests).
    pub fn with_endpoints(
        alert_endpoint: Url,
        token_endpoint: Url,
    ) -> Result<Self, AlertCenterError> {
        let https_only = alert_endpoint.scheme() == "https" && token_endpoint.scheme() == "https";
        let client = Client::builder()
            .https_only(https_only)
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| AlertCenterError::Configuration)?;
        Ok(Self {
            client,
            endpoint: alert_endpoint,
            token_endpoint,
            override_token_endpoint: true,
            backoff_unit: ALERT_CENTER_BACKOFF_UNIT,
            page_size: None,
        })
    }

    /// Overrides the initial exponential backoff wait (production uses [`ALERT_CENTER_BACKOFF_UNIT`],
    /// 5 seconds).
    pub fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    /// Sets an explicit `pageSize` query parameter (production leaves this `None` so Google picks
    /// its server default).
    pub fn with_page_size(mut self, page_size: Option<u32>) -> Self {
        self.page_size = page_size.filter(|size| *size > 0);
        self
    }

    pub fn backoff_unit(&self) -> Duration {
        self.backoff_unit
    }

    pub fn page_size(&self) -> Option<u32> {
        self.page_size
    }

    fn alerts_url(&self) -> Url {
        let mut url = self.endpoint.clone();
        url.path_segments_mut()
            .expect("Alert Center origin supports path segments")
            .pop_if_empty()
            .extend(["v1beta1", "alerts"]);
        url
    }

    /// Exchanges a short-lived RS256 domain-wide delegation JWT assertion for a bearer token
    /// strictly scoped to [`ALERT_CENTER_SCOPE`].
    pub async fn mint_token(
        &self,
        credentials: &ServiceAccountKey,
        delegated_admin: &str,
    ) -> Result<AccessToken, AlertCenterError> {
        if !valid_email(delegated_admin) {
            return Err(AlertCenterError::Configuration);
        }
        let token_uri = if self.override_token_endpoint {
            self.token_endpoint.as_str()
        } else {
            credentials
                .token_uri
                .as_deref()
                .unwrap_or(self.token_endpoint.as_str())
        };
        let now = Utc::now().timestamp();
        let exp = now
            .checked_add(ASSERTION_LIFETIME_SECONDS)
            .ok_or(AlertCenterError::Configuration)?;
        let claims = ServiceAccountClaims {
            iss: &credentials.client_email,
            sub: delegated_admin,
            scope: ALERT_CENTER_SCOPE,
            aud: token_uri,
            iat: now,
            exp,
        };
        let encoding = EncodingKey::from_rsa_pem(credentials.private_key.as_bytes())
            .map_err(|_| AlertCenterError::Configuration)?;
        let assertion = WipedString(
            jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &encoding)
                .map_err(|_| AlertCenterError::Configuration)?,
        );
        let response_result = self
            .client
            .post(token_uri)
            .header(header::ACCEPT, "application/json")
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", assertion.as_str()),
            ])
            .send()
            .await;
        drop(assertion);
        let response = response_result.map_err(|_| AlertCenterError::Unavailable)?;
        let body = match open_compliance_core::connector_response_limit::read_response_status_first(
            response,
            None,
            Some(MAX_BODY),
            |_| true,
        )
        .await
        {
            Ok(
                open_compliance_core::connector_response_limit::CheckedResponseBody::Success(bytes),
            ) => WipedBytes(bytes),
            Ok(open_compliance_core::connector_response_limit::CheckedResponseBody::Error {
                status,
                body,
            }) => {
                let body = body.map(WipedBytes);
                return Err(classify_token_error(
                    status.as_u16(),
                    body.as_ref().map(|bytes| bytes.0.as_slice()),
                ));
            }
            Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
                return Err(AlertCenterError::ResponseTooLarge);
            }
            Err(
                open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                | open_compliance_core::connector_response_limit::BodyReadError::Transport,
            ) => return Err(AlertCenterError::Unavailable),
        };
        let mut token = serde_json::from_slice::<TokenSuccess>(&body.0)
            .map_err(|_| AlertCenterError::InvalidResponse)?;
        drop(body);
        if !token
            .token_type
            .as_deref()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("bearer"))
        {
            return Err(AlertCenterError::Authentication);
        }
        AccessToken::new(std::mem::take(&mut token.access_token))
    }

    /// Mints a short-lived DWD token scoped to [`ALERT_CENTER_SCOPE`] and reads every page of
    /// `GET /v1beta1/alerts` for `customer_id`.
    pub async fn list_alerts(
        &self,
        customer_id: &str,
        credentials: &ServiceAccountKey,
        delegated_admin: &str,
    ) -> Result<Vec<Alert>, AlertCenterError> {
        if alert_center_customer_id(customer_id).is_none() || !valid_email(delegated_admin) {
            return Err(AlertCenterError::Configuration);
        }
        let deadline = Instant::now() + COLLECTION_TIMEOUT;
        tokio::time::timeout_at(deadline, async {
            let token = self.mint_token(credentials, delegated_admin).await?;
            self.list_alerts_with_token(customer_id, &token, deadline)
                .await
        })
        .await
        .unwrap_or(Err(AlertCenterError::Unavailable))
    }

    /// Reads every page of `GET /v1beta1/alerts` for `customer_id` using `access_token` until
    /// `nextPageToken` is absent.
    pub async fn list_alerts_with_token(
        &self,
        customer_id: &str,
        access_token: &AccessToken,
        deadline: Instant,
    ) -> Result<Vec<Alert>, AlertCenterError> {
        let api_customer_id =
            alert_center_customer_id(customer_id).ok_or(AlertCenterError::Configuration)?;
        let authorization =
            bearer(access_token.as_str()).map_err(|_| AlertCenterError::Authentication)?;
        let url = self.alerts_url();
        let page_size_text = self.page_size.map(|size| size.to_string());
        let mut alerts = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut seen_tokens = BTreeSet::new();
        let mut page_token: Option<String> = None;
        let mut pages_read: usize = 0;

        loop {
            let mut query: Vec<(&str, &str)> =
                vec![("customerId", api_customer_id), ("fields", FIELDS)];
            if let Some(size) = page_size_text.as_deref() {
                query.push(("pageSize", size));
            }
            if let Some(token) = page_token.as_deref() {
                query.push(("pageToken", token));
            }
            let bytes = match self
                .fetch_page(url.clone(), &query, &authorization, deadline)
                .await
            {
                Ok(bytes) => bytes,
                Err(error) => {
                    return Err(
                        if pages_read > 0
                            && matches!(
                                error,
                                AlertCenterError::Unavailable | AlertCenterError::InvalidResponse
                            )
                        {
                            AlertCenterError::PaginationGap
                        } else {
                            error
                        },
                    );
                }
            };
            let page: AlertsPage = serde_json::from_slice(&bytes).map_err(|_| {
                if pages_read > 0 {
                    AlertCenterError::PaginationGap
                } else {
                    AlertCenterError::InvalidResponse
                }
            })?;
            pages_read = pages_read
                .checked_add(1)
                .ok_or(AlertCenterError::PaginationGap)?;
            for alert in page.alerts {
                let id = alert.alert_id.trim();
                if id.is_empty()
                    || id.chars().any(char::is_control)
                    || !seen_ids.insert(id.to_owned())
                {
                    return Err(AlertCenterError::InvalidResponse);
                }
                let Some(alert_customer) = alert.customer_id.as_deref() else {
                    return Err(AlertCenterError::InvalidResponse);
                };
                if alert_customer.is_empty() || alert_customer != api_customer_id {
                    return Err(AlertCenterError::InvalidResponse);
                }
                alerts.push(alert);
            }
            match page.next_page_token.filter(|next| !next.is_empty()) {
                None => return Ok(alerts),
                Some(next) => {
                    if next.len() > MAX_TOKEN_LENGTH
                        || !next.bytes().all(|byte| byte.is_ascii_graphic())
                        || !seen_tokens.insert(next.clone())
                    {
                        return Err(AlertCenterError::PaginationGap);
                    }
                    page_token = Some(next);
                }
            }
        }
    }

    async fn fetch_page(
        &self,
        url: Url,
        query: &[(&str, &str)],
        authorization: &header::HeaderValue,
        deadline: Instant,
    ) -> Result<Vec<u8>, AlertCenterError> {
        let mut doublings: u32 = 0;
        loop {
            let response = self
                .client
                .get(url.clone())
                .header(header::AUTHORIZATION, authorization.clone())
                .header(header::ACCEPT, "application/json")
                .query(query)
                .send()
                .await
                .map_err(|_| AlertCenterError::Unavailable)?;
            let status = response.status();
            let named_wait = response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                .map(Duration::from_secs);
            match status.as_u16() {
                200 => {
                    return read_body(response, MAX_PAGE_BYTES)
                        .await
                        .map_err(map_source_error);
                }
                404 => return Err(AlertCenterError::ScopeDenied),
                401 => return Err(AlertCenterError::Authentication),
                429 | 503 => {}
                code @ (400 | 403) => {
                    let body = open_compliance_core::connector_response_limit::read_error_body(
                        response,
                        Some(deadline),
                        Some(MAX_PAGE_BYTES),
                    )
                    .await
                    .ok()
                    .flatten();
                    match classify_alert_center_http_error(code, body.as_deref()) {
                        HttpFailure::RetryableQuota => {}
                        HttpFailure::Error(error) => return Err(map_source_error(error)),
                    }
                }
                _ => return Err(AlertCenterError::Unavailable),
            }
            if doublings > BACKOFF_DOUBLINGS {
                return Err(AlertCenterError::RateLimited);
            }
            let multiplier = 2u32
                .checked_pow(doublings)
                .ok_or(AlertCenterError::RateLimited)?;
            let backoff = self
                .backoff_unit
                .checked_mul(multiplier)
                .ok_or(AlertCenterError::RateLimited)?;
            let wait = named_wait.unwrap_or(backoff);
            match Instant::now().checked_add(wait) {
                Some(resume) if resume < deadline => {}
                _ => return Err(AlertCenterError::RateLimited),
            }
            tokio::time::sleep(wait).await;
            doublings = doublings
                .checked_add(1)
                .ok_or(AlertCenterError::RateLimited)?;
        }
    }
}

#[cfg(test)]
mod tests;
