//! Reads Google Cloud REST JSON APIs. Every request is a read: a GET, or one of the read
//! POST methods Google defines (`getIamPolicy`, `testIamPermissions`, Cloud Logging
//! `v2/entries:list`). Every URL is validated against an exact allowlist of Google Cloud API
//! hosts over HTTPS before any bearer token is attached.

use std::{collections::HashSet, future::Future};

use reqwest::{StatusCode, Url};
use serde_json::Value;

use super::auth::Tokens;
use crate::connector_contract::CoverageReason;

pub(crate) const RESOURCE_MANAGER: &str = "https://cloudresourcemanager.googleapis.com/v3";
pub(crate) const IAM: &str = "https://iam.googleapis.com/v1";
pub(crate) const STORAGE: &str = "https://storage.googleapis.com/storage/v1";
pub(crate) const COMPUTE: &str = "https://compute.googleapis.com/compute/v1";
pub(crate) const SQL_ADMIN: &str = "https://sqladmin.googleapis.com/v1";
pub(crate) const BACKUP_DR: &str = "https://backupdr.googleapis.com/v1";
pub(crate) const OS_CONFIG: &str = "https://osconfig.googleapis.com/v1";
pub(crate) const SERVICE_USAGE: &str = "https://serviceusage.googleapis.com/v1";
pub(crate) const WEB_SECURITY_SCANNER: &str = "https://websecurityscanner.googleapis.com/v1";
pub(crate) const SECURITY_CENTER: &str = "https://securitycenter.googleapis.com/v2";
pub(crate) const LOGGING: &str = "https://logging.googleapis.com/v2";
pub(crate) const CLOUD_FUNCTIONS: &str = "https://cloudfunctions.googleapis.com/v2";
pub(crate) const CLOUD_FUNCTIONS_V1: &str = "https://cloudfunctions.googleapis.com/v1";
pub(crate) const CLOUD_RUN_V1: &str = "https://run.googleapis.com/v1";
pub(crate) const CLOUD_RUN_V2: &str = "https://run.googleapis.com/v2";
pub(crate) const CLOUD_KMS: &str = "https://cloudkms.googleapis.com/v1";
pub(crate) const BIGQUERY: &str = "https://bigquery.googleapis.com/bigquery/v2";
pub(crate) const APP_ENGINE: &str = "https://appengine.googleapis.com/v1";
pub(crate) const CONTAINER: &str = "https://container.googleapis.com/v1";
pub(crate) const ESSENTIAL_CONTACTS: &str = "https://essentialcontacts.googleapis.com/v1";
pub(crate) const MONITORING: &str = "https://monitoring.googleapis.com/v3";
pub(crate) const SECURITY_CENTER_MANAGEMENT: &str =
    "https://securitycentermanagement.googleapis.com/v1";

/// Exact Google Cloud API hosts this connector may send bearer tokens to.
const ALLOWED_HOSTS: &[&str] = &[
    "cloudresourcemanager.googleapis.com",
    "iam.googleapis.com",
    "storage.googleapis.com",
    "compute.googleapis.com",
    "sqladmin.googleapis.com",
    "backupdr.googleapis.com",
    "osconfig.googleapis.com",
    "serviceusage.googleapis.com",
    "websecurityscanner.googleapis.com",
    "securitycenter.googleapis.com",
    "logging.googleapis.com",
    "cloudfunctions.googleapis.com",
    "run.googleapis.com",
    "cloudkms.googleapis.com",
    "bigquery.googleapis.com",
    "appengine.googleapis.com",
    "container.googleapis.com",
    "essentialcontacts.googleapis.com",
    "securitycentermanagement.googleapis.com",
    "monitoring.googleapis.com",
];

/// The read POST methods; any other POST is refused before it is sent.
const READ_METHODS: &[&str] = &[":getIamPolicy", ":testIamPermissions", "/v2/entries:list"];

/// Validates that `url` uses HTTPS on the default port with no embedded credentials and targets
/// an allowlisted `*.googleapis.com` API host.
pub(crate) fn is_allowed_url(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed.port().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed
            .host_str()
            .is_some_and(|host| ALLOWED_HOSTS.contains(&host))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenScope {
    ReadOnly,
    Platform,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Request {
    Get {
        url: String,
        scope: TokenScope,
    },
    Read {
        url: String,
        body: Value,
        scope: TokenScope,
    },
}

impl Request {
    pub fn url(&self) -> &str {
        match self {
            Self::Get { url, .. } | Self::Read { url, .. } => url,
        }
    }

    /// Whether the request is one of the reads this connector may send.
    pub fn is_read(&self) -> bool {
        match self {
            Self::Get { .. } => true,
            Self::Read { .. } => {
                let url = self.url();
                let path = url.split('?').next().unwrap_or(url);
                READ_METHODS.iter().any(|method| path.ends_with(method))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceError {
    /// The bearer token was missing, invalid, or expired (HTTP 401 / UNAUTHENTICATED).
    /// Distinct from a missing IAM permission.
    Unauthenticated,
    /// The service account lacks an IAM permission on the resource.
    PermissionDenied,
    /// The API is not enabled in the project.
    ApiDisabled,
    /// The project or resource does not exist or is not visible.
    NotFound,
    RateLimited,
    /// A listing repeated a page token, so later pages could not be read.
    PaginationGap,
    /// Google answered with a warning or unreachable location list that the listing may be incomplete.
    PartialListing,
    Unavailable,
    /// Google Cloud returned a response body larger than the deployment allows.
    ResponseTooLarge,
}

impl SourceError {
    pub(crate) fn reason(self) -> CoverageReason {
        match self {
            Self::PermissionDenied => CoverageReason::MissingPermission,
            Self::RateLimited => CoverageReason::RateLimit,
            Self::PaginationGap => CoverageReason::PaginationGap,
            Self::Unauthenticated => CoverageReason::CredentialRefused,
            Self::ApiDisabled
            | Self::NotFound
            | Self::PartialListing
            | Self::Unavailable
            | Self::ResponseTooLarge => CoverageReason::SourceUnavailable,
        }
    }

    /// Plain words for the evidence record.
    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Unauthenticated => {
                "the credential or access token was not accepted (unauthenticated or expired)"
            }
            Self::PermissionDenied => "the service account lacks a permission",
            Self::ApiDisabled => "the API is not enabled in the project",
            Self::NotFound => "the project or resource was not found",
            Self::RateLimited => "Google limited the requests",
            Self::PaginationGap => "a listing could not be read to its last page",
            Self::PartialListing => "Google reported that a listing may be incomplete",
            Self::Unavailable => {
                "Google did not answer the read, or answered that it could not serve it"
            }
            Self::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            }
        }
    }
}

/// One read against Google. Tests replace it with recorded responses.
pub trait Fetch: Sync {
    fn fetch(&self, request: Request) -> impl Future<Output = Result<Value, SourceError>> + Send;
}

fn normalized_reasons(error: &Value) -> (Option<String>, Vec<String>, Vec<String>) {
    let status = error["status"]
        .as_str()
        .map(|value| value.trim().to_ascii_uppercase())
        .filter(|value| !value.is_empty());
    let detail_reasons = error["details"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|detail| detail["reason"].as_str())
        .map(|reason| reason.trim().to_ascii_uppercase())
        .filter(|reason| !reason.is_empty())
        .collect();
    let legacy_reasons = error["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry["reason"].as_str())
        .map(|reason| reason.trim().to_ascii_lowercase())
        .filter(|reason| !reason.is_empty())
        .collect();
    (status, detail_reasons, legacy_reasons)
}

/// Classifies a Google error response.
///
/// - HTTP 401 and `UNAUTHENTICATED` are classified as [`SourceError::Unauthenticated`], never as
///   a missing IAM permission.
/// - HTTP 403 distinguishes `SERVICE_DISABLED` / `accessNotConfigured` ([`SourceError::ApiDisabled`]),
///   rate/quota exhaustion ([`SourceError::RateLimited`]), IAM permission denial
///   ([`SourceError::PermissionDenied`]), and unknown 403 statuses ([`SourceError::Unavailable`],
///   never granting permission).
/// - HTTP 404, 429, and 5xx/other statuses map to `NotFound`, `RateLimited`, and `Unavailable`.
pub(crate) fn classify(status: StatusCode, body: &Value) -> SourceError {
    let (error_status, detail_reasons, legacy_reasons) = normalized_reasons(&body["error"]);
    let has_detail = |codes: &[&str]| {
        detail_reasons
            .iter()
            .any(|reason| codes.iter().any(|code| reason == code))
    };
    let has_legacy = |codes: &[&str]| {
        legacy_reasons
            .iter()
            .any(|reason| codes.iter().any(|code| reason == code))
    };
    let is_unauthenticated = error_status.as_deref() == Some("UNAUTHENTICATED")
        || has_detail(&[
            "ACCESS_TOKEN_EXPIRED",
            "ACCESS_TOKEN_TYPE_UNSUPPORTED",
            "CREDENTIALS_MISSING",
            "UNAUTHENTICATED",
        ])
        || has_legacy(&["autherror", "invalidcredentials", "required"]);
    let is_disabled = has_detail(&["SERVICE_DISABLED", "API_NOT_ENABLED"])
        || has_legacy(&["accessnotconfigured", "apinotenabled"]);
    let is_rate_limited = error_status.as_deref() == Some("RESOURCE_EXHAUSTED")
        || has_detail(&["RATE_LIMIT_EXCEEDED", "QUOTA_EXCEEDED"])
        || has_legacy(&[
            "ratelimitexceeded",
            "userratelimitexceeded",
            "quotaexceeded",
            "dailylimitexceeded",
        ]);
    let is_permission_denied = error_status.as_deref() == Some("PERMISSION_DENIED")
        || has_detail(&[
            "IAM_PERMISSION_DENIED",
            "CONSUMER_INVALID",
            "PERMISSION_DENIED",
        ])
        || has_legacy(&[
            // BigQuery REST API v2 returns HTTP 403 with legacy reason `accessDenied`.
            // Reference: https://docs.cloud.google.com/bigquery/docs/troubleshoot-access-control
            "accessdenied",
            "forbidden",
            "insufficientpermissions",
            "permissiondenied",
        ]);

    match status {
        StatusCode::UNAUTHORIZED => SourceError::Unauthenticated,
        StatusCode::FORBIDDEN if is_unauthenticated => SourceError::Unauthenticated,
        StatusCode::FORBIDDEN if is_disabled => SourceError::ApiDisabled,
        StatusCode::FORBIDDEN if is_rate_limited => SourceError::RateLimited,
        StatusCode::FORBIDDEN
            if is_permission_denied
                || (error_status.is_none()
                    && detail_reasons.is_empty()
                    && legacy_reasons.is_empty()) =>
        {
            SourceError::PermissionDenied
        }
        StatusCode::FORBIDDEN => SourceError::Unavailable,
        StatusCode::NOT_FOUND => SourceError::NotFound,
        StatusCode::TOO_MANY_REQUESTS => SourceError::RateLimited,
        _ => SourceError::Unavailable,
    }
}

pub struct Google {
    client: reqwest::Client,
    tokens: Tokens,
    origin_override: Option<String>,
}

impl Google {
    pub fn new(client: reqwest::Client, tokens: Tokens) -> Self {
        Self {
            client,
            tokens,
            origin_override: None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn with_origin(mut self, origin: &str) -> Self {
        self.origin_override = Some(origin.trim_end_matches('/').to_owned());
        self
    }

    fn resolve_url(&self, url: &str) -> Result<String, SourceError> {
        if !is_allowed_url(url) {
            return Err(SourceError::Unavailable);
        }
        let Some(origin) = &self.origin_override else {
            return Ok(url.to_owned());
        };
        let parsed = Url::parse(url).map_err(|_| SourceError::Unavailable)?;
        let path_and_query = match parsed.query() {
            Some(query) => format!("{}?{query}", parsed.path()),
            None => parsed.path().to_owned(),
        };
        Ok(format!("{origin}{path_and_query}"))
    }
}

impl Fetch for Google {
    async fn fetch(&self, request: Request) -> Result<Value, SourceError> {
        if !request.is_read() {
            return Err(SourceError::PermissionDenied);
        }
        let resolved_url = self.resolve_url(request.url())?;
        let token = |scope| match scope {
            TokenScope::ReadOnly => &self.tokens.read_only,
            TokenScope::Platform => &self.tokens.platform,
        };
        let builder = match &request {
            Request::Get { scope, .. } => self.client.get(&resolved_url).bearer_auth(token(*scope)),
            Request::Read { body, scope, .. } => self
                .client
                .post(&resolved_url)
                .bearer_auth(token(*scope))
                .json(body),
        };
        let response = builder.send().await.map_err(|error| {
            tracing::warn!(
                read = %read_name(&resolved_url),
                timed_out = error.is_timeout(),
                connect = error.is_connect(),
                "Google could not be reached for a Google Cloud read"
            );
            SourceError::Unavailable
        })?;
        let status = response.status();
        let bytes = open_compliance_core::connector_response_limit::read_response_body(
            response, None, None,
        )
        .await;
        if status.is_success() {
            let bytes = bytes.map_err(|err| match err {
                open_compliance_core::connector_response_limit::BodyReadError::TooLarge => {
                    SourceError::ResponseTooLarge
                }
                open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                | open_compliance_core::connector_response_limit::BodyReadError::Transport => {
                    SourceError::Unavailable
                }
            })?;
            let body = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
            if body.is_object() {
                Ok(body)
            } else {
                Err(SourceError::Unavailable)
            }
        } else {
            let body = bytes
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .unwrap_or(Value::Null);
            let refusal = classify(status, &body);
            // Google's reason codes, never the response body: the codes say whether a role, a
            // token scope or a disabled API refused the read. Its message is logged for a 400
            // only, cut short: there it names what in our own request Google found invalid, and
            // no code says that.
            // A resource that is not there is an ordinary answer, not a refusal worth a line.
            if refusal == SourceError::NotFound {
                return Err(refusal);
            }
            let (error_status, detail_reasons, legacy_reasons) = normalized_reasons(&body["error"]);
            tracing::warn!(
                status = status.as_u16(),
                read = %read_name(&resolved_url),
                google_status = %error_status.unwrap_or_default().chars().take(48).collect::<String>(),
                reasons = %detail_reasons
                    .iter()
                    .chain(&legacy_reasons)
                    .take(6)
                    .map(|reason| reason.chars().take(48).collect::<String>())
                    .collect::<Vec<_>>()
                    .join(","),
                refusal = ?refusal,
                invalid_request = ?if status == StatusCode::BAD_REQUEST {
                    body["error"]["message"]
                        .as_str()
                        .unwrap_or_default()
                        .chars()
                        .filter(|character| !character.is_control())
                        .take(240)
                        .collect::<String>()
                } else {
                    String::new()
                },
                "Google refused a Google Cloud read"
            );
            Err(refusal)
        }
    }
}

/// The host and path of a request, without its query, for the server log.
fn read_name(url: &str) -> String {
    reqwest::Url::parse(url).map_or_else(
        |_| String::new(),
        |url| format!("{}{}", url.host_str().unwrap_or_default(), url.path()),
    )
}

/// What a read returned and what it could not read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Listing {
    pub items: Vec<Value>,
    pub gaps: Vec<SourceError>,
    pub unreachable: Vec<String>,
}

impl Listing {
    pub(crate) fn failed(error: SourceError) -> Self {
        Self {
            items: Vec::new(),
            gaps: vec![error],
            unreachable: Vec::new(),
        }
    }
}

/// Warning codes with which Google marks a page of a listing as possibly incomplete: one or
/// more regions could not be reached, or more results exist than it returned (Cloud SQL
/// Admin `ApiWarning`, Compute Engine aggregated warnings).
const INCOMPLETE_LISTING_WARNINGS: &[&str] = &[
    "REGION_UNREACHABLE",
    "MAX_RESULTS_EXCEEDS_LIMIT",
    "UNREACHABLE",
    "PARTIAL_SUCCESS",
];

fn collect_unreachable(page: &Value, target: &mut Vec<String>) {
    for field in ["unreachable", "unreachables"] {
        if let Some(entries) = page[field].as_array() {
            for entry in entries.iter().filter_map(Value::as_str) {
                let trimmed = entry.trim();
                if !trimmed.is_empty() && !target.iter().any(|existing| existing == trimmed) {
                    target.push(trimmed.to_owned());
                }
            }
        }
    }
    target.sort();
}

fn marked_incomplete(page: &Value) -> bool {
    // Compute puts one `warning` on some listings and a list of `warnings` on others.
    let has_warning = page["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(page.get("warning"))
        .filter_map(|warning| warning["code"].as_str())
        .any(|code| INCOMPLETE_LISTING_WARNINGS.contains(&code));
    let has_unreachable = ["unreachable", "unreachables", "missingZones"]
        .iter()
        .any(|field| page[*field].as_array().is_some_and(|list| !list.is_empty()));
    has_warning || has_unreachable
}

/// Reads a listing to its last page. A repeated page token ends it with a pagination gap,
/// and a page Google marks as possibly incomplete adds a gap.
pub async fn list_all(
    fetch: &impl Fetch,
    url: &str,
    items_key: &str,
    scope: TokenScope,
) -> Listing {
    let mut listing = Listing::default();
    let mut seen = HashSet::new();
    let mut token: Option<String> = None;
    loop {
        let Ok(mut page_url) = Url::parse(url) else {
            listing.gaps.push(SourceError::Unavailable);
            return listing;
        };
        if let Some(token) = &token {
            page_url.query_pairs_mut().append_pair("pageToken", token);
        }
        let page = match fetch
            .fetch(Request::Get {
                url: page_url.into(),
                scope,
            })
            .await
        {
            Ok(page) => page,
            Err(error) => {
                listing.gaps.push(error);
                return listing;
            }
        };
        if let Some(items) = page[items_key].as_array() {
            listing.items.extend(items.iter().cloned());
        }
        collect_unreachable(&page, &mut listing.unreachable);
        if marked_incomplete(&page) && !listing.gaps.contains(&SourceError::PartialListing) {
            listing.gaps.push(SourceError::PartialListing);
        }
        match page["nextPageToken"]
            .as_str()
            .filter(|next| !next.is_empty())
        {
            None => return listing,
            Some(next) if !seen.insert(next.to_owned()) => {
                listing.gaps.push(SourceError::PaginationGap);
                return listing;
            }
            Some(next) => token = Some(next.to_owned()),
        }
    }
}

/// Reads a Compute Engine `aggregatedList` endpoint (such as `aggregated/instances`), where
/// `items` is an object keyed by zone/region scope. Records a [`SourceError::PartialListing`] gap
/// whenever `unreachables` is non-empty or a scope reports a warning other than
/// `NO_RESULTS_ON_PAGE`.
pub(crate) async fn list_aggregated(
    fetch: &impl Fetch,
    url: &str,
    scope_items_key: &str,
    scope: TokenScope,
) -> Listing {
    let mut listing = Listing::default();
    let mut seen = HashSet::new();
    let mut token: Option<String> = None;
    loop {
        let Ok(mut page_url) = Url::parse(url) else {
            listing.gaps.push(SourceError::Unavailable);
            return listing;
        };
        if let Some(token) = &token {
            page_url.query_pairs_mut().append_pair("pageToken", token);
        }
        let page = match fetch
            .fetch(Request::Get {
                url: page_url.into(),
                scope,
            })
            .await
        {
            Ok(page) => page,
            Err(error) => {
                listing.gaps.push(error);
                return listing;
            }
        };
        if let Some(scopes) = page["items"].as_object() {
            let mut scope_names: Vec<&String> = scopes.keys().collect();
            scope_names.sort();
            for scope_name in scope_names {
                let entry = &scopes[scope_name];
                if let Some(items) = entry[scope_items_key].as_array() {
                    listing.items.extend(items.iter().cloned());
                }
                if let Some(code) = entry["warning"]["code"].as_str()
                    && code != "NO_RESULTS_ON_PAGE"
                    && !listing.gaps.contains(&SourceError::PartialListing)
                {
                    listing.gaps.push(SourceError::PartialListing);
                }
            }
        }
        collect_unreachable(&page, &mut listing.unreachable);
        if marked_incomplete(&page) && !listing.gaps.contains(&SourceError::PartialListing) {
            listing.gaps.push(SourceError::PartialListing);
        }
        match page["nextPageToken"]
            .as_str()
            .filter(|next| !next.is_empty())
        {
            None => return listing,
            Some(next) if !seen.insert(next.to_owned()) => {
                listing.gaps.push(SourceError::PaginationGap);
                return listing;
            }
            Some(next) => token = Some(next.to_owned()),
        }
    }
}

/// Reads a read-only POST listing endpoint (such as Cloud Logging `v2/entries:list`), placing
/// `pageToken` in the JSON request body. Calls `on_page` with each page's items and the retained
/// items vector; returns early without requesting further pages once `on_page` returns `true`.
/// A repeated page token ends with [`SourceError::PaginationGap`], and a page Google marks as
/// possibly incomplete adds [`SourceError::PartialListing`].
pub(crate) async fn list_post_until<F>(
    fetch: &impl Fetch,
    url: &str,
    base_body: &Value,
    items_key: &str,
    scope: TokenScope,
    mut on_page: F,
) -> Listing
where
    F: FnMut(&[Value], &mut Vec<Value>) -> bool,
{
    let mut listing = Listing::default();
    let mut seen = HashSet::new();
    let mut token: Option<String> = None;
    loop {
        let mut body = base_body.clone();
        if let Some(token) = &token {
            if let Some(map) = body.as_object_mut() {
                map.insert("pageToken".to_owned(), Value::String(token.clone()));
            } else {
                listing.gaps.push(SourceError::Unavailable);
                return listing;
            }
        }
        let page = match fetch
            .fetch(Request::Read {
                url: url.to_owned(),
                body,
                scope,
            })
            .await
        {
            Ok(page) => page,
            Err(error) => {
                listing.gaps.push(error);
                return listing;
            }
        };
        if marked_incomplete(&page) && !listing.gaps.contains(&SourceError::PartialListing) {
            listing.gaps.push(SourceError::PartialListing);
        }
        let done = page[items_key]
            .as_array()
            .is_some_and(|items| on_page(items, &mut listing.items));
        if done {
            return listing;
        }
        match page["nextPageToken"]
            .as_str()
            .filter(|next| !next.is_empty())
        {
            None => return listing,
            Some(next) if !seen.insert(next.to_owned()) => {
                listing.gaps.push(SourceError::PaginationGap);
                return listing;
            }
            Some(next) => token = Some(next.to_owned()),
        }
    }
}
