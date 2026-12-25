//! Strictly read-only DigitalOcean REST API v2 HTTP client.
//!
//! Every request is an HTTP `GET` authenticated with a custom-scoped Personal Access Token
//! (`dop_v1_...`) in a sensitive `Authorization: Bearer` header. Secret-bearing fields (App
//! Platform `envs[].value`, database credentials, logsink API keys, Spaces secret keys, Insights
//! auth headers) are omitted from deserialization structs so they never enter `Inputs` or receipts.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    time::Duration,
};

use chrono::{DateTime, Utc};
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Deserializer, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;

use super::rules::{
    AppDomain, AppEnvVarMeta, AppLogDestination, AppPlatformApp, CdnEndpoint, Certificate,
    CspmFinding, CspmScan, CspmSettings, DatabaseBackup, DatabaseCluster, DatabaseFirewallRule,
    DatabaseLogsink, DatabaseVersionOption, DoksCluster, DoksControlPlaneFirewall, DoksSso,
    Droplet, DropletBackupPolicy, Firewall, FirewallInboundRule, Inputs, InsightsAlertRule,
    InsightsLogDestination, InsightsLogPolicy, LbForwardingRule, LoadBalancer, MAX_PER_PAGE,
    MicroVm, MicroVmToken, MonitoringAlertPolicy, MonitoringSink, Parameters, SecretMetadata,
    SourceError, SpacesKey, SpacesKeyGrant, SshKey, TARGET_DEFAULT, TargetMismatch, Volume,
    VolumeSnapshot, Vpc, VpcMember,
};
use open_compliance_connectors::http_support::MAX_PAGES;
use open_compliance_core::http_defaults::{BACKOFF_UNIT, REQUEST_TIMEOUT};

/// Default DigitalOcean REST API v2 origin.
pub(crate) const API_ORIGIN: &str = "https://api.digitalocean.com/";
const MAX_TOKEN_LENGTH: usize = 8192;
const MAX_RATE_LIMIT_RETRIES: u32 = 3;
const PAT_PREFIX: &str = "dop_v1_";

/// A DigitalOcean custom-scoped read-only Personal Access Token (`dop_v1_...`).
///
/// Its value never prints in `Debug` or `Display`, never implements `Serialize`, and is zeroized
/// on [`Drop`].
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AccessToken(Vec<u8>);

impl Drop for AccessToken {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken(..)")
    }
}

impl fmt::Display for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken(..)")
    }
}

impl AccessToken {
    /// Parses a DigitalOcean Personal Access Token (`dop_v1_...`).
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        (trimmed.starts_with(PAT_PREFIX)
            && trimmed.len() > PAT_PREFIX.len()
            && trimmed.len() <= MAX_TOKEN_LENGTH
            && trimmed.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(trimmed.as_bytes().to_vec()))
    }

    pub(crate) fn sealable(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn from_opened(plain: &[u8]) -> Option<Self> {
        std::str::from_utf8(plain).ok().and_then(Self::parse)
    }

    fn bearer(&self) -> Result<header::HeaderValue, SourceError> {
        let mut buf = Vec::with_capacity(7 + self.0.len());
        buf.extend_from_slice(b"Bearer ");
        buf.extend_from_slice(&self.0);
        let result = header::HeaderValue::from_bytes(&buf).map_err(|_| SourceError::Authentication);
        buf.fill(0);
        let mut value = result?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// Verified identity of the connected DigitalOcean team/account from `GET /v2/account`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccountIdentity {
    pub(crate) target_id: String,
    pub(crate) target_name: String,
}

/// Read-only DigitalOcean REST API v2 client bound to one origin.
#[derive(Clone)]
pub(crate) struct DigitaloceanClient {
    http: Client,
    origin: Url,
    backoff_unit: Duration,
}

/// Computes a safe single-request deadline using checked `Instant` addition.
pub(crate) fn request_deadline() -> Instant {
    Instant::now()
        .checked_add(REQUEST_TIMEOUT)
        .unwrap_or_else(Instant::now)
}

impl fmt::Debug for DigitaloceanClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DigitaloceanClient")
            .field("origin", &self.origin.as_str())
            .finish()
    }
}

struct Refusal {
    error: SourceError,
    retry_after: Option<Duration>,
}

impl From<SourceError> for Refusal {
    fn from(error: SourceError) -> Self {
        Self {
            error,
            retry_after: None,
        }
    }
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    id: String,
    #[serde(default)]
    message: String,
}

fn classify_forbidden(body: &[u8]) -> SourceError {
    if let Ok(parsed) = serde_json::from_slice::<ErrorBody>(body) {
        let combined = format!(
            "{} {}",
            parsed.id.to_ascii_lowercase(),
            parsed.message.to_ascii_lowercase()
        );
        if combined.contains("free trial")
            || combined.contains("upgrade")
            || combined.contains("subscription")
            || combined.contains("invite only")
            || combined.contains("early availability")
            || combined.contains("plan does not")
            || combined.contains("not included in your plan")
        {
            return SourceError::PlanNotIncluded;
        }
    }
    SourceError::PermissionDenied
}

/// Parses DigitalOcean rate-limit headers (`Retry-After` seconds or `ratelimit-reset` Unix epoch).
/// A zero or past value returns `Some(Duration::ZERO)` so the retry loop applies its exponential
/// backoff floor instead of spinning tightly.
/// Source: https://docs.digitalocean.com/reference/api/digitalocean/#section/Introduction/Rate-Limit
fn rate_limit_wait(headers: &header::HeaderMap) -> Option<Duration> {
    if let Some(secs) = headers
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        return Some(Duration::from_secs(secs));
    }
    if let Some(reset_epoch) = headers
        .get("ratelimit-reset")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
    {
        let now_epoch = Utc::now().timestamp();
        let wait_secs = reset_epoch.saturating_sub(now_epoch).max(0);
        return u64::try_from(wait_secs).ok().map(Duration::from_secs);
    }
    None
}

fn same_origin(base: &Url, candidate: &Url) -> bool {
    candidate.scheme() == base.scheme()
        && candidate.host() == base.host()
        && candidate.port_or_known_default() == base.port_or_known_default()
        && candidate.username().is_empty()
        && candidate.password().is_none()
}

fn sanitize_endpoint_host(raw: &str) -> String {
    match Url::parse(raw.trim()) {
        Ok(url) => match url.host_str() {
            Some(host) => match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_owned(),
            },
            None => String::new(),
        },
        Err(_) => String::new(),
    }
}

impl DigitaloceanClient {
    pub(crate) fn new(origin: Url) -> Result<Self, SourceError> {
        let http = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(open_compliance_core::http_defaults::USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            http,
            origin,
            backoff_unit: BACKOFF_UNIT,
        })
    }

    pub(crate) fn production() -> Result<Self, SourceError> {
        Self::new(Url::parse(API_ORIGIN).expect("valid DigitalOcean API origin"))
    }

    #[cfg(test)]
    pub(crate) fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    fn resolve_next(&self, raw: &str) -> Option<Url> {
        let candidate = Url::parse(raw.trim())
            .or_else(|_| self.origin.join(raw.trim()))
            .ok()?;
        same_origin(&self.origin, &candidate).then_some(candidate)
    }

    async fn get_once<T: DeserializeOwned>(
        &self,
        url: Url,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<T, Refusal> {
        let bearer = token.bearer()?;
        let request = self
            .http
            .get(url)
            .header(header::AUTHORIZATION, bearer)
            .header(header::ACCEPT, "application/json");
        let response = match tokio::time::timeout_at(deadline, request.send()).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) | Err(_) => return Err(Refusal::from(SourceError::Unavailable)),
        };
        let status = response.status();
        let headers = response.headers().clone();
        match status {
            StatusCode::OK => {
                let body = match open_compliance_core::connector_response_limit::read_response_body(
                    response,
                    Some(deadline),
                    None,
                )
                .await
                {
                    Ok(bytes) => bytes,
                    Err(
                        open_compliance_core::connector_response_limit::BodyReadError::TooLarge,
                    ) => {
                        return Err(Refusal::from(SourceError::ResponseTooLarge));
                    }
                    Err(
                        open_compliance_core::connector_response_limit::BodyReadError::TimedOut
                        | open_compliance_core::connector_response_limit::BodyReadError::Transport,
                    ) => return Err(Refusal::from(SourceError::Unavailable)),
                };
                serde_json::from_slice(&body)
                    .map_err(|_| Refusal::from(SourceError::InvalidResponse))
            }
            StatusCode::UNAUTHORIZED => Err(SourceError::Authentication.into()),
            StatusCode::PAYMENT_REQUIRED => Err(SourceError::PlanNotIncluded.into()),
            StatusCode::FORBIDDEN => {
                let body = open_compliance_core::connector_response_limit::read_error_body(
                    response,
                    Some(deadline),
                    None,
                )
                .await
                .ok()
                .flatten()
                .unwrap_or_default();
                Err(classify_forbidden(&body).into())
            }
            StatusCode::NOT_FOUND => Err(SourceError::NotSupported.into()),
            StatusCode::TOO_MANY_REQUESTS => Err(Refusal {
                error: SourceError::RateLimited,
                retry_after: rate_limit_wait(&headers),
            }),
            _ => Err(SourceError::Unavailable.into()),
        }
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        url: Url,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<T, SourceError> {
        let mut attempts = 0_u32;
        let mut rate_limited = false;
        loop {
            if Instant::now() >= deadline {
                return Err(if rate_limited {
                    SourceError::RateLimited
                } else {
                    SourceError::Unavailable
                });
            }
            match self.get_once::<T>(url.clone(), token, deadline).await {
                Ok(val) => return Ok(val),
                Err(Refusal {
                    error: SourceError::RateLimited,
                    retry_after,
                }) => {
                    rate_limited = true;
                    if attempts >= MAX_RATE_LIMIT_RETRIES {
                        return Err(SourceError::RateLimited);
                    }
                    let wait = match retry_after {
                        Some(named) if !named.is_zero() => named,
                        _ => self.backoff_unit.saturating_mul(1_u32 << attempts),
                    };
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(SourceError::RateLimited);
                    }
                    attempts = attempts.saturating_add(1);
                    tokio::time::sleep(wait).await;
                }
                Err(Refusal {
                    error: SourceError::Unavailable,
                    ..
                }) if rate_limited && Instant::now() >= deadline => {
                    return Err(SourceError::RateLimited);
                }
                Err(refusal) => return Err(refusal.error),
            }
        }
    }

    async fn get_path<T: DeserializeOwned>(
        &self,
        path_and_query: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<T, SourceError> {
        let url = self
            .origin
            .join(path_and_query)
            .map_err(|_| SourceError::Unavailable)?;
        self.get_json(url, token, deadline).await
    }

    pub(crate) fn build_url(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Url, SourceError> {
        let mut url = self.origin.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| SourceError::Unavailable)?;
            path.clear();
            for segment in segments {
                if segment.is_empty() || *segment == "." || *segment == ".." {
                    return Err(SourceError::InvalidResponse);
                }
                path.push(segment);
            }
        }
        url.set_query(None);
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    async fn get_segments<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<T, SourceError> {
        let url = self.build_url(segments, &[])?;
        self.get_json(url, token, deadline).await
    }

    async fn paged_links_segments<P: LinkPage>(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
        token: &AccessToken,
        deadline: Instant,
    ) -> (Vec<P::Item>, Option<SourceError>) {
        let first_url = match self.build_url(segments, query) {
            Ok(url) => url,
            Err(err) => return (Vec::new(), Some(err)),
        };
        self.paged_links_from_url::<P>(first_url, token, deadline)
            .await
    }

    /// Standard DigitalOcean page-based pagination (`?per_page=200&page=1` following
    /// `links.pages.next` with same-origin SSRF validation, cycle detection, and `meta.total`
    /// completeness verification).
    async fn paged_links<P: LinkPage>(
        &self,
        first_path: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> (Vec<P::Item>, Option<SourceError>) {
        let Ok(first_url) = self.origin.join(first_path) else {
            return (Vec::new(), Some(SourceError::Unavailable));
        };
        self.paged_links_from_url::<P>(first_url, token, deadline)
            .await
    }

    async fn paged_links_from_url<P: LinkPage>(
        &self,
        mut next_url: Url,
        token: &AccessToken,
        deadline: Instant,
    ) -> (Vec<P::Item>, Option<SourceError>) {
        let mut items = Vec::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut pages_read = 0_usize;
        let mut expected_total: Option<usize> = None;

        loop {
            if pages_read >= MAX_PAGES {
                return (items, Some(SourceError::PaginationGap));
            }
            if !visited.insert(next_url.as_str().to_owned()) {
                return (items, Some(SourceError::PaginationGap));
            }
            match self.get_json::<P>(next_url.clone(), token, deadline).await {
                Ok(page) => {
                    pages_read = pages_read.saturating_add(1);
                    let (page_items, next_link, meta_total) = page.split();
                    items.extend(page_items);
                    // The largest total stands: a record deleted between pages lowers the next one and
                    // moves a record not read yet onto a page already read.
                    expected_total = expected_total.max(meta_total);
                    match next_link
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        None => {
                            if expected_total.is_some_and(|total| items.len() < total) {
                                return (items, Some(SourceError::PaginationGap));
                            }
                            return (items, None);
                        }
                        Some(raw_next) => match self.resolve_next(raw_next) {
                            Some(url) => next_url = url,
                            None => return (items, Some(SourceError::PaginationGap)),
                        },
                    }
                }
                Err(err) => {
                    let classified = if pages_read > 0
                        && !matches!(
                            err,
                            SourceError::Authentication
                                | SourceError::PermissionDenied
                                | SourceError::RateLimited
                                | SourceError::ResponseTooLarge
                        ) {
                        SourceError::PaginationGap
                    } else {
                        err
                    };
                    return (items, Some(classified));
                }
            }
        }
    }

    /// Reads the findings of the latest scan, all of them or those of one severity. A finding in a
    /// filtered answer that does not repeat its severity has the one asked for.
    async fn cspm_findings(
        &self,
        severity: Option<&'static str>,
        key_fn: impl Fn(&RawCspmFinding) -> String,
        token: &AccessToken,
        deadline: Instant,
    ) -> (Vec<RawCspmFinding>, Option<SourceError>) {
        let query: Vec<(&str, &str)> = severity
            .map(|value| ("severity", value))
            .into_iter()
            .collect();
        let (mut findings, error) = self
            .paged_links_or_increment_segments::<CspmLatestFindingsPage>(
                &["v2", "security", "scans", "latest"],
                &query,
                key_fn,
                token,
                deadline,
            )
            .await;
        if let Some(severity) = severity {
            for finding in &mut findings {
                if finding.severity.trim().is_empty() {
                    severity.clone_into(&mut finding.severity);
                }
            }
        }
        (findings, error)
    }

    /// Page-based pagination for DigitalOcean endpoints that accept `page` and `per_page` but
    /// omit `links` and `meta` (such as `/v2/security/scans/latest` and
    /// `/v2/security/scans/{scan_id}/findings/{finding_uuid}/affected_resources`).
    ///
    /// Follows `links.pages.next` with same-origin validation when present; otherwise increments
    /// `page` whenever a full page (`>= MAX_PER_PAGE`) is returned, guarding against servers that
    /// ignore `page` via page-item fingerprinting.
    async fn paged_links_or_increment_segments<P: LinkPage>(
        &self,
        segments: &[&str],
        base_query: &[(&str, &str)],
        key_fn: impl Fn(&P::Item) -> String,
        token: &AccessToken,
        deadline: Instant,
    ) -> (Vec<P::Item>, Option<SourceError>) {
        let per_page_str = MAX_PER_PAGE.to_string();
        let build_page_url = |page_num: usize| -> Result<Url, SourceError> {
            let page_str = page_num.to_string();
            let mut query: Vec<(&str, &str)> = Vec::with_capacity(base_query.len() + 2);
            query.extend_from_slice(base_query);
            query.push(("per_page", &per_page_str));
            query.push(("page", &page_str));
            self.build_url(segments, &query)
        };

        let mut page_num = 1_usize;
        let mut next_url = match build_page_url(page_num) {
            Ok(url) => url,
            Err(err) => return (Vec::new(), Some(err)),
        };
        let mut items = Vec::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut seen_fingerprints: BTreeSet<Vec<String>> = BTreeSet::new();
        let mut pages_read = 0_usize;
        let mut expected_total: Option<usize> = None;

        loop {
            if pages_read >= MAX_PAGES {
                return (items, Some(SourceError::PaginationGap));
            }
            if !visited.insert(next_url.as_str().to_owned()) {
                return (items, Some(SourceError::PaginationGap));
            }
            match self.get_json::<P>(next_url.clone(), token, deadline).await {
                Ok(page) => {
                    pages_read = pages_read.saturating_add(1);
                    if !page.states_items() {
                        return (items, Some(SourceError::NotStated));
                    }
                    let (page_items, next_link, meta_total) = page.split();
                    let page_len = page_items.len();
                    if !page_items.is_empty() {
                        let fingerprint: Vec<String> = page_items.iter().map(&key_fn).collect();
                        if !seen_fingerprints.insert(fingerprint) {
                            return (items, Some(SourceError::PaginationGap));
                        }
                    }
                    items.extend(page_items);
                    // The largest total stands: a record deleted between pages lowers the next one and
                    // moves a record not read yet onto a page already read.
                    expected_total = expected_total.max(meta_total);
                    match next_link
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(raw_next) => match self.resolve_next(raw_next) {
                            Some(url) => {
                                page_num = page_num.saturating_add(1);
                                next_url = url;
                            }
                            None => return (items, Some(SourceError::PaginationGap)),
                        },
                        None => {
                            if page_len >= usize::from(MAX_PER_PAGE)
                                && expected_total.is_none_or(|total| items.len() < total)
                            {
                                page_num = page_num.saturating_add(1);
                                match build_page_url(page_num) {
                                    Ok(url) => next_url = url,
                                    Err(err) => return (items, Some(err)),
                                }
                            } else if expected_total.is_some_and(|total| items.len() < total) {
                                return (items, Some(SourceError::PaginationGap));
                            } else {
                                return (items, None);
                            }
                        }
                    }
                }
                Err(err) => {
                    let classified = if pages_read > 0
                        && !matches!(
                            err,
                            SourceError::Authentication
                                | SourceError::PermissionDenied
                                | SourceError::RateLimited
                                | SourceError::ResponseTooLarge
                        ) {
                        SourceError::PaginationGap
                    } else {
                        err
                    };
                    return (items, Some(classified));
                }
            }
        }
    }

    /// Token/nested-object pagination used by DigitalOcean Insights endpoints
    /// (`?pagination.per_page=200&pagination.page=1` and/or `page_token`).
    async fn paged_tokens<P: TokenPage>(
        &self,
        base_path: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> (Vec<P::Item>, Option<SourceError>) {
        let mut page_num = 1_usize;
        let mut page_token: Option<String> = None;
        let mut seen_tokens: BTreeSet<String> = BTreeSet::new();
        let mut items = Vec::new();
        let mut pages_read = 0_usize;

        loop {
            if pages_read >= MAX_PAGES {
                return (items, Some(SourceError::PaginationGap));
            }
            let Ok(mut url) = self.origin.join(base_path) else {
                return (items, Some(SourceError::Unavailable));
            };
            {
                let mut pairs = url.query_pairs_mut();
                pairs.append_pair("pagination.per_page", &MAX_PER_PAGE.to_string());
                if let Some(ref tok) = page_token {
                    pairs.append_pair("page_token", tok);
                } else {
                    pairs.append_pair("pagination.page", &page_num.to_string());
                }
            }
            match self.get_json::<P>(url, token, deadline).await {
                Ok(page) => {
                    pages_read = pages_read.saturating_add(1);
                    let (page_items, next_tok, current_page, has_more_pages) = page.split();
                    items.extend(page_items);
                    if let Some(tok) = next_tok.filter(|t| !t.trim().is_empty()) {
                        if !seen_tokens.insert(tok.clone()) {
                            return (items, Some(SourceError::PaginationGap));
                        }
                        if let Some(p) = current_page {
                            page_num = p;
                        }
                        page_token = Some(tok);
                    } else if has_more_pages {
                        page_token = None;
                        let next_page = current_page.unwrap_or(page_num).saturating_add(1);
                        if next_page <= page_num {
                            return (items, Some(SourceError::PaginationGap));
                        }
                        page_num = next_page;
                    } else {
                        return (items, None);
                    }
                }
                Err(err) => {
                    let classified = if pages_read > 0
                        && !matches!(
                            err,
                            SourceError::Authentication
                                | SourceError::PermissionDenied
                                | SourceError::RateLimited
                                | SourceError::ResponseTooLarge
                        ) {
                        SourceError::PaginationGap
                    } else {
                        err
                    };
                    return (items, Some(classified));
                }
            }
        }
    }

    /// Verifies the PAT via `GET /v2/account` within `deadline` and returns the connected
    /// team/account identity.
    pub(crate) async fn verify_account(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<AccountIdentity, SourceError> {
        let envelope: AccountEnvelope = self
            .get_path("v2/account", token, deadline)
            .await
            .map_err(|err| match err {
                SourceError::NotSupported => SourceError::Unavailable,
                other => other,
            })?;
        let acc = envelope.account;
        let target_id = acc
            .team
            .as_ref()
            .map(|t| t.uuid.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| acc.uuid.trim())
            .to_owned();
        if target_id.is_empty() {
            return Err(SourceError::InvalidResponse);
        }
        let target_name = acc
            .team
            .as_ref()
            .map(|t| t.name.trim())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let name = acc.name.trim();
                (!name.is_empty()).then_some(name)
            })
            .or_else(|| {
                let email = acc.email.trim();
                (!email.is_empty()).then_some(email)
            })
            .unwrap_or(&target_id)
            .to_owned();
        Ok(AccountIdentity {
            target_id,
            target_name,
        })
    }

    /// Runs a complete read-only collection across all DigitalOcean API v2 surfaces for all 32
    /// automated rules, recording per-endpoint errors independently so progressive single-scope
    /// tokens still evaluate their covered rules cleanly. Refuses to collect if DigitalOcean
    /// returns a different target than `expected_target_id`.
    pub(crate) async fn collect(
        &self,
        token: &AccessToken,
        expected_target_id: &str,
        fallback_target_name: &str,
        parameters: Parameters,
        deadline: Instant,
    ) -> Inputs {
        let mut inputs = Inputs::empty(expected_target_id, fallback_target_name, Utc::now());
        inputs.parameters = parameters.normalized();

        // 1. Account identity (short-circuit on 401 Authentication or target mismatch)
        match self.verify_account(token, deadline).await {
            Ok(identity) => {
                if !expected_target_id.trim().is_empty()
                    && identity.target_id != expected_target_id.trim()
                {
                    inputs.target_mismatch = Some(TargetMismatch {
                        stored_target_id: expected_target_id.trim().to_owned(),
                        observed_target_id: identity.target_id,
                    });
                    inputs.set_all_errors(SourceError::Authentication);
                    inputs.observed_at = Utc::now();
                    return inputs;
                }
                inputs.target_id = identity.target_id;
                inputs.target_name = identity.target_name;
                inputs.account_error = None;
            }
            Err(SourceError::Authentication) => {
                inputs.set_all_errors(SourceError::Authentication);
                inputs.observed_at = Utc::now();
                return inputs;
            }
            Err(err) => {
                inputs.account_error = Some(err);
                if inputs.target_id.trim().is_empty() {
                    inputs.target_id = TARGET_DEFAULT.to_owned();
                }
                if inputs.target_name.trim().is_empty() {
                    inputs.target_name = format!("DigitalOcean {}", inputs.target_id);
                }
            }
        }

        // 2. Spaces access keys (metadata only, never secret key)
        let (raw_spaces_keys, err) = self
            .paged_links::<SpacesKeysPage>(
                &format!("v2/spaces/keys?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.spaces_keys = raw_spaces_keys
            .into_iter()
            .map(|k| SpacesKey {
                access_key: k.access_key,
                name: k.name,
                created_at: k.created_at,
                grants: k
                    .grants
                    .into_iter()
                    .map(|g| SpacesKeyGrant {
                        bucket: g.bucket,
                        permission: g.permission,
                    })
                    .collect(),
            })
            .collect();
        inputs.spaces_keys_error = err;

        // 3. SSH public keys (10 GET/60s limit -> always per_page=200)
        let (raw_ssh, err) = self
            .paged_links::<SshKeysPage>(
                &format!("v2/account/keys?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.ssh_keys = raw_ssh
            .into_iter()
            .map(|k| SshKey {
                id: k.id,
                name: k.name,
                fingerprint: k.fingerprint,
                public_key: k.public_key,
            })
            .collect();
        inputs.ssh_keys_error = err;

        // 4. Cloud Firewalls
        let (raw_fws, err) = self
            .paged_links::<FirewallsPage>(
                &format!("v2/firewalls?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.firewalls = raw_fws
            .into_iter()
            .map(|fw| Firewall {
                id: fw.id,
                name: fw.name,
                status: fw.status,
                droplet_ids: fw.droplet_ids,
                tags: fw.tags,
                inbound_rules: fw
                    .inbound_rules
                    .into_iter()
                    .map(|r| FirewallInboundRule {
                        protocol: r.protocol,
                        ports: r.ports,
                        action: r.action,
                        source_addresses: r.sources.map(|s| s.addresses).unwrap_or_default(),
                    })
                    .collect(),
            })
            .collect();
        inputs.firewalls_error = err;

        // 5. Standard + GPU Droplets
        let (std_droplets, std_err) = self
            .paged_links::<DropletsPage>(
                &format!("v2/droplets?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        let (gpu_droplets, gpu_err) = if std_err.is_none() {
            self.paged_links::<DropletsPage>(
                &format!("v2/droplets?type=gpus&per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await
        } else {
            (Vec::new(), None)
        };
        let mut seen_droplets: BTreeSet<u64> = BTreeSet::new();
        for d in std_droplets.into_iter().chain(gpu_droplets) {
            if seen_droplets.insert(d.id) {
                let has_public_ipv4 = d.networks.as_ref().is_some_and(|n| {
                    n.v4.iter()
                        .any(|i| i.network_type.eq_ignore_ascii_case("public"))
                });
                let has_public_ipv6 = d.networks.as_ref().is_some_and(|n| {
                    n.v6.iter()
                        .any(|i| i.network_type.eq_ignore_ascii_case("public"))
                });
                inputs.droplets.push(Droplet {
                    id: d.id,
                    name: d.name,
                    status: d.status,
                    region: d.region.map(|r| r.slug).unwrap_or_default(),
                    created_at: d.created_at,
                    tags: d.tags,
                    features: d.features,
                    has_public_ipv4,
                    has_public_ipv6,
                    latest_backup_at: None,
                });
            }
        }
        inputs.droplets_error = std_err.or(gpu_err);
        inputs.firewall_attachments_enriched = inputs.droplets_error.is_none();

        // 6. Droplet backup policies & per-Droplet recent backups
        let (raw_policies, err) = self
            .paged_links::<DropletBackupPoliciesPage>(
                &format!("v2/droplets/backups/policies?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.droplet_backup_policies = raw_policies
            .into_iter()
            .map(|p| DropletBackupPolicy {
                droplet_id: p.droplet_id,
                backup_enabled: p.backup_enabled,
                plan: p.backup_policy.as_ref().and_then(|bp| bp.plan.clone()),
                retention_period_days: p
                    .backup_policy
                    .as_ref()
                    .and_then(|bp| bp.retention_period_days),
            })
            .collect();
        inputs.droplet_backup_policies_error = err;

        if inputs.droplets_error.is_none() {
            for droplet in &mut inputs.droplets {
                if !droplet.status.eq_ignore_ascii_case("active")
                    || droplet
                        .tags
                        .iter()
                        .any(|t| t.trim().eq_ignore_ascii_case(super::rules::DOKS_WORKER_TAG))
                {
                    continue;
                }
                let (backups, berr) = self
                    .paged_links::<DropletBackupsPage>(
                        &format!(
                            "v2/droplets/{}/backups?per_page={MAX_PER_PAGE}&page=1",
                            droplet.id
                        ),
                        token,
                        deadline,
                    )
                    .await;
                if let Some(berr) = berr
                    && inputs.droplet_backups_error.is_none()
                {
                    inputs.droplet_backups_error = Some(berr);
                }
                droplet.latest_backup_at = backups
                    .into_iter()
                    .filter(|b| {
                        b.backup_type
                            .as_deref()
                            .is_none_or(|t| t.trim().eq_ignore_ascii_case("backup"))
                    })
                    .filter_map(|b| b.created_at)
                    .max();
            }
        }

        // 7. VPCs & VPC members
        let (raw_vpcs, err) = self
            .paged_links::<VpcsPage>(
                &format!("v2/vpcs?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.vpcs_error = err;
        for raw in raw_vpcs {
            let per_page = MAX_PER_PAGE.to_string();
            let (raw_members, merr) = self
                .paged_links_segments::<VpcMembersPage>(
                    &["v2", "vpcs", &raw.id, "members"],
                    &[("per_page", &per_page), ("page", "1")],
                    token,
                    deadline,
                )
                .await;
            if let Some(merr) = merr
                && inputs.vpc_members_error.is_none()
            {
                inputs.vpc_members_error = Some(merr);
            }
            inputs.vpcs.push(Vpc {
                id: raw.id,
                name: raw.name,
                region: raw.region,
                ip_range: raw.ip_range,
                is_default: raw.is_default,
                urn: raw.urn,
                members: raw_members
                    .into_iter()
                    .map(|m| VpcMember {
                        urn: m.urn,
                        name: m.name,
                        tags: Vec::new(),
                    })
                    .collect(),
            });
        }

        // 8. Load Balancers
        let (raw_lbs, err) = self
            .paged_links::<LoadBalancersPage>(
                &format!("v2/load_balancers?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.load_balancers = raw_lbs
            .into_iter()
            .map(|lb| LoadBalancer {
                id: lb.id,
                name: lb.name,
                lb_type: lb.lb_type,
                network: lb.network,
                status: lb.status,
                redirect_http_to_https: lb.redirect_http_to_https,
                tls_cipher_policy: lb.tls_cipher_policy,
                tag: lb
                    .tag
                    .map(|t| t.trim().to_owned())
                    .filter(|t| !t.is_empty()),
                droplet_ids: lb.droplet_ids,
                forwarding_rules: lb
                    .forwarding_rules
                    .into_iter()
                    .map(|r| LbForwardingRule {
                        entry_protocol: r.entry_protocol,
                        entry_port: r.entry_port,
                        target_protocol: r.target_protocol,
                        target_port: r.target_port,
                        certificate_id: r.certificate_id,
                        tls_passthrough: r.tls_passthrough,
                    })
                    .collect(),
            })
            .collect();
        inputs.load_balancers_error = err;

        // 9. Managed Databases + options + per-cluster firewall, config, backups, logsink
        match self
            .get_path::<DatabasesEnvelope>("v2/databases", token, deadline)
            .await
        {
            Ok(env) => {
                for raw in env.databases {
                    let (firewall_rules, firewall_error) = match self
                        .get_segments::<DatabaseFirewallEnvelope>(
                            &["v2", "databases", &raw.id, "firewall"],
                            token,
                            deadline,
                        )
                        .await
                    {
                        Ok(fw) => (
                            Some(
                                fw.rules
                                    .into_iter()
                                    .map(|r| DatabaseFirewallRule {
                                        rule_type: r.rule_type,
                                        value: r.value,
                                    })
                                    .collect(),
                            ),
                            None,
                        ),
                        Err(e) => (None, Some(e)),
                    };

                    let (cfg, config_error) = match self
                        .get_segments::<DatabaseConfigEnvelope>(
                            &["v2", "databases", &raw.id, "config"],
                            token,
                            deadline,
                        )
                        .await
                    {
                        Ok(c) => (Some(c.config), None),
                        Err(e) => (None, Some(e)),
                    };

                    let engine_lower = raw.engine.trim().to_ascii_lowercase();
                    let (backups, backups_error) =
                        if matches!(engine_lower.as_str(), "valkey" | "redis" | "kafka") {
                            // Managed Database `/backups` is not supported for Caching (`redis`),
                            // Valkey (`valkey`), or Kafka (`kafka`) clusters.
                            // Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
                            (None, None)
                        } else {
                            match self
                                .get_segments::<DatabaseBackupsEnvelope>(
                                    &["v2", "databases", &raw.id, "backups"],
                                    token,
                                    deadline,
                                )
                                .await
                            {
                                Ok(b) => (
                                    Some(
                                        b.backups
                                            .into_iter()
                                            .map(|item| DatabaseBackup {
                                                created_at: item.created_at,
                                                size_gigabytes: item
                                                    .size_gigabytes
                                                    .map(|v| v.to_string()),
                                            })
                                            .collect(),
                                    ),
                                    None,
                                ),
                                Err(e) => (None, Some(e)),
                            }
                        };

                    let (logsinks, logsink_error) = match self
                        .get_segments::<DatabaseLogsinksEnvelope>(
                            &["v2", "databases", &raw.id, "logsink"],
                            token,
                            deadline,
                        )
                        .await
                    {
                        Ok(ls) => (
                            Some(
                                ls.sinks
                                    .into_iter()
                                    .map(|s| DatabaseLogsink {
                                        sink_id: s.sink_id,
                                        sink_name: s.sink_name,
                                        sink_type: s.sink_type,
                                        rsyslog_tls: s.config.as_ref().and_then(|c| c.tls),
                                        index_days_max: s
                                            .config
                                            .as_ref()
                                            .and_then(|c| c.index_days_max),
                                    })
                                    .collect(),
                            ),
                            None,
                        ),
                        Err(e) => (None, Some(e)),
                    };

                    inputs.databases.push(DatabaseCluster {
                        id: raw.id,
                        name: raw.name,
                        engine: raw.engine,
                        version: raw.version,
                        semantic_version: raw.semantic_version,
                        region: raw.region,
                        size: raw.size,
                        num_nodes: raw.num_nodes,
                        project_id: raw.project_id,
                        tags: raw.tags,
                        created_at: raw.created_at,
                        connection_ssl: raw.connection.and_then(|c| c.ssl),
                        private_connection_ssl: raw.private_connection.and_then(|c| c.ssl),
                        has_standby_connection: raw.standby_connection.is_some()
                            || raw.standby_private_connection.is_some(),
                        version_end_of_availability: raw.version_end_of_availability,
                        version_end_of_life: raw.version_end_of_life,
                        maintenance_window_day: raw
                            .maintenance_window
                            .as_ref()
                            .and_then(|m| m.day.clone()),
                        maintenance_window_hour: raw
                            .maintenance_window
                            .as_ref()
                            .and_then(|m| m.hour.clone()),
                        firewall_rules,
                        firewall_error,
                        redis_ssl: cfg.as_ref().and_then(|c| c.redis_ssl),
                        valkey_ssl: cfg.as_ref().and_then(|c| c.valkey_ssl),
                        redis_persistence: cfg.as_ref().and_then(|c| c.redis_persistence.clone()),
                        valkey_persistence: cfg.as_ref().and_then(|c| c.valkey_persistence.clone()),
                        pgaudit_enabled: cfg
                            .as_ref()
                            .and_then(|c| c.pgaudit.as_ref())
                            .and_then(|p| p.feature_enabled),
                        opensearch_security_audit: cfg
                            .as_ref()
                            .and_then(|c| c.enable_security_audit),
                        config_error,
                        backups,
                        backups_error,
                        logsinks,
                        logsink_error,
                    });
                }
            }
            Err(e) => inputs.databases_error = Some(e),
        }

        match self
            .get_path::<DatabaseOptionsEnvelope>("v2/databases/options", token, deadline)
            .await
        {
            Ok(env) => {
                for (engine, opt) in env.options {
                    if !opt.versions.is_empty() {
                        inputs
                            .database_supported_versions
                            .insert(engine.trim().to_ascii_lowercase(), opt.versions);
                    }
                }
                for (engine, opt) in env.version_availability {
                    for entry in opt {
                        inputs.database_options.push(DatabaseVersionOption {
                            engine: engine.clone(),
                            version: entry.version,
                            end_of_availability: entry.end_of_availability,
                            end_of_life: entry.end_of_life,
                        });
                    }
                }
            }
            Err(e) => inputs.database_options_error = Some(e),
        }

        // 10. DOKS clusters & supported options
        let (raw_doks, err) = self
            .paged_links::<DoksClustersPage>(
                &format!("v2/kubernetes/clusters?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.doks_error = err;
        for c in raw_doks {
            inputs.doks_clusters.push(DoksCluster {
                id: c.id,
                name: c.name,
                region: c.region,
                version: c.version,
                auto_upgrade: c.auto_upgrade,
                surge_upgrade: c.surge_upgrade,
                ha: c.ha,
                vpc_uuid: c.vpc_uuid,
                isolated_workers: c.isolated_workers,
                tags: c.tags,
                maintenance_policy_day: c.maintenance_policy.as_ref().and_then(|m| m.day.clone()),
                maintenance_policy_start_time: c
                    .maintenance_policy
                    .as_ref()
                    .and_then(|m| m.start_time.clone()),
                control_plane_firewall: c.control_plane_firewall.map(|cpf| {
                    DoksControlPlaneFirewall {
                        enabled: cpf.enabled,
                        allowed_addresses: cpf.allowed_addresses,
                    }
                }),
                sso: c.sso.map(|s| DoksSso {
                    enabled: s.enabled,
                    required: s.required,
                    issuer_url: s.issuer_url,
                    client_id: s.client_id,
                }),
                available_upgrade_versions: Vec::new(),
            });
        }
        match self
            .get_path::<DoksOptionsEnvelope>("v2/kubernetes/options", token, deadline)
            .await
        {
            Ok(env) => {
                inputs.doks_supported_versions =
                    env.options.versions.into_iter().map(|v| v.slug).collect();
            }
            Err(e) => inputs.doks_options_error = Some(e),
        }

        // Enrich VPC member tags by joining member URNs (`do:droplet:<id>`, `do:dbaas:<id>`,
        // `do:kubernetes:<id>`, `do:loadbalancer:<id>`, matched case-insensitively) against
        // collected Droplet, Managed Database, DOKS, and Load Balancer tag/target metadata,
        // because DO OpenAPI v2 `components.schemas.vpc_member` returns `{ name, urn, created_at }`
        // with no `tags` field and `components.schemas.load_balancer` carries `tag` / `droplet_ids`.
        // Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
        {
            let droplet_tags: BTreeMap<u64, &[String]> = inputs
                .droplets
                .iter()
                .map(|d| (d.id, d.tags.as_slice()))
                .collect();
            let db_tags: BTreeMap<String, &[String]> = inputs
                .databases
                .iter()
                .map(|db| (db.id.trim().to_ascii_lowercase(), db.tags.as_slice()))
                .collect();
            let doks_tags: BTreeMap<String, &[String]> = inputs
                .doks_clusters
                .iter()
                .map(|c| (c.id.trim().to_ascii_lowercase(), c.tags.as_slice()))
                .collect();
            let lb_tags: BTreeMap<String, Vec<String>> = inputs
                .load_balancers
                .iter()
                .map(|lb| {
                    let mut tags = BTreeSet::new();
                    if let Some(tag) = lb.tag.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
                        tags.insert(tag.to_owned());
                    }
                    for droplet_id in &lb.droplet_ids {
                        if let Some(d_tags) = droplet_tags.get(droplet_id) {
                            for tag in *d_tags {
                                let trimmed = tag.trim();
                                if !trimmed.is_empty() {
                                    tags.insert(trimmed.to_owned());
                                }
                            }
                        }
                    }
                    (
                        lb.id.trim().to_ascii_lowercase(),
                        tags.into_iter().collect(),
                    )
                })
                .collect();
            for vpc in &mut inputs.vpcs {
                for member in &mut vpc.members {
                    let urn = member.urn.trim();
                    let resolved: Option<Vec<String>> =
                        if let Some(id_str) = strip_urn_prefix(urn, "do:droplet:") {
                            id_str
                                .parse::<u64>()
                                .ok()
                                .and_then(|id| droplet_tags.get(&id).map(|tags| tags.to_vec()))
                        } else if let Some(id) = strip_urn_prefix(urn, "do:dbaas:") {
                            db_tags
                                .get(&id.to_ascii_lowercase())
                                .map(|tags| tags.to_vec())
                        } else if let Some(id) = strip_urn_prefix(urn, "do:kubernetes:") {
                            doks_tags
                                .get(&id.to_ascii_lowercase())
                                .map(|tags| tags.to_vec())
                        } else if let Some(id) = strip_urn_prefix(urn, "do:loadbalancer:") {
                            lb_tags.get(&id.to_ascii_lowercase()).cloned()
                        } else {
                            None
                        };
                    if let Some(tags) = resolved {
                        member.tags = tags;
                    }
                }
            }
        }

        // 11. TLS Certificates
        let (raw_certs, err) = self
            .paged_links::<CertificatesPage>(
                &format!("v2/certificates?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.certificates = raw_certs
            .into_iter()
            .map(|c| Certificate {
                id: c.id,
                name: c.name,
                cert_type: c.cert_type,
                state: c.state,
                dns_names: c.dns_names,
                not_after: c.not_after,
                sha1_fingerprint: c.sha1_fingerprint,
            })
            .collect();
        inputs.certificates_error = err;

        // 12. Spaces CDN endpoints (5 req/10s -> always per_page=200)
        let (raw_cdn, err) = self
            .paged_links::<CdnEndpointsPage>(
                &format!("v2/cdn/endpoints?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.cdn_endpoints = raw_cdn
            .into_iter()
            .map(|e| CdnEndpoint {
                id: e.id,
                origin: e.origin,
                endpoint: e.endpoint,
                custom_domain: e.custom_domain,
                certificate_id: e.certificate_id,
                ttl: e.ttl,
            })
            .collect();
        inputs.cdn_endpoints_error = err;

        // 13. App Platform (domains, threat control, env var metadata ONLY, log destinations ONLY)
        let (raw_apps, err) = self
            .paged_links::<AppsPage>(
                &format!("v2/apps?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.apps = raw_apps.into_iter().map(RawApp::into_domain).collect();
        inputs.apps_error = err;

        // 14. Block Storage Volumes & Volume Snapshots
        let (raw_vols, err) = self
            .paged_links::<VolumesPage>(
                &format!("v2/volumes?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.volumes = raw_vols
            .into_iter()
            .map(|v| Volume {
                id: v.id,
                name: v.name,
                region: v.region.map(|r| r.slug).unwrap_or_default(),
                size_gigabytes: v.size_gigabytes,
                droplet_ids: v.droplet_ids,
                tags: v.tags,
            })
            .collect();
        inputs.volumes_error = err;

        let (raw_snaps, err) = self
            .paged_links::<SnapshotsPage>(
                &format!("v2/snapshots?resource_type=volume&per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.volume_snapshots = raw_snaps
            .into_iter()
            .map(|s| VolumeSnapshot {
                id: s.id,
                name: s.name,
                resource_id: s.resource_id,
                created_at: s.created_at,
            })
            .collect();
        inputs.volume_snapshots_error = err;

        // 15. Monitoring alerts & Monitoring OpenSearch log sinks
        let (raw_alerts, err) = self
            .paged_links::<MonitoringAlertsPage>(
                &format!("v2/monitoring/alerts?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.monitoring_alerts = raw_alerts
            .into_iter()
            .map(|p| MonitoringAlertPolicy {
                uuid: p.uuid,
                description: p.description,
                alert_type: p.alert_type,
                enabled: p.enabled,
                entities: p.entities,
                tags: p.tags,
                has_notification_target: p
                    .alerts
                    .is_some_and(|a| !a.email.is_empty() || !a.slack.is_empty()),
            })
            .collect();
        inputs.monitoring_alerts_error = err;

        let sinks_res = self
            .get_path::<MonitoringSinksEnvelope>("v2/monitoring/sinks", token, deadline)
            .await;
        let dests_res = self
            .get_path::<MonitoringDestinationsEnvelope>(
                "v2/monitoring/sinks/destinations",
                token,
                deadline,
            )
            .await;
        // DO OpenAPI v2 (`components.schemas.sinks_response` & `destination_omit_credentials`):
        // each sink carries `destination: { id, name, type, config: { retention_days } }` and
        // `resources: [{ urn }]`; `credentials` is strictly excluded from deserialization.
        // Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
        match (sinks_res, dests_res) {
            (Ok(sinks_env), Ok(dests_env)) => {
                let dest_by_id: BTreeMap<String, RawMonitoringDest> = dests_env
                    .destinations
                    .into_iter()
                    .map(|d| (d.id.clone(), d))
                    .collect();
                for (idx, sink) in sinks_env.sinks.into_iter().enumerate() {
                    let embedded = sink.destination.as_ref();
                    let dest_id = embedded
                        .map(|d| d.id.as_str())
                        .filter(|id| !id.trim().is_empty())
                        .unwrap_or("");
                    let lookup = if dest_id.is_empty() {
                        None
                    } else {
                        dest_by_id.get(dest_id)
                    };
                    let id = if !dest_id.is_empty() {
                        dest_id.to_owned()
                    } else {
                        format!("sink-{idx}")
                    };
                    let name = embedded
                        .map(|d| d.name.as_str())
                        .filter(|n| !n.trim().is_empty())
                        .or_else(|| {
                            lookup
                                .map(|d| d.name.as_str())
                                .filter(|n| !n.trim().is_empty())
                        })
                        .unwrap_or(&id)
                        .to_owned();
                    let destination_type = embedded
                        .map(|d| d.dest_type.as_str())
                        .filter(|t| !t.trim().is_empty())
                        .or_else(|| {
                            lookup
                                .map(|d| d.dest_type.as_str())
                                .filter(|t| !t.trim().is_empty())
                        })
                        .unwrap_or("")
                        .to_owned();
                    let retention_days = embedded
                        .and_then(|d| d.config.as_ref())
                        .and_then(|c| c.retention_days)
                        .or_else(|| {
                            lookup
                                .and_then(|d| d.config.as_ref())
                                .and_then(|c| c.retention_days)
                        });
                    inputs.monitoring_sinks.push(MonitoringSink {
                        id,
                        name,
                        destination_type,
                        retention_days,
                        resource_urns: sink
                            .resources
                            .into_iter()
                            .map(|r| r.urn)
                            .filter(|u| !u.is_empty())
                            .collect(),
                    });
                }
            }
            (Err(e), _) | (_, Err(e)) => inputs.monitoring_sinks_error = Some(e),
        }

        // 16. Optional Insights alert rules & log-export destinations/policies
        // DO OpenAPI v2 (`components.schemas.alert_rule`): `{ id, status, spec: { name, query: { metric, resource_urns, tags }, notification_channels } }`.
        // Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
        let (raw_ins_alerts, err) = self
            .paged_links::<InsightsAlertRulesPage>(
                &format!("v2/insights/alert-rules?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.insights_alert_rules = raw_ins_alerts
            .into_iter()
            .map(|r| InsightsAlertRule {
                uuid: r.id,
                name: r.spec.name,
                status: r.status,
                alert_type: r.spec.query.metric,
                resource_urns: r.spec.query.resource_urns,
                tags: r.spec.query.tags,
                has_notification_channel: !r.spec.notification_channels.is_empty(),
            })
            .collect();
        inputs.insights_alert_rules_error = err;

        let (raw_ins_dests, derr) = self
            .paged_tokens::<InsightsLogDestinationsPage>(
                "v2/insights/log-export/destinations",
                token,
                deadline,
            )
            .await;
        let (raw_ins_pols, perr) = if derr.is_none() {
            self.paged_tokens::<InsightsLogPoliciesPage>(
                "v2/insights/log-export/policies",
                token,
                deadline,
            )
            .await
        } else {
            (Vec::new(), None)
        };
        inputs.insights_log_destinations = raw_ins_dests
            .into_iter()
            .map(|d| InsightsLogDestination {
                uuid: d.uuid,
                name: d.name,
                endpoint_host: sanitize_endpoint_host(&d.endpoint),
                enabled: d.enabled,
                status: d.status.map(|s| s.delivery_status).unwrap_or_default(),
            })
            .collect();
        inputs.insights_log_policies = raw_ins_pols
            .into_iter()
            .map(|p| InsightsLogPolicy {
                uuid: p.uuid,
                name: p.name,
                destination_uuid: p.destination_uuid,
                region: p.region,
                resource_urns: p.resource_urns,
                enabled: p.enabled,
            })
            .collect();
        inputs.insights_log_export_error = derr.or(perr);

        // 17. Optional MicroVMs & access token expiry metadata (never values)
        let (raw_vms, err) = self
            .paged_links::<MicroVmsPage>(
                &format!("v2/microvms?per_page={MAX_PER_PAGE}&page=1"),
                token,
                deadline,
            )
            .await;
        inputs.microvms_error = err;
        for vm in raw_vms {
            match self
                .get_segments::<MicroVmTokensEnvelope>(
                    &["v2", "microvms", &vm.id, "access_tokens"],
                    token,
                    deadline,
                )
                .await
            {
                Ok(env) => {
                    inputs.microvms.push(MicroVm {
                        id: vm.id.clone(),
                        name: vm.name,
                        tokens: env
                            .access_tokens
                            .into_iter()
                            .map(|t| MicroVmToken {
                                id: t.id,
                                micro_vm_id: if t.micro_vm_id.is_empty() {
                                    vm.id.clone()
                                } else {
                                    t.micro_vm_id
                                },
                                name: t.name,
                                created_at: t.created_at,
                                expires_at: t.expires_at,
                            })
                            .collect(),
                    });
                }
                Err(e) => {
                    if inputs.microvm_tokens_error.is_none() {
                        inputs.microvm_tokens_error = Some(e);
                    }
                    inputs.microvms.push(MicroVm {
                        id: vm.id,
                        name: vm.name,
                        tokens: Vec::new(),
                    });
                }
            }
        }

        // 18. Secrets Manager metadata ONLY via GET /v2/security/secrets (`security:read`)
        // NEVER calls GET /v2/security/secrets/{secret} and NEVER requires `secret:read`!
        let (raw_secrets, unavailable_regions, err) =
            self.collect_secrets_metadata(token, deadline).await;
        inputs.secrets_metadata = raw_secrets;
        inputs.secrets_unavailable_regions = unavailable_regions;
        inputs.secrets_error = err;

        // 19. CSPM latest scan, prior completed scan (if in progress), CRITICAL/HIGH findings,
        // affected resources, and settings (`security:read`)
        match self
            .get_path::<CspmScanEnvelope>("v2/security/scans/latest", token, deadline)
            .await
        {
            Ok(env) => {
                let scan = env.scan;
                let scan_id = scan.id.trim().to_owned();
                let status = scan.status.clone();
                inputs.cspm_latest_scan = Some(CspmScan {
                    id: scan_id.clone(),
                    status: scan.status,
                    created_at: scan.created_at,
                });
                if status.eq_ignore_ascii_case("IN_PROGRESS") {
                    let (scans, serr) = self
                        .paged_links::<CspmScansPage>(
                            &format!("v2/security/scans?per_page={MAX_PER_PAGE}&page=1"),
                            token,
                            deadline,
                        )
                        .await;
                    inputs.cspm_scans_error = serr;
                    inputs.cspm_prior_completed_scan = scans
                        .into_iter()
                        .filter(|s| s.status.eq_ignore_ascii_case("COMPLETED"))
                        .max_by_key(|s| s.created_at)
                        .map(|s| CspmScan {
                            id: s.id.trim().to_owned(),
                            status: s.status,
                            created_at: s.created_at,
                        });
                } else if status.eq_ignore_ascii_case("COMPLETED") {
                    let finding_key = |f: &RawCspmFinding| {
                        format!(
                            "{}\0{}\0{}\0{}\0{:?}",
                            f.rule_uuid, f.name, f.severity, f.affected_resources_count, f.found_at
                        )
                    };
                    let (crit, cerr) = self
                        .cspm_findings(Some("CRITICAL"), finding_key, token, deadline)
                        .await;
                    let (high, herr) = self
                        .cspm_findings(Some("HIGH"), finding_key, token, deadline)
                        .await;
                    let mut findings = crit;
                    findings.extend(high);
                    let mut findings_error = SourceError::real_failure_first(cerr, herr);
                    // The filtered answer may leave the list out when nothing matches, so the scan's
                    // whole list decides: stated, it shows every critical or high finding there is.
                    if findings_error == Some(SourceError::NotStated) {
                        let (all, error) =
                            self.cspm_findings(None, finding_key, token, deadline).await;
                        findings_error = error;
                        for finding in all {
                            match finding.severity.trim().to_ascii_uppercase().as_str() {
                                "CRITICAL" | "HIGH" => findings.push(finding),
                                "" => {
                                    findings_error = SourceError::real_failure_first(
                                        findings_error,
                                        Some(SourceError::NotStated),
                                    );
                                }
                                _ => {}
                            }
                        }
                    }
                    inputs.cspm_findings_error = findings_error;
                    let mut seen_findings: BTreeSet<String> = BTreeSet::new();
                    for finding in findings {
                        let key = finding.rule_uuid.trim().to_owned();
                        if !key.is_empty() && !seen_findings.insert(key.clone()) {
                            continue;
                        }
                        let (resources, rerr) = if !scan_id.is_empty() && !key.is_empty() {
                            self.paged_links_or_increment_segments::<CspmAffectedResourcesPage>(
                                &[
                                    "v2",
                                    "security",
                                    "scans",
                                    &scan_id,
                                    "findings",
                                    &key,
                                    "affected_resources",
                                ],
                                &[],
                                |r: &RawCspmAffectedResource| r.urn.clone(),
                                token,
                                deadline,
                            )
                            .await
                        } else {
                            (Vec::new(), None)
                        };
                        inputs.cspm_findings_error =
                            SourceError::real_failure_first(inputs.cspm_findings_error, rerr);
                        inputs.cspm_critical_high_findings.push(CspmFinding {
                            uuid: key.clone(),
                            rule_uuid: key,
                            name: finding.name,
                            severity: finding.severity,
                            affected_resources_count: finding.affected_resources_count,
                            found_at: finding.found_at,
                            suppressed: false,
                            affected_resource_urns: resources
                                .into_iter()
                                .map(|r| r.urn)
                                .filter(|u| !u.is_empty())
                                .collect(),
                        });
                    }
                }
            }
            Err(e) => inputs.cspm_scan_error = Some(e),
        }

        // DO OpenAPI v2 (`/v2/security/settings`): `{ settings: { suppressions: { resources, meta: { total } } }, tier_coverage: { <tier>: { resources, tags } } }`.
        // Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
        match self
            .get_path::<CspmSettingsEnvelope>("v2/security/settings", token, deadline)
            .await
        {
            Ok(env) => {
                let mut basic_workloads = 0_u64;
                let mut basic_tags = 0_u64;
                for (tier, entry) in env.tier_coverage {
                    if tier.trim().eq_ignore_ascii_case("basic") {
                        basic_workloads = basic_workloads.saturating_add(
                            u64::try_from(entry.resources.len()).unwrap_or(u64::MAX),
                        );
                        basic_tags = basic_tags
                            .saturating_add(u64::try_from(entry.tags.len()).unwrap_or(u64::MAX));
                    }
                }
                let suppressions_count = env
                    .settings
                    .as_ref()
                    .and_then(|s| s.suppressions.as_ref())
                    .map_or(0, |sup| {
                        sup.meta.as_ref().and_then(|m| m.total).map_or_else(
                            || u64::try_from(sup.resources.len()).unwrap_or(u64::MAX),
                            |total| u64::try_from(total).unwrap_or(u64::MAX),
                        )
                    });
                inputs.cspm_settings = Some(CspmSettings {
                    has_basic_tier_coverage: basic_workloads > 0 || basic_tags > 0,
                    basic_covered_workloads: basic_workloads,
                    basic_covered_tags: basic_tags,
                    suppressions_count,
                });
            }
            Err(e) => inputs.cspm_settings_error = Some(e),
        }

        inputs.observed_at = Utc::now();
        inputs
    }

    async fn collect_secrets_metadata(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> (Vec<SecretMetadata>, Vec<String>, Option<SourceError>) {
        let first_path = format!("v2/security/secrets?per_page={MAX_PER_PAGE}&page=1");
        let Ok(mut next_url) = self.origin.join(&first_path) else {
            return (Vec::new(), Vec::new(), Some(SourceError::Unavailable));
        };
        let mut items = Vec::new();
        let mut unavailable: BTreeSet<String> = BTreeSet::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut pages_read = 0_usize;
        let mut expected_total: Option<usize> = None;

        loop {
            if pages_read >= MAX_PAGES || !visited.insert(next_url.as_str().to_owned()) {
                return (
                    items,
                    unavailable.into_iter().collect(),
                    Some(SourceError::PaginationGap),
                );
            }
            match self
                .get_json::<SecretsMetadataPage>(next_url.clone(), token, deadline)
                .await
            {
                Ok(page) => {
                    pages_read = pages_read.saturating_add(1);
                    for r in page.unavailable_regions {
                        if !r.trim().is_empty() {
                            unavailable.insert(r.trim().to_owned());
                        }
                    }
                    for s in page.secrets {
                        items.push(SecretMetadata {
                            name: if s.name.is_empty() { s.secret } else { s.name },
                            region: s.region,
                            version: s.version,
                            created_at: s.created_at,
                            updated_at: s.updated_at,
                            delete_requested_at: s.delete_requested_at,
                        });
                    }
                    // The largest total stands: a record deleted between pages lowers the next one and
                    // moves a record not read yet onto a page already read.
                    expected_total = expected_total.max(page.meta.and_then(|m| m.total));
                    let next = page
                        .links
                        .and_then(|l| l.pages)
                        .and_then(|p| p.next)
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty());
                    match next {
                        None => {
                            let err = expected_total
                                .is_some_and(|total| items.len() < total)
                                .then_some(SourceError::PaginationGap);
                            return (items, unavailable.into_iter().collect(), err);
                        }
                        Some(raw_next) => match self.resolve_next(&raw_next) {
                            Some(url) => next_url = url,
                            None => {
                                return (
                                    items,
                                    unavailable.into_iter().collect(),
                                    Some(SourceError::PaginationGap),
                                );
                            }
                        },
                    }
                }
                Err(err) => {
                    let classified = if pages_read > 0
                        && !matches!(
                            err,
                            SourceError::Authentication
                                | SourceError::PermissionDenied
                                | SourceError::RateLimited
                                | SourceError::ResponseTooLarge
                        ) {
                        SourceError::PaginationGap
                    } else {
                        err
                    };
                    return (items, unavailable.into_iter().collect(), Some(classified));
                }
            }
        }
    }
}

// ============================================================================
// Pagination traits & raw DigitalOcean REST API v2 response envelopes
// (ZERO secret-bearing fields on any deserialization struct!)
// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
// ============================================================================

/// Strips an ASCII prefix from a DigitalOcean URN case-insensitively and trims the remainder.
fn strip_urn_prefix<'a>(urn: &'a str, prefix: &str) -> Option<&'a str> {
    let head = urn.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        urn.get(prefix.len()..).map(str::trim)
    } else {
        None
    }
}

/// Deserializes an explicitly `null` JSON value (for example nullable arrays returned by
/// DigitalOcean's Go API services) as `T::default()`.
/// When paired WITHOUT `#[serde(default)]`, a missing required field still fails deserialization.
fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Deserializes a JSON object map whose outer value OR per-key values may be `null`
/// into `BTreeMap<String, V>` by substituting `V::default()` for null values.
/// When paired WITHOUT `#[serde(default)]`, a missing required field still fails closed.
fn deserialize_null_map_default<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    V: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let Some(raw) = Option::<BTreeMap<String, Option<V>>>::deserialize(deserializer)? else {
        return Ok(BTreeMap::new());
    };
    Ok(raw
        .into_iter()
        .map(|(k, v)| (k, v.unwrap_or_default()))
        .collect())
}

/// Deserializes a present JSON field (including explicit `null` -> `T::default()`) as `Some(T)`;
/// paired with `#[serde(default)]` so an absent key stays `None`, letting `TryFrom` reject `{}`.
fn deserialize_present_null_default<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Some(
        Option::<T>::deserialize(deserializer)?.unwrap_or_default(),
    ))
}

/// Deserializes a present JSON object map (including explicit `null` or `null` map values) as
/// `Some(BTreeMap<String, V>)`; paired with `#[serde(default)]` so an absent key stays `None`.
fn deserialize_present_null_map_default<'de, D, V>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, V>>, D::Error>
where
    V: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Some(deserialize_null_map_default(deserializer)?))
}

/// Deserializes `secret_list_item.version` which DO OpenAPI v2 types as `integer(int32)` while
/// remaining compatible with string versions.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
fn deserialize_version_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum IntOrStr {
        Int(i64),
        Uint(u64),
        Str(String),
    }
    Ok(match Option::<IntOrStr>::deserialize(deserializer)? {
        Some(IntOrStr::Int(v)) => v.to_string(),
        Some(IntOrStr::Uint(v)) => v.to_string(),
        Some(IntOrStr::Str(s)) => s,
        None => String::new(),
    })
}

trait LinkPage: DeserializeOwned {
    type Item;
    /// Whether the response held the list at all. An absent list is not an empty one.
    fn states_items(&self) -> bool {
        true
    }
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>);
}

trait TokenPage: DeserializeOwned {
    type Item;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>, bool);
}

#[derive(Deserialize, Default)]
struct Links {
    #[serde(default)]
    pages: Option<PagesLinks>,
}

#[derive(Deserialize, Default)]
struct PagesLinks {
    #[serde(default)]
    next: Option<String>,
}

#[derive(Deserialize, Default)]
struct Meta {
    #[serde(default)]
    total: Option<usize>,
}

#[derive(Deserialize, Default)]
struct InsightsPagination {
    #[serde(default)]
    next_page_token: Option<String>,
    #[serde(default)]
    page: Option<usize>,
    #[serde(default)]
    pages: Option<usize>,
}

impl InsightsPagination {
    fn split_next(self) -> (Option<String>, Option<usize>, bool) {
        let has_more = match (self.page, self.pages) {
            (Some(p), Some(total_pages)) => p < total_pages,
            _ => false,
        };
        (self.next_page_token, self.page, has_more)
    }
}

#[derive(Deserialize)]
struct AccountEnvelope {
    account: RawAccount,
}

#[derive(Deserialize)]
struct RawAccount {
    #[serde(default)]
    uuid: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    team: Option<RawAccountTeam>,
}

#[derive(Deserialize)]
struct RawAccountTeam {
    #[serde(default)]
    uuid: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct RawSpacesGrant {
    #[serde(default)]
    bucket: String,
    #[serde(default)]
    permission: String,
}

#[derive(Deserialize)]
struct RawSpacesKey {
    #[serde(default)]
    access_key: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    grants: Vec<RawSpacesGrant>,
}

#[derive(Deserialize)]
struct SpacesKeysPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    keys: Vec<RawSpacesKey>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for SpacesKeysPage {
    type Item = RawSpacesKey;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.keys,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawSshKey {
    id: u64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    fingerprint: String,
    #[serde(default)]
    public_key: String,
}

#[derive(Deserialize)]
struct SshKeysPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    ssh_keys: Vec<RawSshKey>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for SshKeysPage {
    type Item = RawSshKey;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.ssh_keys,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawFirewallSources {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    addresses: Vec<String>,
}

#[derive(Deserialize)]
struct RawFirewallInbound {
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    ports: String,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    sources: Option<RawFirewallSources>,
}

#[derive(Deserialize)]
struct RawFirewall {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    droplet_ids: Vec<u64>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    inbound_rules: Vec<RawFirewallInbound>,
}

#[derive(Deserialize)]
struct FirewallsPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    firewalls: Vec<RawFirewall>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for FirewallsPage {
    type Item = RawFirewall;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.firewalls,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawRegionSlug {
    #[serde(default)]
    slug: String,
}

#[derive(Deserialize)]
struct RawNetworkInterface {
    #[serde(default, rename = "type")]
    network_type: String,
}

#[derive(Deserialize)]
struct RawDropletNetworks {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    v4: Vec<RawNetworkInterface>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    v6: Vec<RawNetworkInterface>,
}

#[derive(Deserialize)]
struct RawDroplet {
    id: u64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    region: Option<RawRegionSlug>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    features: Vec<String>,
    #[serde(default)]
    networks: Option<RawDropletNetworks>,
}

#[derive(Deserialize)]
struct DropletsPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    droplets: Vec<RawDroplet>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for DropletsPage {
    type Item = RawDroplet;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.droplets,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawBackupPolicySpec {
    #[serde(default)]
    plan: Option<String>,
    #[serde(default)]
    retention_period_days: Option<u32>,
}

#[derive(Deserialize)]
struct RawDropletBackupPolicy {
    droplet_id: u64,
    #[serde(default)]
    backup_enabled: bool,
    #[serde(default)]
    backup_policy: Option<RawBackupPolicySpec>,
}

fn deserialize_policies<'de, D>(deserializer: D) -> Result<Vec<RawDropletBackupPolicy>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum MapOrVec {
        Map(BTreeMap<String, RawDropletBackupPolicy>),
        Vec(Vec<RawDropletBackupPolicy>),
    }
    Ok(match Option::<MapOrVec>::deserialize(deserializer)? {
        Some(MapOrVec::Map(map)) => map.into_values().collect(),
        Some(MapOrVec::Vec(list)) => list,
        None => Vec::new(),
    })
}

#[derive(Deserialize)]
struct DropletBackupPoliciesPage {
    #[serde(default, deserialize_with = "deserialize_policies")]
    policies: Vec<RawDropletBackupPolicy>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for DropletBackupPoliciesPage {
    type Item = RawDropletBackupPolicy;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.policies,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawDropletBackup {
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default, rename = "type")]
    backup_type: Option<String>,
}

#[derive(Deserialize)]
struct DropletBackupsPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    backups: Vec<RawDropletBackup>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for DropletBackupsPage {
    type Item = RawDropletBackup;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.backups,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawVpc {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    ip_range: String,
    #[serde(default, rename = "default")]
    is_default: bool,
    #[serde(default)]
    urn: String,
}

#[derive(Deserialize)]
struct VpcsPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    vpcs: Vec<RawVpc>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for VpcsPage {
    type Item = RawVpc;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.vpcs,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

/// Per DO OpenAPI v2 (`components.schemas.vpc_member`), `/v2/vpcs/{vpc_id}/members` returns only
/// `{ name, urn, created_at }` and does NOT include a `tags` field.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct RawVpcMember {
    #[serde(default)]
    urn: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct VpcMembersPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    members: Vec<RawVpcMember>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for VpcMembersPage {
    type Item = RawVpcMember;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.members,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawLbRule {
    #[serde(default)]
    entry_protocol: String,
    #[serde(default)]
    entry_port: u16,
    #[serde(default)]
    target_protocol: String,
    #[serde(default)]
    target_port: u16,
    #[serde(default)]
    certificate_id: Option<String>,
    #[serde(default)]
    tls_passthrough: bool,
}

#[derive(Deserialize)]
struct RawLoadBalancer {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default, rename = "type")]
    lb_type: String,
    #[serde(default)]
    network: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    redirect_http_to_https: bool,
    #[serde(default)]
    tls_cipher_policy: Option<String>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    droplet_ids: Vec<u64>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    forwarding_rules: Vec<RawLbRule>,
}

#[derive(Deserialize)]
struct LoadBalancersPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    load_balancers: Vec<RawLoadBalancer>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for LoadBalancersPage {
    type Item = RawLoadBalancer;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.load_balancers,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

/// Safe TLS-only subset of `database_connection`: NEVER deserializes `password` or `uri`.
#[derive(Deserialize)]
struct RawDbConnectionSsl {
    #[serde(default)]
    ssl: Option<bool>,
}

#[derive(Deserialize)]
struct RawDbMaintWindow {
    #[serde(default)]
    day: Option<String>,
    #[serde(default)]
    hour: Option<String>,
}

#[derive(Deserialize)]
struct RawDatabaseCluster {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    engine: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    semantic_version: Option<String>,
    #[serde(default)]
    region: String,
    #[serde(default)]
    size: String,
    #[serde(default)]
    num_nodes: u32,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    connection: Option<RawDbConnectionSsl>,
    #[serde(default)]
    private_connection: Option<RawDbConnectionSsl>,
    #[serde(default)]
    standby_connection: Option<RawDbConnectionSsl>,
    #[serde(default)]
    standby_private_connection: Option<RawDbConnectionSsl>,
    #[serde(default)]
    version_end_of_availability: Option<DateTime<Utc>>,
    #[serde(default)]
    version_end_of_life: Option<DateTime<Utc>>,
    #[serde(default)]
    maintenance_window: Option<RawDbMaintWindow>,
}

/// `databases` is optional (`required: []`) per DO OpenAPI v2 `/v2/databases`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct DatabasesEnvelope {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    databases: Vec<RawDatabaseCluster>,
}

#[derive(Deserialize)]
struct RawDbFirewallRule {
    #[serde(default, rename = "type")]
    rule_type: String,
    #[serde(default)]
    value: String,
}

/// `rules` is optional (`required: []`) per DO OpenAPI v2 `/v2/databases/{database_cluster_uuid}/firewall`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct DatabaseFirewallEnvelope {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    rules: Vec<RawDbFirewallRule>,
}

#[derive(Deserialize, Default)]
struct RawPgAuditConfig {
    #[serde(default)]
    feature_enabled: Option<bool>,
}

#[derive(Deserialize, Default)]
struct RawDbConfig {
    #[serde(default)]
    redis_ssl: Option<bool>,
    #[serde(default)]
    valkey_ssl: Option<bool>,
    #[serde(default)]
    redis_persistence: Option<String>,
    #[serde(default)]
    valkey_persistence: Option<String>,
    #[serde(default)]
    pgaudit: Option<RawPgAuditConfig>,
    #[serde(default)]
    enable_security_audit: Option<bool>,
}

/// `config` is required per DO OpenAPI v2 `/v2/databases/{uuid}/config`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct DatabaseConfigEnvelope {
    config: RawDbConfig,
}

#[derive(Deserialize)]
struct RawDbBackup {
    created_at: DateTime<Utc>,
    #[serde(default)]
    size_gigabytes: Option<serde_json::Value>,
}

/// `backups` is required per DO OpenAPI v2 `/v2/databases/{uuid}/backups`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct DatabaseBackupsEnvelope {
    #[serde(deserialize_with = "deserialize_null_default")]
    backups: Vec<RawDbBackup>,
}

/// Safe metadata-only logsink config: NEVER deserializes `datadog_api_key` or `url`.
#[derive(Deserialize)]
struct RawDbLogsinkConfig {
    #[serde(default)]
    tls: Option<bool>,
    #[serde(default)]
    index_days_max: Option<u32>,
}

#[derive(Deserialize)]
struct RawDbLogsink {
    #[serde(default)]
    sink_id: String,
    #[serde(default)]
    sink_name: String,
    #[serde(default)]
    sink_type: String,
    #[serde(default)]
    config: Option<RawDbLogsinkConfig>,
}

/// `sinks` is optional (`required: []`) per DO OpenAPI v2 `/v2/databases/{database_cluster_uuid}/logsink`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct DatabaseLogsinksEnvelope {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    sinks: Vec<RawDbLogsink>,
}

#[derive(Deserialize)]
struct RawDbVersionOption {
    #[serde(default)]
    version: String,
    #[serde(default)]
    end_of_availability: Option<DateTime<Utc>>,
    #[serde(default)]
    end_of_life: Option<DateTime<Utc>>,
}

#[derive(Deserialize, Default)]
struct RawDbEngineOptions {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    versions: Vec<String>,
}

/// Per DO OpenAPI v2 `/v2/databases/options`: carries `options.<engine>.versions` and
/// `version_availability.<engine>[]`. `options` is required so `{}` fails closed; nullable
/// per-engine values in both maps decode safely.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct DatabaseOptionsEnvelope {
    #[serde(deserialize_with = "deserialize_null_map_default")]
    options: BTreeMap<String, RawDbEngineOptions>,
    #[serde(default, deserialize_with = "deserialize_null_map_default")]
    version_availability: BTreeMap<String, Vec<RawDbVersionOption>>,
}

#[derive(Deserialize)]
struct RawDoksMaintPolicy {
    #[serde(default)]
    day: Option<String>,
    #[serde(default)]
    start_time: Option<String>,
}

#[derive(Deserialize)]
struct RawDoksCpf {
    #[serde(default)]
    enabled: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    allowed_addresses: Vec<String>,
}

#[derive(Deserialize)]
struct RawDoksSso {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    issuer_url: String,
    #[serde(default)]
    client_id: String,
}

#[derive(Deserialize)]
struct RawDoksCluster {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    region: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    auto_upgrade: bool,
    #[serde(default)]
    surge_upgrade: bool,
    #[serde(default)]
    ha: bool,
    #[serde(default)]
    vpc_uuid: Option<String>,
    #[serde(default)]
    isolated_workers: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
    #[serde(default)]
    maintenance_policy: Option<RawDoksMaintPolicy>,
    #[serde(default)]
    control_plane_firewall: Option<RawDoksCpf>,
    #[serde(default)]
    sso: Option<RawDoksSso>,
}

#[derive(Deserialize)]
struct DoksClustersPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    kubernetes_clusters: Vec<RawDoksCluster>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for DoksClustersPage {
    type Item = RawDoksCluster;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.kubernetes_clusters,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawDoksVersion {
    #[serde(default)]
    slug: String,
}

#[derive(Deserialize, Default)]
struct RawDoksOptionsBody {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    versions: Vec<RawDoksVersion>,
}

/// `options` is optional (`required: []`) per DO OpenAPI v2 `/v2/kubernetes/options`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct DoksOptionsEnvelope {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    options: RawDoksOptionsBody,
}

#[derive(Deserialize)]
struct RawCertificate {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default, rename = "type")]
    cert_type: String,
    #[serde(default)]
    state: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    dns_names: Vec<String>,
    #[serde(default)]
    not_after: Option<DateTime<Utc>>,
    #[serde(default)]
    sha1_fingerprint: String,
}

#[derive(Deserialize)]
struct CertificatesPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    certificates: Vec<RawCertificate>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for CertificatesPage {
    type Item = RawCertificate;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.certificates,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawCdnEndpoint {
    id: String,
    #[serde(default)]
    origin: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    custom_domain: Option<String>,
    #[serde(default)]
    certificate_id: Option<String>,
    #[serde(default)]
    ttl: Option<u32>,
}

#[derive(Deserialize)]
struct CdnEndpointsPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    endpoints: Vec<RawCdnEndpoint>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for CdnEndpointsPage {
    type Item = RawCdnEndpoint;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.endpoints,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

/// Metadata-only App Platform env var: `value` is intentionally ABSENT and discarded by serde.
#[derive(Deserialize)]
struct RawAppEnvVar {
    #[serde(default)]
    key: String,
    #[serde(default)]
    scope: String,
    #[serde(default, rename = "type")]
    env_type: String,
}

/// Metadata-only App Platform log destination: sub-objects are discarded via `IgnoredAny` so
/// credentials/tokens are never materialized in memory.
#[derive(Deserialize)]
struct RawAppLogDest {
    #[serde(default)]
    name: String,
    #[serde(default)]
    papertrail: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    datadog: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    logtail: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    open_search: Option<serde::de::IgnoredAny>,
}

impl RawAppLogDest {
    fn provider_name(&self) -> &'static str {
        if self.papertrail.is_some() {
            "papertrail"
        } else if self.datadog.is_some() {
            "datadog"
        } else if self.logtail.is_some() {
            "logtail"
        } else if self.open_search.is_some() {
            "open_search"
        } else {
            "external"
        }
    }
}

#[derive(Deserialize)]
struct RawAppComponent {
    #[serde(default)]
    name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    envs: Vec<RawAppEnvVar>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    log_destinations: Vec<RawAppLogDest>,
}

#[derive(Deserialize, Default)]
struct RawAppDomainSpec {
    #[serde(default)]
    domain: String,
    #[serde(default, rename = "type")]
    domain_type: String,
    #[serde(default)]
    minimum_tls_version: Option<String>,
}

#[derive(Deserialize)]
struct RawAppDomain {
    #[serde(default)]
    spec: RawAppDomainSpec,
    #[serde(default)]
    phase: String,
    #[serde(default)]
    certificate_expires_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize, Default)]
struct RawAppSpec {
    #[serde(default)]
    name: String,
    #[serde(default)]
    enhanced_threat_control_enabled: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    envs: Vec<RawAppEnvVar>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    services: Vec<RawAppComponent>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    workers: Vec<RawAppComponent>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    jobs: Vec<RawAppComponent>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    functions: Vec<RawAppComponent>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    static_sites: Vec<RawAppComponent>,
}

#[derive(Deserialize)]
struct RawApp {
    id: String,
    #[serde(default)]
    tier_slug: Option<String>,
    #[serde(default)]
    spec: RawAppSpec,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    domains: Vec<RawAppDomain>,
}

impl RawApp {
    fn into_domain(self) -> AppPlatformApp {
        let mut env_vars = Vec::new();
        let mut log_destinations = Vec::new();

        for env in self.spec.envs {
            env_vars.push(AppEnvVarMeta {
                component_name: "app".to_owned(),
                key: env.key,
                scope: env.scope,
                env_type: env.env_type,
            });
        }
        let components = self
            .spec
            .services
            .into_iter()
            .chain(self.spec.workers)
            .chain(self.spec.jobs)
            .chain(self.spec.functions)
            .chain(self.spec.static_sites);
        for comp in components {
            for env in comp.envs {
                env_vars.push(AppEnvVarMeta {
                    component_name: comp.name.clone(),
                    key: env.key,
                    scope: env.scope,
                    env_type: env.env_type,
                });
            }
            for dest in comp.log_destinations {
                let provider = dest.provider_name().to_owned();
                log_destinations.push(AppLogDestination {
                    component_name: comp.name.clone(),
                    name: dest.name,
                    provider,
                });
            }
        }
        AppPlatformApp {
            id: self.id,
            name: self.spec.name,
            tier_slug: self.tier_slug,
            enhanced_threat_control_enabled: self.spec.enhanced_threat_control_enabled,
            domains: self
                .domains
                .into_iter()
                .map(|d| AppDomain {
                    domain: d.spec.domain,
                    domain_type: d.spec.domain_type,
                    minimum_tls_version: d.spec.minimum_tls_version,
                    phase: d.phase,
                    certificate_expires_at: d.certificate_expires_at,
                })
                .collect(),
            env_vars,
            log_destinations,
        }
    }
}

#[derive(Deserialize)]
struct AppsPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    apps: Vec<RawApp>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for AppsPage {
    type Item = RawApp;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.apps,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawVolume {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    region: Option<RawRegionSlug>,
    #[serde(default)]
    size_gigabytes: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    droplet_ids: Vec<u64>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
}

/// `volumes` and `meta` are required per DO OpenAPI v2 `/v2/volumes`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct VolumesPage {
    #[serde(deserialize_with = "deserialize_null_default")]
    volumes: Vec<RawVolume>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for VolumesPage {
    type Item = RawVolume;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.volumes,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawSnapshot {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    resource_id: String,
    created_at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct SnapshotsPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    snapshots: Vec<RawSnapshot>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for SnapshotsPage {
    type Item = RawSnapshot;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.snapshots,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawAlertTargets {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    email: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    slack: Vec<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct RawMonitoringAlertPolicy {
    uuid: String,
    #[serde(default)]
    description: String,
    #[serde(default, rename = "type")]
    alert_type: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    entities: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
    #[serde(default)]
    alerts: Option<RawAlertTargets>,
}

/// `policies` and `meta` are required per DO OpenAPI v2 `/v2/monitoring/alerts`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct MonitoringAlertsPage {
    #[serde(deserialize_with = "deserialize_null_default")]
    policies: Vec<RawMonitoringAlertPolicy>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for MonitoringAlertsPage {
    type Item = RawMonitoringAlertPolicy;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.policies,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawMonitoringSinkResource {
    #[serde(default)]
    urn: String,
}

/// Safe metadata-only subset of DO OpenAPI v2 `opensearch_config` / `destination_omit_credentials.config`.
/// Strictly excludes `credentials` so OpenSearch auth material is never deserialized.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct RawMonitoringDestConfig {
    #[serde(default)]
    retention_days: Option<u32>,
}

#[derive(Deserialize)]
struct RawMonitoringDest {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default, rename = "type")]
    dest_type: String,
    #[serde(default)]
    config: Option<RawMonitoringDestConfig>,
}

/// Per DO OpenAPI v2 `components.schemas.sinks_response`: `{ destination, resources }`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct RawMonitoringSink {
    #[serde(default)]
    destination: Option<RawMonitoringDest>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    resources: Vec<RawMonitoringSinkResource>,
}

/// `sinks` is optional (`required: []`) per DO OpenAPI v2 `/v2/monitoring/sinks`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct MonitoringSinksEnvelope {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    sinks: Vec<RawMonitoringSink>,
}

/// `destinations` is optional (`required: []`) per DO OpenAPI v2 `/v2/monitoring/sinks/destinations`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct MonitoringDestinationsEnvelope {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    destinations: Vec<RawMonitoringDest>,
}

/// Per DO OpenAPI v2 `components.schemas.metrics_query`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize, Default)]
struct RawInsightsAlertQuery {
    #[serde(default)]
    metric: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    resource_urns: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct RawInsightsAlertSpec {
    #[serde(default)]
    name: String,
    #[serde(default)]
    query: RawInsightsAlertQuery,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    notification_channels: Vec<serde::de::IgnoredAny>,
}

/// Per DO OpenAPI v2 `components.schemas.alert_rule`: required `id`, `spec`, `status`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct RawInsightsAlertRule {
    id: String,
    #[serde(default)]
    status: String,
    spec: RawInsightsAlertSpec,
}

/// `alert_rules` and `meta` are required per DO OpenAPI v2 `/v2/insights/alert-rules`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct InsightsAlertRulesPage {
    #[serde(deserialize_with = "deserialize_null_default")]
    alert_rules: Vec<RawInsightsAlertRule>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for InsightsAlertRulesPage {
    type Item = RawInsightsAlertRule;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.alert_rules,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

/// Per DO OpenAPI v2 `components.schemas.log_export_destination.properties.status`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct RawInsightsLogDestStatus {
    #[serde(default)]
    delivery_status: String,
}

/// Safe metadata-only Insights log destination: secret `headers` are never deserialized.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct RawInsightsLogDest {
    uuid: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    status: Option<RawInsightsLogDestStatus>,
}

/// `pagination` is required per DO OpenAPI v2 `/v2/insights/log-export/destinations`;
/// `destinations` is explicitly omitted when the page is empty.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct InsightsLogDestinationsPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    destinations: Vec<RawInsightsLogDest>,
    pagination: InsightsPagination,
}

impl TokenPage for InsightsLogDestinationsPage {
    type Item = RawInsightsLogDest;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>, bool) {
        let (tok, current_page, more) = self.pagination.split_next();
        (self.destinations, tok, current_page, more)
    }
}

#[derive(Deserialize)]
struct RawInsightsLogPolicy {
    uuid: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    destination_uuid: String,
    #[serde(default)]
    region: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    resource_urns: Vec<String>,
    #[serde(default)]
    enabled: bool,
}

/// `pagination` is required per DO OpenAPI v2 `/v2/insights/log-export/policies`;
/// `policies` is explicitly omitted when the page is empty.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct InsightsLogPoliciesPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    policies: Vec<RawInsightsLogPolicy>,
    pagination: InsightsPagination,
}

impl TokenPage for InsightsLogPoliciesPage {
    type Item = RawInsightsLogPolicy;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>, bool) {
        let (tok, current_page, more) = self.pagination.split_next();
        (self.policies, tok, current_page, more)
    }
}

#[derive(Deserialize)]
struct RawMicroVm {
    id: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct MicroVmsPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    microvms: Vec<RawMicroVm>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for MicroVmsPage {
    type Item = RawMicroVm;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.microvms,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawMicroVmToken {
    id: String,
    #[serde(default)]
    micro_vm_id: String,
    #[serde(default)]
    name: String,
    created_at: DateTime<Utc>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
}

/// `access_tokens` is optional (`required: []`) per DO OpenAPI v2 `/v2/microvms/{microvm_id}/access_tokens`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct MicroVmTokensEnvelope {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    access_tokens: Vec<RawMicroVmToken>,
}

/// Per DO OpenAPI v2 `components.schemas.secret_list_item`: `version` is `integer(int32)`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct RawSecretMetadata {
    #[serde(default)]
    secret: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    region: String,
    #[serde(default, deserialize_with = "deserialize_version_string")]
    version: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    delete_requested_at: Option<DateTime<Utc>>,
}

/// `secrets` is optional (`required: []`) per DO OpenAPI v2 `/v2/security/secrets`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct SecretsMetadataPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    secrets: Vec<RawSecretMetadata>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    unavailable_regions: Vec<String>,
    #[serde(default)]
    links: Option<Links>,
    #[serde(default)]
    meta: Option<Meta>,
}

#[derive(Deserialize)]
struct RawCspmScan {
    #[serde(default)]
    id: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    /// `None` only when the key is absent. A `null` list is an empty one.
    #[serde(default, deserialize_with = "deserialize_present_null_default")]
    findings: Option<Vec<RawCspmFinding>>,
}

#[derive(Deserialize)]
struct CspmScanEnvelope {
    scan: RawCspmScan,
}

#[derive(Deserialize)]
struct CspmScansPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    scans: Vec<RawCspmScan>,
    #[serde(default)]
    links: Option<Links>,
    meta: Meta,
}

impl LinkPage for CspmScansPage {
    type Item = RawCspmScan;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.scans,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.total,
        )
    }
}

#[derive(Deserialize)]
struct RawCspmFinding {
    #[serde(default)]
    rule_uuid: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    affected_resources_count: u64,
    #[serde(default)]
    found_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawCspmLatestFindingsPage {
    #[serde(default)]
    scan: Option<RawCspmScan>,
    #[serde(default, deserialize_with = "deserialize_present_null_default")]
    findings: Option<Vec<RawCspmFinding>>,
    #[serde(default)]
    links: Option<Links>,
    #[serde(default)]
    meta: Option<Meta>,
}

/// Requires at least one of `scan` (DO OpenAPI v2 `/v2/security/scans/latest` schema) or
/// top-level `findings` so HTTP `200 {}` fails closed with `InvalidResponse`. A scan without a
/// `findings` list, which the schema does not require, is `NotStated` unless `meta.total` is 0.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
#[serde(try_from = "RawCspmLatestFindingsPage")]
struct CspmLatestFindingsPage {
    scan: Option<RawCspmScan>,
    findings: Option<Vec<RawCspmFinding>>,
    links: Option<Links>,
    meta: Option<Meta>,
}

impl TryFrom<RawCspmLatestFindingsPage> for CspmLatestFindingsPage {
    type Error = &'static str;

    fn try_from(raw: RawCspmLatestFindingsPage) -> Result<Self, Self::Error> {
        if raw.scan.is_none() && raw.findings.is_none() {
            return Err("CSPM latest findings response missing required `scan` or `findings` key");
        }
        Ok(Self {
            scan: raw.scan,
            findings: raw.findings,
            links: raw.links,
            meta: raw.meta,
        })
    }
}

impl LinkPage for CspmLatestFindingsPage {
    type Item = RawCspmFinding;
    fn states_items(&self) -> bool {
        self.findings.is_some()
            || self
                .scan
                .as_ref()
                .is_some_and(|scan| scan.findings.is_some())
            // A stated total of zero says as much as an empty list.
            || self.meta.as_ref().is_some_and(|meta| meta.total == Some(0))
    }
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        let mut items = self.findings.unwrap_or_default();
        if let Some(scan) = self.scan {
            items.extend(scan.findings.unwrap_or_default());
        }
        (
            items,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.and_then(|m| m.total),
        )
    }
}

#[derive(Deserialize)]
struct RawCspmAffectedResource {
    #[serde(default)]
    urn: String,
}

/// `affected_resources` is optional (`required: []`) per DO OpenAPI v2
/// `/v2/security/scans/{scan_id}/findings/{finding_uuid}/affected_resources`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
struct CspmAffectedResourcesPage {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    affected_resources: Vec<RawCspmAffectedResource>,
    #[serde(default)]
    links: Option<Links>,
    #[serde(default)]
    meta: Option<Meta>,
}

impl LinkPage for CspmAffectedResourcesPage {
    type Item = RawCspmAffectedResource;
    fn split(self) -> (Vec<Self::Item>, Option<String>, Option<usize>) {
        (
            self.affected_resources,
            self.links.and_then(|l| l.pages).and_then(|p| p.next),
            self.meta.and_then(|m| m.total),
        )
    }
}

/// Per DO OpenAPI v2 `components.schemas.suppressed_resource_root` inside `settings.suppressions`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize, Default)]
struct RawCspmSuppressions {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    resources: Vec<serde::de::IgnoredAny>,
    #[serde(default)]
    meta: Option<Meta>,
}

#[derive(Deserialize, Default)]
struct RawCspmSettingsBody {
    #[serde(default)]
    suppressions: Option<RawCspmSuppressions>,
}

/// Per DO OpenAPI v2 `/v2/security/settings` `tier_coverage.<tier>`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize, Default)]
struct RawTierCoverageEntry {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    resources: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    tags: Vec<String>,
}

#[derive(Deserialize)]
struct RawCspmSettingsEnvelope {
    #[serde(default, deserialize_with = "deserialize_present_null_default")]
    settings: Option<RawCspmSettingsBody>,
    #[serde(default, deserialize_with = "deserialize_present_null_map_default")]
    tier_coverage: Option<BTreeMap<String, RawTierCoverageEntry>>,
}

/// Requires at least one of `settings` or `tier_coverage` per DO OpenAPI v2
/// `/v2/security/settings` so HTTP `200 {}` fails closed, while tolerating `null` values
/// inside `tier_coverage`.
/// Source: https://docs.digitalocean.com/reference/api/reference/openapi.json
#[derive(Deserialize)]
#[serde(try_from = "RawCspmSettingsEnvelope")]
struct CspmSettingsEnvelope {
    settings: Option<RawCspmSettingsBody>,
    tier_coverage: BTreeMap<String, RawTierCoverageEntry>,
}

impl TryFrom<RawCspmSettingsEnvelope> for CspmSettingsEnvelope {
    type Error = &'static str;

    fn try_from(raw: RawCspmSettingsEnvelope) -> Result<Self, Self::Error> {
        if raw.settings.is_none() && raw.tier_coverage.is_none() {
            return Err(
                "CSPM settings response missing required `settings` or `tier_coverage` key",
            );
        }
        Ok(Self {
            settings: raw.settings,
            tier_coverage: raw.tier_coverage.unwrap_or_default(),
        })
    }
}
