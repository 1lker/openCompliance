//! Read-only Drata Public API v2 snapshot fetch helper.
//!
//! Fetches a workspace snapshot strictly through documented `GET` endpoints on Drata Public API v2
//! and packages `drata-snapshot.json` + downloaded `S3_FILE` evidence artifacts + `BUILDER` policy
//! HTML into a deterministic `.tar.gz` bundle accepted directly by
//! [`super::drata_snapshot::parse_drata_snapshot`].
//!
//! Security and provenance guarantees:
//! - Read-only (`GET` only; never mutates Drata state).
//! - Explicit `Authorization: Bearer <token>` header marked sensitive (`set_sensitive(true)`),
//!   never logged, never serialized into snapshots, and never included in errors.
//! - Redirects disabled (`reqwest::redirect::Policy::none()`) so credentials are never forwarded.
//! - Signed artifact download URLs (`artifact.source`) are fetched WITHOUT the Drata Bearer token,
//!   validated against SSRF / scheme downgrade, bounded by [`evidence_store::MAX_OBJECT_BYTES`],
//!   and stripped completely before writing `drata-snapshot.json`.
//! - Accurate HTTP status classification: `401` (expired vs invalid credential) is never
//!   classified as `403` missing permission; `429` reports rate limiting; unknown error codes
//!   never grant permission or silently succeed.
//!
//! Published Drata Public API v2 references (read `2026-12-06`):
//! - Regional base URLs, Bearer/OAuth auth, cursor pagination (`size` min `1`, default `50`,
//!   max `500`), and `expand[]` caps:
//!   <https://developers.drata.com/openapi/reference/v2/overview/>
//!   <https://developers.drata.com/page-data/openapi/reference/v2/overview/page-data.json>
//! - API key permissions & `500` requests/minute per unique source IP rate limit:
//!   <https://help.drata.com/en/articles/6695964-drata-public-api>
//! - OAuth 2.0 `client_credentials` `read:*` scopes:
//!   <https://help.drata.com/en/articles/13521519-set-up-oauth-for-the-drata-api>

use std::{
    collections::{BTreeMap, HashSet},
    fmt, fs,
    future::Future,
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

use chrono::Utc;
use flate2::{Compression, write::GzEncoder};
use open_compliance_connectors::test_settings::BODY_LIMIT as MAX_ERROR_BODY_BYTES;
use open_compliance_core::oidc_provider::{CONNECT_TIMEOUT, REQUEST_TIMEOUT};
use reqwest::{Client, Response, StatusCode, header, redirect::Policy};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, de::DeserializeOwned};
use url::{Host, Url};

use crate::{evidence_documents::unsafe_file_name_char, evidence_store};

use super::drata_snapshot::{
    DRATA_SNAPSHOT_JSON_NAME, DRATA_SNAPSHOT_SCHEMA_VERSION, DrataAudit, DrataControl,
    DrataControlCompact, DrataEvidence, DrataEvidenceArtifact, DrataFramework,
    DrataFrameworkRequirement, DrataMonitoringTest, DrataPolicy, DrataPolicyVersion,
    DrataSnapshotDocument, DrataSubcollection, DrataUser, DrataWorkspace,
};

/// Documented Drata Public API v2 US base URL (`https://developers.drata.com/openapi/reference/v2/overview/`).
pub(crate) const DRATA_API_BASE_US: &str = "https://public-api.drata.com/public/v2";
/// Documented Drata Public API v2 EU base URL (`https://developers.drata.com/openapi/reference/v2/overview/`).
pub(crate) const DRATA_API_BASE_EU: &str = "https://public-api.eu.drata.com/public/v2";
/// Documented Drata Public API v2 APAC base URL (`https://developers.drata.com/openapi/reference/v2/overview/`).
pub(crate) const DRATA_API_BASE_APAC: &str = "https://public-api.apac.drata.com/public/v2";

/// Documented maximum `size` query parameter on Drata Public API v2 core list endpoints
/// (`min: 1`, `default: 50`, `max: 500`; `https://developers.drata.com/openapi/reference/v2/overview/`).
pub(crate) const DRATA_MAX_PAGE_SIZE: u16 = 500;

/// Environment variable read by the operator CLI helper (`fetch-drata-snapshot`).
pub(crate) const DRATA_API_TOKEN_ENV: &str = "DRATA_API_TOKEN";

/// Drata regional Public API v2 deployment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DrataRegion {
    Us,
    Eu,
    Apac,
}

impl DrataRegion {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "us" => Some(Self::Us),
            "eu" => Some(Self::Eu),
            "apac" => Some(Self::Apac),
            _ => None,
        }
    }

    pub fn base_url(self) -> &'static str {
        match self {
            Self::Us => DRATA_API_BASE_US,
            Self::Eu => DRATA_API_BASE_EU,
            Self::Apac => DRATA_API_BASE_APAC,
        }
    }
}

/// Bearer API key or OAuth 2.0 access token for Drata Public API v2.
/// Marked sensitive and never printed by `Debug` or included in errors or snapshots.
pub struct DrataToken(header::HeaderValue);

impl fmt::Debug for DrataToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DrataToken(..)")
    }
}

impl DrataToken {
    /// Builds a validated Bearer header from a raw API key or access token.
    /// Returns `None` when empty or containing characters illegal in an HTTP header.
    pub fn new(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut header_val = header::HeaderValue::from_str(&format!("Bearer {trimmed}")).ok()?;
        header_val.set_sensitive(true);
        Some(Self(header_val))
    }
}

/// Configuration for a read-only Drata API v2 snapshot fetch.
#[derive(Clone, Debug)]
pub struct DrataFetchConfig {
    base_url: Url,
    workspace_id: Option<u64>,
    page_size: u16,
    download_artifacts: bool,
}

impl DrataFetchConfig {
    /// Targets one of Drata's documented regional Public API v2 base URLs.
    pub fn for_region(region: DrataRegion) -> Self {
        let base_url = Url::parse(region.base_url()).expect("valid static Drata regional URL");
        Self {
            base_url,
            workspace_id: None,
            page_size: DRATA_MAX_PAGE_SIZE,
            download_artifacts: true,
        }
    }

    /// Targets an explicit base URL (HTTPS required for non-loopback hosts; loopback HTTP allowed
    /// strictly for local mock testing). Rejects embedded credentials, query strings, or fragments.
    pub fn with_base_url(raw_url: &str) -> Result<Self, DrataFetchError> {
        let trimmed = raw_url.trim().trim_end_matches('/');
        let parsed =
            Url::parse(trimmed).map_err(|_| DrataFetchError::InvalidConfig("invalid base URL"))?;
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(DrataFetchError::InvalidConfig(
                "base URL must not contain credentials, query parameters, or fragments",
            ));
        }
        match parsed.scheme() {
            "https" => {}
            "http" if is_loopback_host(&parsed) => {}
            _ => {
                return Err(DrataFetchError::InvalidConfig(
                    "base URL must use https (http is allowed only on loopback for local tests)",
                ));
            }
        }
        Ok(Self {
            base_url: parsed,
            workspace_id: None,
            page_size: DRATA_MAX_PAGE_SIZE,
            download_artifacts: true,
        })
    }

    pub fn with_workspace_id(mut self, workspace_id: u64) -> Result<Self, DrataFetchError> {
        if workspace_id == 0 {
            return Err(DrataFetchError::InvalidConfig(
                "workspace ID must be positive",
            ));
        }
        self.workspace_id = Some(workspace_id);
        Ok(self)
    }

    /// Sets the `size` query parameter (`1..=500`, per Drata Public API v2 specification).
    pub fn with_page_size(mut self, size: u16) -> Result<Self, DrataFetchError> {
        if !(1..=DRATA_MAX_PAGE_SIZE).contains(&size) {
            return Err(DrataFetchError::InvalidConfig(
                "Drata API v2 page size must be between 1 and 500",
            ));
        }
        self.page_size = size;
        Ok(self)
    }

    pub fn with_download_artifacts(mut self, download: bool) -> Self {
        self.download_artifacts = download;
        self
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }
}

/// Typed failure from the read-only Drata Public API v2 fetcher.
/// Never carries secrets, tokens, or signed URL query strings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DrataFetchError {
    InvalidConfig(&'static str),
    /// HTTP 401 where Drata reported an expired API key or OAuth token.
    ExpiredCredential {
        endpoint: String,
    },
    /// HTTP 401 where Drata rejected the API key or OAuth token as invalid or revoked.
    InvalidCredential {
        endpoint: String,
    },
    /// HTTP 403 where the credential lacks the required read scope/permission or IP allowlist access.
    MissingPermission {
        endpoint: String,
        required_scope: &'static str,
        ip_restricted: bool,
    },
    /// HTTP 404 (endpoint or workspace not found).
    NotFound {
        endpoint: String,
    },
    /// HTTP 429 rate limit exceeded (`500` requests/minute per unique source IP).
    RateLimited {
        endpoint: String,
        retry_after_seconds: Option<u64>,
    },
    /// HTTP 400 bad request.
    BadRequest {
        endpoint: String,
    },
    /// HTTP 5xx server failure.
    ProviderUnavailable {
        endpoint: String,
        status: u16,
    },
    /// Any other unexpected HTTP status (never grants permission or silently succeeds).
    UnexpectedStatus {
        endpoint: String,
        status: u16,
    },
    /// Non-2xx HTTP response from the signed artifact storage download URL (for example an expired
    /// or denied pre-signed S3 URL — distinct from Drata API credential or scope errors).
    ArtifactStorageFailure {
        endpoint: String,
        status: u16,
    },
    /// Network, TLS, or timeout failure.
    Transport {
        endpoint: String,
    },
    /// Oversized body, malformed JSON, or repeated cursor token.
    InvalidResponse {
        endpoint: String,
        reason: &'static str,
    },
    /// No matching workspace returned by `GET /workspaces`.
    WorkspaceNotFound,
    /// Arithmetic overflow while counting pages or records.
    CountOverflow,
}

impl fmt::Display for DrataFetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid Drata fetch configuration: {msg}"),
            Self::ExpiredCredential { endpoint } => {
                write!(f, "Drata credential expired calling {endpoint} (HTTP 401)")
            }
            Self::InvalidCredential { endpoint } => {
                write!(
                    f,
                    "Drata rejected the credential calling {endpoint} (HTTP 401)"
                )
            }
            Self::MissingPermission {
                endpoint,
                required_scope,
                ip_restricted: true,
            } => write!(
                f,
                "Drata refused {endpoint} due to IP allowlist restriction (HTTP 403; scope {required_scope})"
            ),
            Self::MissingPermission {
                endpoint,
                required_scope,
                ip_restricted: false,
            } => write!(
                f,
                "Drata credential lacks required permission ({required_scope}) for {endpoint} (HTTP 403)"
            ),
            Self::NotFound { endpoint } => {
                write!(f, "Drata resource not found at {endpoint} (HTTP 404)")
            }
            Self::RateLimited {
                endpoint,
                retry_after_seconds: Some(secs),
            } => write!(
                f,
                "Drata rate limit exceeded calling {endpoint} (HTTP 429; retry after {secs}s)"
            ),
            Self::RateLimited {
                endpoint,
                retry_after_seconds: None,
            } => write!(f, "Drata rate limit exceeded calling {endpoint} (HTTP 429)"),
            Self::BadRequest { endpoint } => {
                write!(
                    f,
                    "Drata rejected request parameters for {endpoint} (HTTP 400)"
                )
            }
            Self::ProviderUnavailable { endpoint, status } => {
                write!(f, "Drata API unavailable at {endpoint} (HTTP {status})")
            }
            Self::UnexpectedStatus { endpoint, status } => {
                write!(
                    f,
                    "Drata API returned unexpected HTTP {status} for {endpoint}"
                )
            }
            Self::ArtifactStorageFailure { endpoint, status } => {
                if *status == StatusCode::FORBIDDEN.as_u16() {
                    write!(
                        f,
                        "artifact storage denied download for {endpoint} (HTTP {status}; signed download URL may have expired or been denied)"
                    )
                } else {
                    write!(
                        f,
                        "artifact storage download failed for {endpoint} (HTTP {status})"
                    )
                }
            }
            Self::Transport { endpoint } => {
                write!(f, "network or timeout failure calling Drata at {endpoint}")
            }
            Self::InvalidResponse { endpoint, reason } => {
                write!(f, "invalid Drata response from {endpoint}: {reason}")
            }
            Self::WorkspaceNotFound => {
                write!(f, "no matching Drata workspace found via GET /workspaces")
            }
            Self::CountOverflow => write!(f, "Drata snapshot count overflow"),
        }
    }
}

impl std::error::Error for DrataFetchError {}

/// Completed read-only Drata API v2 snapshot ready to write to disk or upload to Open Compliance.
#[derive(Clone, Debug)]
pub struct FetchedDrataSnapshot {
    pub document: DrataSnapshotDocument,
    pub tar_gz_bytes: Vec<u8>,
    pub archive_digest: String,
    pub bundled_file_count: usize,
    pub skipped_oversized_artifacts: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", bound(deserialize = "T: Deserialize<'de>"))]
struct PageEnvelope<T> {
    #[serde(default = "Vec::new")]
    data: Vec<T>,
    #[serde(default)]
    pagination: Option<PaginationBlock>,
    #[serde(default)]
    meta: Option<PaginationBlock>,
    #[serde(default)]
    next_cursor: Option<String>,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PaginationBlock {
    #[serde(default)]
    next_cursor: Option<String>,
    #[serde(default)]
    cursor: Option<String>,
}

impl<T> PageEnvelope<T> {
    fn extract_next_cursor(&self) -> Option<String> {
        self.pagination
            .as_ref()
            .and_then(|p| p.next_cursor.as_deref().or(p.cursor.as_deref()))
            .or_else(|| {
                self.meta
                    .as_ref()
                    .and_then(|m| m.next_cursor.as_deref().or(m.cursor.as_deref()))
            })
            .or(self.next_cursor.as_deref())
            .or(self.cursor.as_deref())
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawErrorBody {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawArtifactFromApi {
    id: u64,
    #[serde(default = "default_one")]
    artifact_version: i32,
    #[serde(default)]
    artifact_type: String,
    #[serde(default)]
    artifact_name: Option<String>,
    #[serde(default)]
    extension: Option<String>,
    #[serde(default)]
    filed_at: Option<String>,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    archived_at: Option<String>,
    /// Short-lived signed URL for `S3_FILE` artifacts; fetched during export and NEVER persisted.
    #[serde(default)]
    source: Option<String>,
}

fn default_one() -> i32 {
    1
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPolicyHtmlResponse {
    content: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPolicyDetail {
    #[serde(default)]
    controls: Vec<DrataControlCompact>,
    #[serde(default)]
    owner: Option<DrataUser>,
    #[serde(default)]
    groups: Vec<serde_json::Value>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ValidatedDownloadTarget {
    url: Url,
    pinned_addrs: Option<(String, Vec<SocketAddr>)>,
}

fn build_download_client(
    https_only: bool,
    pinned_addrs: Option<(&str, &[SocketAddr])>,
) -> Result<Client, DrataFetchError> {
    let mut builder = Client::builder()
        .https_only(https_only)
        .redirect(Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent("Open Compliance");
    if let Some((host, addrs)) = pinned_addrs {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    builder
        .build()
        .map_err(|_| DrataFetchError::InvalidConfig("download client could not be created"))
}

async fn resolve_and_validate_download_url<F, Fut>(
    source_url: &str,
    endpoint_label: &str,
    allow_loopback_downloads: bool,
    lookup: F,
) -> Result<ValidatedDownloadTarget, DrataFetchError>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    let parsed = Url::parse(source_url.trim()).map_err(|_| DrataFetchError::InvalidResponse {
        endpoint: endpoint_label.to_owned(),
        reason: "invalid artifact download URL",
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DrataFetchError::InvalidResponse {
            endpoint: endpoint_label.to_owned(),
            reason: "artifact download URL must not contain embedded credentials",
        });
    }
    match parsed.scheme() {
        "https" => {}
        "http" if allow_loopback_downloads && is_loopback_host(&parsed) => {}
        _ => {
            return Err(DrataFetchError::InvalidResponse {
                endpoint: endpoint_label.to_owned(),
                reason: "artifact download URL uses disallowed scheme",
            });
        }
    }
    let Some(port) = parsed.port_or_known_default() else {
        return Err(DrataFetchError::InvalidResponse {
            endpoint: endpoint_label.to_owned(),
            reason: "artifact download URL missing valid port",
        });
    };
    let Some(host) = parsed.host() else {
        return Err(DrataFetchError::InvalidResponse {
            endpoint: endpoint_label.to_owned(),
            reason: "artifact download URL missing host",
        });
    };

    match host {
        Host::Ipv4(ip) => {
            let addr = IpAddr::V4(ip);
            let allowed = !is_non_public_ip(addr) || (allow_loopback_downloads && ip.is_loopback());
            if !allowed {
                return Err(DrataFetchError::InvalidResponse {
                    endpoint: endpoint_label.to_owned(),
                    reason: "artifact download URL targets a non-public IP address",
                });
            }
            Ok(ValidatedDownloadTarget {
                url: parsed,
                pinned_addrs: None,
            })
        }
        Host::Ipv6(ip) => {
            let addr = IpAddr::V6(ip);
            let allowed = !is_non_public_ip(addr) || (allow_loopback_downloads && ip.is_loopback());
            if !allowed {
                return Err(DrataFetchError::InvalidResponse {
                    endpoint: endpoint_label.to_owned(),
                    reason: "artifact download URL targets a non-public IP address",
                });
            }
            Ok(ValidatedDownloadTarget {
                url: parsed,
                pinned_addrs: None,
            })
        }
        Host::Domain(domain) => {
            let domain_owned = domain.to_owned();
            let trimmed = domain.trim_end_matches('.');
            let is_localhost_domain = trimmed.eq_ignore_ascii_case("localhost");
            let is_local_domain = trimmed.eq_ignore_ascii_case("local")
                || trimmed
                    .rsplit('.')
                    .next()
                    .is_some_and(|label| label.eq_ignore_ascii_case("local"));

            if is_local_domain || (is_localhost_domain && !allow_loopback_downloads) {
                return Err(DrataFetchError::InvalidResponse {
                    endpoint: endpoint_label.to_owned(),
                    reason: "artifact download URL targets a private or loopback host",
                });
            }

            let resolved = lookup(domain_owned.clone(), port).await.map_err(|_| {
                DrataFetchError::Transport {
                    endpoint: endpoint_label.to_owned(),
                }
            })?;
            if resolved.is_empty() {
                return Err(DrataFetchError::Transport {
                    endpoint: endpoint_label.to_owned(),
                });
            }

            let allow_resolved_loopback = allow_loopback_downloads && is_localhost_domain;
            for socket_addr in &resolved {
                let ip = socket_addr.ip();
                let allowed =
                    !is_non_public_ip(ip) || (allow_resolved_loopback && ip.is_loopback());
                if !allowed {
                    return Err(DrataFetchError::InvalidResponse {
                        endpoint: endpoint_label.to_owned(),
                        reason: "artifact download URL resolves to a non-public IP address",
                    });
                }
            }

            Ok(ValidatedDownloadTarget {
                url: parsed,
                pinned_addrs: Some((domain_owned, resolved)),
            })
        }
    }
}

struct DrataClient<'a> {
    api_client: Client,
    download_client: Client,
    base_url: &'a Url,
    allow_loopback_downloads: bool,
    token: &'a DrataToken,
    page_size: u16,
}

impl<'a> DrataClient<'a> {
    fn new(config: &'a DrataFetchConfig, token: &'a DrataToken) -> Result<Self, DrataFetchError> {
        let https_only = config.base_url.scheme() == "https";
        let api_client = Client::builder()
            .https_only(https_only)
            .redirect(Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .user_agent("Open Compliance")
            .build()
            .map_err(|_| DrataFetchError::InvalidConfig("HTTP client could not be created"))?;
        let download_client = build_download_client(!is_loopback_host(&config.base_url), None)?;

        Ok(Self {
            api_client,
            download_client,
            base_url: &config.base_url,
            allow_loopback_downloads: is_loopback_host(&config.base_url),
            token,
            page_size: config.page_size,
        })
    }

    fn build_url(&self, path: &str, query: &[(&str, String)]) -> Result<Url, DrataFetchError> {
        let joined = format!(
            "{}/{}",
            self.base_url.as_str().trim_end_matches('/'),
            path.trim_start_matches('/')
        );
        let mut url = Url::parse(&joined)
            .map_err(|_| DrataFetchError::InvalidConfig("invalid endpoint URL"))?;
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    async fn get_bytes(
        &self,
        path: &str,
        query: &[(&str, String)],
        accept: &str,
        required_scope: &'static str,
    ) -> Result<Vec<u8>, DrataFetchError> {
        let url = self.build_url(path, query)?;
        let response = self
            .api_client
            .get(url)
            .header(header::AUTHORIZATION, self.token.0.clone())
            .header(header::ACCEPT, accept)
            .send()
            .await
            .map_err(|_| DrataFetchError::Transport {
                endpoint: path.to_owned(),
            })?;

        let status = response.status();
        if !status.is_success() {
            let retry_after = parse_retry_after(&response);
            let error_bytes = read_bounded(response, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
            return Err(classify_http_error(
                path,
                status,
                &error_bytes,
                retry_after,
                required_scope,
            ));
        }
        read_bounded(response, evidence_store::MAX_OBJECT_BYTES)
            .await
            .map_err(|reason| DrataFetchError::InvalidResponse {
                endpoint: path.to_owned(),
                reason,
            })
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
        required_scope: &'static str,
    ) -> Result<T, DrataFetchError> {
        let bytes = self
            .get_bytes(path, query, "application/json", required_scope)
            .await?;
        serde_json::from_slice(&bytes).map_err(|_| DrataFetchError::InvalidResponse {
            endpoint: path.to_owned(),
            reason: "malformed JSON payload",
        })
    }

    async fn fetch_paginated<T: DeserializeOwned>(
        &self,
        path: &str,
        extra_query: &[(&str, &str)],
        include_total_count: bool,
        required_scope: &'static str,
    ) -> Result<Vec<T>, DrataFetchError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut pages: u64 = 0;

        loop {
            pages = pages.checked_add(1).ok_or(DrataFetchError::CountOverflow)?;
            let mut query: Vec<(&str, String)> = Vec::with_capacity(extra_query.len() + 3);
            query.push(("size", self.page_size.to_string()));
            if cursor.is_none() && include_total_count {
                query.push(("includeTotalCount", "true".to_owned()));
            }
            if let Some(ref cur) = cursor {
                query.push(("cursor", cur.clone()));
            }
            for &(k, v) in extra_query {
                query.push((k, v.to_owned()));
            }

            let page: PageEnvelope<T> = self.get_json(path, &query, required_scope).await?;
            let next = page.extract_next_cursor();
            all.extend(page.data);

            match next {
                Some(next_cursor) => {
                    if !seen_cursors.insert(next_cursor.clone()) {
                        return Err(DrataFetchError::InvalidResponse {
                            endpoint: path.to_owned(),
                            reason: "pagination cursor repeated",
                        });
                    }
                    cursor = Some(next_cursor);
                }
                None => break,
            }
        }
        let _ = pages;
        Ok(all)
    }

    /// Downloads a signed `S3_FILE` artifact URL WITHOUT forwarding the Drata Bearer token.
    /// Returns `Ok(DownloadOutcome::Bytes(bytes))` when `<= MAX_OBJECT_BYTES` or
    /// `Ok(DownloadOutcome::Oversized(size))` without buffering when larger than `MAX_OBJECT_BYTES`.
    async fn download_signed_artifact(
        &self,
        source_url: &str,
        endpoint_label: &str,
    ) -> Result<DownloadOutcome, DrataFetchError> {
        self.download_signed_artifact_with_lookup(
            source_url,
            endpoint_label,
            |host, port| async move {
                let addrs = tokio::net::lookup_host((host.as_str(), port)).await?;
                Ok(addrs.collect())
            },
        )
        .await
    }

    async fn download_signed_artifact_with_lookup<F, Fut>(
        &self,
        source_url: &str,
        endpoint_label: &str,
        lookup: F,
    ) -> Result<DownloadOutcome, DrataFetchError>
    where
        F: FnOnce(String, u16) -> Fut,
        Fut: Future<Output = std::io::Result<Vec<SocketAddr>>>,
    {
        let target = resolve_and_validate_download_url(
            source_url,
            endpoint_label,
            self.allow_loopback_downloads,
            lookup,
        )
        .await?;

        let response = match target.pinned_addrs {
            Some((ref host, ref addrs)) => {
                let pinned_client = build_download_client(
                    target.url.scheme() == "https",
                    Some((host.as_str(), addrs.as_slice())),
                )?;
                pinned_client.get(target.url).send().await
            }
            None => self.download_client.get(target.url).send().await,
        }
        .map_err(|_| DrataFetchError::Transport {
            endpoint: endpoint_label.to_owned(),
        })?;
        let status = response.status();
        if !status.is_success() {
            return Err(DrataFetchError::ArtifactStorageFailure {
                endpoint: endpoint_label.to_owned(),
                status: status.as_u16(),
            });
        }
        if let Some(content_len) = response.content_length()
            && content_len > evidence_store::MAX_OBJECT_BYTES as u64
        {
            return Ok(DownloadOutcome::Oversized(content_len));
        }

        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| DrataFetchError::Transport {
                endpoint: endpoint_label.to_owned(),
            })?
        {
            let next_len = bytes
                .len()
                .checked_add(chunk.len())
                .ok_or(DrataFetchError::CountOverflow)?;
            if next_len > evidence_store::MAX_OBJECT_BYTES {
                return Ok(DownloadOutcome::Oversized(next_len as u64));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(DownloadOutcome::Bytes(bytes))
    }
}

enum DownloadOutcome {
    Bytes(Vec<u8>),
    Oversized(u64),
}

/// Fetches a complete read-only Drata Public API v2 snapshot for one workspace and packages it
/// into a deterministic `.tar.gz` bundle ready for `POST /api/migrations/preview` and
/// `POST /api/migrations`.
pub async fn fetch_drata_snapshot(
    config: &DrataFetchConfig,
    token: &DrataToken,
) -> Result<FetchedDrataSnapshot, DrataFetchError> {
    let client = DrataClient::new(config, token)?;

    // 1. Discover workspaces (`GET /workspaces`, scope `read:workspace`).
    let workspaces: Vec<DrataWorkspace> = client
        .fetch_paginated("/workspaces", &[], false, "read:workspace")
        .await?;
    let workspace = select_workspace(workspaces, config.workspace_id)?;
    let ws_id = workspace.id;

    // 2. Users for owner email resolution (`GET /users`, scope `read:users`).
    let users: Vec<DrataUser> = client
        .fetch_paginated("/users", &[], false, "read:users")
        .await?;

    // 3. Frameworks, requirements, and full requirement -> controls mappings (`read:framework`).
    let mut frameworks: Vec<DrataFramework> = client
        .fetch_paginated(
            &format!("/workspaces/{ws_id}/frameworks"),
            &[],
            true,
            "read:framework",
        )
        .await?;
    for fw in &mut frameworks {
        let mut reqs: Vec<DrataFrameworkRequirement> = client
            .fetch_paginated(
                &format!("/workspaces/{ws_id}/frameworks/{}/requirements", fw.id),
                &[],
                true,
                "read:framework",
            )
            .await?;
        for req in &mut reqs {
            let linked: Vec<DrataControlCompact> = client
                .fetch_paginated(
                    &format!(
                        "/workspaces/{ws_id}/frameworks/{}/requirements/{}/controls",
                        fw.id, req.id
                    ),
                    &[],
                    true,
                    "read:framework",
                )
                .await?;
            req.control_ids = linked.into_iter().map(|c| c.id).collect();
            req.controls.clear();
            req.controls_truncated = false;
        }
        fw.requirements = reqs;
    }

    // 4. Controls + companion owner pagination when > 10 owners (`read:controls`, `read:control-owner`).
    let mut controls: Vec<DrataControl> = client
        .fetch_paginated(
            &format!("/workspaces/{ws_id}/controls"),
            &[
                ("expand[]", "flags"),
                ("expand[]", "frameworkTags"),
                ("expand[]", "topics"),
                ("expand[]", "owners"),
                ("expand[]", "requirements"),
                ("expand[]", "evidenceIds"),
                ("expand[]", "testIds"),
            ],
            true,
            "read:controls",
        )
        .await?;
    for ctrl in &mut controls {
        if ctrl
            .owners
            .as_ref()
            .is_some_and(DrataSubcollection::is_truncated)
        {
            let full_owners: Vec<DrataUser> = client
                .fetch_paginated(
                    &format!("/workspaces/{ws_id}/controls/{}/owners", ctrl.id),
                    &[],
                    false,
                    "read:control-owner",
                )
                .await?;
            let total =
                u64::try_from(full_owners.len()).map_err(|_| DrataFetchError::CountOverflow)?;
            ctrl.owners = Some(DrataSubcollection {
                data: full_owners,
                total_count: Some(total),
            });
        }
    }

    // 5. Evidence + full paginated artifacts + S3_FILE downloads without Bearer auth (`read:evidence`).
    let mut evidence: Vec<DrataEvidence> = client
        .fetch_paginated(
            &format!("/workspaces/{ws_id}/evidence"),
            &[
                ("expand[]", "owners"),
                ("expand[]", "artifacts"),
                ("expand[]", "controls"),
            ],
            false,
            "read:evidence",
        )
        .await?;

    let mut bundled_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut skipped_oversized_artifacts: usize = 0;

    for ev in &mut evidence {
        let raw_artifacts: Vec<RawArtifactFromApi> = client
            .fetch_paginated(
                &format!("/workspaces/{ws_id}/evidence/{}/artifacts", ev.id),
                &[],
                false,
                "read:evidence",
            )
            .await?;

        let mut sanitized_artifacts = Vec::with_capacity(raw_artifacts.len());
        for raw in raw_artifacts {
            let mut bundle_path = None;
            let mut sha256 = None;
            let mut size_bytes = None;

            if config.download_artifacts
                && raw.artifact_type.trim().eq_ignore_ascii_case("S3_FILE")
                && let Some(source_url) = raw.source.as_deref().filter(|u| !u.trim().is_empty())
            {
                let endpoint_label = format!(
                    "/workspaces/{ws_id}/evidence/{}/artifacts/{}",
                    ev.id, raw.id
                );
                match client
                    .download_signed_artifact(source_url, &endpoint_label)
                    .await?
                {
                    DownloadOutcome::Bytes(bytes) => {
                        let safe_name = sanitize_bundle_filename(
                            raw.artifact_name.as_deref(),
                            raw.extension.as_deref(),
                            raw.id,
                        );
                        let rel_path = format!(
                            "files/evidence/{}/{}_v{}_{safe_name}",
                            ev.id,
                            raw.id,
                            raw.artifact_version.max(1)
                        );
                        sha256 = Some(evidence_store::sha256(&bytes));
                        size_bytes = Some(
                            u64::try_from(bytes.len())
                                .map_err(|_| DrataFetchError::CountOverflow)?,
                        );
                        bundled_files.insert(rel_path.clone(), bytes);
                        bundle_path = Some(rel_path);
                    }
                    DownloadOutcome::Oversized(oversized_bytes) => {
                        skipped_oversized_artifacts = skipped_oversized_artifacts
                            .checked_add(1)
                            .ok_or(DrataFetchError::CountOverflow)?;
                        size_bytes = Some(oversized_bytes);
                    }
                }
            }

            // `raw.source` (signed URL) is deliberately dropped and never stored in the snapshot.
            sanitized_artifacts.push(DrataEvidenceArtifact {
                id: raw.id,
                artifact_version: raw.artifact_version.max(1),
                artifact_type: raw.artifact_type,
                artifact_name: raw.artifact_name,
                extension: raw.extension,
                filed_at: raw.filed_at,
                created_at: raw.created_at,
                archived_at: raw.archived_at,
                bundle_path,
                sha256,
                size_bytes,
            });
        }
        let total =
            u64::try_from(sanitized_artifacts.len()).map_err(|_| DrataFetchError::CountOverflow)?;
        ev.artifacts = Some(DrataSubcollection {
            data: sanitized_artifacts,
            total_count: Some(total),
        });
    }

    // 6. Policies + per-policy `expand[]=controls` + policy versions + BUILDER HTML (`read:policy`).
    let mut policies: Vec<DrataPolicy> = client
        .fetch_paginated(
            "/policies",
            &[("expand[]", "owner"), ("expand[]", "groups")],
            true,
            "read:policy",
        )
        .await?;
    for pol in &mut policies {
        let detail: RawPolicyDetail = client
            .get_json(
                &format!("/policies/{}", pol.id),
                &[
                    ("expand[]", "controls".to_owned()),
                    ("expand[]", "owner".to_owned()),
                    ("expand[]", "groups".to_owned()),
                ],
                "read:policy",
            )
            .await?;
        pol.controls = detail.controls;
        pol.controls_expanded = Some(true);
        if pol.owner.is_none() {
            pol.owner = detail.owner;
        }
        if pol.groups.is_empty() {
            pol.groups = detail.groups;
        }

        let mut versions: Vec<DrataPolicyVersion> = client
            .fetch_paginated(
                &format!("/policies/{}/policy-versions", pol.id),
                &[("expand[]", "owner")],
                false,
                "read:policy",
            )
            .await?;
        for ver in &mut versions {
            let is_discarded = ver
                .policy_version_status
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("DISCARDED"));
            if !is_discarded && ver.policy_type.trim().eq_ignore_ascii_case("BUILDER") {
                let path = format!("/policies/{}/policy-versions/{}", pol.id, ver.id);
                let html_bytes = client
                    .get_bytes(&path, &[], "text/html", "read:policy")
                    .await?;
                let html_text = extract_policy_html_body(&html_bytes, &path)?;
                if !html_text.trim().is_empty() {
                    let rel_path = format!("files/policies/{}_v{}.html", pol.id, ver.id);
                    bundled_files.insert(rel_path.clone(), html_text.into_bytes());
                    ver.html_bundle_path = Some(rel_path);
                    ver.html_content = None;
                }
            }
        }
        pol.versions = versions;
    }

    // 7. Monitoring tests (read-only provenance, `read:monitor-test`).
    let monitoring_tests: Vec<DrataMonitoringTest> = client
        .fetch_paginated(
            &format!("/workspaces/{ws_id}/monitoring-tests"),
            &[("expand[]", "controls"), ("draft", "false")],
            true,
            "read:monitor-test",
        )
        .await?;

    // 8. Audits (read-only provenance, `read:audit`).
    let audits: Vec<DrataAudit> = client
        .fetch_paginated(
            &format!("/workspaces/{ws_id}/audits"),
            &[],
            false,
            "read:audit",
        )
        .await?;

    let document = DrataSnapshotDocument {
        schema_version: DRATA_SNAPSHOT_SCHEMA_VERSION,
        source_platform: "drata".to_owned(),
        api_version: "v2".to_owned(),
        api_base_url: Some(config.base_url.as_str().trim_end_matches('/').to_owned()),
        captured_at: Some(Utc::now().to_rfc3339()),
        workspace,
        users,
        frameworks,
        controls,
        evidence,
        policies,
        monitoring_tests,
        audits,
        unsupported_entities: Vec::new(),
    };

    let bundled_file_count = bundled_files.len();
    let tar_gz_bytes = pack_snapshot_tar_gz(&document, &bundled_files)?;
    let archive_digest = evidence_store::sha256(&tar_gz_bytes);

    Ok(FetchedDrataSnapshot {
        document,
        tar_gz_bytes,
        archive_digest,
        bundled_file_count,
        skipped_oversized_artifacts,
    })
}

const CLI_USAGE: &str = "usage: open-compliance-api fetch-drata-snapshot --output <file.tar.gz> [--region us|eu|apac | --base-url <url>] [--workspace-id <id>] [--token-file <path>] [--no-artifacts] (reads DRATA_API_TOKEN env when --token-file is omitted)";

/// Operator CLI subcommand: `open-compliance-api fetch-drata-snapshot ...`
///
/// Reads the Drata Bearer token ONLY from `--token-file <path>` or the `DRATA_API_TOKEN`
/// environment variable (never accepts raw secrets on CLI argv). Returns exit code `0` on success
/// (or `--help` / `-h`) and `1` on error.
pub async fn run_cli(args: &[String]) -> i32 {
    run_cli_with_io(
        args,
        |key| std::env::var(key).ok(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
    .await
}

pub(crate) async fn run_cli_with_io<E, Out, ErrOut>(
    args: &[String],
    env_lookup: E,
    stdout: &mut Out,
    stderr: &mut ErrOut,
) -> i32
where
    E: Fn(&str) -> Option<String>,
    Out: Write,
    ErrOut: Write,
{
    match run_cli_inner(args, env_lookup).await {
        Ok(output) => {
            if writeln!(stdout, "{output}").is_err() {
                return 1;
            }
            0
        }
        Err(message) => {
            let _ = writeln!(stderr, "fetch-drata-snapshot: {message}");
            1
        }
    }
}

async fn run_cli_inner<E>(args: &[String], env_lookup: E) -> Result<String, String>
where
    E: Fn(&str) -> Option<String>,
{
    let mut region: Option<DrataRegion> = None;
    let mut base_url: Option<String> = None;
    let mut workspace_id: Option<u64> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut download_artifacts = true;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--region" => {
                let value = args.get(idx + 1).ok_or_else(|| {
                    "missing value after --region (expected us, eu, or apac)".to_owned()
                })?;
                let parsed = DrataRegion::parse(value).ok_or_else(|| {
                    format!("unsupported --region '{value}' (expected us, eu, or apac)")
                })?;
                region = Some(parsed);
                idx += 2;
            }
            "--base-url" => {
                let value = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value after --base-url".to_owned())?;
                base_url = Some(value.clone());
                idx += 2;
            }
            "--workspace-id" => {
                let value = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value after --workspace-id".to_owned())?;
                let parsed = value
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| "invalid --workspace-id (expected positive integer)".to_owned())?;
                workspace_id = Some(parsed);
                idx += 2;
            }
            "--output" | "-o" => {
                let value = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value after --output".to_owned())?;
                output_path = Some(PathBuf::from(value));
                idx += 2;
            }
            "--token-file" => {
                let value = args
                    .get(idx + 1)
                    .ok_or_else(|| "missing value after --token-file".to_owned())?;
                token_file = Some(PathBuf::from(value));
                idx += 2;
            }
            "--no-artifacts" => {
                download_artifacts = false;
                idx += 1;
            }
            "--help" | "-h" => {
                return Ok(CLI_USAGE.to_owned());
            }
            other => {
                return Err(format!("unknown argument '{other}'"));
            }
        }
    }

    if region.is_some() && base_url.is_some() {
        return Err("cannot combine --region and --base-url; specify at most one".to_owned());
    }

    let output =
        output_path.ok_or_else(|| "missing required --output <file.tar.gz> path".to_owned())?;

    let raw_token = if let Some(path) = token_file {
        fs::read_to_string(&path).map_err(|_| "could not read --token-file".to_owned())?
    } else {
        env_lookup(DRATA_API_TOKEN_ENV)
            .ok_or_else(|| format!("set {DRATA_API_TOKEN_ENV} or pass --token-file <path>"))?
    };
    let token = DrataToken::new(&raw_token).ok_or_else(|| {
        "Drata API token is empty or contains invalid header characters".to_owned()
    })?;

    let mut config = if let Some(url) = base_url {
        DrataFetchConfig::with_base_url(&url).map_err(|e| e.to_string())?
    } else {
        DrataFetchConfig::for_region(region.unwrap_or(DrataRegion::Us))
    };
    if let Some(ws_id) = workspace_id {
        config = config.with_workspace_id(ws_id).map_err(|e| e.to_string())?;
    }
    config = config.with_download_artifacts(download_artifacts);

    let fetched = fetch_drata_snapshot(&config, &token)
        .await
        .map_err(|e| e.to_string())?;

    write_owner_only_file(&output, &fetched.tar_gz_bytes)
        .map_err(|_| "could not write output snapshot file".to_owned())?;

    let summary = serde_json::json!({
        "sourcePlatform": "drata",
        "workspaceId": fetched.document.workspace.id.to_string(),
        "workspaceName": fetched.document.workspace.name,
        "outputPath": output.display().to_string(),
        "archiveDigest": format!("sha256:{}", fetched.archive_digest),
        "bytes": fetched.tar_gz_bytes.len(),
        "frameworks": fetched.document.frameworks.len(),
        "controls": fetched.document.controls.len(),
        "evidence": fetched.document.evidence.len(),
        "policies": fetched.document.policies.len(),
        "monitoringTests": fetched.document.monitoring_tests.len(),
        "audits": fetched.document.audits.len(),
        "bundledFiles": fetched.bundled_file_count,
        "skippedOversizedArtifacts": fetched.skipped_oversized_artifacts,
    });
    serde_json::to_string(&summary).map_err(|_| "failed serializing summary".to_owned())
}

/// Classifies a non-2xx Drata HTTP response accurately:
/// - `401`: distinguishes expired token/key (`ExpiredCredential`) from invalid/revoked credential
///   (`InvalidCredential`) — never classified as missing permission.
/// - `403`: classifies as `MissingPermission` (noting IP allowlist block if reported).
/// - `429`: classifies as `RateLimited` with optional `Retry-After` seconds.
/// - `404` / `400` / `5xx`: classified explicitly.
/// - Any unknown status: `UnexpectedStatus` (never grants permission or silently succeeds).
pub(crate) fn classify_http_error(
    endpoint: &str,
    status: StatusCode,
    body_bytes: &[u8],
    retry_after_seconds: Option<u64>,
    required_scope: &'static str,
) -> DrataFetchError {
    let body_text = extract_error_summary(body_bytes);
    match status {
        StatusCode::UNAUTHORIZED => {
            if body_text.contains("expired") {
                DrataFetchError::ExpiredCredential {
                    endpoint: endpoint.to_owned(),
                }
            } else {
                DrataFetchError::InvalidCredential {
                    endpoint: endpoint.to_owned(),
                }
            }
        }
        StatusCode::FORBIDDEN => {
            let ip_restricted = body_text.contains("ip")
                && (body_text.contains("allowlist")
                    || body_text.contains("whitelist")
                    || body_text.contains("not allowed")
                    || body_text.contains("restricted"));
            DrataFetchError::MissingPermission {
                endpoint: endpoint.to_owned(),
                required_scope,
                ip_restricted,
            }
        }
        StatusCode::NOT_FOUND => DrataFetchError::NotFound {
            endpoint: endpoint.to_owned(),
        },
        StatusCode::TOO_MANY_REQUESTS => DrataFetchError::RateLimited {
            endpoint: endpoint.to_owned(),
            retry_after_seconds,
        },
        StatusCode::BAD_REQUEST => DrataFetchError::BadRequest {
            endpoint: endpoint.to_owned(),
        },
        code if code.is_server_error() => DrataFetchError::ProviderUnavailable {
            endpoint: endpoint.to_owned(),
            status: code.as_u16(),
        },
        code => DrataFetchError::UnexpectedStatus {
            endpoint: endpoint.to_owned(),
            status: code.as_u16(),
        },
    }
}

fn extract_error_summary(body_bytes: &[u8]) -> String {
    if let Ok(parsed) = serde_json::from_slice::<RawErrorBody>(body_bytes) {
        let mut parts = Vec::new();
        if let Some(code) = parsed.code {
            parts.push(code);
        }
        if let Some(err) = parsed.error {
            parts.push(err);
        }
        if let Some(msg) = parsed.message {
            match msg {
                serde_json::Value::String(s) => parts.push(s),
                serde_json::Value::Array(items) => {
                    for item in items {
                        if let Some(s) = item.as_str() {
                            parts.push(s.to_owned());
                        }
                    }
                }
                _ => {}
            }
        }
        return parts.join(" ").to_ascii_lowercase();
    }
    String::from_utf8_lossy(body_bytes).to_ascii_lowercase()
}

fn parse_retry_after(response: &Response) -> Option<u64> {
    let raw = response
        .headers()
        .get(header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()) {
        raw.parse::<u64>().ok()
    } else {
        None
    }
}

async fn read_bounded(mut response: Response, limit: usize) -> Result<Vec<u8>, &'static str> {
    if let Some(content_len) = response.content_length()
        && content_len > limit as u64
    {
        return Err("response exceeded size limit");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "response stream interrupted")?
    {
        let next = bytes
            .len()
            .checked_add(chunk.len())
            .ok_or("response size overflow")?;
        if next > limit {
            return Err("response exceeded size limit");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn extract_policy_html_body(bytes: &[u8], endpoint: &str) -> Result<String, DrataFetchError> {
    let text = std::str::from_utf8(bytes).map_err(|_| DrataFetchError::InvalidResponse {
        endpoint: endpoint.to_owned(),
        reason: "policy HTML response is not valid UTF-8",
    })?;
    let trimmed = text.trim();
    if trimmed.starts_with('{')
        && let Ok(wrapped) = serde_json::from_str::<RawPolicyHtmlResponse>(trimmed)
    {
        return Ok(wrapped.content);
    }
    Ok(text.to_owned())
}

fn select_workspace(
    workspaces: Vec<DrataWorkspace>,
    requested_id: Option<u64>,
) -> Result<DrataWorkspace, DrataFetchError> {
    if let Some(target_id) = requested_id {
        return workspaces
            .into_iter()
            .find(|w| w.id == target_id)
            .ok_or(DrataFetchError::WorkspaceNotFound);
    }
    if let Some(pos) = workspaces.iter().position(|w| w.primary == Some(true)) {
        return Ok(workspaces.into_iter().nth(pos).expect("valid index"));
    }
    if workspaces.len() == 1 {
        return Ok(workspaces.into_iter().next().expect("single workspace"));
    }
    workspaces
        .into_iter()
        .next()
        .ok_or(DrataFetchError::WorkspaceNotFound)
}

pub(crate) fn sanitize_bundle_filename(
    artifact_name: Option<&str>,
    extension: Option<&str>,
    artifact_id: u64,
) -> String {
    const MAX_BUNDLE_FILENAME_CHARS: usize = 128;

    let clean_ext = extension
        .map(|e| e.trim().trim_start_matches('.'))
        .filter(|e| !e.is_empty() && e.len() <= 16 && e.chars().all(|c| c.is_ascii_alphanumeric()));
    let base_raw = artifact_name.unwrap_or("").trim();
    let mut base: String = base_raw
        .chars()
        .map(|ch| {
            if ch == '/' || ch == '\\' || ch.is_control() || unsafe_file_name_char(ch) {
                '_'
            } else {
                ch
            }
        })
        .collect();
    base = base.trim_matches('.').trim().to_owned();
    if base.is_empty() {
        base = format!("artifact-{artifact_id}");
    }
    if let Some(ext) = clean_ext {
        let suffix = format!(".{ext}");
        let base_bytes = base.as_bytes();
        let suffix_bytes = suffix.as_bytes();
        let has_ext = base_bytes.len() >= suffix_bytes.len()
            && base_bytes[base_bytes.len() - suffix_bytes.len()..]
                .eq_ignore_ascii_case(suffix_bytes);
        let (stem, actual_suffix) = if has_ext {
            let split_at = base.len() - suffix.len();
            (&base[..split_at], &base[split_at..])
        } else {
            (base.as_str(), suffix.as_str())
        };
        let max_stem_chars =
            MAX_BUNDLE_FILENAME_CHARS.saturating_sub(actual_suffix.chars().count());
        let mut truncated: String = stem.chars().take(max_stem_chars).collect();
        truncated.push_str(actual_suffix);
        truncated
    } else {
        base.chars().take(MAX_BUNDLE_FILENAME_CHARS).collect()
    }
}

fn pack_snapshot_tar_gz(
    document: &DrataSnapshotDocument,
    bundled_files: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>, DrataFetchError> {
    let json_bytes =
        serde_json::to_vec_pretty(document).map_err(|_| DrataFetchError::InvalidResponse {
            endpoint: "bundle".to_owned(),
            reason: "failed serializing drata-snapshot.json",
        })?;
    let mut tar_builder = tar::Builder::new(Vec::new());
    append_tar_file(&mut tar_builder, DRATA_SNAPSHOT_JSON_NAME, &json_bytes)?;
    for (path, bytes) in bundled_files {
        append_tar_file(&mut tar_builder, path, bytes)?;
    }
    let tar_bytes = tar_builder
        .into_inner()
        .map_err(|_| DrataFetchError::InvalidResponse {
            endpoint: "bundle".to_owned(),
            reason: "failed finishing tar archive",
        })?;
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&tar_bytes)
        .map_err(|_| DrataFetchError::InvalidResponse {
            endpoint: "bundle".to_owned(),
            reason: "failed compressing snapshot archive",
        })?;
    encoder
        .finish()
        .map_err(|_| DrataFetchError::InvalidResponse {
            endpoint: "bundle".to_owned(),
            reason: "failed finishing gzip stream",
        })
}

fn append_tar_file(
    builder: &mut tar::Builder<Vec<u8>>,
    path: &str,
    data: &[u8],
) -> Result<(), DrataFetchError> {
    let mut header = tar::Header::new_gnu();
    header.set_size(u64::try_from(data.len()).map_err(|_| DrataFetchError::CountOverflow)?);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, path, data)
        .map_err(|_| DrataFetchError::InvalidResponse {
            endpoint: "bundle".to_owned(),
            reason: "failed appending file to snapshot tar",
        })
}

fn write_owner_only_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if path.file_name().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "output path must name a file",
        ));
    }
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };

    let rng = SystemRandom::new();
    let mut random_bytes = [0_u8; 16];
    rng.fill(&mut random_bytes)
        .map_err(|_| std::io::Error::other("could not generate temporary output file name"))?;
    let random_hex: String = random_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let temp_path = parent.join(format!(
        ".drata-snapshot.{}.{random_hex}.tmp",
        std::process::id()
    ));

    let write_result = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(&temp_path)?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file
        };
        #[cfg(not(unix))]
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;

        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, path)
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_result
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            let is_benchmarking = octets[0] == 198 && (octets[1] & 0b1111_1110) == 18;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
                || is_benchmarking
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_non_public_ip(IpAddr::V4(v4)))
        }
    }
}

#[cfg(test)]
mod ssrf_unit_tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::{
        extract::State,
        handler::Handler,
        http::{StatusCode as AxumStatusCode, header as axum_header},
        response::{IntoResponse, Response},
    };
    use tokio::net::TcpListener;

    use super::*;

    async fn counting_pdf_handler(State(hits): State<Arc<AtomicUsize>>) -> Response {
        hits.fetch_add(1, Ordering::SeqCst);
        let body = b"%PDF-1.7\n% pinned download\n".to_vec();
        let mut response = (AxumStatusCode::OK, body).into_response();
        response.headers_mut().insert(
            axum_header::CONTENT_TYPE,
            "application/pdf".parse().unwrap(),
        );
        response
    }

    #[test]
    fn drata_ssrf_guard_rejects_cgnat_benchmarking_and_ipv4_mapped_addresses() {
        for blocked in [
            "100.64.0.0",
            "100.64.0.1",
            "100.127.255.254",
            "100.127.255.255",
            "198.18.0.0",
            "198.18.0.1",
            "198.19.255.254",
            "198.19.255.255",
            "::ffff:100.64.0.1",
            "::ffff:198.18.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "192.168.1.1",
            "::1",
            "fe80::1",
            "fc00::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                is_non_public_ip(ip),
                "expected {blocked} to be classified as non-public"
            );
        }

        for allowed in [
            "100.63.255.255",
            "100.128.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "93.184.216.34",
            "::ffff:93.184.216.34",
            "2606:2800:220:1:248:1893:25c8:1946",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                !is_non_public_ip(ip),
                "expected {allowed} to be classified as public"
            );
        }
    }

    #[tokio::test]
    async fn drata_ssrf_guard_rejects_dns_non_public_ips_credentials_and_pins_validated_addrs() {
        let hits = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let app = counting_pdf_handler.with_state(hits.clone());
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service())
                .await
                .unwrap();
        });

        let token = DrataToken::new("drata_secret_dns_ssrf_test").unwrap();
        let prod_config = DrataFetchConfig::for_region(DrataRegion::Us);
        let prod_client = DrataClient::new(&prod_config, &token).unwrap();

        // Hostname resolving to loopback (127.0.0.1) is refused BEFORE connecting to the listener.
        let rebind_url = format!(
            "https://127-0-0-1.rebind.invalid:{}/secret.pdf",
            mock_addr.port()
        );
        let loopback_err = prod_client
            .download_signed_artifact_with_lookup(
                &rebind_url,
                "/workspaces/1/evidence/1/artifacts/1",
                |_host, _port| async move { Ok(vec![mock_addr]) },
            )
            .await
            .err()
            .expect("hostname resolving to loopback must be rejected");
        assert!(matches!(
            loopback_err,
            DrataFetchError::InvalidResponse { .. }
        ));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "downloader must never connect when resolved IP is non-public"
        );

        // Hostnames resolving to metadata, CGNAT, benchmarking, IPv4-mapped CGNAT, or mixed
        // public + non-public sets are all rejected before connecting.
        for (label, addrs) in [
            (
                "metadata",
                vec![SocketAddr::new("169.254.169.254".parse().unwrap(), 443)],
            ),
            (
                "cgnat",
                vec![SocketAddr::new("100.64.0.1".parse().unwrap(), 443)],
            ),
            (
                "benchmarking",
                vec![SocketAddr::new("198.18.0.1".parse().unwrap(), 443)],
            ),
            (
                "ipv4-mapped-cgnat",
                vec![SocketAddr::new("::ffff:100.64.0.1".parse().unwrap(), 443)],
            ),
            (
                "mixed-public-and-private",
                vec![
                    SocketAddr::new("93.184.216.34".parse().unwrap(), 443),
                    SocketAddr::new("127.0.0.1".parse().unwrap(), 443),
                ],
            ),
        ] {
            let res = resolve_and_validate_download_url(
                "https://artifacts.storage.invalid/report.pdf",
                "/workspaces/1/evidence/1/artifacts/2",
                false,
                |_host, _port| async move { Ok(addrs) },
            )
            .await;
            assert!(
                matches!(res, Err(DrataFetchError::InvalidResponse { .. })),
                "expected DNS InvalidResponse rejection for {label}, got {res:?}"
            );
        }

        // Literal CGNAT, benchmarking, IPv4-mapped non-public IPs, and embedded credentials are
        // rejected in both production and loopback-test modes without invoking DNS lookup.
        for bad_url in [
            "https://user:pass@artifacts.storage.invalid/report.pdf",
            "https://user@artifacts.storage.invalid/report.pdf",
            "https://100.64.0.1/report.pdf",
            "https://198.18.0.1/report.pdf",
            "https://[::ffff:100.64.0.1]/report.pdf",
            "https://[::ffff:198.18.0.1]/report.pdf",
            "https://[::ffff:127.0.0.1]/report.pdf",
            "https://metadata.local/report.pdf",
        ] {
            for allow_loopback in [false, true] {
                let res = resolve_and_validate_download_url(
                    bad_url,
                    "/workspaces/1/evidence/1/artifacts/3",
                    allow_loopback,
                    |_host, _port| async move {
                        panic!("DNS lookup must not run for rejected URL {bad_url}");
                    },
                )
                .await;
                assert!(
                    matches!(res, Err(DrataFetchError::InvalidResponse { .. })),
                    "expected rejection for {bad_url} (allow_loopback={allow_loopback}), got {res:?}"
                );
            }
        }

        // Public DNS resolution returns pinned SocketAddrs for the validated host.
        let public_addr = SocketAddr::new("93.184.216.34".parse().unwrap(), 443);
        let validated = resolve_and_validate_download_url(
            "https://artifacts.storage.invalid/report.pdf",
            "/workspaces/1/evidence/1/artifacts/4",
            false,
            |_host, _port| async move { Ok(vec![public_addr]) },
        )
        .await
        .unwrap();
        assert_eq!(
            validated.pinned_addrs,
            Some(("artifacts.storage.invalid".to_owned(), vec![public_addr]))
        );

        // Pinning proof: `.invalid` never exists in system DNS, so fetching it succeeds ONLY
        // because `build_download_client` connects to the validated `resolve_to_addrs` address.
        let pinned_client =
            build_download_client(false, Some(("pinned-storage.invalid", &[mock_addr]))).unwrap();
        let resp = pinned_client
            .get(format!(
                "http://pinned-storage.invalid:{}/report.pdf",
                mock_addr.port()
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.bytes().await.unwrap().as_ref(),
            b"%PDF-1.7\n% pinned download\n"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // End-to-end pinned download path through `download_signed_artifact_with_lookup` on a
        // loopback client resolving `localhost` via the injected lookup seam.
        let local_config =
            DrataFetchConfig::with_base_url(&format!("http://{mock_addr}/public/v2")).unwrap();
        let local_client = DrataClient::new(&local_config, &token).unwrap();
        let outcome = local_client
            .download_signed_artifact_with_lookup(
                &format!("http://localhost:{}/report.pdf", mock_addr.port()),
                "/workspaces/1/evidence/1/artifacts/5",
                |_host, _port| async move { Ok(vec![mock_addr]) },
            )
            .await
            .unwrap();
        assert!(matches!(
            outcome,
            DownloadOutcome::Bytes(ref b) if b == b"%PDF-1.7\n% pinned download\n"
        ));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }
}
