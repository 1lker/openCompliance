//! GitLab REST API v4 read-only HTTP client with strict TLS verification, optional private CA
//! certificate trust for self-managed instances, production SSRF/IP validation with DNS-pinned
//! connections, streaming body caps under remaining deadlines, token self-inspection, strict
//! sequential offset pagination, tolerant REST v4 wire DTOs, and explicit error classification.

use std::{
    collections::BTreeSet,
    fmt,
    net::{IpAddr, SocketAddr},
};

use chrono::{DateTime, NaiveDate, Utc};
use reqwest::{
    Certificate, Client, Response, StatusCode,
    header::{self, HeaderMap, HeaderValue},
    redirect::Policy,
};
use ring::digest;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use tokio::time::Instant;
use url::{Host, Url};

use crate::{evidence_store::MAX_OBJECT_BYTES, secret_file};
use open_compliance_core::{http_defaults::REQUEST_TIMEOUT, net_guard::is_forbidden_server_ip};

/// Default SaaS GitLab base URL (`https://docs.gitlab.com/api/rest/`).
pub(crate) const DEFAULT_BASE_URL: &str = "https://gitlab.com";

/// Least-privilege read-only GitLab access token scope
/// (`https://docs.gitlab.com/security/tokens/access_token_scopes/`).
pub(crate) const REQUIRED_SCOPE: &str = "read_api";

/// Maximum items per REST offset-paginated page
/// (`https://docs.gitlab.com/api/rest/#offset-based-pagination` — default 20, max 100).
pub(crate) const MAX_PER_PAGE: usize = 100;

/// Maximum `approvals_required` value accepted by GitLab project approval rules
/// (`https://docs.gitlab.com/api/merge_request_approvals/#create-project-level-rule` — 0 to 100).
pub(crate) const MAX_APPROVALS_REQUIRED: u16 = 100;

/// Maximum documented GitLab personal/project/group access token lifetime in days: 365 days by
/// default, up to 400 days on Self-Managed GitLab 17.6+ with `buffered_token_expiration_limit`
/// (`https://docs.gitlab.com/administration/settings/account_and_limit_settings/#maximum-allowable-lifetime-for-access-tokens`).
pub(crate) const MAX_TOKEN_EXPIRY_WARNING_DAYS: i32 = 400;

/// Maximum response body size buffered from one GitLab REST call, matching the repository's shared
/// object/body cap (`evidence_store::MAX_OBJECT_BYTES`, 8 MiB, same as `github_transport.rs`).
const MAX_BODY_BYTES: usize = MAX_OBJECT_BYTES;

const MAX_TOKEN_LENGTH: usize = 512;
/// Keeps a token digest from equalling a digest made for another use.
const TOKEN_DIGEST_DOMAIN: &[u8] = b"gitlab-disconnected-token";
const MAX_CA_PEM_BYTES: usize = 256 * 1024;
const MAX_PAGES: usize = 1_000;
const MAX_ERROR_BODY_BYTES: usize = 4_096;
const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// A GitLab personal, project or group access token. Its value never prints or serializes, and its
/// heap buffer is zeroized with a volatile write + compiler fence on drop.
#[derive(PartialEq, Eq)]
pub struct AccessToken(String);

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken(..)")
    }
}

impl Drop for AccessToken {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl AccessToken {
    /// Parses a GitLab personal, project or group access token. Rejects blank, overly long, or
    /// non-ASCII-graphic tokens.
    pub fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        (!trimmed.is_empty()
            && trimmed.len() <= MAX_TOKEN_LENGTH
            && trimmed.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(trimmed.to_owned()))
    }

    pub(crate) fn sealable(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Digest that recognises this token again in `workspace` without keeping the token.
    pub(crate) fn digest(&self, workspace: &str) -> Vec<u8> {
        let mut context = digest::Context::new(&digest::SHA256);
        for part in [TOKEN_DIGEST_DOMAIN, workspace.as_bytes(), self.0.as_bytes()] {
            context.update(part);
            context.update(&[0]);
        }
        context.finish().as_ref().to_vec()
    }

    pub(crate) fn from_opened(bytes: &[u8]) -> Option<Self> {
        std::str::from_utf8(bytes).ok().and_then(Self::parse)
    }

    fn header_value(&self) -> Option<HeaderValue> {
        let mut value = HeaderValue::from_str(&self.0).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

/// Why a GitLab client configuration was refused before any network request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfigError {
    InvalidBaseUrl,
    ForbiddenAddress,
    DnsResolutionFailed,
    InvalidCaCertificate,
    ClientBuild,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidBaseUrl => "GitLab base URL must be a valid HTTPS origin",
            Self::ForbiddenAddress => {
                "GitLab base URL resolves to a loopback, unspecified, or link-local address"
            }
            Self::DnsResolutionFailed => "GitLab hostname could not be resolved",
            Self::InvalidCaCertificate => "private CA certificate must be valid PEM X.509 data",
            Self::ClientBuild => "GitLab HTTP client could not be constructed",
        })
    }
}

impl std::error::Error for ConfigError {}

/// Why a GitLab REST API call did not return a complete, usable answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SourceError {
    /// HTTP 401 or inactive/revoked token: token expired, revoked or refused.
    Authentication,
    /// HTTP 403 or token scope/role check failed: missing `read_api`, disallowed write scopes,
    /// or insufficient project role (e.g. Maintainer required for `/protected_branches`).
    ScopeDenied,
    /// HTTP 403/404 when reading a selected project: token cannot reach that project.
    ProjectUnreachable,
    /// The project has no branch of the name set as its production branch.
    BranchNotFound,
    /// Premium/Ultimate-only approval endpoint unavailable on GitLab Free or CE.
    PlanUnavailable,
    /// HTTP 429: GitLab rate limit reached.
    RateLimited,
    /// Offset pagination stopped early, skipped or repeated a page, or returned inconsistent headers.
    PaginationGap,
    /// Network, TLS certificate verification, timeout, DNS failure, or 5xx error.
    Unavailable,
    /// Malformed JSON or unexpected response shape.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

impl fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Authentication => "GitLab refused the connector token (expired or revoked)",
            Self::ScopeDenied => {
                "the GitLab token lacks required read_api scope or project role permission"
            }
            Self::ProjectUnreachable => {
                "the selected GitLab project is unreachable with this token"
            }
            Self::BranchNotFound => {
                "the branch set as the production branch does not exist in the project"
            }
            Self::PlanUnavailable => "approval rules not available on this plan",
            Self::RateLimited => "GitLab rate limited requests",
            Self::PaginationGap => "GitLab paginated listing did not finish",
            Self::Unavailable => "GitLab was unavailable or failed TLS verification",
            Self::InvalidResponse => "GitLab returned an unreadable response",
            Self::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            }
        })
    }
}

impl std::error::Error for SourceError {}

/// Returns `true` when `ip` is forbidden even in non-secure local/dev deployments (`secure == false`):
/// only loopback (`127.0.0.0/8`, `::1`) is exempted for local test fixtures; link-local / IMDS,
/// `0.0.0.0/8`, unspecified `::`, broadcast, multicast, NAT64, and SIIT/IPv4-mapped ranges stay
/// blocked.
pub(crate) fn is_forbidden_non_loopback_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return false;
    }
    is_forbidden_server_ip(ip)
}

/// Validates every resolved socket address for a production self-managed GitLab target.
#[cfg(test)]
pub(crate) fn validate_resolved_ips(addrs: &[SocketAddr]) -> Result<(), ConfigError> {
    validate_resolved_ips_for_mode(addrs, true)
}

pub(crate) fn validate_resolved_ips_for_mode(
    addrs: &[SocketAddr],
    secure: bool,
) -> Result<(), ConfigError> {
    if addrs.is_empty() {
        return Err(ConfigError::DnsResolutionFailed);
    }
    let forbidden = if secure {
        is_forbidden_server_ip
    } else {
        is_forbidden_non_loopback_ip
    };
    if addrs.iter().any(|addr| forbidden(addr.ip())) {
        return Err(ConfigError::ForbiddenAddress);
    }
    Ok(())
}

fn is_loopback_domain(domain: &str) -> bool {
    let lower = domain.trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost")
}

/// Validates and normalizes a GitLab base URL (`https://docs.gitlab.com/api/rest/`, relative URLs
/// per `https://docs.gitlab.com/install/relative_url/`).
///
/// When `secure` is `true` (production HTTPS deployment):
/// - Requires `https://`, no embedded credentials, query, fragment, or path traversal.
/// - Refuses loopback (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`,
///   `::`), and link-local/IMDS (`169.254.0.0/16`, `fe80::/10`) hosts.
/// - Allows private RFC 1918 and IPv6 ULA network addresses for self-managed GitLab.
///
/// When `secure` is `false` (local test/dev deployments):
/// - Accepts `https://` origins and loopback `http://` fixtures while keeping strict URL checks.
pub(crate) fn normalize_base_url(raw: &str, secure: bool) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2_048
        || trimmed.chars().any(char::is_control)
        || trimmed.contains('\\')
    {
        return Err(ConfigError::InvalidBaseUrl);
    }
    // Inspect raw path segments BEFORE `Url::parse` normalizes away dot-segments (`/./`, `/../`)
    // or duplicate slashes (`//`), so traversal inputs are always refused explicitly.
    if let Some((_, after_scheme)) = trimmed.split_once("://")
        && let Some(path_start) = after_scheme.find('/')
    {
        let path_only = after_scheme[path_start..]
            .split(['?', '#'])
            .next()
            .unwrap_or_default();
        if path_only != "/" {
            let stripped = path_only.strip_prefix('/').unwrap_or(path_only);
            let stripped = stripped.strip_suffix('/').unwrap_or(stripped);
            for segment in stripped.split('/') {
                let lower = segment.to_ascii_lowercase();
                if segment.is_empty()
                    || segment == "."
                    || segment == ".."
                    || lower.contains("%2e")
                    || lower.contains("%2f")
                    || lower.contains("%5c")
                {
                    return Err(ConfigError::InvalidBaseUrl);
                }
            }
        }
    }
    let parsed = Url::parse(trimmed).map_err(|_| ConfigError::InvalidBaseUrl)?;
    let Some(host) = parsed.host() else {
        return Err(ConfigError::InvalidBaseUrl);
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(ConfigError::InvalidBaseUrl);
    }

    // Validate optional relative URL path prefix (`https://docs.gitlab.com/install/relative_url/`):
    // no dot segments, no duplicate slashes, no percent-encoded traversal.
    let raw_path = parsed.path();
    if raw_path != "/" && !raw_path.is_empty() {
        let stripped = raw_path.strip_prefix('/').unwrap_or(raw_path);
        let stripped = stripped.strip_suffix('/').unwrap_or(stripped);
        for segment in stripped.split('/') {
            let lower = segment.to_ascii_lowercase();
            if segment.is_empty()
                || segment == "."
                || segment == ".."
                || lower.contains("%2e")
                || lower.contains("%2f")
                || lower.contains("%5c")
                || !segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            {
                return Err(ConfigError::InvalidBaseUrl);
            }
        }
    }

    if secure {
        if parsed.scheme() != "https" {
            return Err(ConfigError::InvalidBaseUrl);
        }
        match host {
            Host::Domain(domain) => {
                if domain.is_empty() || is_loopback_domain(domain) {
                    return Err(ConfigError::ForbiddenAddress);
                }
                if let Ok(ip) = domain.parse::<IpAddr>()
                    && is_forbidden_server_ip(ip)
                {
                    return Err(ConfigError::ForbiddenAddress);
                }
            }
            Host::Ipv4(ip) => {
                if is_forbidden_server_ip(IpAddr::V4(ip)) {
                    return Err(ConfigError::ForbiddenAddress);
                }
            }
            Host::Ipv6(ip) => {
                if is_forbidden_server_ip(IpAddr::V6(ip)) {
                    return Err(ConfigError::ForbiddenAddress);
                }
            }
        }
    } else {
        if parsed.scheme() != "https" && parsed.scheme() != "http" {
            return Err(ConfigError::InvalidBaseUrl);
        }
        // Even when `secure == false`, only loopback is exempted; IMDS/link-local, unspecified /
        // `0.0.0.0/8`, NAT64, and SIIT addresses remain forbidden regardless of http/https.
        match host {
            Host::Domain(domain) => {
                if domain.is_empty() {
                    return Err(ConfigError::InvalidBaseUrl);
                }
                if let Ok(ip) = domain.parse::<IpAddr>()
                    && is_forbidden_non_loopback_ip(ip)
                {
                    return Err(ConfigError::ForbiddenAddress);
                }
            }
            Host::Ipv4(ip) => {
                if is_forbidden_non_loopback_ip(IpAddr::V4(ip)) {
                    return Err(ConfigError::ForbiddenAddress);
                }
            }
            Host::Ipv6(ip) => {
                if is_forbidden_non_loopback_ip(IpAddr::V6(ip)) {
                    return Err(ConfigError::ForbiddenAddress);
                }
            }
        }
        let is_loopback = match host {
            Host::Domain(domain) => is_loopback_domain(domain),
            Host::Ipv4(ip) => ip.is_loopback(),
            Host::Ipv6(ip) => ip.is_loopback(),
        };
        let scheme_ok = parsed.scheme() == "https" || (parsed.scheme() == "http" && is_loopback);
        if !scheme_ok {
            return Err(ConfigError::InvalidBaseUrl);
        }
    }

    let normalized = parsed.as_str().trim_end_matches('/').to_owned();
    Ok(normalized)
}

/// Parses one or more X.509 certificates from a PEM bundle for private-CA trust on self-managed
/// GitLab instances. Skips standard `#` comments and OpenSSL certificate attribute/issuer headers
/// between blocks while rejecting empty input, non-PEM garbage, truncated blocks, or oversized
/// bundles.
pub(crate) fn parse_ca_cert_pem(pem: &str) -> Result<Vec<Certificate>, ConfigError> {
    if pem.len() > MAX_CA_PEM_BYTES {
        return Err(ConfigError::InvalidCaCertificate);
    }
    if pem.trim().is_empty() {
        return Err(ConfigError::InvalidCaCertificate);
    }
    let mut certificates = Vec::new();
    let mut in_block = false;
    let mut in_bag_attributes = false;
    let mut current_block = String::new();

    for raw_line in pem.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if in_block {
            current_block.push_str(line);
            current_block.push('\n');
            if trimmed == PEM_END {
                let cert = Certificate::from_pem(current_block.as_bytes())
                    .map_err(|_| ConfigError::InvalidCaCertificate)?;
                certificates.push(cert);
                current_block.clear();
                in_block = false;
            }
            continue;
        }
        if trimmed.is_empty() {
            in_bag_attributes = false;
            continue;
        }
        if trimmed == PEM_BEGIN {
            in_bag_attributes = false;
            in_block = true;
            current_block.clear();
            current_block.push_str(PEM_BEGIN);
            current_block.push('\n');
            continue;
        }
        if is_pem_metadata_line(line, trimmed, in_bag_attributes) {
            if matches!(trimmed, "Bag Attributes" | "Key Attributes") {
                in_bag_attributes = true;
            }
            continue;
        }
        return Err(ConfigError::InvalidCaCertificate);
    }

    if in_block || certificates.is_empty() {
        return Err(ConfigError::InvalidCaCertificate);
    }
    Ok(certificates)
}

fn is_pem_metadata_line(raw_line: &str, trimmed: &str, in_bag_attributes: bool) -> bool {
    if trimmed.starts_with('#') {
        return true;
    }
    if matches!(trimmed, "Bag Attributes" | "Key Attributes") {
        return true;
    }
    if in_bag_attributes && (raw_line.starts_with(' ') || raw_line.starts_with('\t')) {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("subject=")
        || lower.starts_with("issuer=")
        || lower.starts_with("friendlyname:")
        || lower.starts_with("localkeyid:")
}

/// GitLab REST API v4 client. TLS certificate verification is always enabled.
#[derive(Clone)]
pub(crate) struct GitLabClient {
    base_url: String,
    base_url_parsed: Url,
    origin: String,
    http: Client,
}

impl fmt::Debug for GitLabClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GitLabClient")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl GitLabClient {
    /// Validates `base_url` (including DNS resolution and IP pinning against loopback, unspecified,
    /// and link-local/IMDS addresses when `secure` is `true`) and constructs a read-only GitLab
    /// HTTP client with strict TLS verification and optional private CA trust.
    pub(crate) async fn connect_validated(
        base_url: &str,
        ca_cert_pem: Option<&str>,
        secure: bool,
    ) -> Result<Self, ConfigError> {
        let normalized = normalize_base_url(base_url, secure)?;
        let parsed = Url::parse(&normalized).map_err(|_| ConfigError::InvalidBaseUrl)?;
        let origin = parsed.origin().ascii_serialization();

        let mut builder = Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .https_only(secure)
            .user_agent("open-compliance-gitlab/1");

        if let Some(Host::Domain(domain)) = parsed.host()
            && (secure || !is_loopback_domain(domain))
        {
            let port = parsed.port_or_known_default().unwrap_or(443);
            let addrs: Vec<SocketAddr> =
                tokio::time::timeout(REQUEST_TIMEOUT, tokio::net::lookup_host((domain, port)))
                    .await
                    .map_err(|_| ConfigError::DnsResolutionFailed)?
                    .map_err(|_| ConfigError::DnsResolutionFailed)?
                    .collect();
            validate_resolved_ips_for_mode(&addrs, secure)?;
            // Pin the exact validated addresses so DNS rebinding cannot redirect the connection.
            builder = builder.resolve_to_addrs(domain, &addrs);
        }

        if let Some(pem) = ca_cert_pem {
            for cert in parse_ca_cert_pem(pem)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        let http = builder.build().map_err(|_| ConfigError::ClientBuild)?;
        Ok(Self {
            base_url: normalized,
            base_url_parsed: parsed,
            origin,
            http,
        })
    }

    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Builds a GitLab REST v4 URL with every path segment percent-encoded through
    /// `url::PathSegmentsMut` so no segment can inject `/`, `?`, `#`, or `..`.
    fn api_url(&self, segments: &[&str]) -> Result<Url, SourceError> {
        let mut url = self.base_url_parsed.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| SourceError::InvalidResponse)?;
            path.pop_if_empty();
            path.extend(["api", "v4"]);
            path.extend(segments.iter().copied());
        }
        Ok(url)
    }

    /// Inspects the caller's own token metadata without admin privileges
    /// (`GET /api/v4/personal_access_tokens/self`,
    /// `https://docs.gitlab.com/api/personal_access_tokens/#self-inform`).
    pub(crate) async fn inspect_token(
        &self,
        token: &AccessToken,
        deadline: Option<Instant>,
    ) -> Result<TokenMetadata, SourceError> {
        let url = self.api_url(&["personal_access_tokens", "self"])?;
        let raw: RawTokenSelf = self
            .get_json(token, url, EndpointKind::General, deadline)
            .await?;
        if raw.revoked || !raw.active {
            return Err(SourceError::Authentication);
        }
        let expires_at = match raw.expires_at.as_deref() {
            Some(value) if !value.trim().is_empty() => {
                Some(parse_gitlab_expiry(value).ok_or(SourceError::InvalidResponse)?)
            }
            _ => None,
        };
        let mut scopes: Vec<String> = raw
            .scopes
            .into_iter()
            .map(|scope| scope.trim().to_owned())
            .filter(|scope| !scope.is_empty())
            .collect();
        scopes.sort();
        scopes.dedup();
        Ok(TokenMetadata {
            name: raw.name,
            scopes,
            expires_at,
        })
    }

    /// Lists projects accessible to the token
    /// (`GET /api/v4/projects?membership=true`, `https://docs.gitlab.com/api/projects/#list-all-projects`).
    pub(crate) async fn list_projects(
        &self,
        token: &AccessToken,
        deadline: Option<Instant>,
    ) -> Listing<GitLabProject> {
        let query = vec![("membership", "true".to_owned())];
        let raw: Listing<RawProject> = self
            .get_paginated(
                token,
                &["projects"],
                &query,
                EndpointKind::General,
                deadline,
            )
            .await;
        Listing {
            items: raw.items.into_iter().map(GitLabProject::from).collect(),
            error: raw.error,
        }
    }

    /// Reads one project by immutable numeric ID
    /// (`GET /api/v4/projects/:id`, `https://docs.gitlab.com/api/projects/#get-a-single-project`).
    pub(crate) async fn get_project(
        &self,
        token: &AccessToken,
        project_id: i64,
        deadline: Option<Instant>,
    ) -> Result<GitLabProject, SourceError> {
        if project_id <= 0 {
            return Err(SourceError::ProjectUnreachable);
        }
        let id = project_id.to_string();
        let url = self.api_url(&["projects", &id])?;
        let raw: RawProject = self
            .get_json(token, url, EndpointKind::Project, deadline)
            .await?;
        Ok(GitLabProject::from(raw))
    }

    /// Direct and inherited project members, including members from invited groups.
    /// https://docs.gitlab.com/api/project_members/
    async fn project_members<T: DeserializeOwned>(
        &self,
        token: &AccessToken,
        project_id: i64,
        deadline: Option<Instant>,
    ) -> Listing<T> {
        if project_id <= 0 {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::ProjectUnreachable),
            };
        }
        self.get_paginated(
            token,
            &["projects", &project_id.to_string(), "members", "all"],
            &[],
            EndpointKind::Project,
            deadline,
        )
        .await
    }

    /// Retrospective approvals still need identities that have since been blocked.
    pub(crate) async fn list_project_members(
        &self,
        token: &AccessToken,
        project_id: i64,
        deadline: Option<Instant>,
    ) -> Listing<GitLabActor> {
        let raw: Listing<RawUserBasic> = self.project_members(token, project_id, deadline).await;
        Listing {
            items: raw.items.into_iter().map(GitLabActor::from).collect(),
            error: raw.error,
        }
    }

    /// Only an active user can supply current access. Require state on every row
    /// and reject partial pages before filtering the complete membership list.
    pub(crate) async fn active_project_members(
        &self,
        token: &AccessToken,
        project_id: i64,
        deadline: Instant,
    ) -> Option<Vec<GitLabActor>> {
        #[derive(Deserialize)]
        struct Member {
            state: String,
            #[serde(flatten)]
            user: RawUserBasic,
        }
        let raw: Listing<Member> = self
            .project_members(token, project_id, Some(deadline))
            .await;
        if raw.error.is_some() {
            return None;
        }
        Some(
            raw.items
                .into_iter()
                .filter(|member| member.state == "active")
                .map(|member| GitLabActor::from(member.user))
                .collect(),
        )
    }

    /// Reads the IID of the most recently updated merge request in any state on `project_id`
    /// (`GET /api/v4/projects/:id/merge_requests?per_page=1&page=1&order_by=updated_at&sort=desc`,
    /// `https://docs.gitlab.com/api/merge_requests/#list-project-merge-requests`). Used to probe
    /// `merge_request_approvers_available` when a window has 0 merged MRs and project tier
    /// availability is not yet known.
    pub(crate) async fn latest_merge_request_iid(
        &self,
        token: &AccessToken,
        project_id: i64,
        deadline: Option<Instant>,
    ) -> Result<Option<i64>, SourceError> {
        if project_id <= 0 {
            return Err(SourceError::ProjectUnreachable);
        }
        let id = project_id.to_string();
        let mut url = self.api_url(&["projects", &id, "merge_requests"])?;
        url.query_pairs_mut()
            .append_pair("per_page", "1")
            .append_pair("page", "1")
            .append_pair("order_by", "updated_at")
            .append_pair("sort", "desc");
        let raw: Vec<RawMrIidOnly> = self
            .get_json(token, url, EndpointKind::Project, deadline)
            .await?;
        Ok(raw.into_iter().map(|mr| mr.iid).find(|&iid| iid > 0))
    }

    /// Lists merge requests merged into `target_branch` updated at or after `window_from`
    /// (`GET /api/v4/projects/:id/merge_requests`, `https://docs.gitlab.com/api/merge_requests/#list-project-merge-requests`).
    /// Callers filter `merged_at` strictly to `[from, until)`.
    ///
    /// Ordered by creation, which never changes. In the order of the last update, a comment on a
    /// merge request already read moves it to the end and another one onto a page already read,
    /// so that one is never seen. One that enters the listing meanwhile only repeats a row.
    ///
    /// An empty listing only means something for a branch that exists: GitLab answers a misspelled
    /// one with an empty list too, so the branch is looked up then.
    pub(crate) async fn list_merged_merge_requests(
        &self,
        token: &AccessToken,
        project_id: i64,
        target_branch: &str,
        window_from: DateTime<Utc>,
        deadline: Option<Instant>,
    ) -> Listing<GitLabMergeRequest> {
        if project_id <= 0 {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::ProjectUnreachable),
            };
        }
        let id = project_id.to_string();
        let query = vec![
            ("state", "merged".to_owned()),
            ("target_branch", target_branch.to_owned()),
            ("updated_after", window_from.to_rfc3339()),
            ("order_by", "created_at".to_owned()),
            ("sort", "asc".to_owned()),
        ];
        let raw: Listing<RawMergeRequest> = self
            .get_counted(
                token,
                &["projects", &id, "merge_requests"],
                &query,
                EndpointKind::Project,
                deadline,
                Some(|read: &Vec<RawMergeRequest>| {
                    read.iter().map(|mr| mr.iid).collect::<BTreeSet<_>>().len()
                }),
            )
            .await;
        let mut error = raw.error;
        if raw.items.is_empty() && error.is_none() {
            error = self
                .require_branch(token, &id, target_branch, deadline)
                .await
                .err();
        }
        let mut seen = BTreeSet::new();
        Listing {
            items: raw
                .items
                .into_iter()
                .filter(|mr| seen.insert(mr.iid))
                .map(GitLabMergeRequest::from)
                .collect(),
            error,
        }
    }

    /// Fails unless the project has the branch
    /// (`GET /api/v4/projects/:id/repository/branches/:branch`,
    /// `https://docs.gitlab.com/api/branches/#get-single-repository-branch`).
    async fn require_branch(
        &self,
        token: &AccessToken,
        project_id: &str,
        branch: &str,
        deadline: Option<Instant>,
    ) -> Result<(), SourceError> {
        let url = self.api_url(&["projects", project_id, "repository", "branches", branch])?;
        self.send_get(token, url, EndpointKind::Branch, deadline)
            .await
            .map(|_| ())
    }

    /// Reads merge request approvals (available on all tiers including Free:
    /// `GET /api/v4/projects/:id/merge_requests/:iid/approvals`,
    /// `https://docs.gitlab.com/api/merge_request_approvals/#get-configuration-1`).
    pub(crate) async fn merge_request_approvals(
        &self,
        token: &AccessToken,
        project_id: i64,
        mr_iid: i64,
        deadline: Option<Instant>,
    ) -> Result<GitLabMrApprovals, SourceError> {
        if project_id <= 0 || mr_iid <= 0 {
            return Err(SourceError::InvalidResponse);
        }
        let pid = project_id.to_string();
        let iid = mr_iid.to_string();
        let url = self.api_url(&["projects", &pid, "merge_requests", &iid, "approvals"])?;
        let raw: RawMrApprovals = self
            .get_json(token, url, EndpointKind::Project, deadline)
            .await?;
        Ok(GitLabMrApprovals::from(raw))
    }

    /// Reads Premium/Ultimate MR approval state
    /// (`GET /api/v4/projects/:id/merge_requests/:iid/approval_state`,
    /// `https://docs.gitlab.com/api/merge_request_approvals/#get-the-approval-state-of-merge-requests`).
    pub(crate) async fn merge_request_approval_state(
        &self,
        token: &AccessToken,
        project_id: i64,
        mr_iid: i64,
        deadline: Option<Instant>,
    ) -> Result<GitLabMrApprovalState, SourceError> {
        if project_id <= 0 || mr_iid <= 0 {
            return Err(SourceError::InvalidResponse);
        }
        let pid = project_id.to_string();
        let iid = mr_iid.to_string();
        let url = self.api_url(&["projects", &pid, "merge_requests", &iid, "approval_state"])?;
        let raw: RawMrApprovalState = self
            .get_json(token, url, EndpointKind::ApprovalFeature, deadline)
            .await?;
        Ok(GitLabMrApprovalState {
            approval_rules_overwritten: raw.approval_rules_overwritten,
        })
    }

    /// Lists server-side merge request diff versions (`head_commit_sha` + server-recorded push
    /// `created_at`) for push-vs-approval timing verification
    /// (`GET /api/v4/projects/:id/merge_requests/:iid/versions`,
    /// `https://docs.gitlab.com/api/merge_requests/#get-mr-diff-versions`).
    pub(crate) async fn merge_request_versions(
        &self,
        token: &AccessToken,
        project_id: i64,
        mr_iid: i64,
        deadline: Option<Instant>,
    ) -> Listing<GitLabMrVersion> {
        if project_id <= 0 || mr_iid <= 0 {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::InvalidResponse),
            };
        }
        let pid = project_id.to_string();
        let iid = mr_iid.to_string();
        let raw: Listing<RawMrVersion> = self
            .get_paginated(
                token,
                &["projects", &pid, "merge_requests", &iid, "versions"],
                &[],
                EndpointKind::Project,
                deadline,
            )
            .await;
        Listing {
            items: raw.items.into_iter().map(GitLabMrVersion::from).collect(),
            error: raw.error,
        }
    }

    /// Lists server-recorded system activity notes on a merge request (approval timestamps on CE /
    /// Free and unapprove/reset events:
    /// `GET /api/v4/projects/:id/merge_requests/:iid/notes?activity_filter=only_activity`,
    /// `https://docs.gitlab.com/api/notes/#list-all-merge-request-notes`).
    pub(crate) async fn merge_request_system_notes(
        &self,
        token: &AccessToken,
        project_id: i64,
        mr_iid: i64,
        deadline: Option<Instant>,
    ) -> Listing<GitLabMrNote> {
        if project_id <= 0 || mr_iid <= 0 {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::InvalidResponse),
            };
        }
        let pid = project_id.to_string();
        let iid = mr_iid.to_string();
        let query = vec![
            ("activity_filter", "only_activity".to_owned()),
            ("order_by", "created_at".to_owned()),
            ("sort", "asc".to_owned()),
        ];
        let raw: Listing<RawMrNote> = self
            .get_counted(
                token,
                &["projects", &pid, "merge_requests", &iid, "notes"],
                &query,
                EndpointKind::Project,
                deadline,
                // GitLab counts the notes before it leaves out those the token may not read, such
                // as a mention in a private project, so its total proves nothing here.
                None,
            )
            .await;
        Listing {
            items: raw.items.into_iter().map(GitLabMrNote::from).collect(),
            error: raw.error,
        }
    }

    /// Reads project-level merge request approval configuration (Premium/Ultimate only:
    /// `GET /api/v4/projects/:id/approvals`,
    /// `https://docs.gitlab.com/api/merge_request_approvals/#get-configuration`).
    pub(crate) async fn project_approvals(
        &self,
        token: &AccessToken,
        project_id: i64,
        deadline: Option<Instant>,
    ) -> Result<GitLabProjectApprovals, SourceError> {
        if project_id <= 0 {
            return Err(SourceError::ProjectUnreachable);
        }
        let pid = project_id.to_string();
        let url = self.api_url(&["projects", &pid, "approvals"])?;
        let raw: RawProjectApprovals = self
            .get_json(token, url, EndpointKind::ApprovalFeature, deadline)
            .await?;
        Ok(GitLabProjectApprovals::from(raw))
    }

    /// Lists project-level approval rules (Premium/Ultimate only:
    /// `GET /api/v4/projects/:id/approval_rules`,
    /// `https://docs.gitlab.com/api/merge_request_approvals/#get-project-level-rules`).
    pub(crate) async fn project_approval_rules(
        &self,
        token: &AccessToken,
        project_id: i64,
        deadline: Option<Instant>,
    ) -> Listing<GitLabApprovalRule> {
        if project_id <= 0 {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::ProjectUnreachable),
            };
        }
        let pid = project_id.to_string();
        let raw: Listing<RawApprovalRule> = self
            .get_paginated(
                token,
                &["projects", &pid, "approval_rules"],
                &[],
                EndpointKind::ApprovalFeature,
                deadline,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(GitLabApprovalRule::from)
                .collect(),
            error: raw.error,
        }
    }

    /// Lists protected branches of a project (all tiers; requires at least the **Maintainer** role:
    /// `GET /api/v4/projects/:id/protected_branches`,
    /// `https://docs.gitlab.com/api/protected_branches/#list-protected-branches`).
    pub(crate) async fn project_protected_branches(
        &self,
        token: &AccessToken,
        project_id: i64,
        deadline: Option<Instant>,
    ) -> Listing<GitLabProtectedBranch> {
        if project_id <= 0 {
            return Listing {
                items: Vec::new(),
                error: Some(SourceError::ProjectUnreachable),
            };
        }
        let pid = project_id.to_string();
        let raw: Listing<RawProtectedBranch> = self
            .get_paginated(
                token,
                &["projects", &pid, "protected_branches"],
                &[],
                EndpointKind::ProtectedBranches,
                deadline,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(GitLabProtectedBranch::from)
                .collect(),
            error: raw.error,
        }
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        token: &AccessToken,
        url: Url,
        kind: EndpointKind,
        deadline: Option<Instant>,
    ) -> Result<T, SourceError> {
        let (body, _headers) = self.send_get(token, url, kind, deadline).await?;
        serde_json::from_slice(&body).map_err(|_| SourceError::InvalidResponse)
    }

    async fn get_paginated<T: DeserializeOwned>(
        &self,
        token: &AccessToken,
        segments: &[&str],
        extra_query: &[(&str, String)],
        kind: EndpointKind,
        deadline: Option<Instant>,
    ) -> Listing<T> {
        self.get_counted(token, segments, extra_query, kind, deadline, Some(Vec::len))
            .await
    }

    /// Lists every page and compares what `count` finds with the largest total GitLab stated
    /// (`x-total`, left out above 10,000 records). A record deleted between two pages moves one
    /// not read yet onto a page already read, and the number of pages may stay the same.
    async fn get_counted<T: DeserializeOwned>(
        &self,
        token: &AccessToken,
        segments: &[&str],
        extra_query: &[(&str, String)],
        kind: EndpointKind,
        deadline: Option<Instant>,
        count: Option<fn(&Vec<T>) -> usize>,
    ) -> Listing<T> {
        let mut stated_total: Option<usize> = None;
        let mut items = Vec::new();
        let mut page: usize = 1;
        loop {
            let mut url = match self.api_url(segments) {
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
                pairs.append_pair("per_page", &MAX_PER_PAGE.to_string());
                pairs.append_pair("page", &page.to_string());
            }
            let (body, headers) = match self.send_get(token, url, kind, deadline).await {
                Ok(response) => response,
                Err(error) => {
                    // A failure after at least one page was read is an unfinished listing unless
                    // it carries a more specific auth/rate/plan/scope classification.
                    let classified = if !items.is_empty()
                        && matches!(
                            error,
                            SourceError::Unavailable | SourceError::InvalidResponse
                        ) {
                        SourceError::PaginationGap
                    } else {
                        error
                    };
                    return Listing {
                        items,
                        error: Some(classified),
                    };
                }
            };
            let page_items: Vec<T> = match serde_json::from_slice(&body) {
                Ok(page_items) => page_items,
                Err(_) => {
                    let error = if items.is_empty() {
                        SourceError::InvalidResponse
                    } else {
                        SourceError::PaginationGap
                    };
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
            };
            items.extend(page_items);
            stated_total = stated_total.max(
                headers
                    .get("x-total")
                    .and_then(|value| value.to_str().ok()?.trim().parse().ok()),
            );

            match next_page_number(&headers, &self.origin, page) {
                Ok(Some(next)) if next <= MAX_PAGES => page = next,
                Ok(Some(_)) => {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
                Ok(None) => {
                    let missed = count
                        .zip(stated_total)
                        .is_some_and(|(count, total)| count(&items) < total);
                    return Listing {
                        items,
                        error: missed.then_some(SourceError::PaginationGap),
                    };
                }
                Err(()) => {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
            }
        }
    }

    async fn send_get(
        &self,
        token: &AccessToken,
        url: Url,
        kind: EndpointKind,
        deadline: Option<Instant>,
    ) -> Result<(Vec<u8>, HeaderMap), SourceError> {
        let token_header = token.header_value().ok_or(SourceError::Authentication)?;
        let request = self
            .http
            .get(url)
            .header("PRIVATE-TOKEN", token_header)
            .header(header::ACCEPT, "application/json");
        let send = request.send();
        let response = match deadline {
            Some(limit) => {
                if limit <= Instant::now() {
                    return Err(SourceError::Unavailable);
                }
                tokio::time::timeout_at(limit, send)
                    .await
                    .map_err(|_| SourceError::Unavailable)?
                    .map_err(|_| SourceError::Unavailable)?
            }
            None => send.await.map_err(|_| SourceError::Unavailable)?,
        };
        let status = response.status();
        let headers = response.headers().clone();
        if status.is_success() {
            let bytes = read_capped_body(response, MAX_BODY_BYTES, deadline, false).await?;
            return Ok((bytes, headers));
        }
        let body_text = read_capped_body(response, MAX_ERROR_BODY_BYTES, deadline, true)
            .await
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default();
        Err(classify_http_error(status, &body_text, kind))
    }
}

/// Streams a response body in chunks under `deadline` with a hard byte cap (`max_bytes`).
/// When `truncate` is `false`, exceeding the effective limit fails with
/// `SourceError::ResponseTooLarge`; when `truncate` is `true` (error diagnostics), streaming stops
/// once `min(deployment_limit, max_bytes)` are read.
async fn read_capped_body(
    response: Response,
    max_bytes: usize,
    deadline: Option<Instant>,
    truncate: bool,
) -> Result<Vec<u8>, SourceError> {
    let result = if truncate {
        open_compliance_core::connector_response_limit::read_response_prefix(
            response, deadline, max_bytes,
        )
        .await
    } else {
        open_compliance_core::connector_response_limit::read_response_body(
            response,
            deadline,
            Some(max_bytes),
        )
        .await
    };
    match result {
        Ok(bytes) => Ok(bytes),
        Err(open_compliance_core::connector_response_limit::BodyReadError::TooLarge) => {
            Err(SourceError::ResponseTooLarge)
        }
        Err(
            open_compliance_core::connector_response_limit::BodyReadError::TimedOut
            | open_compliance_core::connector_response_limit::BodyReadError::Transport,
        ) => Err(SourceError::Unavailable),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EndpointKind {
    General,
    Project,
    Branch,
    ProtectedBranches,
    ApprovalFeature,
}

/// Classifies GitLab REST v4 HTTP error responses by endpoint semantics:
/// - `401` -> `Authentication`
/// - `429` -> `RateLimited`
/// - `403` `insufficient_scope` -> `ScopeDenied`
/// - `403` on `/protected_branches` -> `ScopeDenied` (Maintainer role required per
///   `https://docs.gitlab.com/api/protected_branches/#list-protected-branches`, never
///   `ProjectUnreachable`)
/// - `403`/`404` on Premium/Ultimate approval endpoints -> `PlanUnavailable` for plan/license
///   errors and GitLab's standard bare Grape `403 {"message":"403 Forbidden"}` tier gate
///   (`https://docs.gitlab.com/api/merge_request_approvals/`), refined by project MR feature flags
///   when available.
fn classify_http_error(status: StatusCode, body: &str, kind: EndpointKind) -> SourceError {
    let lower = body.to_ascii_lowercase();
    match status {
        StatusCode::UNAUTHORIZED => SourceError::Authentication,
        StatusCode::TOO_MANY_REQUESTS => SourceError::RateLimited,
        StatusCode::FORBIDDEN => {
            if lower.contains("insufficient_scope") {
                return SourceError::ScopeDenied;
            }
            match kind {
                EndpointKind::ApprovalFeature => {
                    if looks_like_plan_limit(&lower) || is_bare_grape_forbidden(body) {
                        SourceError::PlanUnavailable
                    } else {
                        SourceError::ScopeDenied
                    }
                }
                EndpointKind::ProtectedBranches | EndpointKind::Branch | EndpointKind::General => {
                    SourceError::ScopeDenied
                }
                EndpointKind::Project => SourceError::ProjectUnreachable,
            }
        }
        StatusCode::NOT_FOUND => match kind {
            EndpointKind::ApprovalFeature => SourceError::PlanUnavailable,
            EndpointKind::Project | EndpointKind::ProtectedBranches => {
                SourceError::ProjectUnreachable
            }
            EndpointKind::Branch => SourceError::BranchNotFound,
            EndpointKind::General => SourceError::Unavailable,
        },
        _ => SourceError::Unavailable,
    }
}

fn looks_like_plan_limit(lower_body: &str) -> bool {
    [
        "plan",
        "tier",
        "licens",
        "licenc",
        "premium",
        "ultimate",
        "subscription",
        "paid",
        "not available",
        "feature is not available",
        "upgrade",
    ]
    .iter()
    .any(|needle| lower_body.contains(needle))
}

/// Detects GitLab Grape's standard bare 403 tier-gating response (`{"message":"403 Forbidden"}`
/// or empty body) emitted on GitLab.com Free for Premium/Ultimate-only approval endpoints.
fn is_bare_grape_forbidden(body: &str) -> bool {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return false;
    };
    let Some(obj) = parsed.as_object() else {
        return false;
    };
    obj.len() == 1
        && obj
            .get("message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|msg| {
                let norm = msg.trim().to_ascii_lowercase();
                norm == "403 forbidden" || norm == "forbidden"
            })
}

/// Parses GitLab's `x-next-page`, `x-total-pages` and `Link` (`rel="next"`) headers
/// (`https://docs.gitlab.com/api/rest/#offset-based-pagination`).
/// Enforces strictly sequential pagination (`next == current_page + 1`) and same-origin `Link`
/// URLs. Returns `Ok(None)` only when pagination genuinely reached the final page, and `Err(())`
/// on malformed, skipped, cyclic, cross-origin, conflicting, or prematurely terminated headers.
pub(crate) fn next_page_number(
    headers: &HeaderMap,
    expected_origin: &str,
    current_page: usize,
) -> Result<Option<usize>, ()> {
    let expected_next = current_page.checked_add(1).ok_or(())?;
    let total_pages = match headers.get("x-total-pages") {
        Some(value) => {
            let text = value.to_str().map_err(|_| ())?.trim();
            if text.is_empty() {
                None
            } else {
                Some(text.parse::<usize>().map_err(|_| ())?)
            }
        }
        None => None,
    };

    let next_from_header = match headers.get("x-next-page") {
        Some(value) => {
            let text = value.to_str().map_err(|_| ())?.trim();
            if text.is_empty() {
                None
            } else {
                let next = text.parse::<usize>().map_err(|_| ())?;
                if next != expected_next {
                    return Err(());
                }
                Some(next)
            }
        }
        None => None,
    };

    let next_from_link = match link_next_page(headers, expected_origin)? {
        Some(next) => {
            if next != expected_next {
                return Err(());
            }
            Some(next)
        }
        None => None,
    };

    if let (Some(h), Some(l)) = (next_from_header, next_from_link)
        && h != l
    {
        return Err(());
    }

    if let Some(next) = next_from_header.or(next_from_link) {
        return Ok(Some(next));
    }

    if let Some(total) = total_pages
        && current_page < total
    {
        return Err(());
    }

    Ok(None)
}

pub(crate) fn link_next_page(
    headers: &HeaderMap,
    expected_origin: &str,
) -> Result<Option<usize>, ()> {
    for header_value in headers.get_all(header::LINK) {
        let text = header_value.to_str().map_err(|_| ())?;
        for part in text.split(',') {
            let mut segments = part.trim().split(';');
            let Some(url_part) = segments.next().map(str::trim) else {
                continue;
            };
            let is_next = segments.any(|param| {
                let param = param.trim();
                param.eq_ignore_ascii_case("rel=\"next\"") || param.eq_ignore_ascii_case("rel=next")
            });
            if !is_next {
                continue;
            }
            let Some(raw_url) = url_part.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
                return Err(());
            };
            let parsed = Url::parse(raw_url).map_err(|_| ())?;
            if parsed.origin().ascii_serialization() != expected_origin {
                return Err(());
            }
            let page = parsed
                .query_pairs()
                .find_map(|(k, v)| (k == "page").then(|| v.parse::<usize>().ok())?)
                .ok_or(())?;
            return Ok(Some(page));
        }
    }
    Ok(None)
}

/// Parses GitLab's `expires_at` field (`YYYY-MM-DD` or RFC 3339 timestamp).
/// Date-only values map conservatively to `00:00:00Z` on that UTC date.
pub(crate) fn parse_gitlab_expiry(value: &str) -> Option<DateTime<Utc>> {
    let trimmed = value.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    let date = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").ok()?;
    let naive = date.and_hms_opt(0, 0, 0)?;
    Some(DateTime::from_naive_utc_and_offset(naive, Utc))
}

/// Result of a paginated listing: items collected so far plus any interruption error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listing<T> {
    pub(crate) items: Vec<T>,
    pub(crate) error: Option<SourceError>,
}

/// Metadata returned by `GET /api/v4/personal_access_tokens/self`. Never holds token secret bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TokenMetadata {
    pub(crate) name: String,
    pub(crate) scopes: Vec<String>,
    pub(crate) expires_at: Option<DateTime<Utc>>,
}

impl TokenMetadata {
    /// Whether the token holds exclusively the least-privilege `read_api` scope.
    pub(crate) fn has_only_read_api(&self) -> bool {
        self.scopes.len() == 1 && self.scopes[0] == REQUIRED_SCOPE
    }
}

/// Strict receipt/domain representation of a GitLab user actor (author, approver, or merger).
/// Never deserialized directly from GitLab HTTP JSON; live wire responses decode through
/// [`RawUserBasic`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct GitLabActor {
    pub(crate) id: u64,
    pub(crate) username: String,
    #[serde(default)]
    pub(crate) name: String,
}

/// Project summary decoded from GitLab REST v4 (`https://docs.gitlab.com/api/projects/`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitLabProject {
    pub(crate) id: i64,
    pub(crate) path_with_namespace: String,
    pub(crate) default_branch: Option<String>,
}

/// Merge request summary decoded from `GET /projects/:id/merge_requests`
/// (`https://docs.gitlab.com/api/merge_requests/`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitLabMergeRequest {
    pub(crate) iid: i64,
    pub(crate) target_branch: String,
    /// Head commit SHA of the source branch; nullable on GitLab when no diff/branch head exists.
    pub(crate) sha: Option<String>,
    pub(crate) merge_commit_sha: Option<String>,
    pub(crate) merged_at: Option<DateTime<Utc>>,
    pub(crate) author: GitLabActor,
    pub(crate) merge_user: Option<GitLabActor>,
    pub(crate) labels: Vec<String>,
}

/// One active approval entry decoded from `GET /projects/:id/merge_requests/:iid/approvals`
/// (`https://docs.gitlab.com/api/merge_request_approvals/#get-configuration-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitLabMrApprovalEntry {
    pub(crate) user: GitLabActor,
    pub(crate) approved_at: Option<DateTime<Utc>>,
}

/// Response of `GET /projects/:id/merge_requests/:iid/approvals` (all tiers).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitLabMrApprovals {
    pub(crate) approvals_required: Option<u32>,
    pub(crate) approvals_left: Option<u32>,
    pub(crate) approved_by: Vec<GitLabMrApprovalEntry>,
    pub(crate) merge_request_approvers_available: Option<bool>,
    pub(crate) multiple_approval_rules_available: Option<bool>,
}

/// Response of `GET /projects/:id/merge_requests/:iid/approval_state` (Premium/Ultimate).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitLabMrApprovalState {
    pub(crate) approval_rules_overwritten: Option<bool>,
}

/// One server-recorded diff version returned by `GET /projects/:id/merge_requests/:iid/versions`
/// (`https://docs.gitlab.com/api/merge_requests/#get-mr-diff-versions`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitLabMrVersion {
    pub(crate) id: i64,
    pub(crate) head_commit_sha: Option<String>,
    pub(crate) created_at: DateTime<Utc>,
}

/// One system note returned by `GET /projects/:id/merge_requests/:iid/notes`
/// (`https://docs.gitlab.com/api/notes/#list-all-merge-request-notes`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitLabMrNote {
    pub(crate) id: i64,
    pub(crate) body: String,
    pub(crate) author: Option<GitLabActor>,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) system: bool,
}

/// Response of `GET /projects/:id/approvals` (Premium/Ultimate:
/// `https://docs.gitlab.com/api/merge_request_approvals/#get-configuration`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitLabProjectApprovals {
    pub(crate) reset_approvals_on_push: bool,
    pub(crate) selective_code_owner_removals: bool,
    pub(crate) merge_requests_author_approval: bool,
    pub(crate) merge_requests_disable_committers_approval: bool,
    pub(crate) disable_overriding_approvers_per_merge_request: Option<bool>,
}

/// Protected branch reference inside an approval rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitLabProtectedBranchRef {
    pub(crate) name: String,
}

/// Approval rule normalized for evidence (stores eligible approver IDs and any observed actors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitLabApprovalRule {
    pub(crate) id: i64,
    pub(crate) name: String,
    pub(crate) rule_type: String,
    pub(crate) approvals_required: u32,
    pub(crate) applies_to_all_protected_branches: bool,
    pub(crate) protected_branches: Vec<GitLabProtectedBranchRef>,
    pub(crate) eligible_approver_ids: Vec<u64>,
    /// GitLab gave the list and says it left no group out of the rule it describes.
    pub(crate) eligible_approvers_known: bool,
    pub(crate) eligible_approvers: Vec<GitLabActor>,
}

/// Protected branch entry decoded from `GET /projects/:id/protected_branches`
/// (`https://docs.gitlab.com/api/protected_branches/#list-protected-branches`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GitLabProtectedBranch {
    pub(crate) name: String,
}

// ---- Tolerant GitLab REST API v4 wire DTOs (ignore unknown vendor fields, accept JSON null) ----

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn default_true() -> bool {
    true
}

fn null_as_true<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(true))
}

fn non_empty_trimmed_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(serde::de::Error::custom("empty GitLab username"));
    }
    Ok(trimmed.to_owned())
}

/// Tolerant wire DTO for GitLab `UserBasic` (`https://docs.gitlab.com/api/merge_requests/`,
/// `https://docs.gitlab.com/api/merge_request_approvals/`). Ignores vendor fields such as
/// `state`, `locked`, `avatar_url`, `web_url`, and `public_email`, and refuses blank usernames so
/// malformed upstream payloads cannot break portable replay consistency.
#[derive(Deserialize)]
struct RawUserBasic {
    id: u64,
    #[serde(deserialize_with = "non_empty_trimmed_string")]
    username: String,
    #[serde(default, deserialize_with = "null_as_default")]
    name: String,
}

#[derive(Deserialize)]
struct RawMrIidOnly {
    iid: i64,
}

impl From<RawUserBasic> for GitLabActor {
    fn from(raw: RawUserBasic) -> Self {
        Self {
            id: raw.id,
            username: raw.username,
            name: raw.name,
        }
    }
}

#[derive(Deserialize)]
struct RawTokenSelf {
    #[serde(default, deserialize_with = "null_as_default")]
    name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    scopes: Vec<String>,
    #[serde(default = "default_true", deserialize_with = "null_as_true")]
    active: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    revoked: bool,
    #[serde(default)]
    expires_at: Option<String>,
}

#[derive(Deserialize)]
struct RawProject {
    id: i64,
    path_with_namespace: String,
    #[serde(default)]
    default_branch: Option<String>,
}

impl From<RawProject> for GitLabProject {
    fn from(raw: RawProject) -> Self {
        Self {
            id: raw.id,
            path_with_namespace: raw.path_with_namespace,
            default_branch: raw.default_branch,
        }
    }
}

#[derive(Deserialize)]
struct RawMergeRequest {
    iid: i64,
    target_branch: String,
    #[serde(default)]
    sha: Option<String>,
    #[serde(default)]
    merge_commit_sha: Option<String>,
    #[serde(default)]
    merged_at: Option<DateTime<Utc>>,
    author: RawUserBasic,
    #[serde(default)]
    merge_user: Option<RawUserBasic>,
    #[serde(default, deserialize_with = "null_as_default")]
    labels: Vec<String>,
}

impl From<RawMergeRequest> for GitLabMergeRequest {
    fn from(raw: RawMergeRequest) -> Self {
        Self {
            iid: raw.iid,
            target_branch: raw.target_branch,
            sha: raw
                .sha
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            merge_commit_sha: raw
                .merge_commit_sha
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            merged_at: raw.merged_at,
            author: raw.author.into(),
            merge_user: raw.merge_user.map(Into::into),
            labels: raw.labels,
        }
    }
}

#[derive(Deserialize)]
struct RawMrApprovalEntry {
    user: RawUserBasic,
    #[serde(default)]
    approved_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawMrApprovals {
    #[serde(default)]
    approvals_required: Option<u32>,
    #[serde(default)]
    approvals_left: Option<u32>,
    #[serde(default, deserialize_with = "null_as_default")]
    approved_by: Vec<RawMrApprovalEntry>,
    #[serde(default)]
    merge_request_approvers_available: Option<bool>,
    #[serde(default)]
    multiple_approval_rules_available: Option<bool>,
}

impl From<RawMrApprovals> for GitLabMrApprovals {
    fn from(raw: RawMrApprovals) -> Self {
        Self {
            approvals_required: raw.approvals_required,
            approvals_left: raw.approvals_left,
            approved_by: raw
                .approved_by
                .into_iter()
                .map(|entry| GitLabMrApprovalEntry {
                    user: entry.user.into(),
                    approved_at: entry.approved_at,
                })
                .collect(),
            merge_request_approvers_available: raw.merge_request_approvers_available,
            multiple_approval_rules_available: raw.multiple_approval_rules_available,
        }
    }
}

#[derive(Deserialize)]
struct RawMrApprovalState {
    #[serde(default)]
    approval_rules_overwritten: Option<bool>,
}

#[derive(Deserialize)]
struct RawMrVersion {
    id: i64,
    #[serde(default)]
    head_commit_sha: Option<String>,
    created_at: DateTime<Utc>,
}

impl From<RawMrVersion> for GitLabMrVersion {
    fn from(raw: RawMrVersion) -> Self {
        Self {
            id: raw.id,
            head_commit_sha: raw
                .head_commit_sha
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            created_at: raw.created_at,
        }
    }
}

#[derive(Deserialize)]
struct RawMrNote {
    id: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    body: String,
    #[serde(default)]
    author: Option<RawUserBasic>,
    created_at: DateTime<Utc>,
    #[serde(default, deserialize_with = "null_as_default")]
    system: bool,
}

impl From<RawMrNote> for GitLabMrNote {
    fn from(raw: RawMrNote) -> Self {
        Self {
            id: raw.id,
            body: raw.body,
            author: raw.author.map(Into::into),
            created_at: raw.created_at,
            system: raw.system,
        }
    }
}

#[derive(Deserialize)]
struct RawProjectApprovals {
    reset_approvals_on_push: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    selective_code_owner_removals: bool,
    merge_requests_author_approval: bool,
    merge_requests_disable_committers_approval: bool,
    #[serde(default)]
    disable_overriding_approvers_per_merge_request: Option<bool>,
}

impl From<RawProjectApprovals> for GitLabProjectApprovals {
    fn from(raw: RawProjectApprovals) -> Self {
        Self {
            reset_approvals_on_push: raw.reset_approvals_on_push,
            selective_code_owner_removals: raw.selective_code_owner_removals,
            merge_requests_author_approval: raw.merge_requests_author_approval,
            merge_requests_disable_committers_approval: raw
                .merge_requests_disable_committers_approval,
            disable_overriding_approvers_per_merge_request: raw
                .disable_overriding_approvers_per_merge_request,
        }
    }
}

#[derive(Deserialize)]
struct RawProtectedBranchRef {
    name: String,
}

#[derive(Deserialize)]
struct RawApproverRef {
    id: u64,
    #[serde(default)]
    username: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    name: String,
}

#[derive(Deserialize)]
struct RawApprovalRule {
    id: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    rule_type: String,
    #[serde(default, deserialize_with = "null_as_default")]
    approvals_required: u32,
    #[serde(default, deserialize_with = "null_as_default")]
    applies_to_all_protected_branches: bool,
    #[serde(default, deserialize_with = "null_as_default")]
    protected_branches: Vec<RawProtectedBranchRef>,
    #[serde(default)]
    eligible_approvers: Option<Vec<RawApproverRef>>,
    #[serde(default, deserialize_with = "null_as_default")]
    contains_hidden_groups: bool,
}

impl From<RawApprovalRule> for GitLabApprovalRule {
    fn from(raw: RawApprovalRule) -> Self {
        let eligible_approvers_known =
            raw.eligible_approvers.is_some() && !raw.contains_hidden_groups;
        let listed_approvers = raw.eligible_approvers.unwrap_or_default();
        let mut eligible_approver_ids: Vec<u64> = listed_approvers.iter().map(|u| u.id).collect();
        eligible_approver_ids.sort_unstable();
        eligible_approver_ids.dedup();
        let eligible_approvers: Vec<GitLabActor> = listed_approvers
            .into_iter()
            .filter_map(|u| {
                let username = u
                    .username
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                Some(GitLabActor {
                    id: u.id,
                    username: username.to_owned(),
                    name: u.name,
                })
            })
            .collect();
        Self {
            id: raw.id,
            name: raw.name,
            rule_type: raw.rule_type,
            approvals_required: raw.approvals_required,
            applies_to_all_protected_branches: raw.applies_to_all_protected_branches,
            protected_branches: raw
                .protected_branches
                .into_iter()
                .map(|pb| GitLabProtectedBranchRef { name: pb.name })
                .collect(),
            eligible_approver_ids,
            eligible_approvers_known,
            eligible_approvers,
        }
    }
}

#[derive(Deserialize)]
struct RawProtectedBranch {
    name: String,
}

impl From<RawProtectedBranch> for GitLabProtectedBranch {
    fn from(raw: RawProtectedBranch) -> Self {
        Self { name: raw.name }
    }
}
