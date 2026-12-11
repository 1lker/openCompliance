//! Read-only calls to the Heroku Platform API v3 (`https://api.heroku.com/`).
//!
//! Every request sends `Accept: application/vnd.heroku+json; version=3` and a sensitive Bearer
//! token with strictly read-only OAuth scopes (`identity` and `read`). Embedded credentials in
//! Cedar log-drain URLs are stripped before leaving this module, Fir telemetry `exporter.headers`
//! values are never read or retained, OAuth secret token values are never deserialized, and signed
//! Audit Trail archive download URLs are omitted.

use std::{collections::BTreeSet, fmt, time::Duration};

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use open_compliance_connectors::http::retry_after_header;
use reqwest::{Client, StatusCode, header, redirect::Policy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::time::Instant;
use url::Url;

/// Production Heroku Platform API origin.
/// Reference: https://devcenter.heroku.com/articles/platform-api-reference
pub(crate) const API_ORIGIN: &str = "https://api.heroku.com/";
/// Required media type for Heroku Platform API v3.
/// Reference: https://devcenter.heroku.com/articles/platform-api-reference#clients
pub(crate) const HEROKU_ACCEPT: &str = "application/vnd.heroku+json; version=3";
/// User-Agent sent on every Heroku API call.
const USER_AGENT: &str = "Open Compliance";
/// Per-request timeout shared with the rest of the API.
pub(crate) const REQUEST_TIMEOUT: Duration = crate::oidc_provider::REQUEST_TIMEOUT;
/// Maximum pages followed on one `Range` / `Next-Range` listing.
const MAX_PAGES: usize = 500;
/// Maximum retries on HTTP 429 before stopping as rate limited.
const MAX_RATE_LIMIT_RETRIES: u32 = 3;
/// Initial fallback backoff when `Retry-After` is zero or already past.
const DEFAULT_BACKOFF_UNIT: Duration = Duration::from_secs(1);
/// Maximum accepted OAuth token length.
const MAX_TOKEN_LENGTH: usize = 8192;

/// A Heroku OAuth Bearer token. Its value never prints, never serializes, and wipes on drop.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AccessToken(Vec<u8>);

impl Drop for AccessToken {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&mut self.0);
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AccessToken(..)")
    }
}

impl AccessToken {
    /// Parses a Heroku OAuth token without surrounding whitespace.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        (!value.is_empty()
            && value.len() <= MAX_TOKEN_LENGTH
            && value.bytes().all(|byte| byte.is_ascii_graphic()))
        .then(|| Self(value.as_bytes().to_vec()))
    }

    /// Parses an owned secret string and zeroizes its backing bytes before returning.
    pub(crate) fn parse_and_wipe(mut raw: String) -> Option<Self> {
        let parsed = Self::parse(&raw);
        let mut bytes = std::mem::take(&mut raw).into_bytes();
        bytes.fill(0);
        std::hint::black_box(&mut bytes);
        parsed
    }

    pub(crate) fn sealable(&self) -> &[u8] {
        &self.0
    }

    pub(crate) fn from_opened(plain: &[u8]) -> Option<Self> {
        std::str::from_utf8(plain).ok().and_then(Self::parse)
    }

    fn bearer(&self) -> Result<header::HeaderValue, SourceError> {
        let mut raw = Vec::with_capacity("Bearer ".len() + self.0.len());
        raw.extend_from_slice(b"Bearer ");
        raw.extend_from_slice(&self.0);
        let result = header::HeaderValue::from_bytes(&raw).map_err(|_| SourceError::Authentication);
        raw.fill(0);
        std::hint::black_box(&mut raw);
        let mut value = result?;
        value.set_sensitive(true);
        Ok(value)
    }
}

/// Why a Heroku Platform API call or listing did not finish.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SourceError {
    /// HTTP 401 Unauthorized: token missing, invalid, expired, or revoked (never missing permission).
    Authentication,
    /// HTTP 403 Forbidden: the token scope or user RBAC role lacks permission for this endpoint.
    PermissionDenied,
    /// HTTP 402 or plan-gated response: the Heroku plan/SKU does not include this resource.
    PlanNotIncluded,
    /// HTTP 429 Too Many Requests: Heroku rate limit exhausted.
    RateLimited,
    /// A multi-page `Range` / `Next-Range` listing stopped early or looped.
    PaginationGap,
    /// Transport failure, timeout, or HTTP 5xx.
    Unavailable,
    /// Malformed or unexpected JSON body.
    InvalidResponse,
    /// Response body was larger than the deployment's connector response size limit.
    ResponseTooLarge,
}

impl fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Authentication => "Heroku rejected the OAuth token (HTTP 401 Unauthorized)",
            Self::PermissionDenied => "the Heroku token or user role lacks permission (HTTP 403)",
            Self::PlanNotIncluded => "this Heroku plan does not include the requested feature",
            Self::RateLimited => "Heroku rate limit reached (HTTP 429)",
            Self::PaginationGap => "a Heroku paged listing stopped before the final page",
            Self::Unavailable => "the Heroku Platform API could not be reached",
            Self::InvalidResponse => "Heroku returned a response the connector could not parse",
            Self::ResponseTooLarge => {
                open_compliance_core::connector_response_limit::RESPONSE_TOO_LARGE_PHRASE
            }
        })
    }
}

impl std::error::Error for SourceError {}

/// One listing as far as it was read: the collected items and any error that stopped it early.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Listing<T> {
    pub(crate) items: Vec<T>,
    pub(crate) error: Option<SourceError>,
}

impl<T> Default for Listing<T> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            error: None,
        }
    }
}

/// Reference to a configured SAML Identity Provider on an account, team, or enterprise account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IdentityProviderRef {
    pub(crate) id: String,
    pub(crate) name: Option<String>,
}

/// Authenticated Heroku account metadata from `GET /account`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Account {
    pub(crate) id: String,
    pub(crate) email: String,
    pub(crate) name: Option<String>,
    pub(crate) two_factor_authentication: Option<bool>,
    pub(crate) federated: Option<bool>,
    pub(crate) identity_provider: Option<IdentityProviderRef>,
}

/// Heroku Enterprise Account metadata from `GET /enterprise-accounts`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EnterpriseAccount {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) created_at: Option<DateTime<Utc>>,
    pub(crate) permissions: Vec<String>,
    pub(crate) required_email_domains: Vec<String>,
    pub(crate) identity_provider: Option<IdentityProviderRef>,
}

/// Member of a Heroku Enterprise Account from `GET /enterprise-accounts/{id}/members`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EnterpriseAccountMember {
    pub(crate) id: String,
    pub(crate) user_id: String,
    pub(crate) email: String,
    pub(crate) permissions: Vec<String>,
    pub(crate) two_factor_authentication: Option<bool>,
    pub(crate) identity_provider: Option<IdentityProviderRef>,
}

/// Monthly Enterprise Audit Trail archive metadata (signed download URL omitted).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuditArchive {
    pub(crate) id: String,
    pub(crate) year: i32,
    pub(crate) month: u32,
    pub(crate) created_at: Option<DateTime<Utc>>,
    pub(crate) checksum: Option<String>,
    pub(crate) size: Option<u64>,
    pub(crate) has_url: bool,
}

/// Summary of one day's Enterprise Audit Trail events query (`GET /enterprise-accounts/{id}/events`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AuditEventsDay {
    pub(crate) day: NaiveDate,
    pub(crate) event_count: u32,
    pub(crate) event_types: Vec<String>,
}

/// Heroku Team metadata from `GET /teams` / `GET /teams/{team}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Team {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) team_type: Option<String>,
    pub(crate) team_role: Option<String>,
    pub(crate) identity_provider: Option<IdentityProviderRef>,
}

/// Member of a Heroku Team from `GET /teams/{team}/members`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TeamMember {
    pub(crate) id: String,
    pub(crate) user_id: Option<String>,
    pub(crate) email: String,
    pub(crate) member_role: Option<String>,
    pub(crate) two_factor_authentication: Option<bool>,
    pub(crate) federated: Option<bool>,
    pub(crate) identity_provider: Option<IdentityProviderRef>,
}

/// Team preferences from `GET /teams/{team}/preferences`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TeamPreferences {
    pub(crate) default_permission: Option<String>,
    pub(crate) addons_controls: Option<bool>,
}

/// Pending invitation to a Heroku Team from `GET /teams/{team}/invitations`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TeamInvitation {
    pub(crate) id: String,
    pub(crate) user_email: String,
    pub(crate) invited_role: Option<String>,
    pub(crate) invited_by_email: Option<String>,
    pub(crate) created_at: DateTime<Utc>,
    pub(crate) updated_at: Option<DateTime<Utc>>,
}

/// SAML Identity Provider metadata from `GET /teams/{team}/identity-providers` (parsed X.509 validity
/// only; raw PEM is not stored).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IdentityProviderDetail {
    pub(crate) id: String,
    pub(crate) entity_id: Option<String>,
    pub(crate) sso_target_url: Option<String>,
    pub(crate) slo_target_url: Option<String>,
    pub(crate) updated_at: Option<DateTime<Utc>>,
    pub(crate) certificate_not_before: Option<DateTime<Utc>>,
    pub(crate) certificate_not_after: Option<DateTime<Utc>>,
    pub(crate) certificate_parse_error: bool,
}

/// Private Space reference embedded on an App or Team App.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SpaceRef {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) shield: Option<bool>,
}

/// Team App metadata from `GET /teams/{team}/apps`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TeamApp {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) team_id: String,
    pub(crate) team_name: String,
    pub(crate) locked: Option<bool>,
    pub(crate) archived_at: Option<DateTime<Utc>>,
    pub(crate) internal_routing: Option<bool>,
    pub(crate) space: Option<SpaceRef>,
    pub(crate) stack: Option<String>,
    pub(crate) build_stack: Option<String>,
}

/// Application metadata from `GET /apps`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct App {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) team_id: Option<String>,
    pub(crate) team_name: Option<String>,
    pub(crate) space: Option<SpaceRef>,
    pub(crate) generation: Option<String>,
    pub(crate) stack: Option<String>,
    pub(crate) build_stack: Option<String>,
    pub(crate) acm: Option<bool>,
    pub(crate) internal_routing: Option<bool>,
    pub(crate) archived_at: Option<DateTime<Utc>>,
    pub(crate) released_at: Option<DateTime<Utc>>,
    pub(crate) region: Option<String>,
}

/// App or Team App collaborator from `/apps/{app}/collaborators` or `/teams/apps/{app}/collaborators`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Collaborator {
    pub(crate) id: String,
    pub(crate) user_id: Option<String>,
    pub(crate) user_email: String,
    pub(crate) user_federated: Option<bool>,
    pub(crate) collaborator_role: Option<String>,
    pub(crate) permissions: Vec<String>,
    pub(crate) created_at: Option<DateTime<Utc>>,
    pub(crate) updated_at: Option<DateTime<Utc>>,
}

/// Add-on metadata from `GET /apps/{app}/addons` or `GET /teams/{team}/addons` (config var key
/// names only, never values).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Addon {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) addon_service_id: String,
    pub(crate) addon_service_name: String,
    pub(crate) plan_name: String,
    pub(crate) state: Option<String>,
    pub(crate) app_id: Option<String>,
    pub(crate) app_name: Option<String>,
    pub(crate) config_vars: Vec<String>,
    pub(crate) created_at: Option<DateTime<Utc>>,
    pub(crate) updated_at: Option<DateTime<Utc>>,
}

/// Approved add-on service from `GET /teams/{team}/allowed-addon-services`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AllowedAddonService {
    pub(crate) id: String,
    pub(crate) name: String,
}

/// Custom or default domain from `GET /apps/{app}/domains`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Domain {
    pub(crate) id: String,
    pub(crate) hostname: String,
    pub(crate) kind: String,
    pub(crate) status: Option<String>,
    pub(crate) acm_status: Option<String>,
    pub(crate) acm_status_reason: Option<String>,
    pub(crate) sni_endpoint_id: Option<String>,
    pub(crate) sni_endpoint_name: Option<String>,
}

/// SSL certificate metadata nested in an SNI endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SslCert {
    pub(crate) id: Option<String>,
    pub(crate) ca_signed: Option<bool>,
    pub(crate) self_signed: Option<bool>,
    pub(crate) issuer: Option<String>,
    pub(crate) subject: Option<String>,
    pub(crate) cert_domains: Vec<String>,
    pub(crate) starts_at: Option<DateTime<Utc>>,
    pub(crate) expires_at: Option<DateTime<Utc>>,
}

/// SNI TLS endpoint from `GET /apps/{app}/sni-endpoints`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SniEndpoint {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) domains: Vec<String>,
    pub(crate) ssl_cert: Option<SslCert>,
}

/// App feature flag from `GET /apps/{app}/features`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AppFeature {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) enabled: bool,
    pub(crate) state: Option<String>,
}

/// Cedar app log drain from `GET /apps/{app}/log-drains` with credentials and query tokens stripped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LogDrain {
    pub(crate) id: String,
    pub(crate) addon_name: Option<String>,
    pub(crate) scheme: String,
    pub(crate) host_port: String,
    pub(crate) redacted_url: String,
    pub(crate) has_insecure_fragment: bool,
    pub(crate) created_at: Option<DateTime<Utc>>,
}

/// Fir app or space OpenTelemetry drain (`exporter.headers` values are never read or retained).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TelemetryDrain {
    pub(crate) id: String,
    pub(crate) owner_id: Option<String>,
    pub(crate) owner_type: Option<String>,
    pub(crate) signals: Vec<String>,
    pub(crate) exporter_type: Option<String>,
    pub(crate) exporter_scheme: Option<String>,
    pub(crate) exporter_redacted_endpoint: Option<String>,
}

/// Private Space or Shield Private Space metadata from `GET /spaces`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Space {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) shield: Option<bool>,
    pub(crate) state: Option<String>,
    pub(crate) region: Option<String>,
    pub(crate) generation: Option<String>,
    pub(crate) organization_name: Option<String>,
}

/// One Trusted IP Range rule inside a Private Space inbound ruleset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InboundRule {
    pub(crate) action: String,
    pub(crate) source: String,
}

/// Current inbound ruleset from `GET /spaces/{space}/inbound-ruleset`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InboundRuleset {
    pub(crate) id: String,
    pub(crate) created_at: Option<DateTime<Utc>>,
    pub(crate) created_by: Option<String>,
    pub(crate) rules: Vec<InboundRule>,
}

/// Heroku stack entry from `GET /stacks`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Stack {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) state: String,
    pub(crate) default: bool,
}

/// Calling account's own OAuth authorization metadata (`access_token.token`, `refresh_token.token`,
/// and `grant.code` are never read or stored).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OAuthAuthorization {
    pub(crate) id: String,
    pub(crate) description: Option<String>,
    pub(crate) scope: Vec<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) client_name: Option<String>,
    pub(crate) created_at: Option<DateTime<Utc>>,
    pub(crate) updated_at: Option<DateTime<Utc>>,
    pub(crate) access_token_expires_in: Option<i64>,
    pub(crate) refresh_token_expires_in: Option<i64>,
    pub(crate) user_id: Option<String>,
    pub(crate) user_email: Option<String>,
}

/// Calling account's own SSH key metadata from `GET /account/keys`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SshKey {
    pub(crate) id: String,
    pub(crate) comment: Option<String>,
    pub(crate) fingerprint: String,
    pub(crate) created_at: Option<DateTime<Utc>>,
    pub(crate) updated_at: Option<DateTime<Utc>>,
}

/// Redacts embedded credentials, paths, and query tokens from a Cedar log-drain URL.
///
/// Returns `(scheme, host_port, has_insecure_fragment, redacted_url)`.
pub(crate) fn redact_drain_url(raw: &str) -> (String, String, bool, String) {
    let trimmed = raw.trim();
    let has_insecure_fragment = trimmed
        .rsplit_once('#')
        .is_some_and(|(_, frag)| frag.trim().eq_ignore_ascii_case("insecure"));
    if let Ok(parsed) = Url::parse(trimmed) {
        let scheme = parsed.scheme().to_ascii_lowercase();
        let host = parsed
            .host_str()
            .unwrap_or("<unknown>")
            .to_ascii_lowercase();
        let host_port = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host,
        };
        let has_insecure = has_insecure_fragment
            || parsed
                .fragment()
                .is_some_and(|frag| frag.trim().eq_ignore_ascii_case("insecure"));
        let suffix = if has_insecure { "#insecure" } else { "" };
        let redacted_url = format!("{scheme}://{host_port}{suffix}");
        return (scheme, host_port, has_insecure, redacted_url);
    }
    let scheme = trimmed
        .split_once("://")
        .map(|(prefix, _)| prefix.trim().to_ascii_lowercase())
        .filter(|prefix| {
            !prefix.is_empty()
                && prefix
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
        })
        .unwrap_or_else(|| "unknown".to_owned());
    let suffix = if has_insecure_fragment {
        "#insecure"
    } else {
        ""
    };
    let redacted_url = format!("{scheme}://<redacted>{suffix}");
    (
        scheme,
        "<redacted>".to_owned(),
        has_insecure_fragment,
        redacted_url,
    )
}

/// Redacts userinfo, path secrets, and query parameters from a Fir OpenTelemetry exporter endpoint.
pub(crate) fn redact_endpoint_url(raw: &str) -> (String, String) {
    let (scheme, host_port, _, _) = redact_drain_url(raw);
    let redacted = format!("{scheme}://{host_port}");
    (scheme, redacted)
}

/// Parses an X.509 PEM certificate string and extracts its `(notBefore, notAfter)` UTC bounds.
pub(crate) fn parse_pem_certificate_validity(pem: &str) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let der = decode_pem_certificate(pem)?;
    parse_der_certificate_validity(&der)
}

fn decode_pem_certificate(pem: &str) -> Option<Vec<u8>> {
    let mut collecting = false;
    let mut b64 = Vec::new();
    for line in pem.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            collecting = true;
            continue;
        }
        if line == "-----END CERTIFICATE-----" {
            break;
        }
        if collecting {
            b64.extend(line.bytes().filter(|byte| !byte.is_ascii_whitespace()));
        }
    }
    if b64.is_empty() {
        return None;
    }
    decode_base64(&b64)
}

fn decode_base64(input: &[u8]) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(4) {
        return None;
    }
    let val = |byte: u8| -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    for (idx, chunk) in input.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == input.len();
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            let c = val(chunk[2])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let first_len = input[1];
    let (header_len, content_len) = if first_len & 0x80 == 0 {
        (2usize, usize::from(first_len))
    } else {
        let octets = usize::from(first_len & 0x7F);
        if octets == 0 || octets > 4 || input.len() < 2 + octets {
            return None;
        }
        let mut len = 0usize;
        for &byte in &input[2..2 + octets] {
            len = (len << 8) | usize::from(byte);
        }
        (2 + octets, len)
    };
    let end = header_len.checked_add(content_len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[header_len..end], &input[end..]))
}

fn parse_der_certificate_validity(der: &[u8]) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let (cert_tag, cert_body, _) = read_der_tlv(der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional [0] EXPLICIT version
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // serialNumber INTEGER (0x02)
    let (serial_tag, _, rest) = read_der_tlv(tbs)?;
    if serial_tag != 0x02 {
        return None;
    }
    // signature AlgorithmIdentifier SEQUENCE (0x30)
    let (sig_tag, _, rest) = read_der_tlv(rest)?;
    if sig_tag != 0x30 {
        return None;
    }
    // issuer Name SEQUENCE (0x30)
    let (issuer_tag, _, rest) = read_der_tlv(rest)?;
    if issuer_tag != 0x30 {
        return None;
    }
    // validity Validity SEQUENCE (0x30)
    let (val_tag, validity, _) = read_der_tlv(rest)?;
    if val_tag != 0x30 {
        return None;
    }
    let (t1, v1, rest) = read_der_tlv(validity)?;
    let not_before = parse_asn1_time(t1, v1)?;
    let (t2, v2, _) = read_der_tlv(rest)?;
    let not_after = parse_asn1_time(t2, v2)?;
    Some((not_before, not_after))
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Option<DateTime<Utc>> {
    let text = std::str::from_utf8(bytes).ok()?;
    match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ or YYMMDDHHMMZ (RFC 5280 §4.1.2.5.1)
            let yy: i32 = text.get(0..2)?.parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let full = format!("{year:04}{}", text.get(2..)?);
            NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%M%SZ")
                .or_else(|_| NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%MZ"))
                .ok()
                .map(|dt| dt.and_utc())
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ (optional fractional seconds)
            let normalized = if let Some((head, _)) = text.split_once('.') {
                format!("{head}Z")
            } else {
                text.to_owned()
            };
            NaiveDateTime::parse_from_str(&normalized, "%Y%m%d%H%M%SZ")
                .ok()
                .map(|dt| dt.and_utc())
        }
        _ => None,
    }
}

// ============================================================================
// Raw Heroku Platform API v3 deserialization shapes (never exposed publicly)
// Schema: https://api.heroku.com/schema
// Reference: https://devcenter.heroku.com/articles/platform-api-reference
// ============================================================================

/// Deserializes an optional or nullable JSON array field as an empty `Vec` when absent or `null`.
/// Heroku's own SNI endpoint reference example emits `"cert_domains": null`:
/// https://devcenter.heroku.com/articles/platform-api-reference#sni-endpoint-list
fn null_or_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
struct RawErrorBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawPermissionItem {
    Named { name: String },
    Plain(String),
}

impl RawPermissionItem {
    fn into_name(self) -> String {
        match self {
            Self::Named { name } | Self::Plain(name) => name.trim().to_ascii_lowercase(),
        }
    }
}

#[derive(Deserialize)]
struct RawIdName {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct RawUserRef {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

#[derive(Deserialize)]
struct RawIdentityProviderRef {
    id: String,
    #[serde(default)]
    name: Option<String>,
}

impl From<RawIdentityProviderRef> for IdentityProviderRef {
    fn from(raw: RawIdentityProviderRef) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
        }
    }
}

#[derive(Deserialize)]
struct RawAccount {
    id: String,
    email: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    two_factor_authentication: Option<bool>,
    #[serde(default)]
    federated: Option<bool>,
    #[serde(default)]
    identity_provider: Option<RawIdentityProviderRef>,
}

// Schema: https://api.heroku.com/schema (definitions.enterprise-account)
#[derive(Deserialize)]
struct RawEnterpriseAccount {
    id: String,
    name: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "null_or_vec")]
    permissions: Vec<RawPermissionItem>,
    #[serde(default, deserialize_with = "null_or_vec")]
    required_email_domains: Vec<String>,
    #[serde(default)]
    identity_provider: Option<RawIdentityProviderRef>,
}

impl From<RawEnterpriseAccount> for EnterpriseAccount {
    fn from(raw: RawEnterpriseAccount) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
            created_at: raw.created_at,
            permissions: raw
                .permissions
                .into_iter()
                .map(RawPermissionItem::into_name)
                .filter(|perm| !perm.is_empty())
                .collect(),
            required_email_domains: raw
                .required_email_domains
                .into_iter()
                .map(|domain| domain.trim().to_ascii_lowercase())
                .filter(|domain| !domain.is_empty())
                .collect(),
            identity_provider: raw.identity_provider.map(Into::into),
        }
    }
}

// Schema: https://api.heroku.com/schema (definitions.enterprise-account-member)
#[derive(Deserialize)]
struct RawEnterpriseAccountMember {
    id: String,
    user: RawUserRef,
    #[serde(default, deserialize_with = "null_or_vec")]
    permissions: Vec<RawPermissionItem>,
    #[serde(default)]
    two_factor_authentication: Option<bool>,
    #[serde(default)]
    identity_provider: Option<RawIdentityProviderRef>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RawMonth {
    Str(String),
    Num(u32),
}

impl RawMonth {
    fn into_u32(self) -> Option<u32> {
        let month = match self {
            Self::Str(text) => text.trim().parse::<u32>().ok()?,
            Self::Num(num) => num,
        };
        (1..=12).contains(&month).then_some(month)
    }
}

// Schema: https://api.heroku.com/schema (definitions.archive)
// Reference: https://devcenter.heroku.com/articles/platform-api-reference#archive-list
// Archive objects expose `{ checksum, created_at, month, size, url, year }` with no `id` field.
#[derive(Deserialize)]
struct RawAuditArchive {
    year: i32,
    month: RawMonth,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    checksum: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Deserialize)]
struct RawAuditEvent {
    #[serde(default, rename = "type")]
    event_type: Option<String>,
}

#[derive(Deserialize)]
struct RawTeam {
    id: String,
    name: String,
    #[serde(default, rename = "type")]
    team_type: Option<String>,
    #[serde(default, rename = "role")]
    team_role: Option<String>,
    #[serde(default)]
    identity_provider: Option<RawIdentityProviderRef>,
}

impl From<RawTeam> for Team {
    fn from(raw: RawTeam) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
            team_type: raw.team_type,
            team_role: raw.team_role,
            identity_provider: raw.identity_provider.map(Into::into),
        }
    }
}

#[derive(Deserialize)]
struct RawTeamMember {
    id: String,
    #[serde(default)]
    user: Option<RawUserRef>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, rename = "role")]
    member_role: Option<String>,
    #[serde(default)]
    two_factor_authentication: Option<bool>,
    #[serde(default)]
    federated: Option<bool>,
    #[serde(default)]
    identity_provider: Option<RawIdentityProviderRef>,
}

#[derive(Deserialize)]
struct RawTeamPreferences {
    #[serde(default, rename = "default-permission")]
    default_permission: Option<String>,
    #[serde(default, rename = "addons-controls")]
    addons_controls: Option<bool>,
}

#[derive(Deserialize)]
struct RawTeamInvitation {
    id: String,
    user: RawUserRef,
    #[serde(default, rename = "role")]
    invited_role: Option<String>,
    #[serde(default)]
    invited_by: Option<RawUserRef>,
    created_at: DateTime<Utc>,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawIdentityProviderDetail {
    id: String,
    #[serde(default)]
    entity_id: Option<String>,
    #[serde(default)]
    sso_target_url: Option<String>,
    #[serde(default)]
    slo_target_url: Option<String>,
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawSpaceRef {
    id: String,
    name: String,
    #[serde(default)]
    shield: Option<bool>,
}

impl From<RawSpaceRef> for SpaceRef {
    fn from(raw: RawSpaceRef) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
            shield: raw.shield,
        }
    }
}

#[derive(Deserialize)]
struct RawTeamApp {
    id: String,
    name: String,
    #[serde(default)]
    locked: Option<bool>,
    #[serde(default)]
    archived_at: Option<DateTime<Utc>>,
    #[serde(default)]
    internal_routing: Option<bool>,
    #[serde(default)]
    space: Option<RawSpaceRef>,
    #[serde(default)]
    stack: Option<RawIdName>,
    #[serde(default)]
    build_stack: Option<RawIdName>,
}

#[derive(Deserialize)]
struct RawApp {
    id: String,
    name: String,
    #[serde(default)]
    team: Option<RawIdName>,
    #[serde(default)]
    organization: Option<RawIdName>,
    #[serde(default)]
    space: Option<RawSpaceRef>,
    #[serde(default)]
    generation: Option<RawIdName>,
    #[serde(default)]
    stack: Option<RawIdName>,
    #[serde(default)]
    build_stack: Option<RawIdName>,
    #[serde(default)]
    acm: Option<bool>,
    #[serde(default)]
    internal_routing: Option<bool>,
    #[serde(default)]
    archived_at: Option<DateTime<Utc>>,
    #[serde(default)]
    released_at: Option<DateTime<Utc>>,
    #[serde(default)]
    region: Option<RawIdName>,
}

#[derive(Deserialize)]
struct RawCollaboratorUser {
    #[serde(default)]
    id: Option<String>,
    email: String,
    #[serde(default)]
    federated: Option<bool>,
}

// Schema: https://api.heroku.com/schema (definitions.collaborator / definitions.team-app-collaborator)
#[derive(Deserialize)]
struct RawCollaborator {
    id: String,
    user: RawCollaboratorUser,
    #[serde(default, rename = "role")]
    collaborator_role: Option<String>,
    #[serde(default, deserialize_with = "null_or_vec")]
    permissions: Vec<RawPermissionItem>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
}

// Schema: https://api.heroku.com/schema (definitions.add-on)
#[derive(Deserialize)]
struct RawAddon {
    id: String,
    name: String,
    addon_service: RawIdName,
    plan: RawIdName,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    app: Option<RawIdName>,
    #[serde(default, deserialize_with = "null_or_vec")]
    config_vars: Vec<String>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
}

impl From<RawAddon> for Addon {
    fn from(raw: RawAddon) -> Self {
        Self {
            id: raw.id,
            name: raw.name,
            addon_service_id: raw.addon_service.id.unwrap_or_default(),
            addon_service_name: raw.addon_service.name.unwrap_or_default(),
            plan_name: raw.plan.name.unwrap_or_default(),
            state: raw.state,
            app_id: raw.app.as_ref().and_then(|app| app.id.clone()),
            app_name: raw.app.and_then(|app| app.name),
            config_vars: raw.config_vars,
            created_at: raw.created_at,
            updated_at: raw.updated_at,
        }
    }
}

// Schema: https://api.heroku.com/schema (definitions.allowed-add-on-service)
// Reference: https://devcenter.heroku.com/articles/platform-api-reference#allowed-add-on-service-list-by-team
// Top-level `id` is the allowlist entry UUID; the add-on service ID and name live under `addon_service`.
#[derive(Deserialize)]
struct RawAllowedAddonServiceRef {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct RawAllowedAddonService {
    addon_service: RawAllowedAddonServiceRef,
}

// Schema: https://api.heroku.com/schema (definitions.domain)
#[derive(Deserialize)]
struct RawDomain {
    id: String,
    hostname: String,
    kind: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    acm_status: Option<String>,
    #[serde(default)]
    acm_status_reason: Option<String>,
    #[serde(default)]
    sni_endpoint: Option<RawIdName>,
}

// Schema: https://api.heroku.com/schema (definitions.sni-endpoint)
// Reference: https://devcenter.heroku.com/articles/platform-api-reference#sni-endpoint-list
#[derive(Deserialize)]
struct RawSslCert {
    #[serde(default)]
    id: Option<String>,
    #[serde(default, rename = "ca_signed?")]
    ca_signed: Option<bool>,
    #[serde(default, rename = "self_signed?")]
    self_signed: Option<bool>,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    subject: Option<String>,
    #[serde(default, deserialize_with = "null_or_vec")]
    cert_domains: Vec<String>,
    #[serde(default)]
    starts_at: Option<DateTime<Utc>>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct RawSniEndpoint {
    id: String,
    name: String,
    #[serde(default, deserialize_with = "null_or_vec")]
    domains: Vec<String>,
    #[serde(default)]
    ssl_cert: Option<RawSslCert>,
}

#[derive(Deserialize)]
struct RawAppFeature {
    id: String,
    name: String,
    enabled: bool,
    #[serde(default)]
    state: Option<String>,
}

#[derive(Deserialize)]
struct RawLogDrain {
    id: String,
    #[serde(default)]
    addon: Option<RawIdName>,
    url: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    // NOTE: `token` is intentionally NOT deserialized so drain secrets never enter memory.
}

#[derive(Deserialize)]
struct RawTelemetryOwner {
    #[serde(default)]
    id: Option<String>,
    #[serde(default, rename = "type")]
    owner_type: Option<String>,
}

#[derive(Deserialize)]
struct RawTelemetryExporter {
    #[serde(default, rename = "type")]
    exporter_type: Option<String>,
    #[serde(default)]
    endpoint: Option<String>,
    // NOTE: `headers` is intentionally NOT deserialized so auth header values are never read.
}

// Schema: https://api.heroku.com/schema (definitions.telemetry-drain)
#[derive(Deserialize)]
struct RawTelemetryDrain {
    id: String,
    #[serde(default)]
    owner: Option<RawTelemetryOwner>,
    #[serde(default, deserialize_with = "null_or_vec")]
    signals: Vec<String>,
    #[serde(default)]
    exporter: Option<RawTelemetryExporter>,
}

// Schema: https://api.heroku.com/schema (definitions.space)
#[derive(Deserialize)]
struct RawSpace {
    id: String,
    name: String,
    #[serde(default)]
    shield: Option<bool>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    region: Option<RawIdName>,
    #[serde(default)]
    generation: Option<RawIdName>,
    #[serde(default)]
    organization: Option<RawIdName>,
    #[serde(default)]
    team: Option<RawIdName>,
}

#[derive(Deserialize)]
struct RawInboundRule {
    action: String,
    source: String,
}

// Schema: https://api.heroku.com/schema (definitions.inbound-ruleset)
#[derive(Deserialize)]
struct RawInboundRuleset {
    id: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    created_by: Option<String>,
    #[serde(default, deserialize_with = "null_or_vec")]
    rules: Vec<RawInboundRule>,
}

#[derive(Deserialize)]
struct RawStack {
    id: String,
    name: String,
    state: String,
    #[serde(default)]
    default: bool,
}

#[derive(Deserialize)]
struct RawTokenMeta {
    #[serde(default)]
    expires_in: Option<i64>,
    // NOTE: `token` is intentionally NOT deserialized so secret OAuth values are never kept.
}

// Schema: https://api.heroku.com/schema (definitions.oauth-authorization)
#[derive(Deserialize)]
struct RawOAuthAuthorization {
    id: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default, deserialize_with = "null_or_vec")]
    scope: Vec<String>,
    #[serde(default)]
    client: Option<RawIdName>,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
    #[serde(default)]
    access_token: Option<RawTokenMeta>,
    #[serde(default)]
    refresh_token: Option<RawTokenMeta>,
    #[serde(default)]
    user: Option<RawUserRef>,
    // NOTE: `grant` (`grant.code`) is intentionally NOT deserialized.
}

#[derive(Deserialize)]
struct RawSshKey {
    id: String,
    #[serde(default)]
    comment: Option<String>,
    fingerprint: String,
    #[serde(default)]
    created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    updated_at: Option<DateTime<Utc>>,
}

// ============================================================================
// HTTP transport & Heroku client
// ============================================================================

enum FetchError {
    Source(SourceError),
    NotFound,
}

struct Fetched {
    status: StatusCode,
    bytes: Vec<u8>,
    next_range: Option<String>,
}

/// Read-only HTTP client for the Heroku Platform API v3.
pub(crate) struct Heroku {
    client: Client,
    origin: Url,
    backoff_unit: Duration,
}

impl fmt::Debug for Heroku {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Heroku")
            .field("origin", &self.origin.as_str())
            .finish_non_exhaustive()
    }
}

fn classify_forbidden(bytes: &[u8]) -> SourceError {
    if let Ok(body) = serde_json::from_slice::<RawErrorBody>(bytes) {
        let id = body.id.as_deref().unwrap_or_default().to_ascii_lowercase();
        let message = body
            .message
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if matches!(
            id.as_str(),
            "not_in_enterprise"
                | "upgrade_required"
                | "plan_not_included"
                | "payment_required"
                | "feature_not_available"
        ) || message.contains("enterprise account is required")
            || message.contains("requires heroku enterprise")
            || message.contains("requires private spaces")
            || message.contains("not available on your plan")
        {
            return SourceError::PlanNotIncluded;
        }
    }
    SourceError::PermissionDenied
}

impl Heroku {
    pub(crate) fn production() -> Result<Self, SourceError> {
        let origin = Url::parse(API_ORIGIN).map_err(|_| SourceError::Unavailable)?;
        Self::new(origin)
    }

    pub(crate) fn new(origin: Url) -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(origin.scheme() == "https")
            .redirect(Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .user_agent(USER_AGENT)
            .build()
            .map_err(|_| SourceError::Unavailable)?;
        Ok(Self {
            client,
            origin,
            backoff_unit: DEFAULT_BACKOFF_UNIT,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_backoff_unit(mut self, unit: Duration) -> Self {
        self.backoff_unit = unit;
        self
    }

    /// Safely constructs a URL by percent-encoding each path segment and refusing empty or
    /// dot-traversal (`"."`, `".."`) segments.
    pub(crate) fn endpoint(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<Url, SourceError> {
        let mut url = self.origin.clone();
        url.set_query(None);
        url.set_fragment(None);
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| SourceError::Unavailable)?;
            path.clear();
            for segment in segments {
                if segment.is_empty() || *segment == "." || *segment == ".." {
                    return Err(SourceError::InvalidResponse);
                }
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

    async fn fetch_raw(
        &self,
        url: Url,
        range: Option<&str>,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Fetched, FetchError> {
        let bearer = token.bearer().map_err(FetchError::Source)?;
        let mut rate_limited = false;
        let mut retries = 0u32;
        loop {
            let mut request = self
                .client
                .get(url.clone())
                .header(header::ACCEPT, HEROKU_ACCEPT)
                .header(header::AUTHORIZATION, bearer.clone());
            if let Some(range) = range {
                request = request.header(header::RANGE, range);
            }
            let response = match tokio::time::timeout_at(deadline, request.send()).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Err(FetchError::Source(SourceError::Unavailable)),
                Err(_) if rate_limited => return Err(FetchError::Source(SourceError::RateLimited)),
                Err(_) => return Err(FetchError::Source(SourceError::Unavailable)),
            };
            let status = response.status();
            match status {
                StatusCode::OK | StatusCode::PARTIAL_CONTENT => {
                    let next_range = response
                        .headers()
                        .get("next-range")
                        .and_then(|value| value.to_str().ok())
                        .map(str::trim)
                        .filter(|value| !value.is_empty())
                        .map(str::to_owned);
                    let bytes =
                        match open_compliance_core::connector_response_limit::read_response_body(
                            response,
                            Some(deadline),
                            None,
                        )
                        .await
                        {
                            Ok(bytes) => bytes,
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TooLarge,
                            ) => return Err(FetchError::Source(SourceError::ResponseTooLarge)),
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::Transport,
                            ) => return Err(FetchError::Source(SourceError::Unavailable)),
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TimedOut,
                            ) if rate_limited => {
                                return Err(FetchError::Source(SourceError::RateLimited));
                            }
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TimedOut,
                            ) => return Err(FetchError::Source(SourceError::Unavailable)),
                        };
                    return Ok(Fetched {
                        status,
                        bytes,
                        next_range,
                    });
                }
                StatusCode::UNAUTHORIZED => {
                    return Err(FetchError::Source(SourceError::Authentication));
                }
                StatusCode::PAYMENT_REQUIRED => {
                    return Err(FetchError::Source(SourceError::PlanNotIncluded));
                }
                StatusCode::FORBIDDEN => {
                    let bytes =
                        match open_compliance_core::connector_response_limit::read_response_body(
                            response,
                            Some(deadline),
                            None,
                        )
                        .await
                        {
                            Ok(bytes) => bytes,
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TooLarge,
                            ) => return Err(FetchError::Source(SourceError::ResponseTooLarge)),
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::Transport,
                            ) => Vec::new(),
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TimedOut,
                            ) if rate_limited => {
                                return Err(FetchError::Source(SourceError::RateLimited));
                            }
                            Err(
                                open_compliance_core::connector_response_limit::BodyReadError::TimedOut,
                            ) => return Err(FetchError::Source(SourceError::Unavailable)),
                        };
                    return Err(FetchError::Source(classify_forbidden(&bytes)));
                }
                StatusCode::NOT_FOUND => return Err(FetchError::NotFound),
                StatusCode::TOO_MANY_REQUESTS => {
                    rate_limited = true;
                    if retries >= MAX_RATE_LIMIT_RETRIES {
                        return Err(FetchError::Source(SourceError::RateLimited));
                    }
                    let wait = retry_after_header(response.headers(), Utc::now()).map_or_else(
                        || self.backoff_unit * 2u32.pow(retries),
                        |named| {
                            if named.is_zero() {
                                self.backoff_unit * 2u32.pow(retries)
                            } else {
                                named
                            }
                        },
                    );
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Err(FetchError::Source(SourceError::RateLimited));
                    }
                    tokio::time::sleep(wait).await;
                    retries += 1;
                }
                status if status.is_redirection() => {
                    return Err(FetchError::Source(SourceError::InvalidResponse));
                }
                _ => return Err(FetchError::Source(SourceError::Unavailable)),
            }
        }
    }

    async fn get_object<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
        token: &AccessToken,
        deadline: Instant,
        not_found_as_plan: bool,
    ) -> Result<T, SourceError> {
        let url = self.endpoint(segments, query)?;
        let fetched = match self.fetch_raw(url, None, token, deadline).await {
            Ok(fetched) => fetched,
            Err(FetchError::Source(err)) => return Err(err),
            Err(FetchError::NotFound) => {
                return Err(if not_found_as_plan {
                    SourceError::PlanNotIncluded
                } else {
                    SourceError::Unavailable
                });
            }
        };
        serde_json::from_slice(&fetched.bytes).map_err(|_| SourceError::InvalidResponse)
    }

    /// Follows Heroku `Range` / `Next-Range` (`206 Partial Content`) pagination until complete or
    /// bounded by loop/page guards.
    async fn list<T: DeserializeOwned>(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
        token: &AccessToken,
        deadline: Instant,
        not_found_as_plan: bool,
    ) -> Listing<T> {
        let url = match self.endpoint(segments, query) {
            Ok(url) => url,
            Err(error) => {
                return Listing {
                    items: Vec::new(),
                    error: Some(error),
                };
            }
        };
        let mut items = Vec::new();
        let mut range: Option<String> = None;
        let mut seen_ranges = BTreeSet::new();
        let mut pages = 0usize;
        loop {
            let first = pages == 0;
            let fetched = match self
                .fetch_raw(url.clone(), range.as_deref(), token, deadline)
                .await
            {
                Ok(fetched) => fetched,
                Err(FetchError::NotFound) if first => {
                    return Listing {
                        items,
                        error: Some(if not_found_as_plan {
                            SourceError::PlanNotIncluded
                        } else {
                            SourceError::Unavailable
                        }),
                    };
                }
                Err(FetchError::Source(error)) if first => {
                    return Listing {
                        items,
                        error: Some(error),
                    };
                }
                Err(FetchError::Source(SourceError::RateLimited)) => {
                    return Listing {
                        items,
                        error: Some(SourceError::RateLimited),
                    };
                }
                Err(FetchError::Source(SourceError::Authentication)) => {
                    return Listing {
                        items,
                        error: Some(SourceError::Authentication),
                    };
                }
                Err(FetchError::Source(SourceError::ResponseTooLarge)) => {
                    return Listing {
                        items,
                        error: Some(SourceError::ResponseTooLarge),
                    };
                }
                Err(FetchError::Source(_) | FetchError::NotFound) => {
                    return Listing {
                        items,
                        error: Some(SourceError::PaginationGap),
                    };
                }
            };
            let page: Vec<T> = match serde_json::from_slice(&fetched.bytes) {
                Ok(page) => page,
                Err(_) => {
                    return Listing {
                        items,
                        error: Some(if first {
                            SourceError::InvalidResponse
                        } else {
                            SourceError::PaginationGap
                        }),
                    };
                }
            };
            items.extend(page);
            pages += 1;
            if fetched.status == StatusCode::OK {
                return Listing { items, error: None };
            }
            // HTTP 206 Partial Content MUST include a fresh Next-Range header to continue.
            let Some(next) = fetched.next_range else {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            };
            if pages >= MAX_PAGES || !seen_ranges.insert(next.clone()) {
                return Listing {
                    items,
                    error: Some(SourceError::PaginationGap),
                };
            }
            range = Some(next);
        }
    }

    pub(crate) async fn account(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Account, SourceError> {
        let raw: RawAccount = self
            .get_object(&["account"], &[], token, deadline, false)
            .await?;
        Ok(Account {
            id: raw.id,
            email: raw.email,
            name: raw.name,
            two_factor_authentication: raw.two_factor_authentication,
            federated: raw.federated,
            identity_provider: raw.identity_provider.map(Into::into),
        })
    }

    /// Confirms the OAuth token carries the `read` scope (in addition to `identity` checked by
    /// `GET /account`) by issuing a bounded `GET /apps` call (`Range: id ..; max=1;`) and
    /// verifying the response decodes as a JSON array.
    pub(crate) async fn verify_read_scope(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<(), SourceError> {
        let url = self.endpoint(&["apps"], &[])?;
        let fetched = match self
            .fetch_raw(url, Some("id ..; max=1;"), token, deadline)
            .await
        {
            Ok(fetched) => fetched,
            Err(FetchError::Source(err)) => return Err(err),
            Err(FetchError::NotFound) => return Err(SourceError::Unavailable),
        };
        serde_json::from_slice::<Vec<serde::de::IgnoredAny>>(&fetched.bytes)
            .map(|_| ())
            .map_err(|_| SourceError::InvalidResponse)
    }

    pub(crate) async fn enterprise_accounts(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<EnterpriseAccount> {
        let raw = self
            .list::<RawEnterpriseAccount>(&["enterprise-accounts"], &[], token, deadline, true)
            .await;
        Listing {
            items: raw.items.into_iter().map(Into::into).collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn enterprise_account_detail(
        &self,
        id: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<EnterpriseAccount, SourceError> {
        let raw: RawEnterpriseAccount = self
            .get_object(&["enterprise-accounts", id], &[], token, deadline, true)
            .await?;
        Ok(raw.into())
    }

    pub(crate) async fn enterprise_account_members(
        &self,
        id: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<EnterpriseAccountMember> {
        let raw = self
            .list::<RawEnterpriseAccountMember>(
                &["enterprise-accounts", id, "members"],
                &[],
                token,
                deadline,
                true,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|member| EnterpriseAccountMember {
                    id: member.id,
                    user_id: member.user.id.unwrap_or_default(),
                    email: member.user.email.unwrap_or_default(),
                    permissions: member
                        .permissions
                        .into_iter()
                        .map(RawPermissionItem::into_name)
                        .filter(|perm| !perm.is_empty())
                        .collect(),
                    two_factor_authentication: member.two_factor_authentication,
                    identity_provider: member.identity_provider.map(Into::into),
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn enterprise_account_teams(
        &self,
        id: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<Team> {
        let raw = self
            .list::<RawTeam>(
                &["enterprise-accounts", id, "teams"],
                &[],
                token,
                deadline,
                true,
            )
            .await;
        Listing {
            items: raw.items.into_iter().map(Into::into).collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn enterprise_account_archives(
        &self,
        id: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<AuditArchive> {
        let raw = self
            .list::<RawAuditArchive>(
                &["enterprise-accounts", id, "archives"],
                &[],
                token,
                deadline,
                true,
            )
            .await;
        let mut items = Vec::with_capacity(raw.items.len());
        let mut parse_error = false;
        for archive in raw.items {
            let Some(month) = archive.month.into_u32() else {
                parse_error = true;
                continue;
            };
            let has_url = archive
                .url
                .as_deref()
                .is_some_and(|url| !url.trim().is_empty());
            // Schema https://api.heroku.com/schema (definitions.archive) defines no `id` property;
            // synthesize a deterministic calendar-month key from `(year, month)`.
            let key = format!("{:04}-{:02}", archive.year, month);
            items.push(AuditArchive {
                id: key,
                year: archive.year,
                month,
                created_at: archive.created_at,
                checksum: archive
                    .checksum
                    .map(|val| val.trim().to_owned())
                    .filter(|val| !val.is_empty()),
                size: archive.size,
                has_url,
            });
        }
        Listing {
            items,
            error: raw
                .error
                .or_else(|| parse_error.then_some(SourceError::InvalidResponse)),
        }
    }

    pub(crate) async fn enterprise_account_events_day(
        &self,
        id: &str,
        day: NaiveDate,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<AuditEventsDay, SourceError> {
        let day_param = day.format("%Y-%m-%d").to_string();
        let events: Vec<RawAuditEvent> = self
            .get_object(
                &["enterprise-accounts", id, "events"],
                &[("day", day_param.as_str())],
                token,
                deadline,
                true,
            )
            .await?;
        let event_count = u32::try_from(events.len()).unwrap_or(u32::MAX);
        let types: BTreeSet<String> = events
            .into_iter()
            .filter_map(|event| event.event_type)
            .map(|kind| kind.trim().to_owned())
            .filter(|kind| !kind.is_empty())
            .collect();
        Ok(AuditEventsDay {
            day,
            event_count,
            event_types: types.into_iter().collect(),
        })
    }

    pub(crate) async fn teams(&self, token: &AccessToken, deadline: Instant) -> Listing<Team> {
        let raw = self
            .list::<RawTeam>(&["teams"], &[], token, deadline, true)
            .await;
        Listing {
            items: raw.items.into_iter().map(Into::into).collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn team_detail(
        &self,
        team_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<Team, SourceError> {
        let raw: RawTeam = self
            .get_object(&["teams", team_id_or_name], &[], token, deadline, false)
            .await?;
        Ok(raw.into())
    }

    pub(crate) async fn team_members(
        &self,
        team_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<TeamMember> {
        let raw = self
            .list::<RawTeamMember>(
                &["teams", team_id_or_name, "members"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|member| {
                    let email = member
                        .email
                        .or_else(|| member.user.as_ref().and_then(|user| user.email.clone()))
                        .unwrap_or_default();
                    let user_id = member.user.and_then(|user| user.id);
                    TeamMember {
                        id: member.id,
                        user_id,
                        email,
                        member_role: member.member_role,
                        two_factor_authentication: member.two_factor_authentication,
                        federated: member.federated,
                        identity_provider: member.identity_provider.map(Into::into),
                    }
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn team_preferences(
        &self,
        team_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<TeamPreferences, SourceError> {
        let raw: RawTeamPreferences = self
            .get_object(
                &["teams", team_id_or_name, "preferences"],
                &[],
                token,
                deadline,
                false,
            )
            .await?;
        Ok(TeamPreferences {
            default_permission: raw.default_permission,
            addons_controls: raw.addons_controls,
        })
    }

    pub(crate) async fn team_invitations(
        &self,
        team_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<TeamInvitation> {
        let raw = self
            .list::<RawTeamInvitation>(
                &["teams", team_id_or_name, "invitations"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|inv| TeamInvitation {
                    id: inv.id,
                    user_email: inv.user.email.unwrap_or_default(),
                    invited_role: inv.invited_role,
                    invited_by_email: inv.invited_by.and_then(|by| by.email),
                    created_at: inv.created_at,
                    updated_at: inv.updated_at,
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn team_identity_providers(
        &self,
        team_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<IdentityProviderDetail> {
        let raw = self
            .list::<RawIdentityProviderDetail>(
                &["teams", team_name, "identity-providers"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|idp| {
                    let (not_before, not_after, parse_error) = match idp.certificate.as_deref() {
                        Some(pem) if !pem.trim().is_empty() => {
                            match parse_pem_certificate_validity(pem) {
                                Some((start, end)) => (Some(start), Some(end), false),
                                None => (None, None, true),
                            }
                        }
                        _ => (None, None, false),
                    };
                    IdentityProviderDetail {
                        id: idp.id,
                        entity_id: idp.entity_id,
                        sso_target_url: idp.sso_target_url,
                        slo_target_url: idp.slo_target_url,
                        updated_at: idp.updated_at,
                        certificate_not_before: not_before,
                        certificate_not_after: not_after,
                        certificate_parse_error: parse_error,
                    }
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn team_apps(
        &self,
        team: &Team,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<TeamApp> {
        let raw = self
            .list::<RawTeamApp>(&["teams", &team.name, "apps"], &[], token, deadline, false)
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|app| TeamApp {
                    id: app.id,
                    name: app.name,
                    team_id: team.id.clone(),
                    team_name: team.name.clone(),
                    locked: app.locked,
                    archived_at: app.archived_at,
                    internal_routing: app.internal_routing,
                    space: app.space.map(Into::into),
                    stack: app.stack.and_then(|stack| stack.name),
                    build_stack: app.build_stack.and_then(|stack| stack.name),
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn team_addons(
        &self,
        team_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<Addon> {
        let raw = self
            .list::<RawAddon>(&["teams", team_name, "addons"], &[], token, deadline, false)
            .await;
        Listing {
            items: raw.items.into_iter().map(Into::into).collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn team_allowed_addon_services(
        &self,
        team_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<AllowedAddonService> {
        let raw = self
            .list::<RawAllowedAddonService>(
                &["teams", team_name, "allowed-addon-services"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|svc| AllowedAddonService {
                    id: svc.addon_service.id,
                    name: svc.addon_service.name,
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn apps(&self, token: &AccessToken, deadline: Instant) -> Listing<App> {
        let raw = self
            .list::<RawApp>(&["apps"], &[], token, deadline, false)
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|app| {
                    let owner_team = app.team.or(app.organization);
                    App {
                        id: app.id,
                        name: app.name,
                        team_id: owner_team.as_ref().and_then(|team| team.id.clone()),
                        team_name: owner_team.and_then(|team| team.name),
                        space: app.space.map(Into::into),
                        generation: app.generation.and_then(|item| item.name),
                        stack: app.stack.and_then(|stack| stack.name),
                        build_stack: app.build_stack.and_then(|stack| stack.name),
                        acm: app.acm,
                        internal_routing: app.internal_routing,
                        archived_at: app.archived_at,
                        released_at: app.released_at,
                        region: app.region.and_then(|region| region.name),
                    }
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn team_app_collaborators(
        &self,
        app_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<Collaborator> {
        let raw = self
            .list::<RawCollaborator>(
                &["teams", "apps", app_id_or_name, "collaborators"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        map_collaborators(raw)
    }

    pub(crate) async fn app_collaborators(
        &self,
        app_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<Collaborator> {
        let raw = self
            .list::<RawCollaborator>(
                &["apps", app_id_or_name, "collaborators"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        map_collaborators(raw)
    }

    pub(crate) async fn app_addons(
        &self,
        app_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<Addon> {
        let raw = self
            .list::<RawAddon>(
                &["apps", app_id_or_name, "addons"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        Listing {
            items: raw.items.into_iter().map(Into::into).collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn app_domains(
        &self,
        app_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<Domain> {
        let raw = self
            .list::<RawDomain>(
                &["apps", app_id_or_name, "domains"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|domain| Domain {
                    id: domain.id,
                    hostname: domain.hostname,
                    kind: domain.kind,
                    status: domain.status,
                    acm_status: domain.acm_status,
                    acm_status_reason: domain.acm_status_reason,
                    sni_endpoint_id: domain.sni_endpoint.as_ref().and_then(|sni| sni.id.clone()),
                    sni_endpoint_name: domain.sni_endpoint.and_then(|sni| sni.name),
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn app_sni_endpoints(
        &self,
        app_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<SniEndpoint> {
        let raw = self
            .list::<RawSniEndpoint>(
                &["apps", app_id_or_name, "sni-endpoints"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|sni| SniEndpoint {
                    id: sni.id,
                    name: sni.name,
                    domains: sni.domains,
                    ssl_cert: sni.ssl_cert.map(|cert| SslCert {
                        id: cert.id,
                        ca_signed: cert.ca_signed,
                        self_signed: cert.self_signed,
                        issuer: cert.issuer,
                        subject: cert.subject,
                        cert_domains: cert.cert_domains,
                        starts_at: cert.starts_at,
                        expires_at: cert.expires_at,
                    }),
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn app_features(
        &self,
        app_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<AppFeature> {
        let raw = self
            .list::<RawAppFeature>(
                &["apps", app_id_or_name, "features"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|feature| AppFeature {
                    id: feature.id,
                    name: feature.name,
                    enabled: feature.enabled,
                    state: feature.state,
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn app_log_drains(
        &self,
        app_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<LogDrain> {
        let raw = self
            .list::<RawLogDrain>(
                &["apps", app_id_or_name, "log-drains"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|drain| {
                    let (scheme, host_port, has_insecure_fragment, redacted_url) =
                        redact_drain_url(&drain.url);
                    LogDrain {
                        id: drain.id,
                        addon_name: drain.addon.and_then(|addon| addon.name),
                        scheme,
                        host_port,
                        redacted_url,
                        has_insecure_fragment,
                        created_at: drain.created_at,
                    }
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn app_telemetry_drains(
        &self,
        app_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<TelemetryDrain> {
        let raw = self
            .list::<RawTelemetryDrain>(
                &["apps", app_id_or_name, "telemetry-drains"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        map_telemetry_drains(raw)
    }

    pub(crate) async fn space_telemetry_drains(
        &self,
        space_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<TelemetryDrain> {
        let raw = self
            .list::<RawTelemetryDrain>(
                &["spaces", space_id_or_name, "telemetry-drains"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        map_telemetry_drains(raw)
    }

    pub(crate) async fn spaces(&self, token: &AccessToken, deadline: Instant) -> Listing<Space> {
        let raw = self
            .list::<RawSpace>(&["spaces"], &[], token, deadline, true)
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|space| Space {
                    id: space.id,
                    name: space.name,
                    shield: space.shield,
                    state: space.state,
                    region: space.region.and_then(|region| region.name),
                    generation: space.generation.and_then(|item| item.name),
                    organization_name: space.team.or(space.organization).and_then(|org| org.name),
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn space_inbound_ruleset(
        &self,
        space_id_or_name: &str,
        token: &AccessToken,
        deadline: Instant,
    ) -> Result<InboundRuleset, SourceError> {
        let raw: RawInboundRuleset = self
            .get_object(
                &["spaces", space_id_or_name, "inbound-ruleset"],
                &[],
                token,
                deadline,
                true,
            )
            .await?;
        Ok(InboundRuleset {
            id: raw.id,
            created_at: raw.created_at,
            created_by: raw.created_by,
            rules: raw
                .rules
                .into_iter()
                .map(|rule| InboundRule {
                    action: rule.action,
                    source: rule.source,
                })
                .collect(),
        })
    }

    pub(crate) async fn stacks(&self, token: &AccessToken, deadline: Instant) -> Listing<Stack> {
        let raw = self
            .list::<RawStack>(&["stacks"], &[], token, deadline, false)
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|stack| Stack {
                    id: stack.id,
                    name: stack.name,
                    state: stack.state,
                    default: stack.default,
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn oauth_authorizations(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<OAuthAuthorization> {
        let raw = self
            .list::<RawOAuthAuthorization>(
                &["oauth", "authorizations"],
                &[],
                token,
                deadline,
                false,
            )
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|auth| OAuthAuthorization {
                    id: auth.id,
                    description: auth.description,
                    scope: auth.scope,
                    client_id: auth.client.as_ref().and_then(|client| client.id.clone()),
                    client_name: auth.client.and_then(|client| client.name),
                    created_at: auth.created_at,
                    updated_at: auth.updated_at,
                    access_token_expires_in: auth.access_token.and_then(|meta| meta.expires_in),
                    refresh_token_expires_in: auth.refresh_token.and_then(|meta| meta.expires_in),
                    user_id: auth.user.as_ref().and_then(|user| user.id.clone()),
                    user_email: auth.user.and_then(|user| user.email),
                })
                .collect(),
            error: raw.error,
        }
    }

    pub(crate) async fn account_keys(
        &self,
        token: &AccessToken,
        deadline: Instant,
    ) -> Listing<SshKey> {
        let raw = self
            .list::<RawSshKey>(&["account", "keys"], &[], token, deadline, false)
            .await;
        Listing {
            items: raw
                .items
                .into_iter()
                .map(|key| SshKey {
                    id: key.id,
                    comment: key.comment,
                    fingerprint: key.fingerprint,
                    created_at: key.created_at,
                    updated_at: key.updated_at,
                })
                .collect(),
            error: raw.error,
        }
    }
}

fn map_collaborators(raw: Listing<RawCollaborator>) -> Listing<Collaborator> {
    Listing {
        items: raw
            .items
            .into_iter()
            .map(|collab| Collaborator {
                id: collab.id,
                user_id: collab.user.id,
                user_email: collab.user.email,
                user_federated: collab.user.federated,
                collaborator_role: collab.collaborator_role,
                permissions: collab
                    .permissions
                    .into_iter()
                    .map(RawPermissionItem::into_name)
                    .filter(|perm| !perm.is_empty())
                    .collect(),
                created_at: collab.created_at,
                updated_at: collab.updated_at,
            })
            .collect(),
        error: raw.error,
    }
}

fn map_telemetry_drains(raw: Listing<RawTelemetryDrain>) -> Listing<TelemetryDrain> {
    Listing {
        items: raw
            .items
            .into_iter()
            .map(|drain| {
                let (exporter_scheme, exporter_redacted_endpoint) = drain
                    .exporter
                    .as_ref()
                    .and_then(|exporter| exporter.endpoint.as_deref())
                    .map(redact_endpoint_url)
                    .map_or((None, None), |(scheme, endpoint)| {
                        (Some(scheme), Some(endpoint))
                    });
                TelemetryDrain {
                    id: drain.id,
                    owner_id: drain.owner.as_ref().and_then(|owner| owner.id.clone()),
                    owner_type: drain.owner.and_then(|owner| owner.owner_type),
                    signals: drain.signals,
                    exporter_type: drain.exporter.and_then(|exporter| exporter.exporter_type),
                    exporter_scheme,
                    exporter_redacted_endpoint,
                }
            })
            .collect(),
        error: raw.error,
    }
}
