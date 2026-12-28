//! Shared HTTP client hardening, bounded response body streaming, RFC 9110 rate-limit header
//! parsing, and redacted secret header token helpers for read-only API connectors.

use std::{fmt, sync::Arc, time::Duration};

use chrono::{DateTime, Utc};
pub use open_compliance_core::connector_response_limit::{
    BodyReadError, CheckedResponseBody, RESPONSE_TOO_LARGE_PHRASE, RESPONSE_TOO_LARGE_REASON,
    read_error_body, read_response_body, read_response_prefix, read_response_status_first,
};
pub use open_compliance_core::http_defaults::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use open_compliance_core::net_guard::ServerResolver;
use reqwest::{
    Client, ClientBuilder, Response,
    header::{HeaderMap, HeaderValue},
    redirect::Policy,
};
use serde::{Deserialize, Deserializer, de};
use tokio::time::Instant;
use url::{Host, Url};

use crate::http::retry_after_header;
use crate::secret_file;

/// Maximum response body bytes buffered from one connector HTTP response, reusing the repository's
/// shared evidence object cap (`open_compliance_core::evidence_store::MAX_OBJECT_BYTES`, 8 MiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = open_compliance_core::evidence_store::MAX_OBJECT_BYTES;

/// Most pages one connector listing follows before it stops and reports a pagination gap. A
/// connector whose API pages differently names its own cap next to its client and says why.
pub const MAX_PAGES: usize = 500;

/// Validates a server address that an administrator types: a strict `https://` origin with a DNS
/// hostname and an optional port. User information, a path, a query, a fragment, localhost and IP
/// literals are refused (SSRF).
pub fn https_host_origin(value: &str) -> Option<Url> {
    let url = Url::parse(value.trim()).ok()?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let Host::Domain(domain) = url.host()? else {
        return None;
    };
    let lower = domain.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || !lower.contains('.')
    {
        return None;
    }
    Some(url)
}

/// Deserializes an optional RFC 3339 timestamp, treating absent, `null`, and blank strings as
/// `None` and rejecting invalid strings or unexpected JSON types cleanly.
pub fn deserialize_optional_timestamp<'de, D>(
    deserializer: D,
) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    let Some(text) = raw else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| Some(dt.with_timezone(&Utc)))
        .map_err(de::Error::custom)
}

/// Minimum integer treated as a Unix epoch timestamp rather than relative delta seconds
/// (September 2001). Prevents past/current-second epoch timestamps under clock skew from being
/// misread as multi-decade delays.
const UNIX_EPOCH_THRESHOLD: u64 = 1_000_000_000;

/// Sensitive HTTP header token held in memory only for a run: redacted in `Debug`, marked
/// sensitive when converted to a [`HeaderValue`], and wiped with volatile writes on drop.
pub struct RedactedHeaderToken(String);

impl fmt::Debug for RedactedHeaderToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RedactedHeaderToken(..)")
    }
}

impl Drop for RedactedHeaderToken {
    fn drop(&mut self) {
        secret_file::wipe_string(&mut self.0);
    }
}

impl RedactedHeaderToken {
    /// Constructs a redacted header token formatted as `"{scheme} {trimmed_secret}"` (for example
    /// `"token <secret>"` or `"Bearer <secret>"`). Trims surrounding whitespace from `secret`;
    /// returns `None` when `scheme` or `secret` is empty or contains whitespace, control
    /// characters, or non-ASCII bytes.
    pub fn with_scheme(scheme: &str, secret: &str) -> Option<Self> {
        let trimmed_scheme = scheme.trim();
        let trimmed_secret = secret.trim();
        if trimmed_scheme.is_empty()
            || trimmed_secret.is_empty()
            || !trimmed_scheme.bytes().all(|byte| byte.is_ascii_graphic())
            || !trimmed_secret.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return None;
        }
        let mut formatted = format!("{trimmed_scheme} {trimmed_secret}");
        if HeaderValue::from_str(&formatted).is_err() {
            secret_file::wipe_string(&mut formatted);
            return None;
        }
        Some(Self(formatted))
    }

    /// Constructs a redacted header token with no scheme prefix. Trims surrounding whitespace;
    /// returns `None` when empty or containing whitespace, control characters, or non-ASCII bytes.
    pub fn raw(secret: &str) -> Option<Self> {
        let trimmed = secret.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_graphic()) {
            return None;
        }
        let mut owned = trimmed.to_owned();
        if HeaderValue::from_str(&owned).is_err() {
            secret_file::wipe_string(&mut owned);
            return None;
        }
        Some(Self(owned))
    }

    /// Converts the stored token into a sensitive [`HeaderValue`].
    pub fn header_value(&self) -> Option<HeaderValue> {
        let mut value = HeaderValue::from_str(&self.0).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

/// Builds a hardened [`Client`] with redirects disabled (`Policy::none()`), rustls webpki roots
/// (via workspace `reqwest` features), explicit `https_only` enforcement, bounded per-request
/// `timeout`, and the Open Compliance user agent.
pub fn build_hardened_client(
    https_only: bool,
    timeout: Duration,
) -> Result<Client, reqwest::Error> {
    hardened(https_only, timeout).build()
}

/// Builds a client for the one server at `origin`, whose address an administrator typed: the
/// settings of [`build_hardened_client`], HTTPS only for an HTTPS origin, and no connection to this
/// machine or to a link-local address, whatever the name resolves to ([`ServerResolver`]).
/// Private network addresses work.
pub fn build_server_client(origin: &Url, timeout: Duration) -> Result<Client, reqwest::Error> {
    let https_only = origin.scheme() == "https";
    let mut builder = hardened(https_only, timeout);
    // Plain HTTP is a local test fixture: no setting accepts it.
    if https_only && let Some(domain) = origin.domain() {
        builder = builder.dns_resolver(Arc::new(ServerResolver::new(domain)));
    }
    builder.build()
}

/// Builds a client for a provider that serves each account at a host name of its own under the
/// domain at `origin`: the settings of [`build_hardened_client`], HTTPS only for an HTTPS origin.
pub fn build_accounts_client(origin: &Url, timeout: Duration) -> Result<Client, reqwest::Error> {
    let https_only = origin.scheme() == "https";
    let builder = hardened(https_only, timeout);
    // Plain HTTP is a local test fixture: no setting accepts it.
    #[cfg(any(test, feature = "test-support"))]
    let builder = if https_only {
        builder
    } else {
        builder.dns_resolver(Arc::new(crate::token_account::test_support::LocalNames))
    };
    builder.build()
}

fn hardened(https_only: bool, timeout: Duration) -> ClientBuilder {
    Client::builder()
        .https_only(https_only)
        .redirect(Policy::none())
        .timeout(timeout)
        .user_agent(open_compliance_core::http_defaults::USER_AGENT)
}

/// Streams a [`Response`] body up to the effective limit (`OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES`
/// when set, else `max_bytes`) before `deadline`, failing closed if the declared `Content-Length`
/// or accumulated streamed bytes exceed that limit.
pub async fn read_bounded_body(
    response: Response,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, BodyReadError> {
    read_response_body(response, Some(deadline), Some(max_bytes)).await
}

/// Parses a `Ratelimit-Reset` / `X-RateLimit-Reset` integer header, distinguishing Unix epoch
/// seconds (`value >= 1_000_000_000`) from relative delta seconds (`value < 1_000_000_000`).
pub fn ratelimit_reset(value: &str, now_unix: i64) -> Option<Duration> {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let parsed = trimmed.parse::<u64>().ok()?;
    let now_unix_u64 = u64::try_from(now_unix).unwrap_or(0);
    let seconds = if parsed >= UNIX_EPOCH_THRESHOLD {
        parsed.saturating_sub(now_unix_u64)
    } else {
        parsed
    };
    Some(Duration::from_secs(seconds))
}

/// Computes a positive rate-limit wait duration from HTTP response headers, checking `Retry-After`
/// first, then `ratelimit-reset`, then `x-ratelimit-reset`. Each header is filtered to non-zero
/// durations independently so `Retry-After: 0` or a past HTTP-date falls through to
/// `ratelimit-reset` / `x-ratelimit-reset` instead of suppressing them.
pub fn rate_limit_wait(headers: &HeaderMap, now: DateTime<Utc>) -> Option<Duration> {
    let retry_after_wait = retry_after_header(headers, now).filter(|wait| !wait.is_zero());
    if retry_after_wait.is_some() {
        return retry_after_wait;
    }
    let now_unix = now.timestamp();
    headers
        .get("ratelimit-reset")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| ratelimit_reset(value, now_unix))
        .filter(|wait| !wait.is_zero())
        .or_else(|| {
            headers
                .get("x-ratelimit-reset")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| ratelimit_reset(value, now_unix))
                .filter(|wait| !wait.is_zero())
        })
}

/// Computes exponential backoff `unit * 2^retries` using saturating arithmetic.
pub fn backoff_delay(unit: Duration, retries: u32) -> Duration {
    unit.saturating_mul(2u32.saturating_pow(retries))
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn redacted_header_token_redacts_debug_marks_sensitive_and_rejects_invalid() {
        let token = RedactedHeaderToken::with_scheme("token", "  snyk-secret-abc  ").unwrap();
        assert!(!format!("{token:?}").contains("snyk-secret-abc"));
        let header_value = token.header_value().unwrap();
        assert!(header_value.is_sensitive());
        assert_eq!(header_value.to_str().unwrap(), "token snyk-secret-abc");

        let raw = RedactedHeaderToken::raw("  plain-secret  ").unwrap();
        assert!(!format!("{raw:?}").contains("plain-secret"));
        let raw_value = raw.header_value().unwrap();
        assert!(raw_value.is_sensitive());
        assert_eq!(raw_value.to_str().unwrap(), "plain-secret");

        for invalid in ["", "   ", "has space", "line\nbreak", "non-ascii-é"] {
            assert!(RedactedHeaderToken::with_scheme("token", invalid).is_none());
            assert!(RedactedHeaderToken::raw(invalid).is_none());
        }
        assert!(RedactedHeaderToken::with_scheme("", "secret").is_none());
        assert!(RedactedHeaderToken::with_scheme("bad scheme", "secret").is_none());
    }
}
