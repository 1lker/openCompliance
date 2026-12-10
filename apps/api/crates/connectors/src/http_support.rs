//! Shared HTTP client hardening, bounded response body streaming, RFC 9110 rate-limit header
//! parsing, and redacted secret header token helpers for read-only API connectors.

use std::{fmt, time::Duration};

use chrono::{DateTime, Datelike, NaiveDateTime, Utc};
pub use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, BACKOFF_UNIT, REQUEST_TIMEOUT};
use reqwest::{
    Client, Response,
    header::{self, HeaderMap, HeaderValue},
    redirect::Policy,
};
use tokio::time::Instant;

use crate::secret_file;

/// Maximum response body bytes buffered from one connector HTTP response, reusing the repository's
/// shared evidence object cap (`open_compliance_core::evidence_store::MAX_OBJECT_BYTES`, 8 MiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = open_compliance_core::evidence_store::MAX_OBJECT_BYTES;

/// Bounded per-listing pagination cap matching sibling paginated connectors
/// (`apps/api/crates/okta/src/okta_connector/client.rs:27` and
/// `apps/api/crates/datadog/src/datadog/client.rs:66`).
pub const MAX_PAGES: usize = 500;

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
    Client::builder()
        .https_only(https_only)
        .redirect(Policy::none())
        .timeout(timeout)
        .user_agent("Open Compliance")
        .build()
}

/// Why [`read_bounded_body`] failed to buffer an HTTP response body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyReadError {
    /// Declared `Content-Length` or streamed body exceeded `max_bytes`.
    TooLarge,
    /// Streaming timed out at `deadline`.
    TimedOut,
    /// Underlying transport error while streaming response chunks.
    Transport,
}

/// Streams a [`Response`] body up to `max_bytes` bytes before `deadline`, failing closed if the
/// declared `Content-Length` or accumulated streamed bytes exceed `max_bytes`.
pub async fn read_bounded_body(
    mut response: Response,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, BodyReadError> {
    if response
        .content_length()
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Err(BodyReadError::TooLarge);
    }
    let mut bytes = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, response.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                if bytes
                    .len()
                    .checked_add(chunk.len())
                    .is_none_or(|total| total > max_bytes)
                {
                    return Err(BodyReadError::TooLarge);
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(Ok(None)) => return Ok(bytes),
            Ok(Err(_)) => return Err(BodyReadError::Transport),
            Err(_) => return Err(BodyReadError::TimedOut),
        }
    }
}

/// Parses an RFC 9110 HTTP-date (IMF-fixdate, ANSI C `asctime()`, or obsolete RFC 850).
pub fn http_date(value: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    if let Ok(at) = NaiveDateTime::parse_from_str(value, "%a, %d %b %Y %H:%M:%S GMT") {
        return Some(at.and_utc());
    }
    if let Ok(at) = NaiveDateTime::parse_from_str(value, "%a %b %e %H:%M:%S %Y") {
        return Some(at.and_utc());
    }
    let at = NaiveDateTime::parse_from_str(value, "%A, %d-%b-%y %H:%M:%S GMT").ok()?;
    let mut year = now.year() - now.year().rem_euclid(100) + at.year().rem_euclid(100);
    if year > now.year() + 50 {
        year -= 100;
    }
    at.with_year(year).map(|dt| dt.and_utc())
}

/// Parses a `Retry-After` header: delay-seconds or an RFC 9110 HTTP-date.
pub fn retry_after(value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value.parse::<u64>().ok().map(Duration::from_secs);
    }
    let at = http_date(value, now)?;
    Some((at - now).to_std().unwrap_or(Duration::ZERO))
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
    let retry_after_wait = headers
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| retry_after(value, now))
        .filter(|wait| !wait.is_zero());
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

    fn fixed_now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn retry_after_zero_falls_back_to_ratelimit_reset() {
        let now = fixed_now();
        let mut headers = HeaderMap::new();
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("0"));
        headers.insert("ratelimit-reset", HeaderValue::from_static("30"));

        assert_eq!(
            rate_limit_wait(&headers, now),
            Some(Duration::from_secs(30))
        );
    }

    #[test]
    fn past_http_date_retry_after_falls_back_to_x_ratelimit_reset() {
        let now = fixed_now();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::RETRY_AFTER,
            HeaderValue::from_static("Wed, 01 Jan 2020 00:00:00 GMT"),
        );
        headers.insert("x-ratelimit-reset", HeaderValue::from_static("25"));

        assert_eq!(
            rate_limit_wait(&headers, now),
            Some(Duration::from_secs(25))
        );

        // Past epoch in ratelimit-reset falls through to future epoch in x-ratelimit-reset.
        let mut epoch_headers = HeaderMap::new();
        let past_epoch = (now.timestamp() - 10).to_string();
        let future_epoch = (now.timestamp() + 45).to_string();
        epoch_headers.insert(
            "ratelimit-reset",
            HeaderValue::from_str(&past_epoch).unwrap(),
        );
        epoch_headers.insert(
            "x-ratelimit-reset",
            HeaderValue::from_str(&future_epoch).unwrap(),
        );
        assert_eq!(
            rate_limit_wait(&epoch_headers, now),
            Some(Duration::from_secs(45))
        );
    }

    #[test]
    fn positive_retry_after_wins_and_all_zero_returns_none() {
        let now = fixed_now();
        let mut positive = HeaderMap::new();
        positive.insert(header::RETRY_AFTER, HeaderValue::from_static("12"));
        positive.insert("ratelimit-reset", HeaderValue::from_static("30"));
        assert_eq!(
            rate_limit_wait(&positive, now),
            Some(Duration::from_secs(12))
        );

        let mut zeros = HeaderMap::new();
        zeros.insert(header::RETRY_AFTER, HeaderValue::from_static("0"));
        zeros.insert("ratelimit-reset", HeaderValue::from_static("0"));
        zeros.insert("x-ratelimit-reset", HeaderValue::from_static("0"));
        assert_eq!(rate_limit_wait(&zeros, now), None);
    }

    #[test]
    fn http_date_parses_all_three_rfc9110_formats() {
        let now = fixed_now();
        let expected = DateTime::parse_from_rfc3339("2026-12-10T12:00:42Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(
            http_date("Thu, 10 Dec 2026 12:00:42 GMT", now),
            Some(expected)
        );
        assert_eq!(http_date("Thu Dec 10 12:00:42 2026", now), Some(expected));
        assert_eq!(
            http_date("Thursday, 10-Dec-26 12:00:42 GMT", now),
            Some(expected)
        );
        assert_eq!(
            retry_after("Thu, 10 Dec 2026 12:00:42 GMT", now),
            Some(Duration::from_secs(42))
        );
    }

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

    #[test]
    fn build_hardened_client_succeeds() {
        assert!(build_hardened_client(true, REQUEST_TIMEOUT).is_ok());
        assert!(build_hardened_client(false, REQUEST_TIMEOUT).is_ok());
    }
}
