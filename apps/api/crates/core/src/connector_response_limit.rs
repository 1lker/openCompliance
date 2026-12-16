//! Deployment-wide HTTP response body size limit for connector readers and OIDC discovery/token
//! requests (`OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES`).
//!
//! - When unset (or empty), readers with a built-in limit keep it and uncapped readers stay
//!   uncapped. No default value is invented.
//! - When set, the configured byte limit replaces any built-in limit across every connector reader.
//! - Invalid values (zero, negative, non-numeric, or overflow) stop server startup.

use std::io;

use tokio::time::Instant;

use crate::config::{Lookup, invalid_setting, setting};

/// Environment variable setting the maximum HTTP response body size (in bytes) accepted by any
/// connector reader or OIDC provider HTTP request.
pub const SETTING: &str = "OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES";

/// Plain reason phrase stored in check evidence when a provider response exceeds the allowed limit.
pub const RESPONSE_TOO_LARGE_PHRASE: &str = "the response was larger than the deployment allows";

/// Plain reason sentence stored in check evidence when a provider response exceeds the allowed limit.
pub const RESPONSE_TOO_LARGE_REASON: &str = "The response was larger than the deployment allows.";

/// Why streaming an HTTP response body failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyReadError {
    /// Declared `Content-Length` or streamed bytes exceeded the effective response limit.
    TooLarge,
    /// Streaming did not finish before the deadline.
    TimedOut,
    /// Underlying HTTP transport error while streaming response chunks.
    Transport,
}

#[cfg(any(test, feature = "test-support"))]
tokio::task_local! {
    static TEST_DEPLOYMENT_LIMIT: Option<usize>;
}

/// Runs `future` with a task-local override for `OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES`
/// (`Some(bytes)` simulates the setting being configured; `None` simulates it being unset).
#[cfg(any(test, feature = "test-support"))]
pub async fn with_limit_for_tests<F, T>(limit: Option<usize>, future: F) -> T
where
    F: std::future::Future<Output = T>,
{
    TEST_DEPLOYMENT_LIMIT.scope(limit, future).await
}

/// Validates and parses `OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES` from the environment.
pub fn configure() -> io::Result<Option<usize>> {
    configure_from(&setting)
}

/// Validates and parses `OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES` from `lookup`.
pub fn configure_from(lookup: Lookup<'_>) -> io::Result<Option<usize>> {
    lookup(SETTING)
        .map(|value| {
            value
                .parse::<u64>()
                .ok()
                .filter(|bytes| *bytes > 0)
                .and_then(|bytes| usize::try_from(bytes).ok())
                .ok_or_else(|| {
                    invalid_setting(SETTING, "must be a whole number of bytes greater than zero")
                })
        })
        .transpose()
}

/// Returns the deployment-configured response limit (`OPEN_COMPLIANCE_CONNECTOR_RESPONSE_MAX_BYTES`),
/// or `None` when unset.
pub fn deployment_limit() -> Option<usize> {
    #[cfg(any(test, feature = "test-support"))]
    if let Ok(limit) = TEST_DEPLOYMENT_LIMIT.try_with(|limit| *limit) {
        return limit;
    }
    configure().ok().flatten()
}

/// Resolves the effective response byte limit for a connector reader:
/// - When the deployment setting is set, it replaces `built_in_limit`.
/// - When the deployment setting is unset, `built_in_limit` is kept (`None` stays uncapped).
pub fn effective_limit(built_in_limit: Option<usize>) -> Option<usize> {
    deployment_limit().or(built_in_limit)
}

/// Streams a `reqwest::Response` body while enforcing `effective_limit(built_in_limit)` and an
/// optional `deadline`.
///
/// Rejects responses whose declared `Content-Length` or accumulated streamed chunks exceed the
/// effective limit without buffering past that limit.
pub async fn read_response_body(
    response: reqwest::Response,
    deadline: Option<Instant>,
    built_in_limit: Option<usize>,
) -> Result<Vec<u8>, BodyReadError> {
    read_response_body_with_limit(response, deadline, effective_limit(built_in_limit)).await
}

/// Same as [`read_response_body`], using a pre-resolved `max_bytes` limit (`None` = uncapped).
pub async fn read_response_body_with_limit(
    mut response: reqwest::Response,
    deadline: Option<Instant>,
    max_bytes: Option<usize>,
) -> Result<Vec<u8>, BodyReadError> {
    if let Some(limit) = max_bytes
        && response
            .content_length()
            .is_some_and(|len| len > limit as u64)
    {
        return Err(BodyReadError::TooLarge);
    }
    let mut bytes = Vec::new();
    loop {
        let next = match deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, response.chunk()).await {
                Ok(result) => result,
                Err(_) => return Err(BodyReadError::TimedOut),
            },
            None => response.chunk().await,
        };
        match next {
            Ok(Some(chunk)) => {
                if let Some(limit) = max_bytes
                    && bytes
                        .len()
                        .checked_add(chunk.len())
                        .is_none_or(|total| total > limit)
                {
                    return Err(BodyReadError::TooLarge);
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(bytes),
            Err(_) => return Err(BodyReadError::Transport),
        }
    }
}

/// Outcome of reading a connector HTTP response status-first under the deployment limit.
#[derive(Debug, PartialEq, Eq)]
pub enum CheckedResponseBody {
    /// A `2xx` response whose body fit within the effective deployment limit.
    Success(Vec<u8>),
    /// A non-`2xx` response. `body` is `Some(bytes)` when the caller asked to inspect the
    /// diagnostic body and it fit within the effective limit, or `None` when the body was skipped
    /// or exceeded the limit — so the caller's existing classifier still runs on `status`.
    Error {
        status: reqwest::StatusCode,
        body: Option<Vec<u8>>,
    },
}

/// Reads a non-2xx diagnostic response body bounded by `effective_limit(built_in_limit)` and an
/// optional `deadline`.
///
/// - Returns `Ok(Some(bytes))` when the body fits within the effective limit.
/// - Returns `Ok(None)` when the body exceeds the effective limit (by `Content-Length` or while
///   streaming), so the caller's status classifier still runs instead of overwriting the HTTP
///   error with `ResponseTooLarge`.
/// - Propagates `Err(BodyReadError::TimedOut)` and `Err(BodyReadError::Transport)` so callers
///   that distinguish stalled or truncated error streams keep their existing behaviour.
pub async fn read_error_body(
    response: reqwest::Response,
    deadline: Option<Instant>,
    built_in_limit: Option<usize>,
) -> Result<Option<Vec<u8>>, BodyReadError> {
    match read_response_body(response, deadline, built_in_limit).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(BodyReadError::TooLarge) => Ok(None),
        Err(error @ (BodyReadError::TimedOut | BodyReadError::Transport)) => Err(error),
    }
}

/// Reads an HTTP response status-first under `effective_limit(built_in_limit)` and an optional
/// `deadline`:
/// - On `2xx`: enforces the effective limit strictly, returning `Err(BodyReadError::TooLarge)` if
///   the body exceeds the limit.
/// - On non-`2xx`: if `inspect_error_body(status)` is `false` (for example `429` retry handling or
///   an allowed `404`), skips reading the body entirely. Otherwise reads the diagnostic body via
///   [`read_error_body`], returning `body: None` when over the limit so the caller's classifier
///   still runs on `status`.
pub async fn read_response_status_first(
    response: reqwest::Response,
    deadline: Option<Instant>,
    built_in_limit: Option<usize>,
    inspect_error_body: impl FnOnce(reqwest::StatusCode) -> bool,
) -> Result<CheckedResponseBody, BodyReadError> {
    let status = response.status();
    if status.is_success() {
        read_response_body(response, deadline, built_in_limit)
            .await
            .map(CheckedResponseBody::Success)
    } else if inspect_error_body(status) {
        let body = read_error_body(response, deadline, built_in_limit).await?;
        Ok(CheckedResponseBody::Error { status, body })
    } else {
        Ok(CheckedResponseBody::Error { status, body: None })
    }
}

/// Streams at most `max_prefix_bytes` (capped further by the deployment limit when set) of a
/// non-2xx diagnostic response body, stopping once the cap is reached instead of returning
/// [`BodyReadError::TooLarge`].
pub async fn read_response_prefix(
    mut response: reqwest::Response,
    deadline: Option<Instant>,
    max_prefix_bytes: usize,
) -> Result<Vec<u8>, BodyReadError> {
    let cap = deployment_limit().map_or(max_prefix_bytes, |limit| limit.min(max_prefix_bytes));
    let mut bytes = Vec::new();
    while bytes.len() < cap {
        let next = match deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline, response.chunk()).await {
                Ok(result) => result,
                Err(_) => return Err(BodyReadError::TimedOut),
            },
            None => response.chunk().await,
        };
        match next {
            Ok(Some(chunk)) => {
                let remaining = cap - bytes.len();
                let take = chunk.len().min(remaining);
                bytes.extend_from_slice(&chunk[..take]);
            }
            Ok(None) => break,
            Err(_) => return Err(BodyReadError::Transport),
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn configure_from_accepts_unset_and_positive_integers_and_rejects_invalid_values() {
        assert_eq!(configure_from(&|_| None).unwrap(), None);
        assert_eq!(
            configure_from(&|key| (key == SETTING).then(|| "1".to_owned())).unwrap(),
            Some(1)
        );
        assert_eq!(
            configure_from(&|key| (key == SETTING).then(|| "65536".to_owned())).unwrap(),
            Some(65_536)
        );
        for bad in [
            "0",
            "-1",
            "abc",
            "10kb",
            " 100",
            "100 ",
            "999999999999999999999",
        ] {
            assert!(
                configure_from(&|key| (key == SETTING).then(|| bad.to_owned())).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn effective_limit_keeps_built_in_when_unset_and_replaces_it_when_set() {
        with_limit_for_tests(None, async {
            assert_eq!(effective_limit(None), None);
            assert_eq!(effective_limit(Some(4096)), Some(4096));
        })
        .await;

        with_limit_for_tests(Some(512), async {
            assert_eq!(effective_limit(None), Some(512));
            assert_eq!(effective_limit(Some(4096)), Some(512));
            assert_eq!(effective_limit(Some(128)), Some(512));
        })
        .await;
    }
}
