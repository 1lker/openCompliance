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
    use std::{
        io::{Read, Write},
        net::TcpListener as StdTcpListener,
        time::Duration,
    };

    use axum::{Router, routing::get};
    use tokio::net::TcpListener;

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

    #[tokio::test]
    async fn read_response_body_enforces_content_length_chunked_and_override_semantics() {
        let body = "a".repeat(200);
        let body_clone = body.clone();
        let app = Router::new().route("/fixed", get(move || async move { body_clone.clone() }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::new();
        let url = format!("http://{addr}/fixed");

        // Unset deployment limit: built-in limit applies, uncapped stays uncapped.
        with_limit_for_tests(None, async {
            let response = client.get(&url).send().await.unwrap();
            assert_eq!(
                read_response_body(response, None, None)
                    .await
                    .unwrap()
                    .len(),
                200
            );

            let response = client.get(&url).send().await.unwrap();
            assert_eq!(
                read_response_body(response, None, Some(200))
                    .await
                    .unwrap()
                    .len(),
                200
            );

            let response = client.get(&url).send().await.unwrap();
            assert_eq!(
                read_response_body(response, None, Some(199)).await,
                Err(BodyReadError::TooLarge)
            );
        })
        .await;

        // Deployment limit set smaller than body: rejects even uncapped or higher built-in readers.
        with_limit_for_tests(Some(100), async {
            let response = client.get(&url).send().await.unwrap();
            assert_eq!(
                read_response_body(response, None, None).await,
                Err(BodyReadError::TooLarge)
            );

            let response = client.get(&url).send().await.unwrap();
            assert_eq!(
                read_response_body(response, None, Some(4096)).await,
                Err(BodyReadError::TooLarge)
            );
        })
        .await;

        // Deployment limit set larger than a smaller built-in limit: replaces the built-in limit.
        with_limit_for_tests(Some(256), async {
            let response = client.get(&url).send().await.unwrap();
            assert_eq!(
                read_response_body(response, None, Some(64))
                    .await
                    .unwrap()
                    .len(),
                200
            );
        })
        .await;

        // Prefix reader respects the deployment cap without failing as TooLarge.
        with_limit_for_tests(Some(32), async {
            let response = client.get(&url).send().await.unwrap();
            assert_eq!(
                read_response_prefix(response, None, 128)
                    .await
                    .unwrap()
                    .len(),
                32
            );
        })
        .await;

        server.abort();

        // Chunked response without Content-Length exceeding limit -> TooLarge.
        let raw_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let raw_addr = raw_listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = raw_listener.accept() {
                let mut req = [0u8; 512];
                let _ = stream.read(&mut req);
                let chunk = "b".repeat(150);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    chunk.len(),
                    chunk
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        with_limit_for_tests(Some(100), async {
            let response = client
                .get(format!("http://{raw_addr}/chunked"))
                .send()
                .await
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            assert_eq!(
                read_response_body(response, Some(deadline), None).await,
                Err(BodyReadError::TooLarge)
            );
        })
        .await;
        handle.join().unwrap();
    }
}
