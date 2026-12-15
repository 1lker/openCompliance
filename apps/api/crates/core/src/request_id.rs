//! Per-request correlation IDs for HTTP requests and structured logs.
//!
//! Every incoming HTTP request receives a fresh server-generated RFC 9562 version 4 UUID so
//! untrusted clients cannot spoof request IDs or inject secret-looking values into logs. The ID is
//! recorded on the request's `tracing` span (with method and path only — never the query string),
//! stored in request extensions as [`RequestId`], and echoed on every response in the
//! `x-request-id` header.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

use axum::{
    extract::Request,
    http::{HeaderName, HeaderValue},
    middleware::Next,
    response::Response,
};
use tracing::Instrument;

/// Response header carrying the server-assigned correlation ID for each HTTP request.
pub const REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Server-generated correlation ID attached to each HTTP request via extensions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestId(String);

impl RequestId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Generates a fresh 128-bit RFC 9562 version 4 UUID using OS randomness.
pub fn generate() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_ok() {
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            bytes[0],
            bytes[1],
            bytes[2],
            bytes[3],
            bytes[4],
            bytes[5],
            bytes[6],
            bytes[7],
            bytes[8],
            bytes[9],
            bytes[10],
            bytes[11],
            bytes[12],
            bytes[13],
            bytes[14],
            bytes[15],
        )
    } else {
        let count = FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
        format!("req-{count:016x}")
    }
}

/// Axum middleware that assigns a request ID, opens the `http_request` tracing span, logs
/// completion status and latency, and attaches `x-request-id` to every response.
pub async fn middleware(mut request: Request, next: Next) -> Response {
    let id = generate();
    let method = request.method().clone();
    // Record only the path, never the query string (callbacks carry OAuth/OIDC code and state).
    let path = request.uri().path().to_owned();
    request.extensions_mut().insert(RequestId(id.clone()));

    let span = tracing::info_span!(
        "http_request",
        request_id = %id,
        method = %method,
        path = %path,
    );
    let started = Instant::now();
    let mut response = next.run(request).instrument(span.clone()).await;
    let status = response.status().as_u16();
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    span.in_scope(|| {
        tracing::info!(
            method = %method,
            path = %path,
            status = status,
            duration_ms = duration_ms,
            "HTTP request completed"
        );
    });
    if let Ok(value) = HeaderValue::from_str(&id) {
        response.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ids_are_unique_v4_uuids() {
        let first = generate();
        let second = generate();
        assert_ne!(first, second);
        for id in [&first, &second] {
            assert_eq!(id.len(), 36, "unexpected length: {id}");
            let parts: Vec<&str> = id.split('-').collect();
            assert_eq!(parts.len(), 5, "expected 5 UUID sections: {id}");
            assert_eq!(parts[0].len(), 8);
            assert_eq!(parts[1].len(), 4);
            assert_eq!(parts[2].len(), 4);
            assert_eq!(parts[3].len(), 4);
            assert_eq!(parts[4].len(), 12);
            assert!(parts[2].starts_with('4'), "expected v4 UUID: {id}");
            assert!(
                matches!(parts[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b'),
                "expected RFC 9562 variant bits: {id}"
            );
            assert!(
                parts.iter().all(|part| part
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())),
                "expected lowercase hex: {id}"
            );
        }
    }
}
