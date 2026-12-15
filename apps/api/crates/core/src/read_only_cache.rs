//! The public example's heavy reads, kept once answered. The public example refuses every change
//! (`AccessPolicy::read_only`), so what these reads answer a member stays the same until the
//! server restarts; on the small machine it runs on, answering them again for every visitor kept
//! the database busy for tens of seconds. Nothing else is ever cached: a server that is not
//! read-only never enters this module's cache.

use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
};

use axum::{
    body::{Body, Bytes, to_bytes},
    extract::{OriginalUri, Request, State},
    http::{HeaderMap, Method, StatusCode, Uri, header},
    middleware::Next,
    response::Response,
};

use crate::AppState;

/// The reads that read every connector's results across the workspace, and the two Home reads
/// that read every test's latest result. Each answers per member and query string.
pub const CACHED_PATHS: [&str; 5] = [
    "/api/connector-coverage",
    "/api/connectors/inventory",
    "/api/my-work",
    "/api/test-catalog",
    "/api/workspace/setup-checklist",
];

/// The largest answer kept, and the most answers: one per member, path and query string.
const BODY_LIMIT: usize = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 128;

#[derive(Clone)]
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Answer {
    fn response(&self) -> Response {
        let mut response = Response::new(Body::from(self.body.clone()));
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers.clone();
        response
    }
}

/// The workspace and member of a session, and the path with query of a read.
type Key = ((String, String), String);

/// Answers by workspace and member, and path with query.
static ANSWERS: LazyLock<Mutex<HashMap<Key, Answer>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Whether the read at `path` is kept once answered on a read-only server.
pub fn cached_path(path: &str) -> bool {
    CACHED_PATHS.contains(&path)
}

/// The path and query a request was sent to. The API is nested under `/api`, which its own
/// layers no longer see in the request's URI; the router keeps the URI as sent.
fn sent_to(request: &Request) -> &Uri {
    request
        .extensions()
        .get::<OriginalUri>()
        .map_or(request.uri(), |original| &original.0)
}

/// Serves a kept answer to the same member's same read, and keeps each successful answer of a
/// cached read on a read-only server. Every other request passes through untouched.
pub async fn layer(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if !state.access.read_only
        || request.method() != Method::GET
        || !cached_path(sent_to(&request).path())
    {
        return next.run(request).await;
    }
    let Some(owner) = crate::access::session_owner(&state, request.headers()).await else {
        return next.run(request).await;
    };
    let key = (owner, sent_to(&request).to_string());
    if let Some(answer) = ANSWERS
        .lock()
        .ok()
        .and_then(|answers| answers.get(&key).cloned())
    {
        return answer.response();
    }
    let response = next.run(request).await;
    if response.status() != StatusCode::OK || response.headers().contains_key(header::SET_COOKIE) {
        return response;
    }
    let (parts, body) = response.into_parts();
    let Ok(body) = to_bytes(body, BODY_LIMIT).await else {
        return Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::empty())
            .unwrap_or_default();
    };
    let answer = Answer {
        status: parts.status,
        headers: parts.headers,
        body,
    };
    if let Ok(mut answers) = ANSWERS.lock()
        && answers.len() < MAX_ENTRIES
    {
        answers.insert(key, answer.clone());
    }
    answer.response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_heavy_reads_are_kept() {
        assert!(cached_path("/api/connector-coverage"));
        assert!(cached_path("/api/test-catalog"));
        assert!(cached_path("/api/my-work"));
        assert!(cached_path("/api/workspace/setup-checklist"));
        assert!(!cached_path("/api/test-catalog/rules/aws-s3-public-access"));
        assert!(!cached_path("/api/session"));
    }

    #[test]
    fn a_read_is_known_by_the_path_it_was_sent_to() {
        let mut request = Request::builder()
            .uri("/test-catalog?framework=soc2")
            .body(Body::empty())
            .unwrap();
        assert_eq!(sent_to(&request).path(), "/test-catalog");
        request.extensions_mut().insert(OriginalUri(
            "/api/test-catalog?framework=soc2".parse().unwrap(),
        ));
        assert!(cached_path(sent_to(&request).path()));
        assert_eq!(
            sent_to(&request).to_string(),
            "/api/test-catalog?framework=soc2"
        );
    }
}
