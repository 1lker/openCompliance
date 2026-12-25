//! A synthetic Clerk for tests. No test calls Clerk.

use axum::http::{HeaderMap, Uri};
use serde_json::{Value, json};

/// What Clerk answers the secret key of `instance`.
pub fn own_instance(instance: &str, uri: &Uri, _: &HeaderMap) -> Option<Value> {
    (uri.path() == "/instance").then(|| json!({"id": instance, "environment_type": "production"}))
}
