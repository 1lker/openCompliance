//! A synthetic Tailscale for tests. No test calls Tailscale.

use axum::http::{HeaderMap, Uri};
use serde_json::{Value, json};

/// What Tailscale answers an access token of `tailnet` that asks for its devices: none.
pub fn own_tailnet(tailnet: &str, uri: &Uri, _: &HeaderMap) -> Option<Value> {
    let devices = format!("/api/v2/tailnet/{tailnet}/devices");
    (uri.path() == devices).then(|| json!({"devices": []}))
}
