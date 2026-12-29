//! What a synthetic Hetzner Cloud answers. No test calls the real one.

use axum::http::{HeaderMap, Uri};
use serde_json::{Value, json};

/// What Hetzner answers a token of a project: that it is empty. Hetzner never says which project a
/// token opens.
pub fn own_project(_: &str, uri: &Uri, _: &HeaderMap) -> Option<Value> {
    let listing = uri.path().strip_prefix("/v1/")?;
    let known = ["servers", "firewalls", "load_balancers", "certificates"].contains(&listing);
    known.then(|| {
        let pagination = json!({"page": 1, "next_page": null, "total_entries": 0});
        json!({listing: [], "meta": {"pagination": pagination}})
    })
}
