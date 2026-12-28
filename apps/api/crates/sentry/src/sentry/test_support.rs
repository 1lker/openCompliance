//! What a synthetic Sentry answers. No test calls a real one.

use axum::http::{HeaderMap, Uri};
use open_compliance_connectors::token_account::test_support::asks_host;
use serde_json::{Value, json};

/// What Sentry answers a token of the organization `slug`, asked at its main address or in its
/// region in the United States: an organization without members.
pub fn own_organization(slug: &str, uri: &Uri, headers: &HeaderMap) -> Option<Value> {
    let served = ["sentry.io", "us.sentry.io"]
        .iter()
        .any(|host| asks_host(headers, host));
    let members = uri.path() == format!("/api/0/organizations/{slug}/members/");
    (served && members).then(|| json!([]))
}
