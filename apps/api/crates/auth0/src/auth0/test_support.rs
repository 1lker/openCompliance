//! A synthetic Auth0 for tests. No test calls Auth0.

use axum::http::{HeaderMap, Uri};
use open_compliance_connectors::token_account::test_support::asks_host;
use serde_json::{Value, json};

use super::client::{FACTORS_PATH, POLICIES_PATH};

/// What Auth0 answers an access token of the tenant at `host`, such as `north.eu.auth0.com`, when
/// it is asked there: a tenant that requires MFA.
pub fn own_tenant(host: &str, uri: &Uri, headers: &HeaderMap) -> Option<Value> {
    if !asks_host(headers, host) {
        return None;
    }
    match uri.path() {
        POLICIES_PATH => Some(json!(["all-applications"])),
        FACTORS_PATH => Some(json!([{"name": "otp", "enabled": true}])),
        _ => None,
    }
}
