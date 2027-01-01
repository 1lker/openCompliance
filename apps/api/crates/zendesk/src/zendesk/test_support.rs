//! A synthetic Zendesk for tests. No test calls Zendesk.

use axum::http::{HeaderMap, Uri};
use open_compliance_connectors::token_account::test_support::{asks_host, basic_user};
use serde_json::{Value, json};

use super::client::USERS_PATH;

/// What Zendesk answers a credential of `host`, such as `north.zendesk.com`, when it is asked there:
/// one admin. An API token works only together with the email address `admin@north.example`.
pub fn own_account(host: &str, uri: &Uri, headers: &HeaderMap) -> Option<Value> {
    let name = host.strip_suffix(".zendesk.com")?;
    let admin = format!("admin@{name}.example");
    let user = basic_user(headers).is_none_or(|user| user == format!("{admin}/token"));
    (user && asks_host(headers, host) && uri.path() == USERS_PATH).then(|| {
        json!({
            "users": [{
                "id": 1, "name": "Ada", "email": admin, "role": "admin",
                "active": true, "suspended": false, "two_factor_auth_enabled": true
            }],
            "meta": {"has_more": false}
        })
    })
}
