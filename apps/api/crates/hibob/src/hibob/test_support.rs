//! A synthetic HiBob for tests. No test calls HiBob.

use axum::http::{HeaderMap, Uri};
use open_compliance_connectors::token_account::test_support::basic_user;
use serde_json::{Value, json};

use super::client::PEOPLE_PATH;

/// What HiBob answers the service user `account` that searches for people: one who works there and
/// one who left.
pub fn own_company(account: &str, uri: &Uri, headers: &HeaderMap) -> Option<Value> {
    let asked = uri.path() == PEOPLE_PATH && basic_user(headers)? == account;
    let person = |id: &str, name: &str, status: &str, left: Option<&str>| {
        json!({
            "/root/id": {"value": id},
            "/root/email": {"value": format!("{name}@{account}.example")},
            "/internal/lifecycleStatus": {"value": status},
            "/work/startDate": {"value": "2024-01-08"},
            "/internal/terminationDate": {"value": left},
        })
    };
    asked.then(|| {
        json!({"employees": [
            person("1", "ada", "Employed", None),
            person("2", "ben", "Terminated", Some("2025-03-31")),
        ]})
    })
}
