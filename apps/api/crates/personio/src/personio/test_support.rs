//! A synthetic Personio for tests. No test calls Personio.

use axum::http::{HeaderMap, Uri};
use serde_json::{Value, json};

use super::client::PEOPLE_PATH;

/// What Personio answers an access token of the API credential `account`: one person who works
/// there, with one employment.
pub fn own_account(account: &str, uri: &Uri, _: &HeaderMap) -> Option<Value> {
    match uri.path().strip_prefix(PEOPLE_PATH)? {
        "" => Some(json!({"_data": [
            {"id": "1", "email": format!("ada@{account}.example"), "status": "ACTIVE"},
        ]})),
        "/1/employments" => Some(json!({"_data": [
            {"status": "ACTIVE", "employment_start_date": "2024-01-08"},
        ]})),
        _ => None,
    }
}
