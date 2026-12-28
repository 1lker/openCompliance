//! A synthetic Doppler for tests. No test calls Doppler.

use axum::http::{HeaderMap, Uri};
use serde_json::{Value, json};

use super::constants::{ME_PATH, SERVICE_ACCOUNTS_PATH, USERS_PATH, WORKPLACE_PATH};

/// What Doppler answers a token of `workplace`, which has one member and no service account.
pub fn own_workplace(workplace: &str, uri: &Uri, _: &HeaderMap) -> Option<Value> {
    let query = uri.query().unwrap_or_default();
    let first_page = query.split('&').any(|pair| pair == "page=1");
    let member = json!({"id": "member-1", "access": "owner", "user": {
        "email": "ana@northwind.example", "name": "Ana", "mfa_enabled": true
    }});
    Some(match uri.path() {
        WORKPLACE_PATH => json!({"workplace": {"id": workplace, "name": workplace}}),
        USERS_PATH if first_page => json!({"workplace_users": [member]}),
        USERS_PATH => json!({"workplace_users": []}),
        ME_PATH => json!({"workplace": {"slug": workplace}}),
        SERVICE_ACCOUNTS_PATH => json!({"service_accounts": []}),
        _ => return None,
    })
}
