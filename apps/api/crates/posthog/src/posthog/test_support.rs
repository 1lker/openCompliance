//! What a synthetic PostHog answers. No test calls a real one.

use axum::http::{HeaderMap, Uri};
use open_compliance_connectors::token_account::test_support::asks_host;
use serde_json::{Value, json};

/// The project that every synthetic organization has.
pub const PROJECT: &str = "42";

/// What PostHog answers a personal key of the organization `id`, asked at its address in the United
/// States or in the European Union: one owner, no domain and one project.
pub fn own_organization(id: &str, uri: &Uri, headers: &HeaderMap) -> Option<Value> {
    let served = ["us.posthog.com", "eu.posthog.com"]
        .iter()
        .any(|host| asks_host(headers, host));
    if !served {
        return None;
    }
    if uri.path() == format!("/api/projects/{PROJECT}/events_retention/") {
        return Some(json!({"retention_months": 12}));
    }
    let path = uri.path().strip_prefix("/api/organizations/")?;
    match path.strip_prefix(id)?.strip_prefix('/')? {
        "" => Some(json!({"id": id, "membership_level": 15, "member_count": 1,
                          "enforce_2fa": true, "members_can_invite": false})),
        "members/" => Some(json!({"count": 1, "next": null, "results": [
            {"id": id, "level": 15, "is_2fa_enabled": true}
        ]})),
        "domains/" => Some(json!({"count": 0, "next": null, "results": []})),
        "projects/42/" => Some(json!({"id": 42, "organization": id, "anonymize_ips": true,
                                      "session_recording_opt_in": false})),
        "projects/42/access_control_defaults/" => Some(json!({
            "project_access_level": "none", "available_project_levels": ["none", "member", "admin"]
        })),
        _ => None,
    }
}
