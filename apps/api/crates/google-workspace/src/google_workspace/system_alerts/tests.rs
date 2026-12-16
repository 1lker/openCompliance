use std::{collections::HashMap, time::Duration};

use axum::{Json, Router, extract::Query, http::StatusCode, response::IntoResponse, routing::get};
use serde_json::{Value, json};

use super::SETTING;
use crate::google_workspace::{SCOPES, SourceError, tests::directory_serving};

const POLICIES: &str = "/v1/policies";

fn all_scopes() -> Vec<String> {
    SCOPES.iter().map(ToString::to_string).collect()
}

fn alert_policy_json(
    name: &str,
    display_name: &str,
    state: &str,
    alert_center_status: &str,
    severity: Option<&str>,
    recipients: Option<Vec<&str>>,
) -> Value {
    let mut config = json!({ "status": alert_center_status });
    if let Some(sev) = severity {
        config["severity"] = json!(sev);
    }
    let mut alert_center_action = json!({ "alertCenterConfig": config });
    if let Some(list) = recipients {
        alert_center_action["recipients"] = json!(list);
    }
    json!({
        "name": format!("policies/{name}"),
        "customer": "customers/Cfixture",
        "type": "SYSTEM",
        "setting": {
            "type": format!("settings/{SETTING}"),
            "value": {
                "display_name": display_name,
                "description": format!("Alerts for {display_name}"),
                "state": state,
                "action": {
                    "alertCenterAction": alert_center_action
                }
            }
        }
    })
}

#[tokio::test]
async fn truncated_pagination_403_429_and_cyclic_tokens_return_errors_never_partial_policies() {
    for (status, expected) in [
        (StatusCode::FORBIDDEN, SourceError::ScopeDenied),
        (StatusCode::UNAUTHORIZED, SourceError::Authentication),
        (StatusCode::TOO_MANY_REQUESTS, SourceError::RateLimited),
        (StatusCode::INTERNAL_SERVER_ERROR, SourceError::Unavailable),
    ] {
        let app = Router::new().route(
            POLICIES,
            get(async move |Query(query): Query<HashMap<String, String>>| {
                if query.contains_key("pageToken") {
                    return status.into_response();
                }
                Json(json!({
                    "policies": [alert_policy_json(
                        "rule-a",
                        "Suspicious login",
                        "ACTIVE",
                        "ENABLED",
                        Some("HIGH"),
                        Some(vec!["ciso@northwind.example"]),
                    )],
                    "nextPageToken": "page-2"
                }))
                .into_response()
            }),
        );
        let directory = directory_serving(app)
            .await
            .with_backoff_unit(Duration::from_millis(1));
        let reading = directory
            .read_system_alert_policies("Cfixture", &all_scopes(), "fixture-access")
            .await;
        assert_eq!(reading.policies, Err(expected), "{status}");
    }

    // Cyclic nextPageToken must abort pagination with InvalidResponse.
    let cyclic = Router::new().route(
        POLICIES,
        get(async move || {
            Json(json!({
                "policies": [alert_policy_json(
                    "rule-a",
                    "Suspicious login",
                    "ACTIVE",
                    "ENABLED",
                    Some("HIGH"),
                    Some(vec!["ciso@northwind.example"]),
                )],
                "nextPageToken": "loop-token"
            }))
        }),
    );
    let directory = directory_serving(cyclic).await;
    let reading = directory
        .read_system_alert_policies("Cfixture", &all_scopes(), "fixture-access")
        .await;
    assert_eq!(reading.policies, Err(SourceError::InvalidResponse));
}
