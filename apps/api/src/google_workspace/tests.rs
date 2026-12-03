use axum::{
    Json, Router,
    extract::{Path, Query},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use tokio::net::TcpListener;
use url::Url;

use super::{AccountObservation, Directory, Outcome, Scope, SourceError, evaluate};

const ACCOUNT_PATH: &str = "/admin/directory/v1/users/{id}";

fn account(id: &str) -> Value {
    json!({
        "id": id,
        "customerId": "Cfixture",
        "isAdmin": true,
        "suspended": false,
        "archived": false,
        "isEnrolledIn2Sv": true,
        "isEnforcedIn2Sv": true
    })
}

fn scope(ids: &[&str]) -> Scope {
    Scope::new(
        "Cfixture".into(),
        ids.iter().map(ToString::to_string).collect(),
    )
    .unwrap()
}

async fn directory_serving(app: Router) -> Directory {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(axum::serve(listener, app).into_future());
    Directory::with_endpoint(endpoint).unwrap()
}

#[tokio::test]
async fn checks_only_the_selected_account_with_the_minimum_directory_fields() {
    let app = Router::new().route(
        ACCOUNT_PATH,
        get(
            async |Path(id): Path<String>,
                   Query(query): Query<HashMap<String, String>>,
                   headers: HeaderMap| {
                assert_eq!(id, "123456789");
                assert_eq!(headers["authorization"], "Bearer fixture-access");
                assert_eq!(query.len(), 2);
                assert_eq!(query["viewType"], "admin_view");
                assert_eq!(
                    query["fields"],
                    "id,customerId,isAdmin,suspended,archived,isEnrolledIn2Sv,isEnforcedIn2Sv"
                );
                Json(account(&id))
            },
        ),
    );
    let directory = directory_serving(app).await;
    let scope = scope(&["123456789"]);
    let observations = directory.collect(&scope, "fixture-access").await.unwrap();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].user_id, "123456789");
    let result = evaluate(&scope, &observations);
    assert_eq!(
        result.rule_version,
        "google-workspace.selected-super-admin-2sv@1"
    );
    assert_eq!(result.outcome, Outcome::Passed);
}

#[tokio::test]
async fn rejects_the_collection_if_any_selected_response_is_unusable() {
    let app = Router::new().route(
        ACCOUNT_PATH,
        get(async |Path(id): Path<String>| {
            let mut body = account(&id);
            match id.as_str() {
                "1" => {}
                "2" => body["customerId"] = json!("Cother"),
                "3" => body["id"] = json!("1"),
                "4" => {
                    body.as_object_mut().unwrap().remove("isEnforcedIn2Sv");
                }
                "5" => body["primaryEmail"] = json!("unused@example.org"),
                _ => panic!("unexpected account request"),
            }
            Json(body)
        }),
    );
    let directory = directory_serving(app).await;
    for invalid_account in ["2", "3", "4", "5"] {
        assert_eq!(
            directory
                .collect(&scope(&["1", invalid_account]), "fixture-access")
                .await,
            Err(SourceError::InvalidResponse)
        );
    }
}

#[tokio::test]
async fn bounds_provider_data_and_never_follows_redirects() {
    let app = Router::new()
        .route(
            ACCOUNT_PATH,
            get(async |Path(id): Path<String>| match id.as_str() {
                "1" => (StatusCode::FOUND, [("location", "/redirected")]).into_response(),
                "2" => (StatusCode::FORBIDDEN, "private fixture").into_response(),
                "3" => (StatusCode::TOO_MANY_REQUESTS, "private fixture").into_response(),
                "4" => format!("{}{}", account("4"), " ".repeat(4096)).into_response(),
                _ => panic!("unexpected account request"),
            }),
        )
        .route("/redirected", get(async || Json(account("1"))));
    let directory = directory_serving(app).await;
    for (id, error) in [
        ("1", SourceError::Unavailable),
        ("2", SourceError::ScopeDenied),
        ("3", SourceError::RateLimited),
        ("4", SourceError::InvalidResponse),
    ] {
        assert_eq!(
            directory.collect(&scope(&[id]), "fixture-access").await,
            Err(error)
        );
    }
}

#[test]
fn passes_only_the_complete_active_selected_roster_with_both_2sv_flags() {
    fn observation(id: &str) -> AccountObservation {
        serde_json::from_value(account(id)).unwrap()
    }

    let scope = scope(&["1", "2"]);
    assert_eq!(
        evaluate(&scope, &[observation("2"), observation("1")]).outcome,
        Outcome::Passed
    );
    assert_eq!(
        evaluate(&scope, &[observation("1")]).outcome,
        Outcome::InsufficientEvidence
    );
    for id in ["1", "3"] {
        assert_eq!(
            evaluate(&scope, &[observation("1"), observation(id)]).outcome,
            Outcome::InsufficientEvidence
        );
    }
    for (field, value, expected) in [
        ("isAdmin", json!(false), Outcome::InsufficientEvidence),
        ("suspended", json!(true), Outcome::InsufficientEvidence),
        ("archived", json!(true), Outcome::InsufficientEvidence),
        ("customerId", json!("Cother"), Outcome::InsufficientEvidence),
        ("isEnforcedIn2Sv", json!(false), Outcome::Failed),
        ("isEnrolledIn2Sv", json!(false), Outcome::Failed),
    ] {
        let mut changed = account("2");
        changed[field] = value;
        let changed = serde_json::from_value(changed).unwrap();
        assert_eq!(
            evaluate(&scope, &[observation("1"), changed]).outcome,
            expected,
            "{field}"
        );
    }
}

#[test]
fn scope_requires_literal_customer_and_unique_bounded_id_selections() {
    for (customer, users) in [
        ("my_customer", vec!["1".into()]),
        ("Cfixture", Vec::new()),
        ("Cfixture", vec!["1".into(), "1".into()]),
        ("Cfixture", vec!["admin@example.org".into()]),
        ("Cfixture", vec!["1/2".into()]),
        ("Cfixture", (1..=26).map(|id| id.to_string()).collect()),
    ] {
        assert_eq!(
            Scope::new(customer.into(), users).unwrap_err(),
            SourceError::Configuration
        );
    }
}
