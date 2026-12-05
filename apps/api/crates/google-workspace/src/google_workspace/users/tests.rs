use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::Query,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde_json::{Value, json};

use super::{Parameters, User, evaluate_enrollment};
use crate::google_workspace::{
    Outcome, READ_SCOPE, ROLE_SCOPE, SCOPES, SourceError, tests::directory_serving,
};

const LIST_PATH: &str = "/admin/directory/v1/users";

fn user_json(id: &str, enrolled: bool, enforced: bool) -> Value {
    json!({
        "id": id,
        "customerId": "Cfixture",
        "primaryEmail": format!("user-{id}@northwind.example"),
        "name": {"fullName": format!("User {id}")},
        "isAdmin": false,
        "suspended": false,
        "archived": false,
        "isEnrolledIn2Sv": enrolled,
        "isEnforcedIn2Sv": enforced,
        "orgUnitPath": "/Engineering",
        "lastLoginTime": "2026-12-01T09:30:00.000Z"
    })
}

fn user(id: &str, enrolled: bool) -> User {
    serde_json::from_value(user_json(id, enrolled, true)).unwrap()
}

fn all_scopes() -> Vec<String> {
    SCOPES.iter().map(ToString::to_string).collect()
}

/// Users over three pages, the second empty but carrying a token, and the first request of the
/// last page rate limited.
fn listing(limited: Arc<AtomicUsize>) -> Router {
    Router::new().route(
        LIST_PATH,
        get(
            async move |Query(query): Query<HashMap<String, String>>, headers: HeaderMap| {
                assert_eq!(headers["authorization"], "Bearer fixture-access");
                assert_eq!(query["customer"], "Cfixture");
                assert_eq!(query["viewType"], "admin_view");
                assert_eq!(query["maxResults"], "500");
                assert!(query["fields"].starts_with("users("));
                match query.get("pageToken").map(String::as_str) {
                    None => Json(json!({
                        "users": [user_json("21", true, true), user_json("20", false, false)],
                        "nextPageToken": "empty"
                    }))
                    .into_response(),
                    Some("empty") => Json(json!({"nextPageToken": "last"})).into_response(),
                    Some("last") => {
                        if limited.fetch_add(1, Ordering::SeqCst) == 0 {
                            return StatusCode::TOO_MANY_REQUESTS.into_response();
                        }
                        Json(json!({"users": [user_json("22", true, true)]})).into_response()
                    }
                    _ => StatusCode::BAD_REQUEST.into_response(),
                }
            },
        ),
    )
}

#[tokio::test]
async fn lists_every_page_and_retries_a_rate_limited_one() {
    let limited = Arc::new(AtomicUsize::new(0));
    let directory = directory_serving(listing(limited.clone()))
        .await
        .with_backoff_unit(Duration::from_millis(1));
    let reading = directory
        .read("Cfixture", &all_scopes(), "fixture-access")
        .await;
    let users = reading.users.unwrap();
    assert_eq!(
        users
            .iter()
            .map(|user| user.user_id.as_str())
            .collect::<Vec<_>>(),
        ["20", "21", "22"],
        "the empty page that carried a token did not end the listing"
    );
    assert_eq!(
        limited.load(Ordering::SeqCst),
        2,
        "the page was asked for again"
    );
    assert_eq!(users[0].org_unit_path.as_deref(), Some("/Engineering"));
    assert!(users[0].last_login_time.is_some());
}

#[tokio::test]
async fn a_listing_that_did_not_finish_gives_no_users_at_all() {
    for (status, error) in [
        (StatusCode::UNAUTHORIZED, SourceError::Authentication),
        (StatusCode::FORBIDDEN, SourceError::ScopeDenied),
        (StatusCode::INTERNAL_SERVER_ERROR, SourceError::Unavailable),
        (StatusCode::TOO_MANY_REQUESTS, SourceError::RateLimited),
    ] {
        // The first page is served; the next one fails, so users were already in hand.
        let app = Router::new().route(
            LIST_PATH,
            get(async move |Query(query): Query<HashMap<String, String>>| {
                if query.contains_key("pageToken") {
                    return status.into_response();
                }
                Json(json!({"users": [user_json("20", true, true)], "nextPageToken": "next"}))
                    .into_response()
            }),
        );
        let directory = directory_serving(app)
            .await
            .with_backoff_unit(Duration::from_millis(1));
        let reading = directory
            .read("Cfixture", &all_scopes(), "fixture-access")
            .await;
        assert_eq!(reading.users.unwrap_err(), error, "status {status}");
    }
}

#[tokio::test]
async fn a_403_that_names_a_quota_is_retried_while_any_other_403_is_a_refusal() {
    let quota = Arc::new(AtomicUsize::new(0));
    let counted = quota.clone();
    let app = Router::new().route(
        LIST_PATH,
        get(async move || {
            if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": {"errors": [{"reason": "userRateLimitExceeded"}]}})),
                )
                    .into_response();
            }
            Json(json!({"users": [user_json("20", true, true)]})).into_response()
        }),
    );
    let directory = directory_serving(app)
        .await
        .with_backoff_unit(Duration::from_millis(1));
    let reading = directory
        .read("Cfixture", &all_scopes(), "fixture-access")
        .await;
    assert_eq!(reading.users.unwrap().len(), 1);
    assert_eq!(quota.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn without_the_user_scope_google_is_not_asked() {
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = asked.clone();
    let app = Router::new().route(
        LIST_PATH,
        get(async move || {
            counted.fetch_add(1, Ordering::SeqCst);
            Json(json!({"users": []}))
        }),
    );
    let directory = directory_serving(app).await;
    let reading = directory
        .read("Cfixture", &[ROLE_SCOPE.to_owned()], "fixture-access")
        .await;
    assert_eq!(reading.users.unwrap_err(), SourceError::ScopeDenied);
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    let granted = directory
        .read("Cfixture", &[READ_SCOPE.to_owned()], "fixture-access")
        .await;
    assert_eq!(granted.users.unwrap().len(), 0);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_user_of_another_customer_or_with_an_unusable_id_refuses_the_listing() {
    let mut other_customer = user_json("20", true, true);
    other_customer["customerId"] = json!("Cother");
    let bad_id = user_json("20/../21", true, true);
    let mut conflicting = user_json("20", true, true);
    conflicting["isEnrolledIn2Sv"] = json!(false);
    let mut unknown_field = user_json("20", true, true);
    unknown_field["password"] = json!("x");
    let mut missing_flag = user_json("20", true, true);
    missing_flag
        .as_object_mut()
        .unwrap()
        .remove("isEnrolledIn2Sv");
    for users in [
        vec![other_customer],
        vec![bad_id],
        vec![user_json("20", true, true), conflicting],
        vec![unknown_field],
        vec![missing_flag],
    ] {
        let app = Router::new().route(
            LIST_PATH,
            get(async move || Json(json!({"users": users.clone()}))),
        );
        let directory = directory_serving(app).await;
        let reading = directory
            .read("Cfixture", &all_scopes(), "fixture-access")
            .await;
        assert_eq!(reading.users.unwrap_err(), SourceError::InvalidResponse);
    }
}

#[tokio::test]
async fn the_same_user_twice_is_one_user_and_an_unusable_token_is_refused() {
    let app = Router::new().route(
        LIST_PATH,
        get(async || {
            Json(json!({"users": [user_json("20", true, true), user_json("20", true, true)]}))
        }),
    );
    let directory = directory_serving(app).await;
    let reading = directory
        .read("Cfixture", &all_scopes(), "fixture-access")
        .await;
    assert_eq!(reading.users.as_ref().unwrap().len(), 1);
    assert!(!format!("{reading:?}").contains("fixture-access"));
    let unread = directory.read("Cfixture", &all_scopes(), "").await;
    assert_eq!(unread.users.unwrap_err(), SourceError::Authentication);
}

fn state(id: &str, enrolled: bool, suspended: bool, archived: bool) -> User {
    let mut value = user_json(id, enrolled, enrolled);
    value["suspended"] = json!(suspended);
    value["archived"] = json!(archived);
    serde_json::from_value(value).unwrap()
}

fn parameters(excluded: &[&str]) -> Parameters {
    Parameters::new(excluded.iter().map(ToString::to_string).collect()).unwrap()
}

#[test]
fn an_enrolled_user_passes_and_a_user_not_enrolled_fails() {
    let enrolled = evaluate_enrollment(&[user("1", true), user("2", true)], &parameters(&[]));
    assert_eq!(enrolled.outcome, Outcome::Passed);
    assert_eq!((enrolled.evaluated, enrolled.enrolled), (2, 2));
    let missing = evaluate_enrollment(&[user("1", true), user("2", false)], &parameters(&[]));
    assert_eq!(missing.outcome, Outcome::Failed);
    assert_eq!(
        missing
            .not_enrolled
            .iter()
            .map(|user| user.user_id.as_str())
            .collect::<Vec<_>>(),
        ["2"]
    );
}

#[test]
fn suspended_and_archived_users_are_counted_and_never_judged() {
    let users = [
        user("1", true),
        state("2", false, true, false),
        state("3", false, false, true),
    ];
    let evaluation = evaluate_enrollment(&users, &parameters(&[]));
    assert_eq!(evaluation.outcome, Outcome::Passed);
    assert_eq!((evaluation.suspended, evaluation.archived), (1, 1));
    assert_eq!(evaluation.evaluated, 1);
}

#[test]
fn an_excluded_account_is_listed_and_not_judged_and_an_unknown_exclusion_is_reported() {
    let users = [user("1", true), user("2", false)];
    let evaluation = evaluate_enrollment(&users, &parameters(&["2", "9"]));
    assert_eq!(evaluation.outcome, Outcome::Passed);
    assert_eq!(evaluation.excluded.len(), 1);
    assert_eq!(evaluation.excluded[0].user_id, "2");
    assert_eq!(evaluation.excluded_unlisted, ["9"]);
    // Excluding an account does not excuse the others.
    let evaluation = evaluate_enrollment(&users, &parameters(&["1"]));
    assert_eq!(evaluation.outcome, Outcome::Failed);
}

#[test]
fn nothing_to_judge_is_never_a_pass() {
    assert_eq!(
        evaluate_enrollment(&[], &parameters(&[])).outcome,
        Outcome::InsufficientEvidence
    );
    let only_left = [state("1", false, true, false), user("2", false)];
    assert_eq!(
        evaluate_enrollment(&only_left[..1], &parameters(&[])).outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        evaluate_enrollment(&only_left[1..], &parameters(&["2"])).outcome,
        Outcome::InsufficientEvidence
    );
}

#[test]
fn parameters_refuse_an_id_a_directory_user_cannot_have() {
    for id in ["", " ", "a b", "a/b", "../x", &"x".repeat(129)] {
        assert_eq!(
            Parameters::new(vec![id.to_owned()]),
            Err(SourceError::Configuration),
            "{id:?}"
        );
    }
    assert_eq!(
        Parameters::new(vec!["110-a_b".into(), "110-a_b".into()])
            .unwrap()
            .excluded_accounts()
            .len(),
        1
    );
}
