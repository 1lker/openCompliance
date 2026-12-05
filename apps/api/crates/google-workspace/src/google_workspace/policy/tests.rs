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
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::{Enforcement, Policy, TargetKind, evaluate_enforcement};
use crate::google_workspace::{
    Outcome, POLICY_SCOPE, READ_SCOPE, SCOPES, SourceError,
    tests::directory_serving,
    users::{Parameters, User},
};

const POLICIES: &str = "/v1/policies";
const IN_FORCE: &str = "2026-01-15T00:00:00Z";
const LATER: &str = "2027-03-01T00:00:00Z";

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-06T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn all_scopes() -> Vec<String> {
    SCOPES.iter().map(ToString::to_string).collect()
}

/// A policy of a unit, or of a group when `target` starts with `groups/`. `from` is its
/// `enforcedFrom`, none for a setting with no start time.
fn policy_json(name: &str, target: &str, from: Option<&str>, sort_order: f64) -> Value {
    let mut query = json!({"query": format!("target {target}"), "sortOrder": sort_order});
    if let Some(group) = target.strip_prefix("groups/") {
        query["group"] = json!(format!("groups/{group}"));
    } else {
        query["orgUnit"] = json!(target);
    }
    let mut value = json!({});
    if let Some(from) = from {
        value["enforcedFrom"] = json!(from);
    }
    json!({
        "name": format!("policies/{name}"),
        "customer": "customers/Cfixture",
        "type": "ADMIN",
        "setting": {"type": "settings/security.two_step_verification_enforcement", "value": value},
        "policyQuery": query
    })
}

fn policy(name: &str, target: &str, from: Option<&str>, sort_order: f64) -> Policy {
    serde_json::from_value(policy_json(name, target, from, sort_order)).unwrap()
}

fn user(id: &str, unit: &str, enforced: bool) -> User {
    serde_json::from_value(json!({
        "id": id,
        "customerId": "Cfixture",
        "isAdmin": false,
        "suspended": false,
        "archived": false,
        "isEnrolledIn2Sv": enforced,
        "isEnforcedIn2Sv": enforced,
        "orgUnitPath": unit
    }))
    .unwrap()
}

fn unenforced_inactive(id: &str, suspended: bool, archived: bool) -> User {
    serde_json::from_value(json!({
        "id": id,
        "customerId": "Cfixture",
        "isAdmin": false,
        "suspended": suspended,
        "archived": archived,
        "isEnrolledIn2Sv": false,
        "isEnforcedIn2Sv": false
    }))
    .unwrap()
}

/// Policies over three pages, the second empty but carrying a token, the first request of the
/// last page rate limited.
fn listing(limited: Arc<AtomicUsize>) -> Router {
    Router::new().route(
        POLICIES,
        get(
            async move |Query(query): Query<HashMap<String, String>>, headers: HeaderMap| {
                assert_eq!(headers["authorization"], "Bearer fixture-access");
                assert_eq!(
                    query["filter"],
                    r#"customer == "customers/Cfixture" && setting.type.matches('^(settings/)?security\\.two_step_verification_enforcement$')"#
                );
                assert_eq!(query["pageSize"], "100");
                assert!(query["fields"].starts_with("policies("));
                match query.get("pageToken").map(String::as_str) {
                    None => Json(json!({
                        "policies": [policy_json("a", "orgUnits/1", Some(IN_FORCE), 1.0)],
                        "nextPageToken": "empty"
                    }))
                    .into_response(),
                    Some("empty") => Json(json!({"nextPageToken": "last"})).into_response(),
                    Some("last") => {
                        if limited.fetch_add(1, Ordering::SeqCst) == 0 {
                            return StatusCode::TOO_MANY_REQUESTS.into_response();
                        }
                        Json(json!({
                            "policies": [policy_json("b", "groups/staff", Some(IN_FORCE), 1.0)]
                        }))
                        .into_response()
                    }
                    _ => StatusCode::BAD_REQUEST.into_response(),
                }
            },
        ),
    )
}

#[tokio::test]
async fn lists_every_page_with_the_documented_filter_and_retries_a_rate_limited_one() {
    let limited = Arc::new(AtomicUsize::new(0));
    let directory = directory_serving(listing(limited.clone()))
        .await
        .with_backoff_unit(Duration::from_millis(1));
    let reading = directory
        .read("Cfixture", &[POLICY_SCOPE.to_owned()], "fixture-access")
        .await;
    let policies = reading.policies.unwrap();
    assert_eq!(
        policies
            .iter()
            .map(|policy| policy.name.as_str())
            .collect::<Vec<_>>(),
        ["policies/a", "policies/b"],
        "the empty page that carried a token did not end the listing"
    );
    assert_eq!(limited.load(Ordering::SeqCst), 2);
    assert_eq!(reading.users, Err(SourceError::ScopeDenied));
}

#[tokio::test]
async fn a_policy_read_that_was_refused_or_did_not_finish_gives_no_policies() {
    for (status, error) in [
        (StatusCode::UNAUTHORIZED, SourceError::Authentication),
        // An administrator who is not a super administrator.
        (StatusCode::FORBIDDEN, SourceError::ScopeDenied),
        (StatusCode::INTERNAL_SERVER_ERROR, SourceError::Unavailable),
        (StatusCode::TOO_MANY_REQUESTS, SourceError::RateLimited),
    ] {
        let app = Router::new().route(
            POLICIES,
            get(async move |Query(query): Query<HashMap<String, String>>| {
                if query.contains_key("pageToken") {
                    return status.into_response();
                }
                Json(json!({
                    "policies": [policy_json("a", "orgUnits/1", Some(IN_FORCE), 1.0)],
                    "nextPageToken": "next"
                }))
                .into_response()
            }),
        );
        let directory = directory_serving(app)
            .await
            .with_backoff_unit(Duration::from_millis(1));
        let reading = directory
            .read("Cfixture", &all_scopes(), "fixture-access")
            .await;
        assert_eq!(reading.policies.unwrap_err(), error, "status {status}");
    }
}

#[tokio::test]
async fn without_the_policy_scope_google_is_not_asked() {
    let asked = Arc::new(AtomicUsize::new(0));
    let counted = asked.clone();
    let app = Router::new().route(
        POLICIES,
        get(async move || {
            counted.fetch_add(1, Ordering::SeqCst);
            Json(json!({"policies": []}))
        }),
    );
    let directory = directory_serving(app).await;
    let reading = directory
        .read("Cfixture", &[READ_SCOPE.to_owned()], "fixture-access")
        .await;
    assert_eq!(reading.policies.unwrap_err(), SourceError::ScopeDenied);
    assert_eq!(asked.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_policy_of_another_customer_or_another_setting_refuses_the_listing() {
    let mut other_customer = policy_json("a", "orgUnits/1", Some(IN_FORCE), 1.0);
    other_customer["customer"] = json!("customers/Cother");
    let mut other_setting = policy_json("a", "orgUnits/1", Some(IN_FORCE), 1.0);
    other_setting["setting"]["type"] = json!("settings/security.session_controls");
    let mut unnamed = policy_json("a", "orgUnits/1", Some(IN_FORCE), 1.0);
    unnamed["name"] = json!("");
    let mut without_setting = policy_json("a", "orgUnits/1", Some(IN_FORCE), 1.0);
    without_setting.as_object_mut().unwrap().remove("setting");
    for policies in [other_customer, other_setting, unnamed, without_setting] {
        let app = Router::new().route(
            POLICIES,
            get(async move || Json(json!({"policies": [policies.clone()]}))),
        );
        let directory = directory_serving(app).await;
        let reading = directory
            .read("Cfixture", &[POLICY_SCOPE.to_owned()], "fixture-access")
            .await;
        assert_eq!(reading.policies.unwrap_err(), SourceError::InvalidResponse);
    }
}

fn judged(policies: &[Policy], users: Option<&[User]>) -> super::EnforcementEvaluation {
    evaluate_enforcement(policies, users, &Parameters::default(), now())
}

#[test]
fn an_enforced_unit_passes_and_an_unenforced_or_scheduled_one_fails() {
    let users = [user("1", "/Sales", true), user("2", "/Eng", true)];
    let enforced = judged(
        &[
            policy("a", "orgUnits/1", Some(IN_FORCE), 1.0),
            policy("b", "groups/staff", Some(IN_FORCE), 1.0),
        ],
        Some(&users),
    );
    assert_eq!(enforced.outcome, Outcome::Passed);
    assert_eq!(enforced.targets.len(), 2);
    assert_eq!(enforced.users_evaluated, 2);

    // A start time in the future is not enforcement yet.
    let scheduled = judged(
        &[
            policy("a", "orgUnits/1", Some(IN_FORCE), 1.0),
            policy("b", "orgUnits/2", Some(LATER), 1.0),
        ],
        Some(&users),
    );
    assert_eq!(scheduled.outcome, Outcome::Failed);
    assert!(matches!(
        scheduled.targets[1].enforcement,
        Enforcement::Scheduled(_)
    ));

    // A setting with no start time is Google's default, which is not enforced.
    let unset = judged(
        &[
            policy("a", "orgUnits/1", Some(IN_FORCE), 1.0),
            policy("b", "orgUnits/2", None, 1.0),
        ],
        Some(&users),
    );
    assert_eq!(unset.outcome, Outcome::Failed);
    assert_eq!(unset.targets[1].enforcement, Enforcement::Unset);
}

#[test]
fn a_group_with_a_policy_is_judged_like_a_unit() {
    let users = [user("1", "/Sales", true)];
    let evaluation = judged(
        &[
            policy("a", "orgUnits/1", Some(IN_FORCE), 1.0),
            policy("b", "groups/contractors", None, 1.0),
        ],
        Some(&users),
    );
    assert_eq!(evaluation.outcome, Outcome::Failed);
    let group = evaluation
        .targets
        .iter()
        .find(|target| target.kind == TargetKind::Group)
        .unwrap();
    assert_eq!(group.id, "groups/contractors");
    assert_eq!(group.enforcement, Enforcement::Unset);
}

#[test]
fn no_policy_at_all_is_the_default_and_fails_and_the_users_decide_the_rest() {
    // Nothing enforces 2-Step Verification: the default is unset.
    let off = [user("1", "/Sales", false)];
    assert_eq!(judged(&[], Some(&off)).outcome, Outcome::Failed);
    assert_eq!(judged(&[], None).outcome, Outcome::Failed);
    // A policy list that shows nothing while every account reports enforcement contradicts itself.
    let on = [user("1", "/Sales", true)];
    assert_eq!(
        judged(&[], Some(&on)).outcome,
        Outcome::InsufficientEvidence
    );
}

#[test]
fn a_unit_without_a_policy_of_its_own_is_judged_by_its_accounts() {
    // Only one unit has a policy; the accounts of another unit report no enforcement.
    let policies = [policy("a", "orgUnits/1", Some(IN_FORCE), 1.0)];
    let users = [user("1", "/Sales", true), user("2", "/Warehouse", false)];
    let evaluation = judged(&policies, Some(&users));
    assert_eq!(evaluation.outcome, Outcome::Failed);
    assert_eq!(evaluation.users_not_enforced.len(), 1);
    assert_eq!(evaluation.users_not_enforced[0].user_id, "2");
    // The same tenant passes when the accounts below the policy's unit report enforcement.
    let inherited = [user("1", "/Sales", true), user("2", "/Warehouse", true)];
    assert_eq!(judged(&policies, Some(&inherited)).outcome, Outcome::Passed);
}

#[test]
fn suspended_archived_and_excluded_accounts_do_not_decide_enforcement() {
    let policies = [policy("a", "orgUnits/1", Some(IN_FORCE), 1.0)];
    let users = [
        user("1", "/Sales", true),
        unenforced_inactive("2", true, false),
        unenforced_inactive("3", false, true),
        user("4", "/Service", false),
    ];
    let excluding = Parameters::new(vec!["4".into()]).unwrap();
    let evaluation = evaluate_enforcement(&policies, Some(&users), &excluding, now());
    assert_eq!(evaluation.outcome, Outcome::Passed);
    assert_eq!(evaluation.users_evaluated, 1);
    assert_eq!(
        judged(&policies, Some(&users)).outcome,
        Outcome::Failed,
        "judged without the exclusion, account 4 fails the rule"
    );
}

#[test]
fn the_policy_with_the_greatest_sort_order_decides_a_target() {
    let users = [user("1", "/Sales", true)];
    let evaluation = judged(
        &[
            policy("old", "orgUnits/1", None, 1.0),
            policy("new", "orgUnits/1", Some(IN_FORCE), 2.0),
        ],
        Some(&users),
    );
    assert_eq!(evaluation.targets.len(), 1);
    assert_eq!(evaluation.targets[0].policy, "policies/new");
    assert_eq!(evaluation.outcome, Outcome::Passed);
    // Two policies of one order that disagree cannot be decided.
    let tie = judged(
        &[
            policy("a", "orgUnits/1", None, 1.0),
            policy("b", "orgUnits/1", Some(IN_FORCE), 1.0),
        ],
        Some(&users),
    );
    assert_eq!(tie.targets[0].enforcement, Enforcement::Unreadable);
    assert_eq!(tie.outcome, Outcome::InsufficientEvidence);
}

#[test]
fn a_start_time_google_does_not_document_is_unreadable_and_never_a_pass() {
    let users = [user("1", "/Sales", true)];
    for value in [json!("tomorrow"), json!(17), json!(true)] {
        let mut bad = policy_json("a", "orgUnits/1", None, 1.0);
        bad["setting"]["value"]["enforcedFrom"] = value;
        let bad: Policy = serde_json::from_value(bad).unwrap();
        let evaluation = judged(&[bad], Some(&users));
        assert_eq!(evaluation.targets[0].enforcement, Enforcement::Unreadable);
        assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
    }
    // A policy that fails still fails when another cannot be read.
    let mut bad = policy_json("b", "orgUnits/2", None, 1.0);
    bad["setting"]["value"]["enforcedFrom"] = json!("tomorrow");
    let evaluation = judged(
        &[
            policy("a", "orgUnits/1", None, 1.0),
            serde_json::from_value(bad).unwrap(),
        ],
        Some(&users),
    );
    assert_eq!(evaluation.outcome, Outcome::Failed);
}

#[test]
fn google_defaults_are_counted_and_never_judged_and_policies_alone_never_pass() {
    let mut default = policy_json("default", "orgUnits/root", None, 0.0);
    default["type"] = json!("SYSTEM");
    let default: Policy = serde_json::from_value(default).unwrap();
    let users = [user("1", "/Sales", true)];
    let evaluation = judged(
        &[default, policy("a", "orgUnits/root", Some(IN_FORCE), 1.0)],
        Some(&users),
    );
    assert_eq!(evaluation.defaults, 1);
    assert_eq!(evaluation.targets.len(), 1);
    assert_eq!(evaluation.outcome, Outcome::Passed);
    // Without the user list nothing shows that no unit is left without a policy.
    assert_eq!(
        judged(&[policy("a", "orgUnits/1", Some(IN_FORCE), 1.0)], None).outcome,
        Outcome::InsufficientEvidence
    );
}
