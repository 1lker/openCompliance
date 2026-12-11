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

use super::{
    AccountObservation, Directory, HttpFailure, Outcome, SCOPES, Scope, SourceError,
    classify_http_error, evaluate,
};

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

pub(super) async fn directory_serving(app: Router) -> Directory {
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
                    "id,customerId,isAdmin,suspended,archived,isEnrolledIn2Sv,isEnforcedIn2Sv,primaryEmail,name/fullName"
                );
                Json(account(&id))
            },
        ),
    );
    let directory = directory_serving(app)
        .await
        .with_backoff_unit(std::time::Duration::from_millis(1));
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
                "5" => body["recoveryEmail"] = json!("unused@example.org"),
                _ => panic!("unexpected account request"),
            }
            Json(body)
        }),
    );
    let directory = directory_serving(app)
        .await
        .with_backoff_unit(std::time::Duration::from_millis(1));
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
    let directory = directory_serving(app)
        .await
        .with_backoff_unit(std::time::Duration::from_millis(1));
    for (id, error) in [
        ("1", SourceError::Unavailable),
        ("2", SourceError::ScopeDenied),
        ("3", SourceError::RateLimited),
        ("4", SourceError::ResponseTooLarge),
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

mod administrators {
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use axum::{
        Json, Router,
        extract::{Path, Query},
        http::StatusCode,
        response::IntoResponse,
        routing::get,
    };
    use serde_json::json;
    use std::collections::HashMap;

    use super::{account, directory_serving};
    use crate::google_workspace::{
        GROUP_MEMBER_SCOPE, Outcome, READ_SCOPE, ROLE_SCOPE, SCOPES, SourceError,
        admins::{self, Administrator, DifferenceKind},
    };

    fn all_scopes() -> Vec<String> {
        SCOPES.iter().map(|scope| scope.to_string()).collect()
    }

    /// Roles on one page; assignments over three pages, the middle one empty but carrying a
    /// token; one group and one delegated role; the first second-page request rate limited.
    fn source(limited: Arc<AtomicUsize>) -> Router {
        Router::new()
            .route(
                "/admin/directory/v1/customer/Cfixture/roles",
                get(async || {
                    Json(json!({"items": [
                        {"roleId": "1", "isSuperAdminRole": true},
                        {"roleId": "2", "isSuperAdminRole": false}
                    ]}))
                }),
            )
            .route(
                "/admin/directory/v1/customer/Cfixture/roleassignments",
                get(async move |Query(query): Query<HashMap<String, String>>| {
                    match query.get("pageToken").map(String::as_str) {
                        None => Json(json!({"items": [
                            {"roleId": "1", "assignedTo": "10", "assigneeType": "user"},
                            {"roleId": "1", "assignedTo": "g1", "assigneeType": "group"}
                        ], "nextPageToken": "empty"}))
                        .into_response(),
                        Some("empty") => Json(json!({"nextPageToken": "last"})).into_response(),
                        Some("last") => {
                            if limited.fetch_add(1, Ordering::SeqCst) == 0 {
                                return StatusCode::TOO_MANY_REQUESTS.into_response();
                            }
                            Json(json!({"items": [
                                {"roleId": "2", "assignedTo": "12", "assigneeType": "user"},
                                {"roleId": "1", "assignedTo": "13"}
                            ]}))
                            .into_response()
                        }
                        _ => StatusCode::BAD_REQUEST.into_response(),
                    }
                }),
            )
            .route(
                "/admin/directory/v1/groups/g1/members",
                get(async |Query(query): Query<HashMap<String, String>>| {
                    assert_eq!(query["includeDerivedMembership"], "true");
                    Json(json!({"members": [
                        {"id": "11", "type": "USER"},
                        {"id": "g2", "type": "GROUP"}
                    ]}))
                }),
            )
            .route(
                "/admin/directory/v1/users/{id}",
                get(async |Path(id): Path<String>| {
                    let mut body = account(&id);
                    if id == "12" {
                        body["isEnforcedIn2Sv"] = json!(false);
                    }
                    Json(body)
                }),
            )
    }

    #[tokio::test]
    async fn discovery_reads_every_page_group_and_delegated_role_and_backs_off() {
        let limited = Arc::new(AtomicUsize::new(0));
        let directory = directory_serving(source(limited.clone()))
            .await
            .with_backoff_unit(Duration::from_millis(1));
        let collection = directory
            .collect_admins("Cfixture", &[], &all_scopes(), "fixture-access")
            .await;
        let found = collection.administrators.unwrap();
        let admin = |id: &str, super_admin, delegated, via_group| Administrator {
            user_id: id.into(),
            super_admin,
            delegated,
            via_group,
        };
        assert_eq!(
            found,
            [
                admin("10", true, false, false),
                admin("11", true, false, true),
                admin("12", false, true, false),
                admin("13", true, false, false),
            ]
        );
        assert_eq!(
            limited.load(Ordering::SeqCst),
            2,
            "the rate-limited page was retried"
        );
        assert_eq!(collection.accounts.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn a_missing_role_or_group_scope_leaves_discovery_unread() {
        let directory = directory_serving(source(Arc::new(AtomicUsize::new(1)))).await;
        let users_only = directory
            .collect_admins(
                "Cfixture",
                &["10".into()],
                &[READ_SCOPE.into()],
                "fixture-access",
            )
            .await;
        assert_eq!(users_only.administrators, Err(SourceError::ScopeDenied));
        assert_eq!(users_only.accounts.unwrap().len(), 1);
        let no_groups = directory
            .collect_admins(
                "Cfixture",
                &[],
                &[READ_SCOPE.into(), ROLE_SCOPE.into()],
                "fixture-access",
            )
            .await;
        assert_eq!(no_groups.administrators, Err(SourceError::ScopeDenied));
        let no_users = directory
            .collect_admins(
                "Cfixture",
                &[],
                &[ROLE_SCOPE.into(), GROUP_MEMBER_SCOPE.into()],
                "fixture-access",
            )
            .await;
        assert_eq!(no_users.accounts, Err(SourceError::ScopeDenied));
    }

    #[tokio::test]
    async fn sustained_quota_errors_end_as_rate_limited() {
        let app = Router::new().route(
            "/admin/directory/v1/customer/Cfixture/roles",
            get(async || {
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": {"errors": [{"reason": "userRateLimitExceeded"}]}})),
                )
            }),
        );
        let directory = directory_serving(app)
            .await
            .with_backoff_unit(Duration::from_millis(1));
        let collection = directory
            .collect_admins("Cfixture", &[], &all_scopes(), "fixture-access")
            .await;
        assert_eq!(collection.administrators, Err(SourceError::RateLimited));
    }

    #[test]
    fn enrollment_and_enforcement_are_separate_parts_and_only_complete_coverage_passes() {
        let observation = |id: &str, enrolled: bool, enforced: bool| {
            let mut value = account(id);
            value["isEnrolledIn2Sv"] = json!(enrolled);
            value["isEnforcedIn2Sv"] = json!(enforced);
            serde_json::from_value(value).unwrap()
        };
        let expected = vec!["1".to_owned(), "2".to_owned()];
        let both = [observation("1", true, true), observation("2", true, true)];
        assert_eq!(
            admins::evaluate("Cfixture", &expected, &both, true).outcome,
            Outcome::Passed
        );
        assert_eq!(
            admins::evaluate("Cfixture", &expected, &both, false).outcome,
            Outcome::InsufficientEvidence
        );
        let enrolled_only = [observation("1", true, true), observation("2", true, false)];
        let result = admins::evaluate("Cfixture", &expected, &enrolled_only, true);
        assert_eq!(result.outcome, Outcome::Failed);
        assert!(result.enrollment.passed());
        assert!(!result.enforcement.passed());
        let mut suspended = account("2");
        suspended["suspended"] = json!(true);
        suspended["isEnforcedIn2Sv"] = json!(false);
        let result = admins::evaluate(
            "Cfixture",
            &expected,
            &[
                observation("1", true, true),
                serde_json::from_value(suspended).unwrap(),
            ],
            true,
        );
        assert_eq!(result.outcome, Outcome::Passed);
        assert_eq!(result.suspended, ["2"]);
        assert_eq!(result.enforcement.total, 1);
        let result = admins::evaluate("Cfixture", &expected, &both[..1], true);
        assert_eq!(result.outcome, Outcome::InsufficientEvidence);
        assert_eq!(result.unread, ["2"]);
    }

    #[test]
    fn differences_never_change_the_roster_and_an_exclusion_covers_only_its_roles() {
        let admin = |id: &str, super_admin: bool, delegated: bool| Administrator {
            user_id: id.into(),
            super_admin,
            delegated,
            via_group: false,
        };
        let expected: BTreeSet<String> = ["1", "2"].map(String::from).into();
        let delegated_only = admins::Roles {
            delegated: true,
            ..admins::Roles::default()
        };
        // 8 was excluded as a delegated admin and still is one; 9 was excluded as a delegated
        // admin and now holds the super admin role; 7 was excluded after it held no role.
        let excluded: BTreeMap<String, admins::Roles> = [
            ("7".to_owned(), admins::Roles::default()),
            ("8".to_owned(), delegated_only),
            ("9".to_owned(), delegated_only),
        ]
        .into();
        let found = [
            admin("1", true, false),
            admin("3", true, false),
            admin("4", true, false),
            admin("7", false, true),
            admin("8", false, true),
            admin("9", true, true),
        ];
        let differences = admins::differences(&expected, &excluded, &found, |id| id == "4");
        let kinds: Vec<_> = differences
            .iter()
            .map(|difference| (difference.user_id.as_str(), difference.kind))
            .collect();
        assert_eq!(
            kinds,
            [
                ("2", DifferenceKind::Removed),
                ("3", DifferenceKind::Unexpected),
                ("4", DifferenceKind::New),
                ("7", DifferenceKind::New),
                ("9", DifferenceKind::New),
            ]
        );
    }

    #[test]
    fn an_exclusion_made_for_a_direct_role_reopens_when_the_account_also_holds_it_through_a_group()
    {
        let direct_super_admin = admins::Roles {
            super_admin: true,
            ..admins::Roles::default()
        };
        let excluded: BTreeMap<String, admins::Roles> =
            [("5".to_owned(), direct_super_admin)].into();
        let found = |via_group| Administrator {
            user_id: "5".into(),
            super_admin: true,
            delegated: false,
            via_group,
        };
        let expected = BTreeSet::new();
        assert!(admins::differences(&expected, &excluded, &[found(false)], |_| false).is_empty());
        let differences = admins::differences(&expected, &excluded, &[found(true)], |_| false);
        assert_eq!(
            differences
                .iter()
                .map(|difference| (difference.user_id.as_str(), difference.kind))
                .collect::<Vec<_>>(),
            [("5", DifferenceKind::New)]
        );
    }
}

fn repository_file(path: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../")
            .join(path),
    )
    .unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// The setup guide section of the Google Workspace connector.
fn setup_section() -> String {
    let guide = repository_file("docs/connector-setup.md");
    let section = guide
        .split("\n## Google Workspace setup\n")
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .expect("docs/connector-setup.md has a Google Workspace setup section");
    section.to_owned()
}

#[test]
fn the_setup_guide_lists_every_requested_scope_with_the_reason_it_is_needed() {
    let section = setup_section();
    for scope in SCOPES {
        let item = section
            .lines()
            .find(|line| line.trim_start().starts_with(&format!("- `{scope}`")))
            .unwrap_or_else(|| panic!("the setup guide does not list {scope}"));
        let reason = item.trim_start()[format!("- `{scope}`").len()..].trim();
        assert!(
            reason.starts_with("reads ") && reason.len() > "reads ".len() + 20,
            "{scope} has no reason in the setup guide: {reason}"
        );
    }
}

#[test]
fn the_compose_file_no_longer_passes_the_retired_user_test_variables() {
    let compose = repository_file("compose.yaml");
    for setting in [
        "OPEN_COMPLIANCE_GOOGLE_EXCLUDED_ACCOUNTS",
        "OPEN_COMPLIANCE_GOOGLE_BREAK_GLASS_ACCOUNTS",
        "OPEN_COMPLIANCE_GOOGLE_MIN_SUPER_ADMINS",
        "OPEN_COMPLIANCE_GOOGLE_MAX_SUPER_ADMINS",
        "OPEN_COMPLIANCE_GOOGLE_LEAVER_GRACE_DAYS",
    ] {
        assert!(
            !compose.contains(setting),
            "compose.yaml still passes {setting}, which the test settings replace"
        );
    }
}

#[test]
fn http_error_classification_distinguishes_auth_scope_quota_and_unknown_codes() {
    // 401 is always Authentication, never ScopeDenied.
    assert_eq!(
        classify_http_error(401, None),
        HttpFailure::Error(SourceError::Authentication)
    );
    assert_eq!(
        classify_http_error(401, Some(br#"{"error":{"status":"PERMISSION_DENIED"}}"#)),
        HttpFailure::Error(SourceError::Authentication)
    );
    // 400 with OAuth invalid_grant is Authentication.
    assert_eq!(
        classify_http_error(400, Some(br#"{"error":"invalid_grant"}"#)),
        HttpFailure::Error(SourceError::Authentication)
    );
    // 403 with UNAUTHENTICATED / authError is Authentication, not ScopeDenied.
    assert_eq!(
        classify_http_error(403, Some(br#"{"error":{"status":"UNAUTHENTICATED"}}"#)),
        HttpFailure::Error(SourceError::Authentication)
    );
    assert_eq!(
        classify_http_error(
            403,
            Some(br#"{"error":{"errors":[{"reason":"authError"}]}}"#)
        ),
        HttpFailure::Error(SourceError::Authentication)
    );
    // 403 with insufficientPermissions / ACCESS_TOKEN_SCOPE_INSUFFICIENT / SERVICE_DISABLED -> ScopeDenied.
    for body in [
        br#"{"error":{"status":"PERMISSION_DENIED"}}"#.as_slice(),
        br#"{"error":{"errors":[{"reason":"insufficientPermissions"}]}}"#.as_slice(),
        br#"{"error":{"details":[{"reason":"ACCESS_TOKEN_SCOPE_INSUFFICIENT"}]}}"#.as_slice(),
        br#"{"error":{"details":[{"reason":"SERVICE_DISABLED"}]}}"#.as_slice(),
        // Unknown 403 code refuses access and never grants permission.
        br#"{"error":{"status":"UNKNOWN_FUTURE_CODE"}}"#.as_slice(),
        b"".as_slice(),
    ] {
        assert_eq!(
            classify_http_error(403, Some(body)),
            HttpFailure::Error(SourceError::ScopeDenied),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    // 429 and 403 quota/rate-limit -> RetryableQuota.
    assert_eq!(classify_http_error(429, None), HttpFailure::RetryableQuota);
    for body in [
        br#"{"error":{"status":"RESOURCE_EXHAUSTED"}}"#.as_slice(),
        br#"{"error":{"errors":[{"reason":"rateLimitExceeded"}]}}"#.as_slice(),
        br#"{"error":{"errors":[{"reason":"userRateLimitExceeded"}]}}"#.as_slice(),
        br#"{"error":{"details":[{"reason":"QUOTA_EXCEEDED"}]}}"#.as_slice(),
    ] {
        assert_eq!(
            classify_http_error(403, Some(body)),
            HttpFailure::RetryableQuota
        );
    }
    // Unknown non-403 status codes -> Unavailable (never grant permission).
    for status in [400, 402, 418, 500, 503] {
        assert_eq!(
            classify_http_error(status, Some(br#"{"error":"mystery"}"#)),
            HttpFailure::Error(SourceError::Unavailable),
            "{status}"
        );
    }
}

#[tokio::test]
async fn deployment_limit_replaces_google_workspace_built_in_limit() {
    let app = Router::new().route(
        ACCOUNT_PATH,
        get(async |Path(id): Path<String>| match id.as_str() {
            "small" => Json(account("small")).into_response(),
            "padded" => format!("{}{}", account("padded"), " ".repeat(4096)).into_response(),
            _ => panic!("unexpected account request"),
        }),
    );
    let directory = directory_serving(app)
        .await
        .with_backoff_unit(std::time::Duration::from_millis(1));

    // Unset keeps the built-in 4 KiB cap: >4 KiB response is rejected as ResponseTooLarge.
    open_compliance_core::connector_response_limit::with_limit_for_tests(None, async {
        assert_eq!(
            directory
                .collect(&scope(&["padded"]), "fixture-access")
                .await,
            Err(SourceError::ResponseTooLarge)
        );
    })
    .await;

    // Setting a larger deployment limit replaces the built-in 4 KiB cap so the >4 KiB body succeeds.
    open_compliance_core::connector_response_limit::with_limit_for_tests(Some(8192), async {
        let observations = directory
            .collect(&scope(&["padded"]), "fixture-access")
            .await
            .unwrap();
        assert_eq!(observations.len(), 1);
    })
    .await;

    // Setting a smaller deployment limit rejects normal account responses with ResponseTooLarge.
    open_compliance_core::connector_response_limit::with_limit_for_tests(Some(64), async {
        assert_eq!(
            directory
                .collect(&scope(&["small"]), "fixture-access")
                .await,
            Err(SourceError::ResponseTooLarge)
        );
    })
    .await;
}
