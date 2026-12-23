//! Which spaces the client reads as open to anonymous visitors, against a synthetic site.

use axum::{Router, extract::State, http::Uri};
use serde_json::{Value, json};

use super::*;

const ADMINISTRATOR: &str = "5b10a2844c20165700ede21g";

/// What `list_spaces` says about one space of a site that answers `mode`, `permissions` and
/// `roles`, and how the listing ended. `None` is answered with HTTP 404. Permissions that are JSON
/// null are not answered before the deadline.
async fn access(
    mode: Option<&str>,
    permissions: Value,
    roles: Option<Value>,
) -> (Option<bool>, Option<SourceError>) {
    let unanswered = permissions.is_null();
    let answers = [
        (
            SPACES_PATH.to_owned(),
            Some(json!({ "results": [{ "id": "7", "key": "DOCS" }] })),
        ),
        (
            ROLE_MODE_PATH.to_owned(),
            mode.map(|mode| json!({ "mode": mode })),
        ),
        (
            format!("{SPACES_PATH}/7/permissions"),
            Some(json!({ "results": permissions })),
        ),
        (
            format!("{SPACES_PATH}/7/role-assignments"),
            roles.map(|roles| json!({ "results": roles })),
        ),
    ];
    let site = Router::new()
        .fallback(
            move |State(answers): State<[(String, Option<Value>); 4]>, uri: Uri| async move {
                if unanswered && uri.path().ends_with("/permissions") {
                    std::future::pending::<()>().await;
                }
                answers
                    .into_iter()
                    .find(|(path, _)| path == uri.path())
                    .and_then(|(_, answer)| answer)
                    .map(|answer| answer.to_string())
                    .ok_or(StatusCode::NOT_FOUND)
            },
        )
        .with_state(answers);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, site).await });
    let listing = Confluence::new(origin)
        .unwrap()
        .list_spaces(
            &Credential::new("reader@northwind.example", "synthetic").unwrap(),
            Instant::now()
                + if unanswered {
                    Duration::from_secs(1)
                } else {
                    REQUEST_TIMEOUT
                },
        )
        .await;
    server.abort();
    assert_eq!(listing.spaces.len(), 1);
    (listing.spaces[0].anonymous_access, listing.error)
}

#[tokio::test]
async fn a_space_opened_to_anonymous_visitors_by_a_role_never_reads_as_closed() {
    let administrator = json!([{ "principal": { "type": "user", "id": ADMINISTRATOR } }]);
    let role = |kind: &str, id: &str| {
        Some(json!([{ "roleId": "1", "principal": { "principalType": kind, "principalId": id } }]))
    };
    let anonymous = || role("ACCESS_CLASS", "anonymous-users");
    for (mode, permissions, roles, expected) in [
        // Named by a role only, whatever the mode read says.
        (
            Some("ROLES"),
            administrator.clone(),
            anonymous(),
            Some(true),
        ),
        (Some("ROLES_TRANSITION"), json!([]), anonymous(), Some(true)),
        (None, administrator.clone(), anonymous(), Some(true)),
        // Everyone who signs in is not an anonymous visitor.
        (
            Some("ROLES"),
            administrator.clone(),
            role("ACCESS_CLASS", "authenticated-users"),
            Some(false),
        ),
        // Role assignments that could not be read, and listings that name nobody.
        (Some("ROLES"), administrator.clone(), None, None),
        (None, json!([]), None, None),
        (Some("ROLES"), json!([]), Some(json!([])), None),
        (Some("PRE_ROLES"), json!([]), None, None),
        // A site without roles, by its own word or because it has no such addresses, is decided by
        // its permission assignments.
        (None, administrator.clone(), None, Some(false)),
        (Some("PRE_ROLES"), administrator, None, Some(false)),
    ] {
        assert_eq!(
            access(mode, permissions.clone(), roles.clone()).await,
            (expected, None),
            "{mode:?} {permissions} {roles:?}"
        );
    }
    // Running out of time leaves the space undecided and says why.
    assert_eq!(
        access(Some("ROLES"), Value::Null, None).await,
        (None, Some(SourceError::PaginationGap))
    );
}
