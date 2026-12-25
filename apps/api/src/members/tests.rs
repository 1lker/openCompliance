use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{store, types::NewMember, types::SignInSetup};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    github_routes::tests::harness::{backend, waiting_for},
};

/// A loopback origin with a host name: a browser makes passkeys for `localhost`, and for no IP
/// address.
const ORIGIN: &str = "http://localhost:3000";
/// Lock order is decided by scheduling, so each race runs a few times.
const RACE_ROUNDS: usize = 4;

async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn app(pool: &PgPool) -> Router {
    app_with_policy(pool, AccessPolicy::new(ORIGIN, false, false).unwrap())
}

fn app_with_policy(pool: &PgPool, access: AccessPolicy) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access,
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

async fn redeem(app: &Router, code: &str) -> String {
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn sign_in(pool: &PgPool, app: &Router, workspace: &str, member: &str, role: Role) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    redeem(app, &code).await
}

async fn call(
    app: &Router,
    method: &str,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, ORIGIN);
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn fresh_request_id() -> String {
    access::random_token().unwrap()
}

fn binding(workspace: &str, actor: &str) -> Value {
    binding_as(workspace, actor, &fresh_request_id())
}

fn binding_as(workspace: &str, actor: &str, request: &str) -> Value {
    json!({ "workspaceId": workspace, "memberId": actor, "requestId": request })
}

fn add_body(workspace: &str, actor: &str, member: &str, role: &str) -> Value {
    add_body_as(workspace, actor, member, role, &fresh_request_id())
}

fn add_body_as(workspace: &str, actor: &str, member: &str, role: &str, request: &str) -> Value {
    json!({
        "workspaceId": workspace, "memberId": actor, "newMemberId": member,
        "displayName": format!("Person {member}"), "contactEmail": format!("{member}@example.test"), "role": role,
        "requestId": request,
    })
}

fn role_body(workspace: &str, actor: &str, role: &str) -> Value {
    role_body_as(workspace, actor, role, &fresh_request_id())
}

fn role_body_as(workspace: &str, actor: &str, role: &str, request: &str) -> Value {
    json!({ "workspaceId": workspace, "memberId": actor, "role": role, "requestId": request })
}

fn email_body(workspace: &str, actor: &str, email: &str) -> Value {
    json!({
        "workspaceId": workspace, "memberId": actor, "requestId": fresh_request_id(),
        "contactEmail": email,
    })
}

async fn redeem_status(app: &Router, code: &str) -> StatusCode {
    app.clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

async fn event_count(pool: &PgPool, workspace: &str, member: &str, kind: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND member_id = $2 AND kind = $3",
    )
    .bind(workspace)
    .bind(member)
    .bind(kind)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operators_add_change_reissue_and_deactivate_members_from_the_app() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;

    let (status, added) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(add_body(&workspace, "owner", "ana", "participant")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["member"]["role"], "participant");
    assert_eq!(added["member"]["displayName"], "Person ana");
    let code = added["accessCode"]["code"].as_str().unwrap().to_owned();
    assert!(added["accessCode"]["expiresAt"].is_string());
    let participant = redeem(&app, &code).await;

    let (status, reviewer_added) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(add_body(&workspace, "owner", "rex", "reviewer")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reviewer = redeem(&app, reviewer_added["accessCode"]["code"].as_str().unwrap()).await;

    let (status, _) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(add_body(&workspace, "owner", "ana", "tester")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    for invalid in [
        json!({"workspaceId": workspace, "memberId": "owner", "requestId": "invalid-1", "newMemberId": "Bad ID", "displayName": "X", "role": "tester"}),
        json!({"workspaceId": workspace, "memberId": "owner", "requestId": "invalid-2", "newMemberId": "ok", "displayName": " ", "role": "tester"}),
        json!({"workspaceId": workspace, "memberId": "owner", "requestId": "invalid-3", "newMemberId": "ok", "displayName": "x".repeat(161), "role": "tester"}),
        json!({"workspaceId": workspace, "memberId": "owner", "requestId": "invalid-4", "newMemberId": "ok", "displayName": "X", "contactEmail": "no-at-sign", "role": "tester"}),
        json!({"workspaceId": workspace, "memberId": "owner", "requestId": "invalid-5", "newMemberId": "ok", "displayName": "X", "role": "tester", "oidcSubject": "sub"}),
        json!({"workspaceId": workspace, "memberId": "owner", "requestId": "Bad Request ID", "newMemberId": "ok", "displayName": "X", "role": "tester"}),
        json!({"workspaceId": workspace, "memberId": "owner", "newMemberId": "ok", "displayName": "X", "role": "tester"}),
    ] {
        assert_eq!(
            call(&app, "POST", "/api/members", &operator, Some(invalid))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }

    // Tester becomes operator in place, with no revoke.
    let tester = sign_in(&pool, &app, &workspace, "tess", Role::Tester).await;
    let (status, changed) = call(
        &app,
        "POST",
        "/api/members/tess/role",
        &operator,
        Some(role_body(&workspace, "owner", "operator")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["member"]["role"], "operator");
    assert_eq!(
        call(&app, "GET", "/api/session", &tester, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (actor, previous, role): (Option<String>, Option<Role>, Option<Role>) = sqlx::query_as(
        "SELECT actor_member_id, previous_role, role FROM access_events
         WHERE workspace_id = $1 AND member_id = 'tess' AND kind = 'member_role_changed'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(actor.as_deref(), Some("owner"));
    assert!(previous == Some(Role::Tester) && role == Some(Role::Operator));

    // Reissue replaces the earlier code.
    let (status, reissued) = call(
        &app,
        "POST",
        "/api/members/rex/access-code",
        &operator,
        Some(binding(&workspace, "owner")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(
        reissued["accessCode"]["code"],
        reviewer_added["accessCode"]["code"]
    );

    // Deactivation ends the session at once and keeps attribution.
    let (status, deactivated) = call(
        &app,
        "POST",
        "/api/members/rex/deactivate",
        &operator,
        Some(binding(&workspace, "owner")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{deactivated}");
    assert!(deactivated["member"]["role"].is_null());
    assert!(deactivated["member"]["deactivatedAt"].is_string());
    assert_eq!(deactivated["member"]["displayName"], "Person rex");
    assert_eq!(
        call(&app, "GET", "/api/session", &reviewer, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let attributed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND member_id = 'rex' AND kind = 'signed_in'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(attributed, 1);

    // The directory lists the active members before the deactivated ones; no code is ever listed.
    let (status, directory) = call(&app, "GET", "/api/members", &operator, None).await;
    assert_eq!(status, StatusCode::OK);
    let ids: Vec<&str> = directory["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["memberId"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["ana", "owner", "tess", "rex"]);
    assert!(!directory.to_string().contains(&code));
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind IN ('member_added', 'access_issued', 'member_role_changed', 'access_revoked') AND actor_member_id = 'owner'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, 7);

    // The last operator cannot be demoted or removed once tess is gone.
    let (status, _) = call(
        &app,
        "POST",
        "/api/members/tess/deactivate",
        &operator,
        Some(binding(&workspace, "owner")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    for (path, body) in [
        (
            "/api/members/owner/role",
            role_body(&workspace, "owner", "tester"),
        ),
        (
            "/api/members/owner/deactivate",
            binding(&workspace, "owner"),
        ),
    ] {
        assert_eq!(
            call(&app, "POST", path, &operator, Some(body)).await,
            (StatusCode::CONFLICT, json!({"error": "last_operator"}))
        );
    }

    // Other roles get 403 with no member data; other workspaces are unreachable.
    let other_workspace = access::random_token().unwrap();
    let foreign = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator).await;
    let tester = sign_in(&pool, &app, &workspace, "tina", Role::Tester).await;
    let reviewer = sign_in(&pool, &app, &workspace, "rita", Role::Reviewer).await;
    for cookie in [&participant, &tester, &reviewer] {
        for (method, path, body) in [
            ("GET", "/api/members", None),
            (
                "POST",
                "/api/members",
                Some(add_body(&workspace, "ana", "eve", "operator")),
            ),
            (
                "POST",
                "/api/members/ana/role",
                Some(role_body(&workspace, "ana", "operator")),
            ),
            (
                "POST",
                "/api/members/ana/access-code",
                Some(binding(&workspace, "ana")),
            ),
            (
                "POST",
                "/api/members/owner/deactivate",
                Some(binding(&workspace, "ana")),
            ),
        ] {
            assert_eq!(
                call(&app, method, path, cookie, body).await,
                (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"})),
                "{path}"
            );
        }
    }
    let (_, foreign_directory) = call(&app, "GET", "/api/members", &foreign, None).await;
    assert_eq!(foreign_directory["members"].as_array().unwrap().len(), 1);
    // A search and a lookup by ID find a member of the caller's own workspace only.
    for path in ["/api/members?search=ana", "/api/members?ids=ana%2Ctess"] {
        let (status, own) = call(&app, "GET", path, &operator, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {own}");
        assert!(!own["members"].as_array().unwrap().is_empty(), "{path}");
        let (status, foreign_members) = call(&app, "GET", path, &foreign, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {foreign_members}");
        assert_eq!(foreign_members["members"], json!([]), "{path}");
        assert!(foreign_members["nextAfter"].is_null(), "{path}");
    }
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/members/ana/deactivate",
            &foreign,
            Some(binding(&other_workspace, "owner"))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/members/ana/deactivate",
            &foreign,
            Some(binding(&workspace, "owner"))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&app, "GET", "/api/session", &participant, None)
            .await
            .0,
        StatusCode::OK
    );
}

async fn operator_count(pool: &PgPool, workspace: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM workspace_members WHERE workspace_id = $1 AND role = 'operator'",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

fn assert_one_winner(
    first: (StatusCode, Value),
    second: (StatusCode, Value),
    refusal: (StatusCode, Value),
) {
    let outcomes = [first, second];
    assert!(
        outcomes.iter().all(|(status, _)| !status.is_server_error()),
        "{outcomes:?}"
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|(status, _)| *status == StatusCode::OK)
            .count(),
        1,
        "{outcomes:?}"
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| **outcome == refusal)
            .count(),
        1,
        "{outcomes:?}"
    );
}

/// Two operators remove operator access at the same moment, and exactly one of them wins.
/// When each removes their own, both sessions stay valid until the workspace lock is released,
/// so the loser reaches the last-operator check. When each removes the other, whoever takes the
/// workspace lock second has already lost their session, so the refusal is a sign-in refusal,
/// never a server error or a second win.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn concurrent_removals_keep_one_operator() {
    let pool = database().await;
    let app = app(&pool);
    for (demoted, deactivated, refusal) in [
        (
            "first",
            "second",
            (StatusCode::CONFLICT, json!({"error": "last_operator"})),
        ),
        (
            "second",
            "first",
            (
                StatusCode::UNAUTHORIZED,
                json!({"error": "sign_in_required"}),
            ),
        ),
    ] {
        for removal in 0..RACE_ROUNDS {
            let workspace = access::random_token().unwrap();
            let first = sign_in(&pool, &app, &workspace, "first", Role::Operator).await;
            let second = sign_in(&pool, &app, &workspace, "second", Role::Operator).await;
            let demote_path = format!("/api/members/{demoted}/role");
            let demote = call(
                &app,
                "POST",
                &demote_path,
                &first,
                Some(role_body(&workspace, "first", "tester")),
            );
            let deactivate_path = format!("/api/members/{deactivated}/deactivate");
            let deactivate = call(
                &app,
                "POST",
                &deactivate_path,
                &second,
                Some(binding(&workspace, "second")),
            );
            let (a, b) = tokio::join!(demote, deactivate);
            assert_one_winner(a, b, refusal.clone());
            assert_eq!(
                operator_count(&pool, &workspace).await,
                1,
                "{demoted} demoted, {deactivated} deactivated, round {removal}"
            );
        }
    }
}

/// A role change commits while the member's own request waits for their membership row. The
/// change ended the member's sessions in the same commit, so the request is refused for its
/// session, never admitted or refused under the new role.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_member_whose_role_changes_mid_request_must_sign_in_again() {
    let pool = database().await;
    let app = app(&pool);
    for (method, path, write) in [
        ("POST", "/api/members/first/deactivate", true),
        ("GET", "/api/session", false),
    ] {
        let workspace = access::random_token().unwrap();
        sign_in(&pool, &app, &workspace, "first", Role::Operator).await;
        let second = sign_in(&pool, &app, &workspace, "second", Role::Operator).await;

        let mut demotion = pool.begin().await.unwrap();
        let demotion_pid = backend(&mut demotion).await;
        store::change_role(
            &mut demotion,
            &workspace,
            "second",
            Role::Tester,
            &[],
            "first",
        )
        .await
        .unwrap();
        let request = tokio::spawn({
            let (app, body) = (app.clone(), write.then(|| binding(&workspace, "second")));
            async move { call(&app, method, path, &second, body).await }
        });
        assert!(
            waiting_for(&pool, demotion_pid, &request).await.is_some(),
            "{method} {path} did not wait for the role change"
        );
        demotion.commit().await.unwrap();

        assert_eq!(
            request.await.unwrap(),
            (
                StatusCode::UNAUTHORIZED,
                json!({"error": "sign_in_required"})
            ),
            "{method} {path}"
        );
        assert_eq!(operator_count(&pool, &workspace).await, 1);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_repeated_add_returns_the_member_and_replaces_an_unused_code() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let request = add_body_as(&workspace, "owner", "ana", "participant", "add-ana");

    let (status, added) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(request.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    let first_code = added["accessCode"]["code"].as_str().unwrap().to_owned();

    // The response was lost: the same request returns the member with a new code in place
    // of the unused one.
    let (status, replay) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(request.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["member"]["memberId"], "ana");
    assert_eq!(replay["member"]["role"], "participant");
    let second_code = replay["accessCode"]["code"].as_str().unwrap().to_owned();
    assert_ne!(second_code, first_code);
    assert_eq!(
        redeem_status(&app, &first_code).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        event_count(&pool, &workspace, "ana", "member_added").await,
        1
    );
    assert_eq!(
        event_count(&pool, &workspace, "ana", "access_issued").await,
        2
    );

    // Once the code was used there is nothing left to return.
    redeem(&app, &second_code).await;
    let (status, used) = call(&app, "POST", "/api/members", &operator, Some(request)).await;
    assert_eq!(status, StatusCode::OK, "{used}");
    assert_eq!(used["member"]["memberId"], "ana");
    assert!(used["accessCode"].is_null());
    assert_eq!(
        event_count(&pool, &workspace, "ana", "access_issued").await,
        2
    );
    assert_eq!(
        event_count(&pool, &workspace, "ana", "member_added").await,
        1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn repeated_reissue_role_change_and_deactivation_return_the_member() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "ana", Role::Participant).await;
    sign_in(&pool, &app, &workspace, "rex", Role::Tester).await;

    let reissue = binding_as(&workspace, "owner", "reissue-ana");
    let path = "/api/members/ana/access-code";
    let (status, issued) = call(&app, "POST", path, &operator, Some(reissue.clone())).await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let first_code = issued["accessCode"]["code"].as_str().unwrap().to_owned();
    let (status, replay) = call(&app, "POST", path, &operator, Some(reissue.clone())).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    let second_code = replay["accessCode"]["code"].as_str().unwrap().to_owned();
    assert_ne!(second_code, first_code);
    assert_eq!(
        redeem_status(&app, &first_code).await,
        StatusCode::UNAUTHORIZED
    );
    redeem(&app, &second_code).await;
    let (status, used) = call(&app, "POST", path, &operator, Some(reissue)).await;
    assert_eq!(status, StatusCode::OK, "{used}");
    assert_eq!(used["member"]["memberId"], "ana");
    assert!(used["accessCode"].is_null());

    // A first email ends nothing. Another one in its place ends the member's sessions and every
    // link the old mailbox may hold, once, and Activity says who changed it.
    // The new address belongs to this run alone: Ana has a password, so the check asks the whole
    // server, where an earlier run on the same database would hold a fixed one.
    let new_email = format!("Ana.New-{workspace}@example.test");
    let path = "/api/members/ana/email";
    let ana = redeem(
        &app,
        call(
            &app,
            "POST",
            "/api/members/ana/access-code",
            &operator,
            Some(binding(&workspace, "owner")),
        )
        .await
        .1["accessCode"]["code"]
            .as_str()
            .unwrap(),
    )
    .await;
    let activity = "/api/session/activity";
    let (status, first) = call(
        &app,
        "POST",
        path,
        &operator,
        Some(email_body(&workspace, "owner", "ana@example.test")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_ne!(
        call(&app, "POST", activity, &ana, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (_, unused) = call(
        &app,
        "POST",
        "/api/members/ana/access-code",
        &operator,
        Some(binding(&workspace, "owner")),
    )
    .await;
    sqlx::query(
        "WITH kept AS (
             INSERT INTO member_passwords (workspace_id, member_id, password_hash, password_salt,
                 memory_kib, passes, lanes, totp_secret, totp_sealed, confirmed_at)
             VALUES ($1, 'ana', sha256('synthetic'), substr(sha256('salt'), 1, 16), 8, 1, 1,
                 'synthetic', false, now())
             RETURNING workspace_id, member_id)
         INSERT INTO password_resets (workspace_id, member_id, digest, email)
         SELECT workspace_id, member_id, sha256(convert_to($1, 'UTF8')), 'ana@example.test'
         FROM kept",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    for started in [
        "INSERT INTO sign_in_challenges (digest, workspace_id, member_id)
         VALUES (sha256(convert_to($1 || 'step', 'UTF8')), $1, 'ana')",
        "INSERT INTO oidc_identities (workspace_id, member_id, issuer, subject)
         VALUES ($1, 'ana', 'https://accounts.example.test', 'ana-old')",
    ] {
        sqlx::query(started)
            .bind(&workspace)
            .execute(&pool)
            .await
            .unwrap();
    }
    // An administrator by a custom role changes nobody who may do more than they may.
    sqlx::query(
        "WITH made AS (
             INSERT INTO workspace_custom_roles (workspace_id, id, name, grants)
             VALUES ($1, 'help-desk', 'Help desk',
                 '[{\"capability\": \"workspace_administration\", \"reach\": \"workspace\"}]')
             RETURNING id)
         INSERT INTO workspace_members (workspace_id, member_id, role, presets, custom_role_id)
         SELECT $1, 'desk', 'operator', ARRAY['contributor']::member_preset[], id FROM made",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let desk = redeem(
        &app,
        call(
            &app,
            "POST",
            "/api/members/desk/access-code",
            &operator,
            Some(binding(&workspace, "owner")),
        )
        .await
        .1["accessCode"]["code"]
            .as_str()
            .unwrap(),
    )
    .await;
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/members/owner/email",
            &desk,
            Some(email_body(&workspace, "desk", "desk@example.test"))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "member_has_more_rights"})
        )
    );
    // A custom role that takes a member beyond the rights of the administrator who issued their
    // unused link ends it. The link of one who may still manage them stays.
    sqlx::query(
        "INSERT INTO workspace_custom_roles (workspace_id, id, name, grants)
         VALUES ($1, 'program', 'Program',
             '[{\"capability\": \"program_management\", \"reach\": \"workspace\"}]')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let mut lee = add_body(&workspace, "owner", "lee", "operator");
    lee["presets"] = json!(["contributor"]);
    let (status, added) = call(&app, "POST", "/api/members", &operator, Some(lee)).await;
    assert_eq!(status, StatusCode::OK, "{added}");
    for (issuer, cookie, action, kept) in [
        ("desk", &desk, "assign", StatusCode::UNAUTHORIZED),
        ("owner", &operator, "remove", StatusCode::NO_CONTENT),
    ] {
        let (status, issued) = call(
            &app,
            "POST",
            "/api/members/lee/access-code",
            cookie,
            Some(binding(&workspace, issuer)),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{issued}");
        let mut change = binding(&workspace, "owner");
        change["change"] = json!({"action": action, "id": "program", "member": "lee"});
        let (status, changed) = call(
            &app,
            "POST",
            "/api/workspace/roles",
            &operator,
            Some(change),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{changed}");
        assert_eq!(
            redeem_status(&app, issued["accessCode"]["code"].as_str().unwrap()).await,
            kept
        );
    }
    // So do the links a member made for others, once that member may no longer make them.
    let (status, issued) = call(
        &app,
        "POST",
        "/api/members/lee/access-code",
        &desk,
        Some(binding(&workspace, "desk")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{issued}");
    let mut change = binding(&workspace, "owner");
    change["role"] = json!("tester");
    let (status, changed) = call(
        &app,
        "POST",
        "/api/members/desk/role",
        &operator,
        Some(change),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(
        redeem_status(&app, issued["accessCode"]["code"].as_str().unwrap()).await,
        StatusCode::UNAUTHORIZED
    );
    // Both addresses are told, once, in the member's language and without the other address.
    let outbox = std::sync::Arc::new(Outbox::default());
    let mailing = app.clone().layer(axum::Extension(
        outbox.clone() as open_compliance_core::outbound_mail::Mailer
    ));
    sqlx::query(
        "UPDATE workspace_members SET interface_language = 'de'
         WHERE workspace_id = $1 AND member_id = 'ana'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let mut replacing = email_body(&workspace, "owner", &format!(" {new_email} "));
    replacing["requestId"] = json!("email-ana");
    for _ in 0..2 {
        let (status, changed) =
            call(&mailing, "POST", path, &operator, Some(replacing.clone())).await;
        assert_eq!(status, StatusCode::OK, "{changed}");
        assert_eq!(changed["member"]["contactEmail"], new_email);
        assert!(changed["accessCode"].is_null());
        assert!(changed["member"]["codeExpiresAt"].is_null());
    }
    assert_eq!(
        outbox.receivers(2).await,
        ["ana@example.test", new_email.as_str()]
    );
    for (_, body) in outbox.0.lock().unwrap().iter() {
        assert!(
            body.contains("E-Mail-Adresse Ihres Kontos") && !body.contains("@example.test"),
            "{body}"
        );
    }
    assert_eq!(
        call(&app, "POST", activity, &ana, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        redeem_status(&app, unused["accessCode"]["code"].as_str().unwrap()).await,
        StatusCode::UNAUTHORIZED
    );
    let left: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM password_resets WHERE workspace_id = $1),
                (SELECT count(*) FROM member_passwords WHERE workspace_id = $1),
                (SELECT count(*) FROM access_events
                 WHERE workspace_id = $1 AND member_id = 'ana' AND kind = 'member_email_changed'
                   AND actor_member_id = 'owner'),
                (SELECT count(*) FROM sign_in_challenges WHERE workspace_id = $1)
                 + (SELECT count(*) FROM oidc_identities WHERE workspace_id = $1)",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        left,
        (0, 1, 2, 0),
        "no reset link, the password kept, one event for each change, no started step or account"
    );
    // Nobody else in the workspace may have it, in any letter case, and only an administrator
    // of the member's own workspace changes it.
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/members/rex/email",
            &operator,
            Some(email_body(&workspace, "owner", &new_email.to_uppercase()))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "member_exists"}))
    );
    // A member with a password passes the check of setting one, which asks the whole server.
    let next_door = access::random_token().unwrap();
    sign_in(&pool, &app, &next_door, "neighbour", Role::Operator).await;
    let neighbour = format!("{next_door}@example.test");
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, contact_email)
         VALUES ($1, 'neighbour', $2)
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET contact_email = EXCLUDED.contact_email",
    )
    .bind(&next_door)
    .bind(&neighbour)
    .execute(&pool)
    .await
    .unwrap();
    let theirs = email_body(&workspace, "owner", &neighbour.to_uppercase());
    assert_eq!(
        call(&app, "POST", path, &operator, Some(theirs)).await,
        (
            StatusCode::CONFLICT,
            json!({"error": "member_email_unavailable"})
        )
    );
    // Nor does a sign-in through a provider record it for somebody else.
    crate::oidc_store::sync_sign_in_profile(
        &mut pool.acquire().await.unwrap(),
        &workspace,
        "rex",
        None,
        Some(&new_email.to_lowercase()),
    )
    .await
    .unwrap();
    let recorded: Option<String> = sqlx::query_scalar(
        "SELECT max(contact_email) FROM workspace_member_profiles
         WHERE workspace_id = $1 AND member_id = 'rex'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recorded, None);
    // Administrators who replace their own stay signed in where they do it.
    for own in ["owner@example.test", "owner.new@example.test"] {
        let own = email_body(&workspace, "owner", own);
        let (status, body) = call(
            &app,
            "POST",
            "/api/members/owner/email",
            &operator,
            Some(own),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let elsewhere = access::random_token().unwrap();
    let stranger = sign_in(&pool, &app, &elsewhere, "owner", Role::Operator).await;
    let theirs = email_body(&elsewhere, "owner", "taken@example.test");
    let missing = call(
        &app,
        "POST",
        "/api/members/nobody/email",
        &stranger,
        Some(theirs.clone()),
    )
    .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(
        call(&app, "POST", path, &stranger, Some(theirs)).await,
        missing
    );

    let promote = role_body_as(&workspace, "owner", "reviewer", "role-rex");
    let path = "/api/members/rex/role";
    for _ in 0..2 {
        let (status, changed) = call(&app, "POST", path, &operator, Some(promote.clone())).await;
        assert_eq!(status, StatusCode::OK, "{changed}");
        assert_eq!(changed["member"]["role"], "reviewer");
        assert!(changed["accessCode"].is_null());
    }
    assert_eq!(
        event_count(&pool, &workspace, "rex", "member_role_changed").await,
        1
    );
    assert_eq!(
        call(
            &app,
            "POST",
            path,
            &operator,
            Some(role_body(&workspace, "owner", "reviewer"))
        )
        .await,
        (StatusCode::CONFLICT, json!({"error": "role_unchanged"}))
    );

    let removal = binding_as(&workspace, "owner", "deactivate-rex");
    let path = "/api/members/rex/deactivate";
    for _ in 0..2 {
        let (status, removed) = call(&app, "POST", path, &operator, Some(removal.clone())).await;
        assert_eq!(status, StatusCode::OK, "{removed}");
        assert_eq!(removed["member"]["memberId"], "rex");
        assert!(removed["member"]["role"].is_null());
        assert!(removed["member"]["deactivatedAt"].is_string());
    }
    assert_eq!(
        event_count(&pool, &workspace, "rex", "access_revoked").await,
        1
    );
    assert_eq!(
        call(
            &app,
            "POST",
            path,
            &operator,
            Some(binding(&workspace, "owner"))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_request_id_for_a_different_request_is_refused() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let other = sign_in(&pool, &app, &workspace, "second", Role::Operator).await;
    let reused = (StatusCode::CONFLICT, json!({"error": "request_id_reused"}));

    let (status, _) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(add_body_as(
            &workspace,
            "owner",
            "ana",
            "participant",
            "shared",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Another role, another person, another action: none may reuse the saved request ID.
    for (path, body) in [
        (
            "/api/members",
            add_body_as(&workspace, "owner", "ana", "tester", "shared"),
        ),
        (
            "/api/members",
            add_body_as(&workspace, "owner", "bob", "participant", "shared"),
        ),
        (
            "/api/members/ana/role",
            role_body_as(&workspace, "owner", "tester", "shared"),
        ),
        (
            "/api/members/ana/access-code",
            binding_as(&workspace, "owner", "shared"),
        ),
        (
            "/api/members/ana/deactivate",
            binding_as(&workspace, "owner", "shared"),
        ),
    ] {
        assert_eq!(
            call(&app, "POST", path, &operator, Some(body)).await,
            reused,
            "{path}"
        );
    }
    let (role, active): (Role, bool) = sqlx::query_as(
        "SELECT role, true FROM workspace_members WHERE workspace_id = $1 AND member_id = 'ana'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(role == Role::Participant && active);
    let bob: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_members WHERE workspace_id = $1 AND member_id = 'bob'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bob, 0);
    assert_eq!(
        event_count(&pool, &workspace, "ana", "member_role_changed").await,
        0
    );
    assert_eq!(
        event_count(&pool, &workspace, "ana", "access_revoked").await,
        0
    );

    // Request IDs belong to the operator who sent them.
    let (status, _) = call(
        &app,
        "POST",
        "/api/members",
        &other,
        Some(add_body_as(&workspace, "second", "kim", "tester", "shared")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // A request that failed saved nothing, so its ID is free for another request.
    let (status, _) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(add_body_as(
            &workspace,
            "owner",
            "ana",
            "participant",
            "retry",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(add_body_as(
            &workspace,
            "owner",
            "cleo",
            "participant",
            "retry",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn identity_mode_adds_a_member_with_a_linked_identity() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    crate::members::codes::issue_code(&pool, &workspace, "owner", Role::Operator, None)
        .await
        .unwrap();
    let issuer = "https://issuer.example.test";
    let mut tx = pool.begin().await.unwrap();
    let input = NewMember {
        workspace_id: workspace.clone(),
        member_id: "ida".into(),
        display_name: "Ida".into(),
        contact_email: None,
        role: Role::Reviewer,
        presets: Vec::new(),
    };
    let code = store::add(
        &mut tx,
        &input,
        "owner",
        SignInSetup::Identity {
            issuer,
            subject: "subject-1",
        },
    )
    .await
    .unwrap();
    assert!(code.is_none());
    tx.commit().await.unwrap();
    let linked: String = sqlx::query_scalar(
        "SELECT member_id FROM oidc_identities WHERE workspace_id = $1 AND issuer = $2 AND subject = 'subject-1'",
    )
    .bind(&workspace)
    .bind(issuer)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(linked, "ida");
    let mut tx = pool.begin().await.unwrap();
    let duplicate = NewMember {
        member_id: "other".into(),
        ..input
    };
    assert!(
        store::add(
            &mut tx,
            &duplicate,
            "owner",
            SignInSetup::Identity {
                issuer,
                subject: "subject-1"
            }
        )
        .await
        .is_err()
    );
}

/// A member signs in with a new code while an operator changes their role, and the member
/// still has an expired session that the sign-in removes. The role change has locked the
/// membership when the sign-in arrives, so the sign-in must not hold any of the member's
/// sessions while it waits for that lock.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_sign_in_during_a_role_change_of_the_same_member_completes_after_it() {
    let pool = database().await;
    let app = app(&pool);
    for round in 0..RACE_ROUNDS {
        let workspace = access::random_token().unwrap();
        crate::members::codes::issue_code(&pool, &workspace, "operator", Role::Operator, None)
            .await
            .unwrap();
        let code =
            crate::members::codes::issue_code(&pool, &workspace, "diego", Role::Reviewer, None)
                .await
                .unwrap();
        sqlx::query(
            "INSERT INTO sessions (digest, workspace_id, member_id, expires_at)
             VALUES ($1, $2, 'diego', statement_timestamp() - interval '1 minute')",
        )
        .bind(
            access::digest_token(&access::random_token().unwrap())
                .unwrap()
                .as_slice(),
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        let mut role_change = pool.begin().await.unwrap();
        let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *role_change)
            .await
            .unwrap();
        sqlx::query(
            "SELECT 1 FROM workspace_members
             WHERE workspace_id = $1 AND member_id = 'diego' FOR UPDATE",
        )
        .bind(&workspace)
        .execute(&mut *role_change)
        .await
        .unwrap();
        let signing_in = tokio::spawn({
            let app = app.clone();
            async move { redeem(&app, &code).await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let blocked: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                     WHERE wait_event_type = 'Lock' AND $1 = ANY(pg_blocking_pids(pid)))",
                )
                .bind(holder)
                .fetch_one(&pool)
                .await
                .unwrap();
                if blocked {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the sign-in should wait for the role change");
        store::change_role(
            &mut role_change,
            &workspace,
            "diego",
            Role::Tester,
            &[],
            "operator",
        )
        .await
        .unwrap();
        role_change.commit().await.unwrap();

        let session = signing_in.await.unwrap();
        let (status, member) = call(&app, "GET", "/api/session", &session, None).await;
        assert_eq!(status, StatusCode::OK, "round {round}");
        assert_eq!(member["role"], "tester", "round {round}");
    }
}

/// Signing in again from a browser whose session has expired ends that session with its own
/// record, as it does for a session that is still valid.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn signing_in_over_an_expired_session_records_that_it_ended() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let expired = sign_in(&pool, &app, &workspace, "diego", Role::Reviewer).await;

    // Until then the session follows its reader: a report of activity moves its end to a full
    // idle limit from now, and never past the longest session counted from the sign-in.
    let minutes_left = |lifetime: &Value, field: &str| {
        let end = chrono::DateTime::parse_from_rfc3339(lifetime[field].as_str().unwrap()).unwrap();
        (end.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_minutes()
    };
    sqlx::query(
        "UPDATE sessions SET last_active_at = statement_timestamp() - interval '23 hours',
             expires_at = statement_timestamp() + interval '1 hour'
         WHERE workspace_id = $1 AND member_id = 'diego'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, lifetime) = call(&app, "POST", "/api/session/activity", &expired, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!((1430..=1440).contains(&minutes_left(&lifetime, "expiresAt")));
    assert!((10070..=10080).contains(&minutes_left(&lifetime, "signInAgainAt")));
    sqlx::query(
        "UPDATE sessions SET started_at = statement_timestamp() - interval '7 days' + interval '30 minutes'
         WHERE workspace_id = $1 AND member_id = 'diego'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, lifetime) = call(&app, "POST", "/api/session/activity", &expired, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!((20..=30).contains(&minutes_left(&lifetime, "expiresAt")));
    assert_eq!(lifetime["expiresAt"], lifetime["signInAgainAt"]);

    // Reading the end is not use: it answers the same end and leaves the last use where it was.
    let last_use = || async {
        sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
            "SELECT last_active_at FROM sessions WHERE workspace_id = $1 AND member_id = 'diego'",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let before_read = last_use().await;
    let (status, read) = call(&app, "GET", "/api/session/activity", &expired, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read, lifetime);
    assert_eq!(last_use().await, before_read);

    // An administrator's shorter limits end an open session sooner at once. Longer limits never
    // lengthen one by themselves: only its reader's next use does.
    sqlx::query(
        "UPDATE sessions SET started_at = statement_timestamp(), last_active_at = statement_timestamp(),
             expires_at = statement_timestamp() + interval '1 day'
         WHERE workspace_id = $1 AND member_id = 'diego'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    for limits in [
        json!({"idleMinutes": 60, "maxMinutes": 1440}),
        json!({"idleMinutes": 10080, "maxMinutes": 43200}),
    ] {
        let (status, saved) = call(
            &app,
            "PUT",
            "/api/workspace/session-settings",
            &owner,
            Some(limits.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        let (_, read) = call(&app, "GET", "/api/session/activity", &expired, None).await;
        assert!(
            (50..=60).contains(&minutes_left(&read, "expiresAt")),
            "{limits}: {read}"
        );
    }

    sqlx::query(
        "UPDATE sessions SET expires_at = statement_timestamp() - interval '1 minute'
         WHERE workspace_id = $1 AND member_id = 'diego'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    // A session that has ended is not brought back by a report of use.
    let (status, _) = call(&app, "POST", "/api/session/activity", &expired, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let open: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM sessions WHERE workspace_id = $1 AND member_id = 'diego'
             AND expires_at > statement_timestamp())",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!open);
    let code = crate::members::codes::issue_code(&pool, &workspace, "diego", Role::Reviewer, None)
        .await
        .unwrap();

    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, &expired)
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        event_count(&pool, &workspace, "diego", "signed_out").await,
        1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn adding_a_member_without_an_id_derives_valid_ids_resolves_clashes_and_replays() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;

    // 1. Omitting newMemberId derives the ID from the contact email's local part.
    let (status, first_ada) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "displayName": "Ada Lovelace",
            "contactEmail": "Ada.Lovelace+ops@example.test",
            "role": "participant",
            "requestId": fresh_request_id(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first_ada}");
    assert_eq!(first_ada["member"]["memberId"], "ada-lovelace-ops");

    // 2. The same address again, in any letter case, is refused: that person is already a member
    //    and has an invitation waiting.
    let again = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "displayName": "Ada Again",
            "contactEmail": "ada.lovelace+OPS@example.test",
            "role": "tester",
            "requestId": fresh_request_id(),
        })),
    )
    .await;
    assert_eq!(
        again,
        (StatusCode::CONFLICT, json!({ "error": "member_exists" }))
    );

    //    A second add with the same email local part at another domain gets the next free
    //    numeric suffix.
    let (status, second_ada) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "displayName": "Ada Two",
            "contactEmail": "Ada.Lovelace+ops@other.example",
            "role": "tester",
            "requestId": fresh_request_id(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second_ada}");
    assert_eq!(second_ada["member"]["memberId"], "ada-lovelace-ops-2");

    // 3. Without a contact email, the ID derives from the display name, and concurrent adds
    //    with the same display name never collide.
    let (status, first_maya) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "displayName": "Maya Patel",
            "role": "operator",
            "requestId": fresh_request_id(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first_maya}");
    assert_eq!(first_maya["member"]["memberId"], "maya-patel");

    let (r1, r2) = tokio::join!(
        call(
            &app,
            "POST",
            "/api/members",
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "owner",
                "displayName": "Maya Patel",
                "role": "tester",
                "requestId": fresh_request_id(),
            })),
        ),
        call(
            &app,
            "POST",
            "/api/members",
            &operator,
            Some(json!({
                "workspaceId": workspace,
                "memberId": "owner",
                "displayName": "Maya Patel",
                "role": "tester",
                "requestId": fresh_request_id(),
            })),
        ),
    );
    assert_eq!(r1.0, StatusCode::OK, "{}", r1.1);
    assert_eq!(r2.0, StatusCode::OK, "{}", r2.1);
    let mut concurrent_ids = vec![
        r1.1["member"]["memberId"].as_str().unwrap().to_owned(),
        r2.1["member"]["memberId"].as_str().unwrap().to_owned(),
    ];
    concurrent_ids.sort();
    assert_eq!(concurrent_ids, vec!["maya-patel-2", "maya-patel-3"]);

    // 4. Deactivating maya-patel keeps its historical profile ID reserved against generated IDs.
    let (status, _) = call(
        &app,
        "POST",
        "/api/members/maya-patel/deactivate",
        &operator,
        Some(binding(&workspace, "owner")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, fourth_maya) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "displayName": "Maya Patel",
            "role": "participant",
            "requestId": fresh_request_id(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fourth_maya}");
    assert_eq!(fourth_maya["member"]["memberId"], "maya-patel-4");

    // 5. Emoji-only display names still get deterministic valid IDs, and over-long names stay
    //    within the 64-byte identifier limit including suffixes.
    let (status, emoji_one) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "displayName": "🚀🎉",
            "role": "participant",
            "requestId": fresh_request_id(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{emoji_one}");
    let emoji_id_one = emoji_one["member"]["memberId"].as_str().unwrap();
    assert!(crate::valid_id(emoji_id_one), "{emoji_id_one}");
    assert_eq!(emoji_id_one, "member");

    let (status, emoji_two) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "displayName": "✨",
            "role": "participant",
            "requestId": fresh_request_id(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{emoji_two}");
    assert_eq!(emoji_two["member"]["memberId"], "member-2");

    let long_name = "a".repeat(80);
    let (status, long_one) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "displayName": long_name,
            "role": "participant",
            "requestId": fresh_request_id(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{long_one}");
    let long_id_one = long_one["member"]["memberId"].as_str().unwrap();
    assert!(crate::valid_id(long_id_one), "{long_id_one}");
    assert_eq!(long_id_one.len(), crate::limits::ID_MAX);

    let (status, long_two) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "displayName": long_name,
            "role": "participant",
            "requestId": fresh_request_id(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{long_two}");
    let long_id_two = long_two["member"]["memberId"].as_str().unwrap();
    assert!(crate::valid_id(long_id_two), "{long_id_two}");
    assert!(long_id_two.ends_with("-2"), "{long_id_two}");

    // 6. Explicit newMemberId is still honoured, invalid empty strings are refused, and clashes
    //    on explicit IDs still return 409 member_exists.
    let (status, _) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "newMemberId": "",
            "displayName": "Empty ID",
            "role": "participant",
            "requestId": fresh_request_id(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, explicit) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(add_body(&workspace, "owner", "custom_id-1", "reviewer")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{explicit}");
    assert_eq!(explicit["member"]["memberId"], "custom_id-1");

    let clash = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(add_body(&workspace, "owner", "custom_id-1", "tester")),
    )
    .await;
    assert_eq!(
        clash,
        (StatusCode::CONFLICT, json!({ "error": "member_exists" }))
    );

    // 7. Replaying a generated-ID add with the same requestId returns the same member ID;
    //    changing the payload or supplying an explicit ID with that requestId returns 409.
    let replay_req_id = fresh_request_id();
    let replay_body = json!({
        "workspaceId": workspace,
        "memberId": "owner",
        "displayName": "Replay Person",
        "contactEmail": "replay@example.test",
        "role": "participant",
        "requestId": replay_req_id,
    });
    let (status, initial) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(replay_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{initial}");
    assert_eq!(initial["member"]["memberId"], "replay");

    let (status, replayed) = call(&app, "POST", "/api/members", &operator, Some(replay_body)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["member"]["memberId"], "replay");
    assert_ne!(
        replayed["accessCode"]["code"],
        initial["accessCode"]["code"]
    );
    assert_eq!(
        event_count(&pool, &workspace, "replay", "member_added").await,
        1
    );

    let mismatched = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "owner",
            "newMemberId": "replay",
            "displayName": "Replay Person",
            "contactEmail": "replay@example.test",
            "role": "participant",
            "requestId": replay_req_id,
        })),
    )
    .await;
    assert_eq!(
        mismatched,
        (
            StatusCode::CONFLICT,
            json!({ "error": "request_id_reused" })
        )
    );
}

/// Seconds from now until a code's `expiresAt`.
fn seconds_left(code: &Value) -> i64 {
    let expires_at =
        chrono::DateTime::parse_from_rfc3339(code["expiresAt"].as_str().unwrap()).unwrap();
    (expires_at.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_seconds()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_invitation_lasts_a_week_until_the_member_first_signs_in() {
    let pool = database().await;
    let app = app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let week = i64::from(store::INVITATION_CODE_MINUTES) * 60;
    let quarter_hour = i64::from(store::SIGN_IN_CODE_MINUTES) * 60;

    let (status, added) = call(
        &app,
        "POST",
        "/api/members",
        &operator,
        Some(add_body(&workspace, "owner", "ines", "participant")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    let left = seconds_left(&added["accessCode"]);
    assert!(left > week - 120 && left <= week, "{left}");

    // A new code before the first sign-in is still an invitation.
    let (status, reissued) = call(
        &app,
        "POST",
        "/api/members/ines/access-code",
        &operator,
        Some(binding(&workspace, "owner")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reissued}");
    let left = seconds_left(&reissued["accessCode"]);
    assert!(left > week - 120 && left <= week, "{left}");
    assert_eq!(
        redeem_status(&app, added["accessCode"]["code"].as_str().unwrap()).await,
        StatusCode::UNAUTHORIZED,
        "the reissued invitation replaces the first"
    );
    redeem(&app, reissued["accessCode"]["code"].as_str().unwrap()).await;

    // Once the member has signed in, a new code is a short sign-in code.
    let (status, sign_in_code) = call(
        &app,
        "POST",
        "/api/members/ines/access-code",
        &operator,
        Some(binding(&workspace, "owner")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sign_in_code}");
    let left = seconds_left(&sign_in_code["accessCode"]);
    assert!(left > quarter_hour - 120 && left <= quarter_hour, "{left}");

    // The command on the deployment host always prints a short code.
    let mut tx = pool.begin().await.unwrap();
    let command_code = store::issue_code(
        &mut tx,
        &workspace,
        "owner",
        None,
        None,
        store::CodeLifetime::SignIn,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let left = (command_code.expires_at - chrono::Utc::now()).num_seconds();
    assert!(left > quarter_hour - 120 && left <= quarter_hour, "{left}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn identity_mode_invites_a_member_without_a_subject_and_never_one_already_linked() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    crate::members::codes::issue_code(&pool, &workspace, "owner", Role::Operator, None)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let input = NewMember {
        workspace_id: workspace.clone(),
        member_id: "noor".into(),
        display_name: "Noor".into(),
        contact_email: Some("noor@example.test".into()),
        role: Role::Reviewer,
        presets: Vec::new(),
    };
    let invitation = store::add(&mut tx, &input, "owner", SignInSetup::IdentityInvitation)
        .await
        .unwrap()
        .expect("an invitation code");
    tx.commit().await.unwrap();
    let left = (invitation.expires_at - chrono::Utc::now()).num_seconds();
    let week = i64::from(store::INVITATION_CODE_MINUTES) * 60;
    assert!(left > week - 120 && left <= week, "{left}");

    let mut tx = pool.begin().await.unwrap();
    let row = store::row(&mut tx, &workspace, "noor").await.unwrap();
    let row = serde_json::to_value(&row).unwrap();
    assert!(
        row["codeExpiresAt"].is_string(),
        "the directory shows the pending invitation: {row}"
    );
    assert_eq!(row["invitationIssued"], true, "{row}");
    // A new invitation replaces the first.
    let second = store::issue_identity_invitation(&mut tx, &workspace, "noor", "owner")
        .await
        .unwrap();
    assert_ne!(second.code, invitation.code);
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_invitations WHERE workspace_id = $1 AND member_id = 'noor'",
    )
    .bind(&workspace)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(stored, 1);
    store::link_identity(
        &mut tx,
        &workspace,
        "noor",
        "https://issuer.example.test",
        "s-noor",
        None,
        None,
    )
    .await
    .unwrap();
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM identity_invitations WHERE workspace_id = $1 AND member_id = 'noor'",
    )
    .bind(&workspace)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(pending, 0, "a linked member keeps no invitation");
    assert!(matches!(
        store::issue_identity_invitation(&mut tx, &workspace, "noor", "owner").await,
        Err(super::types::MemberError::IdentityTaken)
    ));

    // The first sign-in is kept on the membership, so a later code is a short sign-in code
    // even after evidence retention removes the access events.
    assert!(matches!(
        store::CodeLifetime::for_member(&mut tx, &workspace, "noor")
            .await
            .unwrap(),
        store::CodeLifetime::Invitation
    ));
    crate::access::event(&mut tx, &workspace, "noor", "signed_in", None)
        .await
        .unwrap();
    sqlx::query("DELETE FROM access_events WHERE workspace_id = $1 AND member_id = 'noor'")
        .bind(&workspace)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(matches!(
        store::CodeLifetime::for_member(&mut tx, &workspace, "noor")
            .await
            .unwrap(),
        store::CodeLifetime::SignIn
    ));
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn the_setup_link_creates_the_first_administrator_once() {
    let base_url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    open_compliance_core::scratch_database::ScratchDatabase::run(
        open_compliance_core::scratch_database::ScratchDatabase::migrated(
            &base_url,
            &open_compliance_migrations::MIGRATOR,
        ),
        "oc_setup",
        |pool| async move {
            let app = app(&pool);
            let needed =
                |app: Router| async move { call(&app, "GET", "/api/setup", "", None).await };
            let (status, state) = needed(app.clone()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(state["needed"], true);

            let link = crate::first_setup::new_link(&pool, ORIGIN)
                .await
                .unwrap()
                .unwrap();
            let (prefix, code) = link.split_once("#setup=").unwrap();
            assert_eq!(prefix, format!("{ORIGIN}/"));
            let body = |code: &str| {
                json!({
                    "setupCode": code,
                    "workspaceName": "Acme",
                    "displayName": "Ada Admin",
                    "contactEmail": "ada@example.com",
                })
            };

            let mut policy = AccessPolicy::new(ORIGIN, false, false).unwrap();
            policy.multi_workspace = true;
            let shared = app_with_policy(&pool, policy);
            assert_eq!(needed(shared.clone()).await.1["needed"], false);
            let (status, _) = call(&shared, "POST", "/api/setup", "", Some(body(code))).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            let wrong = access::random_token().unwrap();
            let (status, _) = call(&app, "POST", "/api/setup", "", Some(body(&wrong))).await;
            assert_eq!(status, StatusCode::NOT_FOUND);

            let (status, created) = call(&app, "POST", "/api/setup", "", Some(body(code))).await;
            assert_eq!(status, StatusCode::OK, "{created}");
            assert_eq!(created["signInMethod"], "accessCode");
            let cookie = redeem(&app, created["invitationCode"].as_str().unwrap()).await;
            assert_eq!(
                call(&app, "GET", "/api/session", &cookie, None).await.0,
                StatusCode::OK
            );
            let (role, presets, name): (String, Vec<String>, Option<String>) = sqlx::query_as(
                "SELECT m.role::text, m.presets::text[], w.display_name
                   FROM workspace_members m JOIN workspaces w ON w.id = m.workspace_id
                  WHERE m.workspace_id = 'default'",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(role, "operator");
            assert_eq!(presets, ["administrator", "compliance_manager"]);
            assert_eq!(name.as_deref(), Some("Acme"));

            // The link worked once, and no new one is issued while an administrator exists.
            let (status, _) = call(&app, "POST", "/api/setup", "", Some(body(code))).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(needed(app.clone()).await.1["needed"], false);
            assert!(
                crate::first_setup::new_link(&pool, ORIGIN)
                    .await
                    .unwrap()
                    .is_none()
            );
            let tokens = || async {
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM first_setup_token")
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            };
            let stale = || async {
                sqlx::query("INSERT INTO first_setup_token (digest) VALUES ($1)")
                    .bind(
                        access::digest_token(&access::random_token().unwrap())
                            .unwrap()
                            .as_slice(),
                    )
                    .execute(&pool)
                    .await
                    .unwrap();
            };
            // A link left from before an administrator existed ends at the next start, and when
            // an administrator is made any other way.
            stale().await;
            crate::first_setup::new_link(&pool, ORIGIN).await.unwrap();
            assert_eq!(tokens().await, 0);
            stale().await;
            sqlx::query(
                "UPDATE workspace_members SET role = 'operator' WHERE workspace_id = 'default'",
            )
            .execute(&pool)
            .await
            .unwrap();
            assert_eq!(tokens().await, 0);
        },
    )
    .await;
}

/// One request from a browser that is not signed in; answers the status, the cookies it was
/// handed (name=value) and the body.
async fn signed_out(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
    body: Value,
) -> (StatusCode, Vec<String>, Value) {
    let mut request = Request::post(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let cookies = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (
        status,
        cookies,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn base64url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// The emails a server under test handed to its mail server: who to, and what they said.
#[derive(Default)]
pub(crate) struct Outbox(std::sync::Mutex<Vec<(String, String)>>);

impl Outbox {
    /// Who was written to, once `count` emails went out.
    pub(crate) async fn receivers(&self, count: usize) -> Vec<String> {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while self.0.lock().unwrap().len() < count {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the emails went out");
        let sent = self.0.lock().unwrap();
        sent.iter().map(|(to, _)| to.clone()).collect()
    }
}

impl open_compliance_core::outbound_mail::OutboundMail for Outbox {
    fn send<'a>(
        &'a self,
        to: &'a str,
        _language: &'a str,
        email: open_compliance_core::email_page::Email,
    ) -> open_compliance_core::outbound_mail::MailFuture<'a> {
        self.0.lock().unwrap().push((to.to_owned(), email.text));
        Box::pin(async { Ok(()) })
    }
}

/// A device that holds a passkey, as far as the server can tell: it makes a P-256 key for the
/// site and signs what a browser would hand it, in the shapes a browser sends.
struct Device {
    key: ring::signature::EcdsaKeyPair,
    random: ring::rand::SystemRandom,
    credential: [u8; 16],
    /// What the server said to call the member, kept from the making of the passkey.
    handle: String,
    uses: u32,
}

impl Device {
    /// A device with a new passkey of its own. Its ID is random, as a real one is: the
    /// database the test runs on may hold the passkeys of an earlier run.
    fn new() -> Self {
        use ring::rand::SecureRandom;
        let mut credential = [0; 16];
        ring::rand::SystemRandom::new()
            .fill(&mut credential)
            .unwrap();
        Self::claiming(credential)
    }

    /// A device that says it holds the passkey with this ID, with a key of its own.
    fn claiming(credential: [u8; 16]) -> Self {
        use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
        let random = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
        Self {
            key: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random)
                .unwrap(),
            random,
            credential,
            handle: String::new(),
            uses: 0,
        }
    }

    /// The start of what a device signs: the site it is for, what it checked, its use counter.
    fn device_data(options: &Value, flags: u8, uses: u32) -> Vec<u8> {
        use sha2::Digest;
        let site = options["rp"]["id"]
            .as_str()
            .or_else(|| options["rpId"].as_str())
            .unwrap();
        let mut data = sha2::Sha256::digest(site.as_bytes()).to_vec();
        data.push(flags);
        data.extend(uses.to_be_bytes());
        data
    }

    fn browser_data(kind: &str, options: &Value) -> Vec<u8> {
        json!({"type": kind, "challenge": options["challenge"], "origin": ORIGIN, "crossOrigin": false})
            .to_string()
            .into_bytes()
    }

    /// What `navigator.credentials.create` answers: the new public key, with no attestation.
    fn create(&mut self, options: &Value) -> Value {
        use ring::signature::KeyPair;
        self.handle = options["user"]["id"].as_str().unwrap().to_owned();
        let point = self.key.public_key().as_ref();
        // User present and verified, with the new credential attached.
        let mut data = Self::device_data(options, 0x45, 0);
        data.extend([0u8; 16]);
        data.extend(16u16.to_be_bytes());
        data.extend(self.credential);
        // The public key as COSE: EC2, ES256, P-256, x, y.
        data.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        data.extend(&point[1..33]);
        data.extend([0x22, 0x58, 0x20]);
        data.extend(&point[33..65]);
        // CBOR: {"fmt": "none", "attStmt": {}, "authData": data}
        let mut attestation = vec![0xa3, 0x63];
        attestation.extend(b"fmt");
        attestation.push(0x64);
        attestation.extend(b"none");
        attestation.push(0x67);
        attestation.extend(b"attStmt");
        attestation.extend([0xa0, 0x68]);
        attestation.extend(b"authData");
        attestation.extend([0x58, u8::try_from(data.len()).unwrap()]);
        attestation.extend(data);
        json!({
            "id": base64url(&self.credential), "rawId": base64url(&self.credential), "type": "public-key",
            "response": {
                "attestationObject": base64url(&attestation),
                "clientDataJSON": base64url(&Self::browser_data("webauthn.create", options)),
            },
        })
    }

    /// What `navigator.credentials.get` answers: a signature over the server's challenge.
    /// `verified` is whether the device checked it is the member (a fingerprint, a PIN).
    fn get(&mut self, options: &Value, verified: bool) -> Value {
        use sha2::Digest;
        self.uses += 1;
        let data = Self::device_data(options, if verified { 0x05 } else { 0x01 }, self.uses);
        let browser = Self::browser_data("webauthn.get", options);
        let mut signed = data.clone();
        signed.extend(sha2::Sha256::digest(&browser));
        let signature = self.key.sign(&self.random, &signed).unwrap();
        json!({
            "id": base64url(&self.credential), "rawId": base64url(&self.credential), "type": "public-key",
            "response": {
                "authenticatorData": base64url(&data),
                "clientDataJSON": base64url(&browser),
                "signature": base64url(signature.as_ref()),
                "userHandle": self.handle,
            },
        })
    }
}

/// The whole journey through the router of a member who signs in by themselves: they set a
/// password and an authenticator app, then sign in with the email and password and a second
/// step, and they add a passkey and sign in with one touch. A password alone never opens a
/// session, a code, a recovery code or a passkey challenge works once, and every refusal reads
/// the same.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_member_signs_in_with_a_password_and_a_second_step() {
    // A database of its own: a server that starts looks at every sign-in secret in it.
    let base_url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    open_compliance_core::scratch_database::ScratchDatabase::run(
        &base_url,
        "oc_password",
        |pool| async move {
            open_compliance_migrations::MIGRATOR
                .run(&pool)
                .await
                .unwrap();
            signs_in_with_a_password_and_a_second_step(pool).await;
        },
    )
    .await;
}

async fn signs_in_with_a_password_and_a_second_step(pool: PgPool) {
    use open_compliance_core::signin_throttle::{Settings as ThrottleSettings, SignInThrottle};
    use open_compliance_identity::password_sign_in::current_totp_code;

    // The codes this test signs in with come from the server's own generator, so it is held to
    // the published values first (RFC 6238, appendix B, SHA-1, cut to six digits).
    for (seconds, code) in [
        (59, "287082"),
        (1_111_111_109, "081804"),
        (1_111_111_111, "050471"),
        (1_234_567_890, "005924"),
        (2_000_000_000, "279037"),
        (20_000_000_000, "353130"),
    ] {
        assert_eq!(
            current_totp_code("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", seconds),
            code
        );
    }

    // The server as it runs: with an encryption secret, and with the sign-in limits, here
    // LIMIT wrong tries for one password or one member's second step.
    const LIMIT: u32 = 8;
    let app = app(&pool)
        .layer(axum::Extension(std::sync::Arc::new(
            open_compliance_core::server_secret::EncryptionSecret::from_bytes(&[7u8; 32]),
        )))
        .layer(axum::Extension(SignInThrottle::new(ThrottleSettings {
            member_max_attempts: LIMIT,
            ..ThrottleSettings::default()
        })));
    let workspace = access::random_token().unwrap();
    let email = format!("pat-{}@example.test", workspace.to_lowercase());
    let password = "a long phrase nobody else types";
    let by_link = sign_in(&pool, &app, &workspace, "pat", Role::Operator).await;
    let now = || chrono::Utc::now().timestamp();
    let refusal = json!({"error": "credentials_invalid"});
    let first_step = |password: &'static str| {
        signed_out(
            &app,
            "/api/sign-in/password",
            None,
            json!({"email": email, "password": password}),
        )
    };
    let account = || async {
        call(&app, "GET", "/api/account/sign-in", &by_link, None)
            .await
            .1
    };

    // A password needs the email the member signs in with.
    let (status, body) = call(
        &app,
        "POST",
        "/api/account/password",
        &by_link,
        Some(json!({"password": password})),
    )
    .await;
    assert_eq!(
        (status, body),
        (
            StatusCode::CONFLICT,
            json!({"error": "member_email_missing"})
        )
    );
    // An administrator without one adds their own, and stays signed in.
    let (status, body) = call(
        &app,
        "POST",
        "/api/members/pat/email",
        &by_link,
        Some(email_body(&workspace, "pat", &email)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["member"]["contactEmail"], json!(email));

    let (status, body) = call(
        &app,
        "POST",
        "/api/account/password",
        &by_link,
        Some(json!({"password": "too short"})),
    )
    .await;
    assert_eq!(
        (status, body),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "password_too_short"})
        )
    );
    // A common password, one with another sign at its end, one piece typed over and over, and the
    // member's own email are long enough and still refused.
    let own_email = format!("{email}2026!");
    for guessable in [
        "PasswordPassword",
        "Qwerty123456!",
        "Password000000000000",
        "abc!abc!abc!abc!",
        own_email.as_str(),
    ] {
        let (status, body) = call(
            &app,
            "POST",
            "/api/account/password",
            &by_link,
            Some(json!({"password": guessable})),
        )
        .await;
        assert_eq!(
            (status, body),
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": "password_guessable"})
            ),
            "{guessable}"
        );
    }
    let (status, setup) = call(
        &app,
        "POST",
        "/api/account/password",
        &by_link,
        Some(json!({"password": password})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{setup}");
    let secret = setup["secret"].as_str().unwrap().to_owned();
    assert!(setup["uri"].as_str().unwrap().contains(&secret));
    let qr = setup["qr"].as_array().unwrap();
    assert!(qr.len() > 20 && qr.iter().all(|row| row.as_str().unwrap().len() == qr.len()));

    // Until a code from the app confirms it, the password signs nobody in and is not shown as set.
    let (status, cookies, body) = first_step(password).await;
    assert_eq!((status, &body), (StatusCode::UNAUTHORIZED, &refusal));
    assert!(cookies.is_empty());
    assert_eq!(account().await["password"], Value::Null);
    let confirming = current_totp_code(&secret, now());
    let wrong_code = format!(
        "{}{}",
        &confirming[..5],
        (confirming.as_bytes()[5] - b'0' + 1) % 10
    );
    let (status, body) = call(
        &app,
        "POST",
        "/api/account/password/confirm",
        &by_link,
        Some(json!({"code": wrong_code})),
    )
    .await;
    assert_eq!(
        (status, &body),
        (StatusCode::UNPROCESSABLE_ENTITY, &refusal)
    );
    let (status, body) = call(
        &app,
        "POST",
        "/api/account/password/confirm",
        &by_link,
        Some(json!({"code": confirming})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let recovery: Vec<String> = body["codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|code| code.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(recovery.len(), 10);
    let read = account().await;
    assert_eq!(read["password"]["recoveryCodesLeft"], 10);
    assert_eq!(read["access"]["memberId"], "pat");
    assert_eq!(
        event_count(&pool, &workspace, "pat", "password_set").await,
        1
    );
    // Neither the password nor the app's secret nor a recovery code is kept as it was given.
    let kept: (Vec<u8>, bool, i32, i64) = sqlx::query_as(
        "SELECT password_hash, totp_sealed, octet_length(totp_secret),
                (SELECT count(*) FROM member_recovery_codes c
                 WHERE c.workspace_id = p.workspace_id AND c.digest = convert_to($2, 'UTF8'))
         FROM member_passwords p WHERE workspace_id = $1 AND member_id = 'pat'",
    )
    .bind(&workspace)
    .bind(&recovery[0])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_ne!(kept.0, password.as_bytes());
    assert!(kept.1 && kept.2 > 20, "{kept:?}");
    assert_eq!(kept.3, 0);

    // A wrong password and an email nobody has read the same, and hand the browser nothing.
    let (status, cookies, body) = first_step("a long phrase somebody else types").await;
    assert_eq!((status, &body), (StatusCode::UNAUTHORIZED, &refusal));
    assert!(cookies.is_empty());
    let (status, cookies, body) = signed_out(
        &app,
        "/api/sign-in/password",
        None,
        json!({"email": format!("nobody-{email}"), "password": password}),
    )
    .await;
    assert_eq!((status, &body), (StatusCode::UNAUTHORIZED, &refusal));
    assert!(cookies.is_empty());

    // The right password opens no session: it only starts the second step.
    let begin = || async {
        let (status, cookies, body) = first_step(password).await;
        assert_eq!((status, &body), (StatusCode::OK, &json!({"step": "code"})));
        assert_eq!(cookies.len(), 1, "{cookies:?}");
        assert!(
            cookies[0].starts_with("oc_loopback_sign_in_step=") && cookies[0].contains("HttpOnly")
        );
        cookies[0].split(';').next().unwrap().to_owned()
    };
    let router = &app;
    let second_step = |step: Option<String>, proof: Value| async move {
        signed_out(router, "/api/sign-in/code", step.as_deref(), proof).await
    };
    let step = begin().await;
    let (status, _) = call(&app, "GET", "/api/session/activity", &step, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The code needs the browser that gave the password, and the code that confirmed the app
    // has been used.
    let fresh = current_totp_code(&secret, now() + 30);
    let (status, cookies, body) = second_step(None, json!({"code": fresh})).await;
    assert_eq!((status, &body), (StatusCode::UNAUTHORIZED, &refusal));
    assert!(cookies.is_empty());
    let (status, _, body) = second_step(Some(step.clone()), json!({"code": confirming})).await;
    assert_eq!((status, &body), (StatusCode::UNAUTHORIZED, &refusal));
    let (status, cookies, _) = second_step(Some(step.clone()), json!({"code": fresh})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let by_password = cookies[0].split(';').next().unwrap().to_owned();
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with("oc_loopback_sign_in_step=;"))
    );
    let (status, _) = call(&app, "GET", "/api/session/activity", &by_password, None).await;
    assert_eq!(status, StatusCode::OK);
    // A member who has a password changes it; a session opened with it sets no second one.
    let (status, body) = call(
        &app,
        "POST",
        "/api/account/password",
        &by_password,
        Some(json!({"password": password})),
    )
    .await;
    assert_eq!(
        (status, body),
        (
            StatusCode::CONFLICT,
            json!({"error": "password_already_set"})
        )
    );
    let methods: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT local_method FROM sessions WHERE workspace_id = $1 AND member_id = 'pat'
         ORDER BY started_at",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(methods, [None, Some("password".to_owned())]);

    // A step and a code work once: the same step is gone, and a new step refuses the same code.
    let (status, _, _) = second_step(Some(step), json!({"code": fresh})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let step = begin().await;
    let (status, _, _) = second_step(Some(step.clone()), json!({"code": fresh})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A recovery code stands in for the app, once.
    let (status, _, _) = second_step(Some(step), json!({"recoveryCode": recovery[0]})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        event_count(&pool, &workspace, "pat", "recovery_code_used").await,
        1
    );
    assert_eq!(account().await["password"]["recoveryCodesLeft"], 9);
    let step = begin().await;
    let (status, _, _) =
        second_step(Some(step.clone()), json!({"recoveryCode": recovery[0]})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Five wrong tries end the step, so the sixth is refused even with a code that is right.
    for _ in 1..5 {
        let (status, _, _) =
            second_step(Some(step.clone()), json!({"recoveryCode": "aaaaa-aaaaa"})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _, _) = second_step(Some(step), json!({"recoveryCode": recovery[1]})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(account().await["password"]["recoveryCodesLeft"], 9);

    // Changing the password takes the current one, and ends the member's other sessions.
    let changed = "another phrase for the same door";
    let (status, body) = call(
        &app,
        "PUT",
        "/api/account/password",
        &by_password,
        Some(json!({"currentPassword": changed, "newPassword": changed})),
    )
    .await;
    assert_eq!(
        (status, &body),
        (StatusCode::UNPROCESSABLE_ENTITY, &refusal)
    );
    let (status, body) = call(
        &app,
        "PUT",
        "/api/account/password",
        &by_password,
        Some(json!({"currentPassword": password, "newPassword": changed})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _) = call(&app, "GET", "/api/session/activity", &by_link, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(&app, "GET", "/api/session/activity", &by_password, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = first_step(password).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = first_step(changed).await;
    assert_eq!(status, StatusCode::OK);

    let options = |app: Router| async move {
        let response = app
            .oneshot(Request::get("/api/sign-in").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()
    };
    // A forgotten password is reset by email, where the server can send email, and never by the
    // link alone. Every address gets the same answer; only a member's gets a link.
    let outbox = std::sync::Arc::new(Outbox::default());
    let mailing = app.clone().layer(axum::Extension(
        outbox.clone() as open_compliance_core::outbound_mail::Mailer
    ));
    let mailing = &mailing;
    let ask_for_link = |email: String| async move {
        let (status, cookies, body) =
            signed_out(mailing, "/api/sign-in/reset", None, json!({"email": email})).await;
        assert!(cookies.is_empty());
        (status, body)
    };
    let link_in_mail = |count: usize| {
        let outbox = outbox.clone();
        async move {
            let body = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                loop {
                    if let Some(mail) = outbox.0.lock().unwrap().get(count - 1).cloned() {
                        return mail.1;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("the reset link was emailed");
            let token = body.split("/#reset=").nth(1).unwrap();
            assert!(body.contains(&format!("{ORIGIN}/#reset=")), "{body}");
            token[..64].to_owned()
        }
    };
    let reset = |proof: Value| async move {
        signed_out(mailing, "/api/sign-in/reset/password", None, proof).await
    };
    let (status, _, _) =
        signed_out(&app, "/api/sign-in/reset", None, json!({"email": email})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(options(app.clone()).await["passwordReset"], false);
    assert_eq!(options(mailing.clone()).await["passwordReset"], true);
    let nobody = ask_for_link(format!("nobody-{email}")).await;
    assert_eq!(nobody, (StatusCode::ACCEPTED, Value::Null));
    assert_eq!(ask_for_link(email.to_uppercase()).await, nobody);
    let first_link = link_in_mail(1).await;
    assert_eq!(
        event_count(&pool, &workspace, "pat", "password_reset_requested").await,
        1
    );
    // Only the link's digest is kept.
    let kept_as_sent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM password_resets
         WHERE workspace_id = $1 AND digest = decode($2, 'hex')",
    )
    .bind(&workspace)
    .bind(&first_link)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(kept_as_sent, 0);
    // The link alone sets nothing, and a wrong second step leaves the password as it was.
    let reset_to = "a fourth phrase chosen from the email";
    let (status, cookies, _) = reset(json!({"token": first_link, "password": reset_to})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(cookies.is_empty());
    let (status, cookies, body) =
        reset(json!({"token": first_link, "password": reset_to, "recoveryCode": "aaaaa-aaaaa"}))
            .await;
    assert_eq!((status, &body), (StatusCode::UNAUTHORIZED, &refusal));
    assert!(cookies.is_empty());
    let (status, _, body) =
        reset(json!({"token": first_link, "password": "too short", "recoveryCode": recovery[1]}))
            .await;
    assert_eq!(
        (status, body),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "password_too_short"})
        )
    );
    let common = "PasswordPassword";
    let (status, _, body) =
        reset(json!({"token": first_link, "password": common, "recoveryCode": recovery[1]})).await;
    assert_eq!(
        (status, body),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "password_guessable"})
        )
    );
    // Wrong second steps on a reset link are counted apart from the member's sign-ins: three
    // of them here, on top of the five wrong sign-in codes above, would have reached the limit
    // and kept the member, who knows the password, from their own second step.
    for _ in 1..3 {
        let (status, _, _) = reset(
            json!({"token": first_link, "password": reset_to, "recoveryCode": "aaaaa-aaaaa"}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, cookies, _) = first_step(changed).await;
    assert_eq!(status, StatusCode::OK);
    let step = cookies[0].split(';').next().unwrap().to_owned();
    let (status, _, _) = second_step(Some(step), json!({"recoveryCode": "aaaaa-aaaaa"})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A newer link takes the place of the one before.
    assert_eq!(ask_for_link(email.clone()).await, nobody);
    let link = link_in_mail(2).await;
    let (status, _, _) =
        reset(json!({"token": first_link, "password": reset_to, "recoveryCode": recovery[1]}))
            .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A member whose email has changed since has no use for the link, and loses no code to it.
    let move_mailbox = |to: String| {
        sqlx::query(
            "UPDATE workspace_member_profiles SET contact_email = $2
             WHERE workspace_id = $1 AND member_id = 'pat'",
        )
        .bind(&workspace)
        .bind(to)
        .execute(&pool)
    };
    move_mailbox(format!("moved-{email}")).await.unwrap();
    let with_link = json!({"token": link, "password": reset_to, "recoveryCode": recovery[1]});
    let (status, _, _) = reset(with_link.clone()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    move_mailbox(email.clone()).await.unwrap();
    // With the second step it sets the new password, signs the member in, and ends every
    // session the old password opened. The link and the code work once.
    let (status, cookies, body) = reset(with_link.clone()).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let by_reset = cookies[0].split(';').next().unwrap().to_owned();
    let (status, read) = call(&app, "GET", "/api/account/sign-in", &by_reset, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read["password"]["recoveryCodesLeft"], 8);
    let (status, _) = call(&app, "GET", "/api/session/activity", &by_password, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = first_step(changed).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = first_step(reset_to).await;
    assert_eq!(status, StatusCode::OK);
    let (status, cookies, _) = reset(with_link).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(cookies.is_empty());
    assert_eq!(
        event_count(&pool, &workspace, "pat", "password_reset").await,
        1
    );
    // A member is sent three links in a quarter of an hour, whoever asks. Past that the answer
    // stays the same and nothing more is sent.
    assert_eq!(ask_for_link(email.clone()).await, nobody);
    let pending = link_in_mail(3).await;
    assert_eq!(ask_for_link(email.clone()).await, nobody);
    // The request past the limit is dropped after its answer, so nothing here can wait for it;
    // the limit itself is held to its numbers directly, and the wait catches a server that
    // does not ask it.
    let counted = open_compliance_core::signin_throttle::MemberTarget {
        workspace_id: workspace.clone(),
        member_id: "somebody".to_owned(),
    };
    let limit = SignInThrottle::new(ThrottleSettings::default());
    assert_eq!(
        [(); 5].map(|()| limit.admit_password_reset_mail(&counted)),
        [true, true, true, false, false]
    );
    let most = limit.settings().source_max_attempts;
    let address = |n: u32| std::net::IpAddr::from([203, 0, 113, n as u8]);
    let told = (0..most).filter(|n| {
        assert_eq!(limit.check_everywhere(&counted), None);
        limit
            .record_failure_everywhere(address(*n), &counted)
            .is_some()
    });
    assert_eq!(told.count(), 1);
    assert!(limit.check_everywhere(&counted).is_some());
    tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
    assert_eq!(
        event_count(&pool, &workspace, "pat", "password_reset_requested").await,
        3
    );
    {
        let sent = outbox.0.lock().unwrap();
        assert_eq!(sent.len(), 3);
        assert!(
            sent.iter().all(|(to, _)| to == &email),
            "a link went to somebody who is not a member"
        );
    }
    // Changing the password ends a link that was waiting.
    let after_reset = "a fifth phrase set from the account";
    let (status, body) = call(
        &app,
        "PUT",
        "/api/account/password",
        &by_reset,
        Some(json!({"currentPassword": reset_to, "newPassword": after_reset})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _, _) =
        reset(json!({"token": pending, "password": reset_to, "recoveryCode": recovery[2]})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (changed, by_password) = (after_reset, by_reset);

    // An administrator connects an identity provider in Settings. Its button is on the sign-in
    // page from then on, and it signs in only the member whose email the provider confirms.
    use crate::oidc_store::tests::{
        IdpPersonClaims, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET, OidcIdpFixture,
    };
    let idp =
        OidcIdpFixture::start_for("http://localhost:3000/api/sign-in/provider/callback").await;
    let (idp, router) = (&idp, &app);
    let providers_path = "/api/workspace/sign-in-providers";
    let connection = |secret: Option<&str>, issuer: &str| {
        let mut body = json!({"kind": "oidc", "issuer": issuer, "label": "Keycloak", "clientId": OIDC_CLIENT_ID});
        if let Some(secret) = secret {
            body["clientSecret"] = json!(secret);
        }
        body
    };
    assert_eq!(options(app.clone()).await["providers"], json!([]));
    // A connection is kept only once the provider has answered at its issuer, and never without
    // its secret.
    let (status, body) = call(
        &app,
        "PUT",
        providers_path,
        &by_password,
        Some(connection(
            Some(OIDC_CLIENT_SECRET),
            "http://127.0.0.1:9/realms/none",
        )),
    )
    .await;
    assert_eq!(
        (status, body),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "sign_in_provider_unreachable"})
        )
    );
    let (status, _) = call(
        &app,
        "PUT",
        providers_path,
        &by_password,
        Some(connection(None, &idp.issuer)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, saved) = call(
        &app,
        "PUT",
        providers_path,
        &by_password,
        Some(connection(Some(OIDC_CLIENT_SECRET), &idp.issuer)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["providers"][0]["kind"], "oidc");
    assert_eq!(
        saved["redirectUrl"],
        "http://localhost:3000/api/sign-in/provider/callback"
    );
    assert_eq!(saved["sealsSecrets"], true);
    // The secret is never read back, and it is kept sealed.
    assert!(!saved.to_string().contains(OIDC_CLIENT_SECRET));
    let (kept, sealed): (Vec<u8>, bool) = sqlx::query_as(
        "SELECT client_secret, secret_sealed FROM workspace_sign_in_providers WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(sealed && kept != OIDC_CLIENT_SECRET.as_bytes());
    // The saved secret stays with its issuer: another issuer needs it typed again.
    let (status, _) = call(
        &app,
        "PUT",
        providers_path,
        &by_password,
        Some(connection(None, "https://other-issuer.example.test")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        options(app.clone()).await["providers"],
        json!([{"kind": "oidc", "label": "Keycloak"}])
    );
    // A sign-in goes to the provider and comes back to the browser that started it.
    let started = || async {
        let (status, cookies, body) = signed_out(
            router,
            "/api/sign-in/provider",
            None,
            json!({"kind": "oidc"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let address = url::Url::parse(body["url"].as_str().unwrap()).unwrap();
        assert!(address.as_str().starts_with(&idp.issuer));
        let asked: std::collections::BTreeMap<String, String> =
            address.query_pairs().into_owned().collect();
        let cookie = cookies[0].split(';').next().unwrap().to_owned();
        assert!(cookie.starts_with("oc_loopback_provider_flow="));
        (asked, cookie)
    };
    let came_back = |state: String, cookie: Option<String>| async move {
        let mut request = Request::get(format!(
            "/api/sign-in/provider/callback?state={state}&code=fixture-code"
        ));
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        let response = router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
        let session = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .map(|cookie| cookie.split(';').next().unwrap().to_owned())
            .find(|cookie| !cookie.contains("provider_flow=") && !cookie.ends_with('='));
        (
            response.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .to_owned(),
            session,
        )
    };
    let through_provider = |subject: &'static str, account: String, verified: bool| async move {
        let (asked, cookie) = started().await;
        idp.prepare(
            &asked["code_challenge"],
            &asked["nonce"],
            subject,
            &IdpPersonClaims {
                email: Some(&account),
                email_verified: Some(verified),
                ..IdpPersonClaims::default()
            },
        );
        came_back(asked["state"].clone(), Some(cookie)).await
    };
    // An email the provider does not confirm links nobody, and neither does somebody else's.
    assert_eq!(
        through_provider("account-of-pat", email.clone(), false).await,
        ("/?signIn=provider_no_member".to_owned(), None)
    );
    assert_eq!(
        through_provider("account-of-nobody", format!("nobody-{email}"), true).await,
        ("/?signIn=provider_no_member".to_owned(), None)
    );
    // Another browser cannot finish a sign-in, and the browser that started it finishes it once.
    let (asked, cookie) = started().await;
    idp.prepare(
        &asked["code_challenge"],
        &asked["nonce"],
        "account-of-pat",
        &IdpPersonClaims {
            email: Some(&email),
            email_verified: Some(true),
            ..IdpPersonClaims::default()
        },
    );
    assert_eq!(
        came_back(asked["state"].clone(), None).await,
        ("/?signIn=provider_failed".to_owned(), None)
    );
    let (landed, by_provider) = came_back(asked["state"].clone(), Some(cookie.clone())).await;
    assert_eq!(landed, "/");
    let by_provider = by_provider.expect("the provider sign-in opened a session");
    let (status, read) = call(&app, "GET", "/api/session", &by_provider, None).await;
    assert_eq!((status, &read["memberId"]), (StatusCode::OK, &json!("pat")));
    // The provider vouched for this session, not a secret kept here: a member who has a
    // password adds no passkey through it.
    assert_eq!(
        call(&app, "POST", "/api/account/passkeys", &by_provider, None).await,
        (
            StatusCode::CONFLICT,
            json!({"error": "sign_in_again_required"})
        )
    );
    assert_eq!(
        came_back(asked["state"].clone(), Some(cookie)).await,
        ("/?signIn=provider_failed".to_owned(), None)
    );
    assert_eq!(
        event_count(&pool, &workspace, "pat", "oidc_identity_linked").await,
        1
    );
    // From then on the account is the member's, whatever email it shows; and the member's
    // email brings in no second account.
    let (landed, again) =
        through_provider("account-of-pat", format!("renamed-{email}"), false).await;
    assert_eq!((landed.as_str(), again.is_some()), ("/", true));
    assert_eq!(
        through_provider("another-account", email.clone(), true).await,
        ("/?signIn=provider_no_member".to_owned(), None)
    );
    // A server that got its encryption secret after both were set up seals them when it starts,
    // also beside another server that starts at the same moment, and both keep signing in. An
    // encryption secret that opens nothing kept here seals nothing.
    {
        use crate::deployment_check::sealing::seal_sign_in_secrets;
        use open_compliance_core::server_secret::{EncryptionSecret, Purpose};
        let own = EncryptionSecret::from_bytes(&[7u8; 32]);
        let other = EncryptionSecret::from_bytes(&[9u8; 32]);
        let kept = || async {
            sqlx::query_as::<_, (Vec<u8>, bool, Vec<u8>, bool)>(
                "SELECT totp_secret, totp_sealed, client_secret, secret_sealed
                 FROM member_passwords JOIN workspace_sign_in_providers USING (workspace_id)
                 WHERE workspace_id = $1 AND member_id = 'pat'",
            )
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        let sealed = kept().await;
        let app_context = format!("{workspace}\0pat");
        let app_secret = own
            .open_for(
                Purpose::MemberTotpSecret,
                app_context.as_bytes(),
                &sealed.0,
                |plain| Some(plain.to_vec()),
            )
            .unwrap();
        // A revision of its own, so the next sign-in reads the client secret again.
        sqlx::query(
            "UPDATE workspace_sign_in_providers
             SET client_secret = $2, secret_sealed = false, revision = revision || '-unsealed'
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .bind(OIDC_CLIENT_SECRET.as_bytes())
        .execute(&pool)
        .await
        .unwrap();
        let half = kept().await;
        for not_ours in [None, Some(&other)] {
            seal_sign_in_secrets(&pool, not_ours).await.unwrap();
            assert_eq!(kept().await, half);
        }
        sqlx::query(
            "UPDATE member_passwords SET totp_secret = $2, totp_sealed = false, totp_last_step = 0
             WHERE workspace_id = $1 AND member_id = 'pat'",
        )
        .bind(&workspace)
        .bind(&app_secret)
        .execute(&pool)
        .await
        .unwrap();
        let unsealed = kept().await;
        let (one, two) = tokio::join!(
            seal_sign_in_secrets(&pool, Some(&own)),
            seal_sign_in_secrets(&pool, Some(&own))
        );
        one.unwrap();
        two.unwrap();
        let sealed = kept().await;
        assert!(sealed.1 && sealed.0 != unsealed.0);
        assert!(sealed.3 && sealed.2 != unsealed.2);
        seal_sign_in_secrets(&pool, Some(&own)).await.unwrap();
        assert_eq!(kept().await, sealed);

        let start = || async {
            let (status, cookies, _) = first_step(changed).await;
            assert_eq!(status, StatusCode::OK);
            cookies[0].split(';').next().unwrap().to_owned()
        };
        let code = || json!({"code": current_totp_code(&secret, now())});
        let (status, _, body) = second_step(Some(start().await), code()).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (landed, again) = through_provider("account-of-pat", email.clone(), true).await;
        assert_eq!((landed.as_str(), again.is_some()), ("/", true));

        // Under another encryption secret the app's code answers with a reason of its own, and
        // a recovery code still signs the member in.
        sqlx::query("UPDATE member_passwords SET totp_secret = $2 WHERE workspace_id = $1")
            .bind(&workspace)
            .bind(
                other
                    .seal_for(
                        Purpose::MemberTotpSecret,
                        app_context.as_bytes(),
                        &app_secret,
                    )
                    .unwrap(),
            )
            .execute(&pool)
            .await
            .unwrap();
        let step = start().await;
        let (status, _, body) = second_step(Some(step.clone()), code()).await;
        assert_eq!(
            (status, body),
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error": "authenticator_unreadable"})
            )
        );
        let (status, _, _) = second_step(Some(step), json!({"recoveryCode": recovery[2]})).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    // Removing the connection takes the button away and ends the sessions it opened.
    let (status, removed) = call(
        &app,
        "DELETE",
        &format!("{providers_path}/oidc"),
        &by_password,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert_eq!(removed["providers"], json!([]));
    assert_eq!(options(app.clone()).await["providers"], json!([]));
    let (status, _) = call(&app, "GET", "/api/session", &by_provider, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(&app, "GET", "/api/session", &by_password, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) =
        signed_out(&app, "/api/sign-in/provider", None, json!({"kind": "oidc"})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        event_count(&pool, &workspace, "pat", "sign_in_providers_changed").await,
        2
    );

    // A password nobody remembers is replaced only right after a sign-in by an administrator's
    // link, and the old one is gone at once, with its app and its codes.
    let replaced = "a third phrase after forgetting";
    let relinked = sign_in(&pool, &app, &workspace, "pat", Role::Operator).await;
    let start_over = || {
        call(
            &app,
            "POST",
            "/api/account/password",
            &relinked,
            Some(json!({"password": replaced})),
        )
    };
    let age_link = |age: &'static str| {
        sqlx::query(
            "UPDATE sessions SET started_at = statement_timestamp() - $2::interval
             WHERE workspace_id = $1 AND member_id = 'pat' AND local_method IS NULL",
        )
        .bind(&workspace)
        .bind(age)
        .execute(&pool)
    };
    let can_replace = || async {
        call(&app, "GET", "/api/account/sign-in", &relinked, None)
            .await
            .1["canReplace"]
            .clone()
    };
    age_link("11 minutes").await.unwrap();
    assert_eq!(can_replace().await, false);
    let (status, body) = start_over().await;
    assert_eq!(
        (status, body),
        (
            StatusCode::CONFLICT,
            json!({"error": "password_already_set"})
        )
    );
    age_link("1 minute").await.unwrap();
    assert_eq!(can_replace().await, true);
    let (status, setup) = start_over().await;
    assert_eq!(status, StatusCode::OK, "{setup}");
    let (status, _, _) = first_step(changed).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Whoever signed in with the password that is gone is signed out with it.
    let (status, _) = call(&app, "GET", "/api/session/activity", &by_password, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        event_count(&pool, &workspace, "pat", "password_removed").await,
        1
    );
    let (status, body) = call(
        &app,
        "POST",
        "/api/account/password/confirm",
        &relinked,
        Some(json!({"code": current_totp_code(setup["secret"].as_str().unwrap(), now())})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, _) = first_step(replaced).await;
    assert_eq!(status, StatusCode::OK);

    // Removing it takes the password too, ends the member's other sessions, and then nothing of
    // it signs anybody in.
    let elsewhere = sign_in(&pool, &app, &workspace, "pat", Role::Operator).await;
    let (status, body) = call(
        &app,
        "POST",
        "/api/account/password/remove",
        &relinked,
        Some(json!({"currentPassword": replaced})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _) = call(&app, "GET", "/api/session/activity", &elsewhere, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(&app, "GET", "/api/session/activity", &relinked, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = first_step(replaced).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM member_passwords WHERE workspace_id = $1)
              + (SELECT count(*) FROM member_recovery_codes WHERE workspace_id = $1)
              + (SELECT count(*) FROM sign_in_challenges WHERE workspace_id = $1)",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
    assert_eq!(
        event_count(&pool, &workspace, "pat", "password_changed").await,
        2
    );
    assert_eq!(
        event_count(&pool, &workspace, "pat", "password_removed").await,
        2
    );

    // Wrong passwords for one email run into the limit, whatever is tried next: the one above
    // was the first since the last right one. They are counted apart from the administrator's
    // link, which still signs the member in.
    let mut refused = 1;
    loop {
        let (status, _, _) = first_step(password).await;
        if status == StatusCode::TOO_MANY_REQUESTS {
            break;
        }
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        refused += 1;
        assert!(refused <= LIMIT, "no limit after {refused} wrong passwords");
    }
    assert_eq!(refused, LIMIT, "the limit came early");
    // Another address keeps its own attempts, up to the wider limit over all addresses.
    let elsewhere = app
        .clone()
        .layer(axum::Extension(axum::extract::ConnectInfo(
            std::net::SocketAddr::from(([203, 0, 113, 7], 40_000)),
        )));
    let (status, _, _) = signed_out(
        &elsewhere,
        "/api/sign-in/password",
        None,
        json!({"email": email, "password": password}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    sign_in(&pool, &app, &workspace, "pat", Role::Operator).await;

    // Passkeys. A browser makes none for a bare IP address, so a server at one offers none.
    let router = &app;
    let at_an_address = app_with_policy(
        &pool,
        AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap(),
    );
    assert_eq!(
        options(at_an_address).await,
        json!({"password": true, "passkey": false, "passwordReset": false, "providers": []})
    );
    assert_eq!(
        options(app.clone()).await,
        json!({"password": true, "passkey": true, "passwordReset": false, "providers": []})
    );
    let age_sessions = || {
        sqlx::query(
            "UPDATE sessions SET started_at = statement_timestamp() - interval '11 minutes'
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
    };
    let passkeys = move |session: String| async move {
        call(router, "GET", "/api/account/sign-in", &session, None)
            .await
            .1
    };
    let start_passkey = move |session: String| async move {
        call(router, "POST", "/api/account/passkeys", &session, None).await
    };
    let add_passkey = move |session: String, answer: Value| async move {
        call(
            router,
            "POST",
            "/api/account/passkeys/confirm",
            &session,
            Some(json!({"name": " Laptop ", "credential": answer})),
        )
        .await
    };
    let ask = move || async move {
        let (status, cookies, body) =
            signed_out(router, "/api/sign-in/passkey", None, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let step = cookies[0].split(';').next().unwrap().to_owned();
        assert!(
            cookies[0].contains("HttpOnly") && cookies[0].contains("SameSite=Strict"),
            "{cookies:?}"
        );
        (step, body["publicKey"].clone())
    };
    let answer = move |step: String, answer: Value| async move {
        signed_out(
            router,
            "/api/sign-in/passkey/finish",
            Some(&step),
            json!({"credential": answer}),
        )
        .await
    };

    // Pat has no password now and no passkey: a first passkey needs no more than their own
    // session, however old, as a first password does.
    let old = sign_in(&pool, &app, &workspace, "pat", Role::Operator).await;
    age_sessions().await.unwrap();
    let mut device = Device::new();
    let (status, started) = start_passkey(old.clone()).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    assert_eq!(started["access"]["memberId"], "pat");
    let asked = &started["publicKey"];
    // The device must keep a passkey it can find by itself, and check it is the member.
    assert_eq!(asked["rp"]["id"], "localhost");
    assert_eq!(asked["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(
        asked["authenticatorSelection"]["userVerification"],
        "required"
    );
    assert_eq!(asked["attestation"], "none");
    let made = device.create(asked);
    let (status, body) = add_passkey(old.clone(), made.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["passkey"]["name"], "Laptop");
    let passkey_id = body["passkey"]["id"].as_str().unwrap().to_owned();
    // The challenge is answered once.
    let (status, _) = add_passkey(old.clone(), made).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The server keeps the public key, never a secret, and nothing that names the member.
    let (kept, handle): (String, Vec<u8>) = sqlx::query_as(
        "SELECT passkey::text, user_handle FROM member_passkeys WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!kept.contains("pat") && !kept.contains(&email), "{kept}");
    assert_eq!(base64url(&handle), device.handle);

    // With a passkey, another is added only right after signing in.
    let state = passkeys(old.clone()).await;
    assert_eq!(state["passkeysOffered"], true);
    assert_eq!(state["passkeys"].as_array().unwrap().len(), 1);
    assert_eq!(state["canAddPasskey"], false);
    let (status, body) = start_passkey(old.clone()).await;
    assert_eq!(
        (status, body),
        (
            StatusCode::CONFLICT,
            json!({"error": "sign_in_again_required"})
        )
    );
    // So is a password beside the passkey.
    let (status, body) = call(
        &app,
        "POST",
        "/api/account/password",
        &old,
        Some(json!({"password": password})),
    )
    .await;
    assert_eq!(
        (status, body),
        (
            StatusCode::CONFLICT,
            json!({"error": "sign_in_again_required"})
        )
    );
    // And so is removing the passkey, or the password would then count as the member's first.
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/account/passkeys/remove",
            &old,
            Some(json!({"id": passkey_id})),
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "sign_in_again_required"})
        )
    );
    // The device's answer is held to the same rule as the request for it: started in time and
    // answered too late adds nothing. So is the code that confirms a password.
    let lapsing = sign_in(&pool, &app, &workspace, "pat", Role::Operator).await;
    let (status, started) = start_passkey(lapsing.clone()).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let (status, setup) = call(
        &app,
        "POST",
        "/api/account/password",
        &lapsing,
        Some(json!({"password": password})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{setup}");
    age_sessions().await.unwrap();
    assert_eq!(
        call(
            &app,
            "POST",
            "/api/account/password/confirm",
            &lapsing,
            Some(json!({"code": current_totp_code(setup["secret"].as_str().unwrap(), now())})),
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "sign_in_again_required"})
        )
    );
    let late = Device::new().create(&started["publicKey"]);
    let (status, body) = add_passkey(lapsing, late).await;
    assert_eq!(
        (status, body),
        (
            StatusCode::CONFLICT,
            json!({"error": "sign_in_again_required"})
        )
    );
    // A passkey is on one account only: the same key answers for nobody else. A refused
    // answer uses its challenge up too.
    let other = sign_in(&pool, &app, &workspace, "sam", Role::Reviewer).await;
    let (status, started) = start_passkey(other.clone()).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let handle_of_pat = device.handle.clone();
    let again = device.create(&started["publicKey"]);
    device.handle = handle_of_pat;
    let (status, body) = add_passkey(other.clone(), again.clone()).await;
    assert_eq!(
        (status, body),
        (
            StatusCode::CONFLICT,
            json!({"error": "passkey_already_added"})
        )
    );
    let (status, _) = add_passkey(other.clone(), again).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The rule holds for a member an operator created on the host, who has no profile, and a
    // member removes their own passkeys only: another's reads as none.
    let mut sams = Device::new();
    let (status, started) = start_passkey(other.clone()).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let (status, body) = add_passkey(other.clone(), sams.create(&started["publicKey"])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    age_sessions().await.unwrap();
    assert_eq!(passkeys(other.clone()).await["canAddPasskey"], false);
    let (status, _) = call(
        &app,
        "POST",
        "/api/account/passkeys/remove",
        &other,
        Some(json!({"id": passkey_id})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let recent = sign_in(&pool, &app, &workspace, "pat", Role::Operator).await;
    assert_eq!(passkeys(recent.clone()).await["canAddPasskey"], true);

    // Signing in. The page names nobody: the device finds the passkey, and the member must be
    // checked by it.
    let (step, asked) = ask().await;
    assert_eq!(asked["userVerification"], "required");
    assert!(
        asked["allowCredentials"]
            .as_array()
            .is_none_or(Vec::is_empty)
    );
    // Another device that claims the same passkey signs with a key the server never saw.
    let mut stranger = Device::claiming(device.credential);
    stranger.handle = device.handle.clone();
    let (status, _, body) = answer(step.clone(), stranger.get(&asked, true)).await;
    assert_eq!((status, &body), (StatusCode::UNAUTHORIZED, &refusal));
    // A challenge is answered once, also when the answer was wrong.
    let (status, _, _) = answer(step, device.get(&asked, true)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A device that did not check who is holding it signs nobody in.
    let (step, asked) = ask().await;
    let (status, _, _) = answer(step, device.get(&asked, false)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // No step cookie, no sign-in.
    let (_, asked) = ask().await;
    let (status, _, _) = signed_out(
        &app,
        "/api/sign-in/passkey/finish",
        None,
        json!({"credential": device.get(&asked, true)}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The answer goes with the browser that asked: another browser's step does not take it.
    let (step, asked) = ask().await;
    let (another, _) = ask().await;
    let (status, _, _) = answer(another, device.get(&asked, true)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A passkey signs in the member it was made for and nobody else it names.
    let made_for = std::mem::replace(&mut device.handle, sams.handle.clone());
    let (status, _, _) = answer(step, device.get(&asked, true)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    device.handle = made_for;
    let (step, asked) = ask().await;
    let signed = device.get(&asked, true);
    let (status, cookies, body) = answer(step.clone(), signed.clone()).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let by_passkey = cookies[0].split(';').next().unwrap().to_owned();
    let (status, _) = call(&app, "GET", "/api/session/activity", &by_passkey, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = answer(step, signed).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (sessions, used): (i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM sessions
                 WHERE workspace_id = $1 AND member_id = 'pat' AND local_method = 'passkey'),
                (SELECT last_used_at IS NOT NULL FROM member_passkeys
                 WHERE workspace_id = $1 AND member_id = 'pat')",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((sessions, used), (1, true));

    // A member who takes their account back by replacing a forgotten password takes the
    // passkeys with it: whoever added one would sign in again with it.
    let (status, setup) = call(
        &app,
        "POST",
        "/api/account/password",
        &recent,
        Some(json!({"password": password})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{setup}");
    let (status, body) = call(
        &app,
        "POST",
        "/api/account/password/confirm",
        &recent,
        Some(json!({"code": current_totp_code(setup["secret"].as_str().unwrap(), now())})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(
        &app,
        "POST",
        "/api/account/password",
        &recent,
        Some(json!({"password": replaced})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(passkeys(recent.clone()).await["passkeys"], json!([]));
    let (status, _) = call(&app, "GET", "/api/session/activity", &by_passkey, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (step, asked) = ask().await;
    let (status, _, _) = answer(step, device.get(&asked, true)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Removing a passkey ends the member's other sessions, and it signs nobody in again.
    let mut second = Device::new();
    let (status, started) = start_passkey(recent.clone()).await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let (status, body) = add_passkey(recent.clone(), second.create(&started["publicKey"])).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let second_id = body["passkey"]["id"].as_str().unwrap().to_owned();
    assert_ne!(second_id, passkey_id);
    let (step, asked) = ask().await;
    let (status, cookies, _) = answer(step, second.get(&asked, true)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let by_second = cookies[0].split(';').next().unwrap().to_owned();
    let remover = recent.as_str();
    let remove = move |id: String| async move {
        call(
            router,
            "POST",
            "/api/account/passkeys/remove",
            remover,
            Some(json!({"id": id})),
        )
        .await
        .0
    };
    assert_eq!(remove(passkey_id).await, StatusCode::NOT_FOUND);
    assert_eq!(remove(second_id).await, StatusCode::NO_CONTENT);
    let (status, _) = call(&app, "GET", "/api/session/activity", &by_second, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(&app, "GET", "/api/session/activity", &recent, None).await;
    assert_eq!(status, StatusCode::OK);
    let (step, asked) = ask().await;
    let (status, _, _) = answer(step, second.get(&asked, true)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        (
            event_count(&pool, &workspace, "pat", "passkey_added").await,
            event_count(&pool, &workspace, "pat", "passkey_removed").await
        ),
        (2, 2)
    );

    // Anybody may ask for a challenge, so one address keeps only so many open. A new one takes
    // the place of the address's oldest: nobody is kept from starting, also not by what an
    // earlier run of this test left open.
    let (first, asked) = ask().await;
    for _ in 0..19 {
        ask().await;
    }
    let (latest, asked_latest) = ask().await;
    let (status, _, _) = answer(first, sams.get(&asked, true)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, body) = answer(latest, sams.get(&asked_latest, true)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let most: i64 = sqlx::query_scalar(
        "SELECT max(open) FROM (SELECT count(*) AS open FROM passkey_sign_ins
                                WHERE source IS NOT NULL GROUP BY source) AS sources",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(most, 19);
}
