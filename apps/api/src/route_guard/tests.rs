use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use utoipa::OpenApi;

use super::{Declared, Requirement, WRONG_ROLE, with_parameters};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const ROLES: [Role; 4] = [
    Role::Operator,
    Role::Reviewer,
    Role::Tester,
    Role::Participant,
];

fn state(pool: PgPool) -> AppState {
    let mut access = AccessPolicy::new(ORIGIN, false, false).unwrap();
    // The approval example's routes exist only in its mode; declare and walk them too.
    access.approval_example = true;
    AppState {
        pool,
        evidence_store: None,
        access,
        oidc: None,
        github: None,
    }
}

fn declared(state: &AppState) -> Vec<Declared> {
    crate::api_routes(&state.access).declared().to_vec()
}

fn lazy_pool() -> PgPool {
    PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:9/unused")
        .unwrap()
}

/// The path with each parameter's name dropped: the router and the contract may name the same
/// parameter differently (`{draft_id}` and `{draftId}`).
fn unnamed_parameters(path: &str) -> String {
    with_parameters(path, "{}")
}

#[tokio::test]
async fn every_registered_route_is_in_the_contract_and_every_contract_route_is_registered() {
    let registered: BTreeSet<(String, String)> = declared(&state(lazy_pool()))
        .into_iter()
        .map(|route| {
            (
                route.method.to_string(),
                unnamed_parameters(&format!("/api{}", route.path)),
            )
        })
        .collect();
    let mut documented = BTreeSet::new();
    for (path, item) in crate::Api::openapi().paths.paths {
        for (method, operation) in [
            ("GET", &item.get),
            ("POST", &item.post),
            ("PUT", &item.put),
            ("DELETE", &item.delete),
            ("PATCH", &item.patch),
        ] {
            if operation.is_some() {
                documented.insert((method.to_owned(), unnamed_parameters(&path)));
            }
        }
    }
    let undocumented: Vec<_> = registered.difference(&documented).collect();
    let unregistered: Vec<_> = documented.difference(&registered).collect();
    assert!(
        undocumented.is_empty() && unregistered.is_empty(),
        "registered but not in the contract: {undocumented:?}; in the contract but not registered: {unregistered:?}"
    );
}

#[tokio::test]
async fn every_route_states_a_requirement_and_public_routes_say_why() {
    let routes = declared(&state(lazy_pool()));
    let mut seen = BTreeSet::new();
    for route in &routes {
        assert!(
            seen.insert((route.method.clone(), route.path.clone())),
            "{} {} is registered twice",
            route.method,
            route.path
        );
        match route.requirement {
            Requirement::Public(reason) => assert!(
                !reason.trim().is_empty(),
                "{} {} is public without a reason",
                route.method,
                route.path
            ),
            requirement => assert!(
                !requirement.roles().unwrap().is_empty(),
                "{} {} admits no role",
                route.method,
                route.path
            ),
        }
    }
}

/// A sample value for every path parameter; the guard answers before the handler reads them.
fn concrete(path: &str) -> String {
    with_parameters(path, "1")
}

async fn sign_in(pool: &PgPool, app: &Router, workspace: &str, role: Role) -> String {
    let member = format!("{role:?}").to_lowercase();
    let code = access::issue_code(pool, workspace, &member, role, None)
        .await
        .unwrap();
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

async fn call(app: &Router, route: &Declared, cookie: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(route.method.clone())
        .uri(format!("/api{}", concrete(&route.path)))
        .header(header::ORIGIN, ORIGIN);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    // A body no handler accepts, so an admitted call stops at validation and changes nothing.
    let body = if route.method == Method::GET {
        Body::empty()
    } else {
        request = request.header(header::CONTENT_TYPE, "application/json");
        Body::from("{")
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The guard's refusals of a role: the shared one, and the one a route that records refused
/// attempts answers with.
fn refused_for_role(status: StatusCode, body: &Value) -> bool {
    status == WRONG_ROLE
        && matches!(
            body["error"].as_str(),
            Some("role_not_allowed" | "document_access_denied")
        )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_route_answers_every_role_by_its_declared_requirement() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let state = state(pool.clone());
    let routes = declared(&state);
    let app = crate::app(state, Path::new("unused"));
    let workspace = access::random_token().unwrap();
    let mut sessions = Vec::new();
    for role in ROLES {
        sessions.push((role, sign_in(&pool, &app, &workspace, role).await));
    }

    let mut failures = Vec::new();
    for route in &routes {
        let Some(roles) = route.requirement.roles() else {
            continue;
        };
        let (status, _) = call(&app, route, None).await;
        if status != StatusCode::UNAUTHORIZED {
            failures.push(format!(
                "{} {}: answered {status} without a session",
                route.method, route.path
            ));
        }
        for (role, cookie) in &sessions {
            let (status, body) = call(&app, route, Some(cookie)).await;
            if roles.contains(role) {
                if status == StatusCode::UNAUTHORIZED || refused_for_role(status, &body) {
                    failures.push(format!(
                        "{} {}: refused the admitted role {role:?} with {status}",
                        route.method, route.path
                    ));
                }
            } else if !refused_for_role(status, &body) {
                failures.push(format!(
                    "{} {}: answered {status} {body} to the role {role:?}, which it does not admit",
                    route.method, route.path
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn source_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "tests") {
                source_files(&path, files);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && !path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().ends_with("tests.rs"))
        {
            files.push(path);
        }
    }
}

/// Whether a line compares a member's role: `x.role == …`, `… != x.role`, `matches!(x.role, …)`
/// or `match x.role {`.
fn compares_a_role(line: &str) -> bool {
    let word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    // Whitespace goes, except one space between two words, so `match member.role` stays apart.
    let mut compact = String::with_capacity(line.len());
    let mut pending_space = false;
    for character in line.chars() {
        if character.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space
            && compact.bytes().last().is_some_and(word)
            && character.is_ascii()
            && word(character as u8)
        {
            compact.push(' ');
        }
        pending_space = false;
        compact.push(character);
    }
    let line = compact;
    let bytes = line.as_bytes();
    let mut from = 0;
    while let Some(found) = line[from..].find(".role") {
        let start = from + found;
        let end = start + ".role".len();
        from = end;
        if bytes
            .get(end)
            .is_some_and(|&next| word(next) || next == b'(')
        {
            continue;
        }
        let after = &line[end..];
        let mut expression = start;
        while expression > 0 && (word(bytes[expression - 1]) || bytes[expression - 1] == b'.') {
            expression -= 1;
        }
        let before = &line[..expression];
        if after.starts_with("==")
            || after.starts_with("!=")
            || before.ends_with("==")
            || before.ends_with("!=")
            || before.ends_with("matches!(")
            || (before.ends_with("match ") && after.starts_with('{'))
        {
            return true;
        }
    }
    false
}

#[test]
fn handlers_hold_no_role_comparison_no_session_lookup_and_no_undeclared_route() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    source_files(&root, &mut files);
    // The guard itself, and the example's role switch, whose roster pairs members with roles.
    let exempt = ["access.rs", "route_guard.rs", "approval_example/roster.rs"];
    let mut found = Vec::new();
    for file in files {
        let relative = file
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        if exempt.contains(&relative.as_str()) {
            continue;
        }
        let source = fs::read_to_string(&file).unwrap();
        let code = source
            .split("#[cfg(test)]\nmod tests {")
            .next()
            .unwrap_or_default();
        for (number, line) in code.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            let session_lookup = ["session_member(", "session_holder(", "access::member("]
                .iter()
                .any(|lookup| trimmed.contains(lookup));
            // A route built with axum's own routing would skip its declaration.
            let undeclared_route = trimmed.contains("routing::");
            if session_lookup || undeclared_route || compares_a_role(trimmed) {
                found.push(format!("{relative}:{}: {trimmed}", number + 1));
            }
        }
    }
    assert!(
        found.is_empty(),
        "register routes through route_guard and authorize through access::guard instead:\n{}",
        found.join("\n")
    );
}

#[test]
fn the_role_comparison_check_finds_comparisons_and_ignores_role_values() {
    assert!(compares_a_role("if member.role != Role::Operator {"));
    assert!(compares_a_role(".bind(member.role == Role::Operator)"));
    assert!(compares_a_role("if Role::Tester == member.role {"));
    assert!(compares_a_role(
        "if !matches!(member.role, Role::Operator | Role::Reviewer) {"
    ));
    assert!(compares_a_role("let reader = match member.role {"));
    assert!(!compares_a_role(
        "people::as_seen_by(member.role, &mut rows);"
    ));
    assert!(!compares_a_role(".bind(input.role)"));
    assert!(!compares_a_role("if member.is_operator() {"));
    assert!(!compares_a_role("let roles = member.roles;"));
}
