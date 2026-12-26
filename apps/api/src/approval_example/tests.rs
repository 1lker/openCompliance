use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection, PgPool, postgres::PgConnectOptions};
use tokio::sync::OnceCell;
use tower::ServiceExt;

use super::{WORKSPACE, content, roster};
use crate::{
    AppState,
    access::{self, AccessPolicy, OidcSessionPolicy, Role},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const ROSTER_PATH: &str = "/api/example/roster";
const SWITCH_PATH: &str = "/api/example/session";

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> axum::response::Response {
    let mut request = Request::builder().method(method).uri(path);
    if body.is_some() {
        request = request
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

async fn json_body(response: axum::response::Response) -> Value {
    let bytes = to_bytes(response.into_body(), content::RESPONSE_LIMIT)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn session_cookie(response: &axum::response::Response) -> String {
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn switch_to(app: &Router, cookie: Option<&str>, member: &str) -> axum::response::Response {
    send(
        app,
        "POST",
        SWITCH_PATH,
        cookie,
        Some(json!({ "memberId": member })),
    )
    .await
}

async fn signed_in(
    app: &Router,
    pool: &PgPool,
    workspace: &str,
    member: &str,
    role: Role,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = send(
        app,
        "POST",
        "/api/session",
        None,
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    session_cookie(&response)
}

/// One-time seed for the approval example workspace (roster, example snapshots, role content,
/// program, and private evidence document). Runs once per process, and once per cargo-nextest run
/// although that starts a process per test, under the exclusive `WORKSPACE` advisory lock. Drops
/// the temporary evidence directory once seeding finishes.
static EXAMPLE_SEEDED: OnceCell<()> = OnceCell::const_new();

/// Set by cargo-nextest to an ID every test process of one run shares.
const NEXTEST_RUN: &str = "NEXTEST_RUN_ID";

/// The run that last seeded the example, kept as the database's comment.
async fn seeded_by(connection: &mut PgConnection) -> Option<String> {
    sqlx::query_scalar(
        "SELECT shobj_description(oid, 'pg_database') FROM pg_database
         WHERE datname = current_database()",
    )
    .fetch_one(connection)
    .await
    .unwrap()
}

async fn ensure_example_seeded(url: &str, pool: &PgPool) {
    EXAMPLE_SEEDED
        .get_or_init(|| async {
            let mut turn = crate::test_support::acquire_serialized_test_turn(url, WORKSPACE).await;
            let run = std::env::var(NEXTEST_RUN).ok();
            if run.is_some() && seeded_by(&mut turn).await == run {
                return;
            }
            super::seed(pool, None).await.unwrap();
            let documents = tempfile::tempdir().unwrap();
            let mut seeded_state = state(pool, true);
            seeded_state.evidence_store = Some(
                crate::evidence_store::EvidenceStore::create(documents.path().join("evidence"))
                    .unwrap(),
            );
            content::seed(&seeded_state).await.unwrap();
            assert!(!content::incomplete(&seeded_state).await.unwrap());
            if let Some(run) = run {
                sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                    "DO $$ BEGIN EXECUTE format('COMMENT ON DATABASE %I IS %L',
                         current_database(), '{run}'); END $$"
                )))
                .execute(&mut turn)
                .await
                .unwrap();
            }
        })
        .await;
}

async fn acquire_shared_example_turn(url: &str) -> PgConnection {
    let options = url
        .parse::<PgConnectOptions>()
        .unwrap()
        .options([("lock_timeout", "0")]);
    let mut connection = PgConnection::connect_with(&options).await.unwrap();
    sqlx::query("SELECT pg_advisory_lock_shared(hashtext($1))")
        .bind(WORKSPACE)
        .execute(&mut connection)
        .await
        .unwrap();
    connection
}

/// Exclusive turn on the fixed example workspace for tests that mutate the roster/events,
/// snapshot exact event counts, or test restart seeding directly.
async fn example_pool() -> (PgPool, PgConnection) {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    ensure_example_seeded(&url, &pool).await;
    let turn = crate::test_support::acquire_serialized_test_turn(&url, WORKSPACE).await;
    (pool, turn)
}

/// Shared reader turn on the already-seeded example workspace so read-only content tests and
/// isolated random-member tests run concurrently while staying mutually excluded from exclusive
/// workspace mutators (`pg_advisory_lock` vs `pg_advisory_lock_shared`).
async fn shared_example_pool() -> (PgPool, PgConnection) {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    ensure_example_seeded(&url, &pool).await;
    let turn = acquire_shared_example_turn(&url).await;
    (pool, turn)
}

fn state(pool: &PgPool, example: bool) -> AppState {
    let mut access = AccessPolicy::new(ORIGIN, false, false).unwrap();
    access.approval_example = example;
    AppState {
        pool: pool.clone(),
        evidence_store: None,
        access,
        oidc: None,
        github: None,
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn roster_is_empty_and_switch_is_absent_outside_example_mode_or_with_oidc() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let default_app = crate::app(state(&pool, false), Path::new("unused"));
    let mut with_oidc = state(&pool, true);
    with_oidc.access.oidc = Some(OidcSessionPolicy {
        issuer: "https://issuer.example.invalid".into(),
        acr: "fixture".into(),
        generation: 1,
    });
    let oidc_app = crate::app(with_oidc, Path::new("unused"));
    let mut public_demo = state(&pool, true);
    public_demo.access.public_demo = true;
    let public_demo_app = crate::app(public_demo, Path::new("unused"));
    for app in [&default_app, &oidc_app, &public_demo_app] {
        assert_eq!(
            send(app, "GET", ROSTER_PATH, None, None).await.status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            switch_to(app, None, roster::OPERATOR).await.status(),
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn switch_enters_only_roster_members_and_ends_the_previous_session() {
    let (pool, _turn) = example_pool().await;
    let app = crate::app(state(&pool, true), Path::new("unused"));

    let roster_response = send(&app, "GET", ROSTER_PATH, None, None).await;
    assert_eq!(roster_response.status(), StatusCode::OK);
    let listed = json_body(roster_response).await;
    assert_eq!(listed["workspaceId"], WORKSPACE);
    assert_eq!(listed["members"].as_array().unwrap().len(), 4);
    for member in listed["members"].as_array().unwrap() {
        let name = member["displayName"].as_str().unwrap();
        assert!(!name.is_empty());
        assert_ne!(name, member["memberId"].as_str().unwrap());
    }

    let real_operator = signed_in(&app, &pool, WORKSPACE, "real-operator", Role::Operator).await;
    let outsider = access::random_token().unwrap();
    signed_in(&app, &pool, &outsider, "outsider", Role::Operator).await;
    for refused in ["real-operator", "outsider", "", "example-unknown"] {
        let response = switch_to(&app, Some(&real_operator), refused).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{refused}");
        assert!(response.headers().get(header::SET_COOKIE).is_none());
    }
    assert_eq!(
        send(&app, "GET", "/api/session", Some(&real_operator), None)
            .await
            .status(),
        StatusCode::OK,
        "a refused switch keeps the current session"
    );

    let foreign_origin = Request::post(SWITCH_PATH)
        .header(header::ORIGIN, "http://127.0.0.1:9")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "memberId": roster::REVIEWER }).to_string(),
        ))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(foreign_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let mut previous = real_operator.clone();
    let mut previous_member = "real-operator";
    for member in roster::ROSTER {
        let response = switch_to(&app, Some(&previous), member.member_id).await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let cookie = session_cookie(&response);
        assert_eq!(
            send(&app, "GET", "/api/session", Some(&previous), None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let session = json_body(send(&app, "GET", "/api/session", Some(&cookie), None).await).await;
        assert_eq!(session["memberId"], member.member_id);
        assert_eq!(session["workspaceId"], WORKSPACE);
        let recorded: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM access_events
             WHERE workspace_id = $1 AND kind = 'example_role_switched'
               AND member_id = $2 AND previous_member_id = $3)",
        )
        .bind(WORKSPACE)
        .bind(member.member_id)
        .bind(previous_member)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(recorded, "{previous_member} -> {}", member.member_id);
        previous = cookie;
        previous_member = member.member_id;
    }

    let operator = switch_to(&app, Some(&previous), roster::OPERATOR).await;
    let operator = session_cookie(&operator);
    let default_activity = json_body(
        send(
            &app,
            "GET",
            "/api/workspace/activity",
            Some(&operator),
            None,
        )
        .await,
    )
    .await;
    assert!(
        !default_activity["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["kind"] == "example_role_switched"),
        "default Changes activity must exclude example_role_switched: {default_activity}"
    );

    for path in [
        "/api/workspace/activity?recordType=member",
        "/api/workspace/activity?reads=include",
    ] {
        let activity = json_body(send(&app, "GET", path, Some(&operator), None).await).await;
        assert!(
            activity["events"].as_array().unwrap().iter().any(|event| {
                event["kind"] == "example_role_switched"
                    && event["memberId"] == roster::OPERATOR
                    && event["previousMemberId"] == roster::PARTICIPANT
            }),
            "{path} must include example_role_switched: {activity}"
        );
    }

    let anonymous = switch_to(&app, None, roster::TESTER).await;
    assert_eq!(anonymous.status(), StatusCode::NO_CONTENT);

    let stored_role = |role: &'static str| {
        sqlx::query(
            "UPDATE workspace_members SET role = $3::workspace_role
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(WORKSPACE)
        .bind(roster::TESTER)
        .bind(role)
    };
    stored_role("operator").execute(&pool).await.unwrap();
    let mismatched = switch_to(&app, Some(&operator), roster::TESTER).await;
    stored_role("tester").execute(&pool).await.unwrap();
    assert_eq!(mismatched.status(), StatusCode::NOT_FOUND);
    assert!(mismatched.headers().get(header::SET_COOKIE).is_none());
    assert_eq!(
        send(&app, "GET", "/api/session", Some(&operator), None)
            .await
            .status(),
        StatusCode::OK,
        "a refused switch keeps the current session"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_example_role_starts_with_assigned_content_and_no_other_workspace_reads_it() {
    let (pool, _turn) = shared_example_pool().await;
    let state = state(&pool, true);
    content::seed(&state).await.unwrap();
    content::seed(&state).await.unwrap();
    let app = crate::app(state, Path::new("unused"));
    let enter = |member: &'static str| {
        let app = app.clone();
        async move { session_cookie(&switch_to(&app, None, member).await) }
    };

    let reviewer = enter(roster::REVIEWER).await;
    let engagements =
        json_body(send(&app, "GET", "/api/audit-engagements", Some(&reviewer), None).await).await;
    let engagement = engagements["engagements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|engagement| engagement["state"] == "in_review")
        .unwrap();
    let detail = json_body(
        send(
            &app,
            "GET",
            &format!(
                "/api/audit-engagements/{}",
                engagement["id"].as_str().unwrap()
            ),
            Some(&reviewer),
            None,
        )
        .await,
    )
    .await;
    assert!(!detail["selections"].as_array().unwrap().is_empty());
    let open_follow_ups: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_engagement_feedback f
         WHERE f.workspace_id = $1 AND f.kind = 'follow_up' AND NOT EXISTS (
             SELECT 1 FROM audit_engagement_feedback r
             WHERE r.workspace_id = f.workspace_id AND r.follow_up_id = f.id AND r.kind = 'resolution')",
    )
    .bind(WORKSPACE)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(open_follow_ups, 1);

    let tester = enter(roster::TESTER).await;
    let findings =
        json_body(send(&app, "GET", "/api/external-findings", Some(&tester), None).await).await;
    assert!(
        findings["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["testerMemberId"] == roster::TESTER)
    );

    let participant = enter(roster::PARTICIPANT).await;
    let assigned = json_body(
        send(
            &app,
            "GET",
            "/api/policy-acknowledgements",
            Some(&participant),
            None,
        )
        .await,
    )
    .await;
    assert_eq!(assigned["assignments"].as_array().unwrap().len(), 1);

    let feedback = json_body(
        send(
            &app,
            "GET",
            &format!(
                "/api/audit-engagements/{}/feedback",
                engagement["id"].as_str().unwrap()
            ),
            Some(&reviewer),
            None,
        )
        .await,
    )
    .await;
    let entries = feedback["entries"].as_array().unwrap();
    assert!(
        entries
            .iter()
            .filter(|entry| entry["kind"] == "disposition")
            .count()
            >= 2
    );
    assert!(entries.iter().any(|entry| entry["kind"] == "response"));

    let reports: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM external_finding_reports WHERE workspace_id = $1 AND recorded_by_member_id = $2",
    )
    .bind(WORKSPACE)
    .bind(roster::TESTER)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reports, 1);

    let operator = enter(roster::OPERATOR).await;
    let work = json_body(send(&app, "GET", "/api/my-work", Some(&operator), None).await).await;
    assert!(work["groups"]["overdue"]["total"].as_i64().unwrap() > 0);
    let attention = json_body(
        send(
            &app,
            "GET",
            "/api/workspace/readiness/needs-attention",
            Some(&operator),
            None,
        )
        .await,
    )
    .await;
    assert!(
        attention["groups"]["overdueReviews"]["total"]
            .as_i64()
            .unwrap()
            > 0
    );

    another_workspace::reads_none_of_the_example(&app, &pool, &operator).await;
}

/// Reads every record route of the filled example workspace as an administrator of another one.
/// A record of the example must answer exactly like one that never existed, and no route may name
/// the example. It shows what a query without its workspace condition, or with the wrong
/// workspace bound, gives away.
mod another_workspace {
    use std::collections::HashMap;

    use open_compliance_core::route_guard::Requirement;

    use super::{
        PgPool, Role, Router, StatusCode, Value, WORKSPACE, access, send, signed_in, state,
    };

    /// How many IDs of a list are tried for one that opens the record.
    const CANDIDATES: usize = 8;
    /// The record routes the example has a record for, or more. Raise it when the example grows; a
    /// fall means that the walk lost its way, not that the routes are safe.
    const RECORD_ROUTES_READ: usize = 65;
    /// Routes whose records ship with the server: another workspace opens them too, with its own state.
    const SHIPPED: [&str; 3] = [
        "/audit-request-lists/{id}",
        "/test-catalog/{ruleId}",
        "/test-catalog/{ruleId}/ticket",
    ];
    /// A number no record has.
    const MISSING_NUMBER: &str = "9223372036854775806";

    struct Answer {
        status: StatusCode,
        raw: String,
    }

    async fn read(app: &Router, cookie: &str, path: &str) -> Answer {
        let response = send(app, "GET", path, Some(cookie), None).await;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        Answer {
            status,
            raw: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    /// An ID of the same shape that no record has.
    fn missing(id: &str) -> String {
        if id.bytes().all(|byte| byte.is_ascii_digit()) {
            return MISSING_NUMBER.to_owned();
        }
        // The last eight characters: a digest keeps its prefix, and a UUID its groups.
        let kept = id.len().saturating_sub(8);
        format!("{}{}", id.get(..kept).unwrap_or_default(), "deadbeef")
    }

    /// The values under `id` or the parameter's own name, in the order the answer has them.
    fn ids(value: &Value, key: &str, found: &mut Vec<String>) {
        match value {
            Value::Object(fields) => {
                for (name, field) in fields {
                    match field {
                        Value::String(text) if name == "id" || name == key => {
                            found.push(text.clone())
                        }
                        Value::Number(number) if name == key => found.push(number.to_string()),
                        _ => ids(field, key, found),
                    }
                }
            }
            Value::Array(items) => items.iter().for_each(|item| ids(item, key, found)),
            _ => {}
        }
    }

    fn camel_case(name: &str) -> String {
        let mut words = name.split('_');
        let mut joined = words.next().unwrap_or_default().to_owned();
        for word in words {
            joined.push_str(&word[..1].to_uppercase());
            joined.push_str(&word[1..]);
        }
        joined
    }

    /// The example's records, found by reading its lists as its administrator.
    struct Records<'a> {
        app: &'a Router,
        cookie: &'a str,
        /// The paths that are themselves a route a member reads.
        readable: Vec<&'a str>,
        /// A record's ID by the path up to and including its parameter; none when no list has one.
        found: HashMap<String, Option<String>>,
    }

    impl Records<'_> {
        /// The path with IDs of the example, and the same path with the last ID a missing one.
        async fn paths(&mut self, template: &str) -> Option<(String, String)> {
            let mut own = String::from("/api");
            let mut other = String::new();
            let mut walked = String::new();
            for segment in template.split('/').skip(1) {
                let Some(name) = segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
                    walked = format!("{walked}/{segment}");
                    own = format!("{own}/{segment}");
                    other = format!("{other}/{segment}");
                    continue;
                };
                let key = format!("{walked}/{segment}");
                let id = match self.found.get(&key) {
                    Some(id) => id.clone(),
                    None => {
                        let id = self.open(&own, &key, &camel_case(name)).await;
                        self.found.insert(key.clone(), id.clone());
                        id
                    }
                }?;
                other = format!("{own}/{}", missing(&id));
                own = format!("{own}/{id}");
                walked = key;
            }
            Some((own, other))
        }

        async fn open(&self, list: &str, template: &str, key: &str) -> Option<String> {
            let answer = read(self.app, self.cookie, list).await;
            let mut candidates = Vec::new();
            ids(
                &serde_json::from_str(&answer.raw).unwrap_or(Value::Null),
                key,
                &mut candidates,
            );
            candidates.retain(|id| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
            });
            candidates.truncate(CANDIDATES);
            if !self.readable.contains(&template) {
                return candidates.into_iter().next();
            }
            for id in candidates {
                if read(self.app, self.cookie, &format!("{list}/{id}"))
                    .await
                    .status
                    .is_success()
                {
                    return Some(id);
                }
            }
            None
        }
    }

    pub(super) async fn reads_none_of_the_example(app: &Router, pool: &PgPool, operator: &str) {
        let workspace = access::random_token().unwrap();
        let stranger = signed_in(app, pool, &workspace, "stranger", Role::Operator).await;
        let state = state(pool, true);
        let routes = crate::api_routes(&state.access).declared().to_vec();
        let readable: Vec<&str> = routes
            .iter()
            .filter(|route| {
                route.method == "GET"
                    && route.requirement.admits().is_some()
                    && !matches!(route.requirement, Requirement::Token(_))
            })
            .map(|route| route.path.as_str())
            .collect();
        let mut records = Records {
            app,
            cookie: operator,
            readable: readable.clone(),
            found: HashMap::new(),
        };
        let mut failures = Vec::new();
        let mut read_records = 0;
        for path in readable {
            if !path.contains('{') {
                let answer = read(app, &stranger, &format!("/api{path}")).await;
                if answer.raw.contains(WORKSPACE) {
                    failures.push(format!(
                        "GET {path}: named the example to another workspace"
                    ));
                }
                continue;
            }
            let Some((own, missing)) = records.paths(path).await else {
                continue;
            };
            if !read(app, operator, &own).await.status.is_success() {
                continue;
            }
            read_records += 1;
            let foreign = read(app, &stranger, &own).await;
            let missing = read(app, &stranger, &missing).await;
            let same = SHIPPED.contains(&path)
                || (foreign.status, &foreign.raw) == (missing.status, &missing.raw);
            if foreign.raw.contains(WORKSPACE) || !same {
                failures.push(format!(
                    "GET {path}: a record of the example answered {} and a missing one {}",
                    foreign.status, missing.status
                ));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
        assert!(
            read_records >= RECORD_ROUTES_READ,
            "only {read_records} record routes were read"
        );
    }
}

async fn operator(app: &Router) -> String {
    session_cookie(&switch_to(app, None, roster::OPERATOR).await)
}

fn member_write(actor: &str, extra: Value) -> Value {
    let mut body = json!({
        "workspaceId": WORKSPACE,
        "memberId": actor,
        "requestId": access::random_token().unwrap(),
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    body
}

async fn member_call(app: &Router, cookie: &str, path: &str, body: Value) -> (StatusCode, Value) {
    let response = send(app, "POST", path, Some(cookie), Some(body)).await;
    let status = response.status();
    (status, json_body(response).await)
}

async fn workspace_count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} WHERE workspace_id = $1"
    )))
    .bind(WORKSPACE)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn stored_role(pool: &PgPool, member: &str) -> Option<Role> {
    sqlx::query_scalar(
        "SELECT role FROM workspace_members WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(WORKSPACE)
    .bind(member)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn add_member(app: &Router, cookie: &str, role: &str) -> String {
    let member = format!("analyst-{}", &access::random_token().unwrap()[..12]);
    let (status, added) = member_call(
        app,
        cookie,
        "/api/members",
        member_write(
            roster::OPERATOR,
            json!({ "newMemberId": member, "displayName": "Amara Nwosu", "role": role }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(added["member"]["exampleRoster"], false);
    member
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn member_management_refuses_example_roster_members() {
    let (pool, _turn) = example_pool().await;
    let app = crate::app(state(&pool, true), Path::new("unused"));
    let cookie = operator(&app).await;

    let listed = json_body(send(&app, "GET", "/api/members", Some(&cookie), None).await).await;
    for member in roster::ROSTER {
        let row = listed["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["memberId"] == member.member_id)
            .unwrap();
        assert_eq!(row["exampleRoster"], true, "{}", member.member_id);
        assert_eq!(row["displayName"], member.display_name);
    }

    let events = workspace_count(&pool, "access_events").await;
    let codes = workspace_count(&pool, "access_codes").await;
    let requests = workspace_count(&pool, "workspace_member_requests").await;
    for member in roster::ROSTER {
        let other_role = if member.role == Role::Reviewer {
            "tester"
        } else {
            "reviewer"
        };
        let writes = [
            ("role", json!({ "role": other_role })),
            ("deactivate", json!({})),
            ("access-code", json!({})),
        ];
        for (action, extra) in writes {
            let (status, body) = member_call(
                &app,
                &cookie,
                &format!("/api/members/{}/{action}", member.member_id),
                member_write(roster::OPERATOR, extra),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "{action} {}",
                member.member_id
            );
            assert_eq!(body["error"], "example_roster_member");
        }
        assert!(stored_role(&pool, member.member_id).await == Some(member.role));
    }
    assert_eq!(workspace_count(&pool, "access_events").await, events);
    assert_eq!(workspace_count(&pool, "access_codes").await, codes);
    assert_eq!(
        workspace_count(&pool, "workspace_member_requests").await,
        requests
    );
    assert_eq!(
        send(&app, "GET", "/api/session", Some(&cookie), None)
            .await
            .status(),
        StatusCode::OK,
        "the operator keeps its session"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn restart_seeding_restores_the_roster_and_keeps_removed_members_removed() {
    let (pool, _turn) = example_pool().await;
    let app = crate::app(state(&pool, true), Path::new("unused"));
    let cookie = operator(&app).await;
    let removed = add_member(&app, &cookie, "participant").await;
    let (status, _) = member_call(
        &app,
        &cookie,
        &format!("/api/members/{removed}/deactivate"),
        member_write(roster::OPERATOR, json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    sqlx::query(
        "UPDATE workspace_members SET role = 'reviewer' WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(WORKSPACE)
    .bind(roster::OPERATOR)
    .execute(&pool)
    .await
    .unwrap();
    super::seed(&pool, None).await.unwrap();
    assert!(stored_role(&pool, roster::OPERATOR).await == Some(Role::Operator));

    let mut connection = pool.acquire().await.unwrap();
    crate::members::store::end_access(&mut connection, WORKSPACE, roster::OPERATOR, None)
        .await
        .unwrap();
    drop(connection);
    super::seed(&pool, None).await.unwrap();
    super::seed(&pool, None).await.unwrap();

    let roster_ids: Vec<&str> = roster::ROSTER
        .iter()
        .map(|member| member.member_id)
        .collect();
    let roster_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workspace_members m
         JOIN workspace_member_profiles p USING (workspace_id, member_id)
         WHERE m.workspace_id = $1 AND m.member_id = ANY($2) AND p.deactivated_at IS NULL",
    )
    .bind(WORKSPACE)
    .bind(&roster_ids)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(roster_rows, 4);
    for member in roster::ROSTER {
        assert!(stored_role(&pool, member.member_id).await == Some(member.role));
        let name: Option<String> = sqlx::query_scalar(
            "SELECT display_name FROM workspace_member_profiles WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(WORKSPACE)
        .bind(member.member_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(name.as_deref(), Some(member.display_name));
    }

    assert!(stored_role(&pool, &removed).await.is_none());
    let (profiles, deactivated, added): (i64, i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT count(*) FROM workspace_member_profiles WHERE workspace_id = $1 AND member_id = $2),
             (SELECT count(*) FROM workspace_member_profiles
              WHERE workspace_id = $1 AND member_id = $2 AND deactivated_at IS NOT NULL),
             (SELECT count(*) FROM access_events
              WHERE workspace_id = $1 AND member_id = $2 AND kind = 'member_added')",
    )
    .bind(WORKSPACE)
    .bind(&removed)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((profiles, deactivated, added), (1, 1, 1));

    // A public example that runs for long renews its own old results, also when its imported scan,
    // which records findings under the same rules, is recent.
    let scan_findings = sqlx::query(
        "UPDATE checks SET checked_at = now() - interval '34 hours'
         WHERE workspace_id = $1 AND id LIKE 'prowler-%' AND id IN (
             SELECT check_id FROM connector_check_records
             WHERE workspace_id = $1 AND rule_id = 'aws-root-mfa')",
    )
    .bind(WORKSPACE)
    .execute(&pool)
    .await
    .unwrap()
    .rows_affected();
    assert!(scan_findings > 0, "the scan records under a shipped rule");
    sqlx::query(
        "UPDATE checks SET checked_at = checked_at - interval '9 days'
         WHERE workspace_id = $1 AND id NOT LIKE 'prowler-%' AND id IN (
             SELECT check_id FROM connector_check_records WHERE workspace_id = $1)",
    )
    .bind(WORKSPACE)
    .execute(&pool)
    .await
    .unwrap();
    let recent_results = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM connector_check_records record
             JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
             WHERE record.workspace_id = $1 AND checks.id NOT LIKE 'prowler-%'
               AND checks.checked_at > now() - interval '1 day'",
        )
        .bind(WORKSPACE)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    assert_eq!(recent_results().await, 0);
    content::renew(&state(&pool, true)).await.unwrap();
    let renewed = recent_results().await;
    assert!(renewed > 0);
    content::renew(&state(&pool, true)).await.unwrap();
    assert_eq!(recent_results().await, renewed, "recent results stay");
}

async fn get(app: &Router, cookie: &str, path: &str) -> Value {
    let response = send(app, "GET", path, Some(cookie), None).await;
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    json_body(response).await
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_public_example_shows_everything_and_refuses_every_change() {
    let (pool, _turn) = shared_example_pool().await;
    let mut public = state(&pool, true);
    public.access.read_only = true;
    let app = crate::app(public, Path::new("unused"));

    let roster_response = json_body(send(&app, "GET", ROSTER_PATH, None, None).await).await;
    assert_eq!(roster_response["readOnly"], true);
    let private_roster = json_body(
        send(
            &crate::app(state(&pool, true), Path::new("unused")),
            "GET",
            ROSTER_PATH,
            None,
            None,
        )
        .await,
    )
    .await;
    assert_eq!(private_roster["readOnly"], false);

    // Every role can still be entered, and reads the pages the private example shows.
    let cookie = operator(&app).await;
    get(&app, &cookie, "/api/framework-packs").await;
    // Using the example keeps the visitor's own session open, the one change besides those below.
    let kept = send(
        &app,
        "POST",
        "/api/session/activity",
        Some(&cookie),
        Some(json!({})),
    )
    .await;
    assert_eq!(kept.status(), StatusCode::OK);

    let members_before = workspace_count(&pool, "workspace_members").await;
    let (status, refused) = member_call(
        &app,
        &cookie,
        "/api/members",
        member_write(
            roster::OPERATOR,
            json!({ "newMemberId": "visitor", "displayName": "Visitor", "role": "operator" }),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refused["error"], "example_read_only");
    assert_eq!(
        workspace_count(&pool, "workspace_members").await,
        members_before
    );

    // A refused change is refused before sign-in too, and access codes cannot be used.
    let anonymous = send(
        &app,
        "POST",
        "/api/session",
        None,
        Some(json!({ "code": "x" })),
    )
    .await;
    assert_eq!(anonymous.status(), StatusCode::FORBIDDEN);
    assert_eq!(json_body(anonymous).await["error"], "example_read_only");

    // The role switch and sign-out still work.
    let switched = switch_to(&app, Some(&cookie), roster::REVIEWER).await;
    assert_eq!(switched.status(), StatusCode::NO_CONTENT);
    let reviewer = session_cookie(&switched);
    assert_eq!(
        send(
            &app,
            "DELETE",
            "/api/session",
            Some(&reviewer),
            Some(json!({}))
        )
        .await
        .status(),
        StatusCode::NO_CONTENT
    );
}
