use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::access::{AccessPolicy, Role};

const ORIGIN: &str = "http://127.0.0.1:3000";
const ACTIVITY: &str = "/api/workspace/activity";

async fn sign_in(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, check)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code":code}).to_string()))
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

async fn get(app: &Router, path: &str, cookie: Option<&str>) -> (StatusCode, Value) {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 32 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn snapshot(pool: &PgPool, first: &str, second: &str) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM access_events e WHERE workspace_id IN ($1,$2)",
    )
    .bind(first)
    .bind(second)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reads_only_recorded_workspace_activity_through_an_operator_session() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator, None).await;
    let other = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator, None).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester, None).await;
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'check-one','Fixture','Do not disclose this evidence','fixture/evidence',
                 '2026-01-01','passed','Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let reviewer = sign_in(
        &pool,
        &app,
        &workspace,
        "reviewer",
        Role::Reviewer,
        Some("check-one"),
    )
    .await;
    assert_eq!(
        get(&app, "/api/checks/check-one", Some(&reviewer)).await.0,
        StatusCode::OK
    );
    let _ =
        crate::members::codes::issue_code(&pool, &workspace, "revoked-member", Role::Tester, None)
            .await
            .unwrap();
    crate::members::codes::revoke(&pool, &workspace, "revoked-member")
        .await
        .unwrap();

    sqlx::query(
        "INSERT INTO external_findings
            (workspace_id,id,title,scope,created_by_member_id,tester_member_id,remediation_owner_member_id,request_id)
         VALUES ($1,'finding-fixture','Fixture','Synthetic','owner','tester','owner','fixture-finding')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagements
            (workspace_id,id,title,period_from,period_until,reviewer_member_id,created_by_member_id,request_id,request_digest)
         VALUES ($1,'engagement-fixture','Fixture','2026-01-01','2026-01-02','reviewer','owner','fixture-audit',
                 decode(repeat('a',64),'hex'))",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let digest = format!("sha256:{}", "b".repeat(64));
    sqlx::query(
        "INSERT INTO access_events
            (workspace_id,member_id,kind,check_id,external_finding_id,audit_engagement_id,audit_item_id,occurred_at)
         VALUES ($1,'reviewer','audit_check_read','historic-check',NULL,'engagement-fixture',$2,'2026-01-01T01:23:45Z'),
                ($1,'tester','audit_report_read',NULL,'finding-fixture','engagement-fixture','report-7','2026-01-01T01:23:45Z'),
                ($1,'owner','review_read','https://fixture.invalid/reference',NULL,NULL,NULL,'2026-01-01T01:23:45Z')",
    )
    .bind(&workspace)
    .bind(&digest)
    .execute(&pool)
    .await
    .unwrap();
    let old_id: i64 = sqlx::query_scalar(
        "INSERT INTO access_events (workspace_id,member_id,kind,occurred_at)
         VALUES ($1,'old-member','signed_out','2026-01-01T01:23:45Z') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let foreign_cursor: i64 = sqlx::query_scalar(
        "INSERT INTO access_events (workspace_id,member_id,kind)
         VALUES ($1,'other-marker','signed_out') RETURNING id",
    )
    .bind(&other_workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,occurred_at)
         SELECT $1,'owner','evidence_read','2026-01-01T01:23:45Z'
         FROM generate_series(1,35)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let initial = snapshot(&pool, &workspace, &other_workspace).await;
    let expected: Vec<String> = sqlx::query_scalar(
        "SELECT id::text FROM access_events WHERE workspace_id=$1 ORDER BY access_events.id DESC",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();

    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let unauthenticated = (
        StatusCode::UNAUTHORIZED,
        json!({"error":"sign_in_required"}),
    );
    assert_eq!(
        get(&app, &format!("{ACTIVITY}?before=invalid"), None).await,
        unauthenticated
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for cookie in [&reviewer, &tester] {
        assert_eq!(get(&app, ACTIVITY, Some(cookie)).await, wrong_role);
    }
    let public = crate::app(
        AppState {
            access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
            ..state
        },
        Path::new("unused"),
    );
    assert_eq!(get(&public, ACTIVITY, Some(&owner)).await, hidden);
    for invalid in [
        "",
        "0",
        "-1",
        "%2B1",
        "01",
        "9223372036854775808",
        "invalid",
    ] {
        assert_eq!(
            get(&app, &format!("{ACTIVITY}?before={invalid}"), Some(&owner)).await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
        );
    }

    let (status, first) = get(&app, &format!("{ACTIVITY}?reads=include"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(
        first["access"],
        serde_json::to_value(crate::access::Member::new(
            &workspace,
            "owner",
            Role::Operator,
            &crate::capabilities::UNCHANGED_INTERNAL_MEMBER
        ))
        .unwrap()
    );
    let first_events = first["events"].as_array().unwrap();
    assert_eq!(first_events.len(), 30);
    let cursor = first["nextBefore"].as_str().unwrap();
    assert_eq!(cursor, first_events.last().unwrap()["id"]);
    let (status, second) = get(
        &app,
        &format!("{ACTIVITY}?reads=include&before={cursor}"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert!(second["nextBefore"].is_null());
    let second_events = second["events"].as_array().unwrap();
    let returned: Vec<_> = first_events
        .iter()
        .chain(second_events)
        .map(|event| event["id"].as_str().unwrap())
        .collect();
    assert_eq!(returned, expected);

    let (status, cross_cursor) = get(
        &app,
        &format!("{ACTIVITY}?reads=include&before={foreign_cursor}"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cross_cursor}");
    let scoped_before: Vec<_> = expected
        .iter()
        .filter(|id| id.parse::<i64>().unwrap() < foreign_cursor)
        .map(String::as_str)
        .collect();
    let cross_ids: Vec<_> = cross_cursor["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["id"].as_str().unwrap())
        .collect();
    assert_eq!(cross_ids, scoped_before);
    let (_, foreign_page) = get(&app, ACTIVITY, Some(&other)).await;
    let foreign_ids: Vec<_> = foreign_page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        foreign_ids.first().copied(),
        Some(foreign_cursor.to_string().as_str())
    );
    assert!(foreign_ids.iter().all(|id| !returned.contains(id)));

    let legacy_id = old_id.to_string();
    let legacy = second_events
        .iter()
        .find(|event| event["id"] == legacy_id.as_str())
        .unwrap();
    assert_eq!(
        legacy,
        &json!({
            "id":old_id.to_string(),"memberId":"old-member","kind":"signed_out",
            "recordedAt":"2026-01-01T01:23:45Z","checkId":null,"externalFindingId":null,
            "auditEngagementId":null,"auditItemId":null,"controlId":null,"controlRevision":null,
            "member":{"id":"old-member","displayName":"","active":false},"actor":null,"previousMember":null,
            "reviewer":null
        })
    );
    for kind in ["access_issued", "access_revoked"] {
        let event = second_events
            .iter()
            .find(|event| event["kind"] == kind && event["memberId"] == "revoked-member");
        assert!(event.is_some(), "{kind} must retain the affected member ID");
    }
    let check = second_events
        .iter()
        .find(|event| event["kind"] == "audit_check_read")
        .unwrap();
    assert_eq!(check["checkId"], "historic-check");
    assert_eq!(check["auditEngagementId"], "engagement-fixture");
    assert_eq!(check["auditItemId"], digest);
    let report = second_events
        .iter()
        .find(|event| event["kind"] == "audit_report_read")
        .unwrap();
    assert_eq!(report["externalFindingId"], "finding-fixture");
    assert_eq!(report["auditItemId"], "report-7");
    let unsafe_target = second_events
        .iter()
        .find(|event| event["kind"] == "review_read")
        .unwrap();
    assert!(unsafe_target["checkId"].is_null());
    assert_eq!(snapshot(&pool, &workspace, &other_workspace).await, initial);

    crate::members::codes::revoke(&pool, &workspace, "owner")
        .await
        .unwrap();
    assert_eq!(get(&app, ACTIVITY, Some(&owner)).await, unauthenticated);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_names_people_from_the_same_workspace_only() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator, None).await;
    let _ = sign_in(&pool, &app, &other_workspace, "shared", Role::Tester, None).await;
    let _ = sign_in(
        &pool,
        &app,
        &other_workspace,
        "elsewhere",
        Role::Tester,
        None,
    )
    .await;
    let _ = crate::members::codes::issue_code(&pool, &workspace, "shared", Role::Tester, None)
        .await
        .unwrap();
    let _ = crate::members::codes::issue_code(&pool, &workspace, "former", Role::Tester, None)
        .await
        .unwrap();
    crate::members::codes::revoke(&pool, &workspace, "former")
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'owner', 'Priya Shah'), ($1, 'shared', 'Lena Fischer'), ($1, 'former', 'Marco Alvarez'),
                ($2, 'shared', 'Someone Else'), ($2, 'elsewhere', 'Not In This Workspace')
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
    )
    .bind(&workspace)
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM access_events WHERE workspace_id = $1;")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, actor_member_id, role)
         VALUES ($1, 'shared', 'member_added', 'owner', 'tester'),
                ($1, 'former', 'signed_out', NULL, NULL),
                ($1, 'elsewhere', 'signed_out', NULL, NULL)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, page) = get(&app, &format!("{ACTIVITY}?reads=include"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let people: Vec<Value> = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| json!([event["memberId"], event["member"], event["actor"]]))
        .collect();
    assert_eq!(
        people,
        vec![
            json!(["elsewhere", {"id":"elsewhere","displayName":"","active":false}, null]),
            json!(["former", {"id":"former","displayName":"Marco Alvarez","active":false}, null]),
            json!([
                "shared",
                {"id":"shared","displayName":"Lena Fischer","active":true},
                {"id":"owner","displayName":"Priya Shah","active":true}
            ]),
        ]
    );

    // An invited or removed reviewer is a person too: named from this workspace's profiles only,
    // and a member with no name here has an empty display name, never another workspace's.
    let _ = crate::members::codes::issue_code(&pool, &workspace, "unnamed", Role::Reviewer, None)
        .await
        .unwrap();
    sqlx::query("DELETE FROM access_events WHERE workspace_id = $1;")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagements
            (workspace_id,id,title,period_from,period_until,reviewer_member_id,created_by_member_id,request_id,request_digest)
         VALUES ($1,'engagement-fixture','Fixture','2026-01-01','2026-01-02','shared','owner','fixture-audit',
                 decode(repeat('a',64),'hex'))",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, audit_item_id)
         VALUES ($1, 'owner', 'audit_reviewer_invited', 'engagement-fixture', 'shared'),
                ($1, 'owner', 'audit_reviewer_removed', 'engagement-fixture', 'unnamed'),
                ($1, 'owner', 'audit_reviewer_removed', 'engagement-fixture', 'elsewhere')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, page) = get(&app, &format!("{ACTIVITY}?reads=include"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let reviewers: Vec<Value> = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| json!([event["kind"], event["auditItemId"], event["reviewer"]]))
        .collect();
    assert_eq!(
        reviewers,
        vec![
            json!([
                "audit_reviewer_removed",
                "elsewhere",
                {"id":"elsewhere","displayName":"","active":false}
            ]),
            json!([
                "audit_reviewer_removed",
                "unnamed",
                {"id":"unnamed","displayName":"","active":true}
            ]),
            json!([
                "audit_reviewer_invited",
                "shared",
                {"id":"shared","displayName":"Lena Fischer","active":true}
            ]),
        ]
    );
    assert!(!page.to_string().contains("Not In This Workspace"));
    assert!(page["events"][0].get("reviewerDisplayName").is_none());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_names_the_records_an_event_is_about_by_title_in_the_same_workspace_only() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator, None).await;
    let other = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator, None).await;
    for (id, title, workspace) in [
        ("check-one", "Pull request approvals", &workspace),
        ("check-one", "Other workspace check", &other_workspace),
    ] {
        sqlx::query(
            "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
             VALUES ($1,$2,$3,'Fixture','fixture/evidence','2026-01-01','passed','Fixture')",
        )
        .bind(workspace)
        .bind(id)
        .bind(title)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO external_findings
            (workspace_id,id,title,scope,created_by_member_id,tester_member_id,remediation_owner_member_id,request_id)
         VALUES ($1,'finding-one','Session tokens outlive sign-out','Synthetic','owner','tester','owner','finding')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let control: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
            (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,created_by_member_id,request_id)
         VALUES ($1,'Quarterly access review','Objective','Scope','owner','applicable','2027-03-01','owner','control')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_control_revisions
            (workspace_id,control_id,revision,definition,revised_by_member_id,request_id)
         VALUES ($1,$2,2,'{\"title\":\"Monthly access review\"}','owner','revision')",
    )
    .bind(&workspace)
    .bind(control)
    .execute(&pool)
    .await
    .unwrap();
    let policy: i64 = sqlx::query_scalar(
        "INSERT INTO program_policies (workspace_id,created_by_member_id,owner_member_id,request_id)
         VALUES ($1,'owner','owner','policy') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_revisions (workspace_id,policy_id,revision,title,content,created_by_member_id)
         VALUES ($1,$2,1,'Access control policy','Content','owner')",
    )
    .bind(&workspace)
    .bind(policy)
    .execute(&pool)
    .await
    .unwrap();
    let document: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents (workspace_id,title,classification,owner_member_id,created_by_member_id,request_id)
         VALUES ($1,'Penetration test summary','internal','owner','owner','document') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let statement: i64 = sqlx::query_scalar(
        "INSERT INTO program_applicability_statements (workspace_id,title,created_by_member_id,request_id)
         VALUES ($1,'SOC 2 statement','owner','statement') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM access_events WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO access_events
            (workspace_id,member_id,kind,check_id,external_finding_id,control_id,control_revision,
             policy_id,policy_revision,document_id,applicability_statement_id)
         VALUES ($1,'owner','review_read','check-one',NULL,NULL,NULL,NULL,NULL,NULL,NULL),
                ($1,'owner','external_finding_read',NULL,'finding-one',NULL,NULL,NULL,NULL,NULL,NULL),
                ($1,'owner','control_created',NULL,NULL,$2,1,NULL,NULL,NULL,NULL),
                ($1,'owner','control_revised',NULL,NULL,$2,2,NULL,NULL,NULL,NULL),
                ($1,'owner','policy_revision_published',NULL,NULL,NULL,NULL,$3,1,NULL,NULL),
                ($1,'owner','document_access_denied',NULL,NULL,NULL,NULL,NULL,NULL,$4,NULL),
                ($1,'owner','applicability_statement_exported',NULL,NULL,NULL,NULL,NULL,NULL,NULL,$5),
                ($1,'owner','signed_in',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL)",
    )
    .bind(&workspace)
    .bind(control)
    .bind(policy)
    .bind(document)
    .bind(statement)
    .execute(&pool)
    .await
    .unwrap();

    let (status, page) = get(&app, &format!("{ACTIVITY}?reads=include"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let titles: Vec<Value> = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .map(|event| {
            json!([
                event["kind"],
                event["checkTitle"],
                event["externalFindingTitle"],
                event["controlTitle"],
                event["policyTitle"],
                event["documentTitle"],
                event["statementTitle"],
            ])
        })
        .collect();
    let none = Value::Null;
    assert_eq!(
        titles,
        vec![
            json!([
                "review_read",
                "Pull request approvals",
                none,
                none,
                none,
                none,
                none
            ]),
            json!([
                "external_finding_read",
                none,
                "Session tokens outlive sign-out",
                none,
                none,
                none,
                none
            ]),
            json!([
                "control_created",
                none,
                none,
                "Quarterly access review",
                none,
                none,
                none
            ]),
            json!([
                "control_revised",
                none,
                none,
                "Monthly access review",
                none,
                none,
                none
            ]),
            json!([
                "policy_revision_published",
                none,
                none,
                none,
                "Access control policy",
                none,
                none
            ]),
            json!([
                "document_access_denied",
                none,
                none,
                none,
                none,
                "Penetration test summary",
                none
            ]),
            json!([
                "applicability_statement_exported",
                none,
                none,
                none,
                none,
                none,
                "SOC 2 statement"
            ]),
            json!(["signed_in", none, none, none, none, none, none]),
        ]
    );

    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,check_id) VALUES ($1,'owner','review_read','check-one')",
    )
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, foreign) = get(&app, &format!("{ACTIVITY}?reads=include"), Some(&other)).await;
    assert_eq!(status, StatusCode::OK, "{foreign}");
    let foreign_events = foreign["events"].as_array().unwrap();
    assert!(foreign_events.iter().all(
        |event| event["checkTitle"] == "Other workspace check" || event["checkTitle"].is_null()
    ));
    assert!(
        foreign_events
            .iter()
            .any(|event| event["checkTitle"] == "Other workspace check")
    );
}

async fn get_raw(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    (status, headers, bytes.to_vec())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_filters_by_reads_actor_record_kind_date_range_and_search() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let owner = sign_in(&pool, &app, &workspace, "priya", Role::Operator, None).await;
    let _ = crate::members::codes::issue_code(&pool, &workspace, "omar", Role::Operator, None)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'priya', 'Priya Shah'), ($1, 'omar', 'Omar Haddad')
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let control_a: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
            (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,created_by_member_id,request_id)
         VALUES ($1,'Quarterly access review','Objective','Scope','priya','applicable','2027-03-01','priya','ctl-a')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let control_b: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
            (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,created_by_member_id,request_id)
         VALUES ($1,'Production change approval','Objective','Scope','omar','applicable','2027-03-01','omar','ctl-b')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM access_events WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO access_events
            (workspace_id,member_id,actor_member_id,role,kind,control_id,control_revision,occurred_at)
         VALUES ($1,'priya',NULL,NULL,'control_created',$2,1,'2026-12-01T10:00:00Z'),
                ($1,'omar',NULL,NULL,'control_revised',$2,2,'2026-12-03T12:00:00Z'),
                ($1,'omar',NULL,NULL,'control_created',$3,1,'2026-12-04T09:00:00Z'),
                ($1,'omar','priya','operator','member_added',NULL,NULL,'2026-12-05T15:00:00Z'),
                ($1,'priya',NULL,NULL,'evidence_read',NULL,NULL,'2026-12-06T08:00:00Z'),
                ($1,'omar',NULL,NULL,'review_read',NULL,NULL,'2026-12-06T09:00:00Z')",
    )
    .bind(&workspace)
    .bind(control_a)
    .bind(control_b)
    .execute(&pool)
    .await
    .unwrap();

    // Default hides viewed events.
    let (status, default_page) = get(&app, ACTIVITY, Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{default_page}");
    let default_kinds: Vec<&str> = default_page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        default_kinds,
        vec![
            "member_added",
            "control_created",
            "control_revised",
            "control_created"
        ]
    );

    // reads=only shows only viewed events.
    let (status, reads_only) = get(&app, &format!("{ACTIVITY}?reads=only"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{reads_only}");
    let read_kinds: Vec<&str> = reads_only["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(read_kinds, vec!["review_read", "evidence_read"]);

    // Filter by single control: newest first, only that control's events.
    let (status, ctl_a_page) = get(
        &app,
        &format!("{ACTIVITY}?recordType=control&recordId={control_a}"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ctl_a_page}");
    let ctl_a_events = ctl_a_page["events"].as_array().unwrap();
    assert_eq!(ctl_a_events.len(), 2);
    assert_eq!(ctl_a_events[0]["kind"], "control_revised");
    assert_eq!(ctl_a_events[1]["kind"], "control_created");
    let control_a_id = control_a.to_string();
    assert!(
        ctl_a_events
            .iter()
            .all(|e| e["controlId"].as_str() == Some(control_a_id.as_str()))
    );

    // Filter by actor matches actor_member_id when present (member_added by priya about omar).
    let (status, priya_page) = get(&app, &format!("{ACTIVITY}?actor=priya"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{priya_page}");
    let priya_kinds: Vec<&str> = priya_page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(priya_kinds, vec!["member_added", "control_created"]);

    // Inclusive UTC date range.
    let (status, range_page) = get(
        &app,
        &format!("{ACTIVITY}?from=2026-12-03&to=2026-12-04"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{range_page}");
    assert_eq!(range_page["events"].as_array().unwrap().len(), 2);

    // Search query matches record title case-insensitively.
    let (status, search_page) = get(&app, &format!("{ACTIVITY}?q=QUARTERLY"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{search_page}");
    assert_eq!(search_page["events"].as_array().unwrap().len(), 2);

    // Invalid filter combinations answer 400.
    for bad in [
        "recordId=1",
        "recordType=control,policy&recordId=1",
        "recordType=not_a_type",
        "kind=not_a_kind",
        "from=2026-12-10&to=2026-12-05",
        "from=bad-date",
        "reads=unknown",
    ] {
        assert_eq!(
            get(&app, &format!("{ACTIVITY}?{bad}"), Some(&owner)).await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"})),
            "query {bad} must fail with 400"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_pages_ten_thousand_events_from_the_server_without_loading_all_of_them() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator, None).await;
    sqlx::query("DELETE FROM access_events WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, occurred_at)
         SELECT $1, 'owner', 'signed_in', '2026-12-01T00:00:00Z'::timestamptz + (n * interval '1 second')
         FROM generate_series(1, 10000) AS n",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let (status, page1) = get(&app, ACTIVITY, Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    let events1 = page1["events"].as_array().unwrap();
    assert_eq!(events1.len(), 30);
    let cursor1 = page1["nextBefore"].as_str().unwrap();
    assert_eq!(cursor1, events1.last().unwrap()["id"].as_str().unwrap());

    let (status, page2) = get(&app, &format!("{ACTIVITY}?before={cursor1}"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{page2}");
    let events2 = page2["events"].as_array().unwrap();
    assert_eq!(events2.len(), 30);
    assert!(page2["nextBefore"].is_string());
    let last_p1: i64 = cursor1.parse().unwrap();
    let first_p2: i64 = events2[0]["id"].as_str().unwrap().parse().unwrap();
    assert!(first_p2 < last_p1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_export_matches_filtered_rows_in_csv_and_json_and_enforces_admin_access() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator, None).await;
    let reviewer = sign_in(&pool, &app, &workspace, "rev", Role::Reviewer, None).await;
    let tester = sign_in(&pool, &app, &workspace, "tst", Role::Tester, None).await;
    let participant = sign_in(&pool, &app, &workspace, "part", Role::Participant, None).await;
    let _ = sign_in(&pool, &app, &other_workspace, "other", Role::Operator, None).await;

    // Permission boundaries: anonymous -> 401, non-admin roles -> 403, demo -> 404.
    assert_eq!(
        get_raw(&app, "/api/workspace/activity/export?format=json", None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    for cookie in [&reviewer, &tester, &participant] {
        assert_eq!(
            get_raw(
                &app,
                "/api/workspace/activity/export?format=json",
                Some(cookie)
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }
    let public = crate::app(
        AppState {
            access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
            ..state
        },
        Path::new("unused"),
    );
    assert_eq!(
        get_raw(
            &public,
            "/api/workspace/activity/export?format=json",
            Some(&owner)
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    let control: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
            (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,created_by_member_id,request_id)
         VALUES ($1,'=FORMULA(1) Control','Objective','Scope','owner','applicable','2027-03-01','owner','exp-ctl')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM access_events WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO access_events (workspace_id,member_id,kind,control_id,control_revision,occurred_at)
         VALUES ($1,'owner','control_created',$2,1,'2026-12-04T10:00:00Z'),
                ($1,'owner','control_revised',$2,2,'2026-12-05T11:00:00Z'),
                ($1,'owner','signed_in',NULL,NULL,'2026-12-06T12:00:00Z')",
    )
    .bind(&workspace)
    .bind(control)
    .execute(&pool)
    .await
    .unwrap();

    let filter = format!("recordType=control&recordId={control}&from=2026-12-04&to=2026-12-05");
    let (list_status, listed) = get(&app, &format!("{ACTIVITY}?{filter}"), Some(&owner)).await;
    assert_eq!(list_status, StatusCode::OK);
    let listed_ids: Vec<&str> = listed["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(listed_ids.len(), 2);

    // JSON export matches exact filtered events & order.
    let (status, headers, bytes) = get_raw(
        &app,
        &format!("/api/workspace/activity/export?format=json&{filter}"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert!(
        headers["x-content-digest"]
            .to_str()
            .unwrap()
            .starts_with("sha256:")
    );
    let exported: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(exported["eventCount"], 2);
    let exported_ids: Vec<&str> = exported["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(exported_ids, listed_ids);

    // CSV export matches exact filtered events and neutralizes leading `=` formula prefix.
    let (status, headers, csv_bytes) = get_raw(
        &app,
        &format!("/api/workspace/activity/export?format=csv&{filter}"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/csv")
    );
    let csv = String::from_utf8(csv_bytes).unwrap();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 3, "header + 2 filtered rows: {csv}");
    assert!(lines[1].starts_with(&format!("{},", listed_ids[0])));
    assert!(lines[2].starts_with(&format!("{},", listed_ids[1])));
    assert!(csv.contains("\"'=FORMULA(1) Control\""));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_returns_sign_in_throttling_oidc_and_trust_center_event_details() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator, None).await;
    let doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id,title,classification,owner_member_id,created_by_member_id,request_id)
         VALUES ($1,'Internal SOC 2 report','internal','owner','owner','tc-doc') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let digest = "a".repeat(64);
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id,document_id,version,file_name,content_type,size_bytes,content_digest,uploaded_by_member_id,request_id)
         VALUES ($1,$2,1,'soc2.pdf','application/pdf',1024,$3,'owner','tc-doc-v1')",
    )
    .bind(&workspace)
    .bind(doc_id)
    .bind(&digest)
    .execute(&pool)
    .await
    .unwrap();

    // Publish, update settings, and withdraw via the real Trust Center HTTP routes.
    let publish_res = app
        .clone()
        .oneshot(
            Request::post("/api/trust-center/documents")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &owner)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "workspaceId": workspace,
                        "memberId": "owner",
                        "requestId": "tc-pub-1",
                        "documentId": doc_id.to_string(),
                        "version": 1,
                        "publicTitle": "SOC 2 Type II Summary"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(publish_res.status(), StatusCode::CREATED);
    let pub_body: Value =
        serde_json::from_slice(&to_bytes(publish_res.into_body(), 64 * 1024).await.unwrap())
            .unwrap();
    let pub_id = pub_body["document"]["id"].as_str().unwrap();

    let settings_res = app
        .clone()
        .oneshot(
            Request::put("/api/trust-center/settings")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &owner)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "workspaceId": workspace,
                        "memberId": "owner",
                        "title": "Northwind Trust Center",
                        "summary": "Public security overview",
                        "subprocessorsEnabled": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(settings_res.status(), StatusCode::OK);

    let withdraw_res = app
        .clone()
        .oneshot(
            Request::post(format!("/api/trust-center/documents/{pub_id}/withdraw"))
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &owner)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "workspaceId": workspace,
                        "memberId": "owner"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(withdraw_res.status(), StatusCode::OK);

    // Also record sign_in_throttled, oidc_policy_invalidated, and a legacy Trust Center row without document_id.
    sqlx::query(
        "INSERT INTO access_events
            (workspace_id,member_id,kind,sign_in_throttle_scope,sign_in_throttle_attempts,
             sign_in_throttle_window_seconds,sign_in_throttle_source)
         VALUES ($1,'owner','sign_in_throttled','member',5,900,'203.0.113.10'),
                ($1,'system','oidc_policy_invalidated',NULL,NULL,NULL,NULL),
                ($1,'owner','trust_center_document_published',NULL,NULL,NULL,NULL)",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let kinds = "sign_in_throttled,oidc_policy_invalidated,trust_center_document_published,trust_center_document_withdrawn,trust_center_settings_updated";
    let (status, page) = get(&app, &format!("{ACTIVITY}?kind={kinds}"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let events = page["events"].as_array().unwrap();
    assert_eq!(events.len(), 6);

    let throttle = events
        .iter()
        .find(|e| e["kind"] == "sign_in_throttled")
        .unwrap();
    assert_eq!(
        throttle["signInThrottle"],
        json!({
            "scope": "member",
            "attempts": 5,
            "windowSeconds": 900,
            "source": "203.0.113.10"
        })
    );

    let oidc = events
        .iter()
        .find(|e| e["kind"] == "oidc_policy_invalidated")
        .unwrap();
    assert_eq!(oidc["memberId"], "system");

    let published_with_doc = events
        .iter()
        .find(|e| e["kind"] == "trust_center_document_published" && e.get("documentId").is_some())
        .unwrap();
    assert_eq!(published_with_doc["documentId"], doc_id.to_string());
    assert_eq!(published_with_doc["documentVersion"], 1);
    assert_eq!(published_with_doc["documentTitle"], "SOC 2 Type II Summary");

    let withdrawn = events
        .iter()
        .find(|e| e["kind"] == "trust_center_document_withdrawn")
        .unwrap();
    assert_eq!(withdrawn["documentId"], doc_id.to_string());
    assert_eq!(withdrawn["documentVersion"], 1);
    assert_eq!(withdrawn["documentTitle"], "SOC 2 Type II Summary");

    assert!(
        events
            .iter()
            .any(|e| e["kind"] == "trust_center_settings_updated")
    );
    assert!(
        events.iter().any(
            |e| e["kind"] == "trust_center_document_published" && e.get("documentId").is_none()
        )
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_filters_and_exports_custom_rule_by_slug() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator, None).await;

    sqlx::query(
        "INSERT INTO custom_rules
            (workspace_id, id, title, description, passes_when, fails_when,
             cadence_hours, created_by_member_id, request_id)
         VALUES
            ($1, 'backup.verified', 'Backup verified', 'Checks backup verification runs.',
             'Latest backup verification passed.', 'Verification failed or did not run.',
             24, 'owner', 'req-backup-verified'),
            ($1, '42', 'Numeric rule forty two', 'Checks numeric slug handling.',
             'Numeric rule check passed.', 'Numeric rule check failed.',
             24, 'owner', 'req-numeric-42'),
            ($1, 'other.rule', 'Other custom rule', 'Distractor custom rule.',
             'Distractor check passed.', 'Distractor check failed.',
             24, 'owner', 'req-other-rule')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM access_events WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

    let backup_event_id: i64 = sqlx::query_scalar(
        "INSERT INTO access_events (workspace_id, member_id, kind, custom_rule_id, occurred_at)
         VALUES ($1, 'owner', 'custom_rule_created', 'backup.verified', '2026-12-04T10:00:00Z')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let numeric_event_id: i64 = sqlx::query_scalar(
        "INSERT INTO access_events (workspace_id, member_id, kind, custom_rule_id, occurred_at)
         VALUES ($1, 'owner', 'custom_rule_created', '42', '2026-12-04T10:05:00Z')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, custom_rule_id, occurred_at)
         VALUES ($1, 'owner', 'custom_rule_created', 'other.rule', '2026-12-04T10:10:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let backup_event_id = backup_event_id.to_string();
    let numeric_event_id = numeric_event_id.to_string();
    let dotted_filter = "recordType=custom_rule&recordId=backup.verified";

    let (status, dotted_page) = get(
        &app,
        &format!("{ACTIVITY}?{dotted_filter}"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dotted_page}");
    let dotted_events = dotted_page["events"].as_array().unwrap();
    assert_eq!(dotted_events.len(), 1, "{dotted_page}");
    assert_eq!(dotted_events[0]["id"], backup_event_id);
    assert_eq!(dotted_events[0]["kind"], "custom_rule_created");
    assert_eq!(dotted_events[0]["customRuleId"], "backup.verified");
    assert_eq!(dotted_events[0]["customRuleTitle"], "Backup verified");

    let (status, numeric_page) = get(
        &app,
        &format!("{ACTIVITY}?recordType=custom_rule&recordId=42"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{numeric_page}");
    let numeric_events = numeric_page["events"].as_array().unwrap();
    assert_eq!(numeric_events.len(), 1, "{numeric_page}");
    assert_eq!(numeric_events[0]["id"], numeric_event_id);
    assert_eq!(numeric_events[0]["kind"], "custom_rule_created");
    assert_eq!(numeric_events[0]["customRuleId"], "42");
    assert_eq!(numeric_events[0]["customRuleTitle"], "Numeric rule forty two");

    let (status, headers, json_bytes) = get_raw(
        &app,
        &format!("/api/workspace/activity/export?format=json&{dotted_filter}"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/json")
    );
    let exported: Value = serde_json::from_slice(&json_bytes).unwrap();
    assert_eq!(exported["eventCount"], 1);
    assert_eq!(exported["filters"]["recordTypes"], json!(["custom_rule"]));
    assert_eq!(exported["filters"]["recordId"], "backup.verified");
    let exported_events = exported["events"].as_array().unwrap();
    assert_eq!(exported_events.len(), 1, "{exported}");
    assert_eq!(exported_events[0]["id"], backup_event_id);
    assert_eq!(exported_events[0]["kind"], "custom_rule_created");
    assert_eq!(exported_events[0]["customRuleId"], "backup.verified");
    assert_eq!(exported_events[0]["customRuleTitle"], "Backup verified");

    let (status, headers, csv_bytes) = get_raw(
        &app,
        &format!("/api/workspace/activity/export?format=csv&{dotted_filter}"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/csv")
    );
    let csv = String::from_utf8(csv_bytes).unwrap();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 2, "header + 1 matching row: {csv}");
    let columns: Vec<&str> = lines[0].split(',').collect();
    let fields: Vec<&str> = lines[1].split(',').collect();
    assert_eq!(fields.len(), columns.len(), "csv row width must match header: {csv}");
    let csv_field = |name: &str| {
        let index = columns
            .iter()
            .position(|column| *column == name)
            .unwrap_or_else(|| panic!("missing CSV column {name} in {}", lines[0]));
        fields[index]
    };
    assert_eq!(csv_field("id"), backup_event_id.as_str());
    assert_eq!(csv_field("kind"), "custom_rule_created");
    assert_eq!(csv_field("record_type"), "custom_rule");
    assert_eq!(csv_field("record_id"), "backup.verified");
    assert_eq!(csv_field("record_title"), "Backup verified");

    for bad_slug in ["../bad", "UPPER"] {
        assert_eq!(
            get(
                &app,
                &format!("{ACTIVITY}?recordType=custom_rule&recordId={bad_slug}"),
                Some(&owner),
            )
            .await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"})),
            "invalid custom rule slug {bad_slug} must fail with 400"
        );
    }
}
