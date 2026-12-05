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

    let (status, first) = get(&app, ACTIVITY, Some(&owner)).await;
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
    let (status, second) = get(&app, &format!("{ACTIVITY}?before={cursor}"), Some(&owner)).await;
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
        &format!("{ACTIVITY}?before={foreign_cursor}"),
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

    let (status, page) = get(&app, ACTIVITY, Some(&owner)).await;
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
    let (status, page) = get(&app, ACTIVITY, Some(&owner)).await;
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

    let (status, page) = get(&app, ACTIVITY, Some(&owner)).await;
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
    let (status, foreign) = get(&app, ACTIVITY, Some(&other)).await;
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
