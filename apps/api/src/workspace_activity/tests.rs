use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
};
use open_compliance_core::canonical_json::{sha256_hex, sha256_prefixed as sha256_header_digest};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::access::{AccessPolicy, Role};

mod records;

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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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

    // The Record filter names records under the same boundary.
    records::the_record_filter_offers_only_what_the_members_own_registers_show(pool).await;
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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
                        "publicTitle": "SOC 2 Type II Summary",
                        "confirmNonPublicDisclosure": true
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

    let update_res = app
        .clone()
        .oneshot(
            Request::put(format!("/api/trust-center/documents/{pub_id}"))
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &owner)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "workspaceId": workspace,
                        "memberId": "owner",
                        "publicSummary": "Updated public summary"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(update_res.status(), StatusCode::OK);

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

    let kinds = "sign_in_throttled,oidc_policy_invalidated,trust_center_document_published,trust_center_document_updated,trust_center_document_withdrawn,trust_center_settings_updated";
    let (status, page) = get(&app, &format!("{ACTIVITY}?kind={kinds}"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let events = page["events"].as_array().unwrap();
    assert_eq!(events.len(), 7);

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
    assert_eq!(
        published_with_doc["disclosureAcknowledgement"]["confirmedBy"]["id"],
        "owner"
    );
    assert_eq!(
        published_with_doc["disclosureAcknowledgement"]["classification"],
        "internal"
    );

    let updated = events
        .iter()
        .find(|e| e["kind"] == "trust_center_document_updated")
        .unwrap();
    assert_eq!(updated["documentId"], doc_id.to_string());
    assert_eq!(updated["documentVersion"], 1);
    assert_eq!(updated["documentTitle"], "SOC 2 Type II Summary");
    assert_eq!(
        updated["trustCenterDocumentUpdate"],
        json!({ "changedFields": ["summary"] })
    );
    assert!(updated.get("disclosureAcknowledgement").is_none());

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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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

    let (status, dotted_page) =
        get(&app, &format!("{ACTIVITY}?{dotted_filter}"), Some(&owner)).await;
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
    assert_eq!(
        numeric_events[0]["customRuleTitle"],
        "Numeric rule forty two"
    );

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
    assert_eq!(
        fields.len(),
        columns.len(),
        "csv row width must match header: {csv}"
    );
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_splits_governance_record_types_without_cross_table_id_collision() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
        "INSERT INTO internal_audits
            (workspace_id, id, created_by_member_id, request_id, request_digest)
         OVERRIDING SYSTEM VALUE
         VALUES ($1, 1, 'owner', 'ia-1', decode(repeat('a', 64), 'hex'))",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO internal_audit_revisions
            (workspace_id, audit_id, revision, title, scope, criteria, planned_date, status,
             auditor_name, independence_note, revised_by_member_id, request_id, request_digest)
         VALUES ($1, 1, 1, 'Annual ISO 27001 internal audit', 'Production systems',
                 'ISO 27001:2022', '2026-12-01', 'planned', 'Priya Shah',
                 'Independent reviewer', 'owner', 'ia-rev-1', decode(repeat('a', 64), 'hex'))",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO management_reviews
            (workspace_id, id, created_by_member_id, request_id, request_digest)
         OVERRIDING SYSTEM VALUE
         VALUES ($1, 1, 'owner', 'mr-1', decode(repeat('b', 64), 'hex'))",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO management_review_revisions
            (workspace_id, review_id, revision, title, review_date, status, attendees, inputs,
             revised_by_member_id, request_id, request_digest)
         VALUES ($1, 1, 1, 'Q4 management review', '2026-12-02', 'draft',
                 '[]'::jsonb, '[]'::jsonb, 'owner', 'mr-rev-1', decode(repeat('b', 64), 'hex'))",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nonconformities
            (workspace_id, id, source_kind, discovered_on, created_by_member_id, request_id,
             request_digest)
         OVERRIDING SYSTEM VALUE
         VALUES ($1, 1, 'incident', '2026-12-03', 'owner', 'nc-1',
                 decode(repeat('c', 64), 'hex'))",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO nonconformity_revisions
            (workspace_id, nonconformity_id, revision, title, description, severity,
             owner_member_id, due_on, status, revised_by_member_id, request_id, request_digest)
         VALUES ($1, 1, 1, 'Backup restore corrective action', 'Restore test missed SLA.',
                 'high', 'owner', '2026-12-30', 'open', 'owner', 'nc-rev-1',
                 decode(repeat('c', 64), 'hex'))",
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
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id, occurred_at)
         VALUES ($1, 'owner', 'internal_audit_created', '1', '2026-12-04T10:00:00Z'),
                ($1, 'owner', 'management_review_created', '1', '2026-12-04T10:05:00Z'),
                ($1, 'owner', 'nonconformity_created', '1', '2026-12-04T10:10:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    assert_eq!(
        get(
            &app,
            &format!("{ACTIVITY}?recordType=governance"),
            Some(&owner)
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );

    for (record_type, expected_kind, title_field, expected_title) in [
        (
            "internal_audit",
            "internal_audit_created",
            "internalAuditTitle",
            "Annual ISO 27001 internal audit",
        ),
        (
            "management_review",
            "management_review_created",
            "managementReviewTitle",
            "Q4 management review",
        ),
        (
            "nonconformity",
            "nonconformity_created",
            "nonconformityTitle",
            "Backup restore corrective action",
        ),
    ] {
        let (status, page) = get(
            &app,
            &format!("{ACTIVITY}?recordType={record_type}&recordId=1"),
            Some(&owner),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{record_type}: {page}");
        let events = page["events"].as_array().unwrap();
        assert_eq!(events.len(), 1, "{record_type}: {page}");
        assert_eq!(events[0]["kind"], expected_kind);
        assert_eq!(events[0]["auditItemId"], "1");
        assert_eq!(events[0][title_field], expected_title);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_includes_null_target_document_and_vulnerability_events_for_type_only() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
            (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Security Architecture', 'internal', 'owner', 'owner', 'doc-null-test')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let digest = "e".repeat(64);
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id, document_id, version, file_name, content_type, size_bytes,
             content_digest, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, 'arch.pdf', 'application/pdf', 512, $3, 'owner', 'doc-null-v1')",
    )
    .bind(&workspace)
    .bind(doc_id)
    .bind(&digest)
    .execute(&pool)
    .await
    .unwrap();
    let vuln_id: i64 = sqlx::query_scalar(
        "INSERT INTO vulnerabilities
            (workspace_id, source, title, severity, severity_scale, found_at, due_date,
             policy_days_at_recording, owner_member_id, created_by_member_id, updated_by_member_id)
         VALUES ($1, 'manual', 'OpenSSL TLS downgrade', 'high', 'qualitative',
                 '2026-12-01', '2026-12-31', 30, 'owner', 'owner', 'owner')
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
            (workspace_id, member_id, kind, document_id, document_version, vulnerability_id,
             occurred_at)
         VALUES ($1, 'owner', 'document_uploaded', $2, 1, NULL, '2026-12-04T10:00:00Z'),
                ($1, 'owner', 'document_access_denied', NULL, NULL, NULL, '2026-12-04T10:05:00Z'),
                ($1, 'owner', 'vulnerability_created', NULL, NULL, $3, '2026-12-04T10:10:00Z'),
                ($1, 'owner', 'vulnerability_policy_updated', NULL, NULL, NULL, '2026-12-04T10:15:00Z'),
                ($1, 'owner', 'vulnerability_imported', NULL, NULL, NULL, '2026-12-04T10:20:00Z')",
    )
    .bind(&workspace)
    .bind(doc_id)
    .bind(vuln_id)
    .execute(&pool)
    .await
    .unwrap();

    let (status, doc_all) = get(
        &app,
        &format!("{ACTIVITY}?recordType=document"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc_all}");
    let doc_all_kinds: Vec<&str> = doc_all["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        doc_all_kinds,
        vec!["document_access_denied", "document_uploaded"]
    );

    let (status, doc_one) = get(
        &app,
        &format!("{ACTIVITY}?recordType=document&recordId={doc_id}"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{doc_one}");
    let doc_one_kinds: Vec<&str> = doc_one["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(doc_one_kinds, vec!["document_uploaded"]);

    let (status, vuln_all) = get(
        &app,
        &format!("{ACTIVITY}?recordType=vulnerability"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vuln_all}");
    let vuln_all_kinds: Vec<&str> = vuln_all["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        vuln_all_kinds,
        vec![
            "vulnerability_imported",
            "vulnerability_policy_updated",
            "vulnerability_created",
        ]
    );

    let (status, vuln_one) = get(
        &app,
        &format!("{ACTIVITY}?recordType=vulnerability&recordId={vuln_id}"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{vuln_one}");
    let vuln_one_kinds: Vec<&str> = vuln_one["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(vuln_one_kinds, vec!["vulnerability_created"]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_search_matches_labels_system_titles_ids_and_reasons() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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

    let control_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
            (workspace_id, title, objective, scope, owner_member_id, applicability,
             next_review_on, created_by_member_id, request_id)
         VALUES ($1, 'Legacy perimeter review', 'Objective', 'Scope', 'owner', 'applicable',
                 '2027-03-01', 'owner', 'search-ctl')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_control_revisions
            (workspace_id, control_id, revision, definition, revised_by_member_id, request_id)
         VALUES ($1, $2, 2, '{\"title\":\"Modern zero trust review\"}', 'owner', 'search-ctl-r2')",
    )
    .bind(&workspace)
    .bind(control_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO checks
            (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-alpha-99', 'Branch protection', 'Checks PR reviews',
                 'org/repo', '2026-12-01', 'passed', 'Rule')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagements
            (workspace_id, id, title, period_from, period_until, reviewer_member_id,
             created_by_member_id, request_id, request_digest)
         VALUES ($1, 'eng-search-1', 'FY26 SOC 2', '2026-01-01', '2026-12-31', 'reviewer',
                 'owner', 'eng-search-req', decode(repeat('a', 64), 'hex'))",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let access_change_id: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_access_changes
            (workspace_id, engagement_id, kind, reason, previous_ends_on, ends_on, member_id)
         VALUES ($1, 'eng-search-1', 'extended', 'Extended fieldwork for external sample',
                 '2026-12-15', '2026-12-30', 'owner')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let vendor_id: i64 = sqlx::query_scalar(
        "INSERT INTO vendors (workspace_id, created_by_member_id, request_id)
         VALUES ($1, 'owner', 'vendor-q-1')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vendor_revisions
            (workspace_id, vendor_id, revision, change, name, service, owner_member_id,
             data_shared, processing_role, country, status, revised_by_member_id,
             request_id, request_digest)
         VALUES
            ($1, $2, 1, 'created', 'Old Vendor Name', 'Hosting', 'owner',
             'none', 'none', 'US', 'proposed', 'owner', 'vrev-1', decode(repeat('1', 64), 'hex')),
            ($1, $2, 2, 'edited', 'Northstar Cloud', 'Hosting', 'owner',
             'none', 'none', 'US', 'proposed', 'owner', 'vrev-2', decode(repeat('2', 64), 'hex'))",
    )
    .bind(&workspace)
    .bind(vendor_id)
    .execute(&pool)
    .await
    .unwrap();
    let risk_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_risks
            (workspace_id, title, risk_statement, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Unpatched edge router', 'Edge router firmware lags advisories.',
                 'owner', 'owner', 'risk-q-1')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let acceptance_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_risk_acceptances
            (workspace_id, risk_id, risk_revision, reason_code, reason, review_on,
             proposed_by_member_id, request_id)
         VALUES ($1, $2, 1, 'RESIDUAL_RISK_WITHIN_APPETITE', 'Mitigated by firewall.',
                 '2027-06-01', 'owner', 'risk-acc-q-1')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(risk_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    let audit_id: i64 = sqlx::query_scalar(
        "INSERT INTO internal_audits
            (workspace_id, created_by_member_id, request_id, request_digest)
         VALUES ($1, 'owner', 'ia-q-1', decode(repeat('f', 64), 'hex'))
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO internal_audit_revisions
            (workspace_id, audit_id, revision, title, scope, criteria, planned_date, status,
             auditor_name, independence_note, revised_by_member_id, request_id, request_digest)
         VALUES
            ($1, $2, 1, 'Superseded audit title', 'Scope', 'ISO 27001', '2026-12-01', 'planned',
             'Priya Shah', 'Independent', 'owner', 'ia-q-r1', decode(repeat('3', 64), 'hex')),
            ($1, $2, 2, 'ISO Clause Nine Audit', 'Scope', 'ISO 27001', '2026-12-01', 'planned',
             'Priya Shah', 'Independent', 'owner', 'ia-q-r2', decode(repeat('4', 64), 'hex'))",
    )
    .bind(&workspace)
    .bind(audit_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query("DELETE FROM access_events WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

    let access_event_id: i64 = sqlx::query_scalar(
        "INSERT INTO access_events (workspace_id, member_id, kind, occurred_at)
         VALUES ($1, 'owner', 'access_issued', '2026-12-04T09:00:00Z')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_events
            (workspace_id, member_id, kind, check_id, audit_engagement_id, audit_item_id,
             control_id, control_revision, risk_id, risk_acceptance_id, occurred_at)
         VALUES
            ($1, 'system', 'oidc_policy_invalidated', NULL, NULL, NULL, NULL, NULL, NULL, NULL, '2026-12-04T09:05:00Z'),
            ($1, 'owner', 'control_created', NULL, NULL, NULL, $2, 1, NULL, NULL, '2026-12-04T09:10:00Z'),
            ($1, 'owner', 'control_revised', NULL, NULL, NULL, $2, 2, NULL, NULL, '2026-12-04T09:15:00Z'),
            ($1, 'owner', 'review_disposition_recorded', 'chk-alpha-99', NULL, NULL, NULL, NULL, NULL, NULL, '2026-12-04T09:20:00Z'),
            ($1, 'owner', 'audit_access_extended', NULL, 'eng-search-1', $3, NULL, NULL, NULL, NULL, '2026-12-04T09:25:00Z'),
            ($1, 'reviewer', 'audit_vendor_read', NULL, 'eng-search-1', $4, NULL, NULL, NULL, NULL, '2026-12-04T09:30:00Z'),
            ($1, 'owner', 'risk_acceptance_proposed', NULL, NULL, NULL, NULL, NULL, $5, $6, '2026-12-04T09:35:00Z'),
            ($1, 'owner', 'risk_acceptance_withdrawn', NULL, NULL, NULL, NULL, NULL, $5, $6, '2026-12-04T09:37:00Z'),
            ($1, 'owner', 'internal_audit_created', NULL, NULL, $7, NULL, NULL, NULL, NULL, '2026-12-04T09:40:00Z')",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(access_change_id.to_string())
    .bind(vendor_id.to_string())
    .bind(risk_id)
    .bind(acceptance_id)
    .bind(audit_id.to_string())
    .execute(&pool)
    .await
    .unwrap();

    let search_kinds = |query: String| {
        let app = app.clone();
        let owner = owner.clone();
        async move {
            let (status, page) = get(&app, &format!("{ACTIVITY}?{query}"), Some(&owner)).await;
            assert_eq!(status, StatusCode::OK, "{query}: {page}");
            page["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| e["kind"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        }
    };

    // Plain-English event label search.
    assert_eq!(
        search_kinds("q=Access%20granted".to_owned()).await,
        vec!["access_issued"]
    );
    // "System" matches system actor and updated OIDC wording matches plain-English label.
    assert_eq!(
        search_kinds("q=System".to_owned()).await,
        vec!["oidc_policy_invalidated"]
    );
    assert_eq!(
        search_kinds("q=identity%20provider%20policy".to_owned()).await,
        vec!["oidc_policy_invalidated"]
    );
    // Rev-1 vs rev-2 control title search matches displayed revision only.
    assert_eq!(
        search_kinds("q=Legacy%20perimeter".to_owned()).await,
        vec!["control_created"]
    );
    assert_eq!(
        search_kinds("q=Modern%20zero%20trust".to_owned()).await,
        vec!["control_revised"]
    );
    // Record IDs and event IDs match.
    assert_eq!(
        search_kinds("q=chk-alpha-99".to_owned()).await,
        vec!["review_disposition_recorded"]
    );
    let access_event_id = access_event_id.to_string();
    let (status, by_event_id) = get(
        &app,
        &format!("{ACTIVITY}?q={access_event_id}"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_event_id}");
    assert!(
        by_event_id["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["id"] == access_event_id.as_str() && e["kind"] == "access_issued"),
        "expected access_issued event {access_event_id} in {by_event_id}"
    );
    let by_control_id = search_kinds(format!("q={control_id}")).await;
    assert!(
        by_control_id.iter().any(|k| k == "control_created")
            && by_control_id.iter().any(|k| k == "control_revised"),
        "expected control events for control_id {control_id} in {by_control_id:?}"
    );
    // Latest vendor revision matches; superseded revision 1 does not.
    assert_eq!(
        search_kinds("reads=include&q=Northstar%20Cloud".to_owned()).await,
        vec!["audit_vendor_read"]
    );
    assert!(
        search_kinds("reads=include&q=Old%20Vendor%20Name".to_owned())
            .await
            .is_empty()
    );
    // Risk title, latest governance title (excluding superseded rev 1), and access change reason.
    assert_eq!(
        search_kinds("q=Unpatched%20edge".to_owned()).await,
        vec!["risk_acceptance_withdrawn", "risk_acceptance_proposed"]
    );
    assert_eq!(
        search_kinds("q=Risk%20acceptance%20withdrawn".to_owned()).await,
        vec!["risk_acceptance_withdrawn"]
    );
    assert_eq!(
        search_kinds("kind=risk_acceptance_withdrawn".to_owned()).await,
        vec!["risk_acceptance_withdrawn"]
    );
    assert_eq!(
        search_kinds("q=Clause%20Nine".to_owned()).await,
        vec!["internal_audit_created"]
    );
    assert!(
        search_kinds("q=Superseded%20audit".to_owned())
            .await
            .is_empty()
    );
    assert_eq!(
        search_kinds("q=external%20sample".to_owned()).await,
        vec!["audit_access_extended"]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_classifies_api_token_status_read_as_viewed_event() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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

    let public_id = sha256_hex(workspace.as_bytes())[..16].to_owned();
    let token_id: i64 = sqlx::query_scalar(
        "INSERT INTO api_tokens
            (workspace_id, public_id, secret_digest, name, scopes, created_by_member_id,
             expires_at, request_id)
         VALUES ($1, $2, decode(repeat('d', 64), 'hex'), 'Status monitor',
                 ARRAY['status_read'], 'owner', statement_timestamp() + interval '30 days',
                 'tok-q3')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&public_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    sqlx::query("DELETE FROM access_events WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, api_token_id, occurred_at)
         VALUES ($1, 'owner', 'api_token_created', $2, '2026-12-04T10:00:00Z'),
                ($1, 'owner', 'api_token_status_read', $2, '2026-12-04T10:05:00Z')",
    )
    .bind(&workspace)
    .bind(token_id)
    .execute(&pool)
    .await
    .unwrap();

    let (status, default_page) = get(&app, ACTIVITY, Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{default_page}");
    let default_kinds: Vec<&str> = default_page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(default_kinds, vec!["api_token_created"]);

    let (status, include_page) =
        get(&app, &format!("{ACTIVITY}?reads=include"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{include_page}");
    let include_kinds: Vec<&str> = include_page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        include_kinds,
        vec!["api_token_status_read", "api_token_created"]
    );

    let (status, only_page) = get(&app, &format!("{ACTIVITY}?reads=only"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{only_page}");
    let only_kinds: Vec<&str> = only_page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(only_kinds, vec!["api_token_status_read"]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_export_enforces_workspace_isolation_digests_notice_validation_and_secret_hygiene()
{
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let first = access::random_token().unwrap();
    let second = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, Path::new("unused"));

    // Issue a real access code and exchange it so we can prove neither secret leaks into exports.
    let issued_code =
        crate::members::codes::issue_code(&pool, &first, "owner", Role::Operator, None)
            .await
            .unwrap();
    let session_res = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code": issued_code}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session_res.status(), StatusCode::NO_CONTENT);
    let first_cookie = session_res.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let first_session_token = first_cookie.split_once('=').unwrap().1.to_owned();
    let second_cookie = sign_in(&pool, &app, &second, "owner", Role::Operator, None).await;

    sqlx::query(
        "INSERT INTO audit_engagements
            (workspace_id, id, title, period_from, period_until, reviewer_member_id,
             created_by_member_id, request_id, request_digest)
         VALUES ($1, 'eng-exp-1', 'SOC 2 Type II', '2026-01-01', '2026-12-31', 'reviewer',
                 'owner', 'eng-exp-req', decode(repeat('a', 64), 'hex'))",
    )
    .bind(&first)
    .execute(&pool)
    .await
    .unwrap();
    let vendor_id: i64 = sqlx::query_scalar(
        "INSERT INTO vendors (workspace_id, created_by_member_id, request_id)
         VALUES ($1, 'owner', 'vendor-exp-1')
         RETURNING id",
    )
    .bind(&first)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vendor_revisions
            (workspace_id, vendor_id, revision, change, name, service, owner_member_id,
             data_shared, processing_role, country, status, revised_by_member_id,
             request_id, request_digest)
         VALUES ($1, $2, 1, 'created', 'Acme Cloud', 'Hosting', 'owner',
                 'none', 'none', 'US', 'proposed', 'owner', 'vexp-1',
                 decode(repeat('5', 64), 'hex'))",
    )
    .bind(&first)
    .bind(vendor_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_events
            (workspace_id, member_id, kind, audit_engagement_id, audit_item_id, occurred_at)
         VALUES ($1, 'reviewer', 'audit_vendor_read', 'eng-exp-1', $2, '2026-12-04T10:00:00Z'),
                ($1, 'system', 'oidc_policy_invalidated', NULL, NULL, '2026-12-04T10:05:00Z')",
    )
    .bind(&first)
    .bind(vendor_id.to_string())
    .execute(&pool)
    .await
    .unwrap();

    let second_control: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
            (workspace_id, title, objective, scope, owner_member_id, applicability,
             next_review_on, created_by_member_id, request_id)
         VALUES ($1, 'Second Workspace Secret Control', 'Objective', 'Scope', 'owner',
                 'applicable', '2027-03-01', 'owner', 'second-ctl')
         RETURNING id",
    )
    .bind(&second)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, control_id, control_revision)
         VALUES ($1, 'owner', 'control_created', $2, 1)",
    )
    .bind(&second)
    .bind(second_control)
    .execute(&pool)
    .await
    .unwrap();

    // Missing/invalid format and invalid filter parameters answer 400 on /export.
    for bad_export in [
        "/api/workspace/activity/export",
        "/api/workspace/activity/export?format=xml",
        "/api/workspace/activity/export?format=csv&recordType=control&recordId=abc",
        "/api/workspace/activity/export?format=json&from=2026-12-10&to=2026-12-01",
        "/api/workspace/activity/export?format=csv&kind=not_a_real_kind",
        "/api/workspace/activity/export?format=json&recordType=governance",
    ] {
        let (status, _, body) = get_raw(&app, bad_export, Some(&first_cookie)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_export}");
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed, json!({"error": "invalid_request"}), "{bad_export}");
    }

    let expected_notice = "Recorded workspace activity for operator and auditor review. Open Compliance does not issue a compliance or certification verdict.";

    // First workspace JSON export: digest, notice, workspace isolation, and secret hygiene.
    let (status, headers, first_json_bytes) = get_raw(
        &app,
        "/api/workspace/activity/export?format=json&reads=include",
        Some(&first_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["x-content-digest"].to_str().unwrap(),
        sha256_header_digest(&first_json_bytes)
    );
    assert_eq!(
        headers["x-activity-notice"].to_str().unwrap(),
        expected_notice
    );
    let first_json_text = std::str::from_utf8(&first_json_bytes).unwrap();
    assert!(!first_json_text.contains(&issued_code));
    assert!(!first_json_text.contains(&first_session_token));
    assert!(!first_json_text.contains("Second Workspace Secret Control"));
    assert!(!first_json_text.contains(&second));
    let first_json: Value = serde_json::from_slice(&first_json_bytes).unwrap();
    assert_eq!(first_json["notice"], expected_notice);
    assert_eq!(first_json["workspaceId"], first);

    // First workspace CSV export: pure RFC 4180 14-column header, notice, digest, vendor+engagement, System actor.
    let (status, headers, first_csv_bytes) = get_raw(
        &app,
        "/api/workspace/activity/export?format=csv&reads=include",
        Some(&first_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers["x-content-digest"].to_str().unwrap(),
        sha256_header_digest(&first_csv_bytes)
    );
    assert_eq!(
        headers["x-activity-notice"].to_str().unwrap(),
        expected_notice
    );
    let first_csv = String::from_utf8(first_csv_bytes).unwrap();
    assert!(!first_csv.contains(&issued_code));
    assert!(!first_csv.contains(&first_session_token));
    assert!(!first_csv.contains("Second Workspace Secret Control"));
    let lines: Vec<&str> = first_csv.lines().collect();
    assert_eq!(
        lines[0],
        "id,recorded_at,kind,action,actor_id,actor_name,member_id,member_name,record_type,record_id,record_title,engagement_id,engagement_title,summary"
    );
    let vendor_row: Vec<&str> = lines
        .iter()
        .skip(1)
        .map(|line| line.split(',').collect::<Vec<_>>())
        .find(|row| row[2] == "audit_vendor_read")
        .unwrap_or_else(|| panic!("missing audit_vendor_read row in {first_csv}"));
    assert_eq!(vendor_row[8], "vendor");
    assert_eq!(vendor_row[9], vendor_id.to_string());
    assert_eq!(vendor_row[10], "Acme Cloud");
    assert_eq!(vendor_row[11], "eng-exp-1");
    assert_eq!(vendor_row[12], "SOC 2 Type II");

    let system_row: Vec<&str> = lines
        .iter()
        .skip(1)
        .map(|line| line.split(',').collect::<Vec<_>>())
        .find(|row| row[2] == "oidc_policy_invalidated")
        .unwrap_or_else(|| panic!("missing oidc_policy_invalidated row in {first_csv}"));
    assert_eq!(
        system_row[3],
        "Sign-in sessions ended by identity provider policy change"
    );
    assert_eq!(system_row[4], "system");
    assert_eq!(system_row[5], "System");
    assert_eq!(system_row[6], "system");
    assert_eq!(system_row[7], "System");

    // Bidirectional isolation: second workspace sees only its own data in CSV & JSON.
    for format in ["json", "csv"] {
        let (status, _, bytes) = get_raw(
            &app,
            &format!("/api/workspace/activity/export?format={format}&reads=include"),
            Some(&second_cookie),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.contains("Second Workspace Secret Control"),
            "{format}: {text}"
        );
        assert!(!text.contains("Acme Cloud"), "{format}: {text}");
        assert!(!text.contains("SOC 2 Type II"), "{format}: {text}");
        assert!(!text.contains(&first), "{format}: {text}");
    }

    // Cross-workspace recordId export returns 0 foreign events in both JSON & CSV.
    let (status, _, cross_json_bytes) = get_raw(
        &app,
        &format!(
            "/api/workspace/activity/export?format=json&recordType=control&recordId={second_control}"
        ),
        Some(&first_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cross_json: Value = serde_json::from_slice(&cross_json_bytes).unwrap();
    assert_eq!(cross_json["eventCount"], 0);
    assert_eq!(cross_json["events"].as_array().unwrap().len(), 0);

    let (status, _, cross_csv_bytes) = get_raw(
        &app,
        &format!(
            "/api/workspace/activity/export?format=csv&recordType=control&recordId={second_control}"
        ),
        Some(&first_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cross_csv = String::from_utf8(cross_csv_bytes).unwrap();
    assert_eq!(cross_csv.lines().count(), 1, "header only: {cross_csv}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_filters_and_exports_onepassword_connector_events() {
    fn kinds_of(body: &Value) -> Vec<&str> {
        body["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["kind"].as_str().unwrap())
            .collect()
    }

    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
         VALUES ($1, 'owner', 'onepassword_collected', '2026-12-04T10:00:00Z'),
                ($1, 'owner', 'onepassword_schedule_configured', '2026-12-05T11:00:00Z'),
                ($1, 'owner', 'signed_in', '2026-12-06T12:00:00Z')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    for kind in ["onepassword_collected", "onepassword_schedule_configured"] {
        let (status, page) = get(&app, &format!("{ACTIVITY}?kind={kind}"), Some(&owner)).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(kinds_of(&page), vec![kind]);
    }

    let expected = vec!["onepassword_schedule_configured", "onepassword_collected"];

    let (status, connectors) = get(
        &app,
        &format!("{ACTIVITY}?recordType=connector"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connectors}");
    assert_eq!(kinds_of(&connectors), expected);

    let (status, searched) = get(&app, &format!("{ACTIVITY}?q=1Password"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{searched}");
    assert_eq!(kinds_of(&searched), expected);

    let kinds = "onepassword_collected,onepassword_schedule_configured";
    let (status, headers, csv_bytes) = get_raw(
        &app,
        &format!("/api/workspace/activity/export?format=csv&kind={kinds}"),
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
    assert_eq!(lines.len(), 3, "header + 2 1Password rows: {csv}");
    let rows: Vec<Vec<&str>> = lines
        .iter()
        .skip(1)
        .map(|line| line.split(',').collect())
        .collect();
    let csv_kinds: Vec<&str> = rows.iter().map(|row| row[2]).collect();
    assert_eq!(csv_kinds, expected);
    for row in &rows {
        let kind = row[2];
        let action = row[3];
        assert!(action.contains("1Password"), "unexpected action: {action}");
        assert_ne!(action, "Recorded activity");
        assert_ne!(action, kind);
    }
    assert_ne!(rows[0][3], rows[1][3]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bamboohr_and_deel_activity_kinds_filter_search_and_export_cleanly() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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

    for kind in [
        "bamboohr_collected",
        "bamboohr_schedule_configured",
        "deel_collected",
        "deel_schedule_configured",
    ] {
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind)
             VALUES ($1, 'owner', $2)",
        )
        .bind(&workspace)
        .bind(kind)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Individual ?kind= filters succeed (HTTP 200, never 400).
    for kind in [
        "bamboohr_collected",
        "bamboohr_schedule_configured",
        "deel_collected",
        "deel_schedule_configured",
    ] {
        let (status, body) = get(&app, &format!("{ACTIVITY}?kind={kind}"), Some(&owner)).await;
        assert_eq!(status, StatusCode::OK, "{kind}: {body}");
        let events = body["events"].as_array().unwrap();
        assert_eq!(events.len(), 1, "{kind}: {body}");
        assert_eq!(events[0]["kind"], kind);
    }

    // ?recordType=connector includes all four BambooHR and Deel events.
    let (status, body) = get(
        &app,
        &format!("{ACTIVITY}?recordType=connector"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let connector_kinds: Vec<&str> = body["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["kind"].as_str().unwrap())
        .collect();
    for kind in [
        "bamboohr_collected",
        "bamboohr_schedule_configured",
        "deel_collected",
        "deel_schedule_configured",
    ] {
        assert!(
            connector_kinds.contains(&kind),
            "missing {kind} in recordType=connector: {connector_kinds:?}"
        );
    }

    // Free-text ?q=BambooHR and ?q=Deel find both collected and schedule events via EVENT_LABELS.
    for (query, expected) in [
        (
            "BambooHR",
            ["bamboohr_collected", "bamboohr_schedule_configured"],
        ),
        ("Deel", ["deel_collected", "deel_schedule_configured"]),
    ] {
        let (status, body) = get(&app, &format!("{ACTIVITY}?q={query}"), Some(&owner)).await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        let matched: Vec<&str> = body["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["kind"].as_str().unwrap())
            .collect();
        for kind in expected {
            assert!(
                matched.contains(&kind),
                "q={query} missed {kind}: {matched:?}"
            );
        }
    }

    // CSV export carries plain labels in the `action` column rather than "Recorded activity".
    let (status, _, bytes) = get_raw(
        &app,
        "/api/workspace/activity/export?format=csv&recordType=connector",
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let exported_csv = String::from_utf8(bytes).unwrap();
    let rows: Vec<Vec<&str>> = exported_csv
        .lines()
        .skip(1)
        .map(|line| line.split(',').collect())
        .collect();
    for (kind, label) in [
        ("bamboohr_collected", "BambooHR check run"),
        ("bamboohr_schedule_configured", "BambooHR schedule updated"),
        ("deel_collected", "Deel check run"),
        ("deel_schedule_configured", "Deel schedule updated"),
    ] {
        let row = rows
            .iter()
            .find(|cols| cols.get(2) == Some(&kind))
            .unwrap_or_else(|| panic!("missing {kind} in CSV export: {exported_csv}"));
        assert_eq!(row[3], label, "{kind}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn activity_reports_check_exception_reason_code_and_rationale() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator, None).await;
    let _owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator, None).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator, None).await;
    let other_operator = sign_in(
        &pool,
        &app,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let _other_owner = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator, None).await;

    let post_json = |path: String, cookie: String, body: Value| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(
                    Request::post(&path)
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::COOKIE, cookie)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    };

    let check_id = crate::remediation_tasks::tests::record_google_run(
        &pool,
        &workspace,
        "C09act456a",
        chrono::Utc::now() - chrono::Duration::hours(2),
        &[true, false],
        None,
    )
    .await;
    let (status, review) = get(
        &app,
        &format!("/api/checks/{check_id}/review"),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let digest = review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let expires = (chrono::Utc::now() + chrono::Duration::days(20)).to_rfc3339();
    let route = format!("/api/checks/{check_id}/exceptions");

    // 1. Propose first exception, then reject it.
    let (status, first_prop) = post_json(
        route.clone(),
        operator.clone(),
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "act456-prop-1",
            "evidenceRevisionDigest": digest,
            "ownerMemberId": "owner",
            "reasonCode": "PROPORTIONALITY_COST_VS_IMPACT",
            "reason": "Hardware token rollout outweighs single-account impact.",
            "expiresAt": expires
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first_prop}");
    let first_id = first_prop["exception"]["id"].as_str().unwrap().to_owned();

    let (status, rejected) = post_json(
        format!("{route}/{first_id}/decision"),
        approver.clone(),
        json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "act456-dec-1",
            "evidenceRevisionDigest": digest,
            "decision": "rejected",
            "reason": "Confirm compensating review cadence before approval.",
            "singleOperator": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rejected}");

    // 2. Renew on the same check with a different reason code and rationale, then approve it.
    let (status, second_prop) = post_json(
        route.clone(),
        operator.clone(),
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "act456-prop-2",
            "evidenceRevisionDigest": digest,
            "ownerMemberId": "owner",
            "reasonCode": "SHARED_CLOUD_PLATFORM_LIMITATION",
            "reason": "Provider admin tier enforces a fixed MFA boundary.",
            "renewsExceptionId": first_id,
            "expiresAt": expires
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second_prop}");
    let second_id = second_prop["exception"]["id"].as_str().unwrap().to_owned();

    let (status, approved) = post_json(
        format!("{route}/{second_id}/decision"),
        approver.clone(),
        json!({
            "workspaceId": workspace,
            "memberId": "approver",
            "requestId": "act456-dec-2",
            "evidenceRevisionDigest": digest,
            "decision": "approved",
            "reason": "Compensating weekly review documented.",
            "singleOperator": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");

    // 3. Pre-migration proposal with NULL reason_code still exposes free text cleanly.
    let legacy_check = crate::remediation_tasks::tests::record_google_run(
        &pool,
        &workspace,
        "C09act456b",
        chrono::Utc::now() - chrono::Duration::hours(1),
        &[true, false],
        None,
    )
    .await;
    let (status, legacy_review) = get(
        &app,
        &format!("/api/checks/{legacy_check}/review"),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{legacy_review}");
    let legacy_digest = legacy_review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, legacy_prop) = post_json(
        format!("/api/checks/{legacy_check}/exceptions"),
        operator.clone(),
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "act456-legacy",
            "evidenceRevisionDigest": legacy_digest,
            "ownerMemberId": "owner",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Legacy proposal recorded before reason codes existed.",
            "expiresAt": expires
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{legacy_prop}");
    let legacy_pk: i64 = legacy_prop["exception"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    sqlx::query(
        "UPDATE check_exception_proposals SET reason_code = NULL WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(legacy_pk)
    .execute(&pool)
    .await
    .unwrap();

    // 4. Another workspace records an exception with secret text that must never leak.
    let other_check = crate::remediation_tasks::tests::record_google_run(
        &pool,
        &other_workspace,
        "C09act456a",
        chrono::Utc::now() - chrono::Duration::hours(1),
        &[true, false],
        None,
    )
    .await;
    let (status, other_review) = get(
        &app,
        &format!("/api/checks/{other_check}/review"),
        Some(&other_operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{other_review}");
    let other_digest = other_review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, other_prop) = post_json(
        format!("/api/checks/{other_check}/exceptions"),
        other_operator,
        json!({
            "workspaceId": other_workspace,
            "memberId": "operator",
            "requestId": "act456-other",
            "evidenceRevisionDigest": other_digest,
            "ownerMemberId": "owner",
            "reasonCode": "INSURED_OR_CONTRACTUALLY_CAPPED",
            "reason": "Other workspace confidential rationale.",
            "expiresAt": expires
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{other_prop}");

    // Read workspace activity for check exception events (newest first).
    let (status, body) = get(
        &app,
        &format!(
            "{ACTIVITY}?kind=check_exception_proposed,check_exception_approved,check_exception_rejected"
        ),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let events = body["events"].as_array().unwrap();
    assert_eq!(events.len(), 5, "{body}");

    let proposed_for_check: Vec<&Value> = events
        .iter()
        .filter(|e| e["kind"] == "check_exception_proposed" && e["checkId"] == check_id)
        .collect();
    assert_eq!(proposed_for_check.len(), 2, "{body}");
    // Newest first: renewal, then original proposal.
    assert_eq!(
        proposed_for_check[0]["exceptionReasonCode"],
        "SHARED_CLOUD_PLATFORM_LIMITATION"
    );
    assert_eq!(
        proposed_for_check[0]["exceptionReason"],
        "Provider admin tier enforces a fixed MFA boundary."
    );
    assert_eq!(
        proposed_for_check[1]["exceptionReasonCode"],
        "PROPORTIONALITY_COST_VS_IMPACT"
    );
    assert_eq!(
        proposed_for_check[1]["exceptionReason"],
        "Hardware token rollout outweighs single-account impact."
    );

    let rejected_event = events
        .iter()
        .find(|e| e["kind"] == "check_exception_rejected" && e["auditItemId"] == first_id)
        .expect("check_exception_rejected event");
    assert_eq!(
        rejected_event["exceptionReasonCode"],
        "PROPORTIONALITY_COST_VS_IMPACT"
    );
    assert_eq!(
        rejected_event["exceptionReason"],
        "Confirm compensating review cadence before approval."
    );

    let approved_event = events
        .iter()
        .find(|e| e["kind"] == "check_exception_approved" && e["auditItemId"] == second_id)
        .expect("check_exception_approved event");
    assert_eq!(
        approved_event["exceptionReasonCode"],
        "SHARED_CLOUD_PLATFORM_LIMITATION"
    );
    assert_eq!(
        approved_event["exceptionReason"],
        "Compensating weekly review documented."
    );

    let legacy_event = events
        .iter()
        .find(|e| e["kind"] == "check_exception_proposed" && e["checkId"] == legacy_check)
        .expect("legacy check_exception_proposed event");
    assert!(
        legacy_event.get("exceptionReasonCode").is_none(),
        "NULL reason_code must be omitted: {legacy_event}"
    );
    assert_eq!(
        legacy_event["exceptionReason"],
        "Legacy proposal recorded before reason codes existed."
    );

    assert!(
        !body
            .to_string()
            .contains("Other workspace confidential rationale"),
        "foreign workspace rationale leaked: {body}"
    );

    // Search matches both the plain-English reason label and the free text.
    let (status, by_label) = get(
        &app,
        &format!("{ACTIVITY}?q=grossly%20disproportionate"),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_label}");
    let by_label_kinds: Vec<&str> = by_label["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert!(
        by_label_kinds.contains(&"check_exception_proposed")
            && by_label_kinds.contains(&"check_exception_rejected"),
        "expected label search to match proposed and rejected events: {by_label}"
    );

    let (status, by_free_text) = get(
        &app,
        &format!("{ACTIVITY}?q=Compensating%20weekly%20review"),
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_free_text}");
    assert_eq!(by_free_text["events"].as_array().unwrap().len(), 1);
    assert_eq!(
        by_free_text["events"][0]["kind"],
        "check_exception_approved"
    );

    // CSV export summary carries the plain-English reason label and free text.
    let (status, _, csv_bytes) = get_raw(
        &app,
        "/api/workspace/activity/export?format=csv&kind=check_exception_proposed,check_exception_approved",
        Some(&operator),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csv = String::from_utf8(csv_bytes).unwrap();
    assert!(
        csv.contains("Mitigation cost grossly disproportionate to low impact")
            && csv.contains("Hardware token rollout outweighs single-account impact."),
        "missing proposal reason in CSV: {csv}"
    );
    assert!(
        csv.contains("Inherent third-party cloud/SaaS platform architecture limit")
            && csv.contains("Compensating weekly review documented."),
        "missing approval reason in CSV: {csv}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_labelled_kind_can_be_inserted_under_the_installed_access_events_check() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    // Evaluate the installed kind check against every labelled kind, without copying the table:
    // the live table also requires different foreign keys and payloads for each kind, which are
    // exercised by the individual writers.
    let check: String = sqlx::query_scalar(
        "SELECT pg_get_expr(conbin, conrelid)
         FROM pg_constraint
         WHERE conrelid = 'access_events'::regclass AND conname = 'access_events_kind_check'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let kinds: Vec<_> = EVENT_LABELS.iter().map(|&(kind, _)| kind).collect();
    let refused: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT kind FROM unnest($1::text[]) AS access_events(kind) WHERE NOT ({check})"
    )))
    .bind(&kinds)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(!kinds.is_empty());
    assert!(
        refused.is_empty(),
        "labelled kinds the installed check refuses: {refused:?}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn access_events_kind_check_never_drops_earlier_kinds_across_migrations() {
    use std::borrow::Cow;
    use std::collections::BTreeSet;

    use open_compliance_core::scratch_database::ScratchDatabase;

    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(&url, "oc_access_events_kinds", |pool| async move {
        let all = &open_compliance_migrations::MIGRATOR.migrations;
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut last_defining: Option<String> = None;
        let mut applied_through = 0usize;

        for (idx, migration) in all.iter().enumerate() {
            let touches_table = migration.sql.as_str().to_ascii_lowercase().contains("access_events");
            let is_last = idx + 1 == all.len();
            if !touches_table && !is_last {
                continue;
            }
            let mut slice = sqlx::migrate::Migrator::DEFAULT;
            slice.migrations = Cow::Owned(all[..=idx].to_vec());
            slice.run(&pool).await.unwrap_or_else(|err| {
                panic!(
                    "migration {:04}_{} failed: {err}",
                    migration.version, migration.description
                )
            });
            applied_through = idx + 1;

            let constraint: Option<String> = sqlx::query_scalar(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint
                 WHERE conname = 'access_events_kind_check'",
            )
            .fetch_optional(&pool)
            .await
            .unwrap();

            match constraint {
                Some(def) => {
                    let current: BTreeSet<String> = def
                        .split('\'')
                        .skip(1)
                        .step_by(2)
                        .map(str::to_owned)
                        .collect();
                    let dropped: Vec<String> = seen.difference(&current).cloned().collect();
                    assert!(
                        dropped.is_empty(),
                        "migration {:04}_{} dropped access_events_kind_check kinds previously present in {}: {dropped:?}",
                        migration.version,
                        migration.description,
                        last_defining.as_deref().unwrap_or("an earlier migration"),
                    );
                    if current != seen {
                        last_defining =
                            Some(format!("{:04}_{}", migration.version, migration.description));
                        seen = current;
                    }
                }
                None => {
                    assert!(
                        last_defining.is_none(),
                        "migration {:04}_{} dropped access_events_kind_check completely (previously defined in {})",
                        migration.version,
                        migration.description,
                        last_defining.as_deref().unwrap_or("an earlier migration"),
                    );
                }
            }
        }

        assert_eq!(applied_through, all.len(), "every migration must be applied");
        let labelled: BTreeSet<_> = EVENT_LABELS.iter().map(|&(kind, _)| kind.to_owned()).collect();
        assert_eq!(seen, labelled, "installed activity kinds and labels differ");
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn example_role_switched_moves_out_of_default_changes_into_member_all_and_explicit_kind() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let _reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer, None).await;

    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, previous_member_id, kind)
         VALUES
           ($1, 'owner', NULL, 'example_role_switched'),
           ($1, 'reviewer', 'owner', 'example_role_switched'),
           ($1, 'owner', NULL, 'evidence_read')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO access_events
            (workspace_id, member_id, actor_member_id, kind, previous_role, role, previous_presets, presets)
         VALUES
           ($1, 'reviewer', 'owner', 'member_role_changed', 'reviewer', 'operator',
            '{}'::member_preset[], ARRAY['compliance_manager']::member_preset[])",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Default Changes view and explicit reads=exclude omit example_role_switched while keeping real changes.
    for path in [ACTIVITY, "/api/workspace/activity?reads=exclude"] {
        let (status, body) = get(&app, path, Some(&owner)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        let kinds: Vec<&str> = body["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["kind"].as_str().unwrap())
            .collect();
        assert!(
            !kinds.contains(&"example_role_switched"),
            "{path} must exclude example_role_switched: {kinds:?}"
        );
        assert!(
            kinds.contains(&"signed_in"),
            "{path} must keep ordinary workspace events: {kinds:?}"
        );
        assert!(
            kinds.contains(&"member_role_changed"),
            "{path} must keep real member_role_changed events: {kinds:?}"
        );
    }

    // Viewed-only view excludes example_role_switched (role switches are not read events).
    let (status, viewed) = get(&app, "/api/workspace/activity?reads=only", Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{viewed}");
    let viewed_kinds: Vec<&str> = viewed["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(viewed_kinds, vec!["evidence_read"]);

    // Member & sign-in, All, and explicit kind=example_role_switched all retain both role-switch events.
    for path in [
        "/api/workspace/activity?recordType=member",
        "/api/workspace/activity?reads=include",
        "/api/workspace/activity?kind=example_role_switched",
    ] {
        let (status, body) = get(&app, path, Some(&owner)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        let switches: Vec<&Value> = body["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["kind"] == "example_role_switched")
            .collect();
        assert_eq!(
            switches.len(),
            2,
            "{path} must return both example_role_switched events: {body}"
        );
    }

    // CSV export mirrors the same default vs Member & sign-in filter behavior.
    let (status, _, default_csv) = get_raw(
        &app,
        "/api/workspace/activity/export?format=csv",
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let default_csv = String::from_utf8(default_csv).unwrap();
    assert!(
        !default_csv.contains("example_role_switched"),
        "default CSV export must exclude example_role_switched: {default_csv}"
    );
    assert!(
        default_csv.contains("member_role_changed"),
        "default CSV export must keep real member_role_changed events: {default_csv}"
    );

    let (status, _, member_csv) = get_raw(
        &app,
        "/api/workspace/activity/export?format=csv&recordType=member",
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let member_csv = String::from_utf8(member_csv).unwrap();
    assert!(
        member_csv.contains("example_role_switched"),
        "member CSV export must include example_role_switched: {member_csv}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn excluded_kinds_leave_sign_ins_out_of_a_list_that_still_holds_them_by_default() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let _reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer, None).await;

    sqlx::query(
        "INSERT INTO access_events
            (workspace_id, member_id, actor_member_id, kind, previous_role, role, previous_presets, presets)
         VALUES
           ($1, 'reviewer', 'owner', 'member_role_changed', 'reviewer', 'operator',
            '{}'::member_preset[], ARRAY['compliance_manager']::member_preset[])",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let kinds = |body: &Value| -> Vec<String> {
        body["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["kind"].as_str().unwrap().to_owned())
            .collect()
    };

    let (status, all) = get(&app, ACTIVITY, Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{all}");
    assert!(
        kinds(&all).iter().any(|kind| kind == "signed_in"),
        "the Activity log keeps sign-ins: {all}"
    );

    let (status, without) = get(
        &app,
        "/api/workspace/activity?excludeKind=signed_in",
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{without}");
    let without = kinds(&without);
    assert!(
        !without.iter().any(|kind| kind == "signed_in"),
        "excludeKind=signed_in leaves sign-ins out: {without:?}"
    );
    assert!(
        without.iter().any(|kind| kind == "member_role_changed"),
        "and keeps the other events: {without:?}"
    );

    let (status, _) = get(
        &app,
        "/api/workspace/activity?excludeKind=not_a_real_event_kind",
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Only the list takes it: an export is the full record.
    let (status, _, _) = get_raw(
        &app,
        "/api/workspace/activity/export?format=csv&excludeKind=signed_in",
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn audit_feedback_events_resolve_reviewed_item_titles_and_support_search_and_export() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let other_owner = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator, None).await;

    let digest_a = format!("sha256:{}", "a".repeat(64));
    let digest_b = format!("sha256:{}", "b".repeat(64));
    let hex_c = "c".repeat(64);
    let req_digest = vec![0xabu8; 32];

    sqlx::query(
        "INSERT INTO audit_engagements
            (workspace_id, id, title, period_from, period_until, reviewer_member_id,
             created_by_member_id, request_id, request_digest)
         VALUES ($1, 'eng-fb-1', 'FY26 Audit', '2026-01-01', '2026-12-31', 'reviewer',
                 'owner', 'eng-fb-req', $2)",
    )
    .bind(&workspace)
    .bind(&req_digest)
    .execute(&pool)
    .await
    .unwrap();

    // 1. Check receipt target
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-fb-1', 'Fallback check title', 'Desc', 'org/repo', '2026-05-01', 'passed', 'Rule')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-fb-1', $2, jsonb_build_object('title', 'Production change approval #404', 'status', 'passed'))",
    )
    .bind(&workspace)
    .bind(&digest_a)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_checks
            (workspace_id, engagement_id, check_id, evidence_revision_digest, effective_on)
         VALUES ($1, 'eng-fb-1', 'chk-fb-1', $2, '2026-05-01')",
    )
    .bind(&workspace)
    .bind(&digest_a)
    .execute(&pool)
    .await
    .unwrap();

    // 2. External report target
    sqlx::query(
        "INSERT INTO external_findings
            (workspace_id, id, title, scope, created_by_member_id, tester_member_id, remediation_owner_member_id, request_id)
         VALUES ($1, 'find-fb-1', 'Annual penetration test', 'Web API', 'owner', 'tester', 'owner', 'find-fb-req')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO external_finding_reports
            (workspace_id, finding_id, id, revision_number, recorded_by_member_id, request_id,
             assessed_on, document_reference, document_digest, summary, outcome)
         VALUES ($1, 'find-fb-1', 'rep-fb-1', 1, 'tester', 'rep-fb-req',
                 '2026-05-10', 'pentest-2026.pdf', $2, 'Confirmed', 'finding_confirmed')",
    )
    .bind(&workspace)
    .bind(&digest_b)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reports (workspace_id, engagement_id, finding_id, report_id)
         VALUES ($1, 'eng-fb-1', 'find-fb-1', 'rep-fb-1')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // 3. Policy roster target
    let policy_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_policies (workspace_id, created_by_member_id, owner_member_id, request_id)
         VALUES ($1, 'owner', 'owner', 'pol-fb-req') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_revisions
            (workspace_id, policy_id, revision, title, content, created_by_member_id)
         VALUES ($1, $2, 1, 'Access Control Policy', 'Policy body', 'owner')",
    )
    .bind(&workspace)
    .bind(policy_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_reviews
            (workspace_id, policy_id, revision, decision, reason, reviewed_by_member_id, request_id)
         VALUES ($1, $2, 1, 'approved', 'Reviewed', 'approver', 'pol-rev-req')",
    )
    .bind(&workspace)
    .bind(policy_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_publications
            (workspace_id, policy_id, revision, published_by_member_id, request_id, effective_from)
         VALUES ($1, $2, 1, 'owner', 'pol-pub-req', '2026-01-01')",
    )
    .bind(&workspace)
    .bind(policy_id)
    .execute(&pool)
    .await
    .unwrap();
    let roster_id: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_policy_rosters
            (workspace_id, engagement_id, policy_id, revision, as_of_on, policy_title,
             effective_from, revision_digest, roster_digest, counts, rows, selected_by_member_id)
         VALUES ($1, 'eng-fb-1', $2, 1, '2026-06-05', 'Access Control Policy',
                 '2026-01-01', $3, $4, '{}'::jsonb, '[]'::jsonb, 'owner')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(policy_id)
    .bind(&digest_a)
    .bind(&digest_b)
    .fetch_one(&pool)
    .await
    .unwrap();

    // 4. ISO 27001 SoA target
    let soa_id: i64 = sqlx::query_scalar(
        "INSERT INTO iso27001_soa_versions
            (workspace_id, version_number, status, title, created_by_member_id, updated_by_member_id,
             approved_by_member_id, approved_at, approved_request_id, content_digest, request_id, request_digest)
         VALUES ($1, 2, 'approved', 'FY26 ISMS Scope', 'owner', 'owner',
                 'approver', '2026-06-01T00:00:00Z', 'soa-app-req', $2, 'soa-create-req', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&hex_c)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_iso27001_soa
            (workspace_id, engagement_id, soa_version_id, selected_by_member_id)
         VALUES ($1, 'eng-fb-1', $2, 'owner')",
    )
    .bind(&workspace)
    .bind(soa_id)
    .execute(&pool)
    .await
    .unwrap();

    // 5. Risk snapshot target
    let snap_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_risk_assessment_snapshots
            (workspace_id, title, captured_by_member_id, captured_on, risk_count,
             risks_snapshot, content_digest, request_id)
         VALUES ($1, 'Q2 Risk Baseline', 'owner', '2026-06-01', 0, '[]'::jsonb, $2, 'snap-fb-req')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&hex_c)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_risk_snapshots
            (workspace_id, engagement_id, snapshot_id, selected_by_member_id)
         VALUES ($1, 'eng-fb-1', $2, 'owner')",
    )
    .bind(&workspace)
    .bind(snap_id)
    .execute(&pool)
    .await
    .unwrap();

    // 6. Manual evidence target
    let control_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
            (workspace_id, title, objective, scope, owner_member_id, applicability, next_review_on, created_by_member_id, request_id)
         VALUES ($1, 'Quarterly access review', 'Objective', 'Scope', 'owner', 'applicable', '2027-03-01', 'owner', 'ctl-fb-req')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_control_revisions
            (workspace_id, control_id, revision, definition, revised_by_member_id, request_id)
         VALUES ($1, $2, 2, '{\"title\":\"Monthly access review\"}', 'owner', 'ctl-rev-fb-req')",
    )
    .bind(&workspace)
    .bind(control_id)
    .execute(&pool)
    .await
    .unwrap();
    let manual_evidence_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_manual_evidence
            (workspace_id, control_id, control_revision, title, document_reference, document_digest,
             evidence_on, submitted_by_member_id, request_id)
         VALUES ($1, $2, 2, 'Q2 access review sign-off', 'q2-access-review.pdf', $3,
                 '2026-05-15', 'owner', 'me-fb-req')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(&digest_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_manual_evidence
            (workspace_id, engagement_id, control_id, manual_evidence_id)
         VALUES ($1, 'eng-fb-1', $2, $3)",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(manual_evidence_id)
    .execute(&pool)
    .await
    .unwrap();

    // Seed a second workspace with colliding engagement, check, finding, and report IDs.
    sqlx::query(
        "INSERT INTO audit_engagements
            (workspace_id, id, title, period_from, period_until, reviewer_member_id,
             created_by_member_id, request_id, request_digest)
         VALUES ($1, 'eng-fb-1', 'Foreign Audit', '2026-01-01', '2026-12-31', 'reviewer',
                 'owner', 'other-eng-fb-req', $2)",
    )
    .bind(&other_workspace)
    .bind(&req_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-fb-1', 'Foreign fallback check title', 'Desc', 'org/other', '2026-05-01', 'passed', 'Rule')",
    )
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-fb-1', $2, jsonb_build_object('title', 'Foreign check approval #999', 'status', 'passed'))",
    )
    .bind(&other_workspace)
    .bind(&digest_a)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_checks
            (workspace_id, engagement_id, check_id, evidence_revision_digest, effective_on)
         VALUES ($1, 'eng-fb-1', 'chk-fb-1', $2, '2026-05-01')",
    )
    .bind(&other_workspace)
    .bind(&digest_a)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO external_findings
            (workspace_id, id, title, scope, created_by_member_id, tester_member_id, remediation_owner_member_id, request_id)
         VALUES ($1, 'find-fb-1', 'Foreign penetration test', 'Foreign API', 'owner', 'tester', 'owner', 'other-find-fb-req')",
    )
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO external_finding_reports
            (workspace_id, finding_id, id, revision_number, recorded_by_member_id, request_id,
             assessed_on, document_reference, document_digest, summary, outcome)
         VALUES ($1, 'find-fb-1', 'rep-fb-1', 1, 'tester', 'other-rep-fb-req',
                 '2026-05-10', 'foreign-pentest.pdf', $2, 'Confirmed', 'finding_confirmed')",
    )
    .bind(&other_workspace)
    .bind(&digest_b)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reports (workspace_id, engagement_id, finding_id, report_id)
         VALUES ($1, 'eng-fb-1', 'find-fb-1', 'rep-fb-1')",
    )
    .bind(&other_workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Insert feedback rows across all seven target types and corresponding activity events.
    let fb_check: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, check_id, evidence_revision_digest, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-fb-1', 'chk-fb-1', $2, 'follow_up', 'Please confirm approver.',
                 'reviewer', 'reviewer', 'fb-req-check', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&digest_a)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();

    let fb_report: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, finding_id, report_id, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-fb-1', 'find-fb-1', 'rep-fb-1', 'follow_up', 'Clarify scope.',
                 'reviewer', 'reviewer', 'fb-req-report', $2)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();

    let fb_manual: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, control_id, manual_evidence_id, manual_control_revision,
             manual_document_digest, kind, message, author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-fb-1', $2, $3, 2, $4, 'follow_up', 'Confirm reviewer list.',
                 'reviewer', 'reviewer', 'fb-req-manual', $5)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(manual_evidence_id)
    .bind(&digest_a)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();

    let fb_policy: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, policy_id, policy_revision, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-fb-1', $2, 1, 'follow_up', 'Check policy revision.',
                 'reviewer', 'reviewer', 'fb-req-policy', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(policy_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();

    let fb_roster: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, policy_roster_id, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-fb-1', $2, 'follow_up', 'Check roster date.',
                 'reviewer', 'reviewer', 'fb-req-roster', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(roster_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();

    let fb_soa: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, iso27001_soa_version_id, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-fb-1', $2, 'follow_up', 'Confirm Annex A.5.',
                 'reviewer', 'reviewer', 'fb-req-soa', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(soa_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();

    let fb_snap: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, risk_snapshot_id, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-fb-1', $2, 'follow_up', 'Confirm methodology.',
                 'reviewer', 'reviewer', 'fb-req-snap', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(snap_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();

    let other_fb_check: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, check_id, evidence_revision_digest, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-fb-1', 'chk-fb-1', $2, 'follow_up', 'Foreign check note.',
                 'reviewer', 'reviewer', 'other-fb-req-check', $3)
         RETURNING id",
    )
    .bind(&other_workspace)
    .bind(&digest_a)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();

    let other_fb_report: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, finding_id, report_id, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-fb-1', 'find-fb-1', 'rep-fb-1', 'follow_up', 'Foreign report note.',
                 'reviewer', 'reviewer', 'other-fb-req-report', $2)
         RETURNING id",
    )
    .bind(&other_workspace)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();

    for (kind, item_id) in [
        ("audit_feedback_recorded", fb_check),
        ("audit_feedback_read", fb_check),
        ("audit_feedback_recorded", fb_report),
        ("audit_feedback_recorded", fb_manual),
        ("audit_feedback_recorded", fb_policy),
        ("audit_feedback_recorded", fb_roster),
        ("audit_feedback_recorded", fb_soa),
        ("audit_feedback_recorded", fb_snap),
    ] {
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, audit_item_id)
             VALUES ($1, 'reviewer', $2, 'eng-fb-1', $3)",
        )
        .bind(&workspace)
        .bind(kind)
        .bind(item_id.to_string())
        .execute(&pool)
        .await
        .unwrap();
    }

    for (kind, item_id) in [
        ("audit_feedback_recorded", other_fb_check),
        ("audit_feedback_recorded", other_fb_report),
        // Points at the primary workspace's feedback row ID to guard f.workspace_id = a.workspace_id.
        ("audit_feedback_recorded", fb_check),
    ] {
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, audit_item_id)
             VALUES ($1, 'reviewer', $2, 'eng-fb-1', $3)",
        )
        .bind(&other_workspace)
        .bind(kind)
        .bind(item_id.to_string())
        .execute(&pool)
        .await
        .unwrap();
    }

    let (status, body) = get(
        &app,
        "/api/workspace/activity?kind=audit_feedback_recorded,audit_feedback_read",
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let events = body["events"].as_array().unwrap();
    assert_eq!(events.len(), 8, "{body}");
    assert!(
        !body.to_string().contains("Foreign"),
        "primary workspace activity leaked foreign feedback title: {body}"
    );

    let title_for = |kind: &str, item_id: i64| -> &str {
        let expected_id = item_id.to_string();
        events
            .iter()
            .find(|e| e["kind"] == kind && e["auditItemId"].as_str() == Some(expected_id.as_str()))
            .and_then(|e| e["auditFeedbackItemTitle"].as_str())
            .unwrap_or_else(|| {
                panic!("missing auditFeedbackItemTitle for {kind}/{item_id}: {body}")
            })
    };
    assert_eq!(
        title_for("audit_feedback_recorded", fb_check),
        "Production change approval #404"
    );
    assert_eq!(
        title_for("audit_feedback_read", fb_check),
        "Production change approval #404"
    );
    assert_eq!(
        title_for("audit_feedback_recorded", fb_report),
        "External report · Annual penetration test, revision 1"
    );
    assert_eq!(
        title_for("audit_feedback_recorded", fb_manual),
        "Manual evidence · Q2 access review sign-off, control Monthly access review, revision 2"
    );
    assert_eq!(
        title_for("audit_feedback_recorded", fb_policy),
        "Policy · Access Control Policy, version 1"
    );
    assert_eq!(
        title_for("audit_feedback_recorded", fb_roster),
        "Policy roster · Access Control Policy, version 1 (5 Jun 2026)"
    );
    assert_eq!(
        title_for("audit_feedback_recorded", fb_soa),
        "ISO 27001 Statement of Applicability · Version 2 · FY26 ISMS Scope"
    );
    assert_eq!(
        title_for("audit_feedback_recorded", fb_snap),
        "Risk assessment snapshot · Q2 Risk Baseline"
    );

    // Text search matches resolved item titles (including manual evidence) and never matches foreign workspace titles.
    for (query, expected_item_id) in [
        ("Production%20change%20approval%20%23404", fb_check),
        ("Q2%20access%20review%20sign-off", fb_manual),
    ] {
        let (status, searched) = get(
            &app,
            &format!("/api/workspace/activity?q={query}"),
            Some(&owner),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{query}: {searched}");
        let found = searched["events"].as_array().unwrap();
        assert_eq!(found.len(), 1, "{query}: {searched}");
        assert_eq!(found[0]["kind"], "audit_feedback_recorded");
        assert_eq!(
            found[0]["auditItemId"].as_str(),
            Some(expected_item_id.to_string().as_str())
        );
    }
    for foreign_query in [
        "Foreign%20check%20approval%20%23999",
        "Foreign%20penetration%20test",
    ] {
        let (status, searched) = get(
            &app,
            &format!("/api/workspace/activity?q={foreign_query}"),
            Some(&owner),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{foreign_query}: {searched}");
        assert!(
            searched["events"].as_array().unwrap().is_empty(),
            "primary workspace search matched foreign feedback title ({foreign_query}): {searched}"
        );
    }

    // CSV export summary carries every resolved item label and omits foreign workspace titles.
    let (status, _, csv_bytes) = get_raw(
        &app,
        "/api/workspace/activity/export?format=csv&kind=audit_feedback_recorded",
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csv = String::from_utf8(csv_bytes).unwrap();
    assert!(
        csv.contains("Item: Production change approval #404")
            && csv.contains("Item: External report · Annual penetration test, revision 1")
            && csv.contains(
                "Item: Manual evidence · Q2 access review sign-off, control Monthly access review, revision 2"
            )
            && csv.contains("Item: Policy · Access Control Policy, version 1")
            && csv.contains("Item: Policy roster · Access Control Policy, version 1 (5 Jun 2026)")
            && csv.contains(
                "Item: ISO 27001 Statement of Applicability · Version 2 · FY26 ISMS Scope"
            )
            && csv.contains("Item: Risk assessment snapshot · Q2 Risk Baseline"),
        "missing resolved feedback item labels in CSV: {csv}"
    );
    assert!(
        !csv.contains("Foreign"),
        "primary workspace CSV leaked foreign feedback title: {csv}"
    );

    // Second workspace resolves only its own colliding items and cannot resolve, search, or export the primary workspace's items.
    let (status, other_body) = get(
        &app,
        "/api/workspace/activity?kind=audit_feedback_recorded,audit_feedback_read",
        Some(&other_owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{other_body}");
    let other_events = other_body["events"].as_array().unwrap();
    assert_eq!(other_events.len(), 3, "{other_body}");
    let other_title_for = |item_id: i64| -> Option<&str> {
        let expected_id = item_id.to_string();
        other_events
            .iter()
            .find(|e| e["auditItemId"].as_str() == Some(expected_id.as_str()))
            .and_then(|e| e["auditFeedbackItemTitle"].as_str())
    };
    assert_eq!(
        other_title_for(other_fb_check),
        Some("Foreign check approval #999")
    );
    assert_eq!(
        other_title_for(other_fb_report),
        Some("External report · Foreign penetration test, revision 1")
    );
    assert_eq!(
        other_title_for(fb_check),
        None,
        "foreign feedback ID must not resolve across workspaces: {other_body}"
    );
    let other_body_text = other_body.to_string();
    assert!(
        !other_body_text.contains("Production change approval #404")
            && !other_body_text.contains("Annual penetration test")
            && !other_body_text.contains("Q2 access review sign-off"),
        "other workspace activity leaked primary workspace feedback title: {other_body}"
    );

    for primary_query in [
        "Production%20change%20approval%20%23404",
        "Annual%20penetration%20test",
        "Q2%20access%20review%20sign-off",
    ] {
        let (status, searched) = get(
            &app,
            &format!("/api/workspace/activity?q={primary_query}"),
            Some(&other_owner),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{primary_query}: {searched}");
        assert!(
            searched["events"].as_array().unwrap().is_empty(),
            "other workspace search matched primary workspace feedback title ({primary_query}): {searched}"
        );
    }

    let (status, _, other_csv_bytes) = get_raw(
        &app,
        "/api/workspace/activity/export?format=csv&kind=audit_feedback_recorded",
        Some(&other_owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let other_csv = String::from_utf8(other_csv_bytes).unwrap();
    assert!(
        other_csv.contains("Item: Foreign check approval #999")
            && other_csv.contains("Item: External report · Foreign penetration test, revision 1"),
        "missing resolved feedback item labels in other workspace CSV: {other_csv}"
    );
    assert!(
        !other_csv.contains("Production change approval #404")
            && !other_csv.contains("Annual penetration test")
            && !other_csv.contains("Q2 access review sign-off"),
        "other workspace CSV leaked primary workspace feedback title: {other_csv}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn audit_feedback_activity_names_every_target_kind_without_fallback() {
    use std::collections::BTreeSet;

    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let other_owner = sign_in(&pool, &app, &other_workspace, "owner", Role::Operator, None).await;

    let constraint: String = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint
         WHERE conrelid = 'audit_engagement_feedback'::regclass
           AND conname = 'audit_engagement_feedback_target_exactly_one'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let start = constraint
        .find("num_nonnulls(")
        .expect("audit_engagement_feedback_target_exactly_one must use num_nonnulls")
        + "num_nonnulls(".len();
    let end = constraint[start..]
        .find(')')
        .expect("closing paren for num_nonnulls");
    let schema_target_columns: BTreeSet<String> = constraint[start..start + end]
        .split(',')
        .map(|col| col.trim().to_owned())
        .filter(|col| !col.is_empty())
        .collect();

    let digest_a = format!("sha256:{}", "a".repeat(64));
    let digest_b = format!("sha256:{}", "b".repeat(64));
    let hex_c = "c".repeat(64);
    let hex_d = "d".repeat(64);
    let hex_e = "e".repeat(64);
    let digest_e = format!("sha256:{hex_e}");
    let req_digest = vec![0xabu8; 32];

    sqlx::query(
        "INSERT INTO audit_engagements
            (workspace_id, id, title, period_from, period_until, reviewer_member_id,
             created_by_member_id, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', 'FY26 All-Kinds Audit', '2026-01-01', '2026-12-31', 'reviewer',
                 'owner', 'eng-all-fb-req', $2)",
    )
    .bind(&workspace)
    .bind(&req_digest)
    .execute(&pool)
    .await
    .unwrap();

    // 1. Check receipt target (`check_id`)
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-all-1', 'Fallback check title', 'Desc', 'org/repo', '2026-05-01', 'passed', 'Rule')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-all-1', $2, jsonb_build_object('title', 'Production change approval #404', 'status', 'passed'))",
    )
    .bind(&workspace)
    .bind(&digest_a)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_checks
            (workspace_id, engagement_id, check_id, evidence_revision_digest, effective_on)
         VALUES ($1, 'eng-all-fb', 'chk-all-1', $2, '2026-05-01')",
    )
    .bind(&workspace)
    .bind(&digest_a)
    .execute(&pool)
    .await
    .unwrap();

    // 2. External report target (`finding_id`)
    sqlx::query(
        "INSERT INTO external_findings
            (workspace_id, id, title, scope, created_by_member_id, tester_member_id, remediation_owner_member_id, request_id)
         VALUES ($1, 'find-all-1', 'Annual penetration test', 'Web API', 'owner', 'tester', 'owner', 'find-all-req')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO external_finding_reports
            (workspace_id, finding_id, id, revision_number, recorded_by_member_id, request_id,
             assessed_on, document_reference, document_digest, summary, outcome)
         VALUES ($1, 'find-all-1', 'rep-all-1', 1, 'tester', 'rep-all-req',
                 '2026-05-10', 'pentest-2026.pdf', $2, 'Confirmed', 'finding_confirmed')",
    )
    .bind(&workspace)
    .bind(&digest_b)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_reports (workspace_id, engagement_id, finding_id, report_id)
         VALUES ($1, 'eng-all-fb', 'find-all-1', 'rep-all-1')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // 3 & 4. Policy and policy roster targets (`policy_id`, `policy_roster_id`)
    let policy_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_policies (workspace_id, created_by_member_id, owner_member_id, request_id)
         VALUES ($1, 'owner', 'owner', 'pol-all-req') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_revisions
            (workspace_id, policy_id, revision, title, content, created_by_member_id)
         VALUES ($1, $2, 1, 'Access Control Policy', 'Policy body', 'owner')",
    )
    .bind(&workspace)
    .bind(policy_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_reviews
            (workspace_id, policy_id, revision, decision, reason, reviewed_by_member_id, request_id)
         VALUES ($1, $2, 1, 'approved', 'Reviewed', 'approver', 'pol-all-rev-req')",
    )
    .bind(&workspace)
    .bind(policy_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_policy_publications
            (workspace_id, policy_id, revision, published_by_member_id, request_id, effective_from)
         VALUES ($1, $2, 1, 'owner', 'pol-all-pub-req', '2026-01-01')",
    )
    .bind(&workspace)
    .bind(policy_id)
    .execute(&pool)
    .await
    .unwrap();
    let roster_id: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_policy_rosters
            (workspace_id, engagement_id, policy_id, revision, as_of_on, policy_title,
             effective_from, revision_digest, roster_digest, counts, rows, selected_by_member_id)
         VALUES ($1, 'eng-all-fb', $2, 1, '2026-06-05', 'Access Control Policy',
                 '2026-01-01', $3, $4, '{}'::jsonb, '[]'::jsonb, 'owner')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(policy_id)
    .bind(&digest_a)
    .bind(&digest_b)
    .fetch_one(&pool)
    .await
    .unwrap();

    // 5. ISO 27001 SoA target (`iso27001_soa_version_id`)
    let soa_id: i64 = sqlx::query_scalar(
        "INSERT INTO iso27001_soa_versions
            (workspace_id, version_number, status, title, created_by_member_id, updated_by_member_id,
             approved_by_member_id, approved_at, approved_request_id, content_digest, request_id, request_digest)
         VALUES ($1, 2, 'approved', 'FY26 ISMS Scope', 'owner', 'owner',
                 'approver', '2026-06-01T00:00:00Z', 'soa-all-app-req', $2, 'soa-all-create-req', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&hex_c)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_iso27001_soa
            (workspace_id, engagement_id, soa_version_id, selected_by_member_id)
         VALUES ($1, 'eng-all-fb', $2, 'owner')",
    )
    .bind(&workspace)
    .bind(soa_id)
    .execute(&pool)
    .await
    .unwrap();

    // 6. Risk assessment snapshot target (`risk_snapshot_id`)
    let snap_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_risk_assessment_snapshots
            (workspace_id, title, captured_by_member_id, captured_on, risk_count,
             risks_snapshot, content_digest, request_id)
         VALUES ($1, 'Q2 Risk Baseline', 'owner', '2026-06-01', 0, '[]'::jsonb, $2, 'snap-all-req')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&hex_c)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_risk_snapshots
            (workspace_id, engagement_id, snapshot_id, selected_by_member_id)
         VALUES ($1, 'eng-all-fb', $2, 'owner')",
    )
    .bind(&workspace)
    .bind(snap_id)
    .execute(&pool)
    .await
    .unwrap();

    // 7 & 8. Control (rev 2) and manual evidence targets (`pinned_control_id`, `manual_evidence_id`)
    let control_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_controls
            (workspace_id, title, objective, scope, owner_member_id, applicability, next_review_on, created_by_member_id, request_id)
         VALUES ($1, 'Quarterly access review', 'Objective', 'Scope', 'owner', 'applicable', '2027-03-01', 'owner', 'ctl-all-req')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_control_revisions
            (workspace_id, control_id, revision, definition, revised_by_member_id, request_id)
         VALUES ($1, $2, 2, '{\"title\":\"Monthly access review\"}', 'owner', 'ctl-all-rev-req')",
    )
    .bind(&workspace)
    .bind(control_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_controls
            (workspace_id, engagement_id, control_id, control_revision, selected_by_member_id)
         VALUES ($1, 'eng-all-fb', $2, 2, 'owner')",
    )
    .bind(&workspace)
    .bind(control_id)
    .execute(&pool)
    .await
    .unwrap();
    let manual_evidence_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_manual_evidence
            (workspace_id, control_id, control_revision, title, document_reference, document_digest,
             evidence_on, submitted_by_member_id, request_id)
         VALUES ($1, $2, 2, 'Q2 access review sign-off', 'q2-access-review.pdf', $3,
                 '2026-05-15', 'owner', 'me-all-req')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(&digest_a)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_manual_evidence
            (workspace_id, engagement_id, control_id, manual_evidence_id)
         VALUES ($1, 'eng-all-fb', $2, $3)",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(manual_evidence_id)
    .execute(&pool)
    .await
    .unwrap();

    // 9. Document version targets (`document_id`): both control document pin and evidence-request upload
    let pin_doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'SOC 2 Bridge Letter', 'internal', 'owner', 'owner', 'doc-pin-all-req')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id, document_id, version, content_digest, size_bytes, content_type,
             file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 128, 'application/pdf', 'bridge-letter.pdf', 'owner', 'doc-pin-v1-req')",
    )
    .bind(&workspace)
    .bind(pin_doc_id)
    .bind(&hex_d)
    .execute(&pool)
    .await
    .unwrap();
    let pin_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_document_pins
            (workspace_id, control_id, control_revision, document_id, document_version,
             content_digest, evidence_on, pinned_by_member_id, request_id)
         VALUES ($1, $2, 2, $3, 1, $4, '2026-05-18', 'owner', 'pin-all-req')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(pin_doc_id)
    .bind(&hex_d)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_document_versions
            (workspace_id, engagement_id, control_id, pin_id, document_id, document_version,
             content_digest, evidence_on)
         VALUES ($1, 'eng-all-fb', $2, $3, $4, 1, $5, '2026-05-18')",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(pin_id)
    .bind(pin_doc_id)
    .bind(&hex_d)
    .execute(&pool)
    .await
    .unwrap();

    let upload_doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Q2 Change Ticket Export', 'confidential', 'owner', 'owner', 'doc-up-all-req')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id, document_id, version, content_digest, size_bytes, content_type,
             file_name, uploaded_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 256, 'application/pdf', 'change-tickets.pdf', 'owner', 'doc-up-v1-req')",
    )
    .bind(&workspace)
    .bind(upload_doc_id)
    .bind(&hex_e)
    .execute(&pool)
    .await
    .unwrap();
    let evidence_request_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_evidence_requests
            (workspace_id, control_id, control_revision, assignee_member_id, prompt, due_on,
             requested_by_member_id, request_id)
         VALUES ($1, $2, 2, 'owner', 'Upload Q2 change ticket export', '2026-06-30',
                 'owner', 'er-all-req')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(control_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_request_submissions
            (workspace_id, control_id, evidence_request_id, attempt, control_revision,
             document_id, document_version, content_digest, title, document_reference,
             document_digest, evidence_on, submitted_by_member_id, request_id, request_digest)
         VALUES ($1, $2, $3, 1, 2, $4, 1, $5, 'Q2 Change Ticket Export', 'change-tickets.pdf',
                 $6, '2026-05-20', 'owner', 'er-sub-all-req', $7)",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(evidence_request_id)
    .bind(upload_doc_id)
    .bind(&hex_e)
    .bind(&digest_e)
    .bind(&req_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_document_versions
            (workspace_id, engagement_id, control_id, evidence_request_id, submission_attempt,
             document_id, document_version, content_digest, evidence_on)
         VALUES ($1, 'eng-all-fb', $2, $3, 1, $4, 1, $5, '2026-05-20')",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(evidence_request_id)
    .bind(upload_doc_id)
    .bind(&hex_e)
    .execute(&pool)
    .await
    .unwrap();

    // 10. Risk revision target (`risk_id`)
    let risk_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_risks
            (workspace_id, title, risk_statement, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Initial key risk', 'Initial statement', 'owner', 'owner', 'risk-all-req')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_risk_revisions
            (workspace_id, risk_id, revision, title, risk_statement, owner_member_id,
             revised_by_member_id, request_id)
         VALUES ($1, $2, 2, 'Third-party key leakage', 'Revised statement', 'owner',
                 'owner', 'risk-all-rev-req')",
    )
    .bind(&workspace)
    .bind(risk_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_risks (workspace_id, engagement_id, risk_id, risk_revision)
         VALUES ($1, 'eng-all-fb', $2, 2)",
    )
    .bind(&workspace)
    .bind(risk_id)
    .execute(&pool)
    .await
    .unwrap();

    // 11. Applicability statement target (`applicability_statement_id`)
    let statement_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_applicability_statements
            (workspace_id, title, created_by_member_id, request_id)
         VALUES ($1, 'FY26 SOC 2 Applicability', 'owner', 'stmt-all-req')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_applicability_statements
            (workspace_id, engagement_id, statement_id)
         VALUES ($1, 'eng-all-fb', $2)",
    )
    .bind(&workspace)
    .bind(statement_id)
    .execute(&pool)
    .await
    .unwrap();

    // 12. Prowler evidence target (`prowler_evidence_id`)
    let prowler_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_prowler_evidence
            (workspace_id, control_id, control_revision, scanner_version, account_id, check_id,
             resource_id, observed_at, source_digest, reported_verdict, reported_coverage,
             submitted_by_member_id, request_id)
         VALUES ($1, $2, 2, '5.53.0', '123456789012', 's3_account_level_public_access_blocks',
                 'arn:aws:s3:us-east-1:123456789012:account', '2026-05-01T00:00:00Z', $3,
                 'pass', 'complete', 'owner', 'prowler-all-req')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(&digest_b)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_engagement_prowler_evidence
            (workspace_id, engagement_id, control_id, prowler_evidence_id, control_revision, evidence)
         VALUES ($1, 'eng-all-fb', $2, $3, 2,
                 jsonb_build_object(
                     'id', $3::text,
                     'controlRevision', 2,
                     'checkId', 's3_account_level_public_access_blocks'
                 ))",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(prowler_id)
    .execute(&pool)
    .await
    .unwrap();

    // Insert one feedback row per target kind (12 schema target columns, 13 rows covering both document pin and upload).
    let fb_check: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, check_id, evidence_revision_digest, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', 'chk-all-1', $2, 'follow_up', 'Check note.',
                 'reviewer', 'reviewer', 'fb-all-check', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&digest_a)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    let fb_report: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, finding_id, report_id, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', 'find-all-1', 'rep-all-1', 'follow_up', 'Report note.',
                 'reviewer', 'reviewer', 'fb-all-report', $2)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    let fb_manual: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, control_id, manual_evidence_id, manual_control_revision,
             manual_document_digest, kind, message, author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', $2, $3, 2, $4, 'follow_up', 'Manual note.',
                 'reviewer', 'reviewer', 'fb-all-manual', $5)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(manual_evidence_id)
    .bind(&digest_a)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    let fb_policy: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, policy_id, policy_revision, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', $2, 1, 'follow_up', 'Policy note.',
                 'reviewer', 'reviewer', 'fb-all-policy', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(policy_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    let fb_roster: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, policy_roster_id, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', $2, 'follow_up', 'Roster note.',
                 'reviewer', 'reviewer', 'fb-all-roster', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(roster_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    let fb_soa: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, iso27001_soa_version_id, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', $2, 'follow_up', 'SoA note.',
                 'reviewer', 'reviewer', 'fb-all-soa', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(soa_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    let fb_snap: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, risk_snapshot_id, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', $2, 'follow_up', 'Snapshot note.',
                 'reviewer', 'reviewer', 'fb-all-snap', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(snap_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    let fb_doc_pin: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, document_id, document_version, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', $2, 1, 'follow_up', 'Document pin note.',
                 'reviewer', 'reviewer', 'fb-all-doc-pin', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(pin_doc_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    let fb_doc_upload: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, document_id, document_version, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', $2, 1, 'follow_up', 'Evidence upload note.',
                 'reviewer', 'reviewer', 'fb-all-doc-upload', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(upload_doc_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    let fb_control: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, pinned_control_id, pinned_control_revision, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', $2, 2, 'follow_up', 'Pinned control note.',
                 'reviewer', 'reviewer', 'fb-all-control', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    let fb_risk: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, risk_id, risk_revision, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', $2, 2, 'follow_up', 'Pinned risk note.',
                 'reviewer', 'reviewer', 'fb-all-risk', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(risk_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    let fb_statement: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, applicability_statement_id, kind, message,
             author_member_id, author_role, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', $2, 'follow_up', 'Statement note.',
                 'reviewer', 'reviewer', 'fb-all-stmt', $3)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(statement_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    let fb_prowler: i64 = sqlx::query_scalar(
        "INSERT INTO audit_engagement_feedback
            (workspace_id, engagement_id, prowler_control_id, prowler_evidence_id,
             prowler_control_revision, kind, message, author_member_id, author_role,
             request_id, request_digest)
         VALUES ($1, 'eng-all-fb', $2, $3, 2, 'follow_up', 'Prowler note.',
                 'reviewer', 'reviewer', 'fb-all-prowler', $4)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(control_id)
    .bind(prowler_id)
    .bind(&req_digest)
    .fetch_one(&pool)
    .await
    .unwrap();

    let expected_cases = [
        (
            "check_id",
            "audit_feedback_recorded",
            fb_check,
            "Production change approval #404",
        ),
        (
            "finding_id",
            "audit_feedback_recorded",
            fb_report,
            "External report · Annual penetration test, revision 1",
        ),
        (
            "manual_evidence_id",
            "audit_feedback_recorded",
            fb_manual,
            "Manual evidence · Q2 access review sign-off, control Monthly access review, revision 2",
        ),
        (
            "policy_id",
            "audit_feedback_recorded",
            fb_policy,
            "Policy · Access Control Policy, version 1",
        ),
        (
            "policy_roster_id",
            "audit_feedback_recorded",
            fb_roster,
            "Policy roster · Access Control Policy, version 1 (5 Jun 2026)",
        ),
        (
            "iso27001_soa_version_id",
            "audit_feedback_recorded",
            fb_soa,
            "ISO 27001 Statement of Applicability · Version 2 · FY26 ISMS Scope",
        ),
        (
            "risk_snapshot_id",
            "audit_feedback_recorded",
            fb_snap,
            "Risk assessment snapshot · Q2 Risk Baseline",
        ),
        (
            "document_id",
            "audit_feedback_recorded",
            fb_doc_pin,
            "Document · SOC 2 Bridge Letter, version 1",
        ),
        (
            "document_id",
            "audit_feedback_recorded",
            fb_doc_upload,
            "Evidence upload · Q2 Change Ticket Export, version 1",
        ),
        (
            "pinned_control_id",
            "audit_feedback_recorded",
            fb_control,
            "Control · Monthly access review, revision 2",
        ),
        (
            "pinned_control_id",
            "audit_feedback_read",
            fb_control,
            "Control · Monthly access review, revision 2",
        ),
        (
            "risk_id",
            "audit_feedback_recorded",
            fb_risk,
            "Risk · Third-party key leakage, revision 2",
        ),
        (
            "applicability_statement_id",
            "audit_feedback_recorded",
            fb_statement,
            "Applicability statement · FY26 SOC 2 Applicability",
        ),
        (
            "prowler_evidence_id",
            "audit_feedback_recorded",
            fb_prowler,
            "Prowler · s3_account_level_public_access_blocks",
        ),
    ];

    let covered_target_columns: BTreeSet<String> = expected_cases
        .iter()
        .map(|(col, _, _, _)| (*col).to_owned())
        .collect();
    assert_eq!(
        covered_target_columns, schema_target_columns,
        "every target column in audit_engagement_feedback_target_exactly_one must be explicitly named in workspace_activity and covered by this test"
    );

    for (_, event_kind, item_id, _) in expected_cases {
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, audit_item_id)
             VALUES ($1, 'reviewer', $2, 'eng-all-fb', $3)",
        )
        .bind(&workspace)
        .bind(event_kind)
        .bind(item_id.to_string())
        .execute(&pool)
        .await
        .unwrap();
    }

    // Cross-workspace guard: pointing at primary workspace's new feedback ID must resolve to null.
    sqlx::query(
        "INSERT INTO audit_engagements
            (workspace_id, id, title, period_from, period_until, reviewer_member_id,
             created_by_member_id, request_id, request_digest)
         VALUES ($1, 'eng-all-fb', 'Other Audit', '2026-01-01', '2026-12-31', 'reviewer',
                 'owner', 'other-eng-all-fb-req', $2)",
    )
    .bind(&other_workspace)
    .bind(&req_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_engagement_id, audit_item_id)
         VALUES ($1, 'reviewer', 'audit_feedback_recorded', 'eng-all-fb', $2)",
    )
    .bind(&other_workspace)
    .bind(fb_control.to_string())
    .execute(&pool)
    .await
    .unwrap();

    let (status, body) = get(
        &app,
        "/api/workspace/activity?kind=audit_feedback_recorded,audit_feedback_read",
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let events = body["events"].as_array().unwrap();
    assert_eq!(events.len(), expected_cases.len(), "{body}");

    for (column, event_kind, item_id, expected_title) in expected_cases {
        let expected_id = item_id.to_string();
        let actual = events
            .iter()
            .find(|e| {
                e["kind"] == event_kind && e["auditItemId"].as_str() == Some(expected_id.as_str())
            })
            .and_then(|e| e["auditFeedbackItemTitle"].as_str());
        assert_eq!(
            actual,
            Some(expected_title),
            "target column `{column}` ({event_kind}/{item_id}) resolved wrong auditFeedbackItemTitle: {body}"
        );
    }

    // Text search matches the new target kinds' resolved titles.
    for (query, expected_item_id) in [
        ("SOC%202%20Bridge%20Letter", fb_doc_pin),
        ("Q2%20Change%20Ticket%20Export", fb_doc_upload),
        ("Third-party%20key%20leakage", fb_risk),
        ("FY26%20SOC%202%20Applicability", fb_statement),
        ("s3_account_level_public_access_blocks", fb_prowler),
    ] {
        let (status, searched) = get(
            &app,
            &format!("/api/workspace/activity?q={query}"),
            Some(&owner),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{query}: {searched}");
        let found = searched["events"].as_array().unwrap();
        assert_eq!(found.len(), 1, "{query}: {searched}");
        assert_eq!(
            found[0]["auditItemId"].as_str(),
            Some(expected_item_id.to_string().as_str())
        );
    }

    // CSV export includes every resolved title across all target kinds.
    let (status, _, csv_bytes) = get_raw(
        &app,
        "/api/workspace/activity/export?format=csv&kind=audit_feedback_recorded",
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csv = String::from_utf8(csv_bytes).unwrap();
    for (column, event_kind, _, expected_title) in expected_cases {
        if event_kind == "audit_feedback_recorded" {
            assert!(
                csv.contains(&format!("Item: {expected_title}")),
                "CSV export missing label for `{column}` (`Item: {expected_title}`): {csv}"
            );
        }
    }

    // Foreign workspace does not resolve primary workspace's feedback item title.
    let (status, other_body) = get(
        &app,
        "/api/workspace/activity?kind=audit_feedback_recorded",
        Some(&other_owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{other_body}");
    let other_events = other_body["events"].as_array().unwrap();
    assert_eq!(other_events.len(), 1, "{other_body}");
    assert!(
        other_events[0]["auditFeedbackItemTitle"].is_null(),
        "foreign workspace must not resolve primary workspace feedback title: {other_body}"
    );
    assert!(
        !other_body.to_string().contains("Monthly access review"),
        "foreign workspace activity leaked primary control title: {other_body}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn email_domain_updated_is_filterable_searchable_and_exported_with_plain_label() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
        "INSERT INTO access_events (workspace_id, member_id, kind)
         VALUES ($1, 'owner', 'email_domain_added'),
                ($1, 'owner', 'email_domain_updated'),
                ($1, 'owner', 'email_domain_removed')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Filter by explicit ?kind=email_domain_updated.
    let (status, by_kind) = get(
        &app,
        &format!("{ACTIVITY}?kind=email_domain_updated"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_kind}");
    let events = by_kind["events"].as_array().unwrap();
    assert_eq!(events.len(), 1, "{by_kind}");
    assert_eq!(events[0]["kind"], "email_domain_updated");

    // Included in ?recordType=connector alongside sibling email_domain_* events.
    let (status, by_type) = get(
        &app,
        &format!("{ACTIVITY}?recordType=connector"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_type}");
    let connector_kinds: Vec<&str> = by_type["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["kind"].as_str().unwrap())
        .collect();
    assert!(
        connector_kinds.contains(&"email_domain_updated"),
        "missing email_domain_updated in recordType=connector: {connector_kinds:?}"
    );

    // Searchable via plain label ?q=Email%20domain%20updated.
    let (status, by_search) = get(
        &app,
        &format!("{ACTIVITY}?q=Email%20domain%20updated"),
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_search}");
    let matched: Vec<&str> = by_search["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["kind"].as_str().unwrap())
        .collect();
    assert_eq!(matched, vec!["email_domain_updated"]);

    // CSV export carries the plain label in the action column.
    let (status, _, bytes) = get_raw(
        &app,
        "/api/workspace/activity/export?format=csv&recordType=connector",
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let exported_csv = String::from_utf8(bytes).unwrap();
    let row = exported_csv
        .lines()
        .skip(1)
        .map(|line| line.split(',').collect::<Vec<_>>())
        .find(|cols| cols.get(2) == Some(&"email_domain_updated"))
        .unwrap_or_else(|| panic!("missing email_domain_updated in CSV export: {exported_csv}"));
    assert_eq!(row[3], "Email domain updated");

    // JSON export includes the filtered event.
    let (status, _, json_bytes) = get_raw(
        &app,
        "/api/workspace/activity/export?format=json&kind=email_domain_updated",
        Some(&owner),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let exported_json: Value = serde_json::from_slice(&json_bytes).unwrap();
    assert_eq!(exported_json["eventCount"], 1);
    assert_eq!(exported_json["events"][0]["kind"], "email_domain_updated");
}
