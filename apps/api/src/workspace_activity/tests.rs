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

    // A link to one event finds it wherever it stands in the list, and never another workspace's.
    let linked = page["events"][2]["id"].as_str().unwrap();
    let (status, one) = get(&app, &format!("{ACTIVITY}?id={linked}"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{one}");
    assert_eq!(one["events"], json!([page["events"][2]]));
    assert_eq!(one["events"][0]["role"], "tester");
    let foreign: i64 = sqlx::query_scalar(
        "INSERT INTO access_events (workspace_id, member_id, kind) VALUES ($1, 'shared', 'signed_out') RETURNING id",
    )
    .bind(&other_workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, none) = get(&app, &format!("{ACTIVITY}?id={foreign}"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{none}");
    assert_eq!(none["events"], json!([]));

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
                        "expectedUpdatedAt": null,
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
    // A recorded value this server does not know marks its own event and leaves the page readable.
    sqlx::query(
        "INSERT INTO access_events
            (workspace_id,member_id,kind,test_rule_id,test_setting,test_setting_before,test_setting_after)
         VALUES ($1,'owner','test_setting_changed','example.rule','limit','{\"state\":\"from_a_newer_version\"}','{\"state\":\"unset\"}')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let kinds = "test_setting_changed,sign_in_throttled,oidc_policy_invalidated,trust_center_document_published,trust_center_document_updated,trust_center_document_withdrawn,trust_center_settings_updated";
    let (status, page) = get(&app, &format!("{ACTIVITY}?kind={kinds}"), Some(&owner)).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let events = page["events"].as_array().unwrap();
    assert_eq!(events.len(), 8);
    assert_eq!(events[0]["kind"], "test_setting_changed");
    assert_eq!(events[0]["detailsUnreadable"], true, "{page}");
    assert_eq!(events[0]["member"]["id"], "owner");
    assert!(events[1].get("detailsUnreadable").is_none(), "{page}");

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
        "\u{feff}id,recorded_at,kind,action,actor_id,actor_name,member_id,member_name,record_type,record_id,record_title,engagement_id,engagement_title,summary"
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
