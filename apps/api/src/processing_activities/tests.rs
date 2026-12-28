use std::path::Path;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    config::DueSoonWindow,
    control_register::{
        PAGE_SIZE,
        tests::{ORIGIN, call, sign_in},
    },
};

const ACTIVITIES: &str = "/api/processing-activities";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
}

fn router(pool: &PgPool) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

async fn fixture(due_soon_days: Option<u16>) -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let app = match due_soon_days {
        Some(days) => router(&pool).layer(Extension(DueSoonWindow::of(days))),
        None => router(&pool),
    };
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'priya', 'Priya Shah') ON CONFLICT DO NOTHING",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    Fixture {
        pool,
        app,
        workspace,
        operator,
    }
}

async fn raw_request(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, header::HeaderMap, Vec<u8>) {
    let mut request = Request::builder().method(method.clone()).uri(path);
    if method != Method::GET {
        request = request.header(header::ORIGIN, ORIGIN);
    }
    if body.is_some() {
        request = request.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(
            request
                .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

impl Fixture {
    fn activity_body(&self, request_id: &str, name: &str, role: &str) -> Value {
        json!({
            "workspaceId": self.workspace,
            "memberId": "priya",
            "requestId": request_id,
            "name": name,
            "purpose": "Process customer account and subscription records",
            "role": role,
            "legalBasis": "contract",
            "categoriesOfDataSubjects": ["Customers", "Account admins"],
            "categoriesOfPersonalData": ["Email", "Name", "Billing address"],
            "specialCategories": false,
            "largeScale": false,
            "recipients": ["Finance team", "Billing provider"],
            "thirdCountryTransfers": "United States",
            "transferSafeguard": "EU Standard Contractual Clauses",
            "retentionPeriod": "3 years after contract end",
            "ownerMemberId": "priya",
            "reviewIntervalDays": 365
        })
    }

    async fn create_vendor(&self, req: &str, name: &str) -> String {
        let (status, body) = call(
            &self.app,
            "/api/vendors",
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "priya",
                "requestId": req,
                "name": name,
                "service": "Hosted cloud infrastructure",
                "ownerMemberId": "priya",
                "dataShared": "personal",
                "processingRole": "processor",
                "country": "Ireland"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["vendor"]["id"].as_str().unwrap().to_owned()
    }

    async fn create_gdpr_engagement(
        &self,
        req: &str,
        reviewer_id: &str,
        vendor_id: &str,
        release: bool,
    ) -> String {
        let (status, body) = call(
            &self.app,
            "/api/audit-engagements",
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "priya",
                "requestId": req,
                "title": "Annual GDPR Article 30 Review",
                "assuranceType": "gdpr_review",
                "reviewerMemberId": reviewer_id,
                "periodFrom": "2026-01-01",
                "periodUntil": "2026-12-31",
                "accessStartsOn": "2026-01-01",
                "accessEndsOn": "2099-12-31",
                "selections": [],
                "vendorIds": [vendor_id]
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let engagement_id = body["id"].as_str().unwrap().to_owned();
        if release {
            let (rel_status, rel_body) = call(
                &self.app,
                &format!("/api/audit-engagements/{engagement_id}/release"),
                Some(&self.operator),
                Some(json!({
                    "workspaceId": self.workspace,
                    "memberId": "priya"
                })),
            )
            .await;
            assert_eq!(rel_status, StatusCode::OK, "{rel_body}");
        }
        engagement_id
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn permission_and_cross_workspace_boundaries() {
    let f = fixture(None).await;
    let other = fixture(None).await;

    let vendor_id = f.create_vendor("pv-1", "Workspace A Vendor").await;
    let body = f.activity_body("perm-a1", "Workspace A Activity", "controller");
    let (st, created) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED);
    let act_id = created["activity"]["id"].as_str().unwrap().to_owned();

    let (st, exp) = call(
        &f.app,
        "/api/processing-activities/exports",
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "perm-exp-1",
            "role": "controller",
            "format": "json"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let exp_id = exp["export"]["id"].as_str().unwrap().to_owned();

    // A page number reaches the same records as the cursor, only this workspace's, and never both at once.
    for number in 0..PAGE_SIZE {
        let body = f.activity_body(&format!("perm-p{number}"), "Paged", "controller");
        let (st, _) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
        assert_eq!(st, StatusCode::CREATED);
    }
    let read = |query: String| {
        let (app, operator) = (f.app.clone(), f.operator.clone());
        async move { call(&app, &format!("{ACTIVITIES}{query}"), Some(&operator), None).await }
    };
    let (_, first) = read(String::new()).await;
    let cursor = first["nextBefore"].as_str().unwrap();
    let (_, second) = read("?page=2".to_owned()).await;
    assert_eq!(second["activities"].as_array().unwrap().len(), 1);
    assert_eq!(second["activities"][0]["id"], act_id.as_str());
    assert_eq!(second, read(format!("?before={cursor}")).await.1);
    for refused in [format!("?before={cursor}&page=2"), "?page=0".to_owned()] {
        assert_eq!(read(refused).await.0, StatusCode::BAD_REQUEST);
    }

    let participant = sign_in(&f.pool, &f.app, &f.workspace, "marco", Role::Participant).await;
    let tester = sign_in(&f.pool, &f.app, &f.workspace, "lena", Role::Tester).await;
    let reviewer = sign_in(&f.pool, &f.app, &f.workspace, "daniel", Role::Reviewer).await;

    // 1. Unauthenticated caller gets 401.
    let (st, _) = call(&f.app, ACTIVITIES, None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. Participant, tester, and reviewer cannot read the register or exports directly (403 role_not_allowed).
    for (label, cookie) in [
        ("participant", &participant),
        ("tester", &tester),
        ("reviewer", &reviewer),
    ] {
        for path in [
            ACTIVITIES.to_owned(),
            format!("{ACTIVITIES}/{act_id}"),
            format!("{ACTIVITIES}/{act_id}/revisions"),
            "/api/processing-activities/export?role=controller&format=json".to_owned(),
            "/api/processing-activities/exports".to_owned(),
            format!("/api/processing-activities/exports/{exp_id}/download"),
        ] {
            let (st, resp) = call(&f.app, &path, Some(cookie), None).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{label} on {path}: {resp}");
            assert_eq!(resp["error"], "role_not_allowed");
        }
    }

    // 3. Cross-workspace operator gets 404 with byte-identical body to missing record.
    for (cross_path, missing_path) in [
        (
            format!("{ACTIVITIES}/{act_id}"),
            format!("{ACTIVITIES}/9999999"),
        ),
        (
            format!("{ACTIVITIES}/{act_id}/revisions"),
            format!("{ACTIVITIES}/9999999/revisions"),
        ),
        (
            format!("/api/processing-activities/exports/{exp_id}/download"),
            "/api/processing-activities/exports/9999999/download".to_owned(),
        ),
    ] {
        let (s_cross, _, b_cross) = raw_request(
            &other.app,
            Method::GET,
            &cross_path,
            Some(&other.operator),
            None,
        )
        .await;
        let (s_miss, _, b_miss) = raw_request(
            &other.app,
            Method::GET,
            &missing_path,
            Some(&other.operator),
            None,
        )
        .await;
        assert_eq!(s_cross, StatusCode::NOT_FOUND, "{cross_path}");
        assert_eq!(s_miss, StatusCode::NOT_FOUND, "{missing_path}");
        assert_eq!(
            b_cross, b_miss,
            "cross-workspace 404 body differed on {cross_path}"
        );
    }

    // 4. Draft (unreleased) engagement is invisible to reviewer (404), and closed engagement
    //    refuses new export selection (409 engagement_closed).
    let draft_eng = f
        .create_gdpr_engagement("draft-eng", "daniel", &vendor_id, false)
        .await;
    let (st, _) = call(
        &f.app,
        &format!("/api/audit-engagements/{draft_eng}/processing-activity-exports"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "exportId": exp_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st_draft, _, b_draft) = raw_request(
        &f.app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{draft_eng}/processing-activity-exports/{exp_id}/download"
        ),
        Some(&reviewer),
        None,
    )
    .await;
    let (st_miss, _, b_miss) = raw_request(
        &f.app,
        Method::GET,
        &format!(
            "/api/audit-engagements/missing-eng/processing-activity-exports/{exp_id}/download"
        ),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st_draft, StatusCode::NOT_FOUND);
    assert_eq!(st_miss, StatusCode::NOT_FOUND);
    assert_eq!(b_draft, b_miss);

    // Revoke engagement -> selecting another export returns 409 engagement_closed.
    let (st, _) = call(
        &f.app,
        &format!("/api/audit-engagements/{draft_eng}/revoke"),
        Some(&f.operator),
        Some(json!({ "workspaceId": f.workspace, "memberId": "priya" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, err) = call(
        &f.app,
        &format!("/api/audit-engagements/{draft_eng}/processing-activity-exports"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "exportId": exp_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "engagement_closed");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn dpia_self_approval_refused_for_override_and_record_and_second_operator_succeeds() {
    let f = fixture(None).await;
    let second = sign_in(&f.pool, &f.app, &f.workspace, "daniel", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'daniel', 'Daniel Okafor') ON CONFLICT DO NOTHING",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let mut body = f.activity_body("self-a1", "Employee health screening", "controller");
    body["specialCategories"] = json!(true);
    body["largeScale"] = json!(true);
    let (st, created) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let act_id = created["activity"]["id"].as_str().unwrap().to_owned();

    let high_risk_answers = json!({
        "systematicEvaluationOrProfiling": false,
        "automatedDecisionMaking": false,
        "systematicMonitoring": false,
        "sensitiveOrSpecialCategoryData": true,
        "largeScaleProcessing": true,
        "matchingOrCombiningDatasets": false,
        "vulnerableDataSubjects": false,
        "innovativeTechnology": false,
        "preventsExercisingRightOrService": false
    });

    // 1. Self-approving a "not_required" override must be refused with 403 independent_approver_required.
    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "self-scr-1",
            "answers": high_risk_answers,
            "outcome": "not_required",
            "reason": "Covered by existing national health registry assessment",
            "approverMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "independent_approver_required");

    // 2. Self-approving a "required" screening with approverMemberId == actor must also be refused.
    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "self-scr-2",
            "answers": high_risk_answers,
            "outcome": "required",
            "reason": "Requires full DPIA",
            "approverMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "independent_approver_required");

    // 3. Naming another approver of the "not_required" override only asks them: it changes nothing yet.
    let (st, screened) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "self-scr-3",
            "answers": high_risk_answers,
            "outcome": "not_required",
            "reason": "Covered by existing national health registry assessment",
            "approverMemberId": "daniel"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{screened}");
    assert_eq!(screened["screening"]["approverMemberId"], "daniel");
    assert_eq!(screened["screening"]["screenedByMemberId"], "priya");
    assert_eq!(screened["screening"]["awaitingApproval"], true);
    assert_eq!(screened["activity"]["dpiaStatus"], "unscreened");
    let screening_id = screened["screening"]["id"].as_str().unwrap().to_owned();

    // Only the named approver approves it, from their own account, and a retry changes nothing.
    let approval = |member: &str, request: &str, kind: &str, id: &str| {
        json!({
            "workspaceId": f.workspace, "memberId": member, "requestId": request,
            "kind": kind, "id": id
        })
    };
    let approve = |cookie: String, body: Value| {
        let app = f.app.clone();
        async move {
            call(
                &app,
                "/api/privacy-assessments/approval",
                Some(&cookie),
                Some(body),
            )
            .await
        }
    };
    let (st, err) = approve(
        f.operator.clone(),
        approval("priya", "ok-scr-1", "screening", &screening_id),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_named_approver");
    let (st, work) = call(&f.app, "/api/my-work", Some(&second), None).await;
    assert_eq!(st, StatusCode::OK, "{work}");
    assert!(
        work["groups"]["waiting"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["kind"] == "privacy_approval"
                && item["id"] == format!("screening:{screening_id}")),
        "{work}"
    );
    let first = approve(
        second.clone(),
        approval("daniel", "ok-scr-2", "screening", &screening_id),
    )
    .await;
    assert_eq!(first.0, StatusCode::OK, "{}", first.1);
    let retry = approve(
        second.clone(),
        approval("daniel", "ok-scr-2", "screening", &screening_id),
    )
    .await;
    assert_eq!(first, retry);
    let (st, detail) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert_eq!(detail["activity"]["dpiaStatus"], "not_required");
    assert_eq!(detail["latestScreening"]["screenedByMemberId"], "daniel");
    assert_eq!(detail["latestScreening"]["submittedBy"]["id"], "priya");
    assert_eq!(detail["waitingScreening"], Value::Null);

    // 4. Re-screen as required, then test DPIA record self-approval refusal vs second operator.
    let (st, req_scr) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "self-scr-4",
            "answers": high_risk_answers,
            "outcome": "required",
            "reason": "Scope expanded to biometric entry"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{req_scr}");

    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "self-dpia-1",
            "description": "Biometric entry screening",
            "necessityAndProportionality": "Restricted to high-security zones",
            "riskIds": [],
            "measures": "Local encrypted templates",
            "residualRisk": "Limited risk of re-identification.",
            "decision": "approved",
            "approverMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "independent_approver_required");

    let (st, dpia) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "self-dpia-2",
            "expectedVersion": 0,
            "description": "Biometric entry screening",
            "necessityAndProportionality": "Restricted to high-security zones",
            "riskIds": [],
            "measures": "Local encrypted templates",
            "residualRisk": "Limited risk of re-identification.",
            "decision": "approved",
            "approverMemberId": "daniel"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dpia}");
    assert_eq!(dpia["record"]["approverMemberId"], "daniel");
    assert_eq!(dpia["record"]["recordedByMemberId"], "priya");

    // A second save on the version both read, or on none, must not replace the one just saved.
    let mut again = json!({
        "workspaceId": f.workspace,
        "memberId": "priya",
        "requestId": "self-dpia-3",
        "description": "Written over a colleague",
        "necessityAndProportionality": "Restricted to high-security zones",
        "measures": "Local encrypted templates",
        "residualRisk": "Limited risk of re-identification.",
        "decision": "approved",
        "approverMemberId": "daniel"
    });
    let records = format!("{ACTIVITIES}/{act_id}/dpia/records");
    let (st, err) = call(&f.app, &records, Some(&f.operator), Some(again.clone())).await;
    assert_eq!(
        (st, err["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("expected_version_required"))
    );
    again["expectedVersion"] = json!(0);
    let (st, err) = call(&f.app, &records, Some(&f.operator), Some(again.clone())).await;
    assert_eq!(
        (st, err["error"].as_str()),
        (StatusCode::CONFLICT, Some("revision_changed"))
    );
    assert_eq!(dpia["record"]["singleOperator"], false);
    assert_eq!(dpia["record"]["awaitingApproval"], true);
    assert_eq!(dpia["record"]["decidedAt"], Value::Null);
    assert_eq!(dpia["activity"]["dpiaStatus"], "required");
    let dpia_id = dpia["record"]["id"].as_str().unwrap();
    let (st, err) = approve(
        f.operator.clone(),
        approval("priya", "ok-dpia-1", "dpia", dpia_id),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    let (st, approved) = approve(
        second.clone(),
        approval("daniel", "ok-dpia-2", "dpia", dpia_id),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{approved}");
    let (_, detail) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(detail["activity"]["dpiaStatus"], "completed");
    assert_eq!(detail["latestDpia"]["recordedByMemberId"], "daniel");
    assert_eq!(
        detail["latestDpia"]["submittedAt"],
        dpia["record"]["recordedAt"]
    );

    // An activity screened again leaves the DPIA that waits behind: approving it must not complete a
    // screening that nobody assessed.
    again["requestId"] = json!("self-dpia-4");
    again["expectedVersion"] = json!(2);
    let (st, outdated) = call(&f.app, &records, Some(&f.operator), Some(again.clone())).await;
    assert_eq!(st, StatusCode::CREATED, "{outdated}");
    let screening = json!({
        "workspaceId": f.workspace,
        "memberId": "priya",
        "requestId": "self-scr-5",
        "answers": high_risk_answers,
        "outcome": "required"
    });
    let screenings = format!("{ACTIVITIES}/{act_id}/dpia/screenings");
    let (st, rescreened) = call(&f.app, &screenings, Some(&f.operator), Some(screening)).await;
    assert_eq!(st, StatusCode::CREATED, "{rescreened}");
    let outdated_id = outdated["record"]["id"].as_str().unwrap();
    let (st, err) = approve(
        second.clone(),
        approval("daniel", "ok-dpia-3", "dpia", outdated_id),
    )
    .await;
    assert_eq!(
        (st, err["error"].as_str()),
        (StatusCode::CONFLICT, Some("dpia_screening_changed"))
    );
    let (_, detail) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(detail["activity"]["dpiaStatus"], "required");
    // It stays readable, and a record written without it must not replace it.
    assert_eq!(detail["waitingDpia"]["id"], outdated_id);
    again["requestId"] = json!("self-dpia-5");
    again["expectedVersion"] = json!(0);
    let (st, err) = call(&f.app, &records, Some(&f.operator), Some(again.clone())).await;
    assert_eq!(
        (st, err["error"].as_str()),
        (StatusCode::CONFLICT, Some("revision_changed"))
    );
    let (_, work) = call(&f.app, "/api/my-work", Some(&second), None).await;
    assert!(
        !work.to_string().contains(&format!("dpia:{outdated_id}")),
        "{work}"
    );

    // The full form holds more than this record, as a draft, sent and approved: the record must not replace it.
    let mut full = json!({
        "workspaceId": f.workspace, "memberId": "priya", "requestId": "self-draft",
        "kind": "dpia", "activityIds": [act_id], "previousId": outdated_id,
        "fields": { "description": "Unfinished", "ownerId": "priya", "status": "draft" }
    });
    let assessments = "/api/privacy-assessments";
    let (st, draft) = call(&f.app, assessments, Some(&f.operator), Some(full.clone())).await;
    assert_eq!(st, StatusCode::OK, "{draft}");
    let refused = (StatusCode::CONFLICT, Some("dpia_already_exists"));
    let (st, err) = call(&f.app, &records, Some(&f.operator), Some(again.clone())).await;
    assert_eq!((st, err["error"].as_str()), refused);

    full["requestId"] = json!("self-full");
    full["previousId"] = draft;
    full["fields"] = json!({
        "description": "Finished", "ownerId": "priya", "approverId": "daniel", "status": "in_review",
        "reviewDate": (chrono::Utc::now().date_naive() + chrono::Days::new(30)).to_string(),
        "purposes": "Entry control", "necessity": "High-security zones only",
        "measures": "Local encrypted templates", "residualRisk": "Low", "outcome": "approved",
        "priorConsultation": false,
        "harms": [{ "harm": "Re-identification", "likelihood": "low", "severity": "high",
                    "measures": "Encryption", "riskIds": [], "controlIds": [] }]
    });
    let (st, sent) = call(&f.app, assessments, Some(&f.operator), Some(full)).await;
    assert_eq!(st, StatusCode::OK, "{sent}");
    let (_, detail) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    again["expectedVersion"] = detail["waitingDpia"]["version"].clone();
    let (st, err) = call(&f.app, &records, Some(&f.operator), Some(again.clone())).await;
    assert_eq!((st, err["error"].as_str()), refused);
    let (st, approved) = approve(
        second.clone(),
        approval("daniel", "ok-dpia-4", "dpia", sent.as_str().unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{approved}");
    let (_, detail) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    again["expectedVersion"] = detail["latestDpia"]["version"].clone();
    let (st, err) = call(&f.app, &records, Some(&f.operator), Some(again)).await;
    assert_eq!((st, err["error"].as_str()), refused);

    // A waiting "not required" screening without a reason leaves the approver's work once the activity
    // needs that reason: approving it is refused, so it has to be screened again.
    let mut body = f.activity_body("grown-create", "Newsletter sign-up", "controller");
    let (st, created) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body.clone())).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let grown = format!(
        "{ACTIVITIES}/{}",
        created["activity"]["id"].as_str().unwrap()
    );
    let mut answers = high_risk_answers.clone();
    answers["sensitiveOrSpecialCategoryData"] = json!(false);
    answers["largeScaleProcessing"] = json!(false);
    let (st, screened) = call(
        &f.app,
        &format!("{grown}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "priya", "requestId": "grown-scr",
            "answers": answers, "outcome": "not_required", "approverMemberId": "daniel"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{screened}");
    let screening_id = screened["screening"]["id"].as_str().unwrap();
    let item = format!("screening:{screening_id}");
    let (_, detail) = call(&f.app, &grown, Some(&f.operator), None).await;
    assert_eq!(detail["waitingScreening"]["id"], screening_id, "{detail}");
    let (_, work) = call(&f.app, "/api/my-work", Some(&second), None).await;
    assert!(work.to_string().contains(&item), "{work}");
    body["requestId"] = json!("grown-revise");
    body["expectedRevision"] = json!(1);
    body["specialCategories"] = json!(true);
    body["largeScale"] = json!(true);
    let revisions = format!("{grown}/revisions");
    let (st, revised) = call(&f.app, &revisions, Some(&f.operator), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{revised}");
    let (_, detail) = call(&f.app, &grown, Some(&f.operator), None).await;
    assert_eq!(detail["activity"]["dpiaStatus"], "unscreened");
    assert_eq!(detail["waitingScreening"], Value::Null);
    let (_, work) = call(&f.app, "/api/my-work", Some(&second), None).await;
    assert!(!work.to_string().contains(&item), "{work}");
    let (st, err) = approve(
        second.clone(),
        approval("daniel", "grown-ok", "screening", screening_id),
    )
    .await;
    assert_eq!(
        (st, err["error"].as_str()),
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Some("dpia_override_requires_reason_and_approver")
        )
    );

    // 5. The full form follows the same rule: nobody records a decision in another person's name.
    let vendor = f.create_vendor("self-vendor", "Fernhill Analytics").await;
    let mut transfer = json!({
        "workspaceId": f.workspace, "memberId": "priya", "requestId": "self-tia-1",
        "kind": "transfer", "activityIds": [act_id], "vendorId": vendor, "vendorRevision": 1,
        "fields": {
            "description": "Support tickets", "ownerId": "priya", "approverId": "daniel",
            "status": "approved", "approvalDate": "2026-01-05", "reviewDate": "2099-01-01",
            "measures": "Encryption", "residualRisk": "Low", "outcome": "proceed",
            "exporter": "Northwind", "importer": "Fernhill Analytics", "destination": "US",
            "mechanism": "scc", "categories": "Contact details", "law": "Access laws reviewed",
            "conclusion": "The transfer may proceed"
        }
    });
    let save = "/api/privacy-assessments";
    let (st, err) = call(&f.app, save, Some(&f.operator), Some(transfer.clone())).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "independent_approver_required");
    transfer["fields"]["status"] = json!("in_review");
    transfer["fields"]["approvalDate"] = Value::Null;
    let (st, waiting) = call(&f.app, save, Some(&f.operator), Some(transfer)).await;
    assert_eq!(st, StatusCode::OK, "{waiting}");
    let (st, approved) = approve(
        second.clone(),
        approval("daniel", "ok-tia-1", "transfer", waiting.as_str().unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{approved}");
    let (st, stale) = approve(
        second.clone(),
        approval("daniel", "ok-tia-2", "transfer", waiting.as_str().unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{stale}");
    let (_, page) = call(
        &f.app,
        &format!("{save}?kind=transfer&id={}", approved.as_str().unwrap()),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(page["records"][0]["fields"]["status"], "approved");
    assert_eq!(page["records"][0]["recordedBy"]["id"], "daniel");
    assert_eq!(page["records"][0]["submittedBy"]["id"], "priya");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn two_operators_still_refuse_dpia_self_approval_even_with_single_operator_flag() {
    let f = fixture(None).await;
    let _second = sign_in(&f.pool, &f.app, &f.workspace, "daniel", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'daniel', 'Daniel Okafor') ON CONFLICT DO NOTHING",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let mut body = f.activity_body("two-op-a1", "Biometric access telemetry", "controller");
    body["specialCategories"] = json!(true);
    body["largeScale"] = json!(true);
    let (st, created) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let act_id = created["activity"]["id"].as_str().unwrap().to_owned();

    let high_risk_answers = json!({
        "systematicEvaluationOrProfiling": false,
        "automatedDecisionMaking": false,
        "systematicMonitoring": false,
        "sensitiveOrSpecialCategoryData": true,
        "largeScaleProcessing": true,
        "matchingOrCombiningDatasets": false,
        "vulnerableDataSubjects": false,
        "innovativeTechnology": false,
        "preventsExercisingRightOrService": false
    });

    // With two active operators, self-approving a screening override is refused even with singleOperator: true.
    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "two-op-scr-self",
            "answers": high_risk_answers,
            "outcome": "not_required",
            "reason": "Prior assessment exists",
            "approverMemberId": "priya",
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "independent_approver_required");

    // Passing singleOperator: true with another operator as approver is rejected as invalid_request.
    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "two-op-scr-mismatch",
            "answers": high_risk_answers,
            "outcome": "not_required",
            "reason": "Prior assessment exists",
            "approverMemberId": "daniel",
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");

    // Screen as required so we can test DPIA record approval with two operators.
    let (st, req_scr) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "two-op-scr-req",
            "answers": high_risk_answers,
            "outcome": "required"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{req_scr}");

    // With two active operators, self-approving a DPIA record is refused even with singleOperator: true.
    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "two-op-dpia-self",
            "description": "Biometric telemetry assessment",
            "necessityAndProportionality": "Restricted to facility entry",
            "riskIds": [],
            "measures": "Encrypted templates",
            "residualRisk": "Limited risk of re-identification.",
            "decision": "approved",
            "approverMemberId": "priya",
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "independent_approver_required");

    // Passing singleOperator: true with another operator as approver is rejected as invalid_request.
    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "two-op-dpia-mismatch",
            "description": "Biometric telemetry assessment",
            "necessityAndProportionality": "Restricted to facility entry",
            "riskIds": [],
            "measures": "Encrypted templates",
            "residualRisk": "Limited risk of re-identification.",
            "decision": "approved",
            "approverMemberId": "daniel",
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");

    // Independent approval by the second operator succeeds with singleOperator: false.
    let (st, ok) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "two-op-dpia-ok",
            "expectedVersion": 0,
            "description": "Biometric telemetry assessment",
            "necessityAndProportionality": "Restricted to facility entry",
            "riskIds": [],
            "measures": "Encrypted templates",
            "residualRisk": "Limited risk of re-identification.",
            "decision": "approved",
            "approverMemberId": "daniel"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ok}");
    assert_eq!(ok["record"]["approverMemberId"], "daniel");
    assert_eq!(ok["record"]["singleOperator"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn record_review_idempotency_digest_hashes_caller_reviewed_on_not_server_today() {
    let f = fixture(None).await;
    let body = f.activity_body("revdig-act-1", "Support tickets", "controller");
    let (st, created) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let act_id = created["activity"]["id"].as_str().unwrap().to_owned();

    // First review with reviewedOn: null succeeds and stamps server UTC today.
    let (st, first) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/reviews"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "rev-null",
            "expectedRevision": 1,
            "reviewedOn": null,
            "note": "Annual review completed"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{first}");
    let today = first["activity"]["lastReviewedOn"]
        .as_str()
        .unwrap()
        .to_owned();

    // Identical retry with reviewedOn: null returns 200 OK.
    let (st, replay) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/reviews"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "rev-null",
            "expectedRevision": 1,
            "reviewedOn": null,
            "note": "Annual review completed"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{replay}");
    assert_eq!(replay["activity"]["revision"], 2);
    assert_eq!(replay["activity"]["lastReviewedOn"], today);

    // Reusing the same requestId with reviewedOn: Some(today) must return 409 request_id_reused.
    let (st, conflict) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/reviews"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "rev-null",
            "expectedRevision": 1,
            "reviewedOn": today,
            "note": "Annual review completed"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "request_id_reused");
}

async fn sign_in_presets(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    presets: &[Preset],
) -> String {
    let cookie = sign_in(pool, app, workspace, member, Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
    cookie
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn dpia_approval_enforces_capability_matrix_across_routes_approvers_and_solo_count() {
    let f = fixture(None).await;
    // Narrow priya to ComplianceManager alone (the preset granting program_management:workspace).
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&f.workspace)
    .bind("priya")
    .bind(&[Preset::ComplianceManager][..])
    .execute(&f.pool)
    .await
    .unwrap();

    // Every role and internal preset that lacks program_management:workspace.
    let reviewer = sign_in(&f.pool, &f.app, &f.workspace, "daniel", Role::Reviewer).await;
    let tester = sign_in(&f.pool, &f.app, &f.workspace, "lena", Role::Tester).await;
    let participant = sign_in(&f.pool, &f.app, &f.workspace, "marco", Role::Participant).await;
    let admin = sign_in_presets(
        &f.pool,
        &f.app,
        &f.workspace,
        "adm",
        &[Preset::Administrator],
    )
    .await;
    let control_owner =
        sign_in_presets(&f.pool, &f.app, &f.workspace, "co", &[Preset::ControlOwner]).await;
    let contributor =
        sign_in_presets(&f.pool, &f.app, &f.workspace, "con", &[Preset::Contributor]).await;
    let approver_only =
        sign_in_presets(&f.pool, &f.app, &f.workspace, "app", &[Preset::Approver]).await;

    let non_approvers: [(&str, &str, &str); 7] = [
        ("reviewer", "daniel", &reviewer),
        ("tester", "lena", &tester),
        ("participant", "marco", &participant),
        ("administrator", "adm", &admin),
        ("control_owner", "co", &control_owner),
        ("contributor", "con", &contributor),
        ("approver", "app", &approver_only),
    ];

    let high_risk_answers = json!({
        "systematicEvaluationOrProfiling": false,
        "automatedDecisionMaking": false,
        "systematicMonitoring": false,
        "sensitiveOrSpecialCategoryData": true,
        "largeScaleProcessing": true,
        "matchingOrCombiningDatasets": false,
        "vulnerableDataSubjects": false,
        "innovativeTechnology": false,
        "preventsExercisingRightOrService": false
    });

    let mut override_body = f.activity_body("cap-a1", "Clinical triage scoring", "controller");
    override_body["specialCategories"] = json!(true);
    override_body["largeScale"] = json!(true);
    let (st, created_override) =
        call(&f.app, ACTIVITIES, Some(&f.operator), Some(override_body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created_override}");
    let override_act_id = created_override["activity"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut dpia_body = f.activity_body("cap-a2", "Biometric access logs", "controller");
    dpia_body["specialCategories"] = json!(true);
    dpia_body["largeScale"] = json!(true);
    let (st, created_dpia) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(dpia_body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created_dpia}");
    let dpia_act_id = created_dpia["activity"]["id"].as_str().unwrap().to_owned();

    // Screen cap-a2 as required so POST .../dpia/records would otherwise accept valid payloads.
    let (st, req_scr) = call(
        &f.app,
        &format!("{ACTIVITIES}/{dpia_act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "cap-scr-req",
            "answers": high_risk_answers,
            "outcome": "required",
            "reason": "Requires full DPIA"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{req_scr}");

    // 1. Every role or preset that may not approve gets 403 role_not_allowed on both write routes
    //    even with valid singleOperator: true payloads.
    for (label, member_id, cookie) in non_approvers {
        let (st, resp) = call(
            &f.app,
            &format!("{ACTIVITIES}/{override_act_id}/dpia/screenings"),
            Some(cookie),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": member_id,
                "requestId": format!("cap-403-scr-{label}"),
                "answers": high_risk_answers,
                "outcome": "not_required",
                "reason": "Attempted override by non-approver",
                "approverMemberId": member_id,
                "singleOperator": true
            })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "{label} on POST dpia/screenings: {resp}"
        );
        assert_eq!(resp["error"], "role_not_allowed");

        let (st, resp) = call(
            &f.app,
            &format!("{ACTIVITIES}/{dpia_act_id}/dpia/records"),
            Some(cookie),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": member_id,
                "requestId": format!("cap-403-rec-{label}"),
                "description": "Biometric access assessment",
                "necessityAndProportionality": "Restricted doors only",
                "riskIds": [],
                "measures": "Encrypted templates",
                "residualRisk": "Limited risk of re-identification.",
                "decision": "approved",
                "approverMemberId": member_id,
                "singleOperator": true
            })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "{label} on POST dpia/records: {resp}"
        );
        assert_eq!(resp["error"], "role_not_allowed");
    }

    // 2. Naming any non-approver role or internal non-approver preset as approverMemberId is
    //    refused on both screening and DPIA record writes.
    for (label, member_id, _) in non_approvers {
        let (st, resp) = call(
            &f.app,
            &format!("{ACTIVITIES}/{override_act_id}/dpia/screenings"),
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "priya",
                "requestId": format!("cap-bad-scr-{label}"),
                "answers": high_risk_answers,
                "outcome": "not_required",
                "reason": "Covered by prior sector assessment",
                "approverMemberId": member_id
            })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::NOT_FOUND,
            "naming {label} ({member_id}) as screening approver must be refused: {resp}"
        );

        let (st, resp) = call(
            &f.app,
            &format!("{ACTIVITIES}/{dpia_act_id}/dpia/records"),
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "priya",
                "requestId": format!("cap-bad-rec-{label}"),
                "description": "Biometric access assessment",
                "necessityAndProportionality": "Restricted doors only",
                "riskIds": [],
                "measures": "Encrypted templates",
                "residualRisk": "Limited risk of re-identification.",
                "decision": "approved",
                "approverMemberId": member_id
            })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::NOT_FOUND,
            "naming {label} ({member_id}) as DPIA approver must be refused: {resp}"
        );
    }

    // 3. The members route filtered by program_management:workspace returns only priya, and priya
    //    can still solo-approve both the screening override and the DPIA record despite the
    //    Administrator, ControlOwner, Contributor, Approver, and external members in the workspace.
    let picker_url = format!(
        "/api/workspace/members?workspaceId={}&memberId=priya&role=operator&capability=program_management&reach=workspace",
        f.workspace
    );
    let (st, picker_before) = call(&f.app, &picker_url, Some(&f.operator), None).await;
    assert_eq!(st, StatusCode::OK, "{picker_before}");
    assert_eq!(picker_before["memberIds"], json!(["priya"]));

    let (st, solo_scr) = call(
        &f.app,
        &format!("{ACTIVITIES}/{override_act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "cap-solo-scr",
            "answers": high_risk_answers,
            "outcome": "not_required",
            "reason": "Covered by existing national health registry assessment",
            "approverMemberId": "priya",
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{solo_scr}");
    assert_eq!(solo_scr["screening"]["singleOperator"], true);
    assert_eq!(solo_scr["screening"]["approverMemberId"], "priya");

    let (st, solo_rec) = call(
        &f.app,
        &format!("{ACTIVITIES}/{dpia_act_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "cap-solo-rec",
            "expectedVersion": 0,
            "description": "Biometric access assessment",
            "necessityAndProportionality": "Restricted doors only",
            "riskIds": [],
            "measures": "Encrypted templates",
            "residualRisk": "Limited risk of re-identification.",
            "decision": "approved",
            "approverMemberId": "priya",
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{solo_rec}");
    assert_eq!(solo_rec["record"]["singleOperator"], true);
    assert_eq!(solo_rec["record"]["approverMemberId"], "priya");

    // 4. Adding a second ComplianceManager appears in the picker, blocks self-approval even with
    //    singleOperator: true, and succeeds as an independent approver on both write routes.
    let _cm2 = sign_in_presets(
        &f.pool,
        &f.app,
        &f.workspace,
        "cm2",
        &[Preset::ComplianceManager],
    )
    .await;

    let (st, picker_after) = call(&f.app, &picker_url, Some(&f.operator), None).await;
    assert_eq!(st, StatusCode::OK, "{picker_after}");
    assert_eq!(picker_after["memberIds"], json!(["cm2", "priya"]));

    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{override_act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "cap-two-cm-scr-self",
            "answers": high_risk_answers,
            "outcome": "not_required",
            "reason": "Covered by existing national health registry assessment",
            "approverMemberId": "priya",
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "independent_approver_required");

    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{dpia_act_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "cap-two-cm-rec-self",
            "description": "Biometric access assessment",
            "necessityAndProportionality": "Restricted doors only",
            "riskIds": [],
            "measures": "Encrypted templates",
            "residualRisk": "Limited risk of re-identification.",
            "decision": "approved",
            "approverMemberId": "priya",
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "independent_approver_required");

    let (st, ind_scr) = call(
        &f.app,
        &format!("{ACTIVITIES}/{override_act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "cap-two-cm-scr-ok",
            "answers": high_risk_answers,
            "outcome": "not_required",
            "reason": "Covered by existing national health registry assessment",
            "approverMemberId": "cm2"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ind_scr}");
    assert_eq!(ind_scr["screening"]["singleOperator"], false);
    assert_eq!(ind_scr["screening"]["approverMemberId"], "cm2");

    let (st, ind_rec) = call(
        &f.app,
        &format!("{ACTIVITIES}/{dpia_act_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "cap-two-cm-rec-ok",
            "expectedVersion": 1,
            "description": "Biometric access assessment",
            "necessityAndProportionality": "Restricted doors only",
            "riskIds": [],
            "measures": "Encrypted templates",
            "residualRisk": "Limited risk of re-identification.",
            "decision": "approved",
            "approverMemberId": "cm2"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{ind_rec}");
    assert_eq!(ind_rec["record"]["singleOperator"], false);
    assert_eq!(ind_rec["record"]["approverMemberId"], "cm2");
}
