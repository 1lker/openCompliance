use std::path::Path;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::NaiveDate;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    config::DueSoonWindow,
    control_register::tests::{ORIGIN, call, sign_in},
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

    async fn create_control(&self, req: &str, title: &str) -> String {
        let (status, body) = call(
            &self.app,
            "/api/controls",
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "priya",
                "requestId": req,
                "title": title,
                "objective": "Protect stored personal data with encryption.",
                "scope": "Production databases",
                "ownerMemberId": "priya",
                "applicability": "applicable",
                "nextReviewOn": "2027-06-01"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["control"]["id"].as_str().unwrap().to_owned()
    }

    async fn create_scope(&self, req: &str, name: &str) -> String {
        let (status, body) = call(
            &self.app,
            "/api/program/scope",
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "priya",
                "requestId": req,
                "kind": "system",
                "name": name,
                "description": "Primary production customer platform"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["entry"]["id"].as_str().unwrap().to_owned()
    }

    async fn create_risk(&self, req: &str, title: &str) -> String {
        let (status, body) = call(
            &self.app,
            "/api/program/risks",
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "priya",
                "requestId": req,
                "title": title,
                "riskStatement": "Unauthorized disclosure of personal data.",
                "ownerMemberId": "priya",
                "likelihood": "medium",
                "impact": "high"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["risk"]["id"].as_str().unwrap().to_owned()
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
async fn acceptance_1_processor_activity_appears_only_in_art_30_2_export_with_art_30_2_fields() {
    let f = fixture(None).await;
    let vendor_id = f.create_vendor("v-1", "CloudMail EU").await;
    let control_id = f.create_control("c-1", "TLS 1.3 and AES-256").await;
    let scope_id = f.create_scope("s-1", "Customer Billing API").await;

    let mut ctrl = f.activity_body("act-ctrl", "Customer invoicing", "controller");
    ctrl["processorVendorIds"] = json!([vendor_id]);
    ctrl["securityControlIds"] = json!([control_id]);
    ctrl["systemScopeEntryIds"] = json!([scope_id]);
    let (status, ctrl_resp) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(ctrl)).await;
    assert_eq!(status, StatusCode::CREATED, "{ctrl_resp}");
    let ctrl_id = ctrl_resp["activity"]["id"].as_str().unwrap().to_owned();

    let mut proc_body = f.activity_body("act-proc", "Managed payroll hosting", "processor");
    proc_body["controllerDetails"] = json!("Enterprise Client GmbH (dpo@client.example)");
    proc_body["processorVendorIds"] = json!([vendor_id]);
    proc_body["securityControlIds"] = json!([control_id]);
    proc_body["systemScopeEntryIds"] = json!([scope_id]);
    let (status, proc_resp) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(proc_body)).await;
    assert_eq!(status, StatusCode::CREATED, "{proc_resp}");
    let proc_id = proc_resp["activity"]["id"].as_str().unwrap().to_owned();

    // Controller Art. 30(1) JSON export: contains ONLY controller activity.
    let (status, _, bytes) = raw_request(
        &f.app,
        Method::GET,
        "/api/processing-activities/export?role=controller&format=json",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ctrl_doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(ctrl_doc["article"], "GDPR Art. 30(1)");
    assert_eq!(ctrl_doc["role"], "controller");
    let ctrl_items = ctrl_doc["activities"].as_array().unwrap();
    assert_eq!(ctrl_items.len(), 1);
    assert_eq!(ctrl_items[0]["id"], ctrl_id);
    assert_eq!(ctrl_items[0]["legalBasis"], "contract");
    assert_eq!(
        ctrl_items[0]["retentionPeriod"],
        "3 years after contract end"
    );

    // Processor Art. 30(2) JSON export: contains ONLY processor activity and ONLY Art. 30(2) fields.
    let (status, _, bytes) = raw_request(
        &f.app,
        Method::GET,
        "/api/processing-activities/export?role=processor&format=json",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let proc_doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(proc_doc["article"], "GDPR Art. 30(2)");
    assert_eq!(proc_doc["role"], "processor");
    let proc_items = proc_doc["activities"].as_array().unwrap();
    assert_eq!(proc_items.len(), 1);
    assert_eq!(proc_items[0]["id"], proc_id);
    assert_eq!(
        proc_items[0]["controllerDetails"],
        "Enterprise Client GmbH (dpo@client.example)"
    );
    assert_eq!(
        proc_items[0]["categoriesOfProcessing"],
        "Process customer account and subscription records"
    );
    assert_eq!(proc_items[0]["subprocessors"][0]["name"], "CloudMail EU");
    assert_eq!(
        proc_items[0]["securityMeasures"][0]["title"],
        "TLS 1.3 and AES-256"
    );
    // Art. 30(1)-only fields MUST NOT appear in Art. 30(2) export.
    for controller_only in [
        "legalBasis",
        "legalBasisNotes",
        "categoriesOfDataSubjects",
        "categoriesOfPersonalData",
        "recipients",
        "retentionPeriod",
    ] {
        assert!(
            proc_items[0].get(controller_only).is_none(),
            "Art. 30(2) export leaked controller-only field {controller_only}"
        );
    }

    // CSV exports also separate roles and fields cleanly.
    let (status, _, csv_bytes) = raw_request(
        &f.app,
        Method::GET,
        "/api/processing-activities/export?role=processor&format=csv",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let csv_text = std::str::from_utf8(&csv_bytes).unwrap();
    let header = csv_text.lines().next().unwrap();
    assert!(!header.contains("legal_basis"));
    assert!(!header.contains("retention_period"));
    assert!(header.contains("controller_details"));
    assert!(header.contains("categories_of_processing"));
    assert!(csv_text.contains("Managed payroll hosting"));
    assert!(!csv_text.contains("Customer invoicing"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn acceptance_2_editing_retention_creates_rev_2_and_earlier_as_of_shows_rev_1() {
    let f = fixture(None).await;
    let body = f.activity_body("rev-create-1", "Payroll records", "controller");
    let (status, created) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["activity"]["id"].as_str().unwrap().to_owned();
    let rev1_at = created["activity"]["revisedAt"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(created["activity"]["revision"], 1);
    assert_eq!(
        created["activity"]["retentionPeriod"],
        "3 years after contract end"
    );

    // Edit retention period -> revision 2.
    let mut edit = f.activity_body("rev-edit-2", "Payroll records", "controller");
    edit["expectedRevision"] = json!(1);
    edit["retentionPeriod"] = json!("7 years per statutory tax law");
    let (status, edited) = call(
        &f.app,
        &format!("{ACTIVITIES}/{id}/revisions"),
        Some(&f.operator),
        Some(edit),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{edited}");
    assert_eq!(edited["activity"]["revision"], 2);
    assert_eq!(
        edited["activity"]["retentionPeriod"],
        "7 years per statutory tax law"
    );

    // Stale revision write is rejected with 409 revision_changed.
    let mut stale = f.activity_body("rev-stale-3", "Payroll records", "controller");
    stale["expectedRevision"] = json!(1);
    stale["retentionPeriod"] = json!("1 year");
    let (status, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{id}/revisions"),
        Some(&f.operator),
        Some(stale),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "revision_changed");

    // Both revisions remain readable in revision history.
    let (status, hist) = call(
        &f.app,
        &format!("{ACTIVITIES}/{id}/revisions"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hist}");
    let revisions = hist["revisions"].as_array().unwrap();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0]["revision"], 2);
    assert_eq!(
        revisions[0]["retentionPeriod"],
        "7 years per statutory tax law"
    );
    assert_eq!(revisions[1]["revision"], 1);
    assert_eq!(
        revisions[1]["retentionPeriod"],
        "3 years after contract end"
    );

    // Export at rev 1 timestamp returns revision 1!
    let (status, _, early_bytes) = raw_request(
        &f.app,
        Method::GET,
        &format!(
            "/api/processing-activities/export?role=controller&format=json&asOf={}",
            rev1_at
        ),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let early_doc: Value = serde_json::from_slice(&early_bytes).unwrap();
    assert_eq!(early_doc["activities"][0]["revision"], 1);
    assert_eq!(
        early_doc["activities"][0]["retentionPeriod"],
        "3 years after contract end"
    );

    // Also test calendar date `asOf` (YYYY-MM-DD): backdate rev 1 to 2026-01-10 and rev 2 to 2026-06-10.
    sqlx::query(
        "UPDATE processing_activity_revisions SET revised_at = '2026-01-10T12:00:00Z'
         WHERE workspace_id = $1 AND activity_id = $2::bigint AND revision = 1",
    )
    .bind(&f.workspace)
    .bind(&id)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE processing_activity_revisions SET revised_at = '2026-06-10T12:00:00Z'
         WHERE workspace_id = $1 AND activity_id = $2::bigint AND revision = 2",
    )
    .bind(&f.workspace)
    .bind(&id)
    .execute(&f.pool)
    .await
    .unwrap();

    let (status, _, day_bytes) = raw_request(
        &f.app,
        Method::GET,
        "/api/processing-activities/export?role=controller&format=json&asOf=2026-03-01",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let day_doc: Value = serde_json::from_slice(&day_bytes).unwrap();
    assert_eq!(day_doc["activities"][0]["revision"], 1);
    assert_eq!(
        day_doc["activities"][0]["retentionPeriod"],
        "3 years after contract end"
    );

    // Current export returns revision 2.
    let (status, _, now_bytes) = raw_request(
        &f.app,
        Method::GET,
        "/api/processing-activities/export?role=controller&format=json",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let now_doc: Value = serde_json::from_slice(&now_bytes).unwrap();
    assert_eq!(now_doc["activities"][0]["revision"], 2);
    assert_eq!(
        now_doc["activities"][0]["retentionPeriod"],
        "7 years per statutory tax law"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn acceptance_3_special_category_large_scale_requires_reason_and_approver_for_no_dpia() {
    let f = fixture(None).await;
    let _daniel = sign_in(&f.pool, &f.app, &f.workspace, "daniel", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'daniel', 'Daniel Okafor') ON CONFLICT DO NOTHING",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let other_ws = access::random_token().unwrap();
    let _other_op = sign_in(&f.pool, &f.app, &other_ws, "other-op", Role::Operator).await;

    let mut body = f.activity_body("act-spec-1", "Biometric access telemetry", "controller");
    body["specialCategories"] = json!(true);
    body["largeScale"] = json!(true);
    let (status, created) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["activity"]["id"].as_str().unwrap().to_owned();

    // Missing both reason and approver -> 422.
    let (status, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "scr-1",
            "answers": { "sensitiveOrSpecialCategoryData": true, "largeScaleProcessing": true },
            "outcome": "not_required"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{err}");
    assert_eq!(err["error"], "dpia_override_requires_reason_and_approver");

    // Reason only (no approver) -> 422.
    let (status, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "scr-2",
            "answers": { "sensitiveOrSpecialCategoryData": true, "largeScaleProcessing": true },
            "outcome": "not_required",
            "reason": "Covered by existing national health authority exemption."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{err}");
    assert_eq!(err["error"], "dpia_override_requires_reason_and_approver");

    // Approver only (blank reason) -> 422.
    let (status, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "scr-3",
            "answers": { "sensitiveOrSpecialCategoryData": true, "largeScaleProcessing": true },
            "outcome": "not_required",
            "reason": "   ",
            "approverMemberId": "daniel"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{err}");
    assert_eq!(err["error"], "dpia_override_requires_reason_and_approver");

    // Cross-workspace approver -> 404.
    let (status, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "scr-4",
            "answers": { "sensitiveOrSpecialCategoryData": true, "largeScaleProcessing": true },
            "outcome": "not_required",
            "reason": "Valid reason",
            "approverMemberId": "other-op"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{err}");

    // Both valid reason and independent workspace operator approver -> 201 Created.
    let (status, ok) = call(
        &f.app,
        &format!("{ACTIVITIES}/{id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "scr-5",
            "answers": { "sensitiveOrSpecialCategoryData": true, "largeScaleProcessing": true },
            "outcome": "not_required",
            "reason": "Substantially identical to approved DPIA-2026-01 under Art. 35(1).",
            "approverMemberId": "daniel"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ok}");
    assert_eq!(ok["activity"]["dpiaStatus"], "not_required");
    assert_eq!(ok["activity"]["dpiaScreeningStale"], false);

    // Staleness guard: screening `not_required` without reason/approver when flags are false, then
    // flipping both flags to true in revision 2 marks the screening stale & unscreened.
    let low_risk = f.activity_body("act-low-1", "Support ticketing", "controller");
    let (status, low) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(low_risk)).await;
    assert_eq!(status, StatusCode::CREATED);
    let low_id = low["activity"]["id"].as_str().unwrap().to_owned();

    let (status, _) = call(
        &f.app,
        &format!("{ACTIVITIES}/{low_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "scr-low-1",
            "answers": {},
            "outcome": "not_required"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let mut escalate = f.activity_body("act-low-rev2", "Support ticketing", "controller");
    escalate["expectedRevision"] = json!(1);
    escalate["specialCategories"] = json!(true);
    escalate["largeScale"] = json!(true);
    let (status, escalated) = call(
        &f.app,
        &format!("{ACTIVITIES}/{low_id}/revisions"),
        Some(&f.operator),
        Some(escalate),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{escalated}");
    assert_eq!(escalated["activity"]["dpiaScreeningStale"], true);
    assert_eq!(escalated["activity"]["dpiaStatus"], "unscreened");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn acceptance_4_overdue_review_cadence_and_single_fact_updates() {
    let f = fixture(Some(14)).await;
    let mut body = f.activity_body("ov-1", "CRM contacts", "controller");
    body["reviewIntervalDays"] = json!(30);
    body["lastReviewedOn"] = json!(NaiveDate::from_ymd_opt(2025, 1, 1).unwrap());
    let (status, created) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["activity"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["activity"]["overdue"], true);
    assert_eq!(created["activity"]["reviewState"], "overdue");

    // Listed under ?reviewState=overdue and reflected in summary.
    let (status, list) = call(
        &f.app,
        &format!("{ACTIVITIES}?reviewState=overdue"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["activities"].as_array().unwrap().len(), 1);
    assert_eq!(list["activities"][0]["id"], id);
    assert_eq!(list["summary"]["overdueReview"], 1);
    assert_eq!(list["summary"]["allActiveReviewedWithinInterval"], false);

    // Mark reviewed today -> clears overdue, appends revision 2.
    let (status, reviewed) = call(
        &f.app,
        &format!("{ACTIVITIES}/{id}/reviews"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "mark-rev-1",
            "expectedRevision": 1,
            "note": "Verified categories and retention schedule with CRM owner."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    assert_eq!(reviewed["activity"]["revision"], 2);
    assert_eq!(reviewed["activity"]["change"], "reviewed");
    assert_eq!(reviewed["activity"]["overdue"], false);
    assert_eq!(reviewed["activity"]["reviewState"], "upcoming");

    let (status, after_list) = call(
        &f.app,
        &format!("{ACTIVITIES}?reviewState=overdue"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(after_list["activities"].as_array().unwrap().is_empty());
    assert_eq!(after_list["summary"]["overdueReview"], 0);
    assert_eq!(
        after_list["summary"]["allActiveReviewedWithinInterval"],
        true
    );

    // Single-fact change review interval -> revision 3.
    let (status, interval) = call(
        &f.app,
        &format!("{ACTIVITIES}/{id}/review-interval"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "int-1",
            "expectedRevision": 2,
            "reviewIntervalDays": 180
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{interval}");
    assert_eq!(interval["activity"]["revision"], 3);
    assert_eq!(interval["activity"]["reviewIntervalDays"], 180);

    // Single-fact change owner -> revision 4.
    let _omar = sign_in(&f.pool, &f.app, &f.workspace, "omar", Role::Operator).await;
    let (status, owned) = call(
        &f.app,
        &format!("{ACTIVITIES}/{id}/owner"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "own-1",
            "expectedRevision": 3,
            "ownerMemberId": "omar"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{owned}");
    assert_eq!(owned["activity"]["revision"], 4);
    assert_eq!(owned["activity"]["ownerMemberId"], "omar");

    // Single-fact retire -> revision 5 (`not_scheduled`).
    let (status, retired) = call(
        &f.app,
        &format!("{ACTIVITIES}/{id}/status"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "ret-1",
            "expectedRevision": 4,
            "status": "retired"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");
    assert_eq!(retired["activity"]["revision"], 5);
    assert_eq!(retired["activity"]["status"], "retired");
    assert_eq!(retired["activity"]["reviewState"], "not_scheduled");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn acceptance_5_export_bytes_are_stable_for_same_register_state() {
    let f = fixture(None).await;
    for (req, name) in [("s-1", "Employee HR records"), ("s-2", "Customer billing")] {
        let body = f.activity_body(req, name, "controller");
        let (status, _) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED);
    }

    for format in ["json", "csv"] {
        let path = format!("/api/processing-activities/export?role=controller&format={format}");
        let (s1, h1, b1) = raw_request(&f.app, Method::GET, &path, Some(&f.operator), None).await;
        let (s2, h2, b2) = raw_request(&f.app, Method::GET, &path, Some(&f.operator), None).await;
        assert_eq!(s1, StatusCode::OK);
        assert_eq!(s2, StatusCode::OK);
        assert_eq!(
            b1, b2,
            "direct {format} export bytes drifted for identical state"
        );
        assert_eq!(h1.get("x-content-digest"), h2.get("x-content-digest"));

        let (c1, e1) = call(
            &f.app,
            "/api/processing-activities/exports",
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "priya",
                "requestId": format!("exp-{format}-a"),
                "role": "controller",
                "format": format
            })),
        )
        .await;
        let (c2, e2) = call(
            &f.app,
            "/api/processing-activities/exports",
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "priya",
                "requestId": format!("exp-{format}-b"),
                "role": "controller",
                "format": format
            })),
        )
        .await;
        assert_eq!(c1, StatusCode::CREATED);
        assert_eq!(c2, StatusCode::CREATED);
        assert_eq!(
            e1["export"]["contentDigest"], e2["export"]["contentDigest"],
            "saved {format} export digest drifted for identical state"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn full_success_flow_three_activities_one_dpia_export_and_gdpr_engagement_selection() {
    let url = std::env::var(DATABASE).unwrap();
    open_compliance_core::scratch_database::ScratchDatabase::run(
        &url,
        "privacy_upgrade",
        |pool| async move {
            let full = &open_compliance_migrations::MIGRATOR;
            let mut earlier = sqlx::migrate::Migrator::DEFAULT;
            earlier.migrations = std::borrow::Cow::Owned(
                full.migrations
                    .iter()
                    .take_while(|m| m.description != "privacy assessments")
                    .cloned()
                    .collect(),
            );
            assert!(earlier.migrations.len() < full.migrations.len());
            earlier.run(&pool).await.unwrap();
            let workspace = access::random_token().unwrap();
            let app = router(&pool);
            let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
            let f = Fixture {
                pool,
                app,
                workspace,
                operator,
            };
            upgraded_assessment_flow(f).await;
        },
    )
    .await;
}

async fn upgraded_assessment_flow(f: Fixture) {
    let _omar = sign_in(&f.pool, &f.app, &f.workspace, "omar", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'omar', 'Omar Farooq') ON CONFLICT DO NOTHING",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let vendor_id = f.create_vendor("fv-1", "Nordic Hosting").await;
    let control_id = f.create_control("fc-1", "Access control policy").await;
    let scope_id = f.create_scope("fs-1", "Identity Platform").await;
    let risk_id = f.create_risk("fr-1", "Re-identification risk").await;

    // 1. Record three activities (2 controller, 1 processor; activity 2 omits legalBasis & retention).
    let mut a1 = f.activity_body("flow-a1", "Analytics profiling", "controller");
    a1["specialCategories"] = json!(true);
    a1["largeScale"] = json!(true);
    a1["processorVendorIds"] = json!([vendor_id]);
    a1["securityControlIds"] = json!([control_id]);
    a1["systemScopeEntryIds"] = json!([scope_id]);
    let (st, r1) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(a1)).await;
    assert_eq!(st, StatusCode::CREATED, "{r1}");
    let a1_id = r1["activity"]["id"].as_str().unwrap().to_owned();

    let mut a2 = f.activity_body("flow-a2", "Marketing leads", "controller");
    a2["legalBasis"] = Value::Null;
    a2["retentionPeriod"] = Value::Null;
    let (st, r2) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(a2)).await;
    assert_eq!(st, StatusCode::CREATED, "{r2}");
    let a2_id = r2["activity"]["id"].as_str().unwrap().to_owned();

    let mut a3 = f.activity_body("flow-a3", "Client hosting operations", "processor");
    a3["controllerDetails"] = json!("Northwind Retail Ltd");
    let (st, r3) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(a3)).await;
    assert_eq!(st, StatusCode::CREATED, "{r3}");

    // Verify IAN-95 readiness summary counts & filters.
    let (st, list) = call(&f.app, ACTIVITIES, Some(&f.operator), None).await;
    assert_eq!(st, StatusCode::OK, "{list}");
    assert_eq!(list["summary"]["totalActive"], 3);
    assert_eq!(list["summary"]["controllerCount"], 2);
    assert_eq!(list["summary"]["processorCount"], 1);
    assert_eq!(list["summary"]["withoutLegalBasis"], 1);
    assert_eq!(list["summary"]["withoutRetention"], 1);

    // 2. Complete one DPIA (attempting DPIA before screening is rejected with 409).
    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{a2_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "dpia-premature",
            "description": "Test",
            "necessityAndProportionality": "Test",
            "measures": "Test",
            "residualRisk": "Limited risk of re-identification.",
            "decision": "approved",
            "approverMemberId": "omar"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");
    assert_eq!(err["error"], "dpia_not_required");

    let (st, scr) = call(
        &f.app,
        &format!("{ACTIVITIES}/{a1_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "flow-scr-1",
            "answers": {
                "systematicEvaluationOrProfiling": true,
                "sensitiveOrSpecialCategoryData": true,
                "largeScaleProcessing": true
            },
            "outcome": "required",
            "reason": "Large-scale profiling involving special category attributes."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{scr}");
    assert_eq!(scr["activity"]["dpiaStatus"], "required");

    let (st, dpia) = call(
        &f.app,
        &format!("{ACTIVITIES}/{a1_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "flow-dpia-1",
            "description": "End-to-end processing of aggregated analytics signals.",
            "necessityAndProportionality": "Minimized attributes with 90-day pseudonymized retention.",
            "riskIds": [risk_id],
            "measures": "Pseudonymization, strict RBAC, automated deletion.",
            "residualRisk": "Limited risk of re-identification.",
            "dpoAdvice": "Approved subject to quarterly re-identification audit.",
            "decision": "approved_with_measures",
            "approverMemberId": "omar"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dpia}");
    assert_eq!(dpia["activity"]["dpiaStatus"], "completed");
    assert_eq!(dpia["record"]["risks"][0]["id"], risk_id);

    sqlx::query("INSERT INTO vendor_transfer_assessments(workspace_id,vendor_id,vendor_revision,destination,description,mechanism,risks,safeguards,residual_risk,decision,recorded_by_member_id,request_id,request_digest)
     VALUES ($1,$2,1,'US','Hosted logs','Contract rider','Disclosure','Encryption','Metadata','suspend','priya','prior-transfer',decode(repeat('00',32),'hex'))")
    .bind(&f.workspace).bind(vendor_id.parse::<i64>().unwrap()).execute(&f.pool).await.unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&f.pool)
        .await
        .unwrap();
    let (_, legacy) = call(
        &f.app,
        "/api/privacy-assessments?kind=transfer",
        Some(&f.operator),
        None,
    )
    .await;
    let original = &legacy["records"][0];
    assert_eq!(original["fields"]["mechanism"], "Contract rider");
    assert_eq!(original["fields"]["outcome"], "suspend");
    assert_eq!(original["fields"]["measures"], "Encryption");
    assert_eq!(original["fields"]["residualRisk"], "Metadata");
    assert_eq!(original["activityIds"], json!([]));

    // Detail and DPIA list endpoints return the recorded screening and DPIA.
    let (st, detail) = call(
        &f.app,
        &format!("{ACTIVITIES}/{a1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert_eq!(detail["latestScreening"]["outcome"], "required");
    assert_eq!(detail["latestDpia"]["decision"], "approved_with_measures");
    assert_eq!(
        detail["latestDpia"]["residualRisk"],
        "Limited risk of re-identification."
    );

    let (st, scrs) = call(
        &f.app,
        &format!("{ACTIVITIES}/{a1_id}/dpia/screenings"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{scrs}");
    assert_eq!(scrs["screenings"].as_array().unwrap().len(), 1);

    let (st, recs) = call(
        &f.app,
        &format!("{ACTIVITIES}/{a1_id}/dpia/records"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{recs}");
    assert_eq!(recs["records"].as_array().unwrap().len(), 1);

    // 3. Export the register (two snapshots: select only the first in a GDPR review engagement).
    let (st, exp1) = call(
        &f.app,
        "/api/processing-activities/exports",
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "flow-exp-1",
            "role": "controller",
            "format": "json"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{exp1}");
    let exp1_id = exp1["export"]["id"].as_str().unwrap().to_owned();

    let (st, exp2) = call(
        &f.app,
        "/api/processing-activities/exports",
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "flow-exp-2",
            "role": "processor",
            "format": "csv"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{exp2}");
    let exp2_id = exp2["export"]["id"].as_str().unwrap().to_owned();

    let reviewer_cookie = sign_in(&f.pool, &f.app, &f.workspace, "daniel", Role::Reviewer).await;
    let engagement_id = f
        .create_gdpr_engagement("gdpr-eng-1", "daniel", &vendor_id, true)
        .await;

    let (st, sel) = call(
        &f.app,
        &format!("/api/audit-engagements/{engagement_id}/processing-activity-exports"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "exportId": exp1_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{sel}");

    // The migration projects original rows intact, including evidence links.
    let register = "/api/privacy-assessments?kind=dpia";
    let (_, page) = call(&f.app, register, Some(&f.operator), None).await;
    let old = &page["records"][0];
    assert_eq!(old["id"], dpia["record"]["id"]);
    assert_eq!(old["fields"]["riskIds"], json!([risk_id]));
    assert_eq!(
        old["fields"]["residualRisk"],
        dpia["record"]["residualRisk"]
    );
    assert_eq!(old["fields"]["outcome"], "approved_with_measures");
    let version = format!("{register}&id={}", old["id"].as_str().unwrap());
    let foreign = sign_in(&f.pool, &f.app, "foreign", "operator", Role::Operator).await;
    for cookie in [&reviewer_cookie, &foreign] {
        let missing = raw_request(
            &f.app,
            Method::GET,
            &format!("{register}&id=9223372036854775807"),
            Some(cookie),
            None,
        )
        .await;
        let hidden = raw_request(&f.app, Method::GET, &version, Some(cookie), None).await;
        assert_eq!(hidden.0, StatusCode::NOT_FOUND);
        assert_eq!(hidden.2, missing.2);
    }
    let select = "/api/privacy-assessments/selection";
    let selection = |selected: bool| json!({"workspaceId":f.workspace,"memberId":"priya","kind":"dpia","id":old["id"],"engagementId":engagement_id,"selected":selected});
    for _ in 0..2 {
        assert_eq!(
            raw_request(
                &f.app,
                Method::PUT,
                select,
                Some(&f.operator),
                Some(selection(true))
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    let mut next = json!({"workspaceId":f.workspace,"memberId":"priya","kind":"dpia","requestId":"second-version","previousId":old["id"],"activityIds":[a1_id,a2_id],"fields":old["fields"]});
    next["fields"]["description"] = json!("  Account logs\n");
    next["fields"]["status"] = json!("draft");
    next["fields"]["approvalDate"] = Value::Null;
    next["fields"]["harms"] = json!([{"harm":"  Inference  ","severity":"high","likelihood":"low","measures":"  Aggregate  ","riskIds":[risk_id],"controlIds":[control_id]}]);
    let (status, new_id) = call(
        &f.app,
        "/api/privacy-assessments",
        Some(&f.operator),
        Some(next.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{new_id}");
    let (_, d) = call(
        &f.app,
        &format!("{ACTIVITIES}/{a1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(d["latestDpia"]["decision"], "approved_with_measures");
    assert_eq!(d["activity"]["dpiaStatus"], "completed", "{d}");
    let (_, list) = call(&f.app, ACTIVITIES, Some(&f.operator), None).await;
    assert_eq!(list["summary"]["dpiaCompleted"], 1);
    assert_eq!(list["summary"]["dpiaRequiredPending"], 0);
    let (status, _, bytes) = raw_request(
        &f.app,
        Method::GET,
        "/api/processing-activities/export?role=controller&format=json",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let export: Value = serde_json::from_slice(&bytes).unwrap();
    let exported = export["activities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == a1_id)
        .unwrap();
    assert_eq!(exported["dpiaStatus"], "completed");

    let (_, draft) = call(&f.app, register, Some(&f.operator), None).await;
    let fields = &draft["records"][0]["fields"];
    assert_eq!(fields["description"], "Account logs");
    assert_eq!(fields["harms"][0]["harm"], "Inference");
    assert_eq!(fields["harms"][0]["measures"], "Aggregate");
    assert_eq!(draft["records"][0]["owner"]["active"], true);
    let (_, choices) = call(
        &f.app,
        "/api/privacy-assessments/options",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(choices["primaryDpias"][&a1_id], new_id);
    assert!(choices["primaryDpias"].get(&a2_id).is_none());
    let recorded: i64 = sqlx::query_scalar("SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='processing_dpia_recorded'")
        .bind(&f.workspace).fetch_one(&f.pool).await.unwrap();
    assert_eq!(recorded, 1, "the unsigned version is not another decision");

    let mut duplicate = next.clone();
    duplicate["requestId"] = json!("duplicate");
    duplicate["previousId"] = Value::Null;
    let (status, error) = call(
        &f.app,
        "/api/privacy-assessments",
        Some(&f.operator),
        Some(duplicate),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "dpia_already_exists");

    next["requestId"] = json!("stale");
    assert_eq!(
        call(
            &f.app,
            "/api/privacy-assessments",
            Some(&f.operator),
            Some(next.clone())
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    next["previousId"] = new_id;
    next["requestId"] = json!("signed-version");
    next["fields"]["status"] = json!("approved");
    next["fields"]["priorConsultation"] = json!(false);
    next["fields"]["purposes"] = json!("Usage analytics");
    next["fields"]["approvalDate"] = json!("2025-03-01");
    next["fields"]["reviewDate"] = json!("2027-03-01");
    let (status, signed) = call(
        &f.app,
        "/api/privacy-assessments",
        Some(&f.operator),
        Some(next.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    assert_eq!(
        call(
            &f.app,
            "/api/privacy-assessments",
            Some(&f.operator),
            Some(next)
        )
        .await
        .1,
        signed
    );
    let (_, linked) = call(
        &f.app,
        &format!("{register}&activity={a2_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(linked["records"][0]["id"], signed);
    assert_eq!(
        linked["records"][0]["fields"]["harms"][0]["controlIds"],
        json!([control_id])
    );
    let (_, visible) = call(&f.app, register, Some(&reviewer_cookie), None).await;
    assert_eq!(visible["records"].as_array().unwrap().len(), 1);
    assert_eq!(visible["records"][0]["id"], old["id"]);
    assert!(visible["records"][0]["owner"].get("active").is_none());
    assert!(visible["records"][0]["approver"].get("active").is_none());
    for _ in 0..2 {
        assert_eq!(
            raw_request(
                &f.app,
                Method::PUT,
                select,
                Some(&f.operator),
                Some(selection(false))
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    assert_eq!(
        call(&f.app, &version, Some(&reviewer_cookie), None).await.0,
        StatusCode::NOT_FOUND
    );
    let transfer = json!({"workspaceId":f.workspace,"memberId":"priya","kind":"transfer","requestId":"tia1","previousId":original["id"],"vendorId":vendor_id,"vendorRevision":1,"activityIds":[a2_id],"fields":{"description":"Support","destination":"US","mechanism":"scc","status":"draft","ownerId":"priya"}});
    let (status, saved) = call(
        &f.app,
        "/api/privacy-assessments",
        Some(&f.operator),
        Some(transfer),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let linked = format!("/api/privacy-assessments?kind=transfer&vendor={vendor_id}");
    for (cookie, count) in [(&f.operator, 1), (&reviewer_cookie, 0)] {
        let (_, page) = call(&f.app, &linked, Some(cookie), None).await;
        assert_eq!(page["records"].as_array().unwrap().len(), count);
    }

    let mut share_transfer = selection(true);
    share_transfer["kind"] = json!("transfer");
    share_transfer["id"] = saved.clone();
    assert_eq!(
        raw_request(
            &f.app,
            Method::PUT,
            select,
            Some(&f.operator),
            Some(share_transfer)
        )
        .await
        .0,
        StatusCode::OK
    );
    let (_, shared) = call(&f.app, &linked, Some(&reviewer_cookie), None).await;
    assert_eq!(shared["records"][0]["id"], saved);
    assert_eq!(shared["records"].as_array().unwrap().len(), 1);

    let events = sqlx::query_as::<_, (String, String, String, String, String)>(
        "SELECT kind, member_id, audit_engagement_id, audit_item_id, privacy_assessment_kind
         FROM access_events WHERE workspace_id=$1
           AND kind IN ('audit_privacy_assessment_selected','audit_privacy_assessment_withdrawn')
         ORDER BY id",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    let event = |kind: &str, id: &Value, assessment: &str| {
        (
            kind.to_owned(),
            "priya".to_owned(),
            engagement_id.clone(),
            id.as_str().unwrap().to_owned(),
            assessment.to_owned(),
        )
    };
    assert_eq!(
        events,
        [
            event("audit_privacy_assessment_selected", &old["id"], "dpia"),
            event("audit_privacy_assessment_withdrawn", &old["id"], "dpia"),
            event("audit_privacy_assessment_selected", &saved, "transfer"),
        ]
    );

    // Reviewer reads selected export list (PersonRef.active stripped!) and downloads ONLY exp1.
    let (st, rev_list) = call(
        &f.app,
        &format!("/api/audit-engagements/{engagement_id}/processing-activity-exports"),
        Some(&reviewer_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_list}");
    assert_eq!(rev_list["exports"].as_array().unwrap().len(), 1);
    assert_eq!(rev_list["exports"][0]["export"]["id"], exp1_id);
    assert!(
        rev_list["exports"][0]["selectedBy"].get("active").is_none(),
        "reviewer should not see membership active status"
    );

    let (st, _, dl_bytes) = raw_request(
        &f.app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{engagement_id}/processing-activity-exports/{exp1_id}/download"
        ),
        Some(&reviewer_cookie),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let dl_doc: Value = serde_json::from_slice(&dl_bytes).unwrap();
    assert_eq!(dl_doc["article"], "GDPR Art. 30(1)");
    assert_eq!(dl_doc["activities"].as_array().unwrap().len(), 2);

    // Reviewer CANNOT download unselected export exp2 — byte-identical 404 to missing ID!
    let (s_unselected, _, b_unselected) = raw_request(
        &f.app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{engagement_id}/processing-activity-exports/{exp2_id}/download"
        ),
        Some(&reviewer_cookie),
        None,
    )
    .await;
    let (s_missing, _, b_missing) = raw_request(
        &f.app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{engagement_id}/processing-activity-exports/9999999/download"
        ),
        Some(&reviewer_cookie),
        None,
    )
    .await;
    assert_eq!(s_unselected, StatusCode::NOT_FOUND);
    assert_eq!(s_missing, StatusCode::NOT_FOUND);
    assert_eq!(b_unselected, b_missing);

    // Removing the export selection withdraws reviewer access immediately.
    let (st_del, _, _) = raw_request(
        &f.app,
        Method::DELETE,
        &format!("/api/audit-engagements/{engagement_id}/processing-activity-exports/{exp1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st_del, StatusCode::NO_CONTENT);
    let (st_after, _, _) = raw_request(
        &f.app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{engagement_id}/processing-activity-exports/{exp1_id}/download"
        ),
        Some(&reviewer_cookie),
        None,
    )
    .await;
    assert_eq!(st_after, StatusCode::NOT_FOUND);

    // Activity events were written through the existing access_events path.
    let kinds: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT kind FROM access_events WHERE workspace_id = $1 ORDER BY kind",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    for expected in [
        "processing_activity_created",
        "processing_dpia_screened",
        "processing_dpia_recorded",
        "processing_register_exported",
        "audit_processing_export_selected",
        "audit_processing_export_read",
    ] {
        assert!(
            kinds.iter().any(|k| k == expected),
            "expected access_event kind {expected} in {kinds:?}"
        );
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
    let _second = sign_in(&f.pool, &f.app, &f.workspace, "daniel", Role::Operator).await;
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

    // 3. A different active operator succeeds as approver of the "not_required" override.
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
    assert_eq!(dpia["record"]["singleOperator"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn solo_operator_can_complete_dpia_screening_override_and_record_with_single_operator_mark() {
    let f = fixture(None).await;
    // Non-operator members in the workspace must not prevent solo-operator approval.
    let _reviewer = sign_in(&f.pool, &f.app, &f.workspace, "daniel", Role::Reviewer).await;
    let _tester = sign_in(&f.pool, &f.app, &f.workspace, "lena", Role::Tester).await;
    let _participant = sign_in(&f.pool, &f.app, &f.workspace, "marco", Role::Participant).await;

    let mut body = f.activity_body("solo-a1", "Customer telemetry", "controller");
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

    // Self-approval without explicit singleOperator confirmation is still refused.
    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "solo-scr-no-flag",
            "answers": high_risk_answers,
            "outcome": "not_required",
            "reason": "Covered by prior sector assessment",
            "approverMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "independent_approver_required");

    // singleOperator without naming an approver is rejected as invalid_request.
    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "solo-scr-no-approver",
            "answers": high_risk_answers,
            "outcome": "not_required",
            "reason": "Covered by prior sector assessment",
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");

    // High-risk override still requires a non-empty reason even with singleOperator.
    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "solo-scr-no-reason",
            "answers": high_risk_answers,
            "outcome": "not_required",
            "approverMemberId": "priya",
            "singleOperator": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{err}");
    assert_eq!(err["error"], "dpia_override_requires_reason_and_approver");

    // Solo operator completes the high-risk override with explicit singleOperator mark.
    let override_payload = json!({
        "workspaceId": f.workspace,
        "memberId": "priya",
        "requestId": "solo-scr-ok",
        "answers": high_risk_answers,
        "outcome": "not_required",
        "reason": "Covered by existing sector assessment under Art. 35(1).",
        "approverMemberId": "priya",
        "singleOperator": true
    });
    let (st, screened) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(override_payload.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{screened}");
    assert_eq!(screened["activity"]["dpiaStatus"], "not_required");
    assert_eq!(screened["activity"]["dpiaScreeningStale"], false);
    assert_eq!(screened["screening"]["approverMemberId"], "priya");
    assert_eq!(screened["screening"]["singleOperator"], true);

    // Identical retry returns 200 OK with the same singleOperator mark.
    let (st, replay) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(override_payload),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{replay}");
    assert_eq!(replay["screening"]["singleOperator"], true);

    let (st, detail) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert_eq!(detail["latestScreening"]["singleOperator"], true);

    // Re-screen as required, then complete a DPIA record as the sole active operator.
    let (st, req_scr) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "solo-scr-req",
            "answers": high_risk_answers,
            "outcome": "required",
            "reason": "Full DPIA required for telemetry expansion"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{req_scr}");
    assert_eq!(req_scr["screening"]["singleOperator"], false);

    // DPIA record self-approval without singleOperator is still refused.
    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "solo-dpia-no-flag",
            "description": "Support telemetry assessment",
            "necessityAndProportionality": "Minimized diagnostic attributes",
            "riskIds": [],
            "measures": "Encryption at rest and 90-day retention",
            "residualRisk": "Limited risk of re-identification.",
            "decision": "approved_with_measures",
            "approverMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "independent_approver_required");

    // Solo operator completes the DPIA record with explicit singleOperator mark.
    let dpia_payload = json!({
        "workspaceId": f.workspace,
        "memberId": "priya",
        "requestId": "solo-dpia-ok",
        "description": "Support telemetry assessment",
        "necessityAndProportionality": "Minimized diagnostic attributes",
        "riskIds": [],
        "measures": "Encryption at rest and 90-day retention",
        "residualRisk": "Limited risk of re-identification.",
        "decision": "approved_with_measures",
        "approverMemberId": "priya",
        "singleOperator": true
    });
    let (st, dpia) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(dpia_payload.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dpia}");
    assert_eq!(dpia["activity"]["dpiaStatus"], "completed");
    assert_eq!(dpia["record"]["approverMemberId"], "priya");
    assert_eq!(dpia["record"]["recordedByMemberId"], "priya");
    assert_eq!(dpia["record"]["singleOperator"], true);

    // Identical retry returns 200 OK; changing singleOperator on the same requestId returns 409.
    let (st, replay) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(dpia_payload),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{replay}");
    assert_eq!(replay["record"]["singleOperator"], true);

    let (st, conflict_err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "solo-dpia-ok",
            "description": "Support telemetry assessment",
            "necessityAndProportionality": "Minimized diagnostic attributes",
            "riskIds": [],
            "measures": "Encryption at rest and 90-day retention",
            "residualRisk": "Limited risk of re-identification.",
            "decision": "approved_with_measures",
            "approverMemberId": "priya",
            "singleOperator": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{conflict_err}");
    assert_eq!(conflict_err["error"], "request_id_reused");

    // Detail and list endpoints surface singleOperator: true.
    let (st, detail) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert_eq!(detail["latestDpia"]["singleOperator"], true);

    let (st, records) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{records}");
    assert_eq!(records["records"][0]["singleOperator"], true);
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
async fn review_interval_days_follows_test_settings_day_bound() {
    let f = fixture(None).await;

    // 4000 days exceeds the old invented 3650 cap and must succeed under test settings' u16::MAX (65535) bound.
    let mut body = f.activity_body("int-a1", "Long retention archive", "controller");
    body["reviewIntervalDays"] = json!(4000);
    let (st, created) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    assert_eq!(created["activity"]["reviewIntervalDays"], 4000);
    let act_id = created["activity"]["id"].as_str().unwrap().to_owned();
    assert!(
        NaiveDate::parse_from_str(
            created["activity"]["nextReviewDueOn"].as_str().unwrap(),
            "%Y-%m-%d"
        )
        .is_ok()
    );

    // Updating to the exact upper bound (65535) must succeed and produce a valid due date.
    let (st, updated) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/review-interval"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "int-u1",
            "expectedRevision": 1,
            "reviewIntervalDays": 65535
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{updated}");
    assert_eq!(updated["activity"]["reviewIntervalDays"], 65535);
    assert!(
        NaiveDate::parse_from_str(
            updated["activity"]["nextReviewDueOn"].as_str().unwrap(),
            "%Y-%m-%d"
        )
        .is_ok()
    );

    // 65536 exceeds u16::MAX and must fail with 400 invalid_request on both create and update.
    let mut over = f.activity_body("int-a2", "Over bound interval", "controller");
    over["reviewIntervalDays"] = json!(65536);
    let (st, err) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(over)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");

    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/review-interval"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "int-u2",
            "expectedRevision": 2,
            "reviewIntervalDays": 65536
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn missing_legal_basis_and_missing_retention_filters_exclude_processors() {
    let f = fixture(None).await;

    // 1. Active controller WITH legal basis and retention.
    let ctrl_complete = f.activity_body("filt-c1", "Complete controller", "controller");
    let (st, _) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(ctrl_complete)).await;
    assert_eq!(st, StatusCode::CREATED);

    // 2. Active controller WITHOUT legal basis or retention.
    let mut ctrl_missing = f.activity_body("filt-c2", "Incomplete controller", "controller");
    ctrl_missing["legalBasis"] = Value::Null;
    ctrl_missing["retentionPeriod"] = Value::Null;
    let (st, created_ctrl) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(ctrl_missing)).await;
    assert_eq!(st, StatusCode::CREATED, "{created_ctrl}");
    let ctrl_missing_id = created_ctrl["activity"]["id"].as_str().unwrap().to_owned();

    // 3. Active processor WITHOUT legal basis or retention (legitimate under Art. 30(2)).
    let mut proc_activity = f.activity_body("filt-p1", "Hosted processor service", "processor");
    proc_activity["legalBasis"] = Value::Null;
    proc_activity["retentionPeriod"] = Value::Null;
    proc_activity["controllerDetails"] = json!("Customer organisations acting as controllers");
    let (st, created_proc) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(proc_activity)).await;
    assert_eq!(st, StatusCode::CREATED, "{created_proc}");

    let (st, missing_basis) = call(
        &f.app,
        &format!("{ACTIVITIES}?missingLegalBasis=true"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{missing_basis}");
    assert_eq!(missing_basis["summary"]["withoutLegalBasis"], 1);
    let basis_rows = missing_basis["activities"].as_array().unwrap();
    assert_eq!(basis_rows.len(), 1, "{missing_basis}");
    assert_eq!(basis_rows[0]["id"], ctrl_missing_id);

    let (st, missing_retention) = call(
        &f.app,
        &format!("{ACTIVITIES}?missingRetention=true"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{missing_retention}");
    assert_eq!(missing_retention["summary"]["withoutRetention"], 1);
    let ret_rows = missing_retention["activities"].as_array().unwrap();
    assert_eq!(ret_rows.len(), 1, "{missing_retention}");
    assert_eq!(ret_rows[0]["id"], ctrl_missing_id);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn direct_export_records_processing_register_exported_access_event() {
    let f = fixture(None).await;
    let body = f.activity_body("dexp-a1", "Customer onboarding", "controller");
    let (st, created) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");

    let before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = 'processing_register_exported'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(before, 0);

    let (st, _, bytes) = raw_request(
        &f.app,
        Method::GET,
        "/api/processing-activities/export?role=controller&format=csv",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!bytes.is_empty());

    let after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1
           AND member_id = 'priya'
           AND kind = 'processing_register_exported'
           AND audit_engagement_id IS NULL",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(after, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn limits_follow_main_constants_and_utf8_body_limits() {
    let f = fixture(None).await;
    let _daniel = sign_in(&f.pool, &f.app, &f.workspace, "daniel", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'daniel', 'Daniel Okafor') ON CONFLICT DO NOTHING",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    // Worst-case 4-byte UTF-8 activity: 50-item tag lists, max-length text fields, and a 1,500-char
    // retention period (> old 500 cap), exceeding the old 64 KiB body limit without returning 413.
    let tag_pad = "🌍".repeat(157);
    let make_tags = |prefix: &str| -> Vec<String> {
        (0..50)
            .map(|i| format!("{prefix}{i:02}{tag_pad}"))
            .collect()
    };
    let long_text = "🌍".repeat(2000);
    let retention_1500 = "🌍".repeat(1500);

    let mut body = f.activity_body("utf8-act-1", &"🌍".repeat(160), "controller");
    body["purpose"] = json!(long_text);
    body["legalBasisNotes"] = json!(long_text);
    body["controllerDetails"] = json!(long_text);
    body["thirdCountryTransfers"] = json!(long_text);
    body["transferSafeguard"] = json!(long_text);
    body["retentionPeriod"] = json!(retention_1500);
    body["categoriesOfDataSubjects"] = json!(make_tags("s"));
    body["categoriesOfPersonalData"] = json!(make_tags("d"));
    body["recipients"] = json!(make_tags("r"));

    let (st, created) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let act_id = created["activity"]["id"].as_str().unwrap().to_owned();
    let saved_retention = created["activity"]["retentionPeriod"].as_str().unwrap();
    let saved_subjects = created["activity"]["categoriesOfDataSubjects"]
        .as_array()
        .unwrap();
    assert_eq!(saved_retention.chars().count(), 1500);
    assert_eq!(saved_subjects.len(), 50);

    // Caller `limit` query parameter is no longer accepted (fixed PAGE_SIZE).
    let (st, err) = call(
        &f.app,
        &format!("{ACTIVITIES}?limit=10"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");

    // Screen as required, then submit a DPIA with 4 multi-byte UTF-8 narratives at 16,000 chars
    // (matching policies::CONTENT_MAX) without hitting 413 or the old 4,000-char cap.
    let (st, scr) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "utf8-scr-1",
            "answers": {},
            "outcome": "required"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{scr}");

    let dpia_text = "🌍".repeat(16_000);
    let (st, dpia) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "utf8-dpia-1",
            "description": dpia_text,
            "necessityAndProportionality": dpia_text,
            "riskIds": [],
            "measures": dpia_text,
            "residualRisk": dpia_text,
            "dpoAdvice": dpia_text,
            "decision": "approved",
            "approverMemberId": "daniel"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dpia}");
    let saved_desc = dpia["record"]["description"].as_str().unwrap();
    let saved_advice = dpia["record"]["dpoAdvice"].as_str().unwrap();
    assert_eq!(saved_desc.chars().count(), 16_000);
    assert_eq!(saved_advice.chars().count(), 16_000);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rescreening_as_required_clears_latest_dpia_while_preserving_history() {
    let f = fixture(None).await;
    let _daniel = sign_in(&f.pool, &f.app, &f.workspace, "daniel", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'daniel', 'Daniel Okafor') ON CONFLICT DO NOTHING",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let body = f.activity_body("rescr-act-1", "Telemetry analytics", "controller");
    let (st, created) = call(&f.app, ACTIVITIES, Some(&f.operator), Some(body)).await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let act_id = created["activity"]["id"].as_str().unwrap().to_owned();

    // Screening #1 (required) + DPIA v1.
    let (st, scr1) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "rescr-1",
            "answers": { "systematicEvaluationOrProfiling": true },
            "outcome": "required"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{scr1}");
    let scr1_id = scr1["screening"]["id"].as_str().unwrap().to_owned();

    let (st, dpia1) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "rescr-dpia-1",
            "description": "Initial analytics DPIA",
            "necessityAndProportionality": "Aggregated telemetry only",
            "riskIds": [],
            "measures": "Short retention and pseudonymization",
            "residualRisk": "Limited risk of re-identification.",
            "decision": "approved",
            "approverMemberId": "daniel"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{dpia1}");
    let dpia1_id = dpia1["record"]["id"].as_str().unwrap().to_owned();

    // Re-screen as required -> latestDpia on detail must be null, while history retains DPIA v1.
    let (st, scr2) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "rescr-2",
            "answers": {
                "systematicEvaluationOrProfiling": true,
                "automatedDecisionMaking": true
            },
            "outcome": "required",
            "reason": "Added automated scoring"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{scr2}");
    let scr2_id = scr2["screening"]["id"].as_str().unwrap().to_owned();
    assert_ne!(scr1_id, scr2_id);

    let (st, detail) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert_eq!(detail["activity"]["dpiaStatus"], "required");
    assert_eq!(detail["latestScreening"]["id"], scr2_id);
    assert!(detail["latestDpia"].is_null(), "{detail}");

    let (st, records_page) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{records_page}");
    let records = records_page["records"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["id"], dpia1_id);
    assert_eq!(records[0]["screeningId"], scr1_id);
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn dpia_status_only_clears_when_latest_decision_is_approved() {
    let f = fixture(None).await;
    let _omar = sign_in(&f.pool, &f.app, &f.workspace, "omar", Role::Operator).await;

    let (st, created) = call(
        &f.app,
        ACTIVITIES,
        Some(&f.operator),
        Some(f.activity_body("dpia-dec-act", "Biometric access control", "controller")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let act_id = created["activity"]["id"].as_str().unwrap().to_owned();

    let (st, screened) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/screenings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "dpia-dec-scr-1",
            "answers": {
                "sensitiveOrSpecialCategoryData": true,
                "largeScaleProcessing": true
            },
            "outcome": "required",
            "reason": "Biometric templates processed across all facilities."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{screened}");
    assert_eq!(screened["activity"]["dpiaStatus"], "required");

    let record_decision = |request_id: &str, decision: &str| {
        json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": request_id,
            "description": "Facility biometric badge entry system.",
            "necessityAndProportionality": "Restricted to high-security server rooms.",
            "riskIds": [],
            "measures": "On-device templates and hardware-backed keys.",
            "residualRisk": "Limited risk of re-identification.",
            "decision": decision,
            "approverMemberId": "omar"
        })
    };

    // 1. consult_authority never clears dpiaStatus to completed on detail, register, summary, filter, or export.
    let (st, v1) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(record_decision("dpia-dec-v1", "consult_authority")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v1}");
    assert_eq!(v1["record"]["version"], 1);
    assert_eq!(v1["record"]["decision"], "consult_authority");
    assert_eq!(v1["activity"]["dpiaStatus"], "required");

    let (st, detail) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert_eq!(detail["activity"]["dpiaStatus"], "required");

    let (st, list_req) = call(
        &f.app,
        &format!("{ACTIVITIES}?dpiaStatus=required"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{list_req}");
    assert_eq!(list_req["activities"].as_array().unwrap().len(), 1);
    assert_eq!(list_req["activities"][0]["dpiaStatus"], "required");
    assert_eq!(list_req["summary"]["dpiaRequiredPending"], 1);
    assert_eq!(list_req["summary"]["dpiaCompleted"], 0);

    let (st, list_done) = call(
        &f.app,
        &format!("{ACTIVITIES}?dpiaStatus=completed"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{list_done}");
    assert_eq!(list_done["activities"].as_array().unwrap().len(), 0);

    let (st, _, export_bytes) = raw_request(
        &f.app,
        Method::GET,
        &format!("{ACTIVITIES}/export?role=controller&format=json"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let exported: Value = serde_json::from_slice(&export_bytes).unwrap();
    assert_eq!(exported["activities"][0]["dpiaStatus"], "required");

    // 2. rejected also leaves dpiaStatus as required.
    let (st, v2) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(record_decision("dpia-dec-v2", "rejected")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v2}");
    assert_eq!(v2["record"]["version"], 2);
    assert_eq!(v2["activity"]["dpiaStatus"], "required");

    // 3. approved clears dpiaStatus to completed across activity, summary, and export.
    let (st, v3) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(record_decision("dpia-dec-v3", "approved")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v3}");
    assert_eq!(v3["record"]["version"], 3);
    assert_eq!(v3["activity"]["dpiaStatus"], "completed");

    let (st, list_done_v3) = call(
        &f.app,
        &format!("{ACTIVITIES}?dpiaStatus=completed"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{list_done_v3}");
    assert_eq!(list_done_v3["activities"].as_array().unwrap().len(), 1);
    assert_eq!(list_done_v3["summary"]["dpiaCompleted"], 1);
    assert_eq!(list_done_v3["summary"]["dpiaRequiredPending"], 0);

    // 4. Updating an approved DPIA to consult_authority restores dpiaStatus to required.
    let (st, v4) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(record_decision("dpia-dec-v4", "consult_authority")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v4}");
    assert_eq!(v4["record"]["version"], 4);
    assert_eq!(v4["activity"]["dpiaStatus"], "required");

    // 5. approved_with_measures clears dpiaStatus to completed again.
    let (st, v5) = call(
        &f.app,
        &format!("{ACTIVITIES}/{act_id}/dpia/records"),
        Some(&f.operator),
        Some(record_decision("dpia-dec-v5", "approved_with_measures")),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{v5}");
    assert_eq!(v5["record"]["version"], 5);
    assert_eq!(v5["activity"]["dpiaStatus"], "completed");
}
