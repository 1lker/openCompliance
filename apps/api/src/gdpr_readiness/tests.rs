use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{Days, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::tests::{ORIGIN, call, sign_in},
};

const READINESS: &str = "/api/gdpr/readiness";
const PROFILE: &str = "/api/gdpr/profile";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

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

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
    participant: String,
}

async fn fixture() -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let workspace = access::random_token().unwrap();
    let app = router(&pool);
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    let participant = sign_in(&pool, &app, &workspace, "sam", Role::Participant).await;
    Fixture {
        pool,
        app,
        workspace,
        operator,
        participant,
    }
}

impl Fixture {
    async fn read(&self, query: &str) -> Value {
        let (status, body) = call(
            &self.app,
            &format!("{READINESS}{query}"),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn post(&self, path: &str, body: Value) -> Value {
        let (status, body) = call(&self.app, path, Some(&self.operator), Some(body)).await;
        assert!(status.is_success(), "{path}: {status} {body}");
        body
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_empty_workspace_reads_as_nothing_recorded_not_as_healthy() {
    let f = fixture().await;
    let body = f.read("").await;
    assert_eq!(body["framework"], "eu-gdpr");
    assert_eq!(body["edition"], "2016-679");
    assert_eq!(body["packActivated"], false);
    assert!(body["readiness"].is_null());
    assert_eq!(body["processing"]["totalActive"], 0);
    // No register is not a kept register (Article 30).
    assert_eq!(body["recordsOfProcessingKept"], false);
    assert_eq!(body["requests"]["total"], 0);
    assert!(body["requestRetentionDays"].is_null());
    assert_eq!(body["breaches"]["totalIncidents"], 0);
    assert_eq!(body["processors"]["personalDataVendors"], 0);
    assert_eq!(body["reviews"]["open"], 0);
    assert!(body["reviews"]["latestOpen"].is_null());

    let uk = f.read("?framework=uk-gdpr").await;
    assert_eq!(uk["framework"], "uk-gdpr");

    let (status, _) = call(
        &f.app,
        &format!("{READINESS}?framework=iso-iec-27001"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &f.app,
        &format!("{READINESS}?other=1"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn participants_and_signed_out_callers_cannot_read_the_overview() {
    let f = fixture().await;
    let (status, body) = call(&f.app, READINESS, Some(&f.participant), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "role_not_allowed");
    let (status, _) = call(&f.app, READINESS, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn each_register_is_counted_as_its_own_page_counts_it() {
    let f = fixture().await;
    let workspace = f.workspace.clone();

    f.post(
        "/api/framework-packs/shipped/eu-gdpr/2016-679/activation",
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "activate-gdpr",
            "active": true
        }),
    )
    .await;

    // A controller activity with a transfer and no safeguard, no legal basis and no retention.
    f.post(
        "/api/processing-activities",
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "activity-1",
            "name": "Workspace sign-in",
            "purpose": "Let members sign in to the workspace",
            "role": "controller",
            "categoriesOfDataSubjects": ["Members"],
            "categoriesOfPersonalData": ["Email"],
            "specialCategories": false,
            "largeScale": false,
            "recipients": [],
            "thirdCountryTransfers": "United States",
            "ownerMemberId": "priya",
            "reviewIntervalDays": 365
        }),
    )
    .await;

    // A proposed processor receiving personal data, with no agreement recorded yet.
    let vendor = f
        .post(
            "/api/vendors",
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "vendor-1",
                "name": "Mail relay",
                "service": "Transactional email",
                "ownerMemberId": "priya",
                "dataShared": "personal",
                "processingRole": "processor",
                "country": "Ireland"
            }),
        )
        .await;
    let vendor_id = vendor["vendor"]["id"].as_str().unwrap().to_owned();

    // A GDPR review, where a reviewer inspects the processor's record.
    sign_in(&f.pool, &f.app, &workspace, "daniel", Role::Reviewer).await;
    let review = f
        .post(
            "/api/audit-engagements",
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "review-1",
                "title": "Article 30 review",
                "assuranceType": "gdpr_review",
                "reviewerMemberId": "daniel",
                "periodFrom": "2026-01-01",
                "periodUntil": "2026-12-31",
                "accessStartsOn": "2026-01-01",
                "accessEndsOn": "2099-12-31",
                "selections": [],
                "vendorIds": [vendor_id]
            }),
        )
        .await;

    // A request received seventy days ago is past its one-month deadline today.
    let received_on = Utc::now()
        .date_naive()
        .checked_sub_days(Days::new(70))
        .unwrap();
    f.post(
        "/api/data-subject-requests",
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "dsr-1",
            "receivedOn": received_on.to_string(),
            "intakeChannel": "web_form",
            "processingRole": "controller",
            "requesterType": "customer_user",
            "requestTypes": ["access"],
            "summary": "Access request",
            "ownerMemberId": "priya",
            "identityVerificationStatus": "pending",
            "requesterDetails": { "fullName": "Synthetic Requester" }
        }),
    )
    .await;

    // A personal data breach whose 72 hours ran out without a decision.
    let aware_at = Utc::now() - chrono::Duration::hours(80);
    f.post(
        "/api/incidents",
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "incident-1",
            "title": "Export link shared too widely",
            "description": "Synthetic breach for the overview test.",
            "kind": "personal_data_breach",
            "severity": "high",
            "detectedAt": aware_at.to_rfc3339(),
            "ownerMemberId": "priya",
            "awareAt": aware_at.to_rfc3339(),
            "processingRole": "controller"
        }),
    )
    .await;

    let body = f.read("").await;
    assert_eq!(body["packActivated"], true);
    assert!(
        body["readiness"]["figure"]["applicable"].as_i64().unwrap() > 0,
        "{body}"
    );

    let processing = &body["processing"];
    assert_eq!(processing["totalActive"], 1);
    assert_eq!(processing["withoutLegalBasis"], 1);
    assert_eq!(processing["withoutRetention"], 1);
    assert_eq!(processing["neverReviewed"], 1);
    assert_eq!(body["recordsOfProcessingKept"], false);

    assert_eq!(body["requests"]["open"], 1);
    assert_eq!(body["requests"]["overdue"], 1);

    assert_eq!(body["breaches"]["openBreaches"], 1);
    assert_eq!(body["breaches"]["decisionPending"], 1);
    assert_eq!(body["breaches"]["pastDeadline"], 1);

    let processors = &body["processors"];
    assert_eq!(processors["personalDataVendors"], 1);
    assert_eq!(processors["withoutAgreement"], 1);
    assert_eq!(processors["activitiesWithTransfers"], 1);
    assert_eq!(processors["transfersWithoutSafeguard"], 1);

    assert_eq!(body["reviews"]["open"], 1);
    assert_eq!(body["reviews"]["closed"], 0);
    assert_eq!(body["reviews"]["latestOpen"]["id"], review["id"]);
    assert_eq!(body["reviews"]["latestOpen"]["title"], "Article 30 review");

    // The register pages count the same records.
    let (_, requests) = call(
        &f.app,
        "/api/data-subject-requests",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(requests["counts"]["overdue"], body["requests"]["overdue"]);
    let (_, incidents) = call(&f.app, "/api/incidents", Some(&f.operator), None).await;
    assert_eq!(
        incidents["summary"]["breachesPastDeadline"],
        body["breaches"]["pastDeadline"]
    );
}

async fn put(app: &Router, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::put(PROFILE)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_processor_only_workspace_has_controller_obligations_hidden() {
    let f = fixture().await;
    let before = f.read("").await;
    assert!(before["profile"].is_null());
    // Nothing recorded yet: every obligation stays in view.
    assert_eq!(before["controllerObligationsApply"], true);

    let profile = json!({
        "workspaceId": f.workspace,
        "memberId": "priya",
        "role": "processor",
        "dpoContact": "  Data protection officer, dpo@example.invalid  ",
        "representativeContact": "",
        "leadSupervisoryAuthority": "Data Protection Commission (Ireland)"
    });
    let (status, body) = put(&f.app, &f.operator, profile.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["profile"]["role"], "processor");
    assert_eq!(
        body["profile"]["dpoContact"],
        "Data protection officer, dpo@example.invalid"
    );
    assert!(body["profile"]["representativeContact"].is_null());
    assert_eq!(body["profile"]["updatedBy"]["id"], "priya");

    let after = f.read("").await;
    assert_eq!(after["profile"]["role"], "processor");
    assert_eq!(after["controllerObligationsApply"], false);

    let mut both = profile.clone();
    both["role"] = json!("controller_and_processor");
    let (status, _) = put(&f.app, &f.operator, both).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(f.read("").await["controllerObligationsApply"], true);

    let mut unknown = profile.clone();
    unknown["role"] = json!("joint_controller");
    assert_eq!(
        put(&f.app, &f.operator, unknown).await.0,
        StatusCode::BAD_REQUEST
    );
    let mut long = profile.clone();
    long["leadSupervisoryAuthority"] = json!("x".repeat(161));
    assert_eq!(
        put(&f.app, &f.operator, long).await.0,
        StatusCode::BAD_REQUEST
    );
    let mut two_lines = profile.clone();
    two_lines["dpoContact"] = json!("Name\nSecond line");
    assert_eq!(
        put(&f.app, &f.operator, two_lines).await.0,
        StatusCode::BAD_REQUEST
    );

    let mut elsewhere = profile.clone();
    elsewhere["workspaceId"] = json!("another-workspace");
    assert_eq!(
        put(&f.app, &f.operator, elsewhere).await.0,
        StatusCode::NOT_FOUND
    );

    let mut as_participant = profile;
    as_participant["memberId"] = json!("sam");
    let (status, body) = put(&f.app, &f.participant, as_participant).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}
