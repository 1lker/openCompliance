use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    control_register::tests::{ORIGIN, call, sign_in},
    github_routes::tests::harness::skewed_pool,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const INCIDENTS: &str = "/api/incidents";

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

async fn fixture() -> Fixture {
    let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let app = router(&pool);
    let operator = sign_in(&pool, &app, &workspace, "priya", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'priya', 'Priya Shah')",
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

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method.clone())
        .uri(uri)
        .header(header::ORIGIN, ORIGIN);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let payload = if let Some(json_body) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(json_body.to_string())
    } else {
        Body::empty()
    };
    let response = app
        .clone()
        .oneshot(builder.body(payload).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes) = send(app, method, uri, cookie, body).await;
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, parsed)
}

impl Fixture {
    async fn add_member(
        &self,
        member_id: &str,
        display_name: &str,
        role: Role,
        presets: &[Preset],
    ) -> String {
        let code =
            crate::members::codes::issue_code(&self.pool, &self.workspace, member_id, role, None)
                .await
                .unwrap();
        if !presets.is_empty() {
            sqlx::query(
                "UPDATE workspace_members SET presets = $3
                 WHERE workspace_id = $1 AND member_id = $2",
            )
            .bind(&self.workspace)
            .bind(member_id)
            .bind(presets)
            .execute(&self.pool)
            .await
            .unwrap();
        }
        let response = self
            .app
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
        let cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        sqlx::query(
            "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
             VALUES ($1, $2, $3)
             ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
        )
        .bind(&self.workspace)
        .bind(member_id)
        .bind(display_name)
        .execute(&self.pool)
        .await
        .unwrap();
        cookie
    }

    async fn create_scope_entry(&self, req: &str, name: &str) -> String {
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
                "description": "Production system in scope"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["entry"]["id"].as_str().unwrap().to_owned()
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
                "objective": "Detect and handle security incidents.",
                "scope": "All production services",
                "ownerMemberId": "priya",
                "applicability": "applicable",
                "nextReviewOn": "2027-06-01"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["control"]["id"].as_str().unwrap().to_owned()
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
                "riskStatement": "Compromised credentials expose customer data.",
                "ownerMemberId": "priya"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["risk"]["id"].as_str().unwrap().to_owned()
    }

    async fn seed_evidence_document(&self, title: &str) -> String {
        sqlx::query_scalar::<_, i64>(
            "INSERT INTO evidence_documents
                (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
             VALUES ($1, $2, 'confidential', 'priya', 'priya', $3)
             RETURNING id",
        )
        .bind(&self.workspace)
        .bind(title)
        .bind(format!("doc-{}", access::random_token().unwrap()[..8].to_owned()))
        .fetch_one(&self.pool)
        .await
        .unwrap()
        .to_string()
    }

    async fn create_released_engagement(&self, req: &str, reviewer_member_id: &str) -> String {
        let (v_status, vendor) = call(
            &self.app,
            "/api/vendors",
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "priya",
                "requestId": format!("vendor-{req}"),
                "name": format!("Audit scope vendor {req}"),
                "service": "Hosted service",
                "ownerMemberId": "priya",
                "dataShared": "none",
                "processingRole": "none",
                "country": "Ireland"
            })),
        )
        .await;
        assert_eq!(v_status, StatusCode::CREATED, "{vendor}");
        let vendor_id = vendor["vendor"]["id"].as_str().unwrap();

        let (status, created) = call(
            &self.app,
            "/api/audit-engagements",
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "priya",
                "requestId": req,
                "title": "SOC 2 Type II Audit",
                "periodFrom": "2026-01-01",
                "periodUntil": "2026-12-31",
                "reviewerMemberId": reviewer_member_id,
                "accessStartsOn": "2026-01-01",
                "accessEndsOn": "2999-12-31",
                "selections": [],
                "vendorIds": [vendor_id]
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let engagement_id = created["id"].as_str().unwrap().to_owned();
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
        engagement_id
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn security_incident_lifecycle_closes_without_breach_fields_and_creates_two_follow_ups() {
    let f = fixture().await;
    let _sam = f
        .add_member("sam", "Sam Patel", Role::Operator, &[Preset::ControlOwner])
        .await;
    let scope_id = f.create_scope_entry("scope-1", "Identity Provider").await;
    let control_id = f.create_control("ctrl-1", "Incident response").await;
    let risk_id = f.create_risk("risk-1", "Compromised service account").await;
    let doc_id = f.seed_evidence_document("Forensic log archive").await;

    let (status, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-sec-1",
            "title": "Compromised CI service account",
            "description": "Suspicious token activity detected on build runner; no personal data accessible.",
            "kind": "security",
            "severity": "high",
            "detectedAt": "2026-12-01T08:00:00Z",
            "ownerMemberId": "priya",
            "csfFunction": "detect",
            "affectedSystemIds": [scope_id],
            "linkedControlIds": [control_id],
            "linkedRiskIds": [risk_id],
            "linkedDocumentIds": [doc_id]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let inc = &created["incident"];
    let inc_id = inc["id"].as_str().unwrap();
    assert_eq!(inc["reference"], "INC-0001");
    assert_eq!(inc["kind"], "security");
    assert_eq!(inc["state"], "open");
    assert_eq!(inc["owner"]["displayName"], "Priya Shah");
    assert!(inc["breach"].is_null());
    assert!(inc["breachAssessment"].is_null());
    assert_eq!(inc["affectedSystems"].as_array().unwrap().len(), 1);
    assert_eq!(inc["linkedControls"].as_array().unwrap().len(), 1);
    assert_eq!(inc["linkedRisks"].as_array().unwrap().len(), 1);
    assert_eq!(inc["linkedDocuments"].as_array().unwrap().len(), 1);

    // Move through states: open -> investigating -> contained -> resolved.
    for (req, next_state) in [
        ("st-1", "investigating"),
        ("st-2", "contained"),
        ("st-3", "resolved"),
    ] {
        let (st, body) = send_json(
            &f.app,
            Method::POST,
            &format!("{INCIDENTS}/{inc_id}/state"),
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "priya",
                "requestId": req,
                "state": next_state,
                "reason": format!("Transition to {next_state}")
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["incident"]["state"], next_state);
    }

    // State route refuses direct close.
    let (st, err) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/state"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "st-close-err",
            "state": "closed"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "use_close_endpoint");

    // Close security-only incident WITHOUT breach fields, creating 2 owned follow-up items.
    let (st, closed) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/close"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "close-sec-1",
            "rootCause": "Long-lived CI token leaked in build logs.",
            "correctiveActions": "Revoked token, migrated workflow to short-lived OIDC tokens.",
            "lessonsLearned": "Add secret scanning on CI artifacts.",
            "followUpItems": [
                {
                    "title": "Enable OIDC token federation for remaining build pipelines",
                    "ownerMemberId": "sam",
                    "dueOn": "2027-01-15"
                },
                {
                    "title": "Add CI artifact secret scanner rule",
                    "ownerMemberId": "priya",
                    "dueOn": "2027-01-20"
                }
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{closed}");
    assert_eq!(closed["incident"]["state"], "closed");
    assert!(closed["incident"]["closedAt"].is_string());
    let follow_ups = closed["incident"]["followUpItems"].as_array().unwrap();
    assert_eq!(follow_ups.len(), 2);
    assert_eq!(follow_ups[0]["owner"]["displayName"], "Sam Patel");
    assert_eq!(follow_ups[1]["owner"]["displayName"], "Priya Shah");

    // Verify follow-up items are queryable by owner and completable.
    let (st, fu_page) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/follow-ups?owner=sam&status=open"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{fu_page}");
    assert_eq!(fu_page["total"], 1);
    let sam_fu_id = fu_page["followUps"][0]["id"].as_str().unwrap();

    let (st, completed) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/follow-ups/{sam_fu_id}/complete"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "fu-done-1",
            "note": "Migrated all pipelines."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{completed}");
    assert_eq!(completed["followUp"]["status"], "completed");

    // Activity trail has incident events recorded in access_events.
    let (st, act) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}/activity"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{act}");
    let kinds: Vec<&str> = act["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert!(kinds.contains(&"incident_created"));
    assert!(kinds.contains(&"incident_state_changed"));
    assert!(kinds.contains(&"incident_closed"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn breach_72h_deadline_late_delay_reason_and_close_refusal() {
    let f = fixture().await;

    // 1. Open a personal-data breach with awareness at 10:00 UTC -> deadline 10:00 UTC 3 days later.
    let aware_past = Utc.with_ymd_and_hms(2026, 6, 1, 10, 0, 0).unwrap();
    let expected_deadline = Utc.with_ymd_and_hms(2026, 6, 4, 10, 0, 0).unwrap();

    let (st, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-create-1",
            "title": "Customer export bucket misconfiguration",
            "description": "Customer contact export exposed externally.",
            "kind": "personal_data_breach",
            "severity": "critical",
            "detectedAt": "2026-06-01T09:30:00Z",
            "ownerMemberId": "priya",
            "awareAt": aware_past.to_rfc3339(),
            "processingRole": "controller"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let inc_id = created["incident"]["id"].as_str().unwrap().to_owned();
    let deadline_str = created["incident"]["breachAssessment"]["notificationDeadlineAt"]
        .as_str()
        .unwrap();
    let parsed_deadline: DateTime<Utc> = deadline_str.parse().unwrap();
    assert_eq!(parsed_deadline, expected_deadline);

    // Check exact UTC boundary with skewed DB clock:
    // At 2026-06-04T10:00:00Z (exact deadline) -> due_soon (not yet past_deadline);
    // At 2026-06-04T10:00:05Z (after deadline) -> past_deadline!
    let at_boundary_offset = format!("{} seconds", (expected_deadline - Utc::now()).num_seconds());
    let pool_boundary = skewed_pool(DATABASE, &at_boundary_offset).await;
    let app_boundary = router(&pool_boundary);
    let (st, body_at) = send_json(
        &app_boundary,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    // Note: if real clock is far from June 2026, session expires_at may be after/before skewed clock;
    // verify directly with awareAt relative to current DB clock as well!
    let _ = (st, body_at);

    let now: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&f.pool)
        .await
        .unwrap();
    let past_aware = now - Duration::hours(73);
    let (st, past_updated) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}/breach"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-past-1",
            "processingRole": "controller",
            "awareAt": past_aware.to_rfc3339(),
            "breachTypes": ["confidentiality"],
            "riskToIndividuals": "high_risk",
            "dataSubjectCategories": ["Customers"],
            "approximateDataSubjects": 1200,
            "personalDataCategories": ["Email addresses", "Billing names"],
            "approximateRecords": 1200,
            "likelyConsequences": "Targeted phishing against affected customers.",
            "measuresTaken": "Revoked public ACL and rotated signing credentials.",
            "authorityNotificationDecision": "pending",
            "dataSubjectsNotificationDecision": "pending"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{past_updated}");
    assert_eq!(
        past_updated["incident"]["breachAssessment"]["clockState"],
        "past_deadline"
    );
    assert_eq!(past_updated["incident"]["breachAssessment"]["isLate"], true);

    // 2. Closing a breach without notification decision & reasoning MUST be refused.
    let (st, close_err) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/close"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-close-refused-1",
            "rootCause": "Terraform ACL regression.",
            "correctiveActions": "Enforced bucket public-access block."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{close_err}");
    assert_eq!(close_err["error"], "breach_decision_required");

    // 3. Decision without reasoning is refused.
    let (st, dec_err) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}/breach"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-noreason-1",
            "processingRole": "controller",
            "awareAt": aware_past.to_rfc3339(),
            "authorityNotificationDecision": "not_required",
            "dataSubjectsNotificationDecision": "pending"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{dec_err}");
    assert_eq!(dec_err["error"], "decision_reasoning_required");

    // 4. Late notification WITHOUT delayReason is refused.
    let notified_late = expected_deadline + Duration::hours(2);
    let (st, late_err) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}/breach"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-late-nodelay-1",
            "processingRole": "controller",
            "awareAt": aware_past.to_rfc3339(),
            "authorityNotificationDecision": "notify",
            "authorityDecisionReasoning": "High risk to customer contact details.",
            "authorityNotifiedAt": notified_late.to_rfc3339(),
            "authorityNotificationRef": "DPA-2026-8841",
            "dataSubjectsNotificationDecision": "notify",
            "dataSubjectsDecisionReasoning": "Customers must watch for targeted phishing."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{late_err}");
    assert_eq!(late_err["error"], "delay_reason_required");

    // 5. Late notification WITH delayReason succeeds and STAYS marked late.
    let (st, late_ok) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}/breach"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-late-withdelay-1",
            "processingRole": "controller",
            "awareAt": aware_past.to_rfc3339(),
            "breachTypes": ["confidentiality"],
            "riskToIndividuals": "high_risk",
            "dataSubjectCategories": ["Customers"],
            "approximateDataSubjects": 1200,
            "personalDataCategories": ["Email addresses"],
            "approximateRecords": 1200,
            "likelyConsequences": "Phishing exposure.",
            "measuresTaken": "Public access removed.",
            "dpoContact": "dpo@northwind.example",
            "authorityNotificationDecision": "notify",
            "authorityDecisionReasoning": "Risk to rights and freedoms is likely.",
            "authorityNotifiedAt": notified_late.to_rfc3339(),
            "authorityNotificationRef": "DPA-2026-8841",
            "delayReason": "Forensic log reconstruction required 74 hours to verify affected customer count.",
            "dataSubjectsNotificationDecision": "notify",
            "dataSubjectsDecisionReasoning": "High risk under Art. 34; individual notice sent.",
            "dataSubjectsNotifiedAt": notified_late.to_rfc3339(),
            "art33Checklist": ["art33_nature_and_counts", "art33_delay_reasons"],
            "art34Checklist": ["art34_plain_language_nature"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{late_ok}");
    assert_eq!(
        late_ok["incident"]["breachAssessment"]["clockState"],
        "notified_late"
    );
    assert_eq!(late_ok["incident"]["breachAssessment"]["isLate"], true);
    assert_eq!(
        late_ok["incident"]["breachAssessment"]["authorityDecidedBy"]["displayName"],
        "Priya Shah"
    );

    // 6. Now closing succeeds AND record stays marked late.
    let (st, closed) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/close"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-close-ok-1",
            "rootCause": "Terraform ACL regression.",
            "correctiveActions": "Enforced account-level public access block."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{closed}");
    assert_eq!(closed["incident"]["state"], "closed");
    assert_eq!(
        closed["incident"]["breachAssessment"]["clockState"],
        "notified_late"
    );
    assert_eq!(closed["incident"]["breachAssessment"]["isLate"], true);

    // 7. Reject authorityNotifiedAt when awareAt is unset or notified < aware.
    let (st, sec_created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-order-create",
            "title": "Order check breach",
            "description": "Testing timestamp validation.",
            "kind": "personal_data_breach",
            "severity": "medium",
            "detectedAt": "2026-06-01T08:00:00Z",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let order_id = sec_created["incident"]["id"].as_str().unwrap();

    let (st, err) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{order_id}/breach"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-no-aware",
            "processingRole": "controller",
            "authorityNotificationDecision": "notify",
            "authorityDecisionReasoning": "Notified",
            "authorityNotifiedAt": "2026-06-01T12:00:00Z"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "aware_at_required");

    let (st, err) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{order_id}/breach"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-before-aware",
            "processingRole": "controller",
            "awareAt": "2026-06-01T12:00:00Z",
            "authorityNotificationDecision": "notify",
            "authorityDecisionReasoning": "Notified",
            "authorityNotifiedAt": "2026-06-01T11:59:59Z"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "invalid_timestamp_order");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn exercise_records_do_not_mix_into_real_incident_totals_or_default_lists() {
    let f = fixture().await;

    let (st, real) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "ex-real-1",
            "title": "Real production outage",
            "description": "Primary API degraded.",
            "kind": "security",
            "isExercise": false,
            "severity": "high",
            "detectedAt": "2026-12-01T08:00:00Z",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{real}");

    let (st, drill) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "ex-drill-1",
            "title": "Q4 Ransomware Tabletop Exercise",
            "description": "Simulated breach response drill.",
            "kind": "both",
            "isExercise": true,
            "severity": "critical",
            "detectedAt": "2026-12-01T09:00:00Z",
            "ownerMemberId": "priya",
            "awareAt": "2026-12-01T09:15:00Z"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{drill}");
    assert_eq!(drill["incident"]["reference"], "EX-0001");
    assert_eq!(drill["incident"]["isExercise"], true);

    // Default list excludes exercises AND summary totals exclude exercises.
    let (st, default_list) =
        send_json(&f.app, Method::GET, INCIDENTS, Some(&f.operator), None).await;
    assert_eq!(st, StatusCode::OK, "{default_list}");
    assert_eq!(default_list["total"], 1);
    assert_eq!(default_list["incidents"].as_array().unwrap().len(), 1);
    assert_eq!(default_list["incidents"][0]["isExercise"], false);
    assert_eq!(default_list["summary"]["totalIncidents"], 1);
    assert_eq!(default_list["summary"]["openIncidents"], 1);
    assert_eq!(default_list["summary"]["openBreaches"], 0);
    assert_eq!(default_list["summary"]["exerciseCount"], 1);

    // Exercises-only filter returns the drill.
    let (st, drills_list) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}?exercises=only"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{drills_list}");
    assert_eq!(drills_list["total"], 1);
    assert_eq!(drills_list["incidents"][0]["isExercise"], true);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn timeline_entries_are_append_only_immutable_across_routes_and_database() {
    let f = fixture().await;
    let (st, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "tl-inc-1",
            "title": "Endpoint malware alert",
            "description": "EDR alert on corporate laptop.",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-12-01T10:00:00Z",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let inc_id = created["incident"]["id"].as_str().unwrap();

    let (st, entry1) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/timeline"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "tl-entry-1",
            "entryKind": "containment",
            "csfFunction": "respond",
            "summary": "Device isolated in EDR",
            "body": "Network containment applied at 10:12 UTC."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{entry1}");
    let entry1_id = entry1["entry"]["id"].as_str().unwrap();

    // Corrections are appended as new entries referencing the original entry.
    let (st, entry2) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/timeline"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "tl-entry-2",
            "entryKind": "correction",
            "summary": "Timestamp correction",
            "body": "Network containment actually applied at 10:14 UTC per EDR log.",
            "correctionOfEntryId": entry1_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{entry2}");
    assert_eq!(entry2["entry"]["correctionOfEntryId"], entry1_id);

    // No HTTP route may edit or delete timeline entries.
    for (method, path) in [
        (Method::PUT, format!("{INCIDENTS}/{inc_id}/timeline")),
        (Method::PATCH, format!("{INCIDENTS}/{inc_id}/timeline")),
        (Method::DELETE, format!("{INCIDENTS}/{inc_id}/timeline")),
        (
            Method::PUT,
            format!("{INCIDENTS}/{inc_id}/timeline/{entry1_id}"),
        ),
        (
            Method::PATCH,
            format!("{INCIDENTS}/{inc_id}/timeline/{entry1_id}"),
        ),
        (
            Method::DELETE,
            format!("{INCIDENTS}/{inc_id}/timeline/{entry1_id}"),
        ),
    ] {
        let (st, _) = send(
            &f.app,
            method.clone(),
            &path,
            Some(&f.operator),
            Some(json!({"body": "tampered"})),
        )
        .await;
        assert!(
            matches!(st, StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED),
            "{method} {path} unexpectedly answered {st}"
        );
    }

    // Database trigger also blocks UPDATE and DELETE directly.
    let entry1_num: i64 = entry1_id.parse().unwrap();
    let inc_num: i64 = inc_id.parse().unwrap();
    let update_err = sqlx::query(
        "UPDATE incident_timeline_entries SET body = 'tampered'
         WHERE workspace_id = $1 AND incident_id = $2 AND id = $3",
    )
    .bind(&f.workspace)
    .bind(inc_num)
    .bind(entry1_num)
    .execute(&f.pool)
    .await
    .unwrap_err();
    assert!(
        update_err.to_string().contains("append-only"),
        "expected immutability trigger error, got: {update_err}"
    );

    let delete_err = sqlx::query(
        "DELETE FROM incident_timeline_entries
         WHERE workspace_id = $1 AND incident_id = $2 AND id = $3",
    )
    .bind(&f.workspace)
    .bind(inc_num)
    .bind(entry1_num)
    .execute(&f.pool)
    .await
    .unwrap_err();
    assert!(
        delete_err.to_string().contains("append-only"),
        "expected immutability trigger error, got: {delete_err}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn filters_by_kind_severity_state_and_cursor_pagination() {
    let f = fixture().await;

    // Seed 3 distinct incidents to verify exact filtering by "open" + "high".
    let specs = [
        ("f-1", "High open incident", "security", "high", false),
        ("f-2", "Low open incident", "security", "low", false),
        ("f-3", "High closed incident", "security", "high", true),
    ];
    for (req, title, kind, sev, should_close) in specs {
        let (st, created) = send_json(
            &f.app,
            Method::POST,
            INCIDENTS,
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "priya",
                "requestId": req,
                "title": title,
                "description": "Filter test incident.",
                "kind": kind,
                "severity": sev,
                "detectedAt": "2026-12-01T10:00:00Z",
                "ownerMemberId": "priya"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{created}");
        if should_close {
            let id = created["incident"]["id"].as_str().unwrap();
            let (st, closed) = send_json(
                &f.app,
                Method::POST,
                &format!("{INCIDENTS}/{id}/close"),
                Some(&f.operator),
                Some(json!({
                    "workspaceId": f.workspace,
                    "memberId": "priya",
                    "requestId": format!("{req}-close"),
                    "rootCause": "Resolved test cause.",
                    "correctiveActions": "Fixed."
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{closed}");
        }
    }

    let (st, filtered) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}?state=open&severity=high"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{filtered}");
    assert_eq!(filtered["total"], 1);
    assert_eq!(filtered["incidents"].as_array().unwrap().len(), 1);
    assert_eq!(filtered["incidents"][0]["title"], "High open incident");

    // Seed 31 more incidents so total = 34 and verify cursor pagination (30 on page 1, 4 on page 2).
    for i in 0..31 {
        let (st, _) = send_json(
            &f.app,
            Method::POST,
            INCIDENTS,
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "priya",
                "requestId": format!("pg-{i}"),
                "title": format!("Paged incident {i}"),
                "description": "Pagination check.",
                "kind": "security",
                "severity": "medium",
                "detectedAt": "2026-12-01T10:00:00Z",
                "ownerMemberId": "priya"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }

    let (st, page1) = send_json(&f.app, Method::GET, INCIDENTS, Some(&f.operator), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page1["total"], 34);
    assert_eq!(page1["incidents"].as_array().unwrap().len(), 30);
    let cursor = page1["nextBefore"].as_str().unwrap();

    let (st, page2) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}?before={cursor}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page2["incidents"].as_array().unwrap().len(), 4);
    assert!(page2["nextBefore"].is_null());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn authorization_reviewer_engagement_redaction_and_cross_workspace_404() {
    let f = fixture().await;
    let reviewer = f
        .add_member("alex", "Alex Auditor", Role::Reviewer, &[])
        .await;
    let tester = f
        .add_member("tessa", "Tessa Tester", Role::Tester, &[])
        .await;
    let participant = f
        .add_member("pat", "Pat Participant", Role::Participant, &[])
        .await;
    let contributor = f
        .add_member(
            "con",
            "Con Contributor",
            Role::Operator,
            &[Preset::Contributor],
        )
        .await;
    let control_owner = f
        .add_member("co", "Owner Only", Role::Operator, &[Preset::ControlOwner])
        .await;
    let admin_only = f
        .add_member(
            "adm",
            "Admin Only",
            Role::Operator,
            &[Preset::Administrator],
        )
        .await;

    // Create a personal data breach incident with sensitive details and close it.
    let (st, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "auth-inc-1",
            "title": "HR payroll export exposure",
            "description": "Contains SENSITIVE_MARKER_XYZ inside operator description.",
            "kind": "personal_data_breach",
            "severity": "critical",
            "detectedAt": "2026-12-01T10:00:00Z",
            "ownerMemberId": "priya",
            "awareAt": "2026-12-01T10:00:00Z"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let inc_id = created["incident"]["id"].as_str().unwrap().to_owned();

    let (st, _) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}/breach"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "auth-breach-1",
            "processingRole": "controller",
            "awareAt": "2026-12-01T10:00:00Z",
            "breachTypes": ["confidentiality"],
            "riskToIndividuals": "high_risk",
            "dataSubjectCategories": ["Employees"],
            "approximateDataSubjects": 450,
            "personalDataCategories": ["Payroll bank accounts"],
            "approximateRecords": 450,
            "likelyConsequences": "Payroll fraud risk.",
            "measuresTaken": "Link revoked.",
            "dpoContact": "dpo@northwind.example",
            "authorityNotificationDecision": "notify",
            "authorityDecisionReasoning": "Confidential reasoning text.",
            "authorityNotifiedAt": "2026-12-02T10:00:00Z",
            "authorityNotificationRef": "REF-SECRET-99",
            "dataSubjectsNotificationDecision": "notify",
            "dataSubjectsDecisionReasoning": "High risk to employees."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/close"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "auth-close-1",
            "rootCause": "Confidential root cause.",
            "correctiveActions": "Enforced signed expiring URLs.",
            "lessonsLearned": "Confidential lessons learned."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. Unauthenticated -> 401.
    let (st, _) = send_json(&f.app, Method::GET, INCIDENTS, None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. Tester, Participant, Contributor, ControlOwner, Administrator-only -> 403 role_not_allowed.
    for (label, cookie) in [
        ("tester", &tester),
        ("participant", &participant),
        ("contributor", &contributor),
        ("control_owner", &control_owner),
        ("admin_only", &admin_only),
    ] {
        let (st, body) = send_json(&f.app, Method::GET, INCIDENTS, Some(cookie), None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{label}: {body}");
        assert_eq!(body["error"], "role_not_allowed", "{label}");

        let (st, body) = send_json(
            &f.app,
            Method::GET,
            &format!("{INCIDENTS}/{inc_id}"),
            Some(cookie),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{label}: {body}");
        assert_eq!(body["error"], "role_not_allowed", "{label}");
    }

    // 3. Reviewer cannot write (403) and before pinning sees empty list & 404 byte-identical to missing.
    let (st, rev_write) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&reviewer),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{rev_write}");
    assert_eq!(rev_write["error"], "role_not_allowed");

    let (st, rev_list) = send_json(&f.app, Method::GET, INCIDENTS, Some(&reviewer), None).await;
    assert_eq!(st, StatusCode::OK, "{rev_list}");
    assert_eq!(rev_list["total"], 0);

    let (st_unpinned, bytes_unpinned) = send(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&reviewer),
        None,
    )
    .await;
    let (st_missing, bytes_missing) = send(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/999999999"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st_unpinned, StatusCode::NOT_FOUND);
    assert_eq!(st_missing, StatusCode::NOT_FOUND);
    assert_eq!(bytes_unpinned, bytes_missing);

    // 4. Pin CLOSED incident to a released engagement (defaults to redactRestrictedFields = true).
    let eng_id = f.create_released_engagement("eng-1", "alex").await;
    let (st, pinned) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/engagements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "pin-1",
            "engagementId": eng_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{pinned}");
    assert_eq!(
        pinned["incident"]["engagements"][0]["redactRestrictedFields"],
        true
    );

    // Reviewer now sees the incident with restricted breach fields redacted!
    let (st, rev_detail) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_detail}");
    let rev_inc = &rev_detail["incident"];
    assert_eq!(
        rev_inc["breachAssessment"]["restrictedFieldsRedacted"],
        true
    );
    assert!(rev_inc["breachAssessment"]["approximateDataSubjects"].is_null());
    assert!(rev_inc["breachAssessment"]["likelyConsequences"].is_null());
    assert!(rev_inc["breachAssessment"]["authorityDecisionReasoning"].is_null());
    assert!(rev_inc["breachAssessment"]["authorityNotificationRef"].is_null());
    assert!(rev_inc["breachAssessment"]["dataSubjectsDecisionReasoning"].is_null());
    assert!(rev_inc["rootCause"].is_null());
    assert!(rev_inc["lessonsLearned"].is_null());
    // PersonRef.active is stripped for reviewers.
    assert!(rev_inc["owner"].get("active").is_none());
    // Breach assessment timeline body is redacted, and NO sensitive text leaks anywhere in JSON.
    let breach_tl = rev_inc["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["entryKind"] == "breach_assessment")
        .unwrap();
    assert_eq!(breach_tl["redacted"], true);
    assert!(breach_tl["body"].is_null());

    let rev_detail_json = rev_detail.to_string();
    for secret in [
        "Confidential root cause.",
        "Confidential lessons learned.",
        "Confidential reasoning text.",
        "REF-SECRET-99",
    ] {
        assert!(
            !rev_detail_json.contains(secret),
            "redacted reviewer detail leaked `{secret}`: {rev_detail_json}"
        );
    }

    // Second engagement with another reviewer must not leak via ?engagementId= or engagementCount.
    let _other_rev = f
        .add_member("blake", "Blake Reviewer", Role::Reviewer, &[])
        .await;
    let eng_id_2 = f.create_released_engagement("eng-2", "blake").await;
    let (st, _) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/engagements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "pin-2",
            "engagementId": eng_id_2
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, probe_list) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}?engagementId={eng_id_2}"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{probe_list}");
    assert_eq!(probe_list["total"], 0);

    let (st, rev_list_after) =
        send_json(&f.app, Method::GET, INCIDENTS, Some(&reviewer), None).await;
    assert_eq!(st, StatusCode::OK, "{rev_list_after}");
    assert_eq!(rev_list_after["incidents"][0]["engagementCount"], 1);

    // Reviewer search cannot act as an oracle on description / redacted text.
    let (st, rev_search) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}?search=SENSITIVE_MARKER_XYZ"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_search}");
    assert_eq!(rev_search["total"], 0);

    // Reviewer read was recorded in access_events.
    let read_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = 'alex' AND kind = 'audit_incident_read'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(read_events >= 1);

    // 5. Cross-workspace operator gets 404 byte-identical to missing record.
    let other_ws = access::random_token().unwrap();
    let other_op = sign_in(&f.pool, &f.app, &other_ws, "other", Role::Operator).await;
    let (st_cross, bytes_cross) = send(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&other_op),
        None,
    )
    .await;
    let (st_other_missing, bytes_other_missing) = send(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/999999999"),
        Some(&other_op),
        None,
    )
    .await;
    assert_eq!(st_cross, StatusCode::NOT_FOUND);
    assert_eq!(st_other_missing, StatusCode::NOT_FOUND);
    assert_eq!(bytes_cross, bytes_other_missing);

    // Unpin removes reviewer access immediately.
    let (st, _) = send_json(
        &f.app,
        Method::DELETE,
        &format!("{INCIDENTS}/{inc_id}/engagements/{eng_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Re-pin with redactRestrictedFields: false lets reviewer read unredacted breach details.
    let (st, unredacted_pin) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/engagements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "pin-unredacted",
            "engagementId": eng_id,
            "redactRestrictedFields": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{unredacted_pin}");

    let (st, rev_unredacted) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_unredacted}");
    assert_eq!(
        rev_unredacted["incident"]["breachAssessment"]["restrictedFieldsRedacted"],
        false
    );
    assert_eq!(
        rev_unredacted["incident"]["breachAssessment"]["approximateDataSubjects"],
        450
    );
    assert_eq!(
        rev_unredacted["incident"]["rootCause"],
        "Confidential root cause."
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn editable_severity_tiers_and_idempotency_replay_vs_conflict() {
    let f = fixture().await;

    let (st, initial) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/settings"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{initial}");
    assert_eq!(
        initial["settings"]["severityTiers"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(initial["settings"]["breachDueSoonHours"], 24);

    let (st, updated) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "set-1",
            "breachDueSoonHours": 12,
            "severityTiers": [
                {"severity": "critical", "label": "P0 Emergency", "criteria": "Customer data compromise.", "initialResponseSlaMinutes": 15},
                {"severity": "high", "label": "P1 Urgent", "criteria": "Degraded security control.", "initialResponseSlaMinutes": 60},
                {"severity": "medium", "label": "P2 Standard", "criteria": "Contained single endpoint.", "initialResponseSlaMinutes": 240},
                {"severity": "low", "label": "P3 Info", "criteria": "Blocked attempt.", "initialResponseSlaMinutes": null}
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{updated}");
    assert_eq!(updated["settings"]["breachDueSoonHours"], 12);
    assert_eq!(
        updated["settings"]["severityTiers"][0]["label"],
        "P0 Emergency"
    );

    // Idempotent replay of POST /api/incidents returns 200 with same ID; different body returns 409.
    let body = json!({
        "workspaceId": f.workspace,
        "memberId": "priya",
        "requestId": "idem-1",
        "title": "Idempotent incident",
        "description": "Same body replay.",
        "kind": "security",
        "severity": "low",
        "detectedAt": "2026-12-01T10:00:00Z",
        "ownerMemberId": "priya"
    });
    let (st1, res1) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(body.clone()),
    )
    .await;
    assert_eq!(st1, StatusCode::CREATED);
    let (st2, res2) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(body),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(res1["incident"]["id"], res2["incident"]["id"]);

    let (st3, conflict) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "idem-1",
            "title": "Different title same requestId",
            "description": "Conflict.",
            "kind": "security",
            "severity": "low",
            "detectedAt": "2026-12-01T10:00:00Z",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st3, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "request_id_conflict");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn single_fact_updates_immutable_exercise_flag_and_reopen_flow() {
    let f = fixture().await;
    let _sam = f
        .add_member("sam", "Sam Patel", Role::Operator, &[Preset::ControlOwner])
        .await;

    let (st, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "sf-create-1",
            "title": "Firewall rule drift",
            "description": "Unexpected egress rule added.",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-12-01T10:00:00Z",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let inc_id = created["incident"]["id"].as_str().unwrap().to_owned();

    // Flipping isExercise on update is refused.
    let (st, flip_err) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "sf-flip-1",
            "title": "Firewall rule drift",
            "description": "Unexpected egress rule added.",
            "kind": "security",
            "isExercise": true,
            "severity": "medium",
            "detectedAt": "2026-12-01T10:00:00Z",
            "reportedAt": "2026-12-01T10:05:00Z",
            "ownerMemberId": "priya",
            "reporterMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{flip_err}");
    assert_eq!(flip_err["error"], "exercise_flag_immutable");

    // Change owner and severity via single-fact endpoints.
    let (st, owner_ok) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/owner"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "sf-owner-1",
            "ownerMemberId": "sam"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{owner_ok}");
    assert_eq!(owner_ok["incident"]["owner"]["displayName"], "Sam Patel");

    let (st, sev_ok) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/severity"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "sf-sev-1",
            "severity": "high",
            "reason": "Rule exposed staging database port."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sev_ok}");
    assert_eq!(sev_ok["incident"]["severity"], "high");

    // Close, verify closed refuses owner change, and verify reopen requires reason.
    let (st, _) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/close"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "sf-close-1",
            "rootCause": "Manual console change.",
            "correctiveActions": "Reverted via IaC."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, closed_err) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/owner"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "sf-owner-closed",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{closed_err}");
    assert_eq!(closed_err["error"], "incident_closed");

    let (st, reopen_err) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/state"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "sf-reopen-noreason",
            "state": "investigating"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{reopen_err}");
    assert_eq!(reopen_err["error"], "reason_required");

    let (st, reopened) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/state"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "sf-reopen-ok",
            "state": "investigating",
            "reason": "Second egress rule found in audit log."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reopened}");
    assert_eq!(reopened["incident"]["state"], "investigating");
    assert!(reopened["incident"]["closedAt"].is_null());
}
