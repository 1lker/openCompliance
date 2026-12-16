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

mod bulk_owner;
mod sort;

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
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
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

    async fn seed_restricted_evidence_document(&self, title: &str) -> String {
        sqlx::query_scalar::<_, i64>(
            "INSERT INTO evidence_documents
                (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
             VALUES ($1, $2, 'restricted', 'priya', 'priya', $3)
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

    async fn pin_document_to_engagement(
        &self,
        engagement_id: &str,
        control_id: &str,
        document_id: &str,
        digest_hex: &str,
        withdrawn: bool,
    ) {
        let control_num: i64 = control_id.parse().unwrap();
        let doc_num: i64 = document_id.parse().unwrap();
        sqlx::query(
            "INSERT INTO evidence_document_versions
                (workspace_id, document_id, version, content_digest, size_bytes, content_type,
                 file_name, uploaded_by_member_id, request_id)
             VALUES ($1, $2, 1, $3, 128, 'application/pdf', 'evidence.pdf', 'priya', $4)",
        )
        .bind(&self.workspace)
        .bind(doc_num)
        .bind(digest_hex)
        .bind(format!("ver-{doc_num}"))
        .execute(&self.pool)
        .await
        .unwrap();

        let pin_id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO control_document_pins
                (workspace_id, control_id, control_revision, document_id, document_version,
                 content_digest, evidence_on, pinned_by_member_id, request_id)
             VALUES ($1, $2, 1, $3, 1, $4, DATE '2026-06-01', 'priya', $5)
             RETURNING id",
        )
        .bind(&self.workspace)
        .bind(control_num)
        .bind(doc_num)
        .bind(digest_hex)
        .bind(format!("pin-{doc_num}"))
        .fetch_one(&self.pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO audit_engagement_document_versions
                (workspace_id, engagement_id, control_id, pin_id, document_id, document_version,
                 content_digest, evidence_on, withdrawn_by_member_id, withdrawn_at)
             VALUES (
                $1, $2, $3, $4, $5, 1, $6, DATE '2026-06-01',
                CASE WHEN $7 THEN 'priya' ELSE NULL END,
                CASE WHEN $7 THEN statement_timestamp() ELSE NULL END
             )",
        )
        .bind(&self.workspace)
        .bind(engagement_id)
        .bind(control_num)
        .bind(pin_id)
        .bind(doc_num)
        .bind(digest_hex)
        .bind(withdrawn)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn pin_risk_to_engagement(&self, engagement_id: &str, risk_id: &str) {
        let risk_num: i64 = risk_id.parse().unwrap();
        sqlx::query(
            "INSERT INTO audit_engagement_risks
                (workspace_id, engagement_id, risk_id, risk_revision)
             VALUES ($1, $2, $3, 1)",
        )
        .bind(&self.workspace)
        .bind(engagement_id)
        .bind(risk_num)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn create_engagement(
        &self,
        req: &str,
        title: &str,
        reviewer_member_id: &str,
        release: bool,
    ) -> String {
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
                "title": title,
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

    async fn create_released_engagement(&self, req: &str, reviewer_member_id: &str) -> String {
        self.create_engagement(req, "SOC 2 Type II Audit", reviewer_member_id, true)
            .await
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

    // Check exact UTC 72-hour boundary with skewed DB clocks within the active session window:
    // Set awareAt = now - 71h 55m (deadline = now + 5m).
    // At +4 minutes (1m before deadline) -> pending, isLate = false;
    // At +6 minutes (1m after deadline) -> past_deadline, isLate = true.
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&f.pool)
        .await
        .unwrap();
    let near_deadline_aware = now - Duration::hours(71) - Duration::minutes(55);
    let (st, boundary_set) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}/breach"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-boundary-1",
            "processingRole": "controller",
            "awareAt": near_deadline_aware.to_rfc3339(),
            "authorityNotificationDecision": "pending",
            "dataSubjectsNotificationDecision": "pending"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{boundary_set}");

    let pool_before = skewed_pool(DATABASE, "+4 minutes").await;
    let app_before = router(&pool_before);
    let (st, body_before) = send_json(
        &app_before,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body_before}");
    assert_eq!(
        body_before["incident"]["breachAssessment"]["clockState"],
        "pending"
    );
    assert_eq!(body_before["incident"]["breachAssessment"]["isLate"], false);

    let pool_after = skewed_pool(DATABASE, "+6 minutes").await;
    let app_after = router(&pool_after);
    let (st, body_after) = send_json(
        &app_after,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body_after}");
    assert_eq!(
        body_after["incident"]["breachAssessment"]["clockState"],
        "past_deadline"
    );
    assert_eq!(body_after["incident"]["breachAssessment"]["isLate"], true);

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

    // An exercise closes on its evidence (#1065): no record, no close; a target needs a measured
    // result or a reason; a missed target needs a corrective action; the owner does not approve.
    let (st, restore) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "priya", "requestId": "ex-restore-1",
            "title": "Database restore drill", "description": "Restore production from backup.",
            "kind": "security", "isExercise": true, "severity": "medium",
            "detectedAt": "2026-12-02T09:00:00Z", "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{restore}");
    let id = restore["incident"]["id"].as_str().unwrap().to_owned();
    let close = |request: &'static str, follow_ups: Value| {
        let (app, operator, workspace, id) = (&f.app, &f.operator, &f.workspace, &id);
        async move {
            send_json(
                app,
                Method::POST,
                &format!("{INCIDENTS}/{id}/close"),
                Some(operator),
                Some(json!({
                    "workspaceId": workspace, "memberId": "priya", "requestId": request,
                    "rootCause": "Restore runbook step out of date.",
                    "correctiveActions": "Update the runbook.",
                    "followUpItems": follow_ups
                })),
            )
            .await
        }
    };
    let record = |request: &'static str, results: Value| {
        let (app, operator, workspace, id) = (&f.app, &f.operator, &f.workspace, &id);
        async move {
            let mut body = json!({
                "workspaceId": workspace, "memberId": "priya", "requestId": request,
                "exerciseType": "technical_restore",
                "scenario": "Primary database lost; restore from last night's backup.",
                "participants": ["Priya Shah", "On-call DBA"],
                "startedAt": "2026-12-02T09:00:00Z",
                "rtoTargetMinutes": 240
            });
            body.as_object_mut()
                .unwrap()
                .extend(results.as_object().unwrap().clone());
            send_json(
                app,
                Method::PUT,
                &format!("{INCIDENTS}/{id}/exercise"),
                Some(operator),
                Some(body),
            )
            .await
        }
    };

    let (st, refused) = close("ex-close-1", json!([])).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "exercise_results_required");

    let (st, saved) = record("ex-record-1", json!({})).await;
    assert_eq!(st, StatusCode::OK, "{saved}");
    assert_eq!(
        saved["incident"]["exercise"]["recoveryTime"]["met"],
        Value::Null
    );
    let (st, refused) = close("ex-close-2", json!([])).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "exercise_results_required");

    let (st, both) = record(
        "ex-record-2",
        json!({ "rtoMeasuredMinutes": 300, "rtoNotMeasuredReason": "Not timed." }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{both}");
    let (st, saved) = record("ex-record-3", json!({ "rtoMeasuredMinutes": 300 })).await;
    assert_eq!(st, StatusCode::OK, "{saved}");
    assert_eq!(saved["incident"]["exercise"]["recoveryTime"]["met"], false);
    let (st, refused) = close("ex-close-3", json!([])).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{refused}");
    assert_eq!(refused["error"], "corrective_action_required");

    let approve = |cookie: String, member: &'static str, request: &'static str| {
        let (app, workspace, id) = (&f.app, &f.workspace, &id);
        async move {
            send_json(
                app,
                Method::POST,
                &format!("{INCIDENTS}/{id}/exercise/approval"),
                Some(&cookie),
                Some(json!({ "workspaceId": workspace, "memberId": member, "requestId": request })),
            )
            .await
        }
    };
    let second = f
        .add_member(
            "morgan",
            "Morgan Lee",
            Role::Operator,
            &[Preset::ComplianceManager],
        )
        .await;
    let (st, early) = approve(second.clone(), "morgan", "ex-approve-0").await;
    assert_eq!(st, StatusCode::CONFLICT, "{early}");
    assert_eq!(early["error"], "exercise_not_closed");

    let (st, closed) = close(
        "ex-close-4",
        json!([{ "title": "Update the restore runbook", "ownerMemberId": "priya" }]),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{closed}");
    assert_eq!(closed["incident"]["state"], "closed");

    let (st, own) = approve(f.operator.clone(), "priya", "ex-approve-1").await;
    assert_eq!(st, StatusCode::CONFLICT, "{own}");
    assert_eq!(own["error"], "exercise_approver_is_owner");
    let (st, approved) = approve(second, "morgan", "ex-approve-2").await;
    assert_eq!(st, StatusCode::OK, "{approved}");
    assert_eq!(
        approved["incident"]["exercise"]["approval"]["approvedBy"]["id"],
        "morgan"
    );

    // Reopening withdraws the approval, and the corrective action the exercise already has
    // still answers the missed target when it closes again.
    let (st, reopened) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{id}/state"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "priya", "requestId": "ex-reopen-1",
            "state": "investigating", "reason": "The restore is run once more."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reopened}");
    assert_eq!(reopened["incident"]["exercise"]["approval"], Value::Null);
    let (st, closed) = close("ex-close-5", json!([])).await;
    assert_eq!(st, StatusCode::OK, "{closed}");

    // Another workspace's exercise answers both writes exactly like a missing record.
    let other_ws = access::random_token().unwrap();
    let other_op = sign_in(&f.pool, &f.app, &other_ws, "other", Role::Operator).await;
    for (method, suffix) in [
        (Method::PUT, "exercise"),
        (Method::POST, "exercise/approval"),
    ] {
        let envelope = json!({
            "workspaceId": other_ws, "memberId": "other", "requestId": format!("ex-cross-{}", suffix.replace('/', "-"))
        });
        let mut body = envelope.clone();
        if suffix == "exercise" {
            body["exerciseType"] = json!("tabletop");
            body["scenario"] = json!("Not theirs.");
            body["startedAt"] = json!("2026-12-02T09:00:00Z");
        }
        let (st_cross, bytes_cross) = send(
            &f.app,
            method.clone(),
            &format!("{INCIDENTS}/{id}/{suffix}"),
            Some(&other_op),
            Some(body.clone()),
        )
        .await;
        let (st_missing, bytes_missing) = send(
            &f.app,
            method,
            &format!("{INCIDENTS}/999999999/{suffix}"),
            Some(&other_op),
            Some(body),
        )
        .await;
        assert_eq!(st_cross, StatusCode::NOT_FOUND, "{suffix}");
        assert_eq!(st_missing, StatusCode::NOT_FOUND, "{suffix}");
        assert_eq!(bytes_cross, bytes_missing, "{suffix}");
    }

    // The closed exercises still stay out of the incident counts.
    let (st, after) = send_json(&f.app, Method::GET, INCIDENTS, Some(&f.operator), None).await;
    assert_eq!(st, StatusCode::OK, "{after}");
    assert_eq!(after["summary"]["totalIncidents"], 1);
    assert_eq!(after["summary"]["exerciseCount"], 2);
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
    assert!(initial["settings"]["breachDueSoonHours"].is_null());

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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_sees_only_pinned_non_withdrawn_documents_and_pinned_risks() {
    let f = fixture().await;
    let reviewer = f
        .add_member("alex", "Alex Auditor", Role::Reviewer, &[])
        .await;
    let control_id = f
        .create_control("ctrl-308-1", "Incident evidence control")
        .await;
    let eng_id = f.create_released_engagement("eng-308-1", "alex").await;

    let doc_unpinned_id = f
        .seed_restricted_evidence_document("Restricted unpinned forensic report")
        .await;
    let doc_pinned_id = f
        .seed_restricted_evidence_document("Restricted pinned active report")
        .await;
    let doc_withdrawn_id = f
        .seed_restricted_evidence_document("Restricted pinned withdrawn report")
        .await;

    f.pin_document_to_engagement(&eng_id, &control_id, &doc_pinned_id, &"a".repeat(64), false)
        .await;
    f.pin_document_to_engagement(
        &eng_id,
        &control_id,
        &doc_withdrawn_id,
        &"b".repeat(64),
        true,
    )
    .await;

    let risk_unpinned_id = f
        .create_risk("risk-unpinned-308-1", "Unpinned internal risk")
        .await;
    let risk_pinned_id = f
        .create_risk("risk-pinned-308-1", "Pinned audit risk")
        .await;
    f.pin_risk_to_engagement(&eng_id, &risk_pinned_id).await;

    let (st, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-1",
            "title": "Linked evidence and risk scoping incident",
            "description": "Incident linking restricted documents and risks.",
            "kind": "security",
            "severity": "high",
            "detectedAt": "2026-12-01T08:00:00Z",
            "ownerMemberId": "priya",
            "linkedDocumentIds": [doc_unpinned_id, doc_pinned_id, doc_withdrawn_id],
            "linkedRiskIds": [risk_unpinned_id, risk_pinned_id]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let inc_id = created["incident"]["id"].as_str().unwrap().to_owned();

    let (st, pinned) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/engagements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "pin-308-1",
            "engagementId": eng_id
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{pinned}");

    // Operator sees all 3 linked documents and both linked risks.
    let (st, op_detail) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{op_detail}");
    let op_doc_ids: Vec<&str> = op_detail["incident"]["linkedDocuments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(op_doc_ids.len(), 3, "{op_doc_ids:?}");
    assert!(op_doc_ids.contains(&doc_unpinned_id.as_str()));
    assert!(op_doc_ids.contains(&doc_pinned_id.as_str()));
    assert!(op_doc_ids.contains(&doc_withdrawn_id.as_str()));

    let op_risk_ids: Vec<&str> = op_detail["incident"]["linkedRisks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(op_risk_ids.len(), 2, "{op_risk_ids:?}");
    assert!(op_risk_ids.contains(&risk_unpinned_id.as_str()));
    assert!(op_risk_ids.contains(&risk_pinned_id.as_str()));

    // Reviewer sees ONLY the 1 non-withdrawn pinned document and ONLY the 1 pinned risk.
    let (st, rev_detail) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_detail}");
    let rev_doc_ids: Vec<&str> = rev_detail["incident"]["linkedDocuments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(rev_doc_ids, vec![doc_pinned_id.as_str()]);

    let rev_risk_ids: Vec<&str> = rev_detail["incident"]["linkedRisks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(rev_risk_ids, vec![risk_pinned_id.as_str()]);

    let rev_json = rev_detail.to_string();
    for secret in [
        "Restricted unpinned forensic report",
        "Restricted pinned withdrawn report",
        "Unpinned internal risk",
    ] {
        assert!(
            !rev_json.contains(secret),
            "reviewer incident detail leaked `{secret}`: {rev_json}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_redacts_breach_notification_and_correction_timeline_summaries_and_bodies() {
    let f = fixture().await;
    let reviewer = f
        .add_member("alex", "Alex Auditor", Role::Reviewer, &[])
        .await;
    let eng_id = f.create_released_engagement("eng-308-2", "alex").await;

    let (st, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-2",
            "title": "Customer storage exposure",
            "description": "External storage bucket alert triggered.",
            "kind": "personal_data_breach",
            "severity": "critical",
            "detectedAt": "2026-12-01T08:00:00Z",
            "ownerMemberId": "priya",
            "awareAt": "2026-12-01T09:00:00Z"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let inc_id = created["incident"]["id"].as_str().unwrap().to_owned();

    let (st, pinned) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/engagements"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "pin-308-2",
            "engagementId": eng_id,
            "redactRestrictedFields": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{pinned}");

    let append = |req: &str, kind: &str, summary: &str, body: &str, target: Option<&str>| {
        let mut payload = json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": req,
            "entryKind": kind,
            "summary": summary,
            "body": body
        });
        if let Some(target_id) = target {
            payload["correctionOfEntryId"] = json!(target_id);
        }
        payload
    };

    let (st, breach_res) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/timeline"),
        Some(&f.operator),
        Some(append(
            "tl-308-2-breach",
            "breach_assessment",
            "Exposed 1,420 EU customer billing CSVs",
            "Full dump details",
            None,
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{breach_res}");
    let breach_entry_id = breach_res["entry"]["id"].as_str().unwrap().to_owned();

    let (st, notif_res) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/timeline"),
        Some(&f.operator),
        Some(append(
            "tl-308-2-notif",
            "notification",
            "Filed DPA case REF-SECRET-42",
            "Secret submission payload",
            None,
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{notif_res}");
    let notif_entry_id = notif_res["entry"]["id"].as_str().unwrap().to_owned();

    let (st, corr_breach_1_res) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/timeline"),
        Some(&f.operator),
        Some(append(
            "tl-308-2-corr-breach-1",
            "correction",
            "Updated count to 2,100 EU customers",
            "Corrected sensitive payload",
            Some(&breach_entry_id),
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{corr_breach_1_res}");
    let corr_breach_1_id = corr_breach_1_res["entry"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, corr_breach_2_res) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/timeline"),
        Some(&f.operator),
        Some(append(
            "tl-308-2-corr-breach-2",
            "correction",
            "Second sensitive correction",
            "Transitive secret",
            Some(&corr_breach_1_id),
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{corr_breach_2_res}");
    let corr_breach_2_id = corr_breach_2_res["entry"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, corr_notif_res) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/timeline"),
        Some(&f.operator),
        Some(append(
            "tl-308-2-corr-notif",
            "correction",
            "Amended DPA filing REF-SECRET-43",
            "Amended filing secret",
            Some(&notif_entry_id),
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{corr_notif_res}");
    let corr_notif_id = corr_notif_res["entry"]["id"].as_str().unwrap().to_owned();

    let (st, detect_res) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/timeline"),
        Some(&f.operator),
        Some(append(
            "tl-308-2-detect",
            "detection",
            "Storage monitor alert",
            "Public bucket alert",
            None,
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{detect_res}");
    let detect_entry_id = detect_res["entry"]["id"].as_str().unwrap().to_owned();

    let (st, corr_detect_res) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/timeline"),
        Some(&f.operator),
        Some(append(
            "tl-308-2-corr-detect",
            "correction",
            "Clarified alert source",
            "Confirmed monitor rule ID",
            Some(&detect_entry_id),
        )),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{corr_detect_res}");
    let corr_detect_id = corr_detect_res["entry"]["id"].as_str().unwrap().to_owned();

    let assert_reviewer_entries = |label: &str, entries: &[Value], raw_json: &str| {
        let find = |id: &str| {
            entries
                .iter()
                .find(|e| e["id"].as_str() == Some(id))
                .unwrap_or_else(|| panic!("{label}: missing timeline entry {id}"))
        };

        for (id, expected_summary) in [
            (breach_entry_id.as_str(), "Breach assessment entry redacted"),
            (notif_entry_id.as_str(), "Notification entry redacted"),
            (
                corr_breach_1_id.as_str(),
                "Breach assessment correction redacted",
            ),
            (
                corr_breach_2_id.as_str(),
                "Breach assessment correction redacted",
            ),
            (corr_notif_id.as_str(), "Notification correction redacted"),
        ] {
            let entry = find(id);
            assert_eq!(
                entry["redacted"], true,
                "{label}: entry {id} should be redacted"
            );
            assert!(
                entry["body"].is_null(),
                "{label}: entry {id} body should be null, got {}",
                entry["body"]
            );
            assert_eq!(
                entry["summary"], expected_summary,
                "{label}: entry {id} summary mismatch"
            );
        }

        for secret in [
            "1,420",
            "Full dump details",
            "REF-SECRET",
            "Secret submission payload",
            "2,100",
            "Corrected sensitive payload",
            "Second sensitive",
            "Transitive secret",
            "Amended DPA",
            "Amended filing secret",
        ] {
            assert!(
                !raw_json.contains(secret),
                "{label}: reviewer response leaked `{secret}`: {raw_json}"
            );
        }

        let detect_entry = find(&detect_entry_id);
        assert_eq!(detect_entry["redacted"], false, "{label}");
        assert_eq!(detect_entry["summary"], "Storage monitor alert", "{label}");
        assert_eq!(detect_entry["body"], "Public bucket alert", "{label}");

        let corr_detect = find(&corr_detect_id);
        assert_eq!(corr_detect["redacted"], false, "{label}");
        assert_eq!(corr_detect["summary"], "Clarified alert source", "{label}");
        assert_eq!(corr_detect["body"], "Confirmed monitor rule ID", "{label}");
    };

    let (st, rev_detail) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_detail}");
    assert_reviewer_entries(
        "GET /api/incidents/{id}",
        rev_detail["incident"]["timeline"].as_array().unwrap(),
        &rev_detail.to_string(),
    );

    let (st, rev_timeline) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}/timeline"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_timeline}");
    assert_reviewer_entries(
        "GET /api/incidents/{id}/timeline",
        rev_timeline["entries"].as_array().unwrap(),
        &rev_timeline.to_string(),
    );

    // Operator still sees every original summary and body unredacted.
    let (st, op_timeline) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}/timeline"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{op_timeline}");
    let op_entries = op_timeline["entries"].as_array().unwrap();
    for (id, expected_summary, expected_body) in [
        (
            breach_entry_id.as_str(),
            "Exposed 1,420 EU customer billing CSVs",
            "Full dump details",
        ),
        (
            notif_entry_id.as_str(),
            "Filed DPA case REF-SECRET-42",
            "Secret submission payload",
        ),
        (
            corr_breach_1_id.as_str(),
            "Updated count to 2,100 EU customers",
            "Corrected sensitive payload",
        ),
        (
            corr_breach_2_id.as_str(),
            "Second sensitive correction",
            "Transitive secret",
        ),
        (
            corr_notif_id.as_str(),
            "Amended DPA filing REF-SECRET-43",
            "Amended filing secret",
        ),
        (
            detect_entry_id.as_str(),
            "Storage monitor alert",
            "Public bucket alert",
        ),
        (
            corr_detect_id.as_str(),
            "Clarified alert source",
            "Confirmed monitor rule ID",
        ),
    ] {
        let entry = op_entries
            .iter()
            .find(|e| e["id"].as_str() == Some(id))
            .unwrap();
        assert_eq!(entry["redacted"], false);
        assert_eq!(entry["summary"], expected_summary);
        assert_eq!(entry["body"], expected_body);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn update_incident_refuses_null_reporter_and_reported_at_and_keeps_valid_values() {
    let f = fixture().await;
    let _sam = f
        .add_member("sam", "Sam Patel", Role::Operator, &[Preset::ControlOwner])
        .await;

    let explicit_reported_at = Utc.with_ymd_and_hms(2026, 12, 1, 8, 15, 0).unwrap();
    let (st, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-3-create",
            "title": "Initial security alert",
            "description": "Initial alert description.",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "reportedAt": explicit_reported_at.to_rfc3339(),
            "ownerMemberId": "priya",
            "reporterMemberId": "sam"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let inc_id = created["incident"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["incident"]["reporterMemberId"], "sam");
    assert_eq!(
        created["incident"]["reportedAt"]
            .as_str()
            .unwrap()
            .parse::<DateTime<Utc>>()
            .unwrap(),
        explicit_reported_at
    );

    // PUT with reportedAt: null -> 400 invalid_request.
    let (st, err) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-3-null-reported",
            "title": "Updated title",
            "description": "Updated description.",
            "kind": "security",
            "isExercise": false,
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "reportedAt": null,
            "ownerMemberId": "priya",
            "reporterMemberId": "sam"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "invalid_request");

    // PUT with reporterMemberId: null -> 400 invalid_request.
    let (st, err) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-3-null-reporter",
            "title": "Updated title",
            "description": "Updated description.",
            "kind": "security",
            "isExercise": false,
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "reportedAt": explicit_reported_at.to_rfc3339(),
            "ownerMemberId": "priya",
            "reporterMemberId": null
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "invalid_request");

    // PUT with reporterMemberId: "" -> 400 invalid_request.
    let (st, err) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-3-empty-reporter",
            "title": "Updated title",
            "description": "Updated description.",
            "kind": "security",
            "isExercise": false,
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "reportedAt": explicit_reported_at.to_rfc3339(),
            "ownerMemberId": "priya",
            "reporterMemberId": ""
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "invalid_request");

    // Valid PUT preserving reportedAt and reporterMemberId succeeds and keeps both intact.
    let (st, updated) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-3-valid-update",
            "title": "Updated security alert title",
            "description": "Updated alert description with more context.",
            "kind": "security",
            "isExercise": false,
            "severity": "high",
            "detectedAt": "2026-12-01T08:00:00Z",
            "reportedAt": explicit_reported_at.to_rfc3339(),
            "ownerMemberId": "priya",
            "reporterMemberId": "sam"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{updated}");
    assert_eq!(updated["incident"]["title"], "Updated security alert title");
    assert_eq!(
        updated["incident"]["description"],
        "Updated alert description with more context."
    );
    assert_eq!(updated["incident"]["reporterMemberId"], "sam");
    assert_eq!(updated["incident"]["reporter"]["displayName"], "Sam Patel");
    assert_eq!(
        updated["incident"]["reportedAt"]
            .as_str()
            .unwrap()
            .parse::<DateTime<Utc>>()
            .unwrap(),
        explicit_reported_at
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn breach_due_soon_defaults_to_unset_and_activates_only_when_configured() {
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
    assert!(
        initial["settings"]["breachDueSoonHours"].is_null(),
        "expected breachDueSoonHours to default to null, got {}",
        initial["settings"]["breachDueSoonHours"]
    );

    let now: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&f.pool)
        .await
        .unwrap();
    let aware_60h = now - Duration::hours(60);
    let expected_deadline_60h = aware_60h + Duration::hours(72);
    let aware_73h = now - Duration::hours(73);

    let (st, b60) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-308-4-60h",
            "title": "Breach 60 hours after awareness",
            "description": "12 hours before 72h deadline.",
            "kind": "personal_data_breach",
            "severity": "high",
            "detectedAt": (now - Duration::hours(61)).to_rfc3339(),
            "ownerMemberId": "priya",
            "awareAt": aware_60h.to_rfc3339(),
            "processingRole": "controller"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b60}");
    let b60_id = b60["incident"]["id"].as_str().unwrap().to_owned();

    let (st, b73) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-308-4-73h",
            "title": "Breach 73 hours after awareness",
            "description": "Past 72h deadline.",
            "kind": "personal_data_breach",
            "severity": "critical",
            "detectedAt": (now - Duration::hours(74)).to_rfc3339(),
            "ownerMemberId": "priya",
            "awareAt": aware_73h.to_rfc3339(),
            "processingRole": "controller"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{b73}");

    // With breachDueSoonHours unset, 60h breach is `pending` (not `due_soon`), deadline is still set.
    let (st, detail_unset) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{b60_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{detail_unset}");
    assert_eq!(
        detail_unset["incident"]["breachAssessment"]["clockState"],
        "pending"
    );
    assert_eq!(
        detail_unset["incident"]["breachAssessment"]["notificationDeadlineAt"]
            .as_str()
            .unwrap()
            .parse::<DateTime<Utc>>()
            .unwrap(),
        expected_deadline_60h
    );

    let (st, list_unset) = send_json(&f.app, Method::GET, INCIDENTS, Some(&f.operator), None).await;
    assert_eq!(st, StatusCode::OK, "{list_unset}");
    assert_eq!(list_unset["summary"]["breachesDueSoon"], 0);
    assert_eq!(list_unset["summary"]["breachesPastDeadline"], 1);

    let severity_tiers = json!([
        {"severity": "critical", "label": "Critical", "criteria": "Critical incident.", "initialResponseSlaMinutes": null},
        {"severity": "high", "label": "High", "criteria": "High incident.", "initialResponseSlaMinutes": null},
        {"severity": "medium", "label": "Medium", "criteria": "Medium incident.", "initialResponseSlaMinutes": null},
        {"severity": "low", "label": "Low", "criteria": "Low incident.", "initialResponseSlaMinutes": null}
    ]);

    // Configure breachDueSoonHours = 24 -> 60h breach transitions to `due_soon`.
    let (st, cfg_24) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "set-308-4-24h",
            "breachDueSoonHours": 24,
            "severityTiers": severity_tiers
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cfg_24}");
    assert_eq!(cfg_24["settings"]["breachDueSoonHours"], 24);

    let (st, detail_24) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{b60_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{detail_24}");
    assert_eq!(
        detail_24["incident"]["breachAssessment"]["clockState"],
        "due_soon"
    );

    let (st, list_24) = send_json(&f.app, Method::GET, INCIDENTS, Some(&f.operator), None).await;
    assert_eq!(st, StatusCode::OK, "{list_24}");
    assert_eq!(list_24["summary"]["breachesDueSoon"], 1);
    assert_eq!(list_24["summary"]["breachesPastDeadline"], 1);

    // Clear breachDueSoonHours back to null -> 60h breach returns to `pending`.
    let (st, cfg_null) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/settings"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "set-308-4-null",
            "breachDueSoonHours": null,
            "severityTiers": severity_tiers
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cfg_null}");
    assert!(cfg_null["settings"]["breachDueSoonHours"].is_null());

    let (st, detail_cleared) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{b60_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{detail_cleared}");
    assert_eq!(
        detail_cleared["incident"]["breachAssessment"]["clockState"],
        "pending"
    );

    let (st, list_cleared) =
        send_json(&f.app, Method::GET, INCIDENTS, Some(&f.operator), None).await;
    assert_eq!(st, StatusCode::OK, "{list_cleared}");
    assert_eq!(list_cleared["summary"]["breachesDueSoon"], 0);

    // Out-of-range breachDueSoonHours (0 and 72) are rejected with 400.
    for (req, bad_hours) in [("set-308-4-zero", 0), ("set-308-4-72", 72)] {
        let (st, err) = send_json(
            &f.app,
            Method::PUT,
            &format!("{INCIDENTS}/settings"),
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "priya",
                "requestId": req,
                "breachDueSoonHours": bad_hours,
                "severityTiers": severity_tiers
            })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "hours={bad_hours}: {err}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_activity_hides_draft_revoked_and_completed_engagements() {
    let f = fixture().await;
    let reviewer = f
        .add_member("alex", "Alex Auditor", Role::Reviewer, &[])
        .await;

    let (st, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-9",
            "title": "Engagement visibility activity incident",
            "description": "Verifying reviewer activity filtering.",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let inc_id = created["incident"]["id"].as_str().unwrap().to_owned();

    // A: Open, B: Draft (unreleased), C: Completed, D: Revoked — all listing reviewer "alex".
    let eng_a = f
        .create_engagement("eng-308-9-a", "Open SOC 2 Audit", "alex", true)
        .await;
    let eng_b = f
        .create_engagement("eng-308-9-b", "Draft Internal Dry Run Audit", "alex", false)
        .await;
    let eng_c = f
        .create_engagement("eng-308-9-c", "Completed 2025 Audit", "alex", true)
        .await;
    let eng_d = f
        .create_engagement("eng-308-9-d", "Revoked Preliminary Audit", "alex", true)
        .await;

    for (req, eng_id) in [
        ("pin-308-9-a", &eng_a),
        ("pin-308-9-b", &eng_b),
        ("pin-308-9-c", &eng_c),
        ("pin-308-9-d", &eng_d),
    ] {
        let (st, pinned) = send_json(
            &f.app,
            Method::POST,
            &format!("{INCIDENTS}/{inc_id}/engagements"),
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "priya",
                "requestId": req,
                "engagementId": eng_id
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{req}: {pinned}");
    }

    // Complete engagement C and revoke engagement D (A remains open so alex's session stays valid).
    let (st, comp_body) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_c}/complete"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{comp_body}");

    let (st, rev_body) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_d}/revoke"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_body}");

    let (st, rev_act) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}/activity"),
        Some(&reviewer),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_act}");

    let engagement_ids: Vec<&str> = rev_act["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["auditEngagementId"].as_str())
        .collect();
    assert!(
        engagement_ids.contains(&eng_a.as_str()),
        "expected open engagement {eng_a} in reviewer activity: {rev_act}"
    );
    for hidden_id in [&eng_b, &eng_c, &eng_d] {
        assert!(
            !engagement_ids.contains(&hidden_id.as_str()),
            "hidden engagement {hidden_id} leaked in reviewer activity: {rev_act}"
        );
    }

    let rev_act_json = rev_act.to_string();
    for hidden_title in [
        "Draft Internal Dry Run Audit",
        "Completed 2025 Audit",
        "Revoked Preliminary Audit",
    ] {
        assert!(
            !rev_act_json.contains(hidden_title),
            "hidden engagement title `{hidden_title}` leaked in reviewer activity: {rev_act_json}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn kind_downgrade_refuses_when_any_breach_field_is_populated() {
    let f = fixture().await;

    // Incident 1: populated processor breach fields while awareAt is null and decisions are pending.
    let (st, created1) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-12-1",
            "title": "Processor data exposure",
            "description": "Potential customer dataset exposure in processor environment.",
            "kind": "personal_data_breach",
            "severity": "high",
            "detectedAt": "2026-12-01T08:00:00Z",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created1}");
    let inc1_id = created1["incident"]["id"].as_str().unwrap().to_owned();

    let informed_at = Utc.with_ymd_and_hms(2026, 12, 1, 11, 30, 0).unwrap();
    let (st, saved) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc1_id}/breach"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-308-12-1",
            "processingRole": "processor",
            "awareAt": null,
            "processorControllerInformedAt": informed_at.to_rfc3339(),
            "breachTypes": ["confidentiality"],
            "dataSubjectCategories": ["Customers"],
            "likelyConsequences": "Phishing",
            "authorityNotificationDecision": "pending",
            "dataSubjectsNotificationDecision": "pending"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{saved}");

    let (st, downgrade_err) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc1_id}"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "upd-308-12-downgrade",
            "title": "Processor data exposure",
            "description": "Potential customer dataset exposure in processor environment.",
            "kind": "security",
            "isExercise": false,
            "severity": "high",
            "detectedAt": "2026-12-01T08:00:00Z",
            "reportedAt": "2026-12-01T08:05:00Z",
            "ownerMemberId": "priya",
            "reporterMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{downgrade_err}");
    assert_eq!(downgrade_err["error"], "breach_assessment_exists");

    let (st, after_refusal) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc1_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{after_refusal}");
    assert_eq!(after_refusal["incident"]["kind"], "personal_data_breach");
    assert_eq!(
        after_refusal["incident"]["breachAssessment"]["processorControllerInformedAt"]
            .as_str()
            .unwrap()
            .parse::<DateTime<Utc>>()
            .unwrap(),
        informed_at
    );
    assert_eq!(
        after_refusal["incident"]["breachAssessment"]["likelyConsequences"],
        "Phishing"
    );

    // Incident 2: completely empty default breach assessment CAN downgrade cleanly to security.
    let (st, created2) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-12-2",
            "title": "Misclassified false alarm",
            "description": "No personal data actually involved.",
            "kind": "personal_data_breach",
            "severity": "low",
            "detectedAt": "2026-12-01T09:00:00Z",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created2}");
    let inc2_id = created2["incident"]["id"].as_str().unwrap().to_owned();

    let (st, downgraded) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc2_id}"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "upd-308-12-clean",
            "title": "Misclassified false alarm",
            "description": "No personal data actually involved.",
            "kind": "security",
            "isExercise": false,
            "severity": "low",
            "detectedAt": "2026-12-01T09:00:00Z",
            "reportedAt": "2026-12-01T09:05:00Z",
            "ownerMemberId": "priya",
            "reporterMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{downgraded}");
    assert_eq!(downgraded["incident"]["kind"], "security");
    assert!(downgraded["incident"]["breachAssessment"].is_null());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reopen_clears_resolved_at_so_reclose_records_new_resolved_time() {
    let f = fixture().await;

    let (st, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-13-create",
            "title": "Recurring ingress misconfiguration",
            "description": "Unexpected port exposed.",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let inc_id = created["incident"]["id"].as_str().unwrap().to_owned();

    let first_resolved = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
    let (st, closed1) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/close"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-13-close-1",
            "rootCause": "Manual firewall rule edit.",
            "correctiveActions": "Removed rule.",
            "resolvedAt": first_resolved.to_rfc3339()
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{closed1}");
    assert_eq!(
        closed1["incident"]["resolvedAt"]
            .as_str()
            .unwrap()
            .parse::<DateTime<Utc>>()
            .unwrap(),
        first_resolved
    );

    let (st, reopened) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/state"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-13-reopen",
            "state": "investigating",
            "reason": "Follow-up investigation"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reopened}");
    assert_eq!(reopened["incident"]["state"], "investigating");
    assert!(reopened["incident"]["closedAt"].is_null());
    assert!(
        reopened["incident"]["resolvedAt"].is_null(),
        "expected reopen to clear resolvedAt, got {}",
        reopened["incident"]["resolvedAt"]
    );

    let (st, closed2) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/close"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-13-close-2",
            "rootCause": "Automated sync re-applied stale firewall rule.",
            "correctiveActions": "Fixed Terraform state and locked console changes."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{closed2}");
    let reclosed_at = closed2["incident"]["closedAt"]
        .as_str()
        .unwrap()
        .parse::<DateTime<Utc>>()
        .unwrap();
    let reresolved_at = closed2["incident"]["resolvedAt"]
        .as_str()
        .unwrap()
        .parse::<DateTime<Utc>>()
        .unwrap();
    assert_ne!(reresolved_at, first_resolved);
    assert_eq!(reresolved_at, reclosed_at);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reused_create_request_id_is_refused_on_subsequent_mutation() {
    let f = fixture().await;

    let (st, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "req-shared-308-16",
            "title": "Shared request ID check",
            "description": "Ensuring create requestId cannot collide with subsequent mutations.",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    assert_eq!(created["incident"]["timelineCount"], 1);
    let inc_id = created["incident"]["id"].as_str().unwrap().to_owned();

    // Reusing the create requestId on /state MUST return 409 request_id_conflict.
    let (st, conflict) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/state"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "req-shared-308-16",
            "state": "investigating"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "request_id_conflict");

    // A fresh requestId succeeds and appends the state-change timeline entry.
    let (st, ok_state) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{inc_id}/state"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "req-state-308-16",
            "state": "investigating"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ok_state}");
    assert_eq!(ok_state["incident"]["state"], "investigating");
    assert_eq!(ok_state["incident"]["timelineCount"], 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn update_incident_keeps_unchanged_departed_reporter_and_refuses_departed_change() {
    let f = fixture().await;
    let _sam = f
        .add_member("sam", "Sam Patel", Role::Operator, &[Preset::ControlOwner])
        .await;
    let _erin = f
        .add_member(
            "erin",
            "Erin O'Connor",
            Role::Operator,
            &[Preset::ControlOwner],
        )
        .await;
    let control_id = f
        .create_control("ctrl-rep-1", "Incident response control")
        .await;

    let (st, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-580-2-create",
            "title": "Historical reporter incident",
            "description": "Reported by a member who later leaves the workspace.",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "reportedAt": "2026-12-01T08:15:00Z",
            "ownerMemberId": "priya",
            "reporterMemberId": "sam"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let inc_id = created["incident"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["incident"]["reporterMemberId"], "sam");
    assert_eq!(created["incident"]["reporter"]["active"], true);

    // Both Sam (original reporter) and Erin leave the workspace while their profiles stay for history.
    sqlx::query(
        "DELETE FROM workspace_members
         WHERE workspace_id = $1 AND member_id IN ('sam', 'erin')",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    // Updating links and details while keeping the unchanged departed reporter succeeds.
    let (st, kept) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-580-2-keep-departed",
            "title": "Historical reporter incident",
            "description": "Linked a control after the reporter left.",
            "kind": "security",
            "isExercise": false,
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "reportedAt": "2026-12-01T08:15:00Z",
            "ownerMemberId": "priya",
            "reporterMemberId": "sam",
            "linkedControlIds": [control_id]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{kept}");
    assert_eq!(kept["incident"]["reporterMemberId"], "sam");
    assert_eq!(kept["incident"]["reporter"]["displayName"], "Sam Patel");
    assert_eq!(kept["incident"]["reporter"]["active"], false);
    assert_eq!(
        kept["incident"]["linkedControls"].as_array().unwrap().len(),
        1
    );
    assert_eq!(kept["incident"]["linkedControls"][0]["id"], control_id);

    // Changing the reporter to a departed member is refused.
    let (st, refused_other) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-580-2-change-departed",
            "title": "Historical reporter incident",
            "description": "Attempt to reassign reporter to departed member.",
            "kind": "security",
            "isExercise": false,
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "reportedAt": "2026-12-01T08:15:00Z",
            "ownerMemberId": "priya",
            "reporterMemberId": "erin",
            "linkedControlIds": [control_id]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{refused_other}");
    assert_eq!(refused_other["error"], "not_found");

    // Changing the reporter to an active member succeeds, and switching back to departed Sam is refused.
    let (st, reassigned) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-580-2-change-active",
            "title": "Historical reporter incident",
            "description": "Reporter corrected to active member.",
            "kind": "security",
            "isExercise": false,
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "reportedAt": "2026-12-01T08:15:00Z",
            "ownerMemberId": "priya",
            "reporterMemberId": "priya",
            "linkedControlIds": [control_id]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reassigned}");
    assert_eq!(reassigned["incident"]["reporterMemberId"], "priya");
    assert_eq!(reassigned["incident"]["reporter"]["active"], true);

    let (st, refused_back) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-580-2-revert-departed",
            "title": "Historical reporter incident",
            "description": "Attempt to set reporter back to departed member.",
            "kind": "security",
            "isExercise": false,
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "reportedAt": "2026-12-01T08:15:00Z",
            "ownerMemberId": "priya",
            "reporterMemberId": "sam",
            "linkedControlIds": [control_id]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{refused_back}");
    assert_eq!(refused_back["error"], "not_found");
}
