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
    control_register::tests::{ORIGIN, call, export_csv, sign_in},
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
            "expectedUpdatedAt": created["incident"]["breachAssessment"]["updatedAt"],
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
            "expectedUpdatedAt": boundary_set["incident"]["breachAssessment"]["updatedAt"],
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

    // A save based on the assessment as it was before that one is refused and changes nothing.
    let (st, stale) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}/breach"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "br-stale-1",
            "expectedUpdatedAt": boundary_set["incident"]["breachAssessment"]["updatedAt"],
            "processingRole": "controller",
            "likelyConsequences": "Written over an assessment that has moved on.",
            "authorityNotificationDecision": "pending",
            "dataSubjectsNotificationDecision": "pending"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"], "revision_changed");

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
            "expectedUpdatedAt": past_updated["incident"]["breachAssessment"]["updatedAt"],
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

    // Nor may it be dated after now: nobody has been told yet.
    for (request, notified) in [
        ("br-before-aware", "2026-06-01T11:59:59Z"),
        ("br-to-come", "2999-01-01T00:00:00Z"),
    ] {
        let (st, err) = send_json(
            &f.app,
            Method::PUT,
            &format!("{INCIDENTS}/{order_id}/breach"),
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "priya",
                "requestId": request,
                "expectedUpdatedAt": null,
                "processingRole": "controller",
                "awareAt": "2026-06-01T12:00:00Z",
                "authorityNotificationDecision": "notify",
                "authorityDecisionReasoning": "Notified",
                "authorityNotifiedAt": notified,
                "delayReason": "Late"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
        assert_eq!(err["error"], "invalid_timestamp_order");
    }

    reports_of_nis2_and_dora_count_from_the_moment_their_article_names(&f, order_id).await;
}

/// The deadlines on one incident, from the wording of Directive (EU) 2022/2555 Article 23(4) and Delegated
/// Regulation (EU) 2025/301 Article 5.
async fn reports_of_nis2_and_dora_count_from_the_moment_their_article_names(
    f: &Fixture,
    incident_id: &str,
) {
    let path = format!("{INCIDENTS}/{incident_id}");
    let read = || async {
        let (st, body) = send_json(&f.app, Method::GET, &path, Some(&f.operator), None).await;
        assert_eq!(st, StatusCode::OK, "{body}");
        body["incident"].clone()
    };
    let save = |target: &'static str, mut fields: Value| {
        let (path, read) = (&path, &read);
        async move {
            let request = access::random_token().unwrap().to_lowercase();
            fields["workspaceId"] = json!(f.workspace);
            fields["memberId"] = json!("priya");
            fields["requestId"] = json!(&request[..32]);
            if fields.get("expectedUpdatedAt").is_none() {
                fields["expectedUpdatedAt"] = read().await["updatedAt"].clone();
            }
            let uri = format!("{path}/reporting/{target}");
            send_json(&f.app, Method::PUT, &uri, Some(&f.operator), Some(fields)).await
        }
    };
    let due = |body: &Value, law: usize, report: &str| {
        let reports = body["incident"]["reporting"][law]["reports"]
            .as_array()
            .unwrap();
        let found = reports.iter().find(|item| item["report"] == report);
        found.unwrap()["dueAt"].clone()
    };

    // Nobody decided, so nothing is counted; a report cannot be recorded either.
    assert_eq!(read().await["reporting"][0]["decision"], Value::Null);
    let sent = json!({"submittedAt": "2026-01-30T09:00:00Z"});
    let (st, _) = save("nis2/reports/early_warning", sent.clone()).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let nis2 = json!({"decision": "applies", "awareAt": "2026-01-29T22:00:00Z"});
    let mut stale = nis2.clone();
    stale["expectedUpdatedAt"] = json!("2026-01-01T00:00:00Z");
    let (st, err) = save("nis2", stale).await;
    assert_eq!(
        (st, &err["error"]),
        (StatusCode::CONFLICT, &json!("revision_changed"))
    );
    let (st, body) = save("nis2", nis2.clone()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(due(&body, 0, "early_warning"), "2026-01-30T22:00:00Z");
    assert_eq!(
        due(&body, 0, "incident_notification"),
        "2026-02-01T22:00:00Z"
    );
    assert_eq!(due(&body, 0, "final_report"), Value::Null);
    assert_eq!(body["incident"]["nextReport"]["report"], "early_warning");
    let mut trust = nis2.clone();
    trust["trustService"] = json!(true);
    let (_, body) = save("nis2", trust).await;
    assert_eq!(
        due(&body, 0, "incident_notification"),
        "2026-01-30T22:00:00Z"
    );
    save("nis2", nis2.clone()).await;

    let (st, err) = save("nis2/reports/final_report", sent).await;
    assert_eq!(
        (st, &err["error"]),
        (StatusCode::BAD_REQUEST, &json!("earlier_report_required"))
    );
    // A month ends on the last day of a month that has no such day.
    let notified = json!({"submittedAt": "2026-01-31T10:00:00Z"});
    let (_, body) = save("nis2/reports/incident_notification", notified).await;
    assert_eq!(due(&body, 0, "final_report"), "2026-02-28T10:00:00Z");
    // Still ongoing at that time: the final report counts from the end of handling.
    let progress = json!({"submittedAt": "2026-02-27T10:00:00Z"});
    let (_, body) = save("nis2/reports/progress_report", progress).await;
    assert_eq!(due(&body, 0, "final_report"), Value::Null);
    let mut handled = nis2;
    handled["handledAt"] = json!("2026-04-10T09:00:00Z");
    let (_, body) = save("nis2", handled).await;
    assert_eq!(due(&body, 0, "final_report"), "2026-05-10T09:00:00Z");
    let (st, err) = save(
        "nis2/reports/incident_notification",
        json!({"submittedAt": null}),
    )
    .await;
    assert_eq!(
        (st, &err["error"]),
        (StatusCode::BAD_REQUEST, &json!("earlier_report_required"))
    );

    let mut classified_body = Value::Null;
    // DORA: four hours from the classification and at most 24 from awareness, unless it was classified later.
    for (classified, expected) in [
        ("2026-03-01T10:00:00Z", "2026-03-01T14:00:00Z"),
        ("2026-03-02T06:00:00Z", "2026-03-02T08:00:00Z"),
        ("2026-03-03T06:00:00Z", "2026-03-03T10:00:00Z"),
    ] {
        let (st, body) = save(
            "dora",
            json!({"decision": "applies", "awareAt": "2026-03-01T08:00:00Z", "classifiedAt": classified}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(due(&body, 1, "initial_notification"), expected);
        classified_body = body;
    }
    // The last classification came after the 24 hours had ended.
    let initial = &classified_body["incident"]["reporting"][1]["reports"][0];
    assert_eq!(initial["limits"].as_array().unwrap().len(), 1);
    assert_eq!(
        initial["lapsedLimits"],
        json!([{"from": "aware", "amount": 24, "unit": "hours"}])
    );
    let mut late = json!({"submittedAt": "2026-03-03T12:00:00Z"});
    let (st, err) = save("dora/reports/initial_notification", late.clone()).await;
    assert_eq!(
        (st, &err["error"]),
        (StatusCode::BAD_REQUEST, &json!("delay_reason_required"))
    );
    late["delayReason"] = json!("The authority's portal was down.");
    let (_, body) = save("dora/reports/initial_notification", late).await;
    assert_eq!(due(&body, 1, "intermediate_report"), "2026-03-06T12:00:00Z");
    let updated =
        json!({"submittedAt": "2026-03-05T12:00:00Z", "latestUpdateAt": "2026-03-10T12:00:00Z"});
    let (_, body) = save("dora/reports/intermediate_report", updated).await;
    assert_eq!(due(&body, 1, "final_report"), "2026-04-10T12:00:00Z");

    // A law ruled out keeps what was recorded and counts nothing.
    save("dora", json!({"decision": "not_applicable"})).await;
    let (_, body) = save("nis2", json!({"decision": "not_applicable"})).await;
    assert_eq!(body["incident"]["reporting"][0]["reports"], json!([]));
    assert_eq!(body["incident"]["nextReport"], Value::Null);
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
            "expectedUpdatedAt": created["incident"]["breachAssessment"]["updatedAt"],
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
    let exported = format!("{INCIDENTS}/export");
    let file = export_csv(&f.app, &exported, &reviewer).await;
    assert_eq!(file.lines().count(), 1, "{file}");
    let file = export_csv(&f.app, &exported, &f.operator).await;
    assert_eq!(file.lines().count(), 2, "{file}");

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
    let file = export_csv(&f.app, &exported, &reviewer).await;
    assert!(file.contains("HR payroll export exposure"), "{file}");
    assert_eq!(file.lines().count(), 2, "{file}");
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

    // Reviewer search finds what the reviewer reads, the description too, and never redacted text.
    for (search, found) in [("SENSITIVE_MARKER_XYZ", 1), ("Confidential", 0)] {
        let (st, rev_search) = send_json(
            &f.app,
            Method::GET,
            &format!("{INCIDENTS}?search={search}"),
            Some(&reviewer),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{rev_search}");
        assert_eq!(rev_search["total"], found, "{search}");
    }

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
    let sam = f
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
            "expectedUpdatedAt": created["incident"]["updatedAt"],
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
    // Anyone on the team may own it; the record says that a control owner cannot open it.
    assert_eq!(owner_ok["incident"]["owner"]["canOpen"], false);
    // The timeline says who handed it over: whoever approves an exercise must not own it.
    let timeline = owner_ok["incident"]["timeline"].as_array().unwrap();
    assert!(
        timeline.iter().any(|entry| {
            entry["summary"] == "Owner changed"
                && entry["body"] == "The previous owner handed it over."
                && entry["authorMemberId"] == "priya"
        }),
        "{owner_ok}"
    );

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
            "state": "investigating",
            "expectedState": "closed"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{reopen_err}");
    assert_eq!(reopen_err["error"], "reason_required");

    // A change made on the incident as it was before it was closed does not reopen it.
    for (read, expected, code) in [
        (
            Value::Null,
            StatusCode::BAD_REQUEST,
            "expected_state_required",
        ),
        (json!("contained"), StatusCode::CONFLICT, "revision_changed"),
    ] {
        let (st, refused) = send_json(
            &f.app,
            Method::POST,
            &format!("{INCIDENTS}/{inc_id}/state"),
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "priya",
                "requestId": "sf-reopen-unread",
                "state": "investigating",
                "expectedState": read,
                "reason": "Containment is not finished."
            })),
        )
        .await;
        assert_eq!((st, &refused["error"]), (expected, &json!(code)));
    }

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
            "expectedState": "closed",
            "reason": "Second egress rule found in audit log."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reopened}");
    assert_eq!(reopened["incident"]["state"], "investigating");
    assert!(reopened["incident"]["closedAt"].is_null());

    // An exercise is approved as the approver read it: an approval that names no version, or an older one, is refused.
    let write = |request: &str, fields: Value| {
        let mut body = json!({
            "workspaceId": f.workspace, "memberId": "priya", "requestId": request
        });
        body.as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        Some(body)
    };
    let (st, exercise) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        write(
            "sf-ex-create",
            json!({
                "title": "Restore drill", "description": "Restore the evidence database.",
                "kind": "security", "isExercise": true, "severity": "low",
                "detectedAt": "2026-12-01T10:00:00Z", "ownerMemberId": "sam"
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{exercise}");
    let exercise_path = format!(
        "{INCIDENTS}/{}",
        exercise["incident"]["id"].as_str().unwrap()
    );
    for (request, read, expected, code) in [
        (
            "sf-ex-results-none",
            Value::Null,
            StatusCode::BAD_REQUEST,
            Some("expected_updated_at_required"),
        ),
        (
            "sf-ex-results-older",
            json!("2026-12-01T10:00:00Z"),
            StatusCode::CONFLICT,
            Some("revision_changed"),
        ),
        (
            "sf-ex-results",
            exercise["incident"]["updatedAt"].clone(),
            StatusCode::OK,
            None,
        ),
    ] {
        let (st, body) = send_json(
            &f.app,
            Method::PUT,
            &format!("{exercise_path}/exercise"),
            Some(&f.operator),
            write(
                request,
                json!({
                    "exerciseType": "technical_restore", "scenario": "Database lost",
                    "participants": ["Sam Patel"], "startedAt": "2026-12-01T10:00:00Z",
                    "rtoTargetMinutes": 60, "rtoMeasuredMinutes": 40,
                    "rpoTargetMinutes": 60, "rpoMeasuredMinutes": 10,
                    "expectedUpdatedAt": read
                }),
            ),
        )
        .await;
        assert_eq!((st, body["error"].as_str()), (expected, code), "{body}");
    }
    let (st, closed) = send_json(
        &f.app,
        Method::POST,
        &format!("{exercise_path}/close"),
        Some(&f.operator),
        write(
            "sf-ex-close",
            json!({
                "rootCause": "Planned drill.", "correctiveActions": "Write the restore steps down.",
                "followUpItems": [{
                    "title": "Restore steps", "ownerMemberId": "sam", "dueOn": "2027-01-15"
                }]
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{closed}");
    // What is added under the exercise after it was read is a change the approver has not seen.
    let (st, entry) = send_json(
        &f.app,
        Method::POST,
        &format!("{exercise_path}/timeline"),
        Some(&f.operator),
        write(
            "sf-ex-entry",
            json!({
                "entryKind": "note", "summary": "Restore was partial",
                "body": "Two tables were missing."
            }),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{entry}");
    let (_, noted) = send_json(&f.app, Method::GET, &exercise_path, Some(&f.operator), None).await;
    let follow_up = noted["incident"]["followUpItems"][0]["id"]
        .as_str()
        .unwrap();
    for (query, status, found) in [
        ("?page=1", StatusCode::OK, Some(1)),
        ("?page=2", StatusCode::OK, Some(0)),
        ("?page=1&before=9", StatusCode::BAD_REQUEST, None),
    ] {
        let list = format!("{INCIDENTS}/follow-ups{query}");
        let (st, page) = send_json(&f.app, Method::GET, &list, Some(&f.operator), None).await;
        assert_eq!(st, status, "{query}: {page}");
        assert_eq!(page["followUps"].as_array().map(Vec::len), found, "{query}");
    }
    // Its owner finishes it without reading the incident; to another member it reads as missing.
    let lee = f
        .add_member(
            "lee",
            "Lee Contributor",
            Role::Operator,
            &[Preset::Contributor],
        )
        .await;
    let complete = |cookie: String, member: &'static str, follow_up: String| {
        let (app, path) = (f.app.clone(), exercise_path.clone());
        let body = json!({
            "workspaceId": f.workspace, "memberId": member,
            "requestId": "sf-ex-follow-up", "note": "Written."
        });
        async move {
            send_json(
                &app,
                Method::POST,
                &format!("{path}/follow-ups/{follow_up}/complete"),
                Some(&cookie),
                Some(body),
            )
            .await
        }
    };
    let refused = complete(lee.clone(), "lee", follow_up.to_owned()).await;
    assert_eq!(refused.0, StatusCode::NOT_FOUND, "{}", refused.1);
    assert_eq!(refused, complete(lee, "lee", "999999999".to_owned()).await);
    let (st, done) = complete(sam.clone(), "sam", follow_up.to_owned()).await;
    assert_eq!(st, StatusCode::OK, "{done}");
    assert_eq!(done["followUp"]["completedBy"]["id"], "sam", "{done}");
    let (st, _) = send_json(&f.app, Method::GET, &exercise_path, Some(&sam), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let recorded: Vec<(String, String)> = sqlx::query_as(
        "SELECT summary, body FROM incident_timeline_entries
         WHERE workspace_id = $1 AND author_member_id = 'sam'",
    )
    .bind(&f.workspace)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(
        recorded,
        [(
            "Follow-up item completed".to_owned(),
            "Restore steps".to_owned()
        )]
    );
    let (_, current) =
        send_json(&f.app, Method::GET, &exercise_path, Some(&f.operator), None).await;
    for (request, read, expected, code) in [
        (
            "sf-ex-none",
            Value::Null,
            StatusCode::BAD_REQUEST,
            Some("expected_updated_at_required"),
        ),
        (
            "sf-ex-older",
            exercise["incident"]["updatedAt"].clone(),
            StatusCode::CONFLICT,
            Some("revision_changed"),
        ),
        (
            "sf-ex-before-entry",
            closed["incident"]["updatedAt"].clone(),
            StatusCode::CONFLICT,
            Some("revision_changed"),
        ),
        (
            "sf-ex-before-follow-up",
            noted["incident"]["updatedAt"].clone(),
            StatusCode::CONFLICT,
            Some("revision_changed"),
        ),
        (
            "sf-ex-read",
            current["incident"]["updatedAt"].clone(),
            StatusCode::OK,
            None,
        ),
        // A repeat of the recorded approval gets its saved answer, also from a client that names no version.
        ("sf-ex-read", Value::Null, StatusCode::OK, None),
    ] {
        let (st, body) = send_json(
            &f.app,
            Method::POST,
            &format!("{exercise_path}/exercise/approval"),
            Some(&f.operator),
            write(request, json!({ "expectedUpdatedAt": read })),
        )
        .await;
        assert_eq!((st, body["error"].as_str()), (expected, code), "{body}");
    }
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

    // Program management without the documents sees the same links without the titles.
    let nora = f
        .add_member("nora", "Nora Lind", Role::Operator, &[Preset::Contributor])
        .await;
    sqlx::query(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Narrow', $2) RETURNING id
         )
         UPDATE workspace_members SET custom_role_id = (SELECT id FROM added)
         WHERE workspace_id = $1 AND member_id = 'nora'",
    )
    .bind(&f.workspace)
    .bind(json!([{"capability":"program_management","reach":"workspace"}]))
    .execute(&f.pool)
    .await
    .unwrap();
    let (st, unnamed) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&nora),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{unnamed}");
    let named = op_detail["incident"]["linkedDocuments"].as_array().unwrap();
    let links = unnamed["incident"]["linkedDocuments"].as_array().unwrap();
    assert_eq!(links.len(), named.len());
    for (link, full) in links.iter().zip(named) {
        assert_eq!(link["id"], full["id"]);
        assert!(full["title"].is_string() && link.get("title").is_none());
    }

    // They keep the links when they edit the incident, and cannot add a document they cannot open.
    let doc_other_id = f
        .seed_restricted_evidence_document("Restricted other report")
        .await;
    let linked = [&doc_unpinned_id, &doc_pinned_id, &doc_withdrawn_id];
    for (request, documents, expected) in [
        (
            "edit-308-add",
            [&linked[..], &[&doc_other_id]].concat(),
            StatusCode::NOT_FOUND,
        ),
        ("edit-308-keep", linked.to_vec(), StatusCode::OK),
    ] {
        let (st, edited) = send_json(
            &f.app,
            Method::PUT,
            &format!("{INCIDENTS}/{inc_id}"),
            Some(&nora),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "nora",
                "requestId": request,
                "expectedUpdatedAt": unnamed["incident"]["updatedAt"],
                "title": "Linked evidence and risk scoping incident",
                "description": "Incident linking restricted documents and risks.",
                "kind": "security",
                "isExercise": false,
                "severity": "high",
                "detectedAt": "2026-12-01T08:00:00Z",
                "reportedAt": unnamed["incident"]["reportedAt"],
                "ownerMemberId": "priya",
                "reporterMemberId": unnamed["incident"]["reporterMemberId"],
                "linkedDocumentIds": documents,
                "linkedRiskIds": [risk_unpinned_id, risk_pinned_id]
            })),
        )
        .await;
        assert_eq!(st, expected, "{edited}");
    }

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
            "expectedUpdatedAt": created["incident"]["updatedAt"],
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
            "expectedUpdatedAt": created["incident"]["updatedAt"],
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
            "expectedUpdatedAt": created["incident"]["updatedAt"],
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
            "expectedUpdatedAt": created["incident"]["updatedAt"],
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

    // A save based on the incident as it was before that update is refused and changes nothing.
    let (st, stale) = send_json(
        &f.app,
        Method::PUT,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "inc-308-3-stale-update",
            "expectedUpdatedAt": created["incident"]["updatedAt"],
            "title": "Written over a newer title",
            "description": "Initial alert description.",
            "kind": "security",
            "isExercise": false,
            "severity": "medium",
            "detectedAt": "2026-12-01T08:00:00Z",
            "reportedAt": explicit_reported_at.to_rfc3339(),
            "ownerMemberId": "priya",
            "reporterMemberId": "sam"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"], "revision_changed");
    let (_, stored) = send_json(
        &f.app,
        Method::GET,
        &format!("{INCIDENTS}/{inc_id}"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(stored["incident"]["title"], "Updated security alert title");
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
            "expectedUpdatedAt": created1["incident"]["breachAssessment"]["updatedAt"],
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
            "expectedUpdatedAt": saved["incident"]["updatedAt"],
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
            "expectedUpdatedAt": created2["incident"]["updatedAt"],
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
            "expectedUpdatedAt": created["incident"]["updatedAt"],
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
            "expectedUpdatedAt": kept["incident"]["updatedAt"],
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
            "expectedUpdatedAt": kept["incident"]["updatedAt"],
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
            "expectedUpdatedAt": reassigned["incident"]["updatedAt"],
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
