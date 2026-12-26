use axum::http::Method;
use chrono::{Days, NaiveDate};
use open_compliance_core::canonical_json::hex_lower;
use sha2::{Digest, Sha256};

use super::*;
use crate::capabilities::Preset;

const ISO_SOA: &str = "/api/iso-27001/soa-versions";
const ISO_READINESS: &str = "/api/iso-27001/readiness";
const ISO_OBJECTIVES: &str = "/api/iso-27001/objectives";
const ISO_PACK: &str = "/api/framework-packs/shipped/iso-iec-27001/2022";
const RISKS: &str = "/api/program/risks";
const RISK_METHOD: &str = "/api/program/risks/method";
const RISK_SNAPSHOTS: &str = "/api/program/risks/snapshots";
const POLICIES: &str = "/api/program/policies";

async fn db_pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn test_app(pool: &PgPool) -> Router {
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

async fn sign_in_presets(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    if !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    let response = app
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
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn request_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut req = Request::builder().method(method.clone()).uri(path);
    if method != Method::GET {
        req = req.header(header::ORIGIN, ORIGIN);
    }
    if body.is_some() {
        req = req.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(cookie) = cookie {
        req = req.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(
            req.body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

async fn req_json(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, _, bytes) = request_raw(app, method, path, Some(cookie), body).await;
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, parsed)
}

async fn db_today(pool: &PgPool) -> NaiveDate {
    sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn activate_iso_pack(app: &Router, cookie: &str, workspace: &str, member: &str) {
    let (status, body) = req_json(
        app,
        Method::POST,
        &format!("{ISO_PACK}/activation"),
        cookie,
        Some(json!({
            "workspaceId": workspace,
            "memberId": member,
            "requestId": "activate-iso-27001",
            "active": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn iso27001_traceability_chain_end_to_end() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let approver = sign_in(&pool, &app, &workspace, "approver", Role::Operator).await;
    let today = db_today(&pool).await;

    activate_iso_pack(&app, &operator, &workspace, "operator").await;

    // Create two controls: C1 (active treatment) and C2 (linked then unlinked).
    let (status, c1) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "trace-c1",
            "title": "Change Management Control", "objective": "Require PR approvals.",
            "scope": "Production", "ownerMemberId": "operator",
            "applicability": "applicable", "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c1}");
    let c1_id = c1["control"]["id"].as_str().unwrap().to_owned();

    let (status, c2) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "trace-c2",
            "title": "Unlinked Control", "objective": "Should not appear after unlink.",
            "scope": "Legacy", "ownerMemberId": "operator",
            "applicability": "applicable", "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c2}");
    let c2_id = c2["control"]["id"].as_str().unwrap().to_owned();

    // Map C1 to ISO 27001:2022 A.8.32.
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_PACK}/mappings"),
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "map-a832",
            "requirementIdentifier": "A.8.32", "controlId": c1_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Create, approve, publish and link a policy to C1.
    let (status, pol) = req_json(
        &app,
        Method::POST,
        POLICIES,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "trace-pol",
            "title": "Change Management Policy", "content": "Every change needs review."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pol}");
    let pol_id = pol["revision"]["policyId"].as_str().unwrap().to_owned();
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{POLICIES}/{pol_id}/revisions/1/submit"),
            &operator,
            Some(json!({ "workspaceId": workspace, "memberId": "operator", "requestId": "ps1" })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{POLICIES}/{pol_id}/revisions/1/review"),
            &approver,
            Some(json!({
                "workspaceId": workspace, "memberId": "approver", "requestId": "pr1",
                "decision": "approved", "reason": "Approved."
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{POLICIES}/{pol_id}/revisions/1/publish"),
            &approver,
            Some(json!({
                "workspaceId": workspace, "memberId": "approver", "requestId": "pp1",
                "effectiveFrom": today
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{POLICIES}/{pol_id}/controls"),
            &operator,
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "pl1",
                "controlIds": [c1_id]
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );

    // Record manual evidence and a pinned check on C1.
    let (status, me) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{c1_id}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "me-1",
            "expectedRevision": 1,
            "title": "Q4 Change Approval Sample",
            "documentReference": "CHG-2026-Q4",
            "documentDigest": format!("sha256:{}", "b".repeat(64)),
            "evidenceOn": today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{me}");

    let chk_digest = format!("sha256:{}", "c".repeat(64));
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-a832', 'PR approval check', 'Checks PR reviews.', 'org/app', statement_timestamp(), 'passed', 'github.pr-approval')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-a832', $2, jsonb_build_object('title', 'PR approval check', 'status', 'passed'))",
    )
    .bind(&workspace)
    .bind(&chk_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_links
            (workspace_id, control_id, control_revision, check_id, evidence_revision_digest,
             check_title, result, checked_at, linked_by_member_id)
         VALUES ($1, $2, 1, 'chk-a832', $3, 'PR approval check', 'passed', statement_timestamp(), 'operator')",
    )
    .bind(&workspace)
    .bind(c1_id.parse::<i64>().unwrap())
    .bind(&chk_digest)
    .execute(&pool)
    .await
    .unwrap();

    // Create "mitigate" risk, link C1 and C2, then unlink C2.
    let (status, risk) = req_json(
        &app,
        Method::POST,
        RISKS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "trace-risk",
            "title": "Unapproved production changes",
            "riskStatement": "Unreviewed code could break security controls.",
            "ownerMemberId": "operator",
            "likelihood": "medium",
            "impact": "high",
            "treatment": {
                "strategy": "mitigate",
                "rationale": "Enforce peer review on production deployments."
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["risk"]["id"].as_str().unwrap();

    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{RISKS}/{risk_id}/treatment-controls"),
            &operator,
            Some(json!({
                "workspaceId": workspace, "memberId": "operator",
                "expectedRiskRevision": 1, "controlId": c1_id, "controlRevision": 1
            })),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (status, c2_link) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{risk_id}/treatment-controls"),
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator",
            "expectedRiskRevision": 1, "controlId": c2_id, "controlRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c2_link}");
    let c2_link_id = c2_link["link"]["id"].as_str().unwrap();
    assert_eq!(
        req_json(
            &app,
            Method::POST,
            &format!("{RISKS}/{risk_id}/treatment-controls/{c2_link_id}/unlink"),
            &operator,
            Some(json!({
                "workspaceId": workspace, "memberId": "operator", "requestId": "unlink-c2"
            })),
        )
        .await
        .0,
        StatusCode::OK
    );

    let (status, readiness) = req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{readiness}");
    let trace = readiness["traceability"].as_array().unwrap();
    assert_eq!(trace.len(), 1);
    let row = &trace[0];
    assert_eq!(row["riskId"], risk_id);
    assert_eq!(row["traceGaps"], json!([]));
    let controls = row["controls"].as_array().unwrap();
    assert_eq!(controls.len(), 1);
    assert_eq!(controls[0]["controlId"], c1_id);
    assert_eq!(controls[0]["evidenceDefined"], true);
    assert_eq!(
        controls[0]["annexACodes"],
        json!([{ "edition": "2022", "code": "A.8.32", "source": "pack" }])
    );
    assert_eq!(controls[0]["inForcePolicies"][0]["policyId"], pol_id);
    assert_eq!(controls[0]["inForcePolicies"][0]["revision"], 1);
    assert_eq!(controls[0]["evidence"]["checks"][0]["checkId"], "chk-a832");
    assert_eq!(
        controls[0]["evidence"]["manualEvidence"][0]["controlId"],
        c1_id
    );

    // Extend traceability assertions to cover all 4 traceGaps, strict 2022 / canonical Annex A
    // validation (355-4), and every canonical standing / evidenceDefined edge case (355-2).
    let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
    let ten_days_ago = today.checked_sub_days(Days::new(10)).unwrap();
    let sixty_days_ago = today.checked_sub_days(Days::new(60)).unwrap();

    // 1. Mitigate risk with zero linked controls -> no_linked_control.
    let (status, r_nolink) = req_json(
        &app,
        Method::POST,
        RISKS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "trace-r-nolink",
            "title": "Unlinked mitigate risk",
            "riskStatement": "No control linked yet.",
            "ownerMemberId": "operator",
            "likelihood": "medium",
            "impact": "medium",
            "treatment": { "strategy": "mitigate", "rationale": "Pending control." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r_nolink}");
    let r_nolink_id = r_nolink["risk"]["id"].as_str().unwrap().to_owned();

    // Helper for creating a control + linked mitigate risk for each traceability edge case.
    let make_case = |req_tag: &'static str, applicability: &'static str| {
        let app = app.clone();
        let workspace = workspace.clone();
        let operator = operator.clone();
        async move {
            let mut ctrl_body = json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": format!("trace-ctrl-{req_tag}"),
                "title": format!("Trace Control {req_tag}"),
                "objective": "Traceability standing verification.",
                "scope": "Production",
                "ownerMemberId": "operator",
                "applicability": applicability,
                "nextReviewOn": "2027-06-01"
            });
            if applicability == "excluded" {
                ctrl_body["applicabilityRationale"] = json!("Excluded for traceability test.");
            }
            let (s, ctrl) =
                req_json(&app, Method::POST, CONTROLS, &operator, Some(ctrl_body)).await;
            assert_eq!(s, StatusCode::CREATED, "{ctrl}");
            let cid = ctrl["control"]["id"].as_str().unwrap().to_owned();

            let (s, risk) = req_json(
                &app,
                Method::POST,
                RISKS,
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "requestId": format!("trace-risk-{req_tag}"),
                    "title": format!("Trace Risk {req_tag}"),
                    "riskStatement": "Traceability case.",
                    "ownerMemberId": "operator",
                    "likelihood": "medium",
                    "impact": "medium",
                    "treatment": { "strategy": "mitigate", "rationale": "Mitigate." }
                })),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "{risk}");
            let rid = risk["risk"]["id"].as_str().unwrap().to_owned();

            let (s, link) = req_json(
                &app,
                Method::POST,
                &format!("{RISKS}/{rid}/treatment-controls"),
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "expectedRiskRevision": 1,
                    "controlId": cid,
                    "controlRevision": 1
                })),
            )
            .await;
            assert_eq!(s, StatusCode::CREATED, "{link}");
            (rid, cid)
        }
    };

    // 2. Legacy 2013 ref, invalid 2022 code A.6.99, and custom 2013 pack mapping -> rejected!
    let (r_bad_refs, c_bad_refs) = make_case("bad-refs", "applicable").await;
    let c_bad_refs_i64: i64 = c_bad_refs.parse().unwrap();
    for (edition, code) in [("2013", "A.6.1"), ("2022", "A.6.99")] {
        sqlx::query(
            "INSERT INTO control_framework_references
                (workspace_id, control_id, control_revision, framework, edition, reference_code,
                 mapped_by_member_id)
             VALUES ($1, $2, 1, 'iso27001', $3, $4, 'operator')",
        )
        .bind(&workspace)
        .bind(c_bad_refs_i64)
        .bind(edition)
        .bind(code)
        .execute(&pool)
        .await
        .unwrap();
    }
    let (s, imp_2013) = req_json(
        &app,
        Method::POST,
        "/api/framework-packs/imports",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "import-trace-2013",
            "format": "csv",
            "content": "identifier,title,parent\nA.5.1,Legacy 2013 policy,\n",
            "framework": "iso-iec-27001",
            "name": "Legacy ISO 27001:2013",
            "edition": "2013",
            "sourceNote": "Legacy pack",
            "licenceNote": "Internal"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{imp_2013}");
    let (s, map_2013) = req_json(
        &app,
        Method::POST,
        "/api/framework-packs/custom/iso-iec-27001/2013/mappings",
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "map-trace-2013",
            "requirementIdentifier": "A.5.1",
            "controlId": c_bad_refs
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{map_2013}");

    // 3. Stale not_reported custom-rule passed check -> check_not_passing fires (evidence itself is current).
    let (r_not_reported, c_not_reported) = make_case("not-reported", "applicable").await;
    let c_not_reported_i64: i64 = c_not_reported.parse().unwrap();
    sqlx::query(
        "INSERT INTO custom_rules
            (workspace_id, id, title, description, passes_when, fails_when, cadence_hours,
             created_by_member_id, request_id)
         VALUES ($1, 'custom.stale-rule', 'Stale rule', 'Checks cadence.', 'Fresh.', 'Stale.',
                 1, 'operator', 'cr-stale')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let tok_pub = hex_lower(Sha256::digest(workspace.as_bytes()))[..16].to_owned();
    let tok_id: i64 = sqlx::query_scalar(
        "INSERT INTO api_tokens
            (workspace_id, public_id, secret_digest, name, scopes, created_by_member_id,
             expires_at, request_id)
         VALUES ($1, $2, $3, 'Trace token', ARRAY['push_custom_results'], 'operator',
                 statement_timestamp() + interval '1 day', 'tok-stale')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&tok_pub)
    .bind([7u8; 32].as_slice())
    .fetch_one(&pool)
    .await
    .unwrap();
    let nr_digest = format!("sha256:{}", "1".repeat(64));
    sqlx::query(
        "INSERT INTO checks
            (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-not-reported', 'Stale custom check', 'Custom check.', 'org/app',
                 statement_timestamp() - interval '48 hours', 'passed', 'custom.stale-rule')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO custom_rule_results
            (workspace_id, check_id, rule_id, api_token_id, idempotency_key, request_digest,
             subject, reported_outcome, observed_at, coverage)
         VALUES ($1, 'chk-not-reported', 'custom.stale-rule', $2, 'nr-key-1', $3,
                 'org/app', 'passed', statement_timestamp() - interval '48 hours', 'complete')",
    )
    .bind(&workspace)
    .bind(tok_id)
    .bind([8u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts
            (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-not-reported', $2,
                 jsonb_build_object('title', 'Stale custom check', 'status', 'passed'))",
    )
    .bind(&workspace)
    .bind(&nr_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_links
            (workspace_id, control_id, control_revision, check_id, evidence_revision_digest,
             check_title, result, checked_at, linked_by_member_id)
         VALUES ($1, $2, 1, 'chk-not-reported', $3, 'Stale custom check', 'passed',
                 statement_timestamp() - interval '48 hours', 'operator')",
    )
    .bind(&workspace)
    .bind(c_not_reported_i64)
    .bind(&nr_digest)
    .execute(&pool)
    .await
    .unwrap();

    // 4. Expired manual evidence (valid_until < today) -> missing_evidence fires.
    let (r_expired_me, c_expired_me) = make_case("expired-me", "applicable").await;
    let (s, exp_me) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{c_expired_me}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "me-expired",
            "expectedRevision": 1,
            "title": "Expired manual sample",
            "documentReference": "EXP-2026",
            "documentDigest": format!("sha256:{}", "2".repeat(64)),
            "evidenceOn": ten_days_ago,
            "validUntil": yesterday
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{exp_me}");

    // 5. Stale required evidence item behind current manual evidence & pinned doc -> missing_evidence fires.
    let (r_stale_item, c_stale_item) = make_case("stale-item", "applicable").await;
    let c_stale_item_i64: i64 = c_stale_item.parse().unwrap();
    let (s, _) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{c_stale_item}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "me-masked-stale",
            "expectedRevision": 1,
            "title": "Current manual evidence",
            "documentReference": "CUR-2026",
            "documentDigest": format!("sha256:{}", "3".repeat(64)),
            "evidenceOn": today
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let stale_doc_digest = "4".repeat(64);
    let stale_doc_id: i64 = sqlx::query_scalar(
        "INSERT INTO evidence_documents
            (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
         VALUES ($1, 'Old Monthly Log', 'internal', 'operator', 'operator', 'trace-stale-doc')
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
         VALUES ($1, $2, 1, $3, 64, 'application/pdf', 'old.pdf', 'operator', 'trace-stale-doc-v1')",
    )
    .bind(&workspace)
    .bind(stale_doc_id)
    .bind(&stale_doc_digest)
    .execute(&pool)
    .await
    .unwrap();
    let stale_pin_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_document_pins
            (workspace_id, control_id, control_revision, document_id, document_version,
             content_digest, evidence_on, pinned_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 1, $4, $5, 'operator', 'trace-stale-pin')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(c_stale_item_i64)
    .bind(stale_doc_id)
    .bind(&stale_doc_digest)
    .bind(sixty_days_ago)
    .fetch_one(&pool)
    .await
    .unwrap();
    let stale_item_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_evidence_items
            (workspace_id, control_id, created_by_member_id, request_id)
         VALUES ($1, $2, 'operator', 'trace-stale-item')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(c_stale_item_i64)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_item_revisions
            (workspace_id, item_id, revision, definition, status, revised_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 'active', 'operator', 'trace-stale-item-r1')",
    )
    .bind(&workspace)
    .bind(stale_item_id)
    .bind(json!({
        "name": "Monthly Review",
        "description": "Monthly evidence review.",
        "type": "document",
        "cadence": "periodic",
        "interval": "monthly",
        "providingRole": "Security",
        "need": "required"
    }))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_item_documents
            (workspace_id, item_id, control_id, pin_id, document_id, document_version,
             content_digest, linked_by_member_id)
         VALUES ($1, $2, $3, $4, $5, 1, $6, 'operator')",
    )
    .bind(&workspace)
    .bind(stale_item_id)
    .bind(c_stale_item_i64)
    .bind(stale_pin_id)
    .bind(stale_doc_id)
    .bind(&stale_doc_digest)
    .execute(&pool)
    .await
    .unwrap();

    // 6. Active suggested-only evidence item with NeverProvided freshness -> evidenceDefined=true, missing_evidence!
    let (r_suggested, c_suggested) = make_case("suggested-only", "applicable").await;
    let c_suggested_i64: i64 = c_suggested.parse().unwrap();
    let sug_item_id: i64 = sqlx::query_scalar(
        "INSERT INTO control_evidence_items
            (workspace_id, control_id, created_by_member_id, request_id)
         VALUES ($1, $2, 'operator', 'trace-sug-item')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(c_suggested_i64)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_item_revisions
            (workspace_id, item_id, revision, definition, status, revised_by_member_id, request_id)
         VALUES ($1, $2, 1, $3, 'active', 'operator', 'trace-sug-item-r1')",
    )
    .bind(&workspace)
    .bind(sug_item_id)
    .bind(json!({
        "name": "Optional Architecture Note",
        "description": "Suggested supplementary note.",
        "type": "document",
        "cadence": "kept_current",
        "providingRole": "Engineering",
        "need": "suggested"
    }))
    .execute(&pool)
    .await
    .unwrap();

    // 7. Unmapped control with ONLY a not_applicable pinned check -> evidenceDefined=false & missing_evidence!
    let (r_na_check, c_na_check) = make_case("na-check", "applicable").await;
    let c_na_check_i64: i64 = c_na_check.parse().unwrap();
    let na_digest = format!("sha256:{}", "5".repeat(64));
    sqlx::query(
        "INSERT INTO checks
            (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-na-only', 'N/A check', 'Not applicable.', 'org/app',
                 statement_timestamp(), 'not_applicable', 'github.na-check')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts
            (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-na-only', $2,
                 jsonb_build_object('title', 'N/A check', 'status', 'not_applicable'))",
    )
    .bind(&workspace)
    .bind(&na_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_links
            (workspace_id, control_id, control_revision, check_id, evidence_revision_digest,
             check_title, result, checked_at, linked_by_member_id)
         VALUES ($1, $2, 1, 'chk-na-only', $3, 'N/A check', 'not_applicable',
                 statement_timestamp(), 'operator')",
    )
    .bind(&workspace)
    .bind(c_na_check_i64)
    .bind(&na_digest)
    .execute(&pool)
    .await
    .unwrap();

    // 8. Excluded control with no evidence -> evidenceDefined=true & missing_evidence!
    let (r_excluded, _c_excluded) = make_case("excluded-ctrl", "excluded").await;

    // 9. Passed restore drill -> evidenceDefined=true & NO missing_evidence!
    let (r_drill, c_drill) = make_case("restore-drill", "applicable").await;
    let c_drill_i64: i64 = c_drill.parse().unwrap();
    let drill_id: i64 = sqlx::query_scalar(
        "INSERT INTO restore_drills
            (workspace_id, request_id, performed_by_member_id, performed_at, source_backup_digest,
             verify_recovery_passed, verify_recovery_report, duration_seconds)
         VALUES ($1, 'trace-drill-1', 'operator', statement_timestamp(), $2, true,
                 jsonb_build_object('ok', true), 45)
         RETURNING id",
    )
    .bind(&workspace)
    .bind("6".repeat(64))
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_restore_drill_links
            (workspace_id, control_id, control_revision, restore_drill_id, attached_by_member_id)
         VALUES ($1, $2, 1, $3, 'operator')",
    )
    .bind(&workspace)
    .bind(c_drill_i64)
    .bind(drill_id)
    .execute(&pool)
    .await
    .unwrap();

    let (status, r_all) = req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{r_all}");
    let all_trace = r_all["traceability"].as_array().unwrap();
    let find_trace = |rid: &str| -> &Value {
        all_trace
            .iter()
            .find(|row| row["riskId"] == rid)
            .unwrap_or_else(|| panic!("missing traceability row for risk {rid}"))
    };
    fn trace_gaps(row: &Value) -> Vec<&str> {
        row["traceGaps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g.as_str().unwrap())
            .collect()
    }

    assert_eq!(
        trace_gaps(find_trace(&r_nolink_id)),
        vec!["no_linked_control"]
    );

    let bad_refs_row = find_trace(&r_bad_refs);
    assert_eq!(bad_refs_row["controls"][0]["annexACodes"], json!([]));
    let bad_refs_gaps = trace_gaps(bad_refs_row);
    assert!(bad_refs_gaps.contains(&"missing_annex_a_reference"));
    assert!(bad_refs_gaps.contains(&"missing_in_force_policy"));
    assert!(bad_refs_gaps.contains(&"missing_evidence"));

    let nr_row = find_trace(&r_not_reported);
    assert_eq!(nr_row["controls"][0]["evidenceDefined"], true);
    assert!(!trace_gaps(nr_row).contains(&"missing_evidence"));
    assert!(trace_gaps(nr_row).contains(&"check_not_passing"));

    let exp_row = find_trace(&r_expired_me);
    assert!(trace_gaps(exp_row).contains(&"missing_evidence"));

    let stale_row = find_trace(&r_stale_item);
    assert!(trace_gaps(stale_row).contains(&"missing_evidence"));

    let sug_row = find_trace(&r_suggested);
    assert_eq!(sug_row["controls"][0]["evidenceDefined"], true);
    assert!(trace_gaps(sug_row).contains(&"missing_evidence"));

    let na_row = find_trace(&r_na_check);
    assert_eq!(na_row["controls"][0]["evidenceDefined"], false);
    assert!(trace_gaps(na_row).contains(&"missing_evidence"));

    let excl_row = find_trace(&r_excluded);
    assert_eq!(excl_row["controls"][0]["evidenceDefined"], true);
    assert!(trace_gaps(excl_row).contains(&"missing_evidence"));

    let drill_row = find_trace(&r_drill);
    assert_eq!(drill_row["controls"][0]["evidenceDefined"], true);
    assert!(!trace_gaps(drill_row).contains(&"missing_evidence"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn iso27001_security_concurrency_and_isolation() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();

    let cm = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "cm",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let admin = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let control_owner = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "cowner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let contributor = sign_in_presets(
        &pool,
        &app,
        &workspace,
        "contrib",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "foreign", Role::Operator).await;
    let today = db_today(&pool).await;

    // Seed workspace records as ComplianceManager.
    let (s, soa) = req_json(
        &app,
        Method::POST,
        ISO_SOA,
        &cm,
        Some(json!({ "workspaceId": workspace, "memberId": "cm", "requestId": "sec-soa" })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{soa}");
    let soa_id = soa["version"]["id"].as_str().unwrap().to_owned();

    let (s, _) = req_json(
        &app,
        Method::PUT,
        RISK_METHOD,
        &cm,
        Some(json!({
            "workspaceId": workspace, "memberId": "cm", "expectedRevision": 0,
            "title": "Method",
            "likelihoodCriteria": { "low": "L", "medium": "M", "high": "H" },
            "impactCriteria": { "low": "L", "medium": "M", "high": "H" },
            "ratingMatrixNote": "3x3",
            "acceptanceCriteria": "Approve high.",
            "reviewCadenceNote": "Annual"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    let (s, risk) = req_json(
        &app,
        Method::POST,
        RISKS,
        &cm,
        Some(json!({
            "workspaceId": workspace, "memberId": "cm", "requestId": "sec-risk",
            "title": "Isolation risk", "riskStatement": "Statement.",
            "ownerMemberId": "cm", "likelihood": "low", "impact": "low"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{risk}");
    let risk_id = risk["risk"]["id"].as_str().unwrap().to_owned();

    let (s, item) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{risk_id}/treatment-items"),
        &cm,
        Some(json!({
            "workspaceId": workspace, "memberId": "cm", "requestId": "sec-item",
            "title": "Action", "ownerMemberId": "cm", "dueOn": today
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{item}");
    let item_id = item["item"]["id"].as_str().unwrap().to_owned();

    let (s, snap) = req_json(
        &app,
        Method::POST,
        RISK_SNAPSHOTS,
        &cm,
        Some(json!({
            "workspaceId": workspace, "memberId": "cm", "requestId": "sec-snap",
            "title": "Snapshot"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{snap}");
    let snap_id = snap["snapshot"]["id"].as_str().unwrap().to_owned();

    let (s, obj) = req_json(
        &app,
        Method::POST,
        ISO_OBJECTIVES,
        &cm,
        Some(json!({
            "workspaceId": workspace, "memberId": "cm", "requestId": "sec-obj",
            "title": "Objective", "description": "Desc.", "measurementMethod": "Measure.",
            "targetOn": today, "ownerMemberId": "cm"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{obj}");
    let obj_id = obj["objective"]["id"].as_str().unwrap().to_owned();

    // 1. Stale expectedRevision -> 409 revision_changed on all 5 revisioned endpoints!
    for (method, path, body) in [
        (
            Method::PUT,
            format!("{ISO_SOA}/{soa_id}"),
            json!({
                "workspaceId": workspace,
                "memberId": "cm",
                "expectedRevision": 99,
                "title": "Stale SoA edit",
                "entries": []
            }),
        ),
        (
            Method::POST,
            format!("{ISO_SOA}/{soa_id}/approve"),
            json!({
                "workspaceId": workspace, "memberId": "cm", "requestId": "stale-app",
                "expectedRevision": 99, "singleOperator": true
            }),
        ),
        (
            Method::PUT,
            RISK_METHOD.to_owned(),
            json!({
                "workspaceId": workspace, "memberId": "cm", "expectedRevision": 99,
                "title": "Stale",
                "likelihoodCriteria": { "low": "L", "medium": "M", "high": "H" },
                "impactCriteria": { "low": "L", "medium": "M", "high": "H" },
                "ratingMatrixNote": "3x3", "acceptanceCriteria": "A", "reviewCadenceNote": "R"
            }),
        ),
        (
            Method::PUT,
            format!("{RISKS}/{risk_id}/treatment-items/{item_id}"),
            json!({
                "workspaceId": workspace, "memberId": "cm", "expectedRevision": 99,
                "title": "Stale", "ownerMemberId": "cm", "dueOn": today, "status": "open"
            }),
        ),
        (
            Method::PUT,
            format!("{ISO_OBJECTIVES}/{obj_id}"),
            json!({
                "workspaceId": workspace, "memberId": "cm", "expectedRevision": 99,
                "title": "Stale", "description": "D", "measurementMethod": "M",
                "targetOn": today, "ownerMemberId": "cm", "status": "active"
            }),
        ),
    ] {
        let (st, res) = req_json(&app, method, &path, &cm, Some(body)).await;
        assert_eq!(st, StatusCode::CONFLICT, "{path}: {res}");
        assert_eq!(res["error"], "revision_changed", "{path}: {res}");
    }

    // 2. Role boundaries: Participant, Tester, Reviewer, ControlOwner, Contributor, pure Admin
    //    ALL receive 403 role_not_allowed on /api/iso-27001/* and /api/program/risks/*.
    for cookie in [
        &participant,
        &tester,
        &reviewer,
        &control_owner,
        &contributor,
    ] {
        for path in [
            ISO_READINESS,
            ISO_SOA,
            ISO_OBJECTIVES,
            RISK_METHOD,
            RISK_SNAPSHOTS,
        ] {
            let (st, res) = req_json(&app, Method::GET, path, cookie, None).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{path}: {res}");
            assert_eq!(res["error"], "role_not_allowed");
        }
    }
    // Pure Administrator also lacks ProgramManagement -> 403 on ISO readiness.
    let (st, res) = req_json(&app, Method::GET, ISO_READINESS, &admin, None).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{res}");
    assert_eq!(res["error"], "role_not_allowed");

    // 3. Cross-workspace byte-identical 404 across ID endpoints and ?engagementId=.
    for (foreign_path, missing_path) in [
        (format!("{ISO_SOA}/{soa_id}"), format!("{ISO_SOA}/9999999")),
        (
            format!("{RISK_SNAPSHOTS}/{snap_id}"),
            format!("{RISK_SNAPSHOTS}/9999999"),
        ),
        (
            format!("{RISKS}/{risk_id}/treatment-items"),
            format!("{RISKS}/9999999/treatment-items"),
        ),
    ] {
        let (s_f, _, b_f) =
            request_raw(&app, Method::GET, &foreign_path, Some(&foreign), None).await;
        let (s_m, _, b_m) =
            request_raw(&app, Method::GET, &missing_path, Some(&foreign), None).await;
        assert_eq!(s_f, StatusCode::NOT_FOUND);
        assert_eq!(s_m, StatusCode::NOT_FOUND);
        assert_eq!(b_f, b_m, "non-identical 404 for {foreign_path}");
    }

    // ?engagementId validation: malformed -> 400; unknown vs foreign -> byte-identical 404.
    let (st, bad_eid) = req_json(
        &app,
        Method::GET,
        &format!("{ISO_READINESS}?engagementId=bad!id"),
        &cm,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{bad_eid}");

    let (s_e, eng) = req_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        &cm,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "cm",
            "requestId": "eng-for-iso-query",
            "title": "ISO Engagement",
            "assuranceType": "iso27001_stage1",
            "asOfOn": today,
            "accessStartsOn": today,
            "accessEndsOn": today.checked_add_days(Days::new(7)).unwrap(),
            "selections": [],
            "riskSnapshotIds": [snap_id]
        })),
    )
    .await;
    assert_eq!(s_e, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap();

    let (s_f, _, b_f) = request_raw(
        &app,
        Method::GET,
        &format!("{ISO_READINESS}?engagementId={eng_id}"),
        Some(&foreign),
        None,
    )
    .await;
    let (s_m, _, b_m) = request_raw(
        &app,
        Method::GET,
        &format!("{ISO_READINESS}?engagementId=nonexistent-engagement"),
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(s_f, StatusCode::NOT_FOUND);
    assert_eq!(s_m, StatusCode::NOT_FOUND);
    assert_eq!(b_f, b_m);

    // 4. Workspace activity projects new ISO 27001 / Risk events cleanly with titles.
    let (st, activity) = req_json(&app, Method::GET, "/api/workspace/activity", &admin, None).await;
    assert_eq!(st, StatusCode::OK, "{activity}");
    let events = activity["events"].as_array().unwrap();
    assert!(events.iter().any(|e| {
        e["kind"] == "iso27001_soa_draft_created"
            && e["auditItemId"] == soa_id
            && e["iso27001SoaTitle"].is_string()
    }));
    assert!(events.iter().any(|e| {
        e["kind"] == "risk_snapshot_created"
            && e["auditItemId"] == snap_id
            && e["riskSnapshotTitle"] == "Snapshot"
    }));
    assert!(events.iter().any(|e| {
        e["kind"] == "risk_treatment_item_created"
            && e["auditItemId"] == item_id
            && e["riskTreatmentItemTitle"] == "Action"
    }));
    assert!(events.iter().any(|e| {
        e["kind"] == "isms_objective_recorded"
            && e["auditItemId"] == obj_id
            && e["ismsObjectiveTitle"] == "Objective"
    }));
    assert!(events.iter().any(|e| e["kind"] == "risk_method_updated"));

    // 5. The main author cannot approve the SoA as independent after someone else's small edit.
    let author = sign_in(&pool, &app, &workspace, "author", Role::Operator).await;
    for (revision, cookie, editor, edit) in [
        (
            1,
            &author,
            "author",
            json!({ "entries": [{
                "annexACode": "A.5.1", "applicable": true, "implementationStatus": "implemented"
            }, {
                "annexACode": "A.8.30", "applicable": false,
                "justification": "No development is outsourced."
            }] }),
        ),
        (2, &cm, "cm", json!({ "title": "Retitled", "entries": [] })),
    ] {
        let mut body = edit;
        body["workspaceId"] = json!(workspace);
        body["memberId"] = json!(editor);
        body["expectedRevision"] = json!(revision);
        let path = format!("{ISO_SOA}/{soa_id}");
        let (st, res) = req_json(&app, Method::PUT, &path, cookie, Some(body)).await;
        assert_eq!(st, StatusCode::OK, "{res}");
    }
    let approve = |single_operator: bool| {
        json!({
            "workspaceId": workspace, "memberId": "author", "requestId": "author-approves",
            "expectedRevision": 3, "singleOperator": single_operator
        })
    };
    let path = format!("{ISO_SOA}/{soa_id}/approve");
    let left_out = async || {
        let path = format!("{ISO_PACK}/requirements");
        let (st, view) = req_json(&app, Method::GET, &path, &author, None).await;
        assert_eq!(st, StatusCode::OK, "{view}");
        let requirements = view["requirements"].as_array().unwrap().iter();
        requirements
            .filter(|requirement| requirement["state"] == "not_applicable")
            .map(|requirement| {
                assert_eq!(requirement["applicability"]["inStatement"], true);
                requirement["identifier"].clone()
            })
            .collect::<Value>()
    };
    activate_iso_pack(&app, &author, &workspace, "author").await;
    assert_eq!(left_out().await, json!([]));
    let (st, res) = req_json(&app, Method::POST, &path, &author, Some(approve(false))).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{res}");
    assert_eq!(res["error"], "independent_approver_required");
    let (st, res) = req_json(&app, Method::POST, &path, &author, Some(approve(true))).await;
    assert_eq!(st, StatusCode::OK, "{res}");
    assert_eq!(res["version"]["singleOperator"], true);
    // The approved statement, and not its draft, takes the control it leaves out of the figure.
    assert_eq!(left_out().await, json!(["A.8.30"]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn iso27001_soa_live_readiness_and_traceability_agree_on_covering_checks() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;

    // Activate ISO 27001:2022 pack.
    let (status, act) = req_json(
        &app,
        Method::POST,
        &format!("{ISO_PACK}/activation"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "iso-cov-activate",
            "active": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{act}");

    // Create two applicable controls:
    // - ctrl_covered: has a rule-matched automated required item + an explicitly linked required item.
    // - ctrl_na: has a rule-matched automated required item with only a not_applicable check.
    let create_control = |req: &'static str, title: &'static str| {
        let app = app.clone();
        let ws = workspace.clone();
        let op = operator.clone();
        async move {
            let (status, created) = req_json(
                &app,
                Method::POST,
                CONTROLS,
                &op,
                Some(json!({
                    "workspaceId": ws,
                    "memberId": "operator",
                    "requestId": req,
                    "title": title,
                    "objective": "Verify ISO 27001 covering-check agreement.",
                    "scope": "Production",
                    "ownerMemberId": "operator",
                    "applicability": "applicable",
                    "nextReviewOn": "2028-01-01"
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            created["control"]["id"].as_str().unwrap().to_owned()
        }
    };
    let ctrl_covered = create_control("iso-cov-ctrl-1", "Check-covered ISO control").await;
    let ctrl_na = create_control("iso-cov-ctrl-2", "NA-only ISO control").await;

    let add_item = |control_id: &str, req: &str, name: &str, rule: Option<&str>| {
        let app = app.clone();
        let ws = workspace.clone();
        let op = operator.clone();
        let path = format!("{CONTROLS}/{control_id}/evidence-items");
        let req = req.to_owned();
        let name = name.to_owned();
        let rule = rule.map(str::to_owned);
        async move {
            let (status, created) = req_json(
                &app,
                Method::POST,
                &path,
                &op,
                Some(json!({
                    "workspaceId": ws,
                    "memberId": "operator",
                    "requestId": req,
                    "name": name,
                    "description": "Required automated evidence item.",
                    "type": "automated",
                    "cadence": "continuous",
                    "interval": null,
                    "providingRole": "Engineering",
                    "need": "required",
                    "requiredWhen": null,
                    "rule": rule
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            created["item"]["id"].as_str().unwrap().to_owned()
        }
    };
    let rule_item_id = add_item(
        &ctrl_covered,
        "iso-item-rule",
        "Rule-matched approval check",
        Some("github.change-approval@1"),
    )
    .await;
    let explicit_item_id = add_item(
        &ctrl_covered,
        "iso-item-explicit",
        "Explicit branch protection check",
        None,
    )
    .await;
    let na_item_id = add_item(
        &ctrl_na,
        "iso-item-na",
        "Not-applicable approval check",
        Some("github.change-approval@1"),
    )
    .await;

    // Seed passing and not_applicable checks.
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'iso-rule-pass','ISO approval pass','Synthetic','org/app',statement_timestamp(),'passed','github.change-approval@1'),
                ($1,'iso-exp-pass','ISO branch pass','Synthetic','org/app',statement_timestamp(),'passed','github.branch-protection@1'),
                ($1,'iso-na-chk','ISO approval NA','Synthetic','org/app',statement_timestamp(),'not_applicable','github.change-approval@1')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let digest_of = |check_id: &'static str| {
        let app = app.clone();
        let op = operator.clone();
        async move {
            let (status, review) = req_json(
                &app,
                Method::GET,
                &format!("/api/checks/{check_id}/review"),
                &op,
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{review}");
            review["evidenceRevisionDigest"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let rule_digest = digest_of("iso-rule-pass").await;
    let exp_digest = digest_of("iso-exp-pass").await;
    let na_digest = digest_of("iso-na-chk").await;

    // Attach rule-matched check and explicitly link check to ctrl_covered; attach NA check to ctrl_na.
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_covered}/evidence-links"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "checkId": "iso-rule-pass",
            "evidenceRevisionDigest": rule_digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_covered}/evidence-items/{explicit_item_id}/checks"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "iso-link-explicit",
            "checkId": "iso-exp-pass",
            "evidenceRevisionDigest": exp_digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_na}/evidence-links"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "checkId": "iso-na-chk",
            "evidenceRevisionDigest": na_digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Link both controls to a draft ISO 27001 SoA version and to separate risks for traceability.
    let (status, soa_draft) = req_json(
        &app,
        Method::POST,
        ISO_SOA,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "iso-cov-soa",
            "title": "Covering-check SoA"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{soa_draft}");
    let soa_id = soa_draft["version"]["id"].as_str().unwrap().to_owned();
    let (status, _) = req_json(
        &app,
        Method::PUT,
        &format!("{ISO_SOA}/{soa_id}"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "entries": [
                {
                    "annexACode": "A.8.32",
                    "applicable": true,
                    "linkedControlIds": [ctrl_covered]
                },
                {
                    "annexACode": "A.8.9",
                    "applicable": true,
                    "linkedControlIds": [ctrl_na]
                }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let create_risk_for = |req: &'static str, title: &'static str, control_id: &str| {
        let app = app.clone();
        let ws = workspace.clone();
        let op = operator.clone();
        let ctrl = control_id.to_owned();
        async move {
            let (status, created) = req_json(
                &app,
                Method::POST,
                RISKS,
                &op,
                Some(json!({
                    "workspaceId": ws,
                    "memberId": "operator",
                    "requestId": req,
                    "title": title,
                    "riskStatement": "Synthetic ISMS risk.",
                    "ownerMemberId": "operator",
                    "likelihood": "medium",
                    "impact": "medium",
                    "treatment": { "strategy": "mitigate", "rationale": "Mitigate." }
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{created}");
            let risk_id = created["risk"]["id"].as_str().unwrap().to_owned();
            let (status, linked) = req_json(
                &app,
                Method::POST,
                &format!("{RISKS}/{risk_id}/treatment-controls"),
                &op,
                Some(json!({
                    "workspaceId": ws,
                    "memberId": "operator",
                    "expectedRiskRevision": 1,
                    "controlId": ctrl,
                    "controlRevision": 1
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{linked}");
            risk_id
        }
    };
    let risk_covered = create_risk_for("iso-risk-cov", "Covered risk", &ctrl_covered).await;
    let risk_na = create_risk_for("iso-risk-na", "NA risk", &ctrl_na).await;

    // 1. SoA live readiness agrees with the control page: ctrl_covered is "current", ctrl_na is "lacking".
    let (status, soa_view) = req_json(
        &app,
        Method::GET,
        &format!("{ISO_SOA}/{soa_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{soa_view}");
    let soa_state = |view: &Value, code: &str, ctrl_id: &str| -> String {
        view["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["annexACode"] == code)
            .unwrap()["linkedControls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["controlId"] == ctrl_id)
            .unwrap()["readinessState"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(soa_state(&soa_view, "A.8.32", &ctrl_covered), "current");
    assert_eq!(soa_state(&soa_view, "A.8.9", &ctrl_na), "lacking");

    // 2. ISMS traceability agrees: ctrl_covered items are both "current" with no missing_evidence gap,
    //    while ctrl_na's item is "missing" and reports missing_evidence.
    let (status, trace_view) = req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{trace_view}");
    let find_risk = |view: &Value, rid: &str| -> Value {
        view["traceability"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["riskId"] == rid)
            .unwrap()
            .clone()
    };
    let covered_trace = find_risk(&trace_view, &risk_covered);
    let covered_items = covered_trace["controls"][0]["evidence"]["requiredItems"]
        .as_array()
        .unwrap();
    for expected_id in [&rule_item_id, &explicit_item_id] {
        let row = covered_items
            .iter()
            .find(|item| item["id"] == expected_id.as_str())
            .unwrap();
        assert_eq!(row["state"], "current", "{covered_trace}");
    }
    assert!(
        !covered_trace["traceGaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "missing_evidence"),
        "{covered_trace}"
    );
    let na_trace = find_risk(&trace_view, &risk_na);
    let na_items = na_trace["controls"][0]["evidence"]["requiredItems"]
        .as_array()
        .unwrap();
    assert_eq!(
        na_items
            .iter()
            .find(|item| item["id"] == na_item_id.as_str())
            .unwrap()["state"],
        "missing"
    );
    assert!(
        na_trace["traceGaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "missing_evidence"),
        "{na_trace}"
    );

    // 3. Revise ctrl_covered to revision 2 (and add current manual evidence so only item coverage
    //    decides): both SoA live readiness and ISMS traceability flip to lacking / missing because
    //    rev-1 check links do not cover revision 2.
    let (status, revised) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_covered}/revisions"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "iso-revise-2",
            "expectedRevision": 1,
            "title": "Check-covered ISO control",
            "objective": "Updated objective on rev 2.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": "2028-01-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    let today_utc: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (status, me) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_covered}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "iso-rev2-manual",
            "expectedRevision": 2,
            "title": "Rev 2 manual evidence",
            "documentReference": "REV2-MANUAL",
            "documentDigest": format!("sha256:{}", "a".repeat(64)),
            "evidenceOn": today_utc
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{me}");

    let (status, soa_rev2) = req_json(
        &app,
        Method::GET,
        &format!("{ISO_SOA}/{soa_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{soa_rev2}");
    assert_eq!(soa_state(&soa_rev2, "A.8.32", &ctrl_covered), "lacking");

    let (status, trace_rev2) = req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{trace_rev2}");
    let covered_trace_rev2 = find_risk(&trace_rev2, &risk_covered);
    for item in covered_trace_rev2["controls"][0]["evidence"]["requiredItems"]
        .as_array()
        .unwrap()
    {
        assert_eq!(item["state"], "missing", "{covered_trace_rev2}");
    }
    assert!(
        covered_trace_rev2["traceGaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == "missing_evidence"),
        "{covered_trace_rev2}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn iso27001_traceability_evidence_state_agrees_with_control_standing() {
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let today = db_today(&pool).await;
    let today_str = today.format("%Y-%m-%d").to_string();

    activate_iso_pack(&app, &operator, &workspace, "operator").await;

    // Create a control with current manual evidence AND a failing pinned check (mirrors Control 21).
    let (status, ctrl) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "trace-agree-ctrl",
            "title": "Production change control",
            "objective": "Require approved changes in production.",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ctrl}");
    let ctrl_id = ctrl["control"]["id"].as_str().unwrap().to_owned();
    let ctrl_i64: i64 = ctrl_id.parse().unwrap();

    let (status, manual) = req_json(
        &app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_id}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "trace-agree-manual",
            "expectedRevision": 1,
            "title": "Quarterly change log sample",
            "documentReference": "CHG-2026-Q4",
            "documentDigest": format!("sha256:{}", "b".repeat(64)),
            "evidenceOn": today_str
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{manual}");

    let fail_digest = format!("sha256:{}", "c".repeat(64));
    sqlx::query(
        "INSERT INTO checks
            (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-failing-102', 'Branch protection check', 'Checks PR approval.', 'org/app',
                 statement_timestamp(), 'failed', 'github.branch-protection')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts
            (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'chk-failing-102', $2,
                 jsonb_build_object('title', 'Branch protection check', 'status', 'failed'))",
    )
    .bind(&workspace)
    .bind(&fail_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_evidence_links
            (workspace_id, control_id, control_revision, check_id, evidence_revision_digest,
             check_title, result, checked_at, linked_by_member_id)
         VALUES ($1, $2, 1, 'chk-failing-102', $3, 'Branch protection check', 'failed',
                 statement_timestamp(), 'operator')",
    )
    .bind(&workspace)
    .bind(ctrl_i64)
    .bind(&fail_digest)
    .execute(&pool)
    .await
    .unwrap();

    // Link the control as treatment for a mitigate risk.
    let (status, risk) = req_json(
        &app,
        Method::POST,
        RISKS,
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "trace-agree-risk",
            "title": "Unapproved change reaches production",
            "riskStatement": "Production changes bypass review.",
            "ownerMemberId": "operator",
            "likelihood": "medium",
            "impact": "high",
            "treatment": { "strategy": "mitigate", "rationale": "Enforce peer review." }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_id = risk["risk"]["id"].as_str().unwrap().to_owned();

    let (status, linked) = req_json(
        &app,
        Method::POST,
        &format!("{RISKS}/{risk_id}/treatment-controls"),
        &operator,
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRiskRevision": 1,
            "controlId": ctrl_id,
            "controlRevision": 1
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");

    // Confirm the control's own evidence standing on /api/controls is "current".
    let (status, controls_list) = req_json(&app, Method::GET, CONTROLS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{controls_list}");
    let listed_ctrl = controls_list["controls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == ctrl_id)
        .unwrap();
    assert_eq!(
        listed_ctrl["freshness"]["state"], "current",
        "{listed_ctrl}"
    );

    // Traceability must agree: NOT missing_evidence, and accurately report check_not_passing.
    let (status, readiness) = req_json(&app, Method::GET, ISO_READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{readiness}");
    let row = readiness["traceability"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["riskId"] == risk_id)
        .unwrap();
    let gaps: Vec<&str> = row["traceGaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g.as_str().unwrap())
        .collect();
    assert!(
        !gaps.contains(&"missing_evidence"),
        "control has current evidence on its own record, so Traceability must not claim missing_evidence: {row}"
    );
    assert!(
        gaps.contains(&"check_not_passing"),
        "failing pinned check should surface as check_not_passing: {row}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn isms_registers_snapshots_replay_and_isolation() {
    const PATH: &str = "/api/iso-27001/registers";
    let pool = db_pool().await;
    let app = test_app(&pool);
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let presets = &[Preset::ComplianceManager];
    let cookie = sign_in_presets(&pool, &app, &workspace, "cm", Role::Operator, presets).await;
    let foreign = sign_in_presets(&pool, &app, &other, "cm", Role::Operator, presets).await;
    let owner = sign_in_presets(&pool, &app, &workspace, "owner", Role::Operator, presets).await;
    let lead = sign_in_presets(&pool, &app, &workspace, "lead", Role::Operator, presets).await;
    let (status, control) = req_json(
        &app,
        Method::POST,
        CONTROLS,
        &cookie,
        Some(json!({
            "workspaceId": workspace, "memberId": "cm", "requestId": "link",
            "title": "Change checks", "objective": "Require approvals.",
            "scope": "Production", "ownerMemberId": "cm",
            "applicability": "applicable", "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let original = json!({
        "workspaceId": workspace, "memberId": "cm", "requestId": "initial",
        "kind": "context", "title": "Expansion", "details": "New region",
        "response": "Plan capacity", "ownerMemberId": "owner", "reviewOn": "2027-03-20",
        "status": "draft", "linkedControlIds": [control["control"]["id"], control["control"]["id"]]
    });
    let post = |body| req_json(&app, Method::POST, PATH, &cookie, Some(body));
    let (status, receipt) = post(original.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{receipt}");
    let mut foreign_link = original.clone();
    foreign_link["workspaceId"] = json!(other);
    foreign_link["ownerMemberId"] = json!("cm");
    let (status, _) = req_json(&app, Method::POST, PATH, &foreign, Some(foreign_link)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let id = receipt["id"].as_str().unwrap();
    let path = format!("{PATH}/{id}");
    let mut edit = original.clone();
    edit["expectedRevision"] = json!(1);
    edit["status"] = json!("active");
    edit["reviewOn"] = json!("2001-01-01");
    edit["title"] = json!("Growth");
    edit["reviewNote"] = json!("Approved");
    edit["requestId"] = json!("review");
    let put = |body| req_json(&app, Method::PUT, &path, &cookie, Some(body));
    let (status, reviewed) = put(edit.clone()).await;
    assert_eq!(status, StatusCode::OK, "{reviewed}");
    assert_eq!(reviewed["revision"], 2);
    assert_eq!(put(edit.clone()).await.1, reviewed);
    edit["requestId"] = json!("stale");
    let (status, error) = put(edit.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "revision_changed");

    let history = format!("{PATH}?kind=context&history={id}");
    let (_, page) = req_json(&app, Method::GET, &history, &cookie, None).await;
    assert_eq!(page["records"][0]["reviewNote"], "Approved");
    assert_eq!(page["records"][0]["actor"]["id"], "cm");
    assert_eq!(page["records"][1]["controls"][0]["title"], "Change checks");
    assert_eq!(page["records"][0]["overdue"], true);
    assert_eq!(page["records"][0]["controls"].as_array().unwrap().len(), 1);
    let drafts = format!("{PATH}?kind=context&status=draft");
    let (_, page) = req_json(&app, Method::GET, &drafts, &cookie, None).await;
    assert_eq!(page["records"], json!([]));
    let search = format!("{PATH}?kind=context&q=Expansion");
    let (_, page) = req_json(&app, Method::GET, &search, &cookie, None).await;
    assert_eq!(page["records"], json!([]));

    // The record's author cannot approve the register as independent after someone else's edit.
    let mut last = edit.clone();
    last["memberId"] = json!("owner");
    last["requestId"] = json!("small-edit");
    last["expectedRevision"] = json!(2);
    last["title"] = json!("Growth plan");
    let (status, body) = req_json(&app, Method::PUT, &path, &owner, Some(last.clone())).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let approvals = format!("{PATH}/approvals?kind=context");
    let (_, state) = req_json(&app, Method::GET, &approvals, &cookie, None).await;
    assert_eq!(state["editedByYou"], true);
    let approve = |member: &'static str, state: &Value, single_operator: bool| {
        let body = json!({
            "workspaceId": workspace, "memberId": member, "requestId": "approves",
            "kind": "context", "expectedDigest": state["currentDigest"],
            "singleOperator": single_operator
        });
        let path = format!("{PATH}/approvals");
        let (app, cookie) = (&app, if member == "cm" { &cookie } else { &lead });
        async move { req_json(app, Method::POST, &path, cookie, Some(body)).await }
    };
    let (status, refused) = approve("cm", &state, false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["error"], "independent_approver_required");
    let (status, approved) = approve("cm", &state, true).await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    // Their own single-operator approval does not make what they wrote independent.
    let (_, state) = req_json(&app, Method::GET, &approvals, &cookie, None).await;
    assert_eq!(state["editedByYou"], true);
    let (status, approved) = approve("lead", &state, false).await;
    assert_eq!(status, StatusCode::CREATED, "{approved}");
    // After an independent approval, the next one looks at what was written since.
    let (_, state) = req_json(&app, Method::GET, &approvals, &cookie, None).await;
    assert_eq!(state["editedByYou"], false);
    // Retiring a record that approval holds changes the register, so it counts as an edit.
    last["memberId"] = json!("cm");
    last["requestId"] = json!("retire");
    last["expectedRevision"] = json!(3);
    last["status"] = json!("retired");
    let (status, body) = put(last).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, state) = req_json(&app, Method::GET, &approvals, &cookie, None).await;
    assert_eq!(state["editedByYou"], true);

    edit["workspaceId"] = json!(other);
    for (method, url, body) in [
        (Method::GET, history, None),
        (Method::PUT, path.clone(), Some(edit)),
    ] {
        let missing = format!("{}9223372036854775807", url.strip_suffix(id).unwrap());
        let (status, _, bytes) =
            request_raw(&app, method.clone(), &url, Some(&foreign), body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, absent) = request_raw(&app, method, &missing, Some(&foreign), body).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(bytes, absent);
    }

    sqlx::query("UPDATE workspace_members SET role = 'reviewer', presets = '{}' WHERE workspace_id = $1 AND member_id = 'owner'")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(post(original.clone()).await, (StatusCode::OK, receipt));
    let mut changed = original;
    changed["title"] = json!("Different");
    let (status, error) = post(changed).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "request_id_reused");
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'isms_register_recorded'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 4);
}
