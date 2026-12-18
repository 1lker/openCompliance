use super::*;
use crate::capabilities::Preset;

fn questions_path(vendor: &Value) -> String {
    format!(
        "{VENDORS}/{}/review-questions",
        vendor["id"].as_str().unwrap()
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn untiered_vendor_is_refused_for_review_questions() {
    let fx = fixture(None).await;
    let untiered = fx.create("courier", "Courier", "none", "none").await;
    let (status, body) = call(
        &fx.app,
        &questions_path(&untiered),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].clone()),
        (StatusCode::CONFLICT, json!("tier_required"))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_questions_enforce_workspace_isolation_and_operator_role() {
    let fx = fixture(None).await;
    let vendor = fx
        .create("payments", "Payments processor", "personal", "processor")
        .await;
    let vendor = fx.tier(&vendor, "yes", "no").await;
    let path = questions_path(&vendor);

    // Another workspace's vendor answers 404 with the same body as a missing vendor.
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &fx.pool,
        &fx.app,
        &foreign_workspace,
        "priya",
        Role::Operator,
    )
    .await;
    let (missing_status, missing_body) = call(
        &fx.app,
        &format!("{VENDORS}/999999999/review-questions"),
        Some(&fx.operator),
        None,
    )
    .await;
    let (foreign_status, foreign_body) = call(&fx.app, &path, Some(&foreign), None).await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_body, missing_body);

    let (bad_id_status, _) = call(
        &fx.app,
        &format!("{VENDORS}/0/review-questions"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(bad_id_status, StatusCode::BAD_REQUEST);

    // Unauthenticated callers get 401; non-operator roles get 403.
    let (unauth_status, _) = call(&fx.app, &path, None, None).await;
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

    for (member_id, role) in [
        ("auditor", Role::Reviewer),
        ("tester", Role::Tester),
        ("staff", Role::Participant),
    ] {
        let cookie = sign_in(&fx.pool, &fx.app, &fx.workspace, member_id, role).await;
        let (status, body) = call(&fx.app, &path, Some(&cookie), None).await;
        assert_eq!(
            (status, body["error"].clone()),
            (StatusCode::FORBIDDEN, json!("role_not_allowed")),
            "{role:?}"
        );
    }

    // Among internal presets, only program management (ComplianceManager) may read the
    // questionnaire; presets without program management get 403 role_not_allowed.
    for (member_id, preset, expected) in [
        ("cm-only", Preset::ComplianceManager, StatusCode::OK),
        ("admin-only", Preset::Administrator, StatusCode::FORBIDDEN),
        ("owner-only", Preset::ControlOwner, StatusCode::FORBIDDEN),
        ("contrib-only", Preset::Contributor, StatusCode::FORBIDDEN),
    ] {
        let cookie = sign_in(&fx.pool, &fx.app, &fx.workspace, member_id, Role::Operator).await;
        let presets = [preset];
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&fx.workspace)
        .bind(member_id)
        .bind(presets.as_slice())
        .execute(&fx.pool)
        .await
        .unwrap();
        let (status, body) = call(&fx.app, &path, Some(&cookie), None).await;
        assert_eq!(status, expected, "{preset:?}: {body}");
        if expected == StatusCode::FORBIDDEN {
            assert_eq!(body["error"], json!("role_not_allowed"), "{preset:?}");
        }
    }
}

fn draft_path(vendor: &Value) -> String {
    format!("{}/draft", questions_path(vendor))
}

pub(super) async fn call_method(
    app: &Router,
    method: axum::http::Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder().method(method.clone()).uri(path);
    if method != axum::http::Method::GET {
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
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_questionnaire_draft_enforces_workspace_isolation_and_operator_role() {
    let fx = fixture(None).await;
    let vendor = fx
        .create("payments", "Payments processor", "personal", "processor")
        .await;
    let vendor = fx.tier(&vendor, "yes", "no").await;
    let path = draft_path(&vendor);

    // Save a draft in the owning workspace first.
    let (status, _) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "no" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Another workspace's operator gets a byte-identical 404 on GET, PUT, and DELETE.
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &fx.pool,
        &fx.app,
        &foreign_workspace,
        "priya",
        Role::Operator,
    )
    .await;
    let missing_path = format!("{VENDORS}/999999999/review-questions/draft");

    let (missing_get_status, missing_get_body) =
        call(&fx.app, &missing_path, Some(&fx.operator), None).await;
    let (foreign_get_status, foreign_get_body) = call(&fx.app, &path, Some(&foreign), None).await;
    assert_eq!(missing_get_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_get_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_get_body, missing_get_body);

    let (missing_put_status, missing_put_body) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &missing_path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "yes" },
        })),
    )
    .await;
    let (foreign_put_status, foreign_put_body) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&foreign),
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "yes" },
        })),
    )
    .await;
    assert_eq!(missing_put_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_put_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_put_body, missing_put_body);

    let (missing_del_status, missing_del_body) = call_method(
        &fx.app,
        axum::http::Method::DELETE,
        &missing_path,
        Some(&fx.operator),
        None,
    )
    .await;
    let (foreign_del_status, foreign_del_body) = call_method(
        &fx.app,
        axum::http::Method::DELETE,
        &path,
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(missing_del_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_del_status, StatusCode::NOT_FOUND);
    assert_eq!(foreign_del_body, missing_del_body);

    // Owning workspace's draft stays untouched after foreign workspace attempts.
    let (status, still_there) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{still_there}");
    assert_eq!(still_there["draft"]["answers"]["VRQ-GOV-05"], json!("no"));

    // Foreign workspace cannot attach the owning workspace's document version to its own vendor.
    let own_doc = fx.document_version("Owning workspace questionnaire").await;
    let (status, foreign_vendor) = call(
        &fx.app,
        VENDORS,
        Some(&foreign),
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "priya",
            "requestId": "foreign-vendor-1",
            "name": "Foreign vendor",
            "service": "Hosted service",
            "ownerMemberId": "priya",
            "dataShared": "internal",
            "processingRole": "none",
            "country": "Ireland",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_vendor}");
    let foreign_id = foreign_vendor["vendor"]["id"].as_str().unwrap();
    let (status, _) = call(
        &fx.app,
        &format!("{VENDORS}/{foreign_id}/tier"),
        Some(&foreign),
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "priya",
            "requestId": "foreign-vendor-tier",
            "expectedRevision": 1,
            "answers": { "system_access": "no", "service_dependency": "no" },
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &format!("{VENDORS}/{foreign_id}/review-questions/draft"),
        Some(&foreign),
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "priya",
            "answers": {},
            "questionnaire": own_doc,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Tombstoned document versions are refused with 409 evidence_tombstoned on PUT, and a
    // previously attached version tombstoned later is omitted from GET while preserving answers.
    let tomb_doc = fx.document_version("Tombstoned questionnaire").await;
    let tomb_doc_id: i64 = tomb_doc["documentId"].as_str().unwrap().parse().unwrap();
    sqlx::query(
        "UPDATE evidence_document_versions
         SET tombstoned_at = statement_timestamp()
         WHERE (workspace_id, document_id, version) = ($1, $2, 1)",
    )
    .bind(&fx.workspace)
    .bind(tomb_doc_id)
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, tomb_resp) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "no" },
            "questionnaire": tomb_doc,
        })),
    )
    .await;
    assert_eq!(
        (status, tomb_resp["error"].clone()),
        (StatusCode::CONFLICT, json!("evidence_tombstoned"))
    );

    let later_tomb_doc = fx
        .document_version("Questionnaire tombstoned after draft save")
        .await;
    let later_tomb_id: i64 = later_tomb_doc["documentId"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let (status, saved_with_doc) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": { "VRQ-GOV-05": "no" },
            "questionnaire": later_tomb_doc,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_with_doc}");
    assert_eq!(
        saved_with_doc["draft"]["questionnaire"]["documentId"],
        later_tomb_doc["documentId"]
    );
    sqlx::query(
        "UPDATE evidence_document_versions
         SET tombstoned_at = statement_timestamp()
         WHERE (workspace_id, document_id, version) = ($1, $2, 1)",
    )
    .bind(&fx.workspace)
    .bind(later_tomb_id)
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, after_tomb) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{after_tomb}");
    assert_eq!(after_tomb["draft"]["questionnaire"], Value::Null);
    assert_eq!(after_tomb["draft"]["answers"]["VRQ-GOV-05"], json!("no"));

    // Unauthenticated callers get 401; non-operator roles and non-program-management presets get 403.
    for method in [
        axum::http::Method::GET,
        axum::http::Method::PUT,
        axum::http::Method::DELETE,
    ] {
        let (status, _) = call_method(&fx.app, method.clone(), &path, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method}");
    }
    for (member_id, role) in [
        ("draft-auditor", Role::Reviewer),
        ("draft-tester", Role::Tester),
        ("draft-staff", Role::Participant),
    ] {
        let cookie = sign_in(&fx.pool, &fx.app, &fx.workspace, member_id, role).await;
        for method in [
            axum::http::Method::GET,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
        ] {
            let body = (method == axum::http::Method::PUT).then(
                || json!({ "workspaceId": fx.workspace, "memberId": member_id, "answers": {} }),
            );
            let (status, resp) =
                call_method(&fx.app, method.clone(), &path, Some(&cookie), body).await;
            assert_eq!(
                (status, resp["error"].clone()),
                (StatusCode::FORBIDDEN, json!("role_not_allowed")),
                "{role:?} {method}"
            );
        }
    }

    // Among operator presets, only ComplianceManager (program management) is admitted across
    // GET, PUT, and DELETE; Administrator, ControlOwner, Contributor, and Approver get 403.
    for (member_id, preset, expected) in [
        ("draft-cm-only", Preset::ComplianceManager, StatusCode::OK),
        (
            "draft-admin-only",
            Preset::Administrator,
            StatusCode::FORBIDDEN,
        ),
        (
            "draft-owner-only",
            Preset::ControlOwner,
            StatusCode::FORBIDDEN,
        ),
        (
            "draft-contrib-only",
            Preset::Contributor,
            StatusCode::FORBIDDEN,
        ),
        (
            "draft-approver-only",
            Preset::Approver,
            StatusCode::FORBIDDEN,
        ),
    ] {
        let cookie = sign_in(&fx.pool, &fx.app, &fx.workspace, member_id, Role::Operator).await;
        let presets = [preset];
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&fx.workspace)
        .bind(member_id)
        .bind(presets.as_slice())
        .execute(&fx.pool)
        .await
        .unwrap();
        for method in [
            axum::http::Method::PUT,
            axum::http::Method::GET,
            axum::http::Method::DELETE,
        ] {
            let body = (method == axum::http::Method::PUT).then(|| {
                json!({
                    "workspaceId": fx.workspace,
                    "memberId": member_id,
                    "answers": { "VRQ-GOV-05": "yes" },
                })
            });
            let (status, resp) =
                call_method(&fx.app, method.clone(), &path, Some(&cookie), body).await;
            assert_eq!(status, expected, "{preset:?} {method}: {resp}");
            if expected == StatusCode::FORBIDDEN {
                assert_eq!(
                    resp["error"],
                    json!("role_not_allowed"),
                    "{preset:?} {method}"
                );
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_questionnaire_draft_isolates_members_in_same_workspace_and_survives_sign_out() {
    let fx = fixture(None).await;
    let vendor = fx
        .create("ledger-iso", "Payroll processing", "personal", "processor")
        .await;
    let vendor = fx.tier(&vendor, "no", "no").await;
    let path = draft_path(&vendor);

    // Two ComplianceManager operators in the same workspace.
    let priya_presets = [Preset::ComplianceManager];
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&fx.workspace)
    .bind("priya")
    .bind(priya_presets.as_slice())
    .execute(&fx.pool)
    .await
    .unwrap();

    let alex = sign_in(&fx.pool, &fx.app, &fx.workspace, "alex", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&fx.workspace)
    .bind("alex")
    .bind(priya_presets.as_slice())
    .execute(&fx.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id,member_id,display_name) VALUES ($1,'alex','Alex Chen')",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();

    let priya_doc = fx.document_version("Priya returned questionnaire").await;
    let alex_doc = fx.document_version("Alex returned questionnaire").await;
    let report_doc = fx.document_version("Shared SOC 2 report").await;

    // Priya saves a draft; Alex in the same workspace never reads it.
    let (status, priya_saved) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "answers": {
                "VRQ-GOV-01": "Priya security contact",
                "VRQ-GOV-05": "no",
            },
            "excludedRuleIds": ["VRQ-GOV-05"],
            "questionnaire": priya_doc,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{priya_saved}");

    let (status, alex_before) = call(&fx.app, &path, Some(&alex), None).await;
    assert_eq!(status, StatusCode::OK, "{alex_before}");
    assert_eq!(alex_before["draft"], Value::Null);

    // Alex saves their own draft; Priya's draft is never overwritten.
    let (status, alex_saved) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&alex),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "alex",
            "answers": {
                "VRQ-GOV-01": "Alex security contact",
                "VRQ-GOV-05": "yes",
            },
            "excludedRuleIds": ["VRQ-IAM-01"],
            "questionnaire": alex_doc,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{alex_saved}");
    assert_eq!(
        alex_saved["draft"]["updatedBy"]["displayName"],
        json!("Alex Chen")
    );

    let (status, priya_read) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{priya_read}");
    assert_eq!(
        priya_read["draft"]["answers"]["VRQ-GOV-01"],
        json!("Priya security contact")
    );
    assert_eq!(priya_read["draft"]["answers"]["VRQ-GOV-05"], json!("no"));
    assert_eq!(
        priya_read["draft"]["excludedRuleIds"],
        json!(["VRQ-GOV-05"])
    );
    assert_eq!(
        priya_read["draft"]["questionnaire"]["documentId"],
        priya_doc["documentId"]
    );

    // Alex clearing their own draft never deletes Priya's draft.
    let (status, alex_deleted) = call_method(
        &fx.app,
        axum::http::Method::DELETE,
        &path,
        Some(&alex),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{alex_deleted}");
    assert_eq!(alex_deleted["draft"], Value::Null);

    let (status, priya_after_alex_delete) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{priya_after_alex_delete}");
    assert_eq!(
        priya_after_alex_delete["draft"]["answers"]["VRQ-GOV-01"],
        json!("Priya security contact")
    );
    assert_eq!(
        priya_after_alex_delete["draft"]["questionnaire"]["documentId"],
        priya_doc["documentId"]
    );

    // Alex saves a fresh draft, then Priya records a review: Priya's own draft clears atomically
    // while Alex's independent draft remains intact.
    let (status, _) = call_method(
        &fx.app,
        axum::http::Method::PUT,
        &path,
        Some(&alex),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "alex",
            "answers": {
                "VRQ-GOV-01": "Alex kept across review",
                "VRQ-GOV-05": "no",
            },
            "questionnaire": alex_doc,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, review_resp) = fx
        .review(
            &vendor,
            "priya-review-clears-only-priya-draft",
            json!({
                "report": report_doc,
                "questionnaire": priya_doc,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{review_resp}");

    let (status, priya_after_review) = call(&fx.app, &path, Some(&fx.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{priya_after_review}");
    assert_eq!(priya_after_review["draft"], Value::Null);

    let (status, alex_after_priya_review) = call(&fx.app, &path, Some(&alex), None).await;
    assert_eq!(status, StatusCode::OK, "{alex_after_priya_review}");
    assert_eq!(
        alex_after_priya_review["draft"]["answers"]["VRQ-GOV-01"],
        json!("Alex kept across review")
    );
    assert_eq!(
        alex_after_priya_review["draft"]["questionnaire"]["documentId"],
        alex_doc["documentId"]
    );

    // Alex's draft survives sign-out and a fresh sign-in.
    let sign_out_response = fx
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(axum::http::Method::DELETE)
                .uri("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &alex)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sign_out_response.status(), StatusCode::NO_CONTENT);

    let (status, _) = call(&fx.app, &path, Some(&alex), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let alex_reauthenticated =
        sign_in(&fx.pool, &fx.app, &fx.workspace, "alex", Role::Operator).await;
    let (status, alex_after_sign_in) =
        call(&fx.app, &path, Some(&alex_reauthenticated), None).await;
    assert_eq!(status, StatusCode::OK, "{alex_after_sign_in}");
    assert_eq!(
        alex_after_sign_in["draft"]["answers"]["VRQ-GOV-01"],
        json!("Alex kept across review")
    );
    assert_eq!(
        alex_after_sign_in["draft"]["answers"]["VRQ-GOV-05"],
        json!("no")
    );
    assert_eq!(
        alex_after_sign_in["draft"]["questionnaire"]["documentId"],
        alex_doc["documentId"]
    );
}
