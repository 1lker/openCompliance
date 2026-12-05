use super::*;

const RISKS: &str = "/api/program/risks";
const SCOPE: &str = "/api/program/scope";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn program_risks_retain_owner_scope_and_normalized_requests() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&pool, &app, &workspace, "recorder", Role::Operator).await;
    let owner = sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "recorder", Role::Operator).await;
    sign_in(
        &pool,
        &app,
        &foreign_workspace,
        "foreign-owner",
        Role::Operator,
    )
    .await;

    let mut scope = json!({
        "workspaceId":workspace,"memberId":"recorder","requestId":"named-scope",
        "kind":"system","name":"Checkout","description":"Synthetic payment system"
    });
    let (status, local_scope) = call(&app, SCOPE, Some(&operator), Some(scope.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{local_scope}");
    scope["requestId"] = json!("production");
    scope["kind"] = json!("environment");
    scope["name"] = json!("Production");
    let (status, production) = call(&app, SCOPE, Some(&operator), Some(scope.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{production}");
    scope["workspaceId"] = json!(foreign_workspace);
    let (status, foreign_scope) = call(&app, SCOPE, Some(&foreign), Some(scope)).await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_scope}");
    let system_id = &local_scope["entry"]["id"];
    let production_id = &production["entry"]["id"];

    let body = json!({
        "workspaceId":workspace,"memberId":"recorder","requestId":"named-risk",
        "title":"  Delayed settlement ","riskStatement":"  A provider outage could delay payouts.\n",
        "ownerMemberId":"owner","scopeEntryIds":[production_id,system_id,production_id],
        "likelihood":"medium","impact":"high",
        "treatment":{"strategy":"accept","rationale":" Review the retained exposure monthly. "}
    });
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let invalid = (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}));
    assert_eq!(
        call(&app, RISKS, None, None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for cookie in [&reviewer, &tester] {
        assert_eq!(call(&app, RISKS, Some(cookie), None).await, wrong_role);
        assert_eq!(
            call(&app, RISKS, Some(cookie), Some(body.clone())).await,
            wrong_role
        );
    }
    assert_eq!(
        call(&app, RISKS, Some(&foreign), Some(body.clone())).await,
        hidden
    );
    assert_eq!(
        call(&app, RISKS, Some(&owner), Some(body.clone())).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    for wrong_owner in ["reviewer", "foreign-owner", "missing-owner"] {
        let mut denied = body.clone();
        denied["ownerMemberId"] = json!(wrong_owner);
        assert_eq!(
            call(&app, RISKS, Some(&operator), Some(denied)).await,
            hidden
        );
    }
    let mut wrong_scope = body.clone();
    wrong_scope["scopeEntryIds"] = json!([system_id, foreign_scope["entry"]["id"]]);
    assert_eq!(
        call(&app, RISKS, Some(&operator), Some(wrong_scope)).await,
        hidden
    );
    for (field, value) in [
        ("title", json!("  ")),
        ("scopeEntryIds", json!(vec!["1"; 31])),
        ("likelihood", json!("very_high")),
        ("treatment", json!({"strategy":"accept","rationale":" "})),
    ] {
        let mut malformed = body.clone();
        malformed[field] = value;
        assert_eq!(
            call(&app, RISKS, Some(&operator), Some(malformed)).await,
            invalid
        );
    }

    let mut normalized = body.clone();
    normalized["scopeEntryIds"] = json!([system_id, production_id]);
    normalized["title"] = json!("Delayed settlement");
    normalized["riskStatement"] = json!("A provider outage could delay payouts.");
    normalized["treatment"]["rationale"] = json!("Review the retained exposure monthly.");
    let (left, right) = tokio::join!(
        call(&app, RISKS, Some(&operator), Some(body.clone())),
        call(&app, RISKS, Some(&operator), Some(normalized.clone())),
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let original = &left.1["risk"];
    assert_eq!(original["ownerMemberId"], "owner");
    assert_eq!(original["ownerActive"], true);
    assert_eq!(original["createdByMemberId"], "recorder");
    assert_eq!(original["title"], normalized["title"]);
    assert_eq!(original["riskStatement"], normalized["riskStatement"]);
    assert_eq!(original["likelihood"], "medium");
    assert_eq!(original["impact"], "high");
    assert_eq!(original["treatment"], normalized["treatment"]);
    assert_eq!(
        original["scopeEntries"],
        json!([
            {"id":system_id,"kind":"system","name":"Checkout"},
            {"id":production_id,"kind":"environment","name":"Production"}
        ])
    );
    assert!(original.get("status").is_none() && original.get("score").is_none());
    assert!(DateTime::parse_from_rfc3339(original["createdAt"].as_str().unwrap()).is_ok());
    normalized["scopeEntryIds"] = json!([system_id]);
    assert_eq!(
        call(&app, RISKS, Some(&operator), Some(normalized)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );

    let bare = json!({
        "workspaceId":workspace,"memberId":"owner","requestId":"named-risk",
        "title":"Unassessed concern","riskStatement":"A potential disruption is under review.","ownerMemberId":"recorder"
    });
    let (status, unassessed) = call(&app, RISKS, Some(&owner), Some(bare.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{unassessed}");
    for field in ["likelihood", "impact", "treatment"] {
        assert!(unassessed["risk"][field].is_null());
    }
    assert_eq!(unassessed["risk"]["scopeEntries"], json!([]));
    assert_ne!(unassessed["risk"]["id"], original["id"]);
    let mut foreign_risk = bare;
    foreign_risk["workspaceId"] = json!(foreign_workspace);
    foreign_risk["memberId"] = json!("recorder");
    foreign_risk["ownerMemberId"] = json!("foreign-owner");
    let (status, isolated) = call(&app, RISKS, Some(&foreign), Some(foreign_risk)).await;
    assert_eq!(status, StatusCode::CREATED, "{isolated}");
    let (_, foreign_page) = call(&app, RISKS, Some(&foreign), None).await;
    assert_eq!(foreign_page["risks"], json!([isolated["risk"]]));

    sqlx::query(
        "INSERT INTO program_risks (workspace_id,title,risk_statement,owner_member_id,active_owner_member_id,created_by_member_id,request_id)
         SELECT $1,'Risk fixture ' || n,'Synthetic risk statement','recorder','recorder','recorder','seed-' || n
         FROM generate_series(1,29) n",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, page) = call(&app, RISKS, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let risks = page["risks"].as_array().unwrap();
    let before = page["nextBefore"].as_str().unwrap();
    assert_eq!(risks.len(), 30);
    assert_eq!(risks.last().unwrap()["id"], before);
    let path = format!("{RISKS}?before={before}");
    let (_, older) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(older["risks"], json!([original]));
    assert!(older["nextBefore"].is_null());
    let (_, scoped_page) = call(&app, &path, Some(&foreign), None).await;
    assert_eq!(scoped_page["risks"], json!([]));

    crate::members::codes::revoke(&pool, &workspace, "owner")
        .await
        .unwrap();
    let (_, retained) = call(&app, &path, Some(&operator), None).await;
    let mut inactive = original.clone();
    inactive["ownerActive"] = json!(false);
    crate::people::mark_left(&mut inactive, "owner");
    assert_eq!(retained["risks"], json!([inactive]));
    assert_eq!(
        call(&app, RISKS, Some(&operator), Some(body.clone())).await,
        (
            StatusCode::OK,
            json!({"access":left.1["access"],"risk":inactive})
        )
    );
    let mut new_risk = body.clone();
    new_risk["requestId"] = json!("new-inactive-owner");
    assert_eq!(
        call(&app, RISKS, Some(&operator), Some(new_risk)).await,
        hidden
    );

    let reissued_reviewer = sign_in(&pool, &app, &workspace, "owner", Role::Reviewer).await;
    assert_eq!(
        call(&app, RISKS, Some(&reissued_reviewer), None).await,
        wrong_role
    );
    let (_, reviewer_owner) = call(&app, &path, Some(&operator), None).await;
    let mut reviewer = original.clone();
    reviewer["ownerActive"] = json!(false);
    assert_eq!(reviewer_owner["risks"], json!([reviewer]));
    crate::members::codes::revoke(&pool, &workspace, "owner")
        .await
        .unwrap();
    sign_in(&pool, &app, &workspace, "owner", Role::Operator).await;
    let (_, reactivated) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(reactivated["risks"], json!([original]));
    assert_eq!(
        call(&app, RISKS, Some(&operator), Some(body)).await,
        (StatusCode::OK, left.1)
    );
    assert_eq!(
        call(&app, RISKS, Some(&owner), None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
}
