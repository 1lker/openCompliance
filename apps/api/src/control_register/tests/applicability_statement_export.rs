use super::*;

const STATEMENTS: &str = "/api/program/applicability-statements";
const ACTIVITY: &str = "/api/workspace/activity";

async fn download(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
    origin: &str,
    binding: &Value,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut request = Request::post(path)
        .header(header::ORIGIN, origin)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(binding.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    (status, headers, bytes.to_vec())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn statement_export_is_complete_byte_stable_private_and_audited() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let peer = sign_in(&pool, &app, &workspace, "peer", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let mut definition = json!({"workspaceId":workspace,"memberId":"operator","requestId":"control",
        "title":"Prior release review","objective":"Review releases before deployment.","scope":"Earlier release path",
        "ownerMemberId":"operator","applicability":"excluded","applicabilityRationale":"No production releases.",
        "nextReviewOn":"2027-03-01"});
    let (status, control) = call(&app, CONTROLS, Some(&operator), Some(definition.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let original_control = control["control"]["id"].as_str().unwrap();
    let mut fixture_ids = sqlx::query_scalar::<_,i64>(
        "INSERT INTO program_controls (workspace_id,title,objective,scope,owner_member_id,applicability,
             applicability_rationale,next_review_on,created_by_member_id,request_id)
         SELECT $1,'Fixture ' || n,'Check readiness',repeat($2,CASE WHEN n>92 THEN 2000 ELSE 1 END),
                'operator','excluded',repeat($2,CASE WHEN n>92 THEN 2000 ELSE 1 END),
                '2027-03-01','operator','export-fixture-' || n FROM generate_series(1,250) n RETURNING id",
    ).bind(&workspace).bind("\u{10437}").fetch_all(&pool).await.unwrap();
    fixture_ids.sort_unstable();
    let historical = json!({"controlId":original_control,"controlRevision":1,"rationale":"Reviewed prior applicability.",
        "implementationStatus":"in_progress"});
    let entries: Vec<_> = std::iter::once(historical.clone()).chain(fixture_ids.iter().take(92).map(|id| json!({
        "controlId":id.to_string(),"controlRevision":1,"implementationStatus":"not_implemented"
    }))).collect();
    let mut body = json!({"workspaceId":workspace,"memberId":"operator","requestId":"statement",
        "title":"Private annual statement","entries":entries});
    let (status, created) = call(&app, STATEMENTS, Some(&operator), Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let statement = &created["statement"];
    let id = statement["id"].as_str().unwrap();
    let detail = format!("{STATEMENTS}/{id}");
    let export = format!("{detail}/export");
    let binding = json!({"workspaceId":workspace,"memberId":"operator"});
    let mut wrong_actor = binding.clone();
    wrong_actor["memberId"] = json!("peer");
    let mut wrong_workspace = binding.clone();
    wrong_workspace["workspaceId"] = json!(foreign_workspace);
    let mut malformed = binding.clone();
    malformed["approval"] = json!("accepted");
    for (cookie, origin, input, expected, code) in [
        (
            None,
            ORIGIN,
            &binding,
            StatusCode::UNAUTHORIZED,
            "sign_in_required",
        ),
        (
            Some(reviewer.as_str()),
            ORIGIN,
            &binding,
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            Some(tester.as_str()),
            ORIGIN,
            &binding,
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            Some(foreign.as_str()),
            ORIGIN,
            &wrong_workspace,
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            Some(operator.as_str()),
            ORIGIN,
            &wrong_workspace,
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            Some(operator.as_str()),
            ORIGIN,
            &wrong_actor,
            StatusCode::FORBIDDEN,
            "session_binding_mismatch",
        ),
        (
            Some(operator.as_str()),
            "http://127.0.0.1:3111",
            &binding,
            StatusCode::FORBIDDEN,
            "origin_not_allowed",
        ),
        (
            Some(operator.as_str()),
            ORIGIN,
            &malformed,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
    ] {
        let (status, headers, bytes) = download(&app, &export, cookie, origin, input).await;
        assert_eq!(status, expected, "{}", String::from_utf8_lossy(&bytes));
        assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"error":code})
        );
    }
    let (_, activity_before) = call(&app, ACTIVITY, Some(&operator), None).await;
    assert!(
        activity_before["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|event| event.get("applicabilityStatementId").is_none())
    );
    let count: i64=sqlx::query_scalar("SELECT count(*) FROM access_events WHERE workspace_id=ANY($1) AND kind='applicability_statement_exported'")
        .bind([&workspace,&foreign_workspace].as_slice()).fetch_one(&pool).await.unwrap();
    assert_eq!(count, 0);

    let (status, headers, exported) =
        download(&app, &export, Some(&operator), ORIGIN, &binding).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&exported)
    );
    assert_eq!(headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(
        headers[header::CONTENT_DISPOSITION],
        format!("attachment; filename=applicability-statement-{id}.json")
    );
    let snapshot: Value = serde_json::from_slice(&exported).unwrap();
    let mut detail_url = detail;
    let mut listed = Vec::new();
    for _ in 0..4 {
        let (status, page) = call(&app, &detail_url, Some(&operator), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        listed.extend(page["entries"].as_array().unwrap().iter().cloned());
        if let Some(before) = page["nextBefore"].as_str() {
            detail_url = format!("{STATEMENTS}/{id}?before={before}");
        }
    }
    assert_eq!(listed.len(), 93);
    assert_eq!(
        snapshot,
        json!({"formatVersion":1,"statement":statement,"entries":listed})
    );
    assert_eq!(
        listed.last().unwrap()["controlTitle"],
        "Prior release review"
    );
    assert_eq!(
        listed.last().unwrap()["controlApplicabilityRationale"],
        "No production releases."
    );
    assert_eq!(
        listed.last().unwrap()["rationale"],
        "Reviewed prior applicability."
    );
    let (_, page) = call(&app, ACTIVITY, Some(&operator), None).await;
    let event = &page["events"][0];
    assert_eq!(event["kind"], "applicability_statement_exported");
    assert_eq!(event["memberId"], "operator");
    assert_eq!(event["applicabilityStatementId"], id);
    for key in [
        "checkId",
        "controlId",
        "controlRevision",
        "auditEngagementId",
        "auditItemId",
        "externalFindingId",
    ] {
        assert!(event[key].is_null(), "{event}");
    }
    assert!(
        event.get("title").is_none()
            && event.get("entries").is_none()
            && event.get("rationale").is_none()
    );
    assert_eq!(
        &page["events"].as_array().unwrap()[1..],
        activity_before["events"].as_array().unwrap()
    );

    definition["requestId"] = json!("control-edit");
    definition["expectedRevision"] = json!(1);
    definition["title"] = json!("Later release review");
    definition["scope"] = json!("Later scope");
    definition["applicability"] = json!("applicable");
    definition["applicabilityRationale"] = Value::Null;
    let (status, revised) = call(
        &app,
        &format!("{CONTROLS}/{original_control}/revisions"),
        Some(&operator),
        Some(definition),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    let app = crate::app(state, Path::new("unused"));
    let (status, _, same_bytes) = download(&app, &export, Some(&peer), ORIGIN, &wrong_actor).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(same_bytes, exported);
    let (_, after) = call(&app, ACTIVITY, Some(&operator), None).await;
    assert_eq!(after["events"][0]["applicabilityStatementId"], id);
    assert_eq!(after["events"][0]["memberId"], "peer");

    body["requestId"] = json!("maximum-statement");
    body["entries"] =
        json!(std::iter::once(historical).chain(fixture_ids.iter().take(249).map(|id| json!({
        "controlId":id.to_string(),"controlRevision":1,"rationale":"\u{10437}".repeat(1000)
    }))).collect::<Vec<_>>());
    let (status, maximum) = call(&app, STATEMENTS, Some(&operator), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{maximum}");
    let maximum_id = maximum["statement"]["id"].as_str().unwrap();
    let max_path = format!("{STATEMENTS}/{maximum_id}/export");
    let (status, _, bytes) = download(&app, &max_path, Some(&operator), ORIGIN, &binding).await;
    assert_eq!(status, StatusCode::OK);
    assert!(bytes.len() > 3 * 1024 * 1024);
    let maximum_export: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(maximum_export["entries"].as_array().unwrap().len(), 250);
    sqlx::query("INSERT INTO applicability_statement_entries (workspace_id,statement_id,control_id,control_revision) VALUES ($1,$2,$3,1)")
        .bind(&workspace).bind(maximum_id.parse::<i64>().unwrap()).bind(fixture_ids[249]).execute(&pool).await.unwrap();
    let (status, headers, error) =
        download(&app, &max_path, Some(&operator), ORIGIN, &binding).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
    assert_eq!(
        serde_json::from_slice::<Value>(&error).unwrap(),
        json!({"error":"applicability_statement_too_large"})
    );
    let empty_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_applicability_statements (workspace_id,title,created_by_member_id,request_id)
         VALUES ($1,'Synthetic empty header','operator','orphaned-statement') RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let empty_path = format!("{STATEMENTS}/{empty_id}/export");
    let (status, headers, error) =
        download(&app, &empty_path, Some(&operator), ORIGIN, &binding).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!headers.contains_key(header::CONTENT_DISPOSITION));
    assert_eq!(
        serde_json::from_slice::<Value>(&error).unwrap(),
        json!({"error":"applicability_statement_unavailable"})
    );
    let count: i64=sqlx::query_scalar("SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='applicability_statement_exported'")
        .bind(&workspace).fetch_one(&pool).await.unwrap();
    assert_eq!(count, 3);
}
