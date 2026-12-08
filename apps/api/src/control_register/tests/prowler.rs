use axum::Extension;
use chrono::TimeDelta;
use sha2::{Digest, Sha256};

use super::*;
use crate::control_register::prowler::ImportScope;

const ACCOUNT: &str = "111122223333";
const CHECK: &str = "s3_account_level_public_access_blocks";

fn report_with_version(observed: DateTime<Utc>, result: &str, version: &str) -> Value {
    json!({
        "class_uid":2004,"status":"New","status_id":1,"status_code":result,
        "time":observed.timestamp(),
        "cloud":{"provider":"aws","account":{"uid":ACCOUNT}},
        "metadata":{"product":{"uid":"prowler","version":version},"event_code":CHECK},
        "resources":[{"uid":"arn:aws:s3:us-east-1:111122223333:account"}],
        "unmapped":{"password":"synthetic-secret-marker"},
        "message":"Synthetic discard marker."
    })
}

fn report(observed: DateTime<Utc>, result: &str) -> Value {
    report_with_version(observed, result, "5.53.0")
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn attaches_scoped_report_to_exact_control_revision_and_preserves_reported_history() {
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
    let other_workspace = access::random_token().unwrap();
    let unconfigured = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let app = unconfigured.clone().layer(Extension(ImportScope {
        workspace: workspace.clone(),
        account_id: ACCOUNT.into(),
    }));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &other_workspace, "operator", Role::Operator).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'operator', 'Priya Shah')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let mut control_input = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"control","title":"AWS S3 access",
        "objective":"Require restricted S3 access.","scope":"AWS account",
        "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2035-01-01"
    });
    let (status, control) =
        call(&app, CONTROLS, Some(&operator), Some(control_input.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_path = format!("{CONTROLS}/{}", control["control"]["id"].as_str().unwrap());
    let path = format!("{control_path}/prowler-evidence");
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let old = report(now - TimeDelta::days(2), "PASS");
    let mut original = json!([old]).to_string();
    original.push_str(&" ".repeat(256 * 1024 - original.len()));
    let input = json!({
        "workspaceId":workspace,"memberId":"operator","expectedRevision":1,"requestId":"upload",
        "collectionComplete":false,"report":original
    });

    let (status, empty) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{empty}");
    assert_eq!(empty["configuredAccountId"], ACCOUNT);
    assert_eq!(empty["evidence"], json!([]));
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(
        call(&unconfigured, &path, Some(&operator), Some(input.clone())).await,
        hidden
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(call(&app, &path, Some(&reviewer), None).await, wrong_role);
    assert_eq!(
        call(&app, &path, Some(&reviewer), Some(input.clone())).await,
        wrong_role
    );
    assert_eq!(call(&app, &path, Some(&foreign), None).await, hidden);
    assert_eq!(
        call(&app, &path, Some(&foreign), Some(input.clone())).await,
        hidden
    );
    let wrong_origin = Request::post(&path)
        .header(header::ORIGIN, "http://127.0.0.1:4010")
        .header(header::COOKIE, &operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(input.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(wrong_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    let (left, right) = tokio::join!(
        call(&app, &path, Some(&operator), Some(input.clone())),
        call(&app, &path, Some(&operator), Some(input.clone())),
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::OK, StatusCode::CREATED) | (StatusCode::CREATED, StatusCode::OK)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let escaped = input.to_string().replace(' ', r"\u0020");
    assert!(escaped.len() > 512 * 1024);
    let retry = Request::post(&path)
        .header(header::COOKIE, &operator)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(escaped))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(retry).await.unwrap().status(),
        StatusCode::OK
    );
    let saved = left.1["evidence"].clone();
    assert_eq!(saved["controlRevision"], 1);
    assert_eq!(saved["scannerVersion"], "5.53.0");
    assert_eq!(saved["accountId"], ACCOUNT);
    assert_eq!(saved["checkId"], CHECK);
    assert_eq!(
        saved["resourceId"],
        format!("arn:aws:s3:us-east-1:{ACCOUNT}:account")
    );
    assert_eq!(
        saved["sourceDigest"],
        format!("sha256:{:x}", Sha256::digest(original.as_bytes()))
    );
    assert_eq!(saved["submittedByMemberId"], "operator");
    assert_eq!(
        saved["submittedBy"],
        json!({"id":"operator","displayName":"Priya Shah","active":true})
    );
    let (_, listed) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(listed["evidence"][0]["submittedBy"], saved["submittedBy"]);
    assert_eq!(saved["reportedVerdict"], "pass");
    assert_eq!(saved["reportedCoverage"], "partial");
    assert_eq!(saved["freshnessAtImport"], "stale");
    assert!(!saved.to_string().contains("secret-marker"));

    let mut reused = input.clone();
    reused["collectionComplete"] = json!(true);
    assert_eq!(
        call(&app, &path, Some(&operator), Some(reused)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let mut repeated = input.clone();
    repeated["requestId"] = json!("other-upload");
    assert_eq!(
        call(&app, &path, Some(&operator), Some(repeated)).await,
        (
            StatusCode::CONFLICT,
            json!({"error":"prowler_report_already_attached"})
        )
    );

    control_input["requestId"] = json!("control-edit");
    control_input["title"] = json!("Current AWS control");
    control_input["expectedRevision"] = json!(1);
    let (status, revised) = call(
        &app,
        &format!("{control_path}/revisions"),
        Some(&operator),
        Some(control_input),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(revised["control"]["revision"], 2);
    assert_eq!(
        call(&unconfigured, &path, Some(&operator), Some(input.clone())).await,
        (StatusCode::OK, left.1)
    );
    let mut stale = input.clone();
    stale["requestId"] = json!("stale-revision");
    assert_eq!(
        call(&app, &path, Some(&operator), Some(stale)).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );

    let mut current = input.clone();
    current["expectedRevision"] = json!(2);
    current["requestId"] = json!("current-upload");
    current
        .as_object_mut()
        .unwrap()
        .remove("collectionComplete");
    let recent = report(now - TimeDelta::minutes(1), "FAIL");
    let mut wrong = recent.clone();
    wrong["cloud"]["account"]["uid"] = json!("000000000000");
    let mut suppressed = recent.clone();
    suppressed["status"] = json!("Suppressed");
    suppressed["status_id"] = json!(3);
    for (raw, error) in [
        ("[]".to_owned(), "prowler_finding_missing"),
        (
            json!([recent.clone(), recent.clone()]).to_string(),
            "prowler_report_ambiguous",
        ),
        (json!([wrong]).to_string(), "prowler_scope_mismatch"),
        (
            json!([suppressed]).to_string(),
            "prowler_finding_suppressed",
        ),
        (
            json!([report(now + TimeDelta::days(1), "PASS")]).to_string(),
            "prowler_observation_in_future",
        ),
    ] {
        current["report"] = json!(raw);
        assert_eq!(
            call(&app, &path, Some(&operator), Some(current.clone())).await,
            (StatusCode::BAD_REQUEST, json!({"error":error}))
        );
    }
    current["report"] = json!(json!([recent]).to_string());
    let (status, new) = call(&app, &path, Some(&operator), Some(current)).await;
    assert_eq!(status, StatusCode::CREATED, "{new}");
    let new_evidence = &new["evidence"];
    assert_eq!(new_evidence["controlRevision"], 2);
    assert_eq!(new_evidence["reportedVerdict"], "fail");
    assert_eq!(new_evidence["reportedCoverage"], "unknown");
    assert_eq!(new_evidence["freshnessAtImport"], "recent");
    let (status, history) = call(&unconfigured, &path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(history["configuredAccountId"], Value::Null);
    assert_eq!(history["evidence"], json!([new_evidence, saved]));

    let cursor = new_evidence["id"].as_str().unwrap();
    let (_, older) = call(
        &app,
        &format!("{path}?before={cursor}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(older["evidence"], json!([saved]));
    let stored: Value = sqlx::query_scalar(
        "SELECT jsonb_agg(to_jsonb(e)) FROM control_prowler_evidence e WHERE workspace_id=$1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let stored_text = stored.to_string();
    assert!(!stored_text.contains("secret-marker") && !stored_text.contains("discard marker"));
    assert_eq!(stored.as_array().unwrap().len(), 2);
    let check_count: i64 = sqlx::query_scalar("SELECT count(*) FROM checks WHERE workspace_id=$1")
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(check_count, 0);
    let revisions: Vec<i32> = sqlx::query_scalar(
        "SELECT control_revision FROM access_events
         WHERE workspace_id=$1 AND control_id=$2 AND member_id='operator'
         AND kind='control_evidence_attached' ORDER BY control_revision",
    )
    .bind(&workspace)
    .bind(
        control["control"]["id"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap(),
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(revisions, [1, 2]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn attaches_supported_prowler_versions_5_51_through_5_54_and_rejects_out_of_range() {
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
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
    .layer(Extension(ImportScope {
        workspace: workspace.clone(),
        account_id: ACCOUNT.into(),
    }));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;

    let control_input = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"control-versions",
        "title":"AWS S3 access versions","objective":"Verify supported Prowler versions.",
        "scope":"AWS account","ownerMemberId":"operator","applicability":"applicable",
        "nextReviewOn":"2035-01-01"
    });
    let (status, control) = call(&app, CONTROLS, Some(&operator), Some(control_input)).await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let path = format!(
        "{CONTROLS}/{}/prowler-evidence",
        control["control"]["id"].as_str().unwrap()
    );
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();

    for (idx, version) in ["5.51.0", "5.52.0", "5.53.0", "5.54.0"]
        .into_iter()
        .enumerate()
    {
        let raw = json!([report_with_version(
            now - TimeDelta::minutes(10 + idx as i64),
            "PASS",
            version
        )])
        .to_string();
        let body = json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "requestId": format!("ver-ok-{idx}"),
            "collectionComplete": true,
            "report": raw,
        });
        let (status, saved) = call(&app, &path, Some(&operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "version {version}: {saved}");
        assert_eq!(saved["evidence"]["scannerVersion"], version);
    }

    for (idx, unsupported) in ["5.50.0", "5.55.0"].into_iter().enumerate() {
        let raw = json!([report_with_version(
            now - TimeDelta::minutes(30 + idx as i64),
            "PASS",
            unsupported
        )])
        .to_string();
        let body = json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "requestId": format!("ver-bad-{idx}"),
            "collectionComplete": true,
            "report": raw,
        });
        let (status, rejected) = call(&app, &path, Some(&operator), Some(body)).await;
        assert_eq!(
            (status, rejected),
            (
                StatusCode::BAD_REQUEST,
                json!({"error": "unsupported_prowler_report"})
            ),
            "version {unsupported} must be rejected"
        );
    }
}
