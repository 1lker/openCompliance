use super::*;

const PREVIEW: &str = "/api/audit-engagements/period-preview";
const FROM: &str = "2026-01-10";
const UNTIL: &str = "2026-01-20";

fn input(workspace: &str, request: &str, records: &[Value]) -> Value {
    let mut check = Vec::new();
    let mut report = Vec::new();
    let mut manual = Vec::new();
    let mut prowler = Vec::new();
    for record in records {
        let mut plain = record.clone();
        let kind = plain.as_object_mut().unwrap().remove("kind").unwrap();
        match kind.as_str().unwrap() {
            "check" => check.push(json!({"kind":"check","checkId":plain["checkId"],"evidenceRevisionDigest":plain["evidenceRevisionDigest"]})),
            "report" => report.push(json!({"kind":"report","findingId":plain["findingId"],"reportId":plain["reportId"]})),
            "manual_evidence" => manual.push(plain),
            _ => prowler.push(plain),
        }
    }
    check.extend(report);
    json!({
        "workspaceId":workspace, "memberId":"operator", "requestId":request, "title":"Period sample",
        "periodFrom":FROM, "accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":UNTIL, "reviewerMemberId":"auditor", "selections":check,
        "manualEvidenceSelections":manual, "prowlerEvidenceSelections":prowler
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unreadable_evidence_is_a_server_error_never_a_refusal() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    );
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let healthy = capture(&pool, &workspace, 31, Some("2026-01-12T00:00:00Z")).await;
    let unreadable = capture(&pool, &workspace, 32, Some("2026-01-12T00:00:00Z")).await;
    let healthy_record = check_selection(&app, &operator, &healthy).await;
    let unreadable_record = check_selection(&app, &operator, &unreadable).await;
    let preview =
        |records: &[Value]| json!({"periodFrom":FROM,"periodUntil":UNTIL,"records":records});
    let (status, answer) = call(
        &app,
        PREVIEW,
        &operator,
        Some(preview(std::slice::from_ref(&healthy_record))),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["records"][0]["status"], "in_period");

    // The stored capture of one check can no longer be read back for that check.
    sqlx::query(
        "UPDATE github_change_captures SET record = jsonb_set(record, '{repository}', '\"other/repository\"')
         WHERE workspace_id = $1 AND check_id = $2",
    )
    .bind(&workspace)
    .bind(&unreadable)
    .execute(&pool)
    .await
    .unwrap();

    let failure = (
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({"error":"evidence_unavailable"}),
    );
    let without_digest = json!({"kind":"check","checkId":unreadable});
    for records in [
        vec![unreadable_record.clone()],
        vec![without_digest],
        vec![healthy_record.clone(), unreadable_record.clone()],
    ] {
        assert_eq!(
            call(&app, PREVIEW, &operator, Some(preview(&records))).await,
            failure,
            "a read failure is not an answer about the record"
        );
    }
    assert_eq!(
        call(
            &app,
            ENGAGEMENTS,
            &operator,
            Some(input(
                &workspace,
                "unreadable",
                &[healthy_record.clone(), unreadable_record]
            ))
        )
        .await,
        failure,
        "creation must not tell the operator to drop a record that is only unreadable"
    );
    let (_, list) = call(&app, ENGAGEMENTS, &operator, None).await;
    assert_eq!(
        list["engagements"],
        json!([]),
        "a failed request creates nothing"
    );

    // The healthy record is still judged on its own.
    let (status, answer) = call(&app, PREVIEW, &operator, Some(preview(&[healthy_record]))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["records"][0]["status"], "in_period");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn period_preview_is_operator_only_and_validates_input() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    );
    let body =
        json!({"periodFrom":FROM,"periodUntil":UNTIL,"records":[{"kind":"check","checkId":"any"}]});
    assert_eq!(
        send(&app, PREVIEW, None, Some(body.clone())).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for (member, role) in [
        ("auditor", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let cookie = sign_in(&app, &pool, &workspace, member, role, None).await;
        assert_eq!(
            call(&app, PREVIEW, &cookie, Some(body.clone())).await,
            wrong_role
        );
    }
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    for bad in [
        json!({"periodFrom":UNTIL,"periodUntil":FROM,"records":[{"kind":"check","checkId":"any"}]}),
        json!({"periodFrom":FROM,"periodUntil":UNTIL,"records":[]}),
        json!({"periodFrom":FROM,"periodUntil":UNTIL,"records":[{"kind":"check","checkId":"any","evidenceRevisionDigest":"nope"}]}),
        json!({"periodFrom":FROM,"periodUntil":UNTIL,"records":vec![json!({"kind":"check","checkId":"any"}); 51]}),
    ] {
        assert_eq!(
            call(&app, PREVIEW, &operator, Some(bad)).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let (status, unknown) = call(&app, PREVIEW, &operator, Some(body)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(unknown["records"][0]["status"], "unavailable");
}
