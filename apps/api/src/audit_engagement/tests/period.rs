use super::*;

const PREVIEW: &str = "/api/audit-engagements/period-preview";
const FROM: &str = "2026-01-10";
const UNTIL: &str = "2026-01-20";

async fn plain_check(pool: &PgPool, workspace: &str, id: &str, checked_at: &str) {
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, $2, 'Fixture', 'fixture/period', $3::text::timestamptz, 'passed', 'Fixture')",
    )
    .bind(workspace)
    .bind(id)
    .bind(checked_at)
    .execute(pool)
    .await
    .unwrap();
}

fn find<'a>(records: &'a Value, key: &str, id: &str) -> &'a Value {
    records
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["record"][key] == id)
        .unwrap()
}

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
        "periodFrom":FROM, "periodUntil":UNTIL, "reviewerMemberId":"auditor", "selections":check,
        "manualEvidenceSelections":manual, "prowlerEvidenceSelections":prowler
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn preview_and_creation_apply_one_period_rule_to_every_evidence_type() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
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
    let foreign = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;

    // Checks without a GitHub capture are judged by their observation date.
    for (id, at) in [
        ("check-start", "2026-01-10T00:00:00Z"),
        ("check-before", "2026-01-09T23:59:59Z"),
        ("check-last", "2026-01-19T23:59:59Z"),
        ("check-end", "2026-01-20T00:00:00Z"),
        ("check-withdrawn", "2026-01-12T00:00:00Z"),
    ] {
        plain_check(&pool, &workspace, id, at).await;
    }
    // A GitHub check observed inside the period whose pull request merged before it starts.
    let merged_before = capture(&pool, &workspace, 11, Some("2026-01-09T23:59:59Z")).await;
    let merged_inside = capture(&pool, &workspace, 12, Some("2026-01-10T00:00:00Z")).await;
    for id in [&merged_before, &merged_inside] {
        sqlx::query("UPDATE checks SET checked_at = '2026-01-15T12:00:00Z' WHERE workspace_id = $1 AND id = $2")
            .bind(&workspace)
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
    }
    let mut digests = std::collections::HashMap::new();
    for id in [
        "check-start",
        "check-before",
        "check-last",
        "check-end",
        "check-withdrawn",
        merged_before.as_str(),
        merged_inside.as_str(),
    ] {
        digests.insert(
            id.to_owned(),
            check_selection(&app, &operator, id).await["evidenceRevisionDigest"].clone(),
        );
    }
    let check =
        |id: &str| json!({"kind":"check","checkId":id,"evidenceRevisionDigest":digests[id]});
    sqlx::query("DELETE FROM checks WHERE workspace_id = $1 AND id = 'check-withdrawn'")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

    // External reports use their assessed date.
    let (_, finding) = call(&app, FINDINGS, &operator, Some(json!({
        "workspaceId":workspace, "memberId":"operator", "requestId":"finding", "title":"Assessment",
        "scope":"Fixture", "testerMemberId":"tester", "remediationOwnerMemberId":"operator"
    }))).await;
    let finding_id = finding["id"].as_str().unwrap().to_owned();
    let mut report_ids = Vec::new();
    for (index, date, outcome) in [
        (1, "2026-01-19", "finding_confirmed"),
        (2, "2026-01-20", "still_open"),
    ] {
        let (status, report) = call(
            &app,
            &format!("{FINDINGS}/{finding_id}/reports"),
            &tester,
            Some(json!({
                "workspaceId":workspace, "memberId":"tester", "requestId":format!("report-{index}"),
                "assessedOn":date, "outcome":outcome, "documentReference":"fixture.pdf",
                "documentDigest":format!("sha256:{}", "a".repeat(64)), "summary":"Synthetic report"
            })),
        )
        .await;
        assert!(
            status == StatusCode::CREATED || status == StatusCode::FORBIDDEN,
            "{report}"
        );
        report_ids.push(report["id"].as_str().unwrap().to_owned());
    }

    // Manual evidence uses its evidence date; Prowler results use their observation date.
    let (_, control) = call(&app, "/api/controls", &operator, Some(json!({
        "workspaceId":workspace, "memberId":"operator", "requestId":"control", "title":"Release review",
        "scope":"Production", "objective":"Record release reviews.", "ownerMemberId":"operator",
        "applicability":"applicable", "nextReviewOn":"2027-01-01"
    }))).await;
    let control_id = control["control"]["id"].as_str().unwrap().to_owned();
    let mut manual = Vec::new();
    for (request, day) in [("m-start", "2026-01-10"), ("m-end", "2026-01-20")] {
        let (status, record) = call(&app, &format!("/api/controls/{control_id}/manual-evidence"), &operator, Some(json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":request, "expectedRevision":1,
            "title":"Custodian report", "documentReference":format!("{request}.pdf"),
            "documentDigest":format!("sha256:{}", "a".repeat(64)), "evidenceOn":day
        }))).await;
        assert_eq!(status, StatusCode::CREATED, "{record}");
        manual.push(json!({"kind":"manual_evidence","controlId":control_id,"manualEvidenceId":record["evidence"]["id"]}));
    }
    let prowler_ids: Vec<String> = sqlx::query_scalar(
        "INSERT INTO control_prowler_evidence
            (workspace_id,control_id,control_revision,scanner_version,account_id,check_id,resource_id,
             observed_at,source_digest,reported_verdict,reported_coverage,submitted_by_member_id,request_id)
         SELECT $1,$2,1,'5.53.0','111122223333','s3_account_level_public_access_blocks',
             'arn:aws:s3:us-east-1:111122223333:account',t::timestamptz,
             'sha256:' || md5(t) || md5(t),'pass','partial','operator',t
         FROM unnest(ARRAY['2026-01-19T23:59:59Z','2026-01-20T00:00:00Z','2026-01-19T22:30:00-03:00']) AS t
         RETURNING id::text",
    )
    .bind(&workspace)
    .bind(control_id.parse::<i64>().unwrap())
    .fetch_all(&pool)
    .await
    .unwrap();
    let prowler = |id: &str| json!({"kind":"prowler","controlId":control_id,"controlRevision":1,"prowlerEvidenceId":id});

    let mut records = vec![
        check("check-start"),
        check("check-before"),
        check("check-last"),
        check("check-end"),
        check(&merged_before),
        check(&merged_inside),
        check("check-withdrawn"),
    ];
    records.extend(manual.clone());
    for id in &report_ids {
        records.push(json!({"kind":"report","findingId":finding_id,"reportId":id}));
    }
    for id in &prowler_ids {
        records.push(prowler(id));
    }
    let preview =
        |records: &[Value]| json!({"periodFrom":FROM,"periodUntil":UNTIL,"records":records});

    let (status, answer) = call(&app, PREVIEW, &operator, Some(preview(&records))).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let results = &answer["records"];
    let expect = |key: &str, id: &str, state: &str, date: Option<&str>, kind: Option<&str>| {
        let entry = find(results, key, id);
        assert_eq!(entry["status"], state, "{entry}");
        assert_eq!(
            entry["governingDate"],
            date.map_or(Value::Null, Value::from),
            "{entry}"
        );
        assert_eq!(
            entry["governingDateKind"],
            kind.map_or(Value::Null, Value::from),
            "{entry}"
        );
    };
    expect(
        "checkId",
        "check-start",
        "in_period",
        Some("2026-01-10"),
        Some("checked"),
    );
    expect(
        "checkId",
        "check-before",
        "outside_period",
        Some("2026-01-09"),
        Some("checked"),
    );
    expect(
        "checkId",
        "check-last",
        "in_period",
        Some("2026-01-19"),
        Some("checked"),
    );
    expect(
        "checkId",
        "check-end",
        "outside_period",
        Some("2026-01-20"),
        Some("checked"),
    );
    expect(
        "checkId",
        &merged_before,
        "outside_period",
        Some("2026-01-09"),
        Some("pull_request_merged"),
    );
    expect(
        "checkId",
        &merged_inside,
        "in_period",
        Some("2026-01-10"),
        Some("pull_request_merged"),
    );
    expect("checkId", "check-withdrawn", "unavailable", None, None);
    expect(
        "manualEvidenceId",
        manual[0]["manualEvidenceId"].as_str().unwrap(),
        "in_period",
        Some("2026-01-10"),
        Some("evidence_dated"),
    );
    expect(
        "manualEvidenceId",
        manual[1]["manualEvidenceId"].as_str().unwrap(),
        "outside_period",
        Some("2026-01-20"),
        Some("evidence_dated"),
    );
    expect(
        "prowlerEvidenceId",
        &prowler_ids[0],
        "in_period",
        Some("2026-01-19"),
        Some("observed"),
    );
    expect(
        "prowlerEvidenceId",
        &prowler_ids[1],
        "outside_period",
        Some("2026-01-20"),
        Some("observed"),
    );
    // The observation is on 2026-01-19 at its own offset but on 2026-01-20 in UTC.
    expect(
        "prowlerEvidenceId",
        &prowler_ids[2],
        "outside_period",
        Some("2026-01-20"),
        Some("observed"),
    );
    {
        let id = &report_ids[0];
        expect(
            "reportId",
            id,
            "in_period",
            Some("2026-01-19"),
            Some("assessed"),
        );
    }
    {
        let id = &report_ids[1];
        expect(
            "reportId",
            id,
            "outside_period",
            Some("2026-01-20"),
            Some("assessed"),
        );
    }

    // A check requested without a digest resolves to the current revision.
    let (_, current) = call(
        &app,
        PREVIEW,
        &operator,
        Some(preview(&[json!({"kind":"check","checkId":"check-start"})])),
    )
    .await;
    assert_eq!(
        current["records"][0]["record"]["evidenceRevisionDigest"],
        digests["check-start"]
    );

    // Creation applies the same rule and names exactly the refused records.
    let refused_input = input(
        &workspace,
        "refused",
        &[
            check("check-start"),
            check(&merged_before),
            check("check-withdrawn"),
            manual[1].clone(),
            prowler(&prowler_ids[1]),
        ],
    );
    let (status, body) = call(&app, ENGAGEMENTS, &operator, Some(refused_input)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "selection_unavailable");
    let refused = body["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 4, "{body}");
    assert!(
        refused
            .iter()
            .all(|entry| entry["record"]["checkId"] != "check-start")
    );
    let merged = find(&body["refused"], "checkId", &merged_before);
    assert_eq!(merged["status"], "outside_period");
    assert_eq!(merged["governingDate"], "2026-01-09");
    assert_eq!(merged["governingDateKind"], "pull_request_merged");
    let withdrawn = find(&body["refused"], "checkId", "check-withdrawn");
    assert_eq!(withdrawn["status"], "unavailable");
    assert!(withdrawn.get("governingDate").is_none());
    let (_, list) = call(&app, ENGAGEMENTS, &operator, None).await;
    assert_eq!(
        list["engagements"],
        json!([]),
        "a refused request creates nothing"
    );

    // Records of another workspace are unavailable and reveal nothing else.
    let (status, hidden) = call(
        &app,
        PREVIEW,
        &foreign,
        Some(preview(&[check("check-start"), manual[0].clone()])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hidden}");
    for entry in hidden["records"].as_array().unwrap() {
        assert_eq!(entry["status"], "unavailable");
        assert!(entry.get("governingDate").is_none() && entry.get("governingDateKind").is_none());
    }
    let (status, body) = call(
        &app,
        ENGAGEMENTS,
        &foreign,
        Some(input(
            &other_workspace,
            "foreign",
            &[check("check-start"), manual[0].clone()],
        )),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "reviewer must exist in the caller workspace: {body}"
    );

    // Every accepted record creates the engagement.
    let accepted = input(
        &workspace,
        "accepted",
        &[
            check("check-start"),
            check(&merged_inside),
            manual[0].clone(),
            prowler(&prowler_ids[0]),
        ],
    );
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(accepted)).await.0,
        StatusCode::CREATED
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn period_preview_is_operator_only_and_validates_input() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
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
    for (member, role) in [
        ("auditor", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let cookie = sign_in(&app, &pool, &workspace, member, role, None).await;
        assert_eq!(
            call(&app, PREVIEW, &cookie, Some(body.clone())).await,
            (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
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
