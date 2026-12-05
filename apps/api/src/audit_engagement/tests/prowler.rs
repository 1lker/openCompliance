use super::*;

async fn retained(
    pool: &PgPool,
    workspace: &str,
    control: &str,
    observed: &str,
    count: i32,
) -> Vec<Value> {
    let ids:Vec<String> = sqlx::query_scalar("INSERT INTO control_prowler_evidence
        (workspace_id,control_id,control_revision,scanner_version,account_id,check_id,resource_id,
         observed_at,source_digest,reported_verdict,reported_coverage,submitted_by_member_id,request_id)
        SELECT $1,$2,1,'5.53.0','111122223333','s3_account_level_public_access_blocks',
            'arn:aws:s3:us-east-1:111122223333:account',$3::text::timestamptz,
            'sha256:' || md5($3 || n) || md5(n::text),'pass','partial','operator',$3 || n
        FROM generate_series(1,$4::int) n RETURNING id::text")
        .bind(workspace).bind(control.parse::<i64>().unwrap()).bind(observed).bind(count).fetch_all(pool).await.unwrap();
    ids.into_iter()
        .map(|id| json!({"controlId":control,"controlRevision":1,"prowlerEvidenceId":id}))
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn scoped_retained_prowler_selections_are_exact_bounded_and_durable() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let ws = access::random_token().unwrap();
    let foreign_ws = access::random_token().unwrap();
    let app = crate::handoff_package::signed_app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let op = sign_in(&app, &pool, &ws, "operator", Role::Operator, None).await;
    let rev = sign_in(&app, &pool, &ws, "reviewer", Role::Reviewer, None).await;
    let outsider = sign_in(&app, &pool, &ws, "outsider", Role::Reviewer, None).await;
    let foreign = sign_in(&app, &pool, &foreign_ws, "operator", Role::Operator, None).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'operator', 'Priya Shah')",
    )
    .bind(&ws)
    .execute(&pool)
    .await
    .unwrap();
    let definition = |ws: &str| {
        json!({"workspaceId":ws,"memberId":"operator","requestId":"control","title":"S3","objective":"Limit access",
        "scope":"AWS account","applicability":"applicable","ownerMemberId":"operator","nextReviewOn":"2027-04-01"})
    };
    let (status, c) = call(&app, "/api/controls", &op, Some(definition(&ws))).await;
    assert_eq!(status, StatusCode::CREATED, "{c}");
    let control = c["control"]["id"].as_str().unwrap();
    let (status, c) = call(
        &app,
        "/api/controls",
        &foreign,
        Some(definition(&foreign_ws)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{c}");
    let foreign_control = c["control"]["id"].as_str().unwrap();
    let candidates = retained(&pool, &ws, control, "2026-01-01T00:00:00Z", 50).await;
    let outside = retained(&pool, &ws, control, "2026-02-01T00:00:00Z", 1).await;
    let foreign_records = retained(
        &pool,
        &foreign_ws,
        foreign_control,
        "2026-01-09T00:00:00Z",
        1,
    )
    .await;
    let draft = |req: &str, selections: &[Value]| {
        json!({"workspaceId":ws,"memberId":"operator","requestId":req,
        "title":"Audit","reviewerMemberId":"reviewer","periodFrom":"2026-01-01","accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-02-01",
        "selections":[],"prowlerEvidenceSelections":selections})
    };
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let mut wrong_revision = candidates[0].clone();
    wrong_revision["controlRevision"] = json!(2);
    for selection in [&foreign_records[0], &wrong_revision] {
        assert_refused(
            call(
                &app,
                ENGAGEMENTS,
                &op,
                Some(draft("denied", std::slice::from_ref(selection))),
            )
            .await,
            &[named("prowler", selection)],
        );
    }
    assert_refused(
        call(&app, ENGAGEMENTS, &op, Some(draft("outside", &outside))).await,
        &[named("prowler", &outside[0])],
    );
    let duplicate = [candidates[0].clone(), candidates[0].clone()];
    assert_eq!(
        call(&app, ENGAGEMENTS, &op, Some(draft("duplicate", &duplicate)))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );

    let body = draft("two", &candidates[..2]);
    let (status, created) = call(&app, ENGAGEMENTS, &op, Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let mut retry = body;
    retry["prowlerEvidenceSelections"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_eq!(
        call(&app, ENGAGEMENTS, &op, Some(retry)).await,
        (StatusCode::OK, created.clone())
    );
    assert_eq!(
        call(
            &app,
            ENGAGEMENTS,
            &op,
            Some(draft("two", &candidates[1..3]))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    release(&app, &op, &created).await;
    let root = format!("{ENGAGEMENTS}/{}", created["id"].as_str().unwrap());
    let export = format!("{root}/export");
    let bind = |workspace: &str, member: &str| json!({"workspaceId":workspace,"memberId":member});
    for (cookie, w, m) in [
        (&outsider, &ws, "outsider"),
        (&foreign, &foreign_ws, "operator"),
    ] {
        assert_eq!(call(&app, &root, cookie, None).await, hidden);
        assert_eq!(call(&app, &export, cookie, Some(bind(w, m))).await, hidden);
    }
    let (status, detail) = call(&app, &root, &rev, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let selected = detail["prowlerEvidence"].as_array().unwrap();
    assert_eq!(selected.len(), 2);
    for (item, wanted) in selected.iter().zip(&candidates[..2]) {
        assert_eq!(item["controlId"], control);
        assert_eq!(item["evidence"]["id"], wanted["prowlerEvidenceId"]);
        assert_eq!(item["evidence"]["controlRevision"], 1);
        assert_eq!(item["evidence"]["reportedVerdict"], "pass");
        assert_eq!(item["evidence"]["reportedCoverage"], "partial");
        assert_eq!(
            item["evidence"]["submittedBy"],
            json!({"id":"operator","displayName":"Priya Shah"})
        );
        assert!(
            item["evidence"]["sourceDigest"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
        for field in [
            "report",
            "requestId",
            "ready",
            "readiness",
            "configuredAccountId",
        ] {
            assert!(item["evidence"].get(field).is_none());
        }
    }
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(
        call(
            &app,
            &format!("/api/controls/{control}/prowler-evidence"),
            &rev,
            None
        )
        .await,
        wrong_role
    );
    let get_bytes = async || {
        let response = send(&app, &export, Some(&rev), Some(bind(&ws, "reviewer"))).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
        crate::handoff_package::test_support::unpack(&bytes)
    };
    let before = get_bytes().await;
    let (_, operator_detail) = call(&app, &root, &op, None).await;
    for item in operator_detail["prowlerEvidence"].as_array().unwrap() {
        assert_eq!(
            item["evidence"]["submittedBy"],
            json!({"id":"operator","displayName":"Priya Shah","active":true})
        );
    }
    // The handoff export keeps its format: it carries no people by name.
    let mut as_exported = detail["prowlerEvidence"].clone();
    for item in as_exported.as_array_mut().unwrap() {
        item["evidence"]
            .as_object_mut()
            .unwrap()
            .remove("submittedBy");
    }
    assert_eq!(before["prowlerEvidence"], as_exported);

    // Later control revisions and even a repair of the source row cannot change the grant's retained projection.
    let mut edit = definition(&ws);
    edit["expectedRevision"] = json!(1);
    edit["requestId"] = json!("revise");
    edit["title"] = json!("Revised S3");
    assert_eq!(
        call(
            &app,
            &format!("/api/controls/{control}/revisions"),
            &op,
            Some(edit)
        )
        .await
        .0,
        StatusCode::CREATED
    );
    sqlx::query("UPDATE control_prowler_evidence SET reported_coverage='unknown' WHERE workspace_id=$1 AND control_id=$2")
        .bind(&ws).bind(control.parse::<i64>().unwrap()).execute(&pool).await.unwrap();
    assert_eq!(get_bytes().await, before);
    assert_eq!(
        call(&app, &root, &rev, None).await.1["prowlerEvidence"],
        detail["prowlerEvidence"]
    );

    let mut over = draft("too-many", &candidates);
    over["applicabilityStatementId"] = json!("1");
    assert_eq!(
        call(&app, ENGAGEMENTS, &op, Some(over)).await.0,
        StatusCode::BAD_REQUEST
    );
    let (status, full) = call(&app, ENGAGEMENTS, &op, Some(draft("max", &candidates))).await;
    assert_eq!(status, StatusCode::CREATED, "{full}");
    release(&app, &op, &full).await;
    let attach_window = format!(
        "{ENGAGEMENTS}/{}/github-window-sample",
        full["id"].as_str().unwrap()
    );
    assert_eq!(
        call(
            &app,
            &attach_window,
            &op,
            Some(
                json!({"workspaceId":ws,"memberId":"operator","collectionRunId":"1","samples":[]})
            )
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"audit_selection_limit"})
        )
    );

    assert_eq!(
        call(
            &app,
            &format!("{root}/revoke"),
            &op,
            Some(bind(&ws, "operator"))
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(call(&app, &root, &rev, None).await, hidden);
    assert_eq!(
        call(&app, &export, &rev, Some(bind(&ws, "reviewer"))).await,
        hidden
    );
}
