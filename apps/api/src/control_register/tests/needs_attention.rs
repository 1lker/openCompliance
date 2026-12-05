use chrono::Days;

use super::*;

const NEEDS_ATTENTION: &str = "/api/workspace/readiness/needs-attention";

fn ids(group: &Value) -> Vec<&str> {
    group["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn needs_attention_reports_time_based_gaps_across_every_scope() {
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
    let beta = access::random_token().unwrap();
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
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _retired = sign_in(&pool, &app, &workspace, "retired", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &beta, "operator", Role::Operator).await;
    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
    let later = today.checked_add_days(Days::new(30)).unwrap();

    let control = |fixture: &str, owner: &'static str, review: NaiveDate| {
        let pool = pool.clone();
        let fixture = fixture.to_owned();
        let workspace = workspace.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "INSERT INTO program_controls
                    (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,
                     created_by_member_id,request_id)
                 VALUES ($1,$2,'Synthetic objective','Synthetic scope',$3,'applicable',$4,'operator',$2)
                 RETURNING id",
            )
            .bind(&workspace)
            .bind(&fixture)
            .bind(owner)
            .bind(review)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let overdue = control("review-yesterday", "operator", yesterday).await;
    let due_today = control("review-today", "operator", today).await;
    let owned_a = control("retired-owner-a", "retired", later).await;
    let owned_b = control("retired-owner-b", "retired", later).await;
    let evidenced = control("scope-a-evidenced", "operator", later).await;
    let missing = control("scope-b-missing", "operator", later).await;
    for n in 0..31 {
        control(&format!("overdue-page-{n}"), "operator", yesterday).await;
    }
    sqlx::query(
        "INSERT INTO program_risks (workspace_id,title,risk_statement,owner_member_id,created_by_member_id,request_id)
         VALUES ($1,'Retired owner risk','Synthetic risk statement','retired','operator','risk')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let scopes: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO program_scope_entries (workspace_id,kind,name,description,created_by_member_id,request_id)
         SELECT $1,'system',name,'Synthetic scope',$2,name FROM unnest(ARRAY['First','Second']) name
         ORDER BY name RETURNING id",
    )
    .bind(&workspace)
    .bind("operator")
    .fetch_all(&pool)
    .await
    .unwrap();
    let (first_scope, second_scope) = (scopes[0].min(scopes[1]), scopes[0].max(scopes[1]));
    sqlx::query(
        "INSERT INTO control_scope_links (workspace_id,control_id,control_revision,scope_entry_id,linked_by_member_id)
         VALUES ($1,$2,1,$4,'operator'),($1,$3,1,$5,'operator')",
    )
    .bind(&workspace)
    .bind(evidenced)
    .bind(missing)
    .bind(first_scope)
    .bind(second_scope)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_manual_evidence
            (workspace_id,control_id,control_revision,title,document_reference,document_digest,evidence_on,
             submitted_by_member_id,request_id)
         VALUES ($1,$2,1,'Synthetic record','synthetic-record',$3,$4,'operator','evidence')",
    )
    .bind(&workspace)
    .bind(evidenced)
    .bind(format!("sha256:{}", "b".repeat(64)))
    .bind(today)
    .execute(&pool)
    .await
    .unwrap();

    let expired_digest = format!("sha256:{}", "c".repeat(64));
    let current_digest = format!("sha256:{}", "d".repeat(64));
    for (check_id, digest) in [
        ("expired-check", &expired_digest),
        ("current-check", &current_digest),
    ] {
        sqlx::query(
            "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
             VALUES ($1,$2,$2,'Synthetic check','example/repository','2026-01-01T00:00:00Z','failed','rule')",
        )
        .bind(&workspace)
        .bind(check_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO review_evidence_receipts (workspace_id,check_id,evidence_revision_digest,evidence)
             VALUES ($1,$2,$3,jsonb_build_object('title',$2::text,'status','failed'))",
        )
        .bind(&workspace)
        .bind(check_id)
        .bind(digest)
        .execute(&pool)
        .await
        .unwrap();
    }
    let exception_ids: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO check_exception_proposals
            (workspace_id,check_id,evidence_revision_digest,owner_member_id,reason,expires_at,proposed_at,
             proposed_by_member_id,request_id)
         VALUES
            ($1,'expired-check',$2,'operator','Synthetic reason',statement_timestamp()-interval '1 day',
             statement_timestamp()-interval '2 days','operator','expired'),
            ($1,'current-check',$3,'operator','Synthetic reason',statement_timestamp()+interval '1 day',
             statement_timestamp()-interval '2 days','operator','current')
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&expired_digest)
    .bind(&current_digest)
    .fetch_all(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_exception_decisions
            (workspace_id,check_id,exception_id,decision,reason,decided_by_member_id,request_id)
         SELECT $1,p.check_id,p.id,'approved','Synthetic approval','operator',p.request_id
         FROM check_exception_proposals p WHERE p.workspace_id=$1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    crate::members::codes::revoke(&pool, &workspace, "retired")
        .await
        .unwrap();

    let (status, body) = call(&app, NEEDS_ATTENTION, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let groups = &body["groups"];

    let reviews = &groups["overdueReviews"];
    assert_eq!(reviews["total"], 32);
    assert_eq!(reviews["partial"], true);
    assert_eq!(reviews["rows"].as_array().unwrap().len(), 30);
    assert!(ids(reviews).contains(&overdue.to_string().as_str()));
    assert!(!ids(reviews).contains(&due_today.to_string().as_str()));
    assert_eq!(reviews["rows"][0]["since"], json!(yesterday));

    let expired = &groups["expiredExceptions"];
    assert_eq!(expired["total"], 1);
    assert_eq!(expired["partial"], false);
    assert_eq!(ids(expired), [exception_ids[0].to_string().as_str()]);
    assert_eq!(expired["rows"][0]["checkId"], "expired-check");
    let status_after: String = sqlx::query_scalar(
        "SELECT status::text FROM checks WHERE workspace_id=$1 AND id='expired-check'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status_after, "failed");

    let owners = &groups["missingOwners"];
    assert_eq!(owners["total"], 3);
    let mut owner_rows: Vec<(String, String)> = owners["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            assert_eq!(row["ownerMemberId"], "retired");
            assert_eq!(row["ownerActive"], false);
            (
                row["recordKind"].as_str().unwrap().to_owned(),
                row["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    owner_rows.sort();
    assert_eq!(owner_rows[0], ("control".into(), owned_a.to_string()));
    assert_eq!(owner_rows[1], ("control".into(), owned_b.to_string()));
    assert_eq!(owner_rows[2].0, "risk");

    let gaps = &groups["scopeEvidenceGaps"];
    assert_eq!(gaps["total"], 1);
    assert_eq!(ids(gaps), [missing.to_string().as_str()]);
    assert_eq!(
        gaps["rows"][0]["scopeEntries"],
        json!([{"id":second_scope.to_string(),"name":"Second"}])
    );
    assert_eq!(groups["policyReviews"]["total"], 0);
    assert_eq!(groups["auditorFollowUps"]["total"], 0);

    let both = control("linked-to-both-scopes", "operator", later).await;
    sqlx::query(
        "INSERT INTO control_scope_links (workspace_id,control_id,control_revision,scope_entry_id,linked_by_member_id)
         VALUES ($1,$2,1,$3,'operator'),($1,$2,1,$4,'operator')",
    )
    .bind(&workspace)
    .bind(both)
    .bind(first_scope)
    .bind(second_scope)
    .execute(&pool)
    .await
    .unwrap();
    let (status, body) = call(&app, NEEDS_ATTENTION, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let gaps = &body["groups"]["scopeEvidenceGaps"];
    assert_eq!(gaps["total"], 2);
    assert_eq!(
        ids(gaps),
        [missing.to_string().as_str(), both.to_string().as_str()]
    );
    assert_eq!(
        gaps["rows"][1]["scopeEntries"],
        json!([
            {"id":first_scope.to_string(),"name":"First"},
            {"id":second_scope.to_string(),"name":"Second"}
        ])
    );

    let (status, other) = call(&app, NEEDS_ATTENTION, Some(&foreign), None).await;
    assert_eq!(status, StatusCode::OK, "{other}");
    for group in other["groups"].as_object().unwrap().values() {
        assert_eq!(group["total"], 0);
        assert_eq!(group["rows"], json!([]));
    }
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for cookie in [&reviewer, &tester, &participant] {
        assert_eq!(
            call(&app, NEEDS_ATTENTION, Some(cookie), None).await,
            wrong_role
        );
    }
    assert_eq!(
        call(&app, NEEDS_ATTENTION, None, None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
}
