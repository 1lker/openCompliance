use super::*;

const READINESS: &str = "/api/workspace/readiness/control-evidence";

async fn row_counts(pool: &PgPool, workspace: &str) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_array(
           (SELECT count(*) FROM access_events WHERE workspace_id=$1),
           (SELECT count(*) FROM control_manual_evidence WHERE workspace_id=$1),
           (SELECT count(*) FROM control_evidence_links WHERE workspace_id=$1),
           (SELECT count(*) FROM control_scope_links WHERE workspace_id=$1),
           (SELECT count(*) FROM checks WHERE workspace_id=$1)
         )",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn classifies_exact_scope_revisions_and_pages_without_disclosing_evidence() {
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
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let _ = sign_in(&pool, &app, &workspace, "accountable", Role::Operator).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;

    let mut scopes = Vec::new();
    for (tenant, cookie, request_id) in [
        (&workspace, &operator, "scope-a"),
        (&workspace, &operator, "scope-b"),
        (&foreign_workspace, &foreign, "scope-a"),
    ] {
        let (status, response) = call(
            &app,
            "/api/program/scope",
            Some(cookie),
            Some(json!({
                "workspaceId":tenant,"memberId":"operator","requestId":request_id,
                "kind":"system","name":"Checkout","description":"Synthetic readiness fixture"
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{response}");
        scopes.push(response["entry"]["id"].as_str().unwrap().to_owned());
    }
    let a = scopes[0].parse::<i64>().unwrap();
    let b = scopes[1].parse::<i64>().unwrap();
    let path = format!("{READINESS}?scopeEntryId={a}");
    let other = format!("{READINESS}?scopeEntryId={b}");

    sqlx::query(
        "INSERT INTO program_controls
            (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,
             created_at,created_by_member_id,request_id)
         SELECT $1,fixture,'Synthetic objective','Checkout','accountable','applicable',
                '2027-01-01','2026-01-01','operator',fixture
         FROM unnest(ARRAY['manual','failed','historic','wrong-history','scope-old','excluded','exception-only','unassigned']
               || ARRAY(SELECT 'page-' || n FROM generate_series(1,30) AS n)) fixture",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_control_revisions
            (workspace_id,control_id,revision,definition,revised_by_member_id,request_id)
         SELECT workspace_id,id,2,jsonb_build_object(
             'title',title || ' revision 2','objective',objective,'scope',scope,
             'ownerMemberId',CASE WHEN request_id='historic' THEN 'operator' ELSE owner_member_id END,
             'applicability',CASE WHEN request_id='excluded' THEN 'excluded' ELSE 'applicable' END,
             'applicabilityRationale',CASE WHEN request_id='excluded' THEN 'Excluded in current scope' END,
             'nextReviewOn',next_review_on
         ),'operator','revision-two'
         FROM program_controls WHERE workspace_id=$1 AND request_id IN ('historic','wrong-history','scope-old','excluded')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_scope_links
            (workspace_id,control_id,control_revision,scope_entry_id,linked_by_member_id)
         SELECT workspace_id,id,1,CASE WHEN request_id='wrong-history' THEN $3::bigint ELSE $2::bigint END,'operator'
         FROM program_controls WHERE workspace_id=$1 AND request_id <> 'unassigned'
         UNION ALL
         SELECT workspace_id,id,2,$2,'operator'
         FROM program_controls WHERE workspace_id=$1 AND request_id IN ('historic','wrong-history','excluded')",
    )
    .bind(&workspace)
    .bind(a)
    .bind(b)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_manual_evidence
            (workspace_id,control_id,control_revision,title,document_reference,document_digest,
             evidence_on,submitted_by_member_id,request_id)
         SELECT workspace_id,id,CASE WHEN request_id='scope-old' THEN 2 ELSE 1 END,
                'Private receipt title','private-custody-reference','sha256:' || repeat('a',64),
                '2026-01-01','operator','synthetic-custody'
         FROM program_controls WHERE workspace_id=$1
           AND request_id IN ('manual','historic','wrong-history','scope-old','excluded')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let check_id = format!("fixture-{}", "b".repeat(72));
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,'Private failed check','Synthetic','fixture/changes','2026-01-01','failed','Fixture')",
    )
    .bind(&workspace)
    .bind(&check_id)
    .execute(&pool)
    .await
    .unwrap();
    let (_, check_review) = call(
        &app,
        &format!("/api/checks/{check_id}/review"),
        Some(&operator),
        None,
    )
    .await;
    let digest = check_review["evidenceRevisionDigest"].as_str().unwrap();
    let failed_id: i64 = sqlx::query_scalar(
        "SELECT id FROM program_controls WHERE workspace_id=$1 AND request_id='failed'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (status, attached) = call(
        &app,
        &format!("{CONTROLS}/{failed_id}/evidence-links"),
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","expectedRevision":1,
            "checkId":check_id,"evidenceRevisionDigest":digest
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{attached}");
    assert_eq!(attached["link"]["result"], "failed");

    // Keep different saved outcomes for the same check on the exact current control revision.
    // The live check ends as passed, so reading its latest result cannot explain the pinned counts.
    for outcome in ["insufficient_evidence", "passed"] {
        sqlx::query("UPDATE checks SET status=$3::check_status WHERE workspace_id=$1 AND id=$2")
            .bind(&workspace)
            .bind(&check_id)
            .bind(outcome)
            .execute(&pool)
            .await
            .unwrap();
        let (status, check_review) = call(
            &app,
            &format!("/api/checks/{check_id}/review"),
            Some(&operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{check_review}");
        let (status, attached) = call(
            &app,
            &format!("{CONTROLS}/{failed_id}/evidence-links"),
            Some(&operator),
            Some(json!({
                "workspaceId":workspace,"memberId":"operator","expectedRevision":1,
                "checkId":check_id,"evidenceRevisionDigest":check_review["evidenceRevisionDigest"]
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{attached}");
        assert_eq!(attached["link"]["result"], outcome);
    }
    sqlx::query(
        "INSERT INTO control_evidence_links
            (workspace_id,control_id,control_revision,check_id,check_title,result,
             checked_at,evidence_revision_digest,linked_by_member_id)
         SELECT c.workspace_id,c.id,1,l.check_id,l.check_title,l.result,l.checked_at,
                l.evidence_revision_digest,l.linked_by_member_id
         FROM program_controls c JOIN control_evidence_links l ON l.workspace_id=c.workspace_id
         WHERE c.workspace_id=$1 AND c.request_id='historic' AND l.control_id=$2 AND l.evidence_revision_digest=$3",
    )
    .bind(&workspace)
    .bind(failed_id)
    .bind(digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO control_prowler_evidence
            (workspace_id,control_id,control_revision,scanner_version,account_id,check_id,
             resource_id,observed_at,source_digest,reported_verdict,reported_coverage,
             submitted_by_member_id,request_id)
         SELECT workspace_id,id,1,'5.53.0','111122223333','s3_account_level_public_access_blocks',
                'arn:aws:s3:us-east-1:111122223333:account','2026-01-01','sha256:' || repeat('c',64),
                'pass','complete','operator','synthetic-scanner-report'
         FROM program_controls WHERE workspace_id=$1 AND request_id='exception-only'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // An approved exception with this same failed receipt is not an evidence link.
    sqlx::query(
        "WITH proposal AS (
             INSERT INTO check_exception_proposals
                (workspace_id,check_id,evidence_revision_digest,owner_member_id,reason,expires_at,
                 proposed_by_member_id,request_id,compensating_control_id,compensating_control_revision)
             SELECT workspace_id,$2,$3,'accountable','Synthetic exception',statement_timestamp()+interval '2 days',
                    'operator','fixture-proposal',id,1
             FROM program_controls WHERE workspace_id=$1 AND request_id='exception-only'
             RETURNING workspace_id,check_id,id
         )
         INSERT INTO check_exception_decisions (workspace_id,check_id,exception_id,decision,reason,decided_by_member_id,request_id)
         SELECT workspace_id,check_id,id,'approved','Synthetic independent decision','reviewer','fixture-decision'
         FROM proposal",
    )
    .bind(&workspace)
    .bind(&check_id)
    .bind(digest)
    .execute(&pool)
    .await
    .unwrap();
    crate::members::codes::revoke(&pool, &workspace, "accountable")
        .await
        .unwrap();
    let baseline = row_counts(&pool, &workspace).await;

    let (status, page) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(
        page["access"],
        serde_json::to_value(crate::access::Member::new(
            &workspace,
            "operator",
            Role::Operator,
            &crate::capabilities::UNCHANGED_INTERNAL_MEMBER
        ))
        .unwrap()
    );
    assert_eq!(
        page["scopeEntry"],
        json!({"id":scopes[0],"kind":"system","name":"Checkout"})
    );
    assert!(DateTime::parse_from_rfc3339(page["asOf"].as_str().unwrap()).is_ok());
    assert_eq!(
        page["counts"],
        json!({
            "currentEvidence":2,"staleEvidence":0,"earlierEvidenceOnly":1,"noEvidence":32,"earlierScopeOnly":1,
            "currentCheckOutcomes":{"passed":1,"failed":1,"insufficientEvidence":1,"notApplicable":0,"notReported":0},
            "freshness":{"current":2,"dueSoon":0,"stale":0,"neverProvided":33,"evidenced":1,"checkNotPassing":1}
        })
    );
    let controls = page["controls"].as_array().unwrap();
    assert_eq!(controls.len(), 30);
    let first_ids: Vec<i64> = controls
        .iter()
        .map(|control| control["id"].as_str().unwrap().parse().unwrap())
        .collect();
    assert!(first_ids.windows(2).all(|pair| pair[0] > pair[1]));
    assert!(
        !first_ids.contains(&failed_id),
        "mixed outcomes are outside the first page"
    );
    let cursor = page["nextBefore"].as_str().unwrap();
    assert_eq!(cursor, first_ids.last().unwrap().to_string());
    let (_, tail) = call(
        &app,
        &format!("{path}&before={cursor}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(tail["counts"], page["counts"]);
    assert_eq!(tail["nextBefore"], Value::Null);
    let controls = tail["controls"].as_array().unwrap();
    assert_eq!(controls.len(), 5);
    for (title, class, revision, active, manual, check) in [
        ("manual", "current", 1, false, true, false),
        ("failed", "current", 1, false, false, true),
        ("historic revision 2", "earlier_only", 2, true, false, false),
        ("wrong-history revision 2", "none", 2, false, false, false),
        ("exception-only", "none", 1, false, false, false),
    ] {
        let row = controls.iter().find(|row| row["title"] == title).unwrap();
        assert_eq!(row.as_object().unwrap().len(), 12);
        let (freshness, evidenced) = match title {
            "manual" => ("current", true),
            "failed" => ("current", false),
            _ => ("never_provided", false),
        };
        assert_eq!(row["freshness"]["state"], freshness);
        assert_eq!(row["evidenced"], evidenced);
        assert_eq!(row["revision"], revision);
        assert_eq!(row["ownerActive"], active);
        assert_eq!(row["owner"]["active"], active);
        assert_eq!(
            row["ownerMemberId"],
            if active { "operator" } else { "accountable" }
        );
        assert_eq!(row["evidenceStatus"], class);
        assert_eq!(row["hasCurrentManualEvidence"], manual);
        assert_eq!(row["hasCurrentCheckEvidence"], check);
        let linked_outcomes = if check { 1 } else { 0 };
        assert_eq!(
            row["currentCheckOutcomes"],
            json!({"passed":linked_outcomes,"failed":linked_outcomes,"insufficientEvidence":linked_outcomes,"notApplicable":0,"notReported":0})
        );
        assert!(row["id"].as_str().unwrap().parse::<i64>().unwrap() < *first_ids.last().unwrap());
    }
    assert!(!tail.to_string().contains("Private"));
    assert!(!tail.to_string().contains("private-custody-reference"));
    assert!(!tail.to_string().contains(digest));
    assert!(!tail.to_string().contains(&check_id));

    let (_, empty_page) = call(&app, &format!("{path}&before=1"), Some(&operator), None).await;
    assert_eq!(empty_page["controls"], json!([]));
    assert_eq!(empty_page["counts"], page["counts"]);
    let (_, duplicate_name) = call(&app, &other, Some(&operator), None).await;
    assert_eq!(duplicate_name["scopeEntry"]["id"], scopes[1]);
    assert_eq!(duplicate_name["controls"], json!([]));
    assert_eq!(
        duplicate_name["counts"],
        json!({
            "currentEvidence":0,"staleEvidence":0,"earlierEvidenceOnly":0,"noEvidence":0,"earlierScopeOnly":1,
            "currentCheckOutcomes":{"passed":0,"failed":0,"insufficientEvidence":0,"notApplicable":0,"notReported":0},
            "freshness":{"current":0,"dueSoon":0,"stale":0,"neverProvided":0,"evidenced":0,"checkNotPassing":0}
        })
    );

    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(
        call(&app, &path, None, None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for (cookie, refused) in [
        (&foreign, &hidden),
        (&reviewer, &wrong_role),
        (&tester, &wrong_role),
        (&participant, &wrong_role),
    ] {
        assert_eq!(call(&app, &path, Some(cookie), None).await, *refused);
    }
    let other_tenant = format!("{READINESS}?scopeEntryId={}", scopes[2]);
    assert_eq!(
        call(&app, &other_tenant, Some(&operator), None).await,
        hidden
    );
    assert_eq!(
        call(
            &app,
            &format!("{READINESS}?scopeEntryId={}", i64::MAX),
            Some(&operator),
            None
        )
        .await,
        hidden
    );
    for invalid_path in [
        READINESS.to_owned(),
        format!("{READINESS}?scopeEntryId=0"),
        format!("{path}&before=01"),
    ] {
        assert_eq!(
            call(&app, &invalid_path, Some(&operator), None).await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
        );
    }
    assert_eq!(row_counts(&pool, &workspace).await, baseline);
}
