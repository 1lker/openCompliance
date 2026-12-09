use open_compliance_core::scratch_database::ScratchDatabase;

use super::*;

async fn run_records_only_first_committed_control_writes_in_workspace_activity(url: &str) {
    ScratchDatabase::run(url, "oc_ctrl_activity", |pool| async move {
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
        let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
        let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
        sqlx::query(
            "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
             VALUES ($1,'linkable','Private check title','Synthetic','fixture/evidence','2026-01-10','failed','Fixture'),
                    ($1,'rollback-check','Rollback fixture','Synthetic','fixture/evidence','2026-01-10','passed','Fixture')",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

        let definition = json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"control",
            "title":"Private control title","objective":"Review releases.",
            "scope":"Production","ownerMemberId":"accountable","applicability":"applicable","nextReviewOn":"2027-03-01"
        });
        let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
        assert_eq!(
            call(&app, CONTROLS, Some(&foreign), Some(definition.clone())).await,
            hidden
        );
        let (status, created) =
            call(&app, CONTROLS, Some(&operator), Some(definition.clone())).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert_eq!(
            call(&app, CONTROLS, Some(&operator), Some(definition.clone())).await,
            (StatusCode::OK, created.clone())
        );
        let mut changed_create = definition.clone();
        changed_create["title"] = json!("Changed retry");
        assert_eq!(
            call(&app, CONTROLS, Some(&operator), Some(changed_create)).await,
            (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
        );

        let id = created["control"]["id"].as_str().unwrap();
        let revision_path = format!("{CONTROLS}/{id}/revisions");
        let link_path = format!("{CONTROLS}/{id}/evidence-links");
        let manual_path = format!("{CONTROLS}/{id}/manual-evidence");
        let mut edit = definition;
        edit["requestId"] = json!("revision");
        edit["expectedRevision"] = json!(1);
        edit["scope"] = json!("Extended release scope");
        let (status, revised) =
            call(&app, &revision_path, Some(&operator), Some(edit.clone())).await;
        assert_eq!(status, StatusCode::CREATED, "{revised}");
        assert_eq!(revised["control"]["revision"], 2);
        assert_eq!(
            call(&app, &revision_path, Some(&operator), Some(edit.clone())).await,
            (StatusCode::OK, revised)
        );
        edit["requestId"] = json!("stale-revision");
        assert_eq!(
            call(&app, &revision_path, Some(&operator), Some(edit)).await,
            (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
        );

        let (status, check) =
            call(&app, "/api/checks/linkable/review", Some(&operator), None).await;
        assert_eq!(status, StatusCode::OK, "{check}");
        let link = json!({
            "workspaceId":workspace,"memberId":"operator","expectedRevision":2,
            "checkId":"linkable","evidenceRevisionDigest":check["evidenceRevisionDigest"]
        });
        let mut wrong_digest = link.clone();
        wrong_digest["evidenceRevisionDigest"] = json!(format!("sha256:{}", "a".repeat(64)));
        assert_eq!(
            call(&app, &link_path, Some(&operator), Some(wrong_digest)).await,
            (
                StatusCode::CONFLICT,
                json!({"error":"evidence_revision_changed"})
            )
        );
        let (status, linked) = call(&app, &link_path, Some(&operator), Some(link.clone())).await;
        assert_eq!(status, StatusCode::CREATED, "{linked}");
        assert_eq!(
            call(&app, &link_path, Some(&operator), Some(link.clone())).await,
            (StatusCode::OK, linked)
        );

        let manual = json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"manual-evidence","expectedRevision":2,
            "title":"Private submission title","documentReference":"private-custodian-reference",
            "documentDigest":format!("sha256:{}", "b".repeat(64)),"evidenceOn":"2026-01-10"
        });
        let (status, recorded) =
            call(&app, &manual_path, Some(&operator), Some(manual.clone())).await;
        assert_eq!(status, StatusCode::CREATED, "{recorded}");
        assert_eq!(
            call(&app, &manual_path, Some(&operator), Some(manual.clone())).await,
            (StatusCode::OK, recorded)
        );
        let mut stale_manual = manual.clone();
        stale_manual["requestId"] = json!("stale-manual");
        stale_manual["expectedRevision"] = json!(1);
        assert_eq!(
            call(&app, &manual_path, Some(&operator), Some(stale_manual)).await,
            (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
        );
        let mut reviewer_manual = manual;
        reviewer_manual["memberId"] = json!("reviewer");
        let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
        assert_eq!(
            call(&app, &manual_path, Some(&reviewer), Some(reviewer_manual)).await,
            wrong_role
        );
        let mut foreign_link = link.clone();
        foreign_link["workspaceId"] = json!(foreign_workspace);
        assert_eq!(
            call(&app, &link_path, Some(&foreign), Some(foreign_link)).await,
            hidden
        );

        let (status, rollback_source) = call(
            &app,
            "/api/checks/rollback-check/review",
            Some(&operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{rollback_source}");
        let mut rollback = link;
        rollback["checkId"] = json!("rollback-check");
        rollback["evidenceRevisionDigest"] = rollback_source["evidenceRevisionDigest"].clone();
        // Reject only this fixture's next attachment event, after the receipt and link inserts.
        sqlx::query(&format!(
            "ALTER TABLE access_events ADD CONSTRAINT fixture_reject_control_event
             CHECK (workspace_id <> '{workspace}' OR kind <> 'control_evidence_attached') NOT VALID"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let failure = call(&app, &link_path, Some(&operator), Some(rollback)).await;
        sqlx::query("ALTER TABLE access_events DROP CONSTRAINT fixture_reject_control_event")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            failure,
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"error":"access_unavailable"})
            )
        );
        let (links, receipts): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM control_evidence_links WHERE workspace_id=$1 AND check_id='rollback-check'),
                    (SELECT count(*) FROM review_evidence_receipts WHERE workspace_id=$1 AND check_id='rollback-check')",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((links, receipts), (0, 0));

        let (status, activity) =
            call(&app, "/api/workspace/activity", Some(&operator), None).await;
        assert_eq!(status, StatusCode::OK, "{activity}");
        let events: Vec<_> = activity["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["controlId"] == id)
            .collect();
        let kinds: Vec<_> = events
            .iter()
            .map(|event| {
                (
                    event["kind"].as_str().unwrap(),
                    event["controlRevision"].as_i64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            [
                ("control_manual_evidence_recorded", 2),
                ("control_evidence_attached", 2),
                ("control_revised", 2),
                ("control_created", 1),
            ]
        );
        for event in events {
            assert_eq!(event["memberId"], "operator");
            for target in [
                "auditItemId",
                "checkId",
                "externalFindingId",
                "auditEngagementId",
            ] {
                assert!(event[target].is_null(), "{event}");
            }
        }
        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM access_events WHERE workspace_id IN ($1,$2) AND control_id IS NOT NULL",
        )
        .bind(&workspace)
        .bind(&foreign_workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audit_count, 4);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn records_only_first_committed_control_writes_in_workspace_activity() {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    run_records_only_first_committed_control_writes_in_workspace_activity(&url).await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ddl_isolation_control_activity_does_not_block_shared_main_readers() {
    crate::test_support::ddl_isolation_tests::assert_isolated_from_shared_table_reader(
        "access_events",
        |url| async move {
            run_records_only_first_committed_control_writes_in_workspace_activity(&url).await;
        },
        "SELECT count(*) FROM pg_constraint con
         JOIN pg_class c ON c.oid = con.conrelid
         WHERE c.relnamespace = 'public'::regnamespace
           AND c.relname = 'access_events'
           AND con.conname = 'fixture_reject_control_event'",
    )
    .await;
}
