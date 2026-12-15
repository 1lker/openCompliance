use chrono::{DateTime, SecondsFormat};
use sqlx::types::Json as DbJson;

use super::*;
use crate::check_review_store;

const READINESS: &str = "/api/workspace/readiness/exceptions";

/// Seeds exceptions on connector checks whose evidence still has the revision they were proposed
/// on, so the ones nobody decided can still be decided. The receipts pin different evidence than
/// the checks now show.
async fn seed_queue(pool: &PgPool, workspace: &str, fixtures: &[(String, i64, i32, Option<&str>)]) {
    let check_ids: Vec<&String> = fixtures.iter().map(|(check_id, ..)| check_id).collect();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         SELECT $1,check_id,'Mutable check title','Synthetic fixture','fixture/approval',
                statement_timestamp(),'failed','Fixture'
         FROM unnest($2::text[]) AS records(check_id)",
    )
    .bind(workspace)
    .bind(&check_ids)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_check_records
            (workspace_id,check_id,provider,rule_id,rule_version,target_id,target_name,coverage,
             coverage_reasons,record)
         SELECT $1,check_id,'github','rule','1',check_id,check_id,'complete','{}','{}'
         FROM unnest($2::text[]) AS records(check_id)",
    )
    .bind(workspace)
    .bind(&check_ids)
    .execute(&mut *tx)
    .await
    .unwrap();
    let mut rows = Vec::new();
    for (check_id, id, hours, decision) in fixtures {
        let check = crate::checks::read_for_operators(&mut tx, workspace, check_id)
            .await
            .unwrap()
            .pop()
            .unwrap();
        let digest = check_review_store::revision_digest(
            workspace,
            &serde_json::to_value(check).unwrap(),
            None,
        )
        .unwrap();
        let evidence =
            json!({"id":check_id,"title":format!("Pinned {check_id}"),"status":"failed"});
        rows.push(
            json!({"check_id":check_id,"id":id,"hours":hours,"decision":decision,
                         "evidence":evidence,"digest":digest}),
        );
    }
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id,check_id,evidence_revision_digest,evidence)
         SELECT $1,check_id,digest,evidence
         FROM jsonb_to_recordset($2) AS records(check_id text,digest text,evidence jsonb)",
    )
    .bind(workspace)
    .bind(DbJson(&rows))
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_exception_proposals
            (workspace_id,check_id,id,evidence_revision_digest,owner_member_id,proposed_by_member_id,
             reason,proposed_at,expires_at,request_id)
         OVERRIDING SYSTEM VALUE
         SELECT $1,check_id,id,digest,'operator','operator','Private synthetic proposal',
                statement_timestamp()-interval '1 day',statement_timestamp()+make_interval(hours=>hours),'fixture'
         FROM jsonb_to_recordset($2) AS records(check_id text,id bigint,digest text,hours integer)",
    )
    .bind(workspace)
    .bind(DbJson(&rows))
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_exception_decisions
            (workspace_id,check_id,exception_id,decision,reason,request_id,decided_by_member_id)
         SELECT $1,check_id,id,decision::check_exception_decision,'Private synthetic decision','fixture','reviewer'
         FROM jsonb_to_recordset($2) AS records(check_id text,id bigint,decision text)
         WHERE decision IS NOT NULL",
    )
    .bind(workspace)
    .bind(DbJson(&rows))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn state_snapshot(pool: &PgPool, workspace: &str) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object(
             'proposals',(SELECT jsonb_agg(p ORDER BY p.id,p.check_id)
                          FROM check_exception_proposals p WHERE workspace_id=$1),
             'decisions',(SELECT jsonb_agg(d ORDER BY d.exception_id,d.check_id)
                          FROM check_exception_decisions d WHERE workspace_id=$1),
             'events',(SELECT count(*) FROM access_events WHERE workspace_id=$1)
         )",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn exception_readiness_shows_scoped_pinned_history_and_stable_pages() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let operator = login(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let _ = login(&app, &pool, &workspace, "owner", Role::Operator, None).await;
    let foreign = login(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let tester = login(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    let participant = login(&app, &pool, &workspace, "staff", Role::Participant, None).await;
    let check = failed_check(&pool, &workspace, 47, false).await;
    let reviewer = login(
        &app,
        &pool,
        &workspace,
        "reviewer",
        Role::Reviewer,
        Some(&check),
    )
    .await;
    let check_digest = digest(&app, &operator, &check).await;
    let route = format!("/api/checks/{check}/exceptions");
    let (status, proposal) = call(&app, &route, &operator, Some(json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"history","evidenceRevisionDigest":check_digest,
        "ownerMemberId":"owner","expiresAt":(Utc::now()+Duration::days(1)).to_rfc3339(),
        "reasonCode":"RESIDUAL_RISK_WITHIN_APPETITE",
        "reason":"Sensitive historic proposal"
    }))).await;
    assert_eq!(status, StatusCode::CREATED, "{proposal}");
    let id = proposal["exception"]["id"].as_str().unwrap();
    let approver = login(&app, &pool, &workspace, "approver", Role::Operator, None).await;
    let (status, approved) = call(&app, &format!("{route}/{id}/decision"), &approver, Some(json!({
        "workspaceId":workspace,"memberId":"approver","requestId":"history-decision","evidenceRevisionDigest":check_digest,
        "decision":"approved","reason":"Sensitive historic decision"
    }))).await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert_eq!(approved["exception"]["state"], "approved");
    sqlx::query(
        "UPDATE check_exception_proposals SET proposed_at=statement_timestamp()-interval '1 day',
                                              expires_at=statement_timestamp()
         WHERE workspace_id=$1 AND check_id=$2",
    )
    .bind(&workspace)
    .bind(&check)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE checks SET title='Current-only edited title' WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&workspace)
    .bind(&check)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id,member_id,display_name)
         VALUES ($1,'owner','Priya Shah'),($1,'tester','Daniel Moreau')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    crate::members::codes::revoke(&pool, &workspace, "owner")
        .await
        .unwrap();

    let mut fixtures: Vec<_> = (1..=31)
        .map(|n| (format!("fixture-{n:02}"), 90_000 + n.min(30), 2, None))
        .collect();
    fixtures.extend([
        ("active-approved".into(), 90_050, 4, Some("approved")),
        ("past-rejected".into(), 90_051, -2, Some("rejected")),
        ("past-no-decision".into(), 90_052, -1, None),
    ]);
    seed_queue(&pool, &workspace, &fixtures).await;
    seed_queue(
        &pool,
        &other_workspace,
        &[("fixture-30".into(), 90_030, 2, None)],
    )
    .await;

    // A member who stays on in another role still owns the exception, but can no longer act on it.
    sqlx::query(
        "UPDATE check_exception_proposals SET owner_member_id='tester'
         WHERE workspace_id=$1 AND check_id='past-rejected'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let state_expression = crate::check_review::exceptions::EXCEPTION_STATE;
    let at_boundary: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT ({state_expression})::text
         FROM (SELECT statement_timestamp() AS expires_at, NULL::timestamptz AS withdrawn_at) p,
              (SELECT 'approved'::check_exception_decision AS decision) d"
    )))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(at_boundary, "expired");
    let undecided_at_boundary: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT ({state_expression})::text
         FROM (SELECT statement_timestamp() AS expires_at, NULL::timestamptz AS withdrawn_at) p,
              (SELECT NULL::check_exception_decision AS decision) d"
    )))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(undecided_at_boundary, "lapsed");

    let baseline = state_snapshot(&pool, &workspace).await;
    let (status, first) = call(&app, READINESS, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let counts = json!({"pending":31,"approved":1,"rejected":1,"expired":1,"lapsed":1,"withdrawn":0,"undecidable":0});
    assert_eq!(first["counts"], counts);
    assert_eq!(first["scope"], "open");
    assert_eq!(
        first["access"],
        serde_json::to_value(crate::access::Member::new(
            &workspace,
            "operator",
            Role::Operator,
            &crate::capabilities::UNCHANGED_INTERNAL_MEMBER
        ))
        .unwrap()
    );
    let rows = first["exceptions"].as_array().unwrap();
    assert_eq!(rows.len(), 30);
    for (index, row) in rows.iter().enumerate() {
        assert_eq!(row["checkId"], format!("fixture-{:02}", index + 1));
        assert_eq!(row["state"], "pending");
        assert_eq!(row["recordedDecision"], Value::Null);
        assert_eq!(row["hasVerifiedRetest"], false);
        assert_eq!(row["owner"]["id"], "operator");
        assert_eq!(row["owner"]["active"], true);
        assert_eq!(row["ownerActive"], true);
    }
    let cursor = &first["nextAfter"];
    assert_eq!(cursor["exceptionId"], "90030");
    assert_eq!(cursor["checkId"], "fixture-30");
    let expiry = DateTime::parse_from_rfc3339(cursor["expiresAt"].as_str().unwrap())
        .unwrap()
        .to_rfc3339_opts(SecondsFormat::Micros, true);
    let after = format!(
        "{READINESS}?scope=open&afterExpiresAt={expiry}&afterExceptionId=90030&afterCheckId=fixture-30"
    );
    let (status, tail) = call(&app, &after, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{tail}");
    assert_eq!(tail["counts"], counts);
    assert_eq!(tail["nextAfter"], Value::Null);
    let tail_rows = tail["exceptions"].as_array().unwrap();
    assert_eq!(tail_rows.len(), 2);
    assert_eq!(tail_rows[0]["exceptionId"], "90030");
    assert_eq!(tail_rows[0]["checkId"], "fixture-31");
    assert_eq!(tail_rows[1]["state"], "approved");
    assert_eq!(tail_rows[1]["recordedDecision"], "approved");

    let (status, closed) = call(&app, &format!("{READINESS}?scope=closed"), &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["counts"], counts);
    let closed_rows = closed["exceptions"].as_array().unwrap();
    assert_eq!(closed_rows.len(), 3);
    assert_eq!(closed_rows[0]["checkId"], "past-rejected");
    assert_eq!(closed_rows[0]["state"], "rejected");
    assert_eq!(closed_rows[0]["recordedDecision"], "rejected");
    assert_eq!(
        closed_rows[0]["owner"],
        json!({"id":"tester","displayName":"Daniel Moreau","active":true})
    );
    assert_eq!(closed_rows[0]["ownerActive"], false);
    // Nobody decided it before its date, so it was never in force: it lapsed, it did not expire.
    assert_eq!(closed_rows[1]["state"], "lapsed");
    assert_eq!(closed_rows[1]["recordedDecision"], Value::Null);
    let archived = &closed_rows[2];
    assert_eq!(archived["checkId"], check);
    assert_eq!(archived["evidenceRevisionDigest"], check_digest);
    assert_eq!(archived["state"], "expired");
    assert_eq!(archived["recordedDecision"], "approved");
    assert_eq!(archived["pinnedCheckResult"], "failed");
    assert_eq!(archived["ownerMemberId"], "owner");
    assert_eq!(
        archived["owner"],
        json!({"id":"owner","displayName":"Priya Shah","active":false})
    );
    assert_eq!(archived["ownerActive"], false);
    // An internal approver decided it, with an independent approver.
    assert_eq!(archived["decidedAs"], "operator");
    assert_eq!(archived["singleOperator"], false);
    assert_eq!(archived.as_object().unwrap().len(), 14);
    assert!(
        DateTime::parse_from_rfc3339(archived["expiresAt"].as_str().unwrap()).unwrap()
            <= DateTime::parse_from_rfc3339(closed["asOf"].as_str().unwrap()).unwrap()
    );
    for private in [
        "Sensitive",
        "Private synthetic",
        "Current-only edited title",
        "reason",
    ] {
        assert!(!closed.to_string().contains(private));
    }

    let (_, other) = call(&app, READINESS, &foreign, None).await;
    assert_eq!(
        other["counts"],
        json!({"pending":1,"approved":0,"rejected":0,"expired":0,"lapsed":0,"withdrawn":0,"undecidable":0})
    );
    assert_eq!(other["exceptions"].as_array().unwrap().len(), 1);
    assert_eq!(other["access"]["workspaceId"], other_workspace);
    assert!(!other.to_string().contains(&check_digest));
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for unauthorized in [&reviewer, &tester, &participant] {
        assert_eq!(call(&app, READINESS, unauthorized, None).await, wrong_role);
    }
    assert_eq!(
        result(send(&app, READINESS, None, ORIGIN, None).await).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    for invalid in [
        format!("{READINESS}?scope=all"),
        format!("{READINESS}?afterExceptionId=90030"),
        format!(
            "{READINESS}?afterExpiresAt={expiry}&afterExceptionId=090030&afterCheckId=fixture-30"
        ),
    ] {
        assert_eq!(
            call(&app, &invalid, &operator, None).await,
            (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
        );
    }
    assert_eq!(state_snapshot(&pool, &workspace).await, baseline);

    let history_path = format!("/api/checks/{check}/review/revisions/{check_digest}");
    let (status, receipt) = call(&app, &history_path, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["evidence"]["title"], archived["checkTitle"]);
    assert_eq!(receipt["evidence"]["status"], archived["pinnedCheckResult"]);
    let (_, detail) = call(
        &app,
        &format!("{route}?evidenceRevisionDigest={check_digest}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(detail["exception"]["state"], archived["state"]);
    assert_eq!(detail["exception"]["expiresAt"], archived["expiresAt"]);
    assert_eq!(
        detail["exception"]["decision"]["decision"],
        archived["recordedDecision"]
    );
}
