use super::*;

const PROGRAM_SCOPE: &str = "/api/program/scope";

async fn in_scope(app: &Router, cookie: &str, entry: &str, from: &str, until: &str) -> bool {
    let (status, body) = call(
        app,
        &format!("{PROGRAM_SCOPE}/{entry}/coverage?from={from}&until={until}"),
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["inScope"].as_bool().unwrap()
}

/// Controls the needs-attention read model lists as linked to scope without evidence.
async fn scope_gaps(app: &Router, cookie: &str) -> Vec<String> {
    let (status, body) = call(
        app,
        "/api/workspace/readiness/needs-attention",
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["groups"]["scopeEvidenceGaps"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect()
}

fn ids(page: &Value) -> Vec<String> {
    page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn retired_scope_entries_keep_period_accurate_history() {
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
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let today: chrono::NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();

    // An entry recorded as in scope since 1 January 2026, assigned to a control with evidence.
    let (status, created) = call(
        &app,
        PROGRAM_SCOPE,
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"office",
            "kind":"entity","name":"Izmir office","description":"Regional office.","inScopeFrom":"2026-01-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let entry = created["entry"]["id"].as_str().unwrap().to_owned();
    let first_period = created["entry"]["latestPeriodId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(created["entry"]["status"], "active");
    assert_eq!(created["entry"]["inScopeFrom"], "2026-01-01");
    assert_eq!(created["entry"]["retiredOn"], Value::Null);
    let detail = format!("{PROGRAM_SCOPE}/{entry}");
    let retirement = format!("{detail}/retirement");
    let periods = format!("{detail}/periods");
    let revisions = format!("{detail}/revisions");

    let (status, control) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"office-control",
            "title":"Badge access review","objective":"Review office badge access.","scope":"Office",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control = control["control"]["id"].as_str().unwrap().to_owned();
    let links = format!("{CONTROLS}/{control}/scope-links");
    let link = json!({"workspaceId":workspace,"memberId":"operator","expectedRevision":1,"scopeEntryId":entry});
    assert_eq!(
        call(&app, &links, Some(&operator), Some(link.clone()))
            .await
            .0,
        StatusCode::CREATED
    );
    let manual = format!("{CONTROLS}/{control}/manual-evidence");
    let (status, evidence) = call(
        &app,
        &manual,
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"badge-report","expectedRevision":1,
            "title":"Badge report","documentReference":"badge-report-2026-03",
            "documentDigest":format!("sha256:{}", "b".repeat(64)),"evidenceOn":"2026-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{evidence}");
    let (status, request) = call(
        &app,
        &format!("{CONTROLS}/{control}/evidence-requests"),
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"badge-request","expectedRevision":1,
            "assigneeMemberId":"operator","prompt":"Send the next badge report.","dueOn":today
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{request}");
    let (status, gap_control) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"gap-control",
            "title":"Office camera review","objective":"Review office camera coverage.","scope":"Office",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{gap_control}");
    let gap_control = gap_control["control"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{gap_control}/scope-links"),
            Some(&operator),
            Some(link.clone())
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert!(scope_gaps(&app, &operator).await.contains(&gap_control));

    let retire = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"close-office",
        "periodId":first_period,"retiredOn":"2026-07-01","reason":"  Office closed.  "
    });

    // Only an operator of the workspace can read or change scope entries.
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for (cookie, refused) in [
        (&reviewer, &wrong_role),
        (&tester, &wrong_role),
        (&participant, &wrong_role),
        (&foreign, &hidden),
    ] {
        assert_eq!(call(&app, &detail, Some(cookie), None).await, *refused);
        assert_eq!(
            call(&app, &format!("{detail}/open-work"), Some(cookie), None).await,
            *refused
        );
        assert_eq!(
            call(
                &app,
                &format!("{detail}/coverage?from=2026-01-01&until=2026-01-01"),
                Some(cookie),
                None
            )
            .await,
            *refused
        );
        assert_eq!(call(&app, &revisions, Some(cookie), None).await, *refused);
    }
    for (cookie, member, ws, refused) in [
        (&reviewer, "reviewer", &workspace, &wrong_role),
        (&tester, "tester", &workspace, &wrong_role),
        (&participant, "participant", &workspace, &wrong_role),
        (&foreign, "operator", &foreign_workspace, &hidden),
    ] {
        let mut denied = retire.clone();
        denied["memberId"] = json!(member);
        denied["workspaceId"] = json!(ws);
        assert_eq!(
            call(&app, &retirement, Some(cookie), Some(denied)).await,
            *refused
        );
        let edit = json!({"workspaceId":ws,"memberId":member,"requestId":"edit","expectedRevision":1,
            "name":"Renamed","description":"Renamed."});
        assert_eq!(
            call(&app, &revisions, Some(cookie), Some(edit)).await,
            *refused
        );
        let reenter = json!({"workspaceId":ws,"memberId":member,"requestId":"reenter",
            "expectedPeriodId":first_period,"inScopeFrom":"2026-08-01","reason":"Reopened."});
        assert_eq!(
            call(&app, &periods, Some(cookie), Some(reenter)).await,
            *refused
        );
    }
    let mut foreign_target = retire.clone();
    foreign_target["workspaceId"] = json!(foreign_workspace);
    assert_eq!(
        call(&app, &retirement, Some(&operator), Some(foreign_target)).await,
        hidden
    );

    // The open evidence request on the assigned control is listed for the confirmation.
    let (status, open) = call(&app, &format!("{detail}/open-work"), Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{open}");
    assert_eq!(open["openEvidenceRequests"], 1);
    assert_eq!(open["evidenceRequests"][0]["controlId"], control.as_str());

    // A reason is required, and the day cannot precede the period.
    let mut blank = retire.clone();
    blank["reason"] = json!("   ");
    assert_eq!(
        call(&app, &retirement, Some(&operator), Some(blank)).await,
        (StatusCode::BAD_REQUEST, json!({"error":"reason_required"}))
    );
    let mut early = retire.clone();
    early["retiredOn"] = json!("2025-12-31");
    early["requestId"] = json!("too-early");
    assert_eq!(
        call(&app, &retirement, Some(&operator), Some(early)).await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error":"retirement_before_in_scope_from"})
        )
    );

    let (status, retired) = call(&app, &retirement, Some(&operator), Some(retire.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");
    assert_eq!(retired["entry"]["status"], "retired");
    assert_eq!(retired["entry"]["retiredOn"], "2026-07-01");
    let (status, replayed) = call(&app, &retirement, Some(&operator), Some(retire.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replayed, retired);
    let mut reused = retire.clone();
    reused["reason"] = json!("Different reason.");
    assert_eq!(
        call(&app, &retirement, Some(&operator), Some(reused)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let mut stale = retire.clone();
    stale["requestId"] = json!("second-retirement");
    assert_eq!(
        call(&app, &retirement, Some(&operator), Some(stale)).await,
        (StatusCode::CONFLICT, json!({"error":"period_changed"}))
    );

    // The one in-scope rule, including both boundary days.
    assert!(in_scope(&app, &operator, &entry, "2026-01-01", "2026-09-30").await);
    assert!(in_scope(&app, &operator, &entry, "2026-06-30", "2026-06-30").await);
    assert!(!in_scope(&app, &operator, &entry, "2026-07-01", "2026-07-01").await);
    assert!(!in_scope(&app, &operator, &entry, "2026-08-01", "2026-12-31").await);
    assert!(!in_scope(&app, &operator, &entry, "2025-01-01", "2025-12-31").await);
    assert_eq!(
        call(
            &app,
            &format!("{detail}/coverage?from=2026-02-01&until=2026-01-01"),
            Some(&operator),
            None
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );

    // Active-scope readers no longer see it; the retired filter and history still do.
    let (_, active) = call(&app, PROGRAM_SCOPE, Some(&operator), None).await;
    assert!(!ids(&active).contains(&entry));
    let (_, retired_page) = call(
        &app,
        &format!("{PROGRAM_SCOPE}?status=retired"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(ids(&retired_page), vec![entry.clone()]);
    assert_eq!(
        call(
            &app,
            &format!("{PROGRAM_SCOPE}?status=gone"),
            Some(&operator),
            None
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );
    assert_eq!(
        call(
            &app,
            &format!("/api/workspace/readiness/control-evidence?scopeEntryId={entry}"),
            Some(&operator),
            None
        )
        .await,
        hidden
    );
    assert!(!scope_gaps(&app, &operator).await.contains(&gap_control));
    let (status, control_two) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"second-control",
            "title":"Visitor log review","objective":"Review visitor logs.","scope":"Office",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control_two}");
    assert_eq!(
        call(
            &app,
            &format!(
                "{CONTROLS}/{}/scope-links",
                control_two["control"]["id"].as_str().unwrap()
            ),
            Some(&operator),
            Some(link.clone())
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"scope_entry_not_in_scope"})
        )
    );
    let (status, risk) = call(
        &app,
        "/api/program/risks",
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"office-risk","title":"Tailgating",
            "riskStatement":"Visitors follow staff in.","ownerMemberId":"operator","scopeEntryIds":[entry]
        })),
    )
    .await;
    assert_eq!((status, risk), hidden);

    // Evidence collected before retirement stays linked and readable.
    let (status, kept_links) = call(&app, &links, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{kept_links}");
    assert!(kept_links["links"][0]["id"].is_string());
    assert_eq!(kept_links["links"][0]["scopeEntry"]["id"], entry.as_str());
    let (status, kept_evidence) = call(&app, &manual, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{kept_evidence}");
    assert_eq!(kept_evidence["evidence"].as_array().map(Vec::len), Some(1));

    // Re-entering scope adds a second period and keeps the gap.
    let reenter = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"reopen-office",
        "expectedPeriodId":first_period,"inScopeFrom":"2026-06-01","reason":"Office reopened."
    });
    assert_eq!(
        call(&app, &periods, Some(&operator), Some(reenter.clone())).await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error":"in_scope_from_before_retirement"})
        )
    );
    let mut reopened = reenter.clone();
    reopened["inScopeFrom"] = json!("2026-10-01");
    let (status, back) = call(&app, &periods, Some(&operator), Some(reopened.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{back}");
    assert_eq!(back["entry"]["status"], "active");
    assert_eq!(back["entry"]["id"], entry.as_str());
    assert_eq!(
        call(&app, &periods, Some(&operator), Some(reopened.clone()))
            .await
            .0,
        StatusCode::OK
    );
    let mut again = reopened.clone();
    again["requestId"] = json!("reopen-again");
    assert_eq!(
        call(&app, &periods, Some(&operator), Some(again)).await,
        (StatusCode::CONFLICT, json!({"error":"period_changed"}))
    );
    let (status, history) = call(&app, &detail, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(history["periods"].as_array().unwrap().len(), 2);
    assert_eq!(history["periods"][0]["inScopeFrom"], "2026-10-01");
    assert_eq!(history["periods"][1]["retiredOn"], "2026-07-01");
    assert_eq!(history["periods"][1]["retirementReason"], "Office closed.");
    assert!(!in_scope(&app, &operator, &entry, "2026-07-01", "2026-09-30").await);
    assert!(in_scope(&app, &operator, &entry, "2026-09-30", "2026-10-01").await);
    let (_, active) = call(&app, PROGRAM_SCOPE, Some(&operator), None).await;
    assert!(ids(&active).contains(&entry));

    // A future retirement changes nothing until its day.
    let (status, future) = call(
        &app,
        &retirement,
        Some(&operator),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"close-later",
            "periodId":back["entry"]["latestPeriodId"],"retiredOn":today + chrono::Days::new(30),
            "reason":"Lease ends."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{future}");
    assert_eq!(future["entry"]["status"], "retiring");
    let (_, active) = call(&app, PROGRAM_SCOPE, Some(&operator), None).await;
    assert!(ids(&active).contains(&entry));
    assert_eq!(
        call(
            &app,
            &format!("/api/workspace/readiness/control-evidence?scopeEntryId={entry}"),
            Some(&operator),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(
        in_scope(
            &app,
            &operator,
            &entry,
            &today.to_string(),
            &today.to_string()
        )
        .await
    );

    // Name and description changes are revisions with a stale-write check.
    let edit = json!({"workspaceId":workspace,"memberId":"operator","requestId":"rename","expectedRevision":1,
        "name":" Izmir regional office ","description":"Regional office and warehouse."});
    let (status, renamed) = call(&app, &revisions, Some(&operator), Some(edit.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{renamed}");
    assert_eq!(renamed["entry"]["revision"], 2);
    assert_eq!(renamed["entry"]["name"], "Izmir regional office");
    assert_eq!(
        call(&app, &revisions, Some(&operator), Some(edit.clone()))
            .await
            .0,
        StatusCode::OK
    );
    let mut stale_edit = edit.clone();
    stale_edit["requestId"] = json!("rename-again");
    assert_eq!(
        call(&app, &revisions, Some(&operator), Some(stale_edit)).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    let (_, history) = call(&app, &revisions, Some(&operator), None).await;
    assert_eq!(history["revisions"][0]["revision"], 2);
    assert_eq!(history["revisions"][1]["name"], "Izmir office");
    let (_, kept_links) = call(&app, &links, Some(&operator), None).await;
    assert_eq!(
        kept_links["links"][0]["scopeEntry"]["name"],
        "Izmir regional office"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_scope_entry_has_an_in_scope_period() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let missing: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM program_scope_entries entry
         WHERE NOT EXISTS (
             SELECT 1 FROM program_scope_periods period
             WHERE (period.workspace_id, period.scope_entry_id) = (entry.workspace_id, entry.id)
         )",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(missing, 0);
}
