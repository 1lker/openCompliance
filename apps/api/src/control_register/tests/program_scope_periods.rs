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

/// Records an entry in scope from `from`, and retires it on `retired_on` when one is given. Returns
/// the entry's id, the id of its latest period, and the entry as the register reads it.
async fn recorded(
    app: &Router,
    cookie: &str,
    workspace: &str,
    name: &str,
    from: chrono::NaiveDate,
    retired_on: Option<chrono::NaiveDate>,
) -> (String, String, Value) {
    let (status, created) = call(
        app,
        PROGRAM_SCOPE,
        Some(cookie),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":name,"kind":"system",
            "name":name,"description":"Fixture.","inScopeFrom":from
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["entry"]["id"].as_str().unwrap().to_owned();
    let period = created["entry"]["latestPeriodId"]
        .as_str()
        .unwrap()
        .to_owned();
    let Some(retired_on) = retired_on else {
        return (id, period, created["entry"].clone());
    };
    let (status, retired) = call(
        app,
        &format!("{PROGRAM_SCOPE}/{id}/retirement"),
        Some(cookie),
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":format!("retire-{name}"),
            "periodId":period,"retiredOn":retired_on,"reason":"Fixture."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");
    (id, period, retired["entry"].clone())
}

/// The IDs the register lists for the days from `from` up to the day before `until`, in order.
async fn listed_in(
    app: &Router,
    cookie: &str,
    from: chrono::NaiveDate,
    until: chrono::NaiveDate,
) -> Vec<String> {
    let (status, page) = call(
        app,
        &format!("{PROGRAM_SCOPE}?periodFrom={from}&periodUntil={until}"),
        Some(cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let mut listed = ids(&page);
    listed.sort();
    listed
}

fn sorted(mut ids: Vec<&String>) -> Vec<String> {
    ids.sort();
    ids.into_iter().cloned().collect()
}

/// A period holds the days up to its retirement day, so one retired on the day it began holds none.
/// Every reader of scope says so for any window that encloses that day; a period one day longer is
/// still in scope that day. A same-day period that has not begun yet reads retired, not pending, and
/// the entry can be re-entered from its day.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_scope_entry_retired_on_its_first_day_is_in_scope_for_no_window() {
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
    );
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let today: chrono::NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let days = |offset: i64| {
        if offset < 0 {
            today - chrono::Days::new(offset.unsigned_abs())
        } else {
            today + chrono::Days::new(offset as u64)
        }
    };
    let (past, future) = (days(-60), days(60));
    let next = |day: chrono::NaiveDate| day + chrono::Days::new(1);
    let previous = |day: chrono::NaiveDate| day - chrono::Days::new(1);

    // One entry retired on its first day, one retired a day later, one with no end, and one whose
    // only period begins and ends on a day still to come.
    let (same_day, _, same_day_entry) =
        recorded(&app, &operator, &workspace, "same-day", past, Some(past)).await;
    let (one_day, _, _) = recorded(
        &app,
        &operator,
        &workspace,
        "one-day",
        past,
        Some(next(past)),
    )
    .await;
    let (open, _, _) = recorded(&app, &operator, &workspace, "open", days(-90), None).await;
    let (later, later_period, later_entry) = recorded(
        &app,
        &operator,
        &workspace,
        "same-day-later",
        future,
        Some(future),
    )
    .await;
    assert_eq!(same_day_entry["status"], "retired");
    assert_eq!(later_entry["status"], "retired");

    // The register lists an entry for a window only when one of its days is in scope.
    assert_eq!(
        listed_in(&app, &operator, days(-65), days(-55)).await,
        sorted(vec![&one_day, &open]),
        "a window that encloses the day"
    );
    assert_eq!(
        listed_in(&app, &operator, previous(past), next(past)).await,
        sorted(vec![&one_day, &open]),
        "a window that begins the day before and ends on the day"
    );
    assert_eq!(
        listed_in(&app, &operator, past, next(past)).await,
        sorted(vec![&one_day, &open]),
        "the day alone"
    );
    assert_eq!(
        listed_in(&app, &operator, next(past), days(-50)).await,
        vec![open.clone()],
        "the days after it"
    );

    // Coverage says the same, and a period one day longer is in scope on its day.
    for (from, until) in [
        (previous(past), past),
        (days(-65), days(-55)),
        (past, past),
        (past, next(past)),
    ] {
        assert!(
            !in_scope(
                &app,
                &operator,
                &same_day,
                &from.to_string(),
                &until.to_string()
            )
            .await,
            "{from} to {until}"
        );
    }
    assert!(
        in_scope(
            &app,
            &operator,
            &one_day,
            &previous(past).to_string(),
            &past.to_string()
        )
        .await
    );
    assert!(
        !in_scope(
            &app,
            &operator,
            &one_day,
            &next(past).to_string(),
            &days(-50).to_string()
        )
        .await
    );

    // A same-day period that begins on a later day is retired now, not pending: it is in none of the
    // lists of entries in scope today or later, and no window holds it.
    let (status, current) = call(&app, PROGRAM_SCOPE, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{current}");
    assert_eq!(ids(&current), vec![open.clone()]);
    let (status, retired) = call(
        &app,
        &format!("{PROGRAM_SCOPE}?status=retired"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retired}");
    assert_eq!(
        sorted(ids(&retired).iter().collect()),
        sorted(vec![&same_day, &one_day, &later])
    );
    assert!(
        !in_scope(
            &app,
            &operator,
            &later,
            &today.to_string(),
            &days(90).to_string()
        )
        .await
    );
    assert_eq!(
        listed_in(&app, &operator, today, days(90)).await,
        vec![open.clone()]
    );

    // Its day can still be entered: the entry is pending once a period that holds a day begins on it.
    let periods = format!("{PROGRAM_SCOPE}/{later}/periods");
    let reenter = |request: &str, from: chrono::NaiveDate| {
        json!({
            "workspaceId":workspace,"memberId":"operator","requestId":request,
            "expectedPeriodId":later_period,"inScopeFrom":from,"reason":"Added on purpose."
        })
    };
    assert_eq!(
        call(
            &app,
            &periods,
            Some(&operator),
            Some(reenter("too-early", previous(future)))
        )
        .await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error":"in_scope_from_before_retirement"})
        )
    );
    let (status, back) = call(
        &app,
        &periods,
        Some(&operator),
        Some(reenter("enter-later", future)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{back}");
    assert_eq!(back["entry"]["status"], "pending");
    assert!(
        in_scope(
            &app,
            &operator,
            &later,
            &future.to_string(),
            &days(90).to_string()
        )
        .await
    );
    assert!(
        !in_scope(
            &app,
            &operator,
            &later,
            &today.to_string(),
            &previous(future).to_string()
        )
        .await
    );
}

/// The migration replaces the function of migration 0056 on a database that already holds an entry
/// retired on its first day, and can be applied again.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_same_day_retirement_migration_fixes_a_stored_entry_and_runs_twice() {
    let base = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    let name: String = format!(
        "oc_scope_migration_{}",
        access::random_token().unwrap().to_lowercase()
    )
    .chars()
    .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
    .take(48)
    .collect();
    sqlx::query(&format!("CREATE DATABASE {name}"))
        .execute(&base)
        .await
        .unwrap();
    let pool = PgPool::connect_with(base.connect_options().as_ref().clone().database(&name))
        .await
        .unwrap();
    let full = &open_compliance_migrations::MIGRATOR;
    let migration_sql = include_str!("../../../migrations/0135_scope_same_day_retirement.sql");
    let mut earlier = sqlx::migrate::Migrator::DEFAULT;
    earlier.migrations = std::borrow::Cow::Owned(
        full.migrations
            .iter()
            .filter(|migration| migration.version < 135)
            .cloned()
            .collect(),
    );
    earlier.run(&pool).await.unwrap();
    // Three entries first in scope on 10 Feb 2026: retired that day, retired on the next, and not retired.
    sqlx::raw_sql(
        "INSERT INTO workspaces (id) VALUES ('legacy');
         INSERT INTO program_scope_entries (workspace_id, kind, name, description, created_by_member_id, request_id)
         VALUES ('legacy', 'system', 'Same-day sandbox', 'Added in error.', 'operator', 'same-day'),
                ('legacy', 'system', 'One-day trial', 'Retired the next day.', 'operator', 'one-day'),
                ('legacy', 'system', 'Payments API', 'In scope.', 'operator', 'open');
         UPDATE program_scope_periods SET in_scope_from = '2026-02-10' WHERE workspace_id = 'legacy';
         UPDATE program_scope_periods period
         SET retired_on = CASE entry.request_id WHEN 'same-day' THEN DATE '2026-02-10' ELSE DATE '2026-02-11' END,
             retired_at = statement_timestamp(), retired_by_member_id = 'operator',
             retirement_reason = 'Fixture.', retirement_request_id = 'retire-' || entry.request_id
         FROM program_scope_entries entry
         WHERE (entry.workspace_id, entry.id) = (period.workspace_id, period.scope_entry_id)
           AND entry.workspace_id = 'legacy' AND entry.request_id IN ('same-day', 'one-day');",
    )
    .execute(&pool)
    .await
    .unwrap();
    // Whether each entry is in scope for: all of 2026 up to June, the day before it began and the day,
    // the day alone, the day and the next, and the days after.
    let windows = |request: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Vec<bool>>(
                "SELECT array_agg(program_scope_entry_in_scope(entry.workspace_id, entry.id, span.first_day, span.last_day)
                                  ORDER BY span.n)
                 FROM program_scope_entries entry
                 CROSS JOIN (VALUES (1, DATE '2026-01-01', DATE '2026-06-30'),
                                    (2, DATE '2026-02-09', DATE '2026-02-10'),
                                    (3, DATE '2026-02-10', DATE '2026-02-10'),
                                    (4, DATE '2026-02-10', DATE '2026-02-11'),
                                    (5, DATE '2026-02-11', DATE '2026-06-30')) AS span(n, first_day, last_day)
                 WHERE entry.workspace_id = 'legacy' AND entry.request_id = $1",
            )
            .bind(request)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(
        windows("same-day").await,
        [true, true, false, false, false],
        "migration 0056 counts the day in scope for a window that encloses it"
    );

    full.run(&pool).await.unwrap();
    for applied in 0..3 {
        if applied > 0 {
            sqlx::raw_sql(migration_sql).execute(&pool).await.unwrap();
        }
        assert_eq!(
            windows("same-day").await,
            [false; 5],
            "after {applied} further runs"
        );
        assert_eq!(
            windows("one-day").await,
            [true, true, true, true, false],
            "after {applied} further runs"
        );
        assert_eq!(
            windows("open").await,
            [true; 5],
            "after {applied} further runs"
        );
    }
    pool.close().await;
    sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
        .execute(&base)
        .await
        .unwrap();
}
