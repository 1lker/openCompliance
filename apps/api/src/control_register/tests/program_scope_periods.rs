use open_compliance_core::scratch_database::ScratchDatabase;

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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(&url, "oc_scope_migration", |pool| async move {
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
    })
    .await;
}

/// Correcting a scope entry's first in-scope day keeps the previous day and written reason on the
/// entry and in Activity, enforces permissions/validation/idempotency/bounds, and updates every
/// reader (engagements, control assignments, scoped readiness, needs-attention, and coverage).
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn correcting_scope_entry_first_day_keeps_history_records_activity_and_updates_every_reader()
{
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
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
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    let today: chrono::NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let today_iso = today.to_string();

    // 1. Entry recorded today (default inScopeFrom = today) cannot be named on a 2025 SOC 2 Type II
    //    engagement until its first in-scope day is corrected.
    let create_payload = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "payments-api",
        "kind": "system",
        "name": "Payments API",
        "description": "Core payment service."
    });
    let (status, created) = call(
        &app,
        PROGRAM_SCOPE,
        Some(&operator),
        Some(create_payload.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let entry = created["entry"]["id"].as_str().unwrap().to_owned();
    let first_period_id = created["entry"]["latestPeriodId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(created["entry"]["inScopeFrom"], today_iso);
    let detail_path = format!("{PROGRAM_SCOPE}/{entry}");
    let first_day_path = format!("{detail_path}/first-day");

    // Seed one control + manual evidence in 2025-03-01 so an engagement has a valid selection.
    let (status, control) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-control",
            "title": "Change control",
            "objective": "Approve production changes.",
            "scope": "Payments API",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap().to_owned();
    let (status, evidence) = call(
        &app,
        &format!("{CONTROLS}/{control_id}/manual-evidence"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "fy25-manual",
            "expectedRevision": 1,
            "title": "FY25 change log",
            "documentReference": "fy25-changes.pdf",
            "documentDigest": format!("sha256:{}", "a".repeat(64)),
            "evidenceOn": "2025-03-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{evidence}");
    let evidence_id = evidence["evidence"]["id"].as_str().unwrap().to_owned();

    let engagement_body = |request_id: &str| {
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": request_id,
            "title": "FY25 SOC 2 Type II",
            "assuranceType": "soc2_type2",
            "periodFrom": "2025-01-01",
            "periodUntil": "2025-07-01",
            "accessStartsOn": "2025-01-01",
            "accessEndsOn": "2999-12-31",
            "reviewerMemberId": "reviewer",
            "selections": [],
            "manualEvidenceSelections": [{"controlId": control_id, "manualEvidenceId": evidence_id}],
            "scopeEntryIds": [entry]
        })
    };
    let (status, refused) = call(
        &app,
        "/api/audit-engagements",
        Some(&operator),
        Some(engagement_body("eng-before-correction")),
    )
    .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("scope_entry_not_in_scope")),
        "{refused}"
    );

    // 2. Permissions, cross-workspace isolation (byte-identical 404), and session binding.
    let base_correction = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "requestId": "fix-fy25",
        "periodId": first_period_id,
        "expectedInScopeFrom": today_iso,
        "inScopeFrom": "2025-01-01",
        "reason": "  System entered scope at FY25 start; recorded late.  "
    });
    for (cookie, member, ws, expected) in [
        (&reviewer, "reviewer", &workspace, &wrong_role),
        (&tester, "tester", &workspace, &wrong_role),
        (&participant, "participant", &workspace, &wrong_role),
        (&foreign, "operator", &foreign_workspace, &hidden),
    ] {
        let mut denied = base_correction.clone();
        denied["memberId"] = json!(member);
        denied["workspaceId"] = json!(ws);
        assert_eq!(
            call(&app, &first_day_path, Some(cookie), Some(denied)).await,
            *expected
        );
    }
    let mut missing_entry = base_correction.clone();
    missing_entry["requestId"] = json!("missing-entry");
    assert_eq!(
        call(
            &app,
            &format!("{PROGRAM_SCOPE}/999999999/first-day"),
            Some(&operator),
            Some(missing_entry)
        )
        .await,
        hidden
    );
    let mut foreign_ws_body = base_correction.clone();
    foreign_ws_body["workspaceId"] = json!(foreign_workspace);
    assert_eq!(
        call(
            &app,
            &first_day_path,
            Some(&operator),
            Some(foreign_ws_body)
        )
        .await,
        hidden
    );
    let mut wrong_member = base_correction.clone();
    wrong_member["memberId"] = json!("other-operator");
    assert_eq!(
        call(&app, &first_day_path, Some(&operator), Some(wrong_member)).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );

    // 3. Validation: blank reason, > TEXT_MAX reason, and same-day no-op.
    let mut blank = base_correction.clone();
    blank["reason"] = json!("   ");
    assert_eq!(
        call(&app, &first_day_path, Some(&operator), Some(blank)).await,
        (StatusCode::BAD_REQUEST, json!({"error":"reason_required"}))
    );
    let mut too_long = base_correction.clone();
    too_long["reason"] = json!("a".repeat(TEXT_MAX + 1));
    assert_eq!(
        call(&app, &first_day_path, Some(&operator), Some(too_long)).await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );
    let mut unchanged = base_correction.clone();
    unchanged["inScopeFrom"] = json!(today_iso);
    assert_eq!(
        call(&app, &first_day_path, Some(&operator), Some(unchanged)).await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error":"in_scope_from_unchanged"})
        )
    );

    // 4. Correct first day earlier (today -> 2025-01-01): 201 Created, replay 200 OK (no dup rows),
    //    requestId reuse 409, stale expectedInScopeFrom 409, and original create replay still 200.
    let (status, corrected) = call(
        &app,
        &first_day_path,
        Some(&operator),
        Some(base_correction.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{corrected}");
    assert_eq!(corrected["entry"]["inScopeFrom"], "2025-01-01");
    assert_eq!(corrected["entry"]["status"], "active");

    let (status, replayed) = call(
        &app,
        &first_day_path,
        Some(&operator),
        Some(base_correction.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed, corrected);

    let correction_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM program_scope_first_day_corrections
         WHERE workspace_id = $1 AND scope_entry_id = $2::bigint",
    )
    .bind(&workspace)
    .bind(&entry)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(correction_count, 1);
    let event_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = 'scope_entry_first_day_corrected'
           AND scope_entry_id = $2::bigint",
    )
    .bind(&workspace)
    .bind(&entry)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(event_count, 1);

    let mut reused = base_correction.clone();
    reused["reason"] = json!("Different reason.");
    assert_eq!(
        call(&app, &first_day_path, Some(&operator), Some(reused)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let mut stale = base_correction.clone();
    stale["requestId"] = json!("fix-stale");
    stale["inScopeFrom"] = json!("2024-12-01");
    assert_eq!(
        call(&app, &first_day_path, Some(&operator), Some(stale)).await,
        (StatusCode::CONFLICT, json!({"error":"period_changed"}))
    );

    // Original creation replay stays 200 OK even after the first day was corrected.
    let (status, create_replay) =
        call(&app, PROGRAM_SCOPE, Some(&operator), Some(create_payload)).await;
    assert_eq!(status, StatusCode::OK, "{create_replay}");
    assert_eq!(create_replay["entry"]["id"], entry.as_str());
    assert_eq!(create_replay["entry"]["inScopeFrom"], "2025-01-01");

    // 5. Audit engagement reader: 2025 engagement now accepts the entry, open engagement updates
    //    live when corrected again, and completed engagement freezes its snapshot.
    let (status, engagement) = call(
        &app,
        "/api/audit-engagements",
        Some(&operator),
        Some(engagement_body("eng-after-correction")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let eng_id = engagement["id"].as_str().unwrap().to_owned();
    assert_eq!(
        engagement["scopeEntries"][0]["inScope"],
        json!([{"inScopeFrom": "2025-01-01", "retiredOn": null}])
    );

    // Move first day forward to 2025-03-01 while engagement is open: open engagement reflects it live.
    let (status, moved_forward) = call(
        &app,
        &first_day_path,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "fix-fy25-march",
            "periodId": first_period_id,
            "expectedInScopeFrom": "2025-01-01",
            "inScopeFrom": "2025-03-01",
            "reason": "Production launch was 1 March 2025."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{moved_forward}");
    let (status, open_eng) = call(
        &app,
        &format!("/api/audit-engagements/{eng_id}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{open_eng}");
    assert_eq!(
        open_eng["engagement"]["scopeEntries"][0]["inScope"],
        json!([{"inScopeFrom": "2025-03-01", "retiredOn": null}])
    );

    // Complete engagement -> freezes 2025-03-01; subsequent correction to 2025-02-01 updates the
    // register without altering the completed engagement's frozen scope dates.
    let (status, completed) = call(
        &app,
        &format!("/api/audit-engagements/{eng_id}/complete"),
        Some(&operator),
        Some(json!({"workspaceId": workspace, "memberId": "operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{completed}");
    let (status, third_fix) = call(
        &app,
        &first_day_path,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "fix-fy25-feb",
            "periodId": first_period_id,
            "expectedInScopeFrom": "2025-03-01",
            "inScopeFrom": "2025-02-01",
            "reason": "Staging cutover completed 1 February 2025."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{third_fix}");
    let (status, closed_eng) = call(
        &app,
        &format!("/api/audit-engagements/{eng_id}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{closed_eng}");
    assert_eq!(
        closed_eng["engagement"]["scopeEntries"][0]["inScope"],
        json!([{"inScopeFrom": "2025-03-01", "retiredOn": null}])
    );

    // Scope detail shows firstPeriod and all 3 corrections newest-first with previous dates & reasons.
    let (status, detail) = call(&app, &detail_path, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["firstPeriod"]["id"], first_period_id.as_str());
    assert_eq!(detail["firstPeriod"]["inScopeFrom"], "2025-02-01");
    let corrections = detail["firstDayCorrections"].as_array().unwrap();
    assert_eq!(corrections.len(), 3, "{detail}");
    assert_eq!(corrections[0]["previousInScopeFrom"], "2025-03-01");
    assert_eq!(corrections[0]["inScopeFrom"], "2025-02-01");
    assert_eq!(
        corrections[0]["reason"],
        "Staging cutover completed 1 February 2025."
    );
    assert_eq!(corrections[1]["previousInScopeFrom"], "2025-01-01");
    assert_eq!(corrections[1]["inScopeFrom"], "2025-03-01");
    assert_eq!(corrections[2]["previousInScopeFrom"], today_iso);
    assert_eq!(corrections[2]["inScopeFrom"], "2025-01-01");
    assert_eq!(
        corrections[2]["reason"],
        "System entered scope at FY25 start; recorded late."
    );

    // 6. Control assignment, scoped readiness, needs-attention, and moving forward into the future.
    let future_day = today + chrono::Days::new(30);
    let past_day = today - chrono::Days::new(10);
    let (pending_entry, pending_period, pending_created) = recorded(
        &app,
        &operator,
        &workspace,
        "analytics-db",
        future_day,
        None,
    )
    .await;
    assert_eq!(pending_created["status"], "pending");
    let (status, gap_ctl) = call(
        &app,
        CONTROLS,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "analytics-ctl",
            "title": "Database encryption",
            "objective": "Encrypt analytics database at rest.",
            "scope": "Analytics",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": "2027-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{gap_ctl}");
    let gap_ctl_id = gap_ctl["control"]["id"].as_str().unwrap().to_owned();
    let link_body = json!({
        "workspaceId": workspace,
        "memberId": "operator",
        "expectedRevision": 1,
        "scopeEntryId": pending_entry
    });
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{gap_ctl_id}/scope-links"),
            Some(&operator),
            Some(link_body.clone()),
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"scope_entry_not_in_scope"})
        )
    );
    assert_eq!(
        call(
            &app,
            &format!("/api/workspace/readiness/control-evidence?scopeEntryId={pending_entry}"),
            Some(&operator),
            None,
        )
        .await,
        hidden
    );

    // Move pending entry earlier -> active: control assignment, readiness, and needs-attention see it.
    let pending_first_day = format!("{PROGRAM_SCOPE}/{pending_entry}/first-day");
    let (status, activated) = call(
        &app,
        &pending_first_day,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "activate-analytics",
            "periodId": pending_period,
            "expectedInScopeFrom": future_day,
            "inScopeFrom": past_day,
            "reason": "Database went live earlier than scheduled."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{activated}");
    assert_eq!(activated["entry"]["status"], "active");
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{gap_ctl_id}/scope-links"),
            Some(&operator),
            Some(link_body),
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        call(
            &app,
            &format!("/api/workspace/readiness/control-evidence?scopeEntryId={pending_entry}"),
            Some(&operator),
            None,
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(scope_gaps(&app, &operator).await.contains(&gap_ctl_id));

    // Move forward to future again -> pending: readiness 404, out of needs-attention, new link 409.
    let (status, back_to_pending) = call(
        &app,
        &pending_first_day,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "defer-analytics",
            "periodId": pending_period,
            "expectedInScopeFrom": past_day,
            "inScopeFrom": future_day,
            "reason": "Cutover pushed back to next month."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{back_to_pending}");
    assert_eq!(back_to_pending["entry"]["status"], "pending");
    assert_eq!(
        call(
            &app,
            &format!("/api/workspace/readiness/control-evidence?scopeEntryId={pending_entry}"),
            Some(&operator),
            None,
        )
        .await,
        hidden
    );
    assert!(!scope_gaps(&app, &operator).await.contains(&gap_ctl_id));
    assert_eq!(
        call(
            &app,
            &format!("{CONTROLS}/{control_id}/scope-links"),
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "expectedRevision": 1,
                "scopeEntryId": pending_entry
            })),
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"scope_entry_not_in_scope"})
        )
    );

    // 7. Multi-period entry: first period retired on 2026-06-01, second period starts 2026-10-01.
    //    Only period 1 may be corrected, and never past its retirement day; period 2 stays intact.
    let june_1 = chrono::NaiveDate::from_ymd_opt(2026, 6, 1).unwrap();
    let (multi_id, multi_p1, _) = recorded(
        &app,
        &operator,
        &workspace,
        "warehouse",
        june_1,
        Some(june_1),
    )
    .await;
    let (status, reentered) = call(
        &app,
        &format!("{PROGRAM_SCOPE}/{multi_id}/periods"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "warehouse-reenter",
            "expectedPeriodId": multi_p1,
            "inScopeFrom": "2026-10-01",
            "reason": "Warehouse reopened."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reentered}");
    let multi_p2 = reentered["entry"]["latestPeriodId"]
        .as_str()
        .unwrap()
        .to_owned();
    let multi_first_day = format!("{PROGRAM_SCOPE}/{multi_id}/first-day");

    // Passing period 2 ID is refused with 409 period_changed.
    assert_eq!(
        call(
            &app,
            &multi_first_day,
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "wrong-period",
                "periodId": multi_p2,
                "expectedInScopeFrom": "2026-10-01",
                "inScopeFrom": "2026-09-01",
                "reason": "Attempt to alter later period."
            })),
        )
        .await,
        (StatusCode::CONFLICT, json!({"error":"period_changed"}))
    );
    // Moving period 1 past its retirement day (2026-06-02 > 2026-06-01) -> 400 in_scope_from_after_retirement.
    assert_eq!(
        call(
            &app,
            &multi_first_day,
            Some(&operator),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "operator",
                "requestId": "after-retire",
                "periodId": multi_p1,
                "expectedInScopeFrom": "2026-06-01",
                "inScopeFrom": "2026-06-02",
                "reason": "Past retirement."
            })),
        )
        .await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error":"in_scope_from_after_retirement"})
        )
    );
    // Correcting period 1 earlier (2026-06-01 -> 2026-01-01) succeeds without touching period 2 or retirement.
    let (status, multi_fixed) = call(
        &app,
        &multi_first_day,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "fix-warehouse-p1",
            "periodId": multi_p1,
            "expectedInScopeFrom": "2026-06-01",
            "inScopeFrom": "2026-01-01",
            "reason": "Warehouse was already operating from 1 January 2026."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{multi_fixed}");
    assert_eq!(multi_fixed["entry"]["latestPeriodId"], multi_p2.as_str());
    assert_eq!(multi_fixed["entry"]["inScopeFrom"], "2026-10-01");
    assert!(in_scope(&app, &operator, &multi_id, "2026-01-01", "2026-05-31").await);
    assert!(!in_scope(&app, &operator, &multi_id, "2026-06-01", "2026-09-30").await);
    assert!(in_scope(&app, &operator, &multi_id, "2026-10-01", "2026-10-31").await);
    let (status, multi_detail) = call(
        &app,
        &format!("{PROGRAM_SCOPE}/{multi_id}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{multi_detail}");
    assert_eq!(multi_detail["firstPeriod"]["id"], multi_p1.as_str());
    assert_eq!(multi_detail["firstPeriod"]["inScopeFrom"], "2026-01-01");
    assert_eq!(multi_detail["firstPeriod"]["retiredOn"], "2026-06-01");
    // Replaying the original creation with its original explicit inScopeFrom (2026-06-01) stays 200 OK.
    let (status, multi_create_replay) = call(
        &app,
        PROGRAM_SCOPE,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "warehouse",
            "kind": "system",
            "name": "warehouse",
            "description": "Fixture.",
            "inScopeFrom": "2026-06-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{multi_create_replay}");
    assert_eq!(multi_create_replay["entry"]["id"], multi_id.as_str());

    // 8. Workspace Activity: recordType=scope_entry, kind, text search (reason & entry name), and CSV export.
    let (status, by_record) = call(
        &app,
        &format!("/api/workspace/activity?recordType=scope_entry&recordId={entry}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_record}");
    let record_events = by_record["events"].as_array().unwrap();
    assert_eq!(record_events.len(), 3, "{by_record}");
    assert_eq!(record_events[0]["kind"], "scope_entry_first_day_corrected");
    assert_eq!(record_events[0]["scopeEntryId"], entry.as_str());
    assert_eq!(record_events[0]["scopeEntryName"], "Payments API");
    assert_eq!(record_events[0]["previousInScopeFrom"], "2025-03-01");
    assert_eq!(record_events[0]["inScopeFrom"], "2025-02-01");
    assert_eq!(
        record_events[0]["scopeFirstDayReason"],
        "Staging cutover completed 1 February 2025."
    );

    let (status, by_kind) = call(
        &app,
        "/api/workspace/activity?kind=scope_entry_first_day_corrected",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_kind}");
    assert_eq!(by_kind["events"].as_array().unwrap().len(), 6, "{by_kind}");

    let (status, by_reason) = call(
        &app,
        "/api/workspace/activity?q=cutover",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_reason}");
    assert!(
        by_reason["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ev| ev["scopeEntryId"] == entry.as_str()
                && ev["kind"] == "scope_entry_first_day_corrected"),
        "{by_reason}"
    );

    let (status, by_name) = call(
        &app,
        "/api/workspace/activity?q=Payments",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_name}");
    assert!(
        by_name["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ev| ev["scopeEntryId"] == entry.as_str()
                && ev["kind"] == "scope_entry_first_day_corrected"),
        "{by_name}"
    );

    let csv_response = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/api/workspace/activity/export?format=csv&recordType=scope_entry&recordId={entry}"
            ))
            .header(header::COOKIE, &operator)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(csv_response.status(), StatusCode::OK);
    let csv_bytes = to_bytes(csv_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let csv = String::from_utf8(csv_bytes.to_vec()).unwrap();
    assert!(csv.contains("Scope entry first day corrected"), "{csv}");
    assert!(
        csv.contains(&format!(",scope_entry,{entry},Payments API,")),
        "{csv}"
    );
    assert!(
        csv.contains("In scope from 2025-03-01, now 2025-02-01; Reason: Staging cutover completed 1 February 2025."),
        "{csv}"
    );
}
