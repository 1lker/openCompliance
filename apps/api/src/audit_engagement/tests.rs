use std::{num::NonZeroU64, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::{
    access::{AccessPolicy, Role},
    github_transport::{Capture, Repository},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const ENGAGEMENTS: &str = "/api/audit-engagements";
const FINDINGS: &str = "/api/external-findings";

async fn send(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> axum::response::Response {
    let mut request = match body {
        Some(_) => Request::post(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json"),
        None => Request::get(path),
    };
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request
        .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

/// A selection as the refusal list names its record.
/// A feedback event as the handoff carries it: without the author by name.
fn as_handed_off(mut event: Value) -> Value {
    event.as_object_mut().unwrap().remove("author");
    event
}

fn named(kind: &str, selection: &Value) -> Value {
    let mut record = selection.clone();
    record["kind"] = json!(kind);
    record
}

/// The request was refused, and exactly these records are the ones named.
fn assert_refused((status, body): (StatusCode, Value), expected: &[Value]) {
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "selection_unavailable");
    let refused: Vec<&Value> = body["refused"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| &entry["record"])
        .collect();
    assert_eq!(refused, expected.iter().collect::<Vec<_>>(), "{body}");
}

/// The JSON response, or for a handoff package its verified handoff.json.
async fn call(app: &Router, path: &str, cookie: &str, body: Option<Value>) -> (StatusCode, Value) {
    let response = send(app, path, Some(cookie), body).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let package = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value == "application/zip");
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    if package {
        return (status, crate::handoff_package::test_support::unpack(&bytes));
    }
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn sign_in(
    app: &Router,
    pool: &PgPool,
    workspace: &str,
    member: &str,
    role: Role,
    check: Option<&str>,
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, check)
        .await
        .unwrap();
    let response = send(app, "/api/session", None, Some(json!({"code":code}))).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn capture(pool: &PgPool, workspace: &str, number: u64, merged_at: Option<&str>) -> String {
    let mut tx = pool.begin().await.unwrap();
    let captured = github_store::store_capture(
        &mut tx,
        None,
        workspace,
        &Repository {
            owner: "fixture",
            name: "audit",
        },
        NonZeroU64::new(number).unwrap(),
        Capture {
            repository_id: NonZeroU64::new(800),
            snapshot: serde_json::from_value(json!({
                "authorId":1, "mergedAt":merged_at,
                "headSha":"abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd",
                "reviewsComplete":true, "dismissalHistoryComplete":true,
                "reviews":[], "dismissals":[]
            }))
            .unwrap(),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    captured.check_id
}

/// The operator releases the engagement's selections to its audit team.
async fn release(app: &Router, operator: &str, engagement: &Value) -> Value {
    let path = format!(
        "{ENGAGEMENTS}/{}/release",
        engagement["id"].as_str().unwrap()
    );
    let body = json!({"workspaceId":engagement["workspaceId"], "memberId":engagement["createdByMemberId"]});
    let (status, released) = call(app, &path, operator, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{released}");
    released
}

async fn check_selection(app: &Router, operator: &str, id: &str) -> Value {
    let (status, response) = call(app, &format!("/api/checks/{id}/review"), operator, None).await;
    assert_eq!(status, StatusCode::OK, "{response}");
    json!({
        "kind":"check", "checkId":id, "evidenceRevisionDigest":response["evidenceRevisionDigest"]
    })
}

async fn verify_programme_boundaries(
    app: &Router,
    owner: (&str, &str),
    foreign: (&str, &str),
    engagement: &str,
) {
    const PATH: &str = "/api/audit-programme";
    let plan = |workspace: &str, id: &str, revision: i32, link: Option<&str>| {
        Some(json!({
            "workspaceId": workspace, "memberId": "operator",
            "audit": {
                "id": id, "revision": revision, "framework": "SOC 2", "scope": "Changes",
                "auditType": "Type 2", "targetStart": "2026-12-01", "targetEnd": "2027-01-10",
                "engagementId": link
            }
        }))
    };
    let save = |body| call(app, PATH, owner.1, body);
    assert_eq!(
        save(plan(owner.0, "annual", 0, None)).await.0,
        StatusCode::OK
    );
    let linked = plan(owner.0, "annual", 1, Some(engagement));
    assert_eq!(save(linked.clone()).await.1["revision"], 2);
    assert_eq!(save(linked).await.0, StatusCode::CONFLICT);
    let other = |body| call(app, PATH, foreign.1, body);
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    for id in ["annual", "missing"] {
        assert_eq!(other(plan(foreign.0, id, 2, None)).await, hidden);
    }
    for link in [engagement, "missing"] {
        assert_eq!(other(plan(foreign.0, "new", 0, Some(link))).await, hidden);
    }
    assert_eq!(other(None).await.1["audits"], json!([]));
    assert_eq!(save(None).await.1["audits"][0]["engagementId"], engagement);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn engagement_shares_exact_evidence_and_period_with_effective_revocation() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state.clone(), Path::new("unused"));
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let outsider = sign_in(&app, &pool, &workspace, "outsider", Role::Reviewer, None).await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let public_demo = crate::handoff_package::signed_app(
        AppState {
            access: AccessPolicy::new(ORIGIN, true, true).unwrap(),
            ..state
        },
        Path::new("unused"),
    );
    assert_eq!(
        send(&public_demo, ENGAGEMENTS, None, None).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(&app, ENGAGEMENTS, None, None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'manual', 'Earlier evidence', 'Fixture', 'manual/case', '2026-01-09T23:59:59Z', 'passed', 'Fixture')"
    )
    .bind(&workspace).execute(&pool).await.unwrap();
    let legacy = sign_in(
        &app,
        &pool,
        &workspace,
        "legacy",
        Role::Reviewer,
        Some("manual"),
    )
    .await;
    let earlier = check_selection(&app, &operator, "manual").await;
    let (status, _) = call(&app, "/api/checks/manual/review/disposition", &legacy, Some(json!({
        "workspaceId":workspace, "memberId":"legacy", "requestId":"retain-early",
        "evidenceRevisionDigest":earlier["evidenceRevisionDigest"], "disposition":"accepted", "rationale":"Fixture review"
    }))).await;
    assert_eq!(status, StatusCode::OK);
    let legacy_revision = |selection: &Value| {
        format!(
            "/api/checks/manual/review/revisions/{}",
            selection["evidenceRevisionDigest"].as_str().unwrap()
        )
    };
    assert_eq!(
        call(&app, &legacy_revision(&earlier), &legacy, None)
            .await
            .0,
        StatusCode::OK
    );
    sqlx::query(
        "UPDATE checks SET checked_at = '2026-01-10T00:00:00Z', title = 'Pinned evidence'
         WHERE workspace_id = $1 AND id = 'manual'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let manual = check_selection(&app, &operator, "manual").await;
    let github_id = capture(&pool, &workspace, 1, Some("2026-01-09T19:00:00-05:00")).await;
    let excluded_github = capture(&pool, &workspace, 2, Some("2026-01-20T00:00:00Z")).await;
    let undated_github = capture(&pool, &workspace, 3, None).await;
    let github = check_selection(&app, &operator, &github_id).await;
    let excluded = check_selection(&app, &operator, &excluded_github).await;
    let undated = check_selection(&app, &operator, &undated_github).await;

    let (status, finding) = call(
        &app,
        FINDINGS,
        &operator,
        Some(json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":"finding",
            "title":"Synthetic external assessment", "scope":"Fixture", "testerMemberId":"tester",
            "remediationOwnerMemberId":"operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let finding_id = finding["id"].as_str().unwrap();
    let mut reports = Vec::new();
    for (index, date, outcome) in [
        (1, "2026-01-10", "finding_confirmed"),
        (2, "2026-01-19", "still_open"),
        (3, "2026-01-20", "resolved"),
    ] {
        let (status, report) = call(&app, &format!("{FINDINGS}/{finding_id}/reports"), &tester, Some(json!({
            "workspaceId":workspace, "memberId":"tester", "requestId":format!("report-{index}"),
            "assessedOn":date, "outcome":outcome, "documentReference":format!("fixture-{index}.pdf"),
            "documentDigest":format!("sha256:{}", "a".repeat(64)), "summary":"Synthetic report"
        }))).await;
        assert_eq!(status, StatusCode::CREATED);
        reports.push(report);
    }
    let report_selection = |index: usize| {
        json!({
            "kind":"report", "findingId":finding_id, "reportId":reports[index]["id"]
        })
    };
    let input = json!({
        "workspaceId":workspace, "memberId":"operator", "requestId":"audit-1", "title":"January sample",
        "periodFrom":"2026-01-10", "accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-01-20", "reviewerMemberId":"auditor",
        "selections":[manual, github, report_selection(0)]
    });
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(call(&app, ENGAGEMENTS, &tester, None).await, wrong_role);
    assert_eq!(
        call(&app, ENGAGEMENTS, &reviewer, Some(input.clone())).await,
        wrong_role
    );
    for bad in [earlier, excluded, undated, report_selection(2)] {
        let mut invalid = input.clone();
        invalid["selections"] = json!([manual, bad]);
        assert_refused(
            call(&app, ENGAGEMENTS, &operator, Some(invalid)).await,
            std::slice::from_ref(&bad),
        );
    }
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, None).await.1["engagements"],
        json!([])
    );
    let (left, right) = tokio::join!(
        call(&app, ENGAGEMENTS, &operator, Some(input.clone())),
        call(&app, ENGAGEMENTS, &operator, Some(input.clone())),
    );
    let (new, retried) = if left.0 == StatusCode::CREATED {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(new.0, StatusCode::CREATED, "{}", new.1);
    assert_eq!(retried, (StatusCode::OK, new.1.clone()));
    release(&app, &operator, &new.1).await;
    let id = new.1["id"].as_str().unwrap();
    verify_programme_boundaries(
        &app,
        (&workspace, &operator),
        (&other_workspace, &foreign),
        id,
    )
    .await;
    let detail = format!("{ENGAGEMENTS}/{id}");
    let mut reordered = input.clone();
    reordered["selections"].as_array_mut().unwrap().reverse();
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(reordered)).await.0,
        StatusCode::OK
    );
    let mut changed = input.clone();
    changed["title"] = json!("Different sample");
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(changed)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );

    let (status, visible) = call(&app, &detail, &reviewer, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(visible["access"]["memberId"], "auditor");
    assert_eq!(visible["selections"].as_array().unwrap().len(), 3);
    let pinned = visible["selections"].as_array().unwrap();
    let title_of =
        |key: &str, id: &str| pinned.iter().find(|item| item[key] == id).unwrap()["title"].clone();
    // The title is the one the pinned revision carried, not the check's current title.
    assert_eq!(title_of("checkId", "manual"), "Pinned evidence");
    assert_eq!(
        title_of("reportId", reports[0]["id"].as_str().unwrap()),
        "Synthetic external assessment"
    );
    let report = pinned.iter().find(|item| item["kind"] == "report").unwrap();
    assert_eq!(report["revisionNumber"], 1);
    assert_eq!(
        call(&app, &legacy_revision(&manual), &legacy, None).await,
        hidden
    );
    for cookie in [&outsider, &foreign, &legacy] {
        assert_eq!(call(&app, &detail, cookie, None).await, hidden);
    }
    assert_eq!(
        call(&app, "/api/check-summaries", &reviewer, None).await.1["checks"],
        json!([])
    );
    assert_eq!(
        call(&app, "/api/checks/manual/review", &reviewer, None).await,
        hidden
    );
    assert_eq!(
        call(
            &app,
            "/api/checks/manual/export",
            &reviewer,
            Some(json!({"workspaceId":workspace}))
        )
        .await,
        hidden
    );
    assert_eq!(
        call(&app, &format!("{FINDINGS}/{finding_id}"), &reviewer, None).await,
        wrong_role
    );
    let selected_path = |selection: &Value| {
        format!(
            "{detail}/checks/{}/revisions/{}",
            selection["checkId"].as_str().unwrap(),
            selection["evidenceRevisionDigest"].as_str().unwrap()
        )
    };
    let report_path = |index: usize| {
        format!(
            "{detail}/findings/{finding_id}/reports/{}",
            reports[index]["id"].as_str().unwrap()
        )
    };
    assert_eq!(
        call(&app, &selected_path(&github), &reviewer, None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, &report_path(0), &reviewer, None).await.1["report"],
        reports[0]
    );
    assert_eq!(call(&app, &report_path(1), &reviewer, None).await, hidden);
    assert_eq!(call(&app, &report_path(2), &reviewer, None).await, hidden);
    sqlx::query("UPDATE checks SET title = 'Current evidence', checked_at = '2026-01-20T00:00:00Z' WHERE workspace_id = $1 AND id = 'manual'")
        .bind(&workspace).execute(&pool).await.unwrap();
    let current = check_selection(&app, &operator, "manual").await;
    assert_eq!(
        call(&app, &selected_path(&current), &reviewer, None).await,
        hidden
    );
    assert_eq!(
        call(&app, &selected_path(&manual), &reviewer, None).await.1["evidence"]["title"],
        "Pinned evidence"
    );
    assert_eq!(
        call(&app, "/api/check-summaries", &legacy, None).await.1["checks"][0]["title"],
        "Current evidence"
    );

    let feedback = format!("{detail}/feedback");
    let feedback_body = |member: &str, request: &str, action: Value| {
        let mut body = json!({"workspaceId":workspace,"memberId":member,"requestId":request});
        body.as_object_mut()
            .unwrap()
            .extend(action.as_object().unwrap().clone());
        body
    };
    for (denied, refused) in [
        (&outsider, &hidden),
        (&foreign, &hidden),
        (&legacy, &hidden),
        (&tester, &wrong_role),
    ] {
        assert_eq!(call(&app, &feedback, denied, None).await, *refused);
    }
    for unselected in [current, report_selection(1)] {
        let payload = feedback_body(
            "auditor",
            "outside-selection",
            json!({"action":"follow_up","selection":unselected,"prompt":"Unselected evidence"}),
        );
        assert_eq!(
            call(&app, &feedback, &reviewer, Some(payload)).await,
            hidden
        );
    }
    let request = json!({
        "action":"follow_up","selection":report_selection(0),"prompt":"Please confirm the original report date."
    });
    assert_eq!(
        call(
            &app,
            &feedback,
            &operator,
            Some(feedback_body("operator", "wrong-role", request.clone()))
        )
        .await,
        wrong_role
    );
    let (status, question) = call(
        &app,
        &feedback,
        &reviewer,
        Some(feedback_body("auditor", "follow-up", request)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{question}");
    assert_eq!(question["authorRole"], "reviewer");
    let follow_up_id = question["id"].as_str().unwrap();
    let thread = format!("{feedback}/{follow_up_id}");
    assert_eq!(
        call(&app, &thread, &reviewer, None).await.1["resolved"],
        false
    );

    let reply = |request: &str| {
        feedback_body(
            "operator",
            request,
            json!({
                "action":"response","followUpId":follow_up_id,"note":"The retained report date is January 10."
            }),
        )
    };
    let (left, right) = tokio::join!(
        call(&app, &feedback, &operator, Some(reply("reply"))),
        call(&app, &feedback, &operator, Some(reply("reply"))),
    );
    let (created, replayed) = if left.0 == StatusCode::CREATED {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(created.0, StatusCode::CREATED, "{}", created.1);
    assert_eq!(created.1["selection"], report_selection(0));
    assert_eq!(created.1["followUpId"], follow_up_id);
    assert_eq!(created.1["authorRole"], "operator");
    assert_eq!(replayed, (StatusCode::OK, created.1.clone()));
    for index in 0..50 {
        let payload = reply(&format!("additional-reply-{index}"));
        assert_eq!(
            call(&app, &feedback, &operator, Some(payload)).await.0,
            StatusCode::CREATED
        );
    }

    let disposition = feedback_body(
        "auditor",
        "disposition",
        json!({
            "action":"disposition","selection":manual,"disposition":"accepted","rationale":"Reviewed the pinned evidence."
        }),
    );
    let (status, conclusion) = call(&app, &feedback, &reviewer, Some(disposition)).await;
    assert_eq!(status, StatusCode::CREATED, "{conclusion}");
    assert_eq!(conclusion["disposition"], "accepted");
    assert_eq!(conclusion["selection"], manual);
    assert_eq!(
        call(&app, &legacy_revision(&manual), &legacy, None).await,
        hidden
    );
    let close = feedback_body(
        "auditor",
        "resolve",
        json!({
            "action":"resolution","followUpId":follow_up_id,"note":"Date confirmed."
        }),
    );
    assert_eq!(
        call(&app, &feedback, &reviewer, Some(close.clone()))
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        call(&app, &feedback, &reviewer, Some(close)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        call(&app, &feedback, &operator, Some(reply("reply"))).await,
        (StatusCode::OK, created.1.clone())
    );
    let mut changed_reply = reply("reply");
    changed_reply["note"] = json!("Changed");
    assert_eq!(
        call(&app, &feedback, &operator, Some(changed_reply)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    assert_eq!(
        call(&app, &feedback, &operator, Some(reply("late-reply"))).await,
        (StatusCode::CONFLICT, json!({"error":"follow_up_resolved"}))
    );
    let (status, active_thread) = call(&app, &thread, &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{active_thread}");
    assert_eq!(active_thread["resolved"], true);
    assert_eq!(
        crate::people::without_status(&active_thread["followUp"]),
        crate::people::without_status(&question)
    );
    assert_eq!(active_thread["entries"].as_array().unwrap().len(), 50);
    assert_eq!(active_thread["entries"][0]["kind"], "resolution");
    let older_thread = format!(
        "{thread}?before={}",
        active_thread["nextBefore"].as_str().unwrap()
    );
    let (_, oldest) = call(&app, &older_thread, &reviewer, None).await;
    assert_eq!(oldest["entries"].as_array().unwrap().len(), 2);
    assert_eq!(
        oldest["entries"][1],
        crate::people::without_status(&created.1)
    );
    assert!(oldest["nextBefore"].is_null());
    let (_, ledger) = call(&app, &feedback, &reviewer, None).await;
    assert_eq!(ledger["entries"].as_array().unwrap().len(), 50);
    assert!(ledger["nextBefore"].is_string());

    let export_path = format!("{detail}/export");
    let reviewer_binding = json!({"workspaceId":workspace,"memberId":"auditor"});
    let operator_binding = json!({"workspaceId":workspace,"memberId":"operator"});
    assert_eq!(
        send(&public_demo, &export_path, None, Some(json!({})))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(&app, &export_path, None, Some(json!({})))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let exported = send(
        &app,
        &export_path,
        Some(&reviewer),
        Some(reviewer_binding.clone()),
    )
    .await;
    assert_eq!(exported.status(), StatusCode::OK);
    assert_eq!(exported.headers()[header::CONTENT_TYPE], "application/zip");
    assert_eq!(exported.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(
        exported.headers()[header::CONTENT_DISPOSITION],
        "attachment; filename=\"open-compliance-audit-handoff.zip\"; filename*=UTF-8''open-compliance-audit-handoff.zip"
    );
    let bytes = to_bytes(exported.into_body(), 128 * 1024).await.unwrap();
    let handoff = crate::handoff_package::test_support::unpack(&bytes);
    assert_eq!(handoff["formatVersion"], 1);
    assert_eq!(handoff["engagement"]["id"], id);
    assert_eq!(handoff["engagement"]["periodFrom"], "2026-01-10");
    assert_eq!(handoff["engagement"]["periodUntil"], "2026-01-20");
    let mut check_ids = vec![github["checkId"].as_str().unwrap(), "manual"];
    check_ids.sort_unstable();
    assert_eq!(
        handoff["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|check| check["checkId"].as_str().unwrap())
            .collect::<Vec<_>>(),
        check_ids
    );
    for selection in [&github, &manual] {
        let (_, mut selected_receipt) =
            call(&app, &selected_path(selection), &reviewer, None).await;
        let receipt = selected_receipt.as_object_mut().unwrap();
        receipt.remove("access");
        // The engagement reads that the revision has no exception; the handoff leaves it out.
        assert_eq!(receipt.remove("exception"), Some(Value::Null));
        assert_eq!(receipt.remove("coveredBy"), Some(Value::Null));
        receipt.insert("checkId".into(), selection["checkId"].clone());
        assert!(
            handoff["checks"]
                .as_array()
                .unwrap()
                .contains(&selected_receipt)
        );
    }
    assert_eq!(handoff["reports"], json!([reports[0]]));
    assert!(
        handoff["reports"][0]["recordedBy"].get("active").is_none(),
        "{}",
        handoff["reports"][0]
    );
    assert!(handoff.get("manualEvidence").is_none());
    let entries = handoff["feedback"].as_array().unwrap();
    assert_eq!(entries.len(), 54);
    assert_eq!(entries[0], as_handed_off(question.clone()));
    assert_eq!(entries[1], as_handed_off(created.1.clone()));
    assert_eq!(entries[52], as_handed_off(conclusion.clone()));
    assert_eq!(entries[53]["kind"], "resolution");
    assert_eq!(entries[53]["selection"], report_selection(0));
    assert!(entries.windows(2).all(|pair| {
        let id = |entry: &Value| entry["id"].as_str().unwrap().parse::<i64>().unwrap();
        id(&pair[0]) < id(&pair[1])
    }));
    let repeated = send(
        &app,
        &export_path,
        Some(&operator),
        Some(operator_binding.clone()),
    )
    .await;
    assert_eq!(repeated.status(), StatusCode::OK);
    let repeated = to_bytes(repeated.into_body(), 128 * 1024).await.unwrap();
    assert_eq!(
        crate::handoff_package::test_support::unpack(&repeated),
        handoff
    );
    for (cookie, actor, refused) in [
        (&outsider, "outsider", &hidden),
        (&legacy, "legacy", &hidden),
        (&tester, "tester", &wrong_role),
    ] {
        assert_eq!(
            call(
                &app,
                &export_path,
                cookie,
                Some(json!({"workspaceId":workspace,"memberId":actor}))
            )
            .await,
            *refused
        );
    }
    assert_eq!(
        call(
            &app,
            &export_path,
            &foreign,
            Some(json!({"workspaceId":other_workspace,"memberId":"operator"}))
        )
        .await,
        hidden
    );
    assert_eq!(
        call(
            &app,
            &export_path,
            &reviewer,
            Some(operator_binding.clone())
        )
        .await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    let foreign_origin = Request::post(&export_path)
        .header(header::ORIGIN, "http://127.0.0.1:4000")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &reviewer)
        .body(Body::from(reviewer_binding.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(foreign_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // Seed additional valid disposition events so the route must refuse
    // complete history instead of returning its ordinary paginated subset.
    sqlx::query(
        "INSERT INTO audit_engagement_feedback (
            workspace_id, engagement_id, check_id, evidence_revision_digest, kind, disposition, message,
            author_member_id, author_role, request_id, request_digest)
         SELECT f.workspace_id, f.engagement_id, f.check_id, f.evidence_revision_digest, f.kind, f.disposition,
                f.message, f.author_member_id, f.author_role, 'handoff-limit-' || extra, f.request_digest
         FROM audit_engagement_feedback f CROSS JOIN generate_series(1, 947) extra
         WHERE f.workspace_id = $1 AND f.engagement_id = $2 AND f.request_id = 'disposition'",
    )
    .bind(&workspace)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        call(
            &app,
            &export_path,
            &reviewer,
            Some(reviewer_binding.clone())
        )
        .await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"audit_handoff_too_large"})
        )
    );

    let mut second = input;
    second["requestId"] = json!("audit-2");
    let (status, other) = call(&app, ENGAGEMENTS, &operator, Some(second.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{other}");
    let other = release(&app, &operator, &other).await;
    let revocation = json!({"workspaceId":workspace,"memberId":"operator"});
    let revoke_url = format!("{detail}/revoke");
    let first = call(&app, &revoke_url, &operator, Some(revocation.clone())).await;
    assert_eq!(first.0, StatusCode::OK);
    assert_eq!(first.1["revokedByMemberId"], "operator");
    assert_eq!(
        call(&app, &revoke_url, &operator, Some(revocation)).await,
        first
    );
    for path in [detail.clone(), selected_path(&manual), report_path(0)] {
        assert_eq!(call(&app, &path, &reviewer, None).await, hidden);
    }
    assert_eq!(call(&app, &thread, &reviewer, None).await, hidden);
    assert_eq!(
        call(&app, &export_path, &reviewer, Some(reviewer_binding)).await,
        hidden
    );
    let export_actors: Vec<String> = sqlx::query_scalar(
        "SELECT member_id FROM access_events WHERE workspace_id = $1 AND audit_engagement_id = $2
         AND kind = 'audit_handoff_exported' ORDER BY id",
    )
    .bind(&workspace)
    .bind(id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(export_actors, ["auditor", "operator"]);
    assert_eq!(
        call(&app, &feedback, &operator, Some(reply("reply"))).await,
        hidden
    );
    assert_eq!(
        call(&app, &thread, &operator, None).await.1["resolved"],
        true
    );
    let other_detail = format!("{ENGAGEMENTS}/{}", other["id"].as_str().unwrap());
    assert_eq!(
        call(
            &app,
            &format!("{other_detail}/feedback"),
            &operator,
            Some(reply("foreign-thread"))
        )
        .await,
        hidden
    );
    assert_eq!(
        call(&app, &other_detail, &reviewer, None).await.0,
        StatusCode::OK
    );
    crate::members::codes::revoke(&pool, &workspace, "auditor")
        .await
        .unwrap();
    assert_eq!(
        call(&app, &other_detail, &reviewer, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let renewed = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    // Ending the auditor's workspace access also took them off the audit team.
    let mut other = other;
    other["activeReviewers"] = json!(0);
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(second)).await,
        (StatusCode::OK, other)
    );
    assert_eq!(call(&app, &other_detail, &renewed, None).await, hidden);
    assert_eq!(
        call(&app, ENGAGEMENTS, &renewed, None).await.1["engagements"],
        json!([])
    );
    let report_reads: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND audit_engagement_id = $2
         AND kind = 'audit_report_read' AND member_id = 'auditor' AND external_finding_id = $3 AND audit_item_id = $4"
    )
    .bind(&workspace).bind(id).bind(finding_id).bind(reports[0]["id"].as_str().unwrap())
    .fetch_one(&pool).await.unwrap();
    assert_eq!(report_reads, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn compact_handoff_can_fit_when_postgres_receipt_text_exceeds_the_download_limit() {
    const DOWNLOAD_LIMIT: usize = 8 * 1024 * 1024;
    const OBSERVATIONS: i64 = 46_000;

    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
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
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'large', 'Large sample', 'Synthetic', 'fixture/audit', '2026-01-10', 'passed', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
         SELECT $1, 'observation-' || lpad(n::text, 6, '0'), 'large', 'Approval',
                repeat('x', 64), '2026-01-10', 'Synthetic'
         FROM generate_series(1, $2::bigint) n",
    )
    .bind(&workspace)
    .bind(OBSERVATIONS)
    .execute(&pool)
    .await
    .unwrap();

    let review = send(&app, "/api/checks/large/review", Some(&operator), None).await;
    assert_eq!(review.status(), StatusCode::OK);
    let digest = {
        let body = to_bytes(review.into_body(), 12 * 1024 * 1024)
            .await
            .unwrap();
        let review: Value = serde_json::from_slice(&body).unwrap();
        review["evidenceRevisionDigest"].clone()
    };
    let (status, engagement) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":"large-handoff",
            "title":"Large sample", "periodFrom":"2026-01-10", "accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-01-20",
            "reviewerMemberId":"auditor",
            "selections":[{"kind":"check","checkId":"large","evidenceRevisionDigest":digest}]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    release(&app, &operator, &engagement).await;
    let receipt_text_bytes: i32 = sqlx::query_scalar(
        "SELECT octet_length(evidence::text) FROM review_evidence_receipts
         WHERE workspace_id = $1 AND check_id = 'large'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(receipt_text_bytes as usize > DOWNLOAD_LIMIT);

    let path = format!(
        "{ENGAGEMENTS}/{}/export",
        engagement["id"].as_str().unwrap()
    );
    let exported = send(
        &app,
        &path,
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator"})),
    )
    .await;
    assert_eq!(exported.status(), StatusCode::OK);
    let bytes = to_bytes(exported.into_body(), DOWNLOAD_LIMIT)
        .await
        .unwrap();
    let handoff = crate::handoff_package::test_support::unpack(&bytes);
    assert_eq!(
        handoff["checks"][0]["evidence"]["observations"]
            .as_array()
            .unwrap()
            .len(),
        OBSERVATIONS as usize,
        "receipt text {receipt_text_bytes} bytes, serialized handoff {} bytes",
        bytes.len()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn engagements_pin_manual_evidence_and_export_only_selected_records() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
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
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let auditor = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let outsider = sign_in(&app, &pool, &workspace, "outsider", Role::Reviewer, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'operator', 'Priya Shah')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let definition = |workspace: &str| {
        json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":"control",
            "title":"Release review", "scope":"Production", "objective":"Record release reviews.",
            "ownerMemberId":"operator", "applicability":"applicable", "nextReviewOn":"2027-01-01",
        })
    };
    let (status, created) = call(
        &app,
        "/api/controls",
        &operator,
        Some(definition(&workspace)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap();
    let (status, foreign_control) = call(
        &app,
        "/api/controls",
        &foreign,
        Some(definition(&other_workspace)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_control}");
    let foreign_id = foreign_control["control"]["id"].as_str().unwrap();
    let manual_path = |id: &str| format!("/api/controls/{id}/manual-evidence");
    let manual_input = |workspace: &str, request: &str, evidence_on: &str| {
        json!({
            "workspaceId":workspace,"memberId":"operator","requestId":request,"expectedRevision":1,
            "title":"Custodian report","documentReference":format!("{request}.pdf"),
            "documentDigest":format!("sha256:{}", "a".repeat(64)),"evidenceOn":evidence_on,
        })
    };
    let (status, in_period) = call(
        &app,
        &manual_path(control),
        &operator,
        Some(manual_input(&workspace, "start", "2026-01-10")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{in_period}");
    let (status, unselected) = call(
        &app,
        &manual_path(control),
        &operator,
        Some(manual_input(&workspace, "unselected", "2026-01-11")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unselected}");
    let (status, end) = call(
        &app,
        &manual_path(control),
        &operator,
        Some(manual_input(&workspace, "end", "2026-01-20")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{end}");
    let (status, foreign_record) = call(
        &app,
        &manual_path(foreign_id),
        &foreign,
        Some(manual_input(&other_workspace, "foreign", "2026-01-10")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_record}");

    let select = |control_id: &str, response: &Value| {
        json!({
            "controlId":control_id,"manualEvidenceId":response["evidence"]["id"]
        })
    };
    let selected = select(control, &in_period);
    let mut input = json!({
        "workspaceId":workspace, "memberId":"operator", "requestId":"manual-engagement",
        "title":"Manual evidence sample", "periodFrom":"2026-01-10", "accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-01-20",
        "reviewerMemberId":"auditor", "selections":[],
        "manualEvidenceSelections":[select(foreign_id, &foreign_record)]
    });
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_refused(
        call(&app, ENGAGEMENTS, &operator, Some(input.clone())).await,
        &[named(
            "manual_evidence",
            &select(foreign_id, &foreign_record),
        )],
    );
    input["manualEvidenceSelections"] = json!([select(control, &end)]);
    assert_refused(
        call(&app, ENGAGEMENTS, &operator, Some(input.clone())).await,
        &[named("manual_evidence", &select(control, &end))],
    );
    input["manualEvidenceSelections"] = json!([selected]);
    let (status, engagement) = call(&app, ENGAGEMENTS, &operator, Some(input.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    assert_eq!(
        call(&app, ENGAGEMENTS, &operator, Some(input)).await,
        (StatusCode::OK, engagement.clone())
    );
    release(&app, &operator, &engagement).await;
    let base = format!("{ENGAGEMENTS}/{}", engagement["id"].as_str().unwrap());
    let (status, detail) = call(&app, &base, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["selections"], json!([]));
    assert_eq!(
        detail["manualEvidenceSelections"],
        json!([{
            "controlId":control, "manualEvidenceId":selected["manualEvidenceId"],
            "title":"Custodian report", "controlTitle":"Release review", "controlRevision":1
        }])
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(
        call(&app, &manual_path(control), &auditor, None).await,
        wrong_role
    );

    let inspect = |control_id, item: &Value| {
        format!(
            "{base}/controls/{control_id}/manual-evidence/{}",
            item["evidence"]["id"].as_str().unwrap()
        )
    };
    let item_path = inspect(control, &in_period);
    let (status, pinned) = call(&app, &item_path, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{pinned}");
    assert_eq!(pinned["access"]["memberId"], "auditor");
    let submitter = json!({"id":"operator","displayName":"Priya Shah"});
    assert_eq!(in_period["evidence"]["submittedBy"]["active"], true);
    assert_eq!(pinned["evidence"]["submittedBy"], submitter);
    assert_eq!(
        pinned["evidence"],
        crate::people::without_status(&in_period["evidence"])
    );
    assert_eq!(
        call(&app, &inspect(control, &unselected), &auditor, None).await,
        hidden
    );
    assert_eq!(
        call(&app, &inspect(foreign_id, &foreign_record), &auditor, None).await,
        hidden
    );
    assert_eq!(call(&app, &item_path, &outsider, None).await, hidden);
    assert_eq!(call(&app, &item_path, &foreign, None).await, hidden);

    let mut revised_control = definition(&workspace);
    revised_control["expectedRevision"] = json!(1);
    revised_control["requestId"] = json!("changed-control");
    revised_control["scope"] = json!("All releases");
    let (status, _) = call(
        &app,
        &format!("/api/controls/{control}/revisions"),
        &operator,
        Some(revised_control),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let export = format!("{base}/export");
    let binding = json!({"workspaceId":workspace,"memberId":"auditor"});
    let (status, handoff) = call(&app, &export, &auditor, Some(binding.clone())).await;
    assert_eq!(status, StatusCode::OK, "{handoff}");
    assert_eq!(handoff["formatVersion"], 1);
    let mut as_exported = in_period["evidence"].clone();
    as_exported.as_object_mut().unwrap().remove("submittedBy");
    assert_eq!(
        handoff["manualEvidence"],
        json!([{"controlId":control,"evidence":as_exported}])
    );
    assert_eq!(handoff["checks"], json!([]));
    assert_eq!(handoff["reports"], json!([]));
    assert_eq!(handoff["feedback"], json!([]));
    assert_eq!(
        handoff["manualEvidence"][0]["evidence"]["controlRevision"],
        1
    );

    let feedback_path = format!("{base}/feedback");
    let target = json!({"kind":"manual_evidence","controlId":control,"manualEvidenceId":selected["manualEvidenceId"],
        "controlRevision":1,"documentDigest":in_period["evidence"]["documentDigest"]});
    let ask = json!({"workspaceId":workspace,"memberId":"auditor","requestId":"manual-feedback",
        "action":"follow_up","selection":target,"prompt":"Request a receipt."});
    for (field, value) in [
        ("manualEvidenceId", unselected["evidence"]["id"].clone()),
        ("controlId", json!(foreign_id)),
        ("controlRevision", json!(2)),
        (
            "documentDigest",
            json!(format!("sha256:{}", "b".repeat(64))),
        ),
    ] {
        let mut wrong = ask.clone();
        wrong["selection"][field] = value;
        assert_eq!(
            call(&app, &feedback_path, &auditor, Some(wrong)).await,
            hidden
        );
    }
    let mut malformed = ask.clone();
    malformed["selection"]
        .as_object_mut()
        .unwrap()
        .remove("controlRevision");
    assert_eq!(
        call(&app, &feedback_path, &auditor, Some(malformed))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    for (cookie, ws, member, refused) in [
        (&operator, &workspace, "operator", &wrong_role),
        (&outsider, &workspace, "outsider", &hidden),
        (&foreign, &other_workspace, "operator", &wrong_role),
    ] {
        let mut wrong = ask.clone();
        wrong["workspaceId"] = json!(ws);
        wrong["memberId"] = json!(member);
        assert_eq!(
            call(&app, &feedback_path, cookie, Some(wrong)).await,
            *refused
        );
    }
    let mut invalid_disposition = ask.clone();
    invalid_disposition["action"] = json!("disposition");
    invalid_disposition["disposition"] = json!("accepted");
    invalid_disposition["rationale"] = json!("   ");
    assert_eq!(
        call(&app, &feedback_path, &auditor, Some(invalid_disposition))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let (status, opened) = call(&app, &feedback_path, &auditor, Some(ask.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{opened}");
    assert_eq!(opened["selection"], target);
    assert_eq!(
        call(&app, &feedback_path, &auditor, Some(ask.clone())).await,
        (StatusCode::OK, opened.clone())
    );
    let response = json!({"workspaceId":workspace,"memberId":"operator","requestId":"reply","action":"response",
        "followUpId":opened["id"],"note":"Receipt filed."});
    let mut wrong_actor = response.clone();
    wrong_actor["memberId"] = json!("auditor");
    assert_eq!(
        call(&app, &feedback_path, &auditor, Some(wrong_actor)).await,
        wrong_role
    );
    let (status, replied) = call(&app, &feedback_path, &operator, Some(response.clone())).await;
    assert_eq!(status, StatusCode::CREATED);
    let resolution = json!({"workspaceId":workspace,"memberId":"auditor","requestId":"resolve","action":"resolution",
        "followUpId":opened["id"],"note":"Confirmed."});
    let (status, resolved) = call(&app, &feedback_path, &auditor, Some(resolution)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(replied["selection"], target);
    assert_eq!(resolved["selection"], target);
    let thread_path = format!("{feedback_path}/{}", opened["id"].as_str().unwrap());
    let (status, thread) = call(&app, &thread_path, &auditor, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(thread["resolved"], true);
    assert_eq!(
        thread["entries"],
        crate::people::without_status(&json!([resolved, replied]))
    );
    assert_eq!(call(&app, &thread_path, &outsider, None).await, hidden);
    let mut late = response;
    late["requestId"] = json!("late");
    assert_eq!(
        call(&app, &feedback_path, &operator, Some(late)).await,
        (StatusCode::CONFLICT, json!({"error":"follow_up_resolved"}))
    );
    let read_handoff = async || {
        let result = send(&app, &export, Some(&auditor), Some(binding.clone())).await;
        assert_eq!(result.status(), StatusCode::OK);
        let bytes = to_bytes(result.into_body(), 128 * 1024).await.unwrap();
        crate::handoff_package::test_support::unpack(&bytes)
    };
    let handoff = read_handoff().await;
    assert_eq!(
        handoff["feedback"],
        json!([opened.clone(), replied.clone(), resolved.clone()].map(as_handed_off))
    );
    assert_eq!(read_handoff().await, handoff);
    // Manual feedback shares the existing 1,000-event handoff cap and 50-row ledger page.
    sqlx::query("INSERT INTO audit_engagement_feedback
        (workspace_id, engagement_id, control_id, manual_evidence_id, manual_control_revision, manual_document_digest,
         kind, message, author_member_id, author_role, request_id, request_digest)
        SELECT workspace_id, engagement_id, control_id, manual_evidence_id, manual_control_revision, manual_document_digest,
               kind, message, author_member_id, author_role, 'manual-limit-' || n, request_digest
        FROM audit_engagement_feedback CROSS JOIN generate_series(1,998) n
        WHERE workspace_id=$1 AND engagement_id=$2 AND id=$3")
        .bind(&workspace).bind(engagement["id"].as_str().unwrap()).bind(opened["id"].as_str().unwrap().parse::<i64>().unwrap())
        .execute(&pool).await.unwrap();
    let (status, page) = call(&app, &feedback_path, &auditor, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["entries"].as_array().unwrap().len(), 50);
    assert!(page["nextBefore"].is_string());
    assert_eq!(
        call(&app, &export, &auditor, Some(binding.clone())).await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"audit_handoff_too_large"})
        )
    );

    let (status, _) = call(
        &app,
        &format!("{base}/revoke"),
        &operator,
        Some(json!({"workspaceId":workspace,"memberId":"operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Revoking the auditor's only engagement ends their access and their session with it.
    let signed_out = (
        StatusCode::UNAUTHORIZED,
        json!({"error":"sign_in_required"}),
    );
    assert_eq!(
        call(&app, &feedback_path, &auditor, Some(ask)).await,
        signed_out
    );
    assert_eq!(call(&app, &thread_path, &auditor, None).await, signed_out);
    assert_eq!(call(&app, &item_path, &auditor, None).await, signed_out);
    assert_eq!(
        call(&app, &export, &auditor, Some(binding)).await,
        signed_out
    );
    let (_, retained) = call(&app, &item_path, &operator, None).await;
    assert_eq!(retained["evidence"], in_period["evidence"]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn audit_feedback_pins_manual_evidence_with_or_without_checksum() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let artifact_dir = tempfile::tempdir().unwrap();
    let workspace = access::random_token().unwrap();
    let app = crate::handoff_package::signed_app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        artifact_dir.path(),
    );
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let auditor = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;

    let (status, created_control) = call(
        &app,
        "/api/controls",
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "ctrl-opt-digest",
            "title": "Cloud evidence control", "objective": "Review cloud references.",
            "scope": "Production", "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2028-01-01"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_control}");
    let control_id = created_control["control"]["id"].as_str().unwrap();
    let digest = format!("sha256:{}", "a".repeat(64));

    let (status, with_checksum) = call(
        &app,
        &format!("/api/controls/{control_id}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "ev-with-digest",
            "expectedRevision": 1, "title": "Hashed export",
            "documentReference": "https://drive.example.com/hashed.pdf",
            "documentDigest": digest, "evidenceOn": "2026-03-10"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{with_checksum}");
    let hashed_id = with_checksum["evidence"]["id"].as_str().unwrap();

    let (status, without_checksum) = call(
        &app,
        &format!("/api/controls/{control_id}/manual-evidence"),
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "ev-no-digest",
            "expectedRevision": 1, "title": "Cloud link without checksum",
            "documentReference": "https://drive.example.com/Shared Drive/review.pdf",
            "evidenceOn": "2026-03-11"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{without_checksum}");
    assert_eq!(without_checksum["evidence"]["documentDigest"], Value::Null);
    let unhashed_id = without_checksum["evidence"]["id"].as_str().unwrap();

    let (status, engagement) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "eng-opt-digest",
            "title": "Optional checksum review", "assuranceType": "soc2_type2",
            "periodFrom": "2026-03-01", "periodUntil": "2026-03-31",
            "accessStartsOn": "2026-01-01", "accessEndsOn": "2099-12-31",
            "reviewerMemberId": "auditor",
            "selections": [],
            "manualEvidenceSelections": [
                {"controlId": control_id, "manualEvidenceId": hashed_id},
                {"controlId": control_id, "manualEvidenceId": unhashed_id}
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let eng_id = engagement["id"].as_str().unwrap();
    release(&app, &operator, &engagement).await;

    let feedback_path = format!("/api/audit-engagements/{eng_id}/feedback");

    // Case 1: evidence WITH a checksum still requires the matching digest (null/omitted/wrong -> 404, malformed -> 400).
    let (status, _) = call(
        &app,
        &feedback_path,
        &auditor,
        Some(json!({
            "workspaceId": workspace, "memberId": "auditor", "requestId": "hashed-null",
            "action": "follow_up",
            "selection": {
                "kind": "manual_evidence", "controlId": control_id,
                "manualEvidenceId": hashed_id, "controlRevision": 1, "documentDigest": null
            },
            "prompt": "Missing digest should be refused."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = call(
        &app,
        &feedback_path,
        &auditor,
        Some(json!({
            "workspaceId": workspace, "memberId": "auditor", "requestId": "hashed-omitted",
            "action": "disposition", "disposition": "accepted", "rationale": "Missing digest.",
            "selection": {
                "kind": "manual_evidence", "controlId": control_id,
                "manualEvidenceId": hashed_id, "controlRevision": 1
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = call(
        &app,
        &feedback_path,
        &auditor,
        Some(json!({
            "workspaceId": workspace, "memberId": "auditor", "requestId": "hashed-malformed",
            "action": "follow_up",
            "selection": {
                "kind": "manual_evidence", "controlId": control_id,
                "manualEvidenceId": hashed_id, "controlRevision": 1, "documentDigest": "bad"
            },
            "prompt": "Malformed digest."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, hashed_ok) = call(
        &app,
        &feedback_path,
        &auditor,
        Some(json!({
            "workspaceId": workspace, "memberId": "auditor", "requestId": "hashed-ok",
            "action": "disposition", "disposition": "accepted", "rationale": "Checksum verified.",
            "selection": {
                "kind": "manual_evidence", "controlId": control_id,
                "manualEvidenceId": hashed_id, "controlRevision": 1, "documentDigest": digest
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{hashed_ok}");
    assert_eq!(hashed_ok["selection"]["documentDigest"], digest);

    // Case 2: evidence WITHOUT a checksum allows null/omitted digest, refuses any non-null digest (404),
    // and supports full follow-up/reply/resolution, disposition, and handoff export.
    let (status, _) = call(
        &app,
        &feedback_path,
        &auditor,
        Some(json!({
            "workspaceId": workspace, "memberId": "auditor", "requestId": "unhashed-with-digest",
            "action": "follow_up",
            "selection": {
                "kind": "manual_evidence", "controlId": control_id,
                "manualEvidenceId": unhashed_id, "controlRevision": 1, "documentDigest": digest
            },
            "prompt": "Should fail when evidence has no checksum."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, unhashed_follow_up) = call(
        &app,
        &feedback_path,
        &auditor,
        Some(json!({
            "workspaceId": workspace, "memberId": "auditor", "requestId": "unhashed-follow-up",
            "action": "follow_up",
            "selection": {
                "kind": "manual_evidence", "controlId": control_id,
                "manualEvidenceId": unhashed_id, "controlRevision": 1, "documentDigest": null
            },
            "prompt": "Confirm the Drive folder permissions."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unhashed_follow_up}");
    assert_eq!(
        unhashed_follow_up["selection"]["documentDigest"],
        Value::Null
    );

    let (status, unhashed_reply) = call(
        &app,
        &feedback_path,
        &operator,
        Some(json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "unhashed-reply",
            "action": "response", "followUpId": unhashed_follow_up["id"],
            "note": "Read-only for security team."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unhashed_reply}");
    assert_eq!(unhashed_reply["selection"]["documentDigest"], Value::Null);

    let (status, unhashed_disp) = call(
        &app,
        &feedback_path,
        &auditor,
        Some(json!({
            "workspaceId": workspace, "memberId": "auditor", "requestId": "unhashed-disp",
            "action": "disposition", "disposition": "accepted",
            "rationale": "Verified in shared folder.",
            "selection": {
                "kind": "manual_evidence", "controlId": control_id,
                "manualEvidenceId": unhashed_id, "controlRevision": 1
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{unhashed_disp}");
    assert_eq!(unhashed_disp["selection"]["documentDigest"], Value::Null);

    let export_result = send(
        &app,
        &format!("/api/audit-engagements/{eng_id}/export"),
        Some(&auditor),
        Some(json!({"workspaceId": workspace, "memberId": "auditor"})),
    )
    .await;
    assert_eq!(export_result.status(), StatusCode::OK);
    let bytes = to_bytes(export_result.into_body(), 128 * 1024)
        .await
        .unwrap();
    let handoff = crate::handoff_package::test_support::unpack(&bytes);
    assert_eq!(handoff["feedback"].as_array().unwrap().len(), 4);
}

mod applicability_statement;
mod assurance;
mod candidates;
mod document_versions;
mod evidence_kinds;
mod follow_up_notifications;
mod handoff_package;
mod iso27001_scoping;
mod period;
mod policy_evidence;
mod populations;
mod prowler;
mod requests;
mod risks;
mod statement_receipt_links;
mod team;

mod github_window_sample;
mod handoff_and_review;
