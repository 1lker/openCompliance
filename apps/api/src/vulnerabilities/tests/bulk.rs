use std::collections::BTreeSet;

use super::*;
use crate::control_register::PAGE_SIZE;

const REASSIGN: &str = "/api/vulnerabilities/reassign-owner";
const CHANGE_STATUS: &str = "/api/vulnerabilities/change-status";

struct Workspace {
    pool: PgPool,
    app: Router,
    id: String,
    alice: String,
    reviewer: String,
    tester: String,
}

/// A workspace with operators Alice, Bob and Carol, a reviewer and a tester, and Alice signed in.
async fn workspace() -> Workspace {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let id = access::random_token().unwrap();
    let alice = sign_in(&app, &pool, &id, "alice", "Alice Chen", Role::Operator).await;
    sign_in(&app, &pool, &id, "bob", "Bob Patel", Role::Operator).await;
    sign_in(&app, &pool, &id, "carol", "Carol Diaz", Role::Operator).await;
    let reviewer = sign_in(&app, &pool, &id, "reviewer", "Rev One", Role::Reviewer).await;
    let tester = sign_in(&app, &pool, &id, "tester", "Test One", Role::Tester).await;
    Workspace {
        pool,
        app,
        id,
        alice,
        reviewer,
        tester,
    }
}

async fn record(w: &Workspace, request: &str, title: &str, owner: &str) -> String {
    let (status, created) = call(
        &w.app,
        Method::POST,
        "/api/vulnerabilities",
        &w.alice,
        Some(json!({
            "workspaceId": w.id,
            "memberId": "alice",
            "requestId": request,
            "source": "manual",
            "title": title,
            "severity": "high",
            "foundAt": today_utc().to_string(),
            "ownerMemberId": owner,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["vulnerability"]["id"].as_str().unwrap().to_owned()
}

async fn fix(w: &Workspace, id: &str) {
    let (status, fixed) = call(
        &w.app,
        Method::POST,
        &format!("/api/vulnerabilities/{id}/fix"),
        &w.alice,
        Some(json!({
            "workspaceId": w.id,
            "memberId": "alice",
            "requestId": format!("bulk-fix-{id}"),
            "evidenceNote": "Patched and verified.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{fixed}");
}

fn owner_batch(w: &Workspace, request: &str, ids: &[&str], owner: &str) -> Value {
    json!({
        "workspaceId": w.id,
        "memberId": "alice",
        "requestId": request,
        "vulnerabilityIds": ids,
        "ownerMemberId": owner,
    })
}

fn status_batch(w: &Workspace, request: &str, ids: &[&str], status: &str) -> Value {
    json!({
        "workspaceId": w.id,
        "memberId": "alice",
        "requestId": request,
        "vulnerabilityIds": ids,
        "status": status,
    })
}

async fn read(w: &Workspace, id: &str) -> Value {
    let (status, detail) = call(
        &w.app,
        Method::GET,
        &format!("/api/vulnerabilities/{id}"),
        &w.alice,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    detail
}

fn ids_of(list: &Value) -> Vec<String> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|item| item.get("id").and_then(Value::as_str).unwrap().to_owned())
        .collect()
}

/// The vulnerabilities Activity records a `vulnerability_updated` event for.
async fn updated_in_activity(w: &Workspace) -> BTreeSet<String> {
    let (status, activity) = call(
        &w.app,
        Method::GET,
        "/api/workspace/activity",
        &w.alice,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "vulnerability_updated")
        .map(|event| event["vulnerabilityId"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_owner_change_updates_open_vulnerabilities_and_reports_the_skipped() {
    let w = workspace().await;
    let open = record(&w, "bulk-owner-1", "Open finding", "alice").await;
    let second = record(&w, "bulk-owner-2", "Second finding", "alice").await;
    let already = record(&w, "bulk-owner-3", "Bob already owns this", "bob").await;
    let closed = record(&w, "bulk-owner-4", "Fixed finding", "alice").await;
    fix(&w, &closed).await;
    // A change of status first, so the batch keeps a vulnerability's status as it was.
    let (status, _) = call(
        &w.app,
        Method::POST,
        CHANGE_STATUS,
        &w.alice,
        Some(status_batch(
            &w,
            "bulk-owner-progress",
            &[&second],
            "in_progress",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let ids = [
        open.as_str(),
        second.as_str(),
        already.as_str(),
        closed.as_str(),
    ];
    let body = owner_batch(&w, "bulk-owner-batch-1", &ids, "bob");
    let (status, outcome) =
        call(&w.app, Method::POST, REASSIGN, &w.alice, Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{outcome}");
    assert_eq!(ids_of(&outcome["updated"]), [open.clone(), second.clone()]);
    for changed in outcome["updated"].as_array().unwrap() {
        assert_eq!(changed["ownerMemberId"], "bob");
        assert_eq!(changed["owner"]["displayName"], "Bob Patel");
    }
    assert_eq!(outcome["updated"][1]["status"], "in_progress");
    assert_eq!(
        outcome["skipped"],
        json!([
            {"id": already, "reason": "unchanged"},
            {"id": closed, "reason": "closed"},
        ])
    );
    assert_eq!(outcome["access"]["memberId"], "alice");

    // Each changed vulnerability has its own history entry and Activity event; a skipped one has none.
    for id in [&open, &second] {
        let detail = read(&w, id).await;
        assert_eq!(detail["vulnerability"]["ownerMemberId"], "bob");
        let newest = &detail["history"][0];
        assert_eq!(newest["kind"], "updated");
        assert_eq!(newest["summary"], "Changed owner.");
        assert_eq!(newest["actorMemberId"], "alice");
    }
    for id in [&already, &closed] {
        let detail = read(&w, id).await;
        assert_ne!(detail["history"][0]["summary"], "Changed owner.");
    }
    assert_eq!(
        updated_in_activity(&w).await,
        BTreeSet::from([open.clone(), second.clone()])
    );
    let closed_owner = read(&w, &closed).await;
    assert_eq!(closed_owner["vulnerability"]["ownerMemberId"], "alice");

    // An exact retry answers 200 with the same ids and records nothing more.
    let (status, replayed) = call(&w.app, Method::POST, REASSIGN, &w.alice, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(ids_of(&replayed["updated"]), [open.clone(), second.clone()]);
    assert_eq!(replayed["skipped"], outcome["skipped"]);
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'vulnerability_updated'",
    )
    .bind(&w.id)
    .fetch_one(&w.pool)
    .await
    .unwrap();
    // Two for the batch and one for the status change before it.
    assert_eq!(events, 3);

    // The same request ID for another batch is refused.
    let (status, reused) = call(
        &w.app,
        Method::POST,
        REASSIGN,
        &w.alice,
        Some(owner_batch(&w, "bulk-owner-batch-1", &ids, "carol")),
    )
    .await;
    assert_eq!(
        (status, reused),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // A fresh request with every vulnerability already at the owner changes nothing.
    let (status, nothing) = call(
        &w.app,
        Method::POST,
        REASSIGN,
        &w.alice,
        Some(owner_batch(&w, "bulk-owner-batch-2", &ids[..3], "bob")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{nothing}");
    assert_eq!(nothing["updated"], json!([]));
    assert_eq!(nothing["skipped"].as_array().unwrap().len(), 3);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_owner_change_refuses_the_whole_batch_for_unavailable_records_and_owners() {
    let w = workspace().await;
    let first = record(&w, "bulk-refuse-1", "First finding", "alice").await;
    let second = record(&w, "bulk-refuse-2", "Second finding", "alice").await;

    let other_workspace = access::random_token().unwrap();
    let foreign_op = sign_in(
        &w.app,
        &w.pool,
        &other_workspace,
        "foreign",
        "Foreign Op",
        Role::Operator,
    )
    .await;
    let (status, foreign) = call(
        &w.app,
        Method::POST,
        "/api/vulnerabilities",
        &foreign_op,
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "foreign",
            "requestId": "bulk-foreign-1",
            "source": "manual",
            "title": "Foreign finding",
            "severity": "low",
            "foundAt": today_utc().to_string(),
            "ownerMemberId": "foreign",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign}");
    let foreign_id = foreign["vulnerability"]["id"].as_str().unwrap().to_owned();

    // Another workspace's vulnerability answers exactly like one that does not exist, and the
    // vulnerabilities before it in the batch are left as they were.
    let missing = raw_request(
        &w.app,
        Method::POST,
        REASSIGN,
        Some(&w.alice),
        Some(owner_batch(
            &w,
            "bulk-refuse-missing",
            &[&first, "999999999"],
            "bob",
        )),
    )
    .await;
    let foreign_answer = raw_request(
        &w.app,
        Method::POST,
        REASSIGN,
        Some(&w.alice),
        Some(owner_batch(
            &w,
            "bulk-refuse-foreign",
            &[&first, &foreign_id],
            "bob",
        )),
    )
    .await;
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert_eq!(foreign_answer, missing);
    let status_answer = raw_request(
        &w.app,
        Method::POST,
        CHANGE_STATUS,
        Some(&w.alice),
        Some(status_batch(
            &w,
            "bulk-refuse-status",
            &[&first, &foreign_id],
            "in_progress",
        )),
    )
    .await;
    assert_eq!(status_answer, missing);
    assert_eq!(
        read(&w, &first).await["vulnerability"]["ownerMemberId"],
        "alice"
    );
    assert_eq!(read(&w, &first).await["vulnerability"]["status"], "open");
    let foreign_after = call(
        &w.app,
        Method::GET,
        &format!("/api/vulnerabilities/{foreign_id}"),
        &foreign_op,
        None,
    )
    .await;
    assert_eq!(foreign_after.1["vulnerability"]["ownerMemberId"], "foreign");

    // An owner who is not an active operator of this workspace answers 404 and changes nothing: a
    // reviewer, a member of another workspace and someone who left.
    for (request, owner) in [
        ("bulk-refuse-reviewer", "reviewer"),
        ("bulk-refuse-foreign-owner", "foreign"),
        ("bulk-refuse-unknown", "nobody"),
    ] {
        let (status, body) = call(
            &w.app,
            Method::POST,
            REASSIGN,
            &w.alice,
            Some(owner_batch(&w, request, &[&first, &second], owner)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{owner}: {body}");
    }
    crate::members::codes::revoke(&w.pool, &w.id, "carol")
        .await
        .unwrap();
    let (status, _) = call(
        &w.app,
        Method::POST,
        REASSIGN,
        &w.alice,
        Some(owner_batch(&w, "bulk-refuse-left", &[&first], "carol")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for id in [&first, &second] {
        assert_eq!(
            read(&w, id).await["vulnerability"]["ownerMemberId"],
            "alice"
        );
    }
    assert!(updated_in_activity(&w).await.is_empty());

    // The batch size and shape are checked on the server.
    let too_many: Vec<String> = (1..=PAGE_SIZE + 1).map(|id| id.to_string()).collect();
    let too_many: Vec<&str> = too_many.iter().map(String::as_str).collect();
    let at_limit: Vec<String> = (1..=PAGE_SIZE)
        .map(|id| (900_000 + id).to_string())
        .collect();
    let at_limit: Vec<&str> = at_limit.iter().map(String::as_str).collect();
    for (name, ids) in [
        ("empty", Vec::new()),
        ("past the page size", too_many),
        ("repeated", vec![first.as_str(), first.as_str()]),
        ("not an ID", vec!["abc"]),
        ("zero", vec!["0"]),
    ] {
        for (path, body) in [
            (REASSIGN, owner_batch(&w, "bulk-shape", &ids, "bob")),
            (CHANGE_STATUS, status_batch(&w, "bulk-shape", &ids, "open")),
        ] {
            let (status, _) = call(&w.app, Method::POST, path, &w.alice, Some(body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{name} on {path}");
        }
    }
    // Exactly one page of IDs passes the size check (and then 404s on the first missing one).
    let (status, _) = call(
        &w.app,
        Method::POST,
        REASSIGN,
        &w.alice,
        Some(owner_batch(&w, "bulk-at-limit", &at_limit, "bob")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A status other than open or in progress, and fields of the single edit, are refused.
    for status_value in ["fixed", "accepted", "false_positive", "closed"] {
        let (status, _) = call(
            &w.app,
            Method::POST,
            CHANGE_STATUS,
            &w.alice,
            Some(status_batch(&w, "bulk-status-bad", &[&first], status_value)),
        )
        .await;
        assert!(
            status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY,
            "{status_value}: {status}"
        );
    }
    let mut extra = owner_batch(&w, "bulk-extra", &[&first], "bob");
    extra["title"] = json!("Retitled");
    let (status, _) = call(&w.app, Method::POST, REASSIGN, &w.alice, Some(extra)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A session of another member or workspace is refused.
    let mut wrong_member = owner_batch(&w, "bulk-binding", &[&first], "bob");
    wrong_member["memberId"] = json!("bob");
    let (status, body) = call(&w.app, Method::POST, REASSIGN, &w.alice, Some(wrong_member)).await;
    assert_eq!(
        (status, body),
        (
            StatusCode::FORBIDDEN,
            json!({"error": "session_binding_mismatch"})
        )
    );
    for (path, mut body) in [
        (REASSIGN, owner_batch(&w, "bulk-binding", &[&first], "bob")),
        (
            CHANGE_STATUS,
            status_batch(&w, "bulk-binding", &[&first], "in_progress"),
        ),
    ] {
        body["workspaceId"] = json!(other_workspace);
        let (status, _) = call(&w.app, Method::POST, path, &w.alice, Some(body)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_changes_are_for_operators_who_manage_the_program() {
    let w = workspace().await;
    let id = record(&w, "bulk-roles-1", "Finding", "alice").await;
    for (member, cookie) in [("reviewer", &w.reviewer), ("tester", &w.tester)] {
        for (path, mut body) in [
            (REASSIGN, owner_batch(&w, "bulk-roles", &[&id], "bob")),
            (
                CHANGE_STATUS,
                status_batch(&w, "bulk-roles", &[&id], "in_progress"),
            ),
        ] {
            body["memberId"] = json!(member);
            let (status, answer) = call(&w.app, Method::POST, path, cookie, Some(body)).await;
            assert_eq!(
                (status, answer),
                (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"})),
                "{member} on {path}"
            );
        }
    }
    assert_eq!(
        read(&w, &id).await["vulnerability"]["ownerMemberId"],
        "alice"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_status_change_moves_open_vulnerabilities_and_reports_the_skipped() {
    let w = workspace().await;
    let open = record(&w, "bulk-status-1", "Open finding", "alice").await;
    let second = record(&w, "bulk-status-2", "Second open finding", "bob").await;
    let working = record(&w, "bulk-status-3", "Already in progress", "alice").await;
    let closed = record(&w, "bulk-status-4", "Fixed finding", "alice").await;
    fix(&w, &closed).await;
    let (status, _) = call(
        &w.app,
        Method::POST,
        CHANGE_STATUS,
        &w.alice,
        Some(status_batch(
            &w,
            "bulk-status-seed",
            &[&working],
            "in_progress",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let ids = [
        open.as_str(),
        second.as_str(),
        working.as_str(),
        closed.as_str(),
    ];
    let body = status_batch(&w, "bulk-status-batch-1", &ids, "in_progress");
    let (status, outcome) = call(
        &w.app,
        Method::POST,
        CHANGE_STATUS,
        &w.alice,
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{outcome}");
    assert_eq!(ids_of(&outcome["updated"]), [open.clone(), second.clone()]);
    for changed in outcome["updated"].as_array().unwrap() {
        assert_eq!(changed["status"], "in_progress");
    }
    assert_eq!(
        outcome["skipped"],
        json!([
            {"id": working, "reason": "unchanged"},
            {"id": closed, "reason": "closed"},
        ])
    );

    // The owner, title and due date stay as they were; the history and Activity name the change.
    let detail = read(&w, &second).await;
    assert_eq!(detail["vulnerability"]["status"], "in_progress");
    assert_eq!(detail["vulnerability"]["ownerMemberId"], "bob");
    assert_eq!(detail["history"][0]["kind"], "updated");
    assert_eq!(
        detail["history"][0]["summary"],
        "Updated details (status: in_progress)."
    );
    assert_eq!(read(&w, &closed).await["vulnerability"]["status"], "fixed");
    assert_eq!(
        updated_in_activity(&w).await,
        BTreeSet::from([open.clone(), second.clone(), working.clone()])
    );

    // A retry replays; a move back to open changes the two again.
    let (status, replayed) = call(&w.app, Method::POST, CHANGE_STATUS, &w.alice, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(ids_of(&replayed["updated"]), [open.clone(), second.clone()]);
    let (status, back) = call(
        &w.app,
        Method::POST,
        CHANGE_STATUS,
        &w.alice,
        Some(status_batch(&w, "bulk-status-batch-2", &ids, "open")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{back}");
    assert_eq!(
        ids_of(&back["updated"]),
        [open.clone(), second.clone(), working.clone()]
    );
    assert_eq!(back["skipped"], json!([{"id": closed, "reason": "closed"}]));

    // The same request ID for a different status is refused.
    let (status, reused) = call(
        &w.app,
        Method::POST,
        CHANGE_STATUS,
        &w.alice,
        Some(status_batch(&w, "bulk-status-batch-1", &ids, "open")),
    )
    .await;
    assert_eq!(
        (status, reused),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_change_returns_an_expired_acceptance_to_open_before_it_changes_it() {
    let w = workspace().await;
    let accepted = record(&w, "bulk-expired-1", "Accepted risk", "alice").await;
    let kept = record(&w, "bulk-expired-2", "Still accepted", "alice").await;
    for (id, expires_on) in [
        (&accepted, today_utc() - Days::new(1)),
        (&kept, today_utc() + Days::new(30)),
    ] {
        sqlx::query(
            "UPDATE vulnerabilities SET status = 'accepted', accepted_expires_on = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&w.id)
        .bind(id.parse::<i64>().unwrap())
        .bind(expires_on)
        .execute(&w.pool)
        .await
        .unwrap();
    }
    let (status, outcome) = call(
        &w.app,
        Method::POST,
        REASSIGN,
        &w.alice,
        Some(owner_batch(
            &w,
            "bulk-expired-batch",
            &[&accepted, &kept],
            "bob",
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{outcome}");
    assert_eq!(ids_of(&outcome["updated"]), std::slice::from_ref(&accepted));
    assert_eq!(outcome["updated"][0]["status"], "open");
    assert_eq!(
        outcome["skipped"],
        json!([{"id": kept, "reason": "closed"}])
    );
    assert_eq!(
        read(&w, &kept).await["vulnerability"]["ownerMemberId"],
        "alice"
    );
}
