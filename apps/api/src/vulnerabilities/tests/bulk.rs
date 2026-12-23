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
}

/// A workspace with operators Alice, Bob and Carol, a reviewer and a tester, and Alice signed in.
async fn workspace() -> Workspace {
    let pool = pool().await;
    let app = build_app(pool.clone(), None);
    let id = access::random_token().unwrap();
    let alice = sign_in(&app, &pool, &id, "alice", "Alice Chen", Role::Operator).await;
    sign_in(&app, &pool, &id, "bob", "Bob Patel", Role::Operator).await;
    sign_in(&app, &pool, &id, "carol", "Carol Diaz", Role::Operator).await;
    sign_in(&app, &pool, &id, "reviewer", "Rev One", Role::Reviewer).await;
    sign_in(&app, &pool, &id, "tester", "Test One", Role::Tester).await;
    Workspace {
        pool,
        app,
        id,
        alice,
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
    // reviewer, a member of another workspace and someone who left. So does an operator who cannot
    // open every vulnerability.
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role, presets)
         VALUES ($1, 'approver', 'operator', ARRAY['approver']::member_preset[])",
    )
    .bind(&w.id)
    .execute(&w.pool)
    .await
    .unwrap();
    for (request, owner) in [
        ("bulk-refuse-reviewer", "reviewer"),
        ("bulk-refuse-foreign-owner", "foreign"),
        ("bulk-refuse-unknown", "nobody"),
        ("bulk-refuse-approver", "approver"),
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
