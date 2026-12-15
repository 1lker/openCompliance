use super::*;

const REASSIGN: &str = "/api/incidents/reassign-owner";

async fn record(f: &Fixture, request: &str, title: &str) -> String {
    let (status, created) = send_json(
        &f.app,
        Method::POST,
        INCIDENTS,
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": request,
            "title": title,
            "description": "Bulk owner fixture incident.",
            "kind": "security",
            "severity": "medium",
            "detectedAt": "2026-12-01T10:00:00Z",
            "ownerMemberId": "priya"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    created["incident"]["id"].as_str().unwrap().to_owned()
}

fn batch(f: &Fixture, request: &str, ids: &[&str], owner: &str) -> Value {
    json!({
        "workspaceId": f.workspace,
        "memberId": "priya",
        "requestId": request,
        "incidentIds": ids,
        "ownerMemberId": owner,
    })
}

async fn owner_of(f: &Fixture, id: &str) -> String {
    sqlx::query_scalar("SELECT owner_member_id FROM incidents WHERE workspace_id = $1 AND id = $2")
        .bind(&f.workspace)
        .bind(id.parse::<i64>().unwrap())
        .fetch_one(&f.pool)
        .await
        .unwrap()
}

async fn updated_events(f: &Fixture, id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = 'incident_updated' AND incident_id = $2",
    )
    .bind(&f.workspace)
    .bind(id.parse::<i64>().unwrap())
    .fetch_one(&f.pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_bulk_owner_change_moves_open_incidents_skips_closed_and_unchanged_and_replays() {
    let f = fixture().await;
    f.add_member("sam", "Sam Patel", Role::Operator, &[Preset::ControlOwner])
        .await;
    let first = record(&f, "bulk-a", "Phishing wave").await;
    let second = record(&f, "bulk-b", "Lost laptop").await;
    let closed = record(&f, "bulk-c", "Old outage").await;
    let (status, body) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{closed}/close"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "bulk-close",
            "rootCause": "Expired certificate.",
            "correctiveActions": "Renewal alert added."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The second already has the new owner.
    let (status, body) = send_json(
        &f.app,
        Method::POST,
        &format!("{INCIDENTS}/{second}/owner"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "priya",
            "requestId": "bulk-pre",
            "ownerMemberId": "sam"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let events_before = updated_events(&f, &first).await;

    let request = batch(&f, "bulk-1", &[&closed, &first, &second], "sam");
    let (status, outcome) = send_json(
        &f.app,
        Method::POST,
        REASSIGN,
        Some(&f.operator),
        Some(request.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{outcome}");
    assert_eq!(outcome["updated"], json!([{ "id": first }]), "{outcome}");
    assert_eq!(
        outcome["skipped"],
        json!([
            { "id": closed, "reason": "closed" },
            { "id": second, "reason": "unchanged" },
        ]),
        "{outcome}"
    );
    assert_eq!(owner_of(&f, &first).await, "sam");
    assert_eq!(owner_of(&f, &closed).await, "priya");
    assert_eq!(updated_events(&f, &first).await, events_before + 1);

    // An exact retry answers the first outcome and changes nothing more.
    let (status, replay) = send_json(
        &f.app,
        Method::POST,
        REASSIGN,
        Some(&f.operator),
        Some(request),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["updated"], outcome["updated"]);
    assert_eq!(replay["skipped"], outcome["skipped"]);
    assert_eq!(updated_events(&f, &first).await, events_before + 1);

    // The same request ID for another batch is refused.
    let (status, reused) = send_json(
        &f.app,
        Method::POST,
        REASSIGN,
        Some(&f.operator),
        Some(batch(&f, "bulk-1", &[&first], "priya")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reused}");
    assert_eq!(reused["error"], "request_id_reused");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_bulk_owner_change_naming_an_unknown_incident_or_owner_changes_nothing() {
    let f = fixture().await;
    f.add_member("sam", "Sam Patel", Role::Operator, &[Preset::ControlOwner])
        .await;
    let first = record(&f, "none-a", "Phishing wave").await;

    let other = fixture().await;
    let foreign = record(&other, "none-foreign", "Other workspace incident").await;

    for (request, ids, owner) in [
        ("none-1", vec![first.as_str(), foreign.as_str()], "sam"),
        ("none-2", vec![first.as_str(), "999999999"], "sam"),
        ("none-3", vec![first.as_str()], "nobody"),
    ] {
        let (status, body) = send_json(
            &f.app,
            Method::POST,
            REASSIGN,
            Some(&f.operator),
            Some(batch(&f, request, &ids, owner)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{request}: {body}");
        assert_eq!(owner_of(&f, &first).await, "priya", "{request}");
    }

    for (request, ids) in [
        ("bad-empty", Vec::<&str>::new()),
        ("bad-duplicate", vec![first.as_str(), first.as_str()]),
    ] {
        let (status, body) = send_json(
            &f.app,
            Method::POST,
            REASSIGN,
            Some(&f.operator),
            Some(batch(&f, request, &ids, "sam")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{request}: {body}");
    }
}
