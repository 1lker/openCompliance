use super::*;

const REASSIGN: &str = "/api/vendors/reassign-owner";

fn batch(fx: &Fixture, request: &str, ids: &[&str], owner: &str) -> Value {
    json!({
        "workspaceId": fx.workspace,
        "memberId": "priya",
        "requestId": request,
        "vendorIds": ids,
        "ownerMemberId": owner,
    })
}

async fn owner_and_revision(fx: &Fixture, id: &str) -> (String, i32) {
    sqlx::query_as(
        "SELECT r.owner_member_id, r.revision FROM vendor_current c
         JOIN vendor_revisions r
           ON (r.workspace_id, r.vendor_id, r.revision) = (c.workspace_id, c.vendor_id, c.revision)
         WHERE c.workspace_id = $1 AND c.vendor_id = $2",
    )
    .bind(&fx.workspace)
    .bind(id.parse::<i64>().unwrap())
    .fetch_one(&fx.pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_bulk_owner_change_revises_each_open_vendor_skips_ended_and_unchanged_and_replays() {
    let fx = fixture(None).await;
    sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    let proposed = fx.create("bulk-a", "Hosting", "none", "none").await;
    let in_use = fx.create("bulk-b", "Payroll", "none", "none").await;
    let in_use = fx.tier(&in_use, "no", "no").await;
    let in_use = fx.in_use(&in_use).await;
    let ended = fx.create("bulk-c", "Old mailer", "none", "none").await;
    let ended = fx.tier(&ended, "no", "no").await;
    let ended = fx.in_use(&ended).await;
    let ended = fx
        .changed(
            &ended,
            "offboarding",
            "bulk-end",
            json!({"endedOn":fx.today.to_string(),"dataDisposition":"deleted","confirmation":"Deletion certificate received"}),
        )
        .await;
    assert_eq!(ended["status"], "ended");
    let mut owned = fx.vendor_body("bulk-d", "Analytics", "none", "none");
    owned["ownerMemberId"] = json!("omar");
    let (status, owned) = call(&fx.app, VENDORS, Some(&fx.operator), Some(owned)).await;
    assert_eq!(status, StatusCode::CREATED, "{owned}");

    let id = |vendor: &Value| vendor["id"].as_str().unwrap().to_owned();
    let (proposed, in_use, ended, owned) =
        (id(&proposed), id(&in_use), id(&ended), id(&owned["vendor"]));
    let (_, proposed_revision) = owner_and_revision(&fx, &proposed).await;
    let (_, in_use_revision) = owner_and_revision(&fx, &in_use).await;
    let ended_before = owner_and_revision(&fx, &ended).await;
    let owned_before = owner_and_revision(&fx, &owned).await;

    let request = batch(&fx, "bulk-1", &[&ended, &proposed, &owned, &in_use], "omar");
    let (status, outcome) =
        call(&fx.app, REASSIGN, Some(&fx.operator), Some(request.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{outcome}");
    assert_eq!(
        outcome["updated"],
        json!([{ "id": proposed }, { "id": in_use }]),
        "{outcome}"
    );
    assert_eq!(
        outcome["skipped"],
        json!([
            { "id": ended, "reason": "ended" },
            { "id": owned, "reason": "unchanged" },
        ]),
        "{outcome}"
    );
    assert_eq!(
        owner_and_revision(&fx, &proposed).await,
        ("omar".to_owned(), proposed_revision + 1)
    );
    assert_eq!(
        owner_and_revision(&fx, &in_use).await,
        ("omar".to_owned(), in_use_revision + 1)
    );
    assert_eq!(owner_and_revision(&fx, &ended).await, ended_before);
    assert_eq!(owner_and_revision(&fx, &owned).await, owned_before);
    // The vendor in use keeps its status and its review dates.
    let detail = fx.read(&json!({ "id": in_use })).await;
    assert_eq!(detail["vendor"]["status"], "in_use", "{detail}");

    // An exact retry answers the first outcome and records no further revision.
    let (status, replay) = call(&fx.app, REASSIGN, Some(&fx.operator), Some(request)).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["updated"], outcome["updated"]);
    assert_eq!(replay["skipped"], outcome["skipped"]);
    assert_eq!(
        owner_and_revision(&fx, &proposed).await,
        ("omar".to_owned(), proposed_revision + 1)
    );

    // The same request ID for another batch is refused.
    let (status, reused) = call(
        &fx.app,
        REASSIGN,
        Some(&fx.operator),
        Some(batch(&fx, "bulk-1", &[&proposed], "priya")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reused}");
    assert_eq!(reused["error"], "request_id_reused");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_bulk_owner_change_naming_an_unknown_vendor_or_owner_changes_nothing() {
    let fx = fixture(None).await;
    sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    sign_in(&fx.pool, &fx.app, &fx.workspace, "rita", Role::Reviewer).await;
    let vendor = fx.create("none-a", "Hosting", "none", "none").await;
    let vendor = vendor["id"].as_str().unwrap().to_owned();
    let other = fixture(None).await;
    let foreign = other
        .create("none-foreign", "Elsewhere", "none", "none")
        .await;
    let foreign = foreign["id"].as_str().unwrap().to_owned();
    let before = owner_and_revision(&fx, &vendor).await;

    for (request, ids, owner) in [
        ("none-1", vec![vendor.as_str(), foreign.as_str()], "omar"),
        ("none-2", vec![vendor.as_str(), "999999999"], "omar"),
        ("none-3", vec![vendor.as_str()], "nobody"),
        ("none-4", vec![vendor.as_str()], "rita"),
    ] {
        let (status, body) = call(
            &fx.app,
            REASSIGN,
            Some(&fx.operator),
            Some(batch(&fx, request, &ids, owner)),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{request}: {body}");
        assert_eq!(owner_and_revision(&fx, &vendor).await, before, "{request}");
    }

    for (request, ids) in [
        ("bad-empty", Vec::<&str>::new()),
        ("bad-duplicate", vec![vendor.as_str(), vendor.as_str()]),
    ] {
        let (status, body) = call(
            &fx.app,
            REASSIGN,
            Some(&fx.operator),
            Some(batch(&fx, request, &ids, "omar")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{request}: {body}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn vendor_contacts_and_levels_survive_both_owner_writers_and_keep_history() {
    let fx = fixture(None).await;
    sign_in(&fx.pool, &fx.app, &fx.workspace, "omar", Role::Operator).await;
    let mut body = fx.vendor_body("contact-create", "Hosting", "none", "none");
    body["contacts"] = json!([{"name":"Sam","phone":"123"}]);
    body["risk"] = json!({"inherent":"high","residual":"medium"});
    let (status, created) = call(&fx.app, VENDORS, Some(&fx.operator), Some(body)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let vendor = &created["vendor"];
    let id = vendor["id"].as_str().unwrap();
    for risk in [
        json!({"inherent":"low"}),
        json!({"inherent":null}),
        json!({"inherent":"low","residual":"high"}),
    ] {
        let (status, result) = fx
            .edit(
                vendor,
                "invalid-risk",
                json!({"dataShared":"none","risk":risk}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{result}");
    }
    let (status, updated) = fx
        .edit(vendor, "contact-edit", json!({"dataShared":"none"}))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{updated}");
    assert_eq!(updated["vendor"]["contacts"], vendor["contacts"]);
    assert_eq!(updated["vendor"]["risk"], vendor["risk"]);
    let request = batch(&fx, "contact-owner", &[id], "omar");
    let (status, result) = call(&fx.app, REASSIGN, Some(&fx.operator), Some(request)).await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    assert_eq!(fx.read(vendor).await["vendor"]["ownerMemberId"], "omar");

    // The team queue inserts a revision without naming the new columns.
    let (status, result) = call(
        &fx.app,
        "/api/my-work/bulk/assign-owner",
        Some(&fx.operator),
        Some(json!({
            "workspaceId":fx.workspace, "memberId":"priya", "requestId":"contact-queue",
            "items":[{"kind":"vendor_review","id":id}], "ownerMemberId":"priya"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{result}");
    let current = &fx.read(vendor).await["vendor"];
    assert_eq!(current["revision"], 4);
    assert_eq!(current["ownerMemberId"], "priya");
    assert_eq!(current["contacts"][0]["phone"], "123");
    assert_eq!(
        current["risk"],
        json!({
            "inherent":"high", "inherentScores":{"likelihood":5,"impact":5},
            "residual":"medium", "residualScores":{"likelihood":3,"impact":3}, "treatment":null
        })
    );

    let clear = json!({"dataShared":"none","contacts":[],"risk":{"residual":null}});
    let (status, edited) = fx.edit(current, "contact-clear", clear.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{edited}");
    assert_eq!(edited["vendor"]["contacts"], json!([]));
    assert_eq!(
        edited["vendor"]["risk"],
        json!({
            "inherent":"high", "inherentScores":{"likelihood":5,"impact":5},
            "residual":null, "residualScores":null, "treatment":null
        })
    );
    let (status, replay) = fx.edit(current, "contact-clear", clear).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay, edited);
    let detail = fx.read(vendor).await;
    let (status, page) = call(
        &fx.app,
        &format!("{VENDORS}/{id}/revisions"),
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["revisions"], page["revisions"]);
    let history = detail["revisions"].as_array().unwrap();
    assert_eq!(history.len(), 5);
    for snapshot in &history[1..] {
        assert_eq!(snapshot["contacts"], vendor["contacts"]);
        assert_eq!(snapshot["risk"], vendor["risk"]);
    }
}
