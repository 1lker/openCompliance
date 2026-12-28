use super::*;

const RISKS: &str = "/api/program/risks";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risk_reassessments_preserve_scoped_history_and_replay_original_revisions() {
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
    let recorder = sign_in(&pool, &app, &workspace, "recorder", Role::Operator).await;
    let editor = sign_in(&pool, &app, &workspace, "editor", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "old-owner", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "recorder", Role::Operator).await;

    let mut entry = json!({"workspaceId":workspace,"memberId":"recorder","requestId":"scope-1",
        "kind":"system","name":"Checkout","description":"Synthetic checkout system"});
    let (status, first_scope) = call(
        &app,
        "/api/program/scope",
        Some(&recorder),
        Some(entry.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first_scope}");
    entry["requestId"] = json!("scope-2");
    entry["name"] = json!("Ledger");
    let (status, second_scope) = call(
        &app,
        "/api/program/scope",
        Some(&recorder),
        Some(entry.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{second_scope}");
    entry["workspaceId"] = json!(foreign_workspace);
    let (status, foreign_scope) =
        call(&app, "/api/program/scope", Some(&foreign), Some(entry)).await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_scope}");

    let creation = json!({
        "workspaceId":workspace,"memberId":"recorder","requestId":"risk",
        "title":"Delayed settlement","riskStatement":"An outage could delay some payouts.","ownerMemberId":"old-owner",
        "scopeEntryIds":[first_scope["entry"]["id"]],"likelihood":"medium","impact":"high"
    });
    let (status, created) = call(&app, RISKS, Some(&recorder), Some(creation.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let first = &created["risk"];
    assert_eq!(first["revision"], 1);
    assert_eq!(first["revisedAt"], first["createdAt"]);
    assert_eq!(first["revisedByMemberId"], first["createdByMemberId"]);
    let id = first["id"].as_str().unwrap();
    let path = format!("{RISKS}/{id}/revisions");
    let (_, initial) = call(&app, &path, Some(&recorder), None).await;
    assert_eq!(initial["revisions"], json!([first]));

    let mut update = creation.clone();
    update["expectedRevision"] = json!(1);
    update["requestId"] = json!("reassess-1");
    update["ownerMemberId"] = json!("editor");
    update["scopeEntryIds"] = json!([second_scope["entry"]["id"]]);
    update["impact"] = json!("low");
    update["scenarios"] = json!([{
        "threat":"Outage","vulnerability":"Single provider","asset":"Payment gateway"
    }]);
    update["treatment"] =
        json!({"strategy":"mitigate","rationale":" Add a secondary settlement path. "});
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for (cookie, refused) in [(&reviewer, &wrong_role), (&foreign, &hidden)] {
        assert_eq!(call(&app, &path, Some(cookie), None).await, *refused);
        assert_eq!(
            call(&app, &path, Some(cookie), Some(update.clone())).await,
            *refused
        );
    }
    let mut denial = update.clone();
    denial["workspaceId"] = json!(foreign_workspace);
    assert_eq!(
        call(&app, &path, Some(&foreign), Some(denial)).await,
        hidden
    );
    let mut denial = update.clone();
    denial["scopeEntryIds"] = json!([foreign_scope["entry"]["id"]]);
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(denial)).await,
        hidden
    );
    let mut denial = update.clone();
    denial["ownerMemberId"] = json!("reviewer");
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(denial)).await,
        hidden
    );
    assert_eq!(
        call(&app, &path, Some(&editor), Some(update.clone())).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    let foreign_origin = Request::post(&path)
        .header(header::ORIGIN, "http://127.0.0.1:3111")
        .header(header::COOKIE, &recorder)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(update.to_string()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(foreign_origin).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    let mut extra = update.clone();
    extra["approval"] = json!("accepted");
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(extra)).await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error":"invalid_request","field":"approval","problem":"unknown"})
        )
    );

    let mut normalized = update.clone();
    normalized["scopeEntryIds"] = json!([second_scope["entry"]["id"], second_scope["entry"]["id"]]);
    normalized["treatment"]["rationale"] = json!("Add a secondary settlement path.");
    let (left, right) = tokio::join!(
        call(&app, &path, Some(&recorder), Some(update.clone())),
        call(&app, &path, Some(&recorder), Some(normalized.clone())),
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let second = &left.1["risk"];
    assert_eq!(second["revision"], 2);
    assert_eq!(first["scenarios"], json!([]));
    assert_eq!(second["scenarios"], update["scenarios"]);
    assert_eq!(second["ownerMemberId"], "editor");
    assert_eq!(second["impact"], "low");
    assert_eq!(
        second["scopeEntries"],
        json!([{"id":second_scope["entry"]["id"],"kind":"system","name":"Ledger"}])
    );
    assert_eq!(second["treatment"], normalized["treatment"]);
    assert_eq!(second["createdAt"], first["createdAt"]);
    assert_eq!(second["revisedByMemberId"], "recorder");

    let next = json!({"workspaceId":workspace,"memberId":"editor","requestId":"reassess-2",
        "expectedRevision":2,"title":"Payout delays","riskStatement":"Some payout timing remains uncertain.",
        "ownerMemberId":"recorder"});
    let mut competitor = next.clone();
    competitor["requestId"] = json!("competing-reassessment");
    let (left_next, right_next) = tokio::join!(
        call(&app, &path, Some(&editor), Some(next)),
        call(&app, &path, Some(&editor), Some(competitor)),
    );
    let third = match (left_next.0, right_next.0) {
        (StatusCode::CREATED, StatusCode::CONFLICT) => {
            assert_eq!(right_next.1, json!({"error":"revision_changed"}));
            left_next.1["risk"].clone()
        }
        (StatusCode::CONFLICT, StatusCode::CREATED) => {
            assert_eq!(left_next.1, json!({"error":"revision_changed"}));
            right_next.1["risk"].clone()
        }
        _ => panic!("expected one winner and one stale reassessment: {left_next:?} {right_next:?}"),
    };
    assert_eq!(third["revision"], 3);
    assert_eq!(third["scenarios"], second["scenarios"]);
    assert_eq!(third["createdByMemberId"], "recorder");
    assert_eq!(third["revisedByMemberId"], "editor");
    assert_eq!(third["scopeEntries"], json!([]));
    for field in ["likelihood", "impact", "treatment"] {
        assert!(third[field].is_null());
    }
    let (_, list) = call(&app, RISKS, Some(&recorder), None).await;
    assert_eq!(list["risks"], json!([third]));
    assert_eq!(
        call(&app, RISKS, Some(&recorder), Some(creation.clone())).await,
        (StatusCode::OK, created.clone())
    );
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(update.clone())).await,
        (StatusCode::OK, left.1.clone())
    );
    normalized["expectedRevision"] = json!(2);
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(normalized)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );

    // Each reassessment that wrote a revision is in Activity once, by the member who made it.
    // Replays and refusals add none.
    let (status, activity) = call(&app, "/api/workspace/activity", Some(&recorder), None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let mut revised_by: Vec<&str> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "risk_revised" && event["riskId"] == id)
        .map(|event| event["memberId"].as_str().unwrap())
        .collect();
    revised_by.sort_unstable();
    assert_eq!(revised_by, ["editor", "recorder"]);

    crate::members::codes::revoke(&pool, &workspace, "editor")
        .await
        .unwrap();
    let mut inactive = second.clone();
    inactive["ownerActive"] = json!(false);
    crate::people::mark_left(&mut inactive, "editor");
    let (_, history) = call(&app, &path, Some(&recorder), None).await;
    let mut expected = json!([third, inactive, first]);
    crate::people::mark_left(&mut expected, "editor");
    assert_eq!(history["revisions"], expected);
    let (status, replay) = call(&app, &path, Some(&recorder), Some(update.clone())).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["risk"], inactive);
    update["requestId"] = json!("inactive-owner");
    update["expectedRevision"] = json!(3);
    assert_eq!(
        call(&app, &path, Some(&recorder), Some(update)).await,
        hidden
    );

    sqlx::query(
        "INSERT INTO program_risk_revisions (workspace_id,risk_id,revision,title,risk_statement,owner_member_id,
             active_owner_member_id,revised_by_member_id,request_id)
         SELECT $1,$2,n,'Synthetic revision','Risk description','recorder','recorder','recorder','fixture-' || n
         FROM generate_series(4,33) n",
    )
    .bind(&workspace)
    .bind(id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (_, page) = call(&app, &path, Some(&recorder), None).await;
    assert_eq!(page["revisions"].as_array().unwrap().len(), 30);
    assert_eq!(page["revisions"][0]["revision"], 33);
    assert_eq!(page["nextBefore"], "4");
    let (_, older) = call(&app, &format!("{path}?before=4"), Some(&recorder), None).await;
    assert_eq!(older["revisions"], expected);
    assert!(older["nextBefore"].is_null());

    // The next revision lands exactly at midnight and must not leak into the previous day.
    let risk_id = id.parse::<i64>().unwrap();
    sqlx::query("UPDATE program_risks SET created_at='2020-01-01 23:59:59+00' WHERE workspace_id=$1 AND id=$2")
        .bind(&workspace)
        .bind(risk_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE program_risk_revisions SET revised_at='2020-01-02 00:00:00+00' WHERE workspace_id=$1 AND risk_id=$2 AND revision=2")
        .bind(&workspace)
        .bind(risk_id)
        .execute(&pool)
        .await
        .unwrap();
    let day = format!("{RISKS}/ratings?asOf=2020-01-01");
    let (status, past) = call(&app, &day, Some(&recorder), None).await;
    assert_eq!(status, StatusCode::OK, "{past}");
    assert_eq!(past["ratings"][0]["revision"], 1);
    assert_eq!(past["ratings"][0]["impactScore"], 5);
    let tomorrow = format!("{RISKS}/ratings?asOf=2020-01-02");
    let (_, changed) = call(&app, &tomorrow, Some(&recorder), None).await;
    assert_eq!(changed["ratings"][0]["impactScore"], 1);
    let (_, other) = call(&app, &day, Some(&foreign), None).await;
    assert_eq!(other["ratings"], json!([]));
    assert_eq!(call(&app, &day, Some(&reviewer), None).await, wrong_role);

    // An imported file adds new risks only. The risk above is found again by the title it had
    // before, and keeps its revisions.
    let (_, before) = call(&app, &path, Some(&recorder), None).await;
    let renamed = before["revisions"][0]["title"].as_str().unwrap();
    let file = json!({"workspaceId":workspace,"memberId":"recorder","defaultOwnerMemberId":"old-owner",
        "csv": format!("Title;Description;Owner;Likelihood;Impact;Treatment;Treatment plan\n\
            Lost laptop;\"A laptop;\nwith data is lost.\";recorder;Medium;4;Mitigate;Encrypt disks.\n\
            delayed settlement;Other words.;;;;;\n\
            {renamed};Other words.;;;;;\n\
            Key person;One person knows payroll.;reviewer;-1;;accept;\n\
            Late filing;A filing is late.;reviewer;;;;\n")});
    let preview = import_csv(&app, &format!("{RISKS}/import"), &recorder, &file, 2).await;
    assert_eq!(
        outcomes(&preview),
        ["new", "existing", "existing", "problem", "new"]
    );
    let wrong = &preview["rows"][3];
    assert_eq!(wrong["line"], 6);
    assert_eq!(wrong["problems"][0]["code"], "not_allowed");
    assert_eq!(wrong["problems"][1]["code"], "needs_other");
    // A reviewer cannot own a risk, so the default owner does.
    assert_eq!(preview["rows"][4]["owner"]["id"], "old-owner");
    assert_eq!(preview["rows"][4]["notes"][0]["code"], "owner_unknown");
    assert_eq!(call(&app, &path, Some(&recorder), None).await.1, before);
    let (_, found) = call(&app, &format!("{RISKS}?q=laptop"), Some(&recorder), None).await;
    let laptop = &found["risks"][0];
    assert_eq!(laptop["riskStatement"], "A laptop;\nwith data is lost.");
    assert_eq!(laptop["ownerMemberId"], "recorder");
    assert_eq!(laptop["likelihoodScore"], 3);
    assert_eq!(laptop["impactScore"], 4);
    assert_eq!(laptop["treatment"]["strategy"], "mitigate");

    // A downloaded file holds the filtered list, down to a cell of the matrix, and is a file the
    // import reads.
    let exported = format!("{RISKS}/export?separator=semicolon");
    let cell = |cell: &str| format!("{exported}&q=laptop&matrix={cell}");
    let some = export_csv(&app, &cell("inherent-3-4"), &recorder).await;
    assert!(
        some.contains("\r\nLost laptop;\"A laptop;\nwith data"),
        "{some}"
    );
    let none = export_csv(&app, &cell("unassessed"), &recorder).await;
    assert_eq!(none.lines().count(), 1, "{none}");
    let none = export_csv(&app, &exported, &foreign).await;
    assert_eq!(none.lines().count(), 1, "{none}");
    let mut file = file;
    file["csv"] = json!(export_csv(&app, &exported, &recorder).await);
    let import = format!("{RISKS}/import/preview");
    let (status, reread) = call(&app, &import, Some(&recorder), Some(file)).await;
    assert_eq!(status, StatusCode::OK, "{reread}");
    assert_eq!(outcomes(&reread), ["existing"; 3], "{reread}");

    // A review moves the date without a new revision; a reassessment that read the older date does not replace it.
    let mut dated = creation.clone();
    dated["requestId"] = json!("dated-risk");
    dated["ownerMemberId"] = json!("recorder");
    let (status, risk) = call(&app, RISKS, Some(&recorder), Some(dated.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{risk}");
    let risk_path = format!("{RISKS}/{}", risk["risk"]["id"].as_str().unwrap());
    let review = json!({"workspaceId":workspace,"memberId":"recorder","requestId":"dated-review",
        "expectedRevision":1,"kind":"reviewed","nextReviewOn":"2098-03-01"});
    let reviews = format!("{risk_path}/reviews");
    let (status, reviewed) = call(&app, &reviews, Some(&recorder), Some(review)).await;
    assert_eq!(status, StatusCode::OK, "{reviewed}");
    dated["expectedRevision"] = json!(1);
    dated["requestId"] = json!("dated-reassess");
    dated["nextReviewOn"] = json!("2099-01-01");
    dated["expectedNextReviewOn"] = Value::Null;
    let revisions = format!("{risk_path}/revisions");
    assert_eq!(
        call(&app, &revisions, Some(&recorder), Some(dated.clone())).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    dated["expectedNextReviewOn"] = json!("2098-03-01");
    for expected in [StatusCode::CREATED, StatusCode::OK] {
        let (status, saved) = call(&app, &revisions, Some(&recorder), Some(dated.clone())).await;
        assert_eq!(status, expected, "{saved}");
        assert_eq!(saved["risk"]["review"]["nextReviewOn"], "2099-01-01");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn risks_search_covers_older_pages_matches_statement_and_respects_read_scope() {
    use crate::capabilities::Preset;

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
    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator).await;
    let control_owner = sign_in(&pool, &app, &workspace, "owner-only", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("owner-only")
    .bind(&[Preset::ControlOwner][..])
    .execute(&pool)
    .await
    .unwrap();

    let mut oldest_id = String::new();
    for index in 0..31 {
        let (title, statement, owner) = if index == 0 {
            (
                "Legacy HSM Key Expiry",
                "Cryptographic signing key could expire before rotation.",
                "manager",
            )
        } else if index == 1 {
            (
                "Owner Scoped Risk",
                "Only visible to owner-only member and managers.",
                "owner-only",
            )
        } else {
            (
                "Routine operational risk",
                "Standard description.",
                "manager",
            )
        };
        let (status, created) = call(
            &app,
            RISKS,
            Some(&manager),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "manager",
                "requestId": format!("search-risk-{index}"),
                "title": title,
                "riskStatement": statement,
                "ownerMemberId": owner,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        if index == 0 {
            oldest_id = created["risk"]["id"].as_str().unwrap().to_owned();
        }
    }

    // Page 1 alone does not include the oldest risk.
    let (status, page1) = call(&app, RISKS, Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    assert_eq!(page1["risks"].as_array().unwrap().len(), 30);
    assert!(
        !page1["risks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == oldest_id)
    );

    // Server-side ?q= finds the risk on page 2 by title and by statement.
    let (status, by_title) =
        call(&app, &format!("{RISKS}?q=hsm%20key"), Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{by_title}");
    assert_eq!(by_title["risks"].as_array().unwrap().len(), 1);
    assert_eq!(by_title["risks"][0]["id"], oldest_id);

    let (status, by_statement) = call(
        &app,
        &format!("{RISKS}?q=cryptographic%20signing"),
        Some(&manager),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_statement}");
    assert_eq!(by_statement["risks"].as_array().unwrap().len(), 1);
    assert_eq!(by_statement["risks"][0]["id"], oldest_id);

    // ControlOwner cannot search risks they do not own, but can find their own.
    let (status, hidden) = call(&app, &format!("{RISKS}?q=hsm"), Some(&control_owner), None).await;
    assert_eq!(status, StatusCode::OK, "{hidden}");
    assert_eq!(hidden["risks"], json!([]));
    let file = export_csv(&app, &format!("{RISKS}/export?status=open"), &control_owner).await;
    assert!(!file.to_lowercase().contains("hsm"), "{file}");
    assert!(file.contains("Owner Scoped Risk"), "{file}");

    let (status, own) = call(
        &app,
        &format!("{RISKS}?q=owner%20scoped"),
        Some(&control_owner),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{own}");
    assert_eq!(own["risks"].as_array().unwrap().len(), 1);

    // Invalid ?q= returns 400.
    let too_long = "a".repeat(161);
    let (status, _) = call(&app, &format!("{RISKS}?q={too_long}"), Some(&manager), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(&app, &format!("{RISKS}?q=bad%00text"), Some(&manager), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bulk_reassign_risk_owners_revises_selected_preserves_scope_replays_and_enforces_access() {
    use crate::capabilities::Preset;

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
    let manager = sign_in(&pool, &app, &workspace, "manager", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;
    sign_in(&pool, &app, &workspace, "bob", Role::Operator).await;
    let control_owner = sign_in(&pool, &app, &workspace, "owner-only", Role::Operator).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("owner-only")
    .bind(&[Preset::ControlOwner][..])
    .execute(&pool)
    .await
    .unwrap();
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &other_workspace, "foreign", Role::Operator).await;

    let (status, scope) = call(
        &app,
        "/api/program/scope",
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "bulk-risk-scope",
            "kind": "system",
            "name": "Billing",
            "description": "Billing service",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scope}");
    let scope_id = scope["entry"]["id"].as_str().unwrap().to_owned();

    let (status, r1) = call(
        &app,
        RISKS,
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "bulk-risk-1",
            "title": "Risk One",
            "riskStatement": "First risk statement.",
            "ownerMemberId": "alice",
            "scopeEntryIds": [&scope_id],
            "likelihood": "medium",
            "impact": "high",
            "treatment": {"strategy": "mitigate", "rationale": "Automated alerting."},
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r1}");
    let risk1 = r1["risk"]["id"].as_str().unwrap().to_owned();

    let (status, r2) = call(
        &app,
        RISKS,
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "bulk-risk-2",
            "title": "Risk Two",
            "riskStatement": "Already owned by Bob.",
            "ownerMemberId": "bob",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{r2}");
    let risk2 = r2["risk"]["id"].as_str().unwrap().to_owned();

    let (status, rf) = call(
        &app,
        RISKS,
        Some(&foreign),
        Some(json!({
            "workspaceId": other_workspace,
            "memberId": "foreign",
            "requestId": "bulk-risk-f",
            "title": "Foreign Risk",
            "riskStatement": "Other workspace.",
            "ownerMemberId": "foreign",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rf}");
    let foreign_risk = rf["risk"]["id"].as_str().unwrap().to_owned();

    const REASSIGN: &str = "/api/program/risks/reassign-owner";

    // Members without program_management are refused with 403.
    for (member, cookie) in [("owner-only", &control_owner), ("reviewer", &reviewer)] {
        let (status, body) = call(
            &app,
            REASSIGN,
            Some(cookie),
            Some(json!({
                "workspaceId": workspace,
                "memberId": member,
                "requestId": "denied-1",
                "riskIds": [&risk1],
                "ownerMemberId": "bob",
            })),
        )
        .await;
        assert_eq!(
            (status, body),
            (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}))
        );
    }

    // Foreign workspace risk returns byte-identical 404 as missing risk and leaves risk1 unchanged.
    let foreign_ans = call(
        &app,
        REASSIGN,
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "foreign-try",
            "riskIds": [&risk1, &foreign_risk],
            "ownerMemberId": "bob",
        })),
    )
    .await;
    let missing_ans = call(
        &app,
        REASSIGN,
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "missing-try",
            "riskIds": [&risk1, "999999999"],
            "ownerMemberId": "bob",
        })),
    )
    .await;
    assert_eq!(
        foreign_ans,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );
    assert_eq!(foreign_ans, missing_ans);

    // Valid bulk reassignment creates revision 2 on risk1 and skips risk2.
    let batch = json!({
        "workspaceId": workspace,
        "memberId": "manager",
        "requestId": "reassign-batch-1",
        "riskIds": [&risk1, &risk2],
        "ownerMemberId": "bob",
    });
    let (status, outcome) = call(&app, REASSIGN, Some(&manager), Some(batch.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{outcome}");
    assert_eq!(outcome["updated"], json!([{"id": risk1, "revision": 2}]));
    assert_eq!(
        outcome["skipped"],
        json!([{"id": risk2, "reason": "unchanged"}])
    );

    // Exact retry returns 200 with identical outcome and creates no revision 3.
    let (status, replay) = call(&app, REASSIGN, Some(&manager), Some(batch)).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay, outcome);

    // Reusing requestId with different owner returns 409 request_id_reused.
    let (status, conflict) = call(
        &app,
        REASSIGN,
        Some(&manager),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "manager",
            "requestId": "reassign-batch-1",
            "riskIds": [&risk1, &risk2],
            "ownerMemberId": "alice",
        })),
    )
    .await;
    assert_eq!(
        (status, conflict),
        (StatusCode::CONFLICT, json!({"error": "request_id_reused"}))
    );

    // Risk 1 is now at revision 2 owned by Bob with scope entries and treatment preserved.
    let (status, updated) = call(&app, &format!("{RISKS}/{risk1}"), Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["risk"]["revision"], 2);
    assert_eq!(updated["risk"]["ownerMemberId"], "bob");
    assert_eq!(updated["risk"]["scopeEntries"].as_array().unwrap().len(), 1);
    assert_eq!(updated["risk"]["scopeEntries"][0]["id"], scope_id);
    assert_eq!(updated["risk"]["treatment"]["strategy"], "mitigate");

    // The moved risk has one Activity entry, by the manager, naming it; the skipped one has none.
    let (status, activity) = call(&app, "/api/workspace/activity", Some(&manager), None).await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let revised: Vec<(String, String, String)> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "risk_revised")
        .map(|event| {
            (
                event["riskId"].as_str().unwrap().to_owned(),
                event["riskTitle"].as_str().unwrap().to_owned(),
                event["memberId"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        revised,
        vec![(
            risk1.clone(),
            updated["risk"]["title"].as_str().unwrap().to_owned(),
            "manager".to_owned()
        )]
    );
}
