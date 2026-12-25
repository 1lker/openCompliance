use super::*;

const STATEMENTS: &str = "/api/program/applicability-statements";

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn statements_retain_explicit_control_history_and_bounded_private_pages() {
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
    let peer = sign_in(&pool, &app, &workspace, "peer", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let mut definition = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"control","title":"Initial controls",
        "objective":"Review releases before deployment.","scope":"Original scope","ownerMemberId":"operator",
        "applicability":"applicable","nextReviewOn":"2027-03-01"
    });
    let (status, base) = call(&app, CONTROLS, Some(&operator), Some(definition.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{base}");
    let control_id = base["control"]["id"].as_str().unwrap();
    let control_path = format!("{CONTROLS}/{control_id}/revisions");
    let mut foreign_definition = definition.clone();
    foreign_definition["workspaceId"] = json!(foreign_workspace);
    let (status, foreign_control) =
        call(&app, CONTROLS, Some(&foreign), Some(foreign_definition)).await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_control}");
    definition["requestId"] = json!("second");
    definition["expectedRevision"] = json!(1);
    definition["title"] = json!("Historical release approval");
    definition["scope"] = json!("Earlier release path");
    definition["applicability"] = json!("excluded");
    definition["applicabilityRationale"] =
        json!("The earlier service did not deploy to production.");
    let (status, historical) = call(
        &app,
        &control_path,
        Some(&operator),
        Some(definition.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{historical}");
    definition["requestId"] = json!("third");
    definition["expectedRevision"] = json!(2);
    definition["title"] = json!("Current release approval");
    definition["scope"] = json!("Current release path");
    definition["applicability"] = json!("applicable");
    definition["applicabilityRationale"] = Value::Null;
    let (status, current) = call(
        &app,
        &control_path,
        Some(&operator),
        Some(definition.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{current}");

    // A live mapping on revision 3 does not belong to the selected revision 2.
    sqlx::query("INSERT INTO control_framework_references
        (workspace_id,control_id,control_revision,framework,edition,reference_code,mapped_by_member_id)
        VALUES ($1,$2,3,'soc2','2017','CC6.1','operator')")
        .bind(&workspace).bind(control_id.parse::<i64>().unwrap()).execute(&pool).await.unwrap();
    let mut control_ids = sqlx::query_scalar::<_,i64>(
        "INSERT INTO program_controls (workspace_id,title,objective,scope,owner_member_id,applicability,
             next_review_on,created_by_member_id,request_id)
         SELECT $1,'Fixture ' || n,'Check readiness','Synthetic scope','operator','applicable',
                '2027-03-01','operator','statement-fixture-' || n FROM generate_series(1,259) n RETURNING id",
    )
    .bind(&workspace).fetch_all(&pool).await.unwrap();
    control_ids.sort_unstable();
    let selected = json!({"controlId":control_id,"controlRevision":2,"rationale":"  Confirm scope with the release owner. ",
        "implementationStatus":"in_progress"});
    let mut entries = vec![selected.clone()];
    entries.extend(control_ids.iter().take(92).map(|id| {
        json!({
            "controlId":id.to_string(),"controlRevision":1,"rationale":"x".repeat(400),
            "implementationStatus":"implemented"
        })
    }));
    let original = json!({"workspaceId":workspace,"memberId":"operator","requestId":"annual-review",
        "title":"  Annual applicability statement ","entries":entries});
    assert!(original.to_string().len() > 32 * 1024);
    let mut small = original.clone();
    small["entries"] = json!([selected]);
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for cookie in [&reviewer, &tester] {
        assert_eq!(call(&app, STATEMENTS, Some(cookie), None).await, wrong_role);
        assert_eq!(
            call(&app, STATEMENTS, Some(cookie), Some(small.clone())).await,
            wrong_role
        );
    }
    assert_eq!(
        call(&app, STATEMENTS, Some(&foreign), Some(small.clone())).await,
        hidden
    );
    assert_eq!(
        call(&app, STATEMENTS, Some(&peer), Some(small.clone())).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    for (entries, reason) in [
        (json!([]), "statement_entries_required"),
        (
            json!([selected, {"controlId":control_id,"controlRevision":1}]),
            "duplicate_control",
        ),
        (
            json!([{"controlId":control_id,"controlRevision":2,"implementationStatus":"passed"}]),
            "invalid_request",
        ),
    ] {
        let mut invalid = small.clone();
        invalid["entries"] = entries;
        assert_eq!(
            call(&app, STATEMENTS, Some(&operator), Some(invalid)).await,
            (StatusCode::BAD_REQUEST, json!({"error":reason}))
        );
    }
    for invalid_entry in [
        json!({"controlId":foreign_control["control"]["id"],"controlRevision":1}),
        json!({"controlId":control_id,"controlRevision":50}),
    ] {
        let mut unavailable = small.clone();
        unavailable["entries"] = if invalid_entry["controlId"] == control_id {
            json!([invalid_entry])
        } else {
            json!([selected, invalid_entry])
        };
        assert_eq!(
            call(&app, STATEMENTS, Some(&operator), Some(unavailable)).await,
            hidden
        );
    }
    let (_, empty) = call(&app, STATEMENTS, Some(&operator), None).await;
    assert_eq!(empty["statements"], json!([]));

    let mut canonical = original.clone();
    canonical["title"] = json!("Annual applicability statement");
    let canonical_entries = canonical["entries"].as_array_mut().unwrap();
    canonical_entries[0]["rationale"] = json!("Confirm scope with the release owner.");
    canonical_entries.reverse();
    let (left, right) = tokio::join!(
        call(&app, STATEMENTS, Some(&operator), Some(original.clone())),
        call(&app, STATEMENTS, Some(&operator), Some(canonical.clone())),
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let statement = &left.1["statement"];
    assert_eq!(statement["entryCount"], 93);
    assert_eq!(statement["title"], canonical["title"]);
    assert_eq!(statement["createdByMemberId"], "operator");
    let id = statement["id"].as_str().unwrap();
    let detail = format!("{STATEMENTS}/{id}");
    for (cookie, refused) in [
        (&reviewer, &wrong_role),
        (&tester, &wrong_role),
        (&foreign, &hidden),
    ] {
        assert_eq!(call(&app, &detail, Some(cookie), None).await, *refused);
    }
    let mut changed = canonical.clone();
    changed["entries"][0]["implementationStatus"] = json!("not_implemented");
    assert_eq!(
        call(&app, STATEMENTS, Some(&operator), Some(changed)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );

    definition["requestId"] = json!("fourth");
    definition["expectedRevision"] = json!(3);
    definition["title"] = json!("Later renamed control");
    let (status, renamed) = call(&app, &control_path, Some(&operator), Some(definition)).await;
    assert_eq!(status, StatusCode::CREATED, "{renamed}");
    assert_eq!(
        call(&app, STATEMENTS, Some(&operator), Some(canonical)).await,
        (StatusCode::OK, left.1.clone())
    );
    let mut url = detail.clone();
    let mut found = Vec::new();
    for expected_count in [30, 30, 30, 3] {
        let (status, page) = call(&app, &url, Some(&operator), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert_eq!(&page["statement"], statement);
        // Every page counts the whole statement, each control at the revision the statement pins.
        assert_eq!(
            page["standing"],
            json!({"excluded":1,"implemented":92,"inProgress":0,"notImplemented":0,"notRecorded":0})
        );
        let retrieved = page["entries"].as_array().unwrap();
        assert_eq!(retrieved.len(), expected_count);
        found.extend(retrieved.iter().cloned());
        if let Some(before) = page["nextBefore"].as_str() {
            assert_eq!(retrieved.last().unwrap()["controlId"], before);
            url = format!("{detail}?before={before}");
        } else {
            assert_eq!(expected_count, 3);
        }
    }
    let ids: Vec<_> = found
        .iter()
        .map(|entry| entry["controlId"].as_str().unwrap().parse::<i64>().unwrap())
        .collect();
    let expected: Vec<_> = control_ids
        .iter()
        .take(92)
        .rev()
        .copied()
        .chain(std::iter::once(control_id.parse().unwrap()))
        .collect();
    assert_eq!(ids, expected);
    assert_eq!(
        found.last().unwrap(),
        &json!({"controlId":control_id,"controlRevision":2,"frameworkCitations":[],
        "controlTitle":historical["control"]["title"],"controlScope":historical["control"]["scope"],
        "applicability":"excluded","controlApplicabilityRationale":historical["control"]["applicabilityRationale"],
        "rationale":"Confirm scope with the release owner.","implementationStatus":"in_progress"})
    );
    assert_eq!(found[0]["applicability"], "applicable");
    assert!(found[0]["controlApplicabilityRationale"].is_null());

    let mut peer_statement = small.clone();
    peer_statement["memberId"] = json!("peer");
    let (status, peer_created) = call(&app, STATEMENTS, Some(&peer), Some(peer_statement)).await;
    assert_eq!(status, StatusCode::CREATED, "{peer_created}");
    assert_ne!(&peer_created["statement"], statement);
    let mut foreign_statement = small.clone();
    foreign_statement["workspaceId"] = json!(foreign_workspace);
    foreign_statement["entries"] =
        json!([{"controlId":foreign_control["control"]["id"],"controlRevision":1}]);
    let (status, foreign_created) =
        call(&app, STATEMENTS, Some(&foreign), Some(foreign_statement)).await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_created}");
    let (_, foreign_list) = call(&app, STATEMENTS, Some(&foreign), None).await;
    assert_eq!(
        foreign_list["statements"],
        json!([foreign_created["statement"]])
    );
    let foreign_url = format!(
        "{STATEMENTS}/{}",
        foreign_created["statement"]["id"].as_str().unwrap()
    );
    let (_, optional) = call(&app, &foreign_url, Some(&foreign), None).await;
    assert!(optional["entries"][0]["rationale"].is_null());
    assert!(optional["entries"][0]["implementationStatus"].is_null());

    let mut large = small.clone();
    large["requestId"] = json!("more-than-250-controls");
    large["entries"]
        .as_array_mut()
        .unwrap()
        .extend(control_ids.iter().map(|id| {
            json!({
                "controlId":id.to_string(),"controlRevision":1,"rationale":"\u{10437}".repeat(1000)
            })
        }));
    let (status, large_statement) =
        call(&app, STATEMENTS, Some(&operator), Some(large.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{large_statement}");
    assert_eq!(large_statement["statement"]["entryCount"], 260);
    assert_eq!(
        call(&app, STATEMENTS, Some(&operator), Some(large)).await,
        (StatusCode::OK, large_statement)
    );

    // Requests exceeding the 3 MiB body limit are refused without recording a statement.
    let mut oversized = small;
    let change = json!({"controlId":control_id,"expectedRevision":4,"applicability":"excluded",
        "applicabilityRationale":"Retired service"});
    oversized["applicabilityChanges"] = json!([change]);
    oversized["requestId"] = json!("oversized-body");
    oversized["entries"] = json!(vec![
        json!({"controlId":control_id,"controlRevision":2,"rationale":"x".repeat(1000)});
        3200
    ]);
    assert!(oversized.to_string().len() > crate::limits::BODY_LIMIT_3M);
    assert_eq!(
        call(&app, STATEMENTS, Some(&operator), Some(oversized)).await,
        (
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"error":"applicability_statement_too_large"})
        )
    );

    sqlx::query(
        "WITH fixtures AS (
             INSERT INTO program_applicability_statements (workspace_id,title,created_by_member_id,request_id)
             SELECT $1,'List fixture','operator','list-fixture-' || n FROM generate_series(1,28) n RETURNING id
         ) INSERT INTO applicability_statement_entries (workspace_id,statement_id,control_id,control_revision)
           SELECT $1,fixtures.id,$2,1 FROM fixtures",
    )
    .bind(&workspace).bind(control_id.parse::<i64>().unwrap()).execute(&pool).await.unwrap();
    let (_, page) = call(&app, STATEMENTS, Some(&operator), None).await;
    assert_eq!(page["statements"].as_array().unwrap().len(), 30);
    let before = page["nextBefore"].as_str().unwrap();
    let (_, earlier) = call(
        &app,
        &format!("{STATEMENTS}?before={before}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(earlier["statements"], json!([statement]));
    assert!(earlier["nextBefore"].is_null());
    let counts: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM checks WHERE workspace_id=$1),
                (SELECT count(*) FROM review_dispositions WHERE workspace_id=$1),
                (SELECT count(*) FROM program_risks WHERE workspace_id=$1)",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(counts, (0, 0, 0));

    // The refused request left revision 4 current. A retry of the combined write pins 5 just once.
    let mut combined = json!({"workspaceId":workspace,"memberId":"operator","requestId":"combined",
        "title":"Current scope","entries":[{"controlId":control_id,"controlRevision":4}],
        "applicabilityChanges":[change]});
    let mut stale = combined.clone();
    stale["applicabilityChanges"][0]["expectedRevision"] = json!(3);
    assert_eq!(
        call(&app, STATEMENTS, Some(&operator), Some(stale)).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    let (status, saved) = call(&app, STATEMENTS, Some(&operator), Some(combined.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let (status, replay) = call(&app, STATEMENTS, Some(&operator), Some(combined.clone())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(saved, replay);
    let path = format!(
        "{STATEMENTS}/{}",
        saved["statement"]["id"].as_str().unwrap()
    );
    let (_, detail) = call(&app, &path, Some(&operator), None).await;
    assert_eq!(detail["entries"][0]["controlRevision"], 5);
    assert_eq!(detail["entries"][0]["applicability"], "excluded");
    combined["applicabilityChanges"][0]["applicabilityRationale"] = json!("Different reason");
    assert_eq!(
        call(&app, STATEMENTS, Some(&operator), Some(combined))
            .await
            .0,
        StatusCode::CONFLICT
    );
}
