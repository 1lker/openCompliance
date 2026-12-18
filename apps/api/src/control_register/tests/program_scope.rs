use super::*;

const PROGRAM_SCOPE: &str = "/api/program/scope";

/// The entry fields a scope assignment embeds, without register status and counts.
fn base(entry: &Value) -> Value {
    let fields = [
        "id",
        "kind",
        "name",
        "description",
        "createdAt",
        "createdByMemberId",
    ];
    Value::Object(
        fields
            .into_iter()
            .map(|field| (field.to_owned(), entry[field].clone()))
            .collect(),
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn program_scope_entries_and_assignments_are_private_and_preserve_revision_history() {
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
    let alternate = sign_in(&pool, &app, &workspace, "alternate", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let mut system = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"scope-entry",
        "kind":"system","name":"  Checkout  ","description":"  Transaction logging and payment capture.\n"
    });
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let invalid = (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}));
    assert_eq!(
        call(&app, PROGRAM_SCOPE, None, None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error":"sign_in_required"})
        )
    );
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for cookie in [&reviewer, &tester] {
        assert_eq!(
            call(&app, PROGRAM_SCOPE, Some(cookie), None).await,
            wrong_role
        );
        assert_eq!(
            call(&app, PROGRAM_SCOPE, Some(cookie), Some(system.clone())).await,
            wrong_role
        );
    }
    assert_eq!(
        call(&app, PROGRAM_SCOPE, Some(&foreign), Some(system.clone())).await,
        hidden
    );
    assert_eq!(
        call(&app, PROGRAM_SCOPE, Some(&alternate), Some(system.clone())).await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"session_binding_mismatch"})
        )
    );
    for (field, value) in [
        ("kind", json!("control")),
        ("requestId", json!("Bad Request")),
        ("name", json!(" ")),
        ("description", json!("a".repeat(1001))),
    ] {
        let mut bad = system.clone();
        bad[field] = value;
        assert_eq!(
            call(&app, PROGRAM_SCOPE, Some(&operator), Some(bad)).await,
            invalid
        );
    }

    let mut normalized = system.clone();
    normalized["name"] = json!("Checkout");
    normalized["description"] = json!("Transaction logging and payment capture.");
    let (left, right) = tokio::join!(
        call(&app, PROGRAM_SCOPE, Some(&operator), Some(system.clone())),
        call(
            &app,
            PROGRAM_SCOPE,
            Some(&operator),
            Some(normalized.clone())
        ),
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    assert_eq!(left.1, right.1);
    let original = base(&left.1["entry"]);
    assert_eq!(original["name"], normalized["name"]);
    assert_eq!(original["description"], normalized["description"]);
    assert_eq!(original["createdByMemberId"], "operator");
    assert!(DateTime::parse_from_rfc3339(original["createdAt"].as_str().unwrap()).is_ok());
    system["description"] = json!("Changed description");
    assert_eq!(
        call(&app, PROGRAM_SCOPE, Some(&operator), Some(system)).await,
        (StatusCode::CONFLICT, json!({"error":"request_id_reused"}))
    );
    let mut separate = normalized;
    separate["memberId"] = json!("alternate");
    let (status, duplicate_name) = call(
        &app,
        PROGRAM_SCOPE,
        Some(&alternate),
        Some(separate.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{duplicate_name}");
    assert_ne!(duplicate_name["entry"]["id"], original["id"]);
    assert_eq!(duplicate_name["entry"]["name"], original["name"]);
    assert_eq!(duplicate_name["entry"]["createdByMemberId"], "alternate");
    separate["workspaceId"] = json!(foreign_workspace);
    separate["memberId"] = json!("operator");
    let (status, foreign_entry) = call(&app, PROGRAM_SCOPE, Some(&foreign), Some(separate)).await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_entry}");

    let mut definition = json!({
        "workspaceId":workspace,"memberId":"operator","requestId":"definition",
        "title":"Change approval","objective":"Review changes before deployment.",
        "scope":"Existing free-form program scope","ownerMemberId":"operator","applicability":"applicable",
        "nextReviewOn":"2027-03-01"
    });
    let (status, created) = call(&app, CONTROLS, Some(&operator), Some(definition.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["control"]["id"].as_str().unwrap();
    let links = format!("{CONTROLS}/{id}/scope-links");
    let mut assignment = json!({
        "workspaceId":workspace,"memberId":"operator","expectedRevision":1,"scopeEntryId":original["id"]
    });
    for (cookie, refused) in [
        (&reviewer, &wrong_role),
        (&tester, &wrong_role),
        (&foreign, &hidden),
    ] {
        assert_eq!(call(&app, &links, Some(cookie), None).await, *refused);
        assert_eq!(
            call(&app, &links, Some(cookie), Some(assignment.clone())).await,
            *refused
        );
    }
    let mut wrong_scope = assignment.clone();
    wrong_scope["scopeEntryId"] = foreign_entry["entry"]["id"].clone();
    assert_eq!(
        call(&app, &links, Some(&operator), Some(wrong_scope.clone())).await,
        hidden
    );
    wrong_scope["workspaceId"] = json!(foreign_workspace);
    assert_eq!(
        call(&app, &links, Some(&foreign), Some(wrong_scope)).await,
        hidden
    );
    let (created_link, replay) = tokio::join!(
        call(&app, &links, Some(&operator), Some(assignment.clone())),
        call(&app, &links, Some(&operator), Some(assignment.clone())),
    );
    assert!(
        matches!(
            (created_link.0, replay.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{created_link:?} {replay:?}"
    );
    assert_eq!(created_link.1, replay.1);
    let historical = created_link.1["link"].clone();
    assert_eq!(historical["scopeEntry"], original);
    assert_eq!(historical["controlRevision"], 1);
    assert_eq!(historical["linkedByMemberId"], "operator");
    let (_, after_attach) = call(&app, CONTROLS, Some(&operator), None).await;
    let mut expected_after_attach = created["control"].clone();
    expected_after_attach["sectionCounts"]["scopeEntries"] = json!(1);
    assert_eq!(after_attach["controls"], json!([expected_after_attach]));

    definition["requestId"] = json!("edit");
    definition["expectedRevision"] = json!(1);
    definition["scope"] = json!("Edited free-form program scope");
    let revisions = format!("{CONTROLS}/{id}/revisions");
    let (status, second) = call(&app, &revisions, Some(&operator), Some(definition)).await;
    assert_eq!(status, StatusCode::CREATED, "{second}");
    assert_eq!(second["control"]["revision"], 2);
    assert_eq!(
        call(&app, &links, Some(&operator), Some(assignment.clone())).await,
        (StatusCode::OK, created_link.1)
    );
    let mut stale = assignment.clone();
    stale["scopeEntryId"] = duplicate_name["entry"]["id"].clone();
    assert_eq!(
        call(&app, &links, Some(&operator), Some(stale)).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );

    sqlx::query(
        "INSERT INTO program_scope_entries (workspace_id,kind,name,description,created_by_member_id,request_id)
         SELECT $1, CASE WHEN n%2=0 THEN 'environment'::program_scope_kind ELSE 'entity'::program_scope_kind END,
                'Scope fixture ' || n,'Synthetic scope description','operator','seed-' || n
         FROM generate_series(1,29) n",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, page) = call(&app, PROGRAM_SCOPE, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let entries = page["entries"].as_array().unwrap();
    let before = page["nextBefore"].as_str().unwrap();
    assert_eq!(entries.len(), 30);
    assert_eq!(entries.last().unwrap()["id"], before);
    assert_eq!(entries[0]["kind"], "entity");
    assert_eq!(entries[1]["kind"], "environment");
    let before_entries = format!("{PROGRAM_SCOPE}?before={before}");
    let (_, older) = call(&app, &before_entries, Some(&operator), None).await;
    let older_entries: Vec<Value> = older["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(base)
        .collect();
    assert_eq!(older_entries, vec![original.clone()]);
    assert!(older["nextBefore"].is_null());
    for path in [PROGRAM_SCOPE, &before_entries] {
        let (status, isolated) = call(&app, path, Some(&foreign), None).await;
        assert_eq!(status, StatusCode::OK, "{isolated}");
        assert!(
            isolated["entries"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry == &foreign_entry["entry"])
        );
    }

    assignment["expectedRevision"] = json!(2);
    for entry in entries.iter().take(29).chain(std::iter::once(&original)) {
        assignment["scopeEntryId"] = entry["id"].clone();
        let (status, saved) = call(&app, &links, Some(&operator), Some(assignment.clone())).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["link"]["scopeEntry"], base(entry));
        assert_eq!(saved["link"]["controlRevision"], 2);
    }
    let (_, newest) = call(&app, &links, Some(&operator), None).await;
    let current_links = newest["links"].as_array().unwrap();
    let before = newest["nextBefore"].as_str().unwrap();
    assert_eq!(current_links.len(), 30);
    assert_eq!(current_links.last().unwrap()["id"], before);
    assert_eq!(current_links[0]["scopeEntry"], original);
    assert_ne!(current_links[0]["id"], historical["id"]);
    let (_, older) = call(
        &app,
        &format!("{links}?before={before}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(older["links"], json!([historical]));
    assert!(older["nextBefore"].is_null());
}
