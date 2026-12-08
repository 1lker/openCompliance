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
    assert_eq!(after_attach["controls"], json!([created["control"]]));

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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn program_scope_search_and_kind_filter_page_past_first_page() {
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
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    // Seed 53 active entries so earliest entries fall past page 1 (PAGE_SIZE = 30) and
    // kind=system,environment spans 2 pages (35 matching entries).
    let early_name_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_scope_entries
             (workspace_id, kind, name, description, created_by_member_id, request_id)
         VALUES ($1, 'system', 'Legacy Billing Vault', 'Core ledger service', 'operator', 'seed-early-name')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let early_desc_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_scope_entries
             (workspace_id, kind, name, description, created_by_member_id, request_id)
         VALUES ($1, 'environment', 'EU Prod Cluster', 'Handles 100%_literal_match traffic', 'operator', 'seed-early-desc')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let wildcard_decoy_id: i64 = sqlx::query_scalar(
        "INSERT INTO program_scope_entries
             (workspace_id, kind, name, description, created_by_member_id, request_id)
         VALUES ($1, 'entity', 'Decoy Entity', 'Handles 100XliteralXmatch traffic', 'operator', 'seed-decoy')
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_scope_entries
             (workspace_id, kind, name, description, created_by_member_id, request_id)
         SELECT $1,
                CASE n % 3
                    WHEN 0 THEN 'system'::program_scope_kind
                    WHEN 1 THEN 'environment'::program_scope_kind
                    ELSE 'entity'::program_scope_kind
                END,
                'Scope entry ' || n,
                'Standard scope description ' || n,
                'operator',
                'seed-bulk-' || n
         FROM generate_series(1, 50) n",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Seed matching entries in workspace B to verify workspace isolation.
    sqlx::query(
        "INSERT INTO program_scope_entries
             (workspace_id, kind, name, description, created_by_member_id, request_id)
         VALUES ($1, 'system', 'Legacy Billing Vault', 'Handles 100%_literal_match traffic', 'operator', 'foreign-seed')",
    )
    .bind(&foreign_workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Put early_name_id in scope during 2025-01 and move early_desc_id's period after 2025-02.
    sqlx::query(
        "UPDATE program_scope_periods
         SET in_scope_from = DATE '2025-01-01'
         WHERE workspace_id = $1 AND scope_entry_id = $2",
    )
    .bind(&workspace)
    .bind(early_name_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE program_scope_periods
         SET in_scope_from = DATE '2025-03-01'
         WHERE workspace_id = $1 AND scope_entry_id = $2",
    )
    .bind(&workspace)
    .bind(early_desc_id)
    .execute(&pool)
    .await
    .unwrap();

    // Confirm earliest entries are past page 1.
    let (status, page1) = call(&app, PROGRAM_SCOPE, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    let page1_ids: Vec<String> = page1["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(page1_ids.len(), 30);
    assert!(page1["nextBefore"].is_string());
    assert!(!page1_ids.contains(&early_name_id.to_string()));
    assert!(!page1_ids.contains(&early_desc_id.to_string()));
    assert!(!page1_ids.contains(&wildcard_decoy_id.to_string()));

    // Whitespace-only search is ignored.
    let (status, blank_search) = call(
        &app,
        &format!("{PROGRAM_SCOPE}?search=%20%20"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{blank_search}");
    assert_eq!(blank_search["entries"].as_array().unwrap().len(), 30);

    // Search finds an entry past page 1 case-insensitively by name, without workspace B leakage.
    let (status, by_name) = call(
        &app,
        &format!("{PROGRAM_SCOPE}?search=%20billing%20vault%20"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_name}");
    let found_name: Vec<&str> = by_name["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    assert_eq!(found_name, vec![early_name_id.to_string().as_str()]);
    assert!(by_name["nextBefore"].is_null());

    // Search matches description literally (% and _ are NOT LIKE wildcards).
    let (status, by_literal) = call(
        &app,
        &format!("{PROGRAM_SCOPE}?search=100%25_LITERAL"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_literal}");
    let found_literal: Vec<&str> = by_literal["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    assert_eq!(found_literal, vec![early_desc_id.to_string().as_str()]);

    // Kind filter + cursor paging across multiple pages returns exact matching set without duplicates.
    // Expected count: early_name_id (system) + early_desc_id (environment) + 16 systems
    // (n%3==0 for 1..=50) + 17 environments (n%3==1 for 1..=50) = 35 (2 pages of PAGE_SIZE = 30).
    let mut collected_ids = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let uri = match &cursor {
            Some(before) => format!("{PROGRAM_SCOPE}?kind=system,environment&before={before}"),
            None => format!("{PROGRAM_SCOPE}?kind=system,environment"),
        };
        let (status, page) = call(&app, &uri, Some(&operator), None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        pages += 1;
        for entry in page["entries"].as_array().unwrap() {
            let kind = entry["kind"].as_str().unwrap();
            assert!(
                matches!(kind, "system" | "environment"),
                "unexpected kind {kind}"
            );
            collected_ids.push(entry["id"].as_str().unwrap().to_owned());
        }
        match page["nextBefore"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    let unique_ids: std::collections::BTreeSet<&String> = collected_ids.iter().collect();
    assert_eq!(pages, 2);
    assert_eq!(collected_ids.len(), 35);
    assert_eq!(unique_ids.len(), 35);
    assert!(collected_ids.contains(&early_name_id.to_string()));
    assert!(collected_ids.contains(&early_desc_id.to_string()));
    assert!(!collected_ids.contains(&wildcard_decoy_id.to_string()));

    // Period + search + kind compose together.
    let (status, in_period) = call(
        &app,
        &format!(
            "{PROGRAM_SCOPE}?periodFrom=2025-01-01&periodUntil=2025-02-01&search=billing&kind=system"
        ),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{in_period}");
    let in_period_ids: Vec<&str> = in_period["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    assert_eq!(in_period_ids, vec![early_name_id.to_string().as_str()]);

    // early_desc_id starts 2025-03-01 so it is excluded from [2025-01-01, 2025-02-01).
    let (status, outside_period) = call(
        &app,
        &format!(
            "{PROGRAM_SCOPE}?periodFrom=2025-01-01&periodUntil=2025-02-01&search=eu%20prod&kind=environment"
        ),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{outside_period}");
    assert_eq!(outside_period["entries"].as_array().unwrap().len(), 0);

    // Foreign workspace sees only its own entry when searching the shared term.
    let (status, foreign_only) = call(
        &app,
        &format!("{PROGRAM_SCOPE}?search=billing"),
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{foreign_only}");
    let foreign_entries = foreign_only["entries"].as_array().unwrap();
    assert_eq!(foreign_entries.len(), 1);
    assert_ne!(
        foreign_entries[0]["id"].as_str().unwrap(),
        early_name_id.to_string()
    );

    // Invalid inputs return 400.
    let invalid_response = (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}));
    for bad_query in [
        "search=%00",
        "search=bad%00text",
        "kind=",
        "kind=system,",
        "kind=,system",
        "kind=system,,entity",
        "kind=unknown",
        "unknownParam=1",
    ] {
        assert_eq!(
            call(
                &app,
                &format!("{PROGRAM_SCOPE}?{bad_query}"),
                Some(&operator),
                None
            )
            .await,
            invalid_response,
            "query {bad_query}"
        );
    }
}
