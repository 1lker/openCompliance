use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::capabilities::Preset;

const PROGRAM_SCOPE: &str = "/api/program/scope";
const ACTIVITY: &str = "/api/workspace/activity";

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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn program_scope_search_and_kind_filter_page_past_first_page() {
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

async fn create_scope(app: &Router, cookie: &str, payload: Value) -> (String, String, Value) {
    let (status, created) = call(app, PROGRAM_SCOPE, Some(cookie), Some(payload)).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let entry = created["entry"].clone();
    let id = entry["id"].as_str().unwrap().to_owned();
    let period_id = entry["latestPeriodId"].as_str().unwrap().to_owned();
    (id, period_id, entry)
}

async fn retire_scope(app: &Router, cookie: &str, id: &str, payload: Value) -> Value {
    let uri = format!("{PROGRAM_SCOPE}/{id}/retirement");
    let (status, retired) = call(app, &uri, Some(cookie), Some(payload)).await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");
    retired["entry"].clone()
}

async fn walk_scope(app: &Router, cookie: &str, query: Option<&str>) -> (usize, Vec<Value>) {
    let mut collected = Vec::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let uri = match (query, &cursor) {
            (Some(q), Some(before)) => format!("{PROGRAM_SCOPE}?{q}&before={before}"),
            (Some(q), None) => format!("{PROGRAM_SCOPE}?{q}"),
            (None, Some(before)) => format!("{PROGRAM_SCOPE}?before={before}"),
            (None, None) => PROGRAM_SCOPE.to_owned(),
        };
        let (status, page) = call(app, &uri, Some(cookie), None).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {page}");
        pages += 1;
        let entries = page["entries"].as_array().unwrap();
        collected.extend_from_slice(entries);
        if page["nextBefore"].is_null() {
            break;
        }
        let next = page["nextBefore"].as_str().unwrap();
        assert_eq!(entries.len(), PAGE_SIZE, "{uri}: {page}");
        assert_eq!(entries.last().unwrap()["id"].as_str(), Some(next));
        cursor = Some(next.to_owned());
    }
    (pages, collected)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn program_scope_status_all_pages_active_and_retired_for_activity_filtering() {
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
    let admin_only = sign_in(&pool, &app, &workspace, "admin-only", Role::Operator).await;
    let admin_presets: &[Preset] = &[Preset::Administrator];
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&workspace)
    .bind("admin-only")
    .bind(admin_presets)
    .execute(&pool)
    .await
    .unwrap();
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    let all_uri = format!("{PROGRAM_SCOPE}?status=all");
    let unauthenticated = (
        StatusCode::UNAUTHORIZED,
        json!({"error": "sign_in_required"}),
    );
    assert_eq!(call(&app, &all_uri, None, None).await, unauthenticated);
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for cookie in [&reviewer, &tester, &participant, &admin_only] {
        let response = call(&app, &all_uri, Some(cookie), None).await;
        assert_eq!(response, wrong_role);
    }

    let today: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let past_start = today - chrono::Days::new(90);
    let past_corrected_1 = today - chrono::Days::new(120);
    let past_corrected_2 = today - chrono::Days::new(150);
    let past_retire = today - chrono::Days::new(10);
    let future_day = today + chrono::Days::new(30);
    let next_review = today + chrono::Days::new(90);

    // 1. Older retired scope entry (sits on page 2 of status=all) with two first-day corrections.
    let (older_retired_id, older_retired_period, older_retired_created) = create_scope(
        &app,
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "status-all-older-retired",
            "kind": "system",
            "name": "Legacy Payroll Ledger",
            "description": "Retired payroll system; batch-mix-30",
            "inScopeFrom": past_start,
        }),
    )
    .await;
    assert_eq!(older_retired_created["status"], "active");
    let older_retired = retire_scope(
        &app,
        &operator,
        &older_retired_id,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "retire-older-retired",
            "periodId": older_retired_period,
            "retiredOn": past_retire,
            "reason": "Payroll system decommissioned.",
        }),
    )
    .await;
    assert_eq!(older_retired["status"], "retired");

    let first_day_path = format!("{PROGRAM_SCOPE}/{older_retired_id}/first-day");
    let (status, corrected_1) = call(
        &app,
        &first_day_path,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "fix-older-retired-1",
            "periodId": older_retired_period,
            "expectedInScopeFrom": past_start,
            "inScopeFrom": past_corrected_1,
            "reason": "Payroll ledger went live earlier.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{corrected_1}");
    assert_eq!(corrected_1["entry"]["status"], "retired");
    let (status, corrected_2) = call(
        &app,
        &first_day_path,
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "fix-older-retired-2",
            "periodId": older_retired_period,
            "expectedInScopeFrom": past_corrected_1,
            "inScopeFrom": past_corrected_2,
            "reason": "Original payroll cutover verified.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{corrected_2}");
    assert_eq!(corrected_2["entry"]["status"], "retired");

    // 2. Pending, retiring, and active entries plus bulk active entries (>30 total) and a newer
    //    retired entry on page 1. Exactly 30 workspace entries match "batch-mix-30".
    let (older_pending_id, _, older_pending) = create_scope(
        &app,
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "status-all-pending",
            "kind": "entity",
            "name": "Nordic Subsidiary",
            "description": "Pending regional entity; batch-mix-30",
            "inScopeFrom": future_day,
        }),
    )
    .await;
    assert_eq!(older_pending["status"], "pending");

    let (older_retiring_id, older_retiring_period, _) = create_scope(
        &app,
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "status-all-retiring",
            "kind": "environment",
            "name": "Staging Cluster West",
            "description": "Retiring cluster; batch-mix-30",
            "inScopeFrom": past_start,
        }),
    )
    .await;
    let older_retiring = retire_scope(
        &app,
        &operator,
        &older_retiring_id,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "retire-staging-west",
            "periodId": older_retiring_period,
            "retiredOn": future_day,
            "reason": "Scheduled wind-down next month.",
        }),
    )
    .await;
    assert_eq!(older_retiring["status"], "retiring");

    let (active_payroll_system_id, _, active_payroll_system) = create_scope(
        &app,
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "status-all-active-payroll-sys",
            "kind": "system",
            "name": "Active Payroll Gateway",
            "description": "Active payroll service; batch-mix-30",
            "inScopeFrom": past_start,
        }),
    )
    .await;
    assert_eq!(active_payroll_system["status"], "active");

    let (active_payroll_entity_id, _, active_payroll_entity) = create_scope(
        &app,
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "status-all-active-payroll-ent",
            "kind": "entity",
            "name": "Payroll Operations",
            "description": "Payroll finance team; batch-mix-30",
            "inScopeFrom": past_start,
        }),
    )
    .await;
    assert_eq!(active_payroll_entity["status"], "active");

    let bulk_mix_ids: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO program_scope_entries
             (workspace_id, kind, name, description, created_by_member_id, request_id)
         SELECT $1,
                CASE WHEN n % 2 = 0
                    THEN 'environment'::program_scope_kind
                    ELSE 'system'::program_scope_kind
                END,
                'Active scope ' || n,
                'Active catalog entry; batch-mix-30',
                'operator',
                'status-all-mix-' || n
         FROM generate_series(1, 24) n
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(bulk_mix_ids.len(), 24);

    let extra_active_ids: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO program_scope_entries
             (workspace_id, kind, name, description, created_by_member_id, request_id)
         SELECT $1,
                'entity'::program_scope_kind,
                'Supplemental entity ' || n,
                'Supplemental workspace scope entry',
                'operator',
                'status-all-extra-' || n
         FROM generate_series(1, 5) n
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(extra_active_ids.len(), 5);

    let (newer_retired_id, newer_retired_period, _) = create_scope(
        &app,
        &operator,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "status-all-newer-retired",
            "kind": "system",
            "name": "Legacy Payroll Archive",
            "description": "Recently retired archive; batch-mix-30",
            "inScopeFrom": past_start,
        }),
    )
    .await;
    let newer_retired = retire_scope(
        &app,
        &operator,
        &newer_retired_id,
        json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "retire-newer-retired",
            "periodId": newer_retired_period,
            "retiredOn": past_retire,
            "reason": "Archive replaced by new store.",
        }),
    )
    .await;
    assert_eq!(newer_retired["status"], "retired");

    // Foreign workspace entries sharing search terms to verify isolation.
    let (foreign_active_id, _, foreign_active) = create_scope(
        &app,
        &foreign,
        json!({
            "workspaceId": foreign_workspace,
            "memberId": "operator",
            "requestId": "foreign-active",
            "kind": "system",
            "name": "Legacy Payroll Gateway",
            "description": "Foreign active; batch-mix-30",
            "inScopeFrom": past_start,
        }),
    )
    .await;
    assert_eq!(foreign_active["status"], "active");

    let (foreign_retired_id, foreign_retired_period, _) = create_scope(
        &app,
        &foreign,
        json!({
            "workspaceId": foreign_workspace,
            "memberId": "operator",
            "requestId": "foreign-retired",
            "kind": "system",
            "name": "Legacy Payroll Ledger",
            "description": "Foreign retired; batch-mix-30",
            "inScopeFrom": past_start,
        }),
    )
    .await;
    let foreign_retired = retire_scope(
        &app,
        &foreign,
        &foreign_retired_id,
        json!({
            "workspaceId": foreign_workspace,
            "memberId": "operator",
            "requestId": "retire-foreign-retired",
            "periodId": foreign_retired_period,
            "retiredOn": past_retire,
            "reason": "Foreign system retired.",
        }),
    )
    .await;
    assert_eq!(foreign_retired["status"], "retired");

    // Push older_retired_id's activity events off page 1 of GET /api/workspace/activity.
    for n in 1..=31 {
        let control = json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": format!("activity-filler-{n}"),
            "title": format!("Activity filler control {n}"),
            "objective": "Push older scope activity past page one.",
            "scope": "Workspace controls",
            "ownerMemberId": "operator",
            "applicability": "applicable",
            "nextReviewOn": next_review,
        });
        let (status, created) = call(&app, CONTROLS, Some(&operator), Some(control)).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
    }

    let mut expected_statuses: BTreeMap<String, String> = BTreeMap::from([
        (older_retired_id.clone(), "retired".to_owned()),
        (older_pending_id.clone(), "pending".to_owned()),
        (older_retiring_id.clone(), "retiring".to_owned()),
        (active_payroll_system_id.clone(), "active".to_owned()),
        (active_payroll_entity_id.clone(), "active".to_owned()),
        (newer_retired_id.clone(), "retired".to_owned()),
    ]);
    for id in bulk_mix_ids.iter().chain(extra_active_ids.iter()) {
        expected_statuses.insert(id.to_string(), "active".to_owned());
    }
    assert_eq!(expected_statuses.len(), 35);

    // 3. Default and ?status=active omit retired entries; ?status=retired returns only retired.
    let (default_pages, default_entries) = walk_scope(&app, &operator, None).await;
    let (active_pages, active_entries) = walk_scope(&app, &operator, Some("status=active")).await;
    let default_ids: Vec<String> = default_entries
        .iter()
        .map(|entry| entry["id"].as_str().unwrap().to_owned())
        .collect();
    let active_ids: Vec<String> = active_entries
        .iter()
        .map(|entry| entry["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(default_pages, 2);
    assert_eq!(active_pages, 2);
    assert_eq!(default_ids, active_ids);
    assert_eq!(default_ids.len(), 33);
    assert!(!default_ids.contains(&older_retired_id));
    assert!(!default_ids.contains(&newer_retired_id));
    assert!(default_ids.contains(&older_pending_id));
    assert!(default_ids.contains(&older_retiring_id));

    let retired_uri = format!("{PROGRAM_SCOPE}?status=retired");
    let (status, retired_page) = call(&app, &retired_uri, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{retired_page}");
    assert!(retired_page["nextBefore"].is_null());
    let retired_entries = retired_page["entries"].as_array().unwrap();
    let retired_ids: Vec<&str> = retired_entries
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    let expected_retired = [newer_retired_id.as_str(), older_retired_id.as_str()];
    assert_eq!(retired_ids, expected_retired);
    let all_retired = retired_entries
        .iter()
        .all(|entry| entry["status"] == "retired");
    assert!(all_retired);

    // 4. Walking ?status=all returns every entry across all four statuses strictly descending,
    //    with newer_retired_id on page 1, older_retired_id on page 2, and zero foreign leakage.
    let (status, all_page1) = call(&app, &all_uri, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{all_page1}");
    let all_page1_ids: Vec<&str> = all_page1["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    assert_eq!(all_page1_ids.len(), PAGE_SIZE);
    assert!(all_page1["nextBefore"].is_string());
    assert!(all_page1_ids.contains(&newer_retired_id.as_str()));
    assert!(!all_page1_ids.contains(&older_retired_id.as_str()));

    let (all_pages, all_entries) = walk_scope(&app, &operator, Some("status=all")).await;
    assert_eq!(all_pages, 2);
    assert_eq!(all_entries.len(), 35);
    let all_numeric_ids: Vec<i64> = all_entries
        .iter()
        .map(|entry| entry["id"].as_str().unwrap().parse::<i64>().unwrap())
        .collect();
    let strictly_descending = all_numeric_ids.windows(2).all(|pair| pair[0] > pair[1]);
    assert!(strictly_descending, "{all_numeric_ids:?}");
    let collected_statuses: BTreeMap<String, String> = all_entries
        .iter()
        .map(|entry| {
            (
                entry["id"].as_str().unwrap().to_owned(),
                entry["status"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(collected_statuses, expected_statuses);
    assert!(!collected_statuses.contains_key(&foreign_active_id));
    assert!(!collected_statuses.contains_key(&foreign_retired_id));
    let statuses: BTreeSet<&str> = collected_statuses.values().map(String::as_str).collect();
    let all_four = BTreeSet::from(["active", "pending", "retired", "retiring"]);
    assert_eq!(statuses, all_four);

    let (status, foreign_all) = call(&app, &all_uri, Some(&foreign), None).await;
    assert_eq!(status, StatusCode::OK, "{foreign_all}");
    assert!(foreign_all["nextBefore"].is_null());
    let foreign_entries = foreign_all["entries"].as_array().unwrap();
    let foreign_pairs: Vec<(&str, &str)> = foreign_entries
        .iter()
        .map(|entry| {
            (
                entry["id"].as_str().unwrap(),
                entry["status"].as_str().unwrap(),
            )
        })
        .collect();
    let expected_foreign = [
        (foreign_retired_id.as_str(), "retired"),
        (foreign_active_id.as_str(), "active"),
    ];
    assert_eq!(foreign_pairs, expected_foreign);

    // 5. Exact PAGE_SIZE (30) boundary with status=all returns nextBefore: null, and status=all
    //    composes with search and kind across active and retired entries.
    let exact_uri = format!("{PROGRAM_SCOPE}?status=all&search=batch-mix-30");
    let (status, exact_page) = call(&app, &exact_uri, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{exact_page}");
    let exact_entries = exact_page["entries"].as_array().unwrap();
    assert_eq!(exact_entries.len(), PAGE_SIZE);
    assert!(exact_page["nextBefore"].is_null());
    let exact_ids: BTreeSet<&str> = exact_entries
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    assert!(exact_ids.contains(older_retired_id.as_str()));
    assert!(exact_ids.contains(newer_retired_id.as_str()));
    assert!(exact_ids.contains(older_pending_id.as_str()));
    assert!(exact_ids.contains(older_retiring_id.as_str()));
    assert!(exact_ids.contains(active_payroll_system_id.as_str()));
    assert!(!exact_ids.contains(foreign_active_id.as_str()));
    assert!(!exact_ids.contains(foreign_retired_id.as_str()));

    let search_uri = format!("{PROGRAM_SCOPE}?status=all&search=payroll");
    let (status, search_all) = call(&app, &search_uri, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{search_all}");
    assert!(search_all["nextBefore"].is_null());
    let search_all_ids: Vec<&str> = search_all["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    let expected_search_all = [
        newer_retired_id.as_str(),
        active_payroll_entity_id.as_str(),
        active_payroll_system_id.as_str(),
        older_retired_id.as_str(),
    ];
    assert_eq!(search_all_ids, expected_search_all);

    let search_kind_uri = format!("{PROGRAM_SCOPE}?status=all&search=payroll&kind=system");
    let (status, search_kind) = call(&app, &search_kind_uri, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{search_kind}");
    assert!(search_kind["nextBefore"].is_null());
    let search_kind_ids: Vec<&str> = search_kind["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap())
        .collect();
    let expected_search_kind = [
        newer_retired_id.as_str(),
        active_payroll_system_id.as_str(),
        older_retired_id.as_str(),
    ];
    assert_eq!(search_kind_ids, expected_search_kind);

    let kind_uri = format!("{PROGRAM_SCOPE}?status=all&kind=system,environment");
    let (status, kind_all) = call(&app, &kind_uri, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{kind_all}");
    let kind_entries = kind_all["entries"].as_array().unwrap();
    assert_eq!(kind_entries.len(), 28);
    assert!(kind_all["nextBefore"].is_null());
    let only_sys_env = kind_entries
        .iter()
        .all(|entry| matches!(entry["kind"].as_str(), Some("system" | "environment")));
    assert!(only_sys_env);

    // 6. Combining status=all with period filters or sending invalid status values returns 400.
    let invalid = (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"}));
    for bad_query in [
        "status=all&periodFrom=2025-01-01&periodUntil=2025-02-01",
        "status=all&periodFrom=2025-01-01",
        "status=all&periodUntil=2025-02-01",
        "status=gone",
        "status=ALL",
        "status=",
        "status=all&search=%00",
        "status=all&kind=unknown",
    ] {
        let uri = format!("{PROGRAM_SCOPE}?{bad_query}");
        let response = call(&app, &uri, Some(&operator), None).await;
        assert_eq!(response, invalid, "query {bad_query}");
    }

    // 7. Unfiltered Activity page 1 omits older_retired_id's events, while recordType=scope_entry
    //    and recordId=<older_retired_id> returns all of them (and foreign workspace gets none).
    let (status, activity_page1) = call(&app, ACTIVITY, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{activity_page1}");
    let page1_events = activity_page1["events"].as_array().unwrap();
    assert_eq!(page1_events.len(), PAGE_SIZE);
    assert!(activity_page1["nextBefore"].is_string());
    let on_page1 = page1_events
        .iter()
        .any(|event| event["scopeEntryId"].as_str() == Some(older_retired_id.as_str()));
    assert!(!on_page1, "{activity_page1}");

    let activity_uri = format!("{ACTIVITY}?recordType=scope_entry&recordId={older_retired_id}");
    let (status, filtered_activity) = call(&app, &activity_uri, Some(&operator), None).await;
    assert_eq!(status, StatusCode::OK, "{filtered_activity}");
    assert!(filtered_activity["nextBefore"].is_null());
    let filtered_events = filtered_activity["events"].as_array().unwrap();
    assert_eq!(filtered_events.len(), 2, "{filtered_activity}");
    for event in filtered_events {
        assert_eq!(event["kind"], "scope_entry_first_day_corrected");
        assert_eq!(event["scopeEntryId"], older_retired_id.as_str());
        assert_eq!(event["scopeEntryName"], "Legacy Payroll Ledger");
    }
    assert_eq!(
        filtered_events[0]["scopeFirstDayReason"],
        "Original payroll cutover verified."
    );
    assert_eq!(
        filtered_events[1]["scopeFirstDayReason"],
        "Payroll ledger went live earlier."
    );

    let (status, foreign_activity) = call(&app, &activity_uri, Some(&foreign), None).await;
    assert_eq!(status, StatusCode::OK, "{foreign_activity}");
    assert_eq!(foreign_activity["events"], json!([]));
    assert!(foreign_activity["nextBefore"].is_null());
}
