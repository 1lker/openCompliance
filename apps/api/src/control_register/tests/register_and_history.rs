use std::collections::BTreeSet;

use super::*;

const URL_VAR: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

async fn setup(due_soon_days: Option<u16>) -> (PgPool, Router) {
    let pool = crate::test_support::connect_and_migrate_env(URL_VAR).await;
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
    let app = match due_soon_days {
        Some(days) => app.layer(axum::Extension(crate::config::DueSoonWindow::of(days))),
        None => app,
    };
    (pool, app)
}

async fn utc_day(pool: &PgPool, offset: i32) -> String {
    sqlx::query_scalar("SELECT ((statement_timestamp() AT TIME ZONE 'UTC')::date + $1)::text")
        .bind(offset)
        .fetch_one(pool)
        .await
        .unwrap()
}

fn control_payload(workspace: &str, request_id: &str, title: &str, extra: Value) -> Value {
    let mut body = json!({
        "workspaceId": workspace,
        "memberId": "alice",
        "requestId": request_id,
        "title": title,
        "objective": "Keep the control operating.",
        "scope": "Production systems",
        "ownerMemberId": "alice",
        "applicability": "applicable",
        "nextReviewOn": "2027-03-01",
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    body
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn controls_register_search_filters_sorting_paging_review_state_and_freshness() {
    let (pool, app) = setup(Some(14)).await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;
    let _ = sign_in(&pool, &app, &workspace, "bob", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "alice", Role::Operator).await;

    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'alice', 'Alice Chen'), ($1, 'bob', 'Bob Patel'),
                ($2, 'alice', 'Foreign Alice')",
    )
    .bind(&workspace)
    .bind(&foreign_workspace)
    .execute(&pool)
    .await
    .unwrap();

    let past = utc_day(&pool, -3).await;
    let soon = utc_day(&pool, 5).await;
    let later = utc_day(&pool, 60).await;
    let evidence_recent = utc_day(&pool, -1).await;
    let evidence_valid_until = utc_day(&pool, 30).await;
    let evidence_old = utc_day(&pool, -10).await;
    let evidence_expired = utc_day(&pool, -2).await;

    let specs = [
        (
            "c-gamma",
            "Gamma access",
            json!({
                "objective": "Review privileged 100% accounts.",
                "scope": "Identity provider",
                "ownerMemberId": "alice",
                "applicability": "applicable",
                "nextReviewOn": past,
            }),
        ),
        (
            "c-alpha",
            "Alpha backup",
            json!({
                "objective": "Verify encrypted backups.",
                "scope": "Production database",
                "ownerMemberId": "bob",
                "applicability": "applicable",
                "nextReviewOn": soon,
            }),
        ),
        (
            "c-beta",
            "beta encryption",
            json!({
                "objective": "Encrypt data at rest.",
                "scope": "Object storage",
                "ownerMemberId": "alice",
                "applicability": "excluded",
                "applicabilityRationale": "Managed by cloud platform.",
                "nextReviewOn": later,
            }),
        ),
        (
            "c-delta",
            "Delta cleared review",
            json!({
                "objective": "Confirm network segmentation.",
                "scope": "VPC routing",
                "ownerMemberId": "bob",
                "applicability": "applicable",
                "nextReviewOn": later,
            }),
        ),
    ];

    let mut ids = Vec::new();
    for (req, title, extra) in specs {
        let (status, created) = call(
            &app,
            CONTROLS,
            Some(&alice),
            Some(control_payload(&workspace, req, title, extra)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        ids.push(created["control"]["id"].as_str().unwrap().to_owned());
    }
    let (gamma_id, alpha_id, beta_id, delta_id) = (&ids[0], &ids[1], &ids[2], &ids[3]);

    // Clear Delta's next review date via a review so reviewDueOn and reviewState become null.
    let (status, reviewed) = call(
        &app,
        &format!("{CONTROLS}/{delta_id}/reviews"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "clear-delta-review",
            "expectedRevision": 1,
            "outcome": "confirmed_unchanged",
            "note": "No further scheduled review.",
            "nextReviewOn": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");

    // Record current manual evidence on Alpha and expired (stale) manual evidence on Gamma.
    let (status, recorded) = call(
        &app,
        &format!("{CONTROLS}/{alpha_id}/manual-evidence"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "alpha-ev-1",
            "expectedRevision": 1,
            "title": "Backup test report",
            "documentReference": "backup-2026.pdf",
            "documentDigest": format!("sha256:{}", "a".repeat(64)),
            "evidenceOn": evidence_recent,
            "validUntil": evidence_valid_until
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");

    let (status, recorded) = call(
        &app,
        &format!("{CONTROLS}/{gamma_id}/manual-evidence"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "gamma-ev-1",
            "expectedRevision": 1,
            "title": "Expired access review",
            "documentReference": "access-old.pdf",
            "documentDigest": format!("sha256:{}", "b".repeat(64)),
            "evidenceOn": evidence_old,
            "validUntil": evidence_expired
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{recorded}");

    // Default listing returns reviewState, freshness, hasMore, and workspace-scoped owners.
    let (status, page) = call(&app, CONTROLS, Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["hasMore"], false);
    assert!(page["nextBefore"].is_null());
    assert_eq!(
        page["owners"],
        json!([
            {"id": "alice", "displayName": "Alice Chen", "active": true},
            {"id": "bob", "displayName": "Bob Patel", "active": true}
        ])
    );
    assert!(!page.to_string().contains("Foreign Alice"));

    let by_id = |list: &Value, id: &str| -> Value {
        list["controls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|control| control["id"] == id)
            .cloned()
            .unwrap()
    };
    assert_eq!(by_id(&page, gamma_id)["reviewState"], "overdue");
    assert_eq!(by_id(&page, alpha_id)["reviewState"], "due_soon");
    assert_eq!(by_id(&page, beta_id)["reviewState"], "upcoming");
    assert_eq!(by_id(&page, delta_id)["reviewDueOn"], Value::Null);
    assert_eq!(by_id(&page, delta_id)["reviewState"], Value::Null);

    assert_eq!(
        by_id(&page, alpha_id)["freshness"],
        json!({"state": "current", "date": evidence_recent})
    );
    assert_eq!(
        by_id(&page, gamma_id)["freshness"],
        json!({"state": "stale", "date": evidence_old})
    );
    assert_eq!(
        by_id(&page, beta_id)["freshness"],
        json!({"state": "never_provided", "date": null})
    );

    // Search matches title, objective and scope case-insensitively and treats % literally.
    let titles_of = |body: &Value| -> Vec<String> {
        body["controls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["title"].as_str().unwrap().to_owned())
            .collect()
    };
    let (_, by_title) = call(&app, &format!("{CONTROLS}?q=BETA"), Some(&alice), None).await;
    assert_eq!(titles_of(&by_title), vec!["beta encryption"]);
    let (_, by_objective) = call(&app, &format!("{CONTROLS}?q=100%25"), Some(&alice), None).await;
    assert_eq!(titles_of(&by_objective), vec!["Gamma access"]);
    let (_, by_scope) = call(&app, &format!("{CONTROLS}?q=vpc"), Some(&alice), None).await;
    assert_eq!(titles_of(&by_scope), vec!["Delta cleared review"]);
    let (_, blank_q) = call(&app, &format!("{CONTROLS}?q=%20%20"), Some(&alice), None).await;
    assert_eq!(titles_of(&blank_q).len(), 4);

    // Applicability, owner, and review filters work independently and together.
    let (_, excluded) = call(
        &app,
        &format!("{CONTROLS}?applicability=excluded"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(titles_of(&excluded), vec!["beta encryption"]);
    let (_, applicable_bob) = call(
        &app,
        &format!("{CONTROLS}?applicability=applicable&owner=bob"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(
        titles_of(&applicable_bob)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["Alpha backup".to_owned(), "Delta cleared review".to_owned()])
    );
    let (_, due_soon_only) = call(
        &app,
        &format!("{CONTROLS}?review=due_soon"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(titles_of(&due_soon_only), vec!["Alpha backup"]);
    assert_eq!(due_soon_only["controls"][0]["reviewState"], "due_soon");

    // Sorting by title (case-insensitive) and next review (null review dates last).
    let (_, title_asc) = call(
        &app,
        &format!("{CONTROLS}?sort=title_asc"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(
        titles_of(&title_asc),
        vec![
            "Alpha backup",
            "beta encryption",
            "Delta cleared review",
            "Gamma access",
        ]
    );
    let (_, title_desc) = call(
        &app,
        &format!("{CONTROLS}?sort=title_desc"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(
        titles_of(&title_desc),
        vec![
            "Gamma access",
            "Delta cleared review",
            "beta encryption",
            "Alpha backup",
        ]
    );
    let (_, review_asc) = call(
        &app,
        &format!("{CONTROLS}?sort=next_review_asc"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(
        titles_of(&review_asc),
        vec![
            "Gamma access",
            "Alpha backup",
            "beta encryption",
            "Delta cleared review",
        ]
    );
    let (_, review_desc) = call(
        &app,
        &format!("{CONTROLS}?sort=next_review_desc"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(
        titles_of(&review_desc),
        vec![
            "beta encryption",
            "Alpha backup",
            "Gamma access",
            "Delta cleared review",
        ]
    );

    // Paging with `page` works cleanly across sorted pages with accurate `hasMore`.
    sqlx::query(
        "INSERT INTO program_controls
             (workspace_id,title,objective,scope,owner_member_id,applicability,next_review_on,
              created_by_member_id,request_id)
         SELECT $1, 'Zz fixture ' || lpad(n::text, 2, '0'), 'Fixture objective', 'Fixture scope',
                'alice', 'applicable', '2028-01-01', 'alice', 'fixture-' || n
         FROM generate_series(1, 30) n",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, page1) = call(
        &app,
        &format!("{CONTROLS}?sort=title_asc&page=1"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    assert_eq!(page1["controls"].as_array().unwrap().len(), PAGE_SIZE);
    assert_eq!(page1["hasMore"], true);
    assert!(page1["nextBefore"].is_null());
    assert_eq!(page1["controls"][0]["title"], "Alpha backup");

    let (status, page2) = call(
        &app,
        &format!("{CONTROLS}?sort=title_asc&page=2"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page2}");
    assert_eq!(page2["controls"].as_array().unwrap().len(), 4);
    assert_eq!(page2["hasMore"], false);
    assert_eq!(
        titles_of(&page2),
        vec![
            "Zz fixture 27",
            "Zz fixture 28",
            "Zz fixture 29",
            "Zz fixture 30",
        ]
    );

    // Invalid parameters return 400.
    let too_long = "x".repeat(TITLE_MAX + 1);
    for bad in [
        format!("{CONTROLS}?sort=unknown"),
        format!("{CONTROLS}?applicability=other"),
        format!("{CONTROLS}?page=0"),
        format!("{CONTROLS}?page=01"),
        format!("{CONTROLS}?page=abc"),
        format!("{CONTROLS}?page=999999999999999999"),
        format!("{CONTROLS}?before={gamma_id}&page=1"),
        format!("{CONTROLS}?before={gamma_id}&sort=title_asc"),
        format!("{CONTROLS}?q={too_long}"),
    ] {
        assert_eq!(
            call(&app, &bad, Some(&alice), None).await,
            (StatusCode::BAD_REQUEST, json!({"error": "invalid_request"})),
            "{bad}"
        );
    }

    // Role refusal, unauthenticated refusal, and workspace isolation.
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for cookie in [&reviewer, &tester, &participant] {
        assert_eq!(
            call(
                &app,
                &format!("{CONTROLS}?q=Alpha&applicability=applicable&sort=title_asc&page=1"),
                Some(cookie),
                None,
            )
            .await,
            wrong_role
        );
    }
    assert_eq!(
        call(&app, &format!("{CONTROLS}?sort=title_asc"), None, None).await,
        (
            StatusCode::UNAUTHORIZED,
            json!({"error": "sign_in_required"})
        )
    );
    let (status, foreign_page) = call(
        &app,
        &format!("{CONTROLS}?q=Alpha&sort=title_asc"),
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{foreign_page}");
    assert_eq!(foreign_page["controls"], json!([]));
    assert_eq!(foreign_page["owners"], json!([]));
    assert_eq!(foreign_page["hasMore"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_revision_history_lists_changed_fields_with_people_and_paging() {
    let (pool, app) = setup(None).await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;
    let _ = sign_in(&pool, &app, &workspace, "bob", Role::Operator).await;
    let _ = sign_in(&pool, &app, &workspace, "carol", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "alice", Role::Operator).await;

    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'alice', 'Alice Chen'), ($1, 'bob', 'Bob Patel'), ($1, 'carol', 'Carol Diaz'),
                ($2, 'alice', 'Foreign Alice'), ($2, 'bob', 'Foreign Bob')",
    )
    .bind(&workspace)
    .bind(&foreign_workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Revision 1: initial control.
    let base = control_payload(
        &workspace,
        "rev-1",
        "Production access",
        json!({
            "objective": "Limit production access to approved engineers.",
            "scope": "Production cluster",
            "ownerMemberId": "alice",
            "applicability": "applicable",
            "applicabilityRationale": "Documented rationale.",
            "nextReviewOn": "2027-03-01",
        }),
    );
    let (status, created) = call(&app, CONTROLS, Some(&alice), Some(base.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["control"]["id"].as_str().unwrap().to_owned();
    let revisions_path = format!("{CONTROLS}/{id}/revisions");

    // Revision 2: change ONLY owner and applicability.
    let mut rev2 = base.clone();
    rev2["requestId"] = json!("rev-2");
    rev2["expectedRevision"] = json!(1);
    rev2["ownerMemberId"] = json!("bob");
    rev2["applicability"] = json!("excluded");
    let (status, saved_rev2) = call(&app, &revisions_path, Some(&alice), Some(rev2.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{saved_rev2}");

    let (status, history) = call(&app, &revisions_path, Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(history["revisions"].as_array().unwrap().len(), 2);
    assert_eq!(history["revisions"][0]["revision"], 2);
    assert_eq!(
        history["revisions"][0]["changes"],
        json!([
            {
                "field": "owner",
                "before": {"id": "alice", "displayName": "Alice Chen", "active": true},
                "after": {"id": "bob", "displayName": "Bob Patel", "active": true}
            },
            {
                "field": "applicability",
                "before": "applicable",
                "after": "excluded"
            }
        ])
    );
    assert_eq!(history["revisions"][1]["revision"], 1);
    assert_eq!(history["revisions"][1]["changes"], json!([]));
    assert!(!history.to_string().contains("Foreign Alice"));
    assert!(!history.to_string().contains("Foreign Bob"));

    // Revision 3: set evidence schedule (cadence, interval, grace days, assignee) and nextReviewOn.
    let mut rev3 = rev2.clone();
    rev3["requestId"] = json!("rev-3");
    rev3["expectedRevision"] = json!(2);
    rev3["nextReviewOn"] = json!("2027-06-01");
    rev3["evidenceCadence"] = json!("periodic_manual");
    rev3["evidenceInterval"] = json!("quarterly");
    rev3["evidenceGraceDays"] = json!(14);
    rev3["evidenceAssigneeMemberId"] = json!("carol");
    let (status, saved_rev3) = call(&app, &revisions_path, Some(&alice), Some(rev3)).await;
    assert_eq!(status, StatusCode::CREATED, "{saved_rev3}");

    // Revision 4: switch to automated rule, clearing periodic schedule fields.
    let mut rev4 = rev2.clone();
    rev4["requestId"] = json!("rev-4");
    rev4["expectedRevision"] = json!(3);
    rev4["nextReviewOn"] = json!("2027-06-01");
    rev4["evidenceCadence"] = json!("continuous_automated");
    rev4["automatedRule"] = json!("github.change-approval@1");
    let (status, saved_rev4) = call(&app, &revisions_path, Some(&alice), Some(rev4)).await;
    assert_eq!(status, StatusCode::CREATED, "{saved_rev4}");

    // Revoke Alice and verify historical owner diff still resolves her display name as inactive.
    crate::members::codes::revoke(&pool, &workspace, "alice")
        .await
        .unwrap();
    let bob = sign_in(&pool, &app, &workspace, "bob", Role::Operator).await;

    let (status, history) = call(&app, &revisions_path, Some(&bob), None).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(
        history["revisions"][0]["changes"],
        json!([
            {
                "field": "evidence_cadence",
                "before": "periodic_manual",
                "after": "continuous_automated"
            },
            {
                "field": "automated_rule",
                "before": null,
                "after": "github.change-approval@1"
            },
            {
                "field": "evidence_interval",
                "before": "quarterly",
                "after": null
            },
            {
                "field": "evidence_grace_days",
                "before": 14,
                "after": null
            },
            {
                "field": "evidence_assignee",
                "before": {"id": "carol", "displayName": "Carol Diaz", "active": true},
                "after": null
            }
        ])
    );
    assert_eq!(
        history["revisions"][1]["changes"],
        json!([
            {
                "field": "next_review_on",
                "before": "2027-03-01",
                "after": "2027-06-01"
            },
            {
                "field": "evidence_cadence",
                "before": null,
                "after": "periodic_manual"
            },
            {
                "field": "evidence_interval",
                "before": null,
                "after": "quarterly"
            },
            {
                "field": "evidence_grace_days",
                "before": null,
                "after": 14
            },
            {
                "field": "evidence_assignee",
                "before": null,
                "after": {"id": "carol", "displayName": "Carol Diaz", "active": true}
            }
        ])
    );
    assert_eq!(
        history["revisions"][2]["changes"][0],
        json!({
            "field": "owner",
            "before": {"id": "alice", "displayName": "Alice Chen", "active": false},
            "after": {"id": "bob", "displayName": "Bob Patel", "active": true}
        })
    );

    // Append 30 more revisions (5..=34) so revision 5 sits at the end of page 1 and must diff
    // accurately against revision 4 (which lives on page 2).
    sqlx::query(
        "INSERT INTO program_control_revisions
             (workspace_id, control_id, revision, definition, revised_by_member_id, request_id)
         SELECT r.workspace_id, r.control_id, n,
                jsonb_set(r.definition, '{title}', to_jsonb('Production access v' || n)),
                'bob', 'bulk-rev-' || n
         FROM program_control_revisions r
         CROSS JOIN generate_series(5, 34) n
         WHERE r.workspace_id = $1 AND r.control_id = $2 AND r.revision = 4",
    )
    .bind(&workspace)
    .bind(id.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();

    let (status, page1) = call(&app, &revisions_path, Some(&bob), None).await;
    assert_eq!(status, StatusCode::OK, "{page1}");
    let items1 = page1["revisions"].as_array().unwrap();
    assert_eq!(items1.len(), PAGE_SIZE);
    assert_eq!(items1[0]["revision"], 34);
    assert_eq!(items1[PAGE_SIZE - 1]["revision"], 5);
    assert_eq!(
        items1[PAGE_SIZE - 1]["changes"],
        json!([{
            "field": "title",
            "before": "Production access",
            "after": "Production access v5"
        }])
    );
    assert_eq!(page1["nextBefore"], "5");

    let (status, page2) = call(
        &app,
        &format!("{revisions_path}?before=5"),
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page2}");
    let items2 = page2["revisions"].as_array().unwrap();
    assert_eq!(items2.len(), 4);
    assert_eq!(items2[0]["revision"], 4);
    assert_eq!(items2[3]["revision"], 1);
    assert_eq!(items2[3]["changes"], json!([]));
    assert!(page2["nextBefore"].is_null());

    // Role refusal and cross-workspace 404 byte-identical to missing record.
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for cookie in [&reviewer, &tester, &participant] {
        assert_eq!(
            call(&app, &revisions_path, Some(cookie), None).await,
            wrong_role
        );
    }
    let foreign_resp = call(&app, &revisions_path, Some(&foreign), None).await;
    let missing_resp = call(
        &app,
        &format!("{CONTROLS}/999999999/revisions"),
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(
        foreign_resp,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );
    assert_eq!(foreign_resp, missing_resp);
}

async fn put_json(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::put(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_review_interval_changes_record_revisions_history_diffs_and_ignore_legacy_rows() {
    let (pool, app) = setup(None).await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "alice", Role::Operator).await;

    let base = control_payload(
        &workspace,
        "interval-c1",
        "Access review cadence",
        json!({}),
    );
    let (status, created) = call(&app, CONTROLS, Some(&alice), Some(base.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["control"]["id"].as_str().unwrap().to_owned();
    let revisions_path = format!("{CONTROLS}/{id}/revisions");
    let interval_path = format!("{CONTROLS}/{id}/review-interval");
    let set_body = |months: Value| {
        json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "intervalMonths": months,
        })
    };

    // Setting an interval from none records revision 2 naming the change.
    let (status, saved) = put_json(&app, &interval_path, &alice, set_body(json!(12))).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["schedule"]["intervalMonths"], 12);
    assert_eq!(saved["schedule"]["revision"], 2);

    let (status, history) = call(&app, &revisions_path, Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let revs = history["revisions"].as_array().unwrap();
    assert_eq!(revs.len(), 2, "{history}");
    assert_eq!(revs[0]["revision"], 2);
    assert_eq!(revs[0]["reviewIntervalMonths"], 12);
    assert_eq!(
        revs[0]["changes"],
        json!([{
            "field": "review_interval_months",
            "before": null,
            "after": 12
        }])
    );
    assert_eq!(revs[1]["revision"], 1);
    assert_eq!(revs[1]["reviewIntervalMonths"], Value::Null);
    assert_eq!(revs[1]["changes"], json!([]));

    // Saving the same interval again is idempotent and writes no extra revision.
    let (status, unchanged) = put_json(&app, &interval_path, &alice, set_body(json!(12))).await;
    assert_eq!(status, StatusCode::OK, "{unchanged}");
    assert_eq!(unchanged["schedule"]["revision"], 2);

    // Editing another field preserves the current interval without reporting an interval diff.
    let mut title_edit = base.clone();
    title_edit["requestId"] = json!("interval-c1-title");
    title_edit["expectedRevision"] = json!(2);
    title_edit["title"] = json!("Quarterly access review cadence");
    let (status, edited) = call(&app, &revisions_path, Some(&alice), Some(title_edit)).await;
    assert_eq!(status, StatusCode::CREATED, "{edited}");
    assert_eq!(edited["control"]["revision"], 3);
    assert_eq!(edited["control"]["reviewIntervalMonths"], 12);

    // Changing the interval from 12 to 6 records revision 4 and preserves revision 2/3's 12.
    let (status, shortened) = put_json(&app, &interval_path, &alice, set_body(json!(6))).await;
    assert_eq!(status, StatusCode::OK, "{shortened}");
    assert_eq!(shortened["schedule"]["intervalMonths"], 6);
    assert_eq!(shortened["schedule"]["revision"], 4);

    // Clearing the interval records revision 5 naming 6 -> null.
    let (status, cleared) = put_json(&app, &interval_path, &alice, set_body(Value::Null)).await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert_eq!(cleared["schedule"]["intervalMonths"], Value::Null);
    assert_eq!(cleared["schedule"]["revision"], 5);

    let (status, history) = call(&app, &revisions_path, Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let revs = history["revisions"].as_array().unwrap();
    assert_eq!(revs.len(), 5, "{history}");
    assert_eq!(revs[0]["revision"], 5);
    assert_eq!(revs[0]["reviewIntervalMonths"], Value::Null);
    assert_eq!(
        revs[0]["changes"],
        json!([{
            "field": "review_interval_months",
            "before": 6,
            "after": null
        }])
    );
    assert_eq!(revs[1]["revision"], 4);
    assert_eq!(revs[1]["reviewIntervalMonths"], 6);
    assert_eq!(
        revs[1]["changes"],
        json!([{
            "field": "review_interval_months",
            "before": 12,
            "after": 6
        }])
    );
    assert_eq!(revs[2]["revision"], 3);
    assert_eq!(revs[2]["reviewIntervalMonths"], 12);
    assert_eq!(
        revs[2]["changes"],
        json!([{
            "field": "title",
            "before": "Access review cadence",
            "after": "Quarterly access review cadence"
        }])
    );
    assert_eq!(revs[3]["revision"], 2);
    assert_eq!(revs[3]["reviewIntervalMonths"], 12);
    assert_eq!(
        revs[3]["changes"],
        json!([{
            "field": "review_interval_months",
            "before": null,
            "after": 12
        }])
    );
    assert_eq!(revs[4]["revision"], 1);
    assert_eq!(revs[4]["reviewIntervalMonths"], Value::Null);

    // A control that starts with a review interval on revision 1 keeps that original value on
    // revision 1 after later changes.
    let initial_payload =
        control_payload(&workspace, "interval-c2", "Backup verification", json!({}));
    let (status, created_b) = call(&app, CONTROLS, Some(&alice), Some(initial_payload)).await;
    assert_eq!(status, StatusCode::CREATED, "{created_b}");
    let id_b = created_b["control"]["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "UPDATE program_controls SET review_interval_months = 12
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(id_b.parse::<i64>().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (status, updated_b) = put_json(
        &app,
        &format!("{CONTROLS}/{id_b}/review-interval"),
        &alice,
        set_body(json!(6)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated_b}");
    assert_eq!(updated_b["schedule"]["revision"], 2);
    let (status, history_b) = call(
        &app,
        &format!("{CONTROLS}/{id_b}/revisions"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history_b}");
    assert_eq!(history_b["revisions"][0]["revision"], 2);
    assert_eq!(history_b["revisions"][0]["reviewIntervalMonths"], 6);
    assert_eq!(
        history_b["revisions"][0]["changes"],
        json!([{
            "field": "review_interval_months",
            "before": 12,
            "after": 6
        }])
    );
    assert_eq!(history_b["revisions"][1]["revision"], 1);
    assert_eq!(history_b["revisions"][1]["reviewIntervalMonths"], 12);

    // Legacy revisions written before reviewIntervalMonths lived in definition JSONB show no
    // false interval change, either between legacy revisions or when a newer edit follows them.
    let legacy_base = control_payload(
        &workspace,
        "interval-legacy-c3",
        "Legacy control",
        json!({}),
    );
    let (status, created_c) = call(&app, CONTROLS, Some(&alice), Some(legacy_base.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created_c}");
    let id_c = created_c["control"]["id"].as_str().unwrap().to_owned();
    let id_c_num = id_c.parse::<i64>().unwrap();
    sqlx::query(
        "UPDATE program_controls SET review_interval_months = 12
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(id_c_num)
    .execute(&pool)
    .await
    .unwrap();
    let legacy_rev2 = json!({
        "title": "Legacy control v2",
        "objective": "Keep the control operating.",
        "scope": "Production systems",
        "ownerMemberId": "alice",
        "applicability": "applicable",
        "applicabilityRationale": null,
        "nextReviewOn": "2027-03-01",
    });
    let legacy_rev3 = json!({
        "title": "Legacy control v2",
        "objective": "Keep the control operating.",
        "scope": "Legacy updated scope",
        "ownerMemberId": "alice",
        "applicability": "applicable",
        "applicabilityRationale": null,
        "nextReviewOn": "2027-03-01",
    });
    sqlx::query(
        "INSERT INTO program_control_revisions
             (workspace_id, control_id, revision, definition, revised_by_member_id, request_id)
         VALUES ($1, $2, 2, $3, 'alice', 'legacy-rev-2'),
                ($1, $2, 3, $4, 'alice', 'legacy-rev-3')",
    )
    .bind(&workspace)
    .bind(id_c_num)
    .bind(sqlx::types::Json(&legacy_rev2))
    .bind(sqlx::types::Json(&legacy_rev3))
    .execute(&pool)
    .await
    .unwrap();

    let (status, legacy_history) = call(
        &app,
        &format!("{CONTROLS}/{id_c}/revisions"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{legacy_history}");
    assert_eq!(legacy_history["revisions"][0]["revision"], 3);
    assert_eq!(legacy_history["revisions"][0]["reviewIntervalMonths"], 12);
    assert_eq!(
        legacy_history["revisions"][0]["changes"],
        json!([{
            "field": "scope",
            "before": "Production systems",
            "after": "Legacy updated scope"
        }])
    );
    assert_eq!(legacy_history["revisions"][1]["revision"], 2);
    assert_eq!(
        legacy_history["revisions"][1]["changes"],
        json!([{
            "field": "title",
            "before": "Legacy control",
            "after": "Legacy control v2"
        }])
    );

    // Editing objective after a legacy revision still produces no false interval change.
    let mut after_legacy_edit = legacy_base;
    after_legacy_edit["requestId"] = json!("after-legacy-edit");
    after_legacy_edit["expectedRevision"] = json!(3);
    after_legacy_edit["title"] = json!("Legacy control v2");
    after_legacy_edit["scope"] = json!("Legacy updated scope");
    after_legacy_edit["objective"] = json!("Keep the control operating reliably.");
    let (status, edited_c) = call(
        &app,
        &format!("{CONTROLS}/{id_c}/revisions"),
        Some(&alice),
        Some(after_legacy_edit),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{edited_c}");
    assert_eq!(edited_c["control"]["reviewIntervalMonths"], 12);
    let (status, after_legacy_history) = call(
        &app,
        &format!("{CONTROLS}/{id_c}/revisions"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_legacy_history}");
    assert_eq!(
        after_legacy_history["revisions"][0]["changes"],
        json!([{
            "field": "objective",
            "before": "Keep the control operating.",
            "after": "Keep the control operating reliably."
        }])
    );

    // Changing the review interval directly on top of a legacy revision records old -> new.
    let legacy_d_base = control_payload(
        &workspace,
        "interval-legacy-c4",
        "Legacy interval target",
        json!({}),
    );
    let (status, created_d) = call(&app, CONTROLS, Some(&alice), Some(legacy_d_base)).await;
    assert_eq!(status, StatusCode::CREATED, "{created_d}");
    let id_d = created_d["control"]["id"].as_str().unwrap().to_owned();
    let id_d_num = id_d.parse::<i64>().unwrap();
    sqlx::query(
        "UPDATE program_controls SET review_interval_months = 12
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(id_d_num)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO program_control_revisions
             (workspace_id, control_id, revision, definition, revised_by_member_id, request_id)
         VALUES ($1, $2, 2, $3, 'alice', 'legacy-d-rev-2')",
    )
    .bind(&workspace)
    .bind(id_d_num)
    .bind(sqlx::types::Json(&legacy_rev2))
    .execute(&pool)
    .await
    .unwrap();
    let (status, updated_d) = put_json(
        &app,
        &format!("{CONTROLS}/{id_d}/review-interval"),
        &alice,
        set_body(json!(6)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated_d}");
    assert_eq!(updated_d["schedule"]["revision"], 3);
    let (status, history_d) = call(
        &app,
        &format!("{CONTROLS}/{id_d}/revisions"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history_d}");
    assert_eq!(
        history_d["revisions"][0]["changes"],
        json!([{
            "field": "review_interval_months",
            "before": 12,
            "after": 6
        }])
    );
    assert_eq!(
        history_d["revisions"][1]["changes"],
        json!([{
            "field": "title",
            "before": "Legacy interval target",
            "after": "Legacy control v2"
        }])
    );

    // Cross-workspace isolation: another workspace's operator gets a 404 byte-identical to missing.
    let foreign_body = json!({
        "workspaceId": foreign_workspace,
        "memberId": "alice",
        "intervalMonths": 3,
    });
    let foreign_resp = put_json(&app, &interval_path, &foreign, foreign_body.clone()).await;
    let missing_resp = put_json(
        &app,
        &format!("{CONTROLS}/999999999/review-interval"),
        &foreign,
        foreign_body,
    )
    .await;
    assert_eq!(
        foreign_resp,
        (StatusCode::NOT_FOUND, json!({"error": "not_found"}))
    );
    assert_eq!(foreign_resp, missing_resp);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn revising_control_with_unchanged_definition_returns_conflict() {
    let (pool, app) = setup(Some(14)).await;
    let workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;

    let base = control_payload(&workspace, "unchanged-create", "Access review", json!({}));
    let (status, created) = call(&app, CONTROLS, Some(&alice), Some(base.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["control"]["id"].as_str().unwrap().to_owned();
    let revisions_path = format!("{CONTROLS}/{id}/revisions");

    // Revising with identical fields (including whitespace that normalizes to the same definition)
    // must fail with 409 control_unchanged and write neither a revision nor a control_revised event.
    let mut unchanged = base.clone();
    unchanged["requestId"] = json!("unchanged-edit-1");
    unchanged["expectedRevision"] = json!(1);
    unchanged["title"] = json!("  Access review  ");
    let (status, conflict) = call(&app, &revisions_path, Some(&alice), Some(unchanged)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict, json!({"error": "control_unchanged"}));

    let (status, history) = call(&app, &revisions_path, Some(&alice), None).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert_eq!(history["revisions"].as_array().unwrap().len(), 1);
    let revised_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND control_id = $2::bigint AND kind = 'control_revised'",
    )
    .bind(&workspace)
    .bind(&id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revised_events, 0);

    // A genuine change succeeds at revision 2, and retrying that exact request still replays 200 OK.
    let mut changed = base;
    changed["requestId"] = json!("changed-edit-1");
    changed["expectedRevision"] = json!(1);
    changed["objective"] = json!("Keep quarterly access reviews complete.");
    let (status, revised) = call(&app, &revisions_path, Some(&alice), Some(changed.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(revised["control"]["revision"], 2);

    let (status, replayed) = call(&app, &revisions_path, Some(&alice), Some(changed)).await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["control"]["revision"], 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn listing_controls_filters_by_framework_and_reports_totals_checks_and_counts() {
    let (pool, app) = setup(Some(14)).await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "bob", Role::Operator).await;

    let overdue_day = utc_day(&pool, -5).await;
    let upcoming_day = utc_day(&pool, 60).await;
    let later_day = utc_day(&pool, 120).await;

    let create = |req: &str, title: &str, next_review: &str| {
        control_payload(&workspace, req, title, json!({"nextReviewOn": next_review}))
    };
    let (_, c1_body) = call(
        &app,
        CONTROLS,
        Some(&alice),
        Some(create("fw-c1", "MFA for admins", &overdue_day)),
    )
    .await;
    let c1 = c1_body["control"]["id"].as_str().unwrap().to_owned();
    let (_, c2_body) = call(
        &app,
        CONTROLS,
        Some(&alice),
        Some(create("fw-c2", "Production change review", &upcoming_day)),
    )
    .await;
    let c2 = c2_body["control"]["id"].as_str().unwrap().to_owned();
    let (_, c3_body) = call(
        &app,
        CONTROLS,
        Some(&alice),
        Some(create("fw-c3", "Backup restore drill", &later_day)),
    )
    .await;
    let c3 = c3_body["control"]["id"].as_str().unwrap().to_owned();

    let (_, foreign_c) = call(
        &app,
        CONTROLS,
        Some(&foreign),
        Some(json!({
            "workspaceId": foreign_workspace,
            "memberId": "bob",
            "requestId": "fw-foreign-c1",
            "title": "Foreign control",
            "objective": "Isolated tenant control.",
            "scope": "Production",
            "ownerMemberId": "bob",
            "applicability": "applicable",
            "nextReviewOn": upcoming_day,
        })),
    )
    .await;
    let foreign_c_id = foreign_c["control"]["id"].as_str().unwrap().to_owned();

    // Helper to create a framework pack, one requirement, map controls, and set activation history.
    async fn seed_pack(
        pool: &PgPool,
        workspace: &str,
        edition: &str,
        name: &str,
        controls: &[&str],
        active: bool,
    ) -> i64 {
        let pack_id: i64 = sqlx::query_scalar(
            "INSERT INTO framework_packs (workspace_id,origin,framework,edition,name,source_note,
                 licence_note,content_digest,recorded_by_member_id,request_id)
             VALUES ($1,'custom','soc2',$2,$3,'Test import','Internal use',
                 repeat('b',64),'alice','pack-' || $2)
             RETURNING id",
        )
        .bind(workspace)
        .bind(edition)
        .bind(name)
        .fetch_one(pool)
        .await
        .unwrap();
        let req_id: i64 = sqlx::query_scalar(
            "INSERT INTO framework_pack_requirements (workspace_id,pack_id,position,identifier,title)
             VALUES ($1,$2,0,'CC6.1','Logical access') RETURNING id",
        )
        .bind(workspace)
        .bind(pack_id)
        .fetch_one(pool)
        .await
        .unwrap();
        for (i, control_id) in controls.iter().enumerate() {
            sqlx::query(
                "INSERT INTO framework_requirement_mappings (workspace_id,requirement_id,control_id,
                     control_revision,mapped_by_member_id,request_id)
                 VALUES ($1,$2,$3::bigint,1,'alice','map-' || $4 || '-' || $5)",
            )
            .bind(workspace)
            .bind(req_id)
            .bind(control_id)
            .bind(edition)
            .bind(i.to_string())
            .execute(pool)
            .await
            .unwrap();
        }
        for (index, state) in std::iter::once(true)
            .chain((!active).then_some(false))
            .enumerate()
        {
            sqlx::query(
                "INSERT INTO framework_pack_activations (workspace_id,pack_id,active,recorded_by_member_id,request_id)
                 VALUES ($1,$2,$3,'alice','act-' || $4 || '-' || $5)",
            )
            .bind(workspace)
            .bind(pack_id)
            .bind(state)
            .bind(edition)
            .bind(index.to_string())
            .execute(pool)
            .await
            .unwrap();
        }
        pack_id
    }

    let active_pack = seed_pack(&pool, &workspace, "2026-soc2", "SOC 2", &[&c1, &c2], true).await;
    let inactive_pack = seed_pack(&pool, &workspace, "2022-iso", "ISO 27001", &[&c3], false).await;
    let foreign_pack = seed_pack(
        &pool,
        &foreign_workspace,
        "2026-foreign",
        "Foreign Pack",
        &[&foreign_c_id],
        true,
    )
    .await;

    // Two requirements from the same pack count separately but show one framework.
    sqlx::query(
        "WITH extra AS (
             INSERT INTO framework_pack_requirements (workspace_id,pack_id,position,identifier,title)
             VALUES ($1,$2,1,'CC6.2','Account registration') RETURNING id
         )
         INSERT INTO framework_requirement_mappings (workspace_id,requirement_id,control_id,
             control_revision,mapped_by_member_id,request_id)
         SELECT $1,id,$3::bigint,1,'alice','map-extra' FROM extra",
    )
    .bind(&workspace)
    .bind(active_pack)
    .bind(&c1)
    .execute(&pool)
    .await
    .unwrap();

    // Attach a passing check receipt and an open evidence request to c1.
    let check_id = format!("northwind-{}", "c".repeat(72));
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,'MFA enforced','Synthetic','northwind/core','2026-06-01T12:00:00Z','passed','Fixture')",
    )
    .bind(&workspace)
    .bind(&check_id)
    .execute(&pool)
    .await
    .unwrap();
    let (status, review) = call(
        &app,
        &format!("/api/checks/{check_id}/review"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let (status, linked) = call(
        &app,
        &format!("{CONTROLS}/{c1}/evidence-links"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "expectedRevision": 1,
            "checkId": check_id,
            "evidenceRevisionDigest": review["evidenceRevisionDigest"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");

    let future_due = utc_day(&pool, 15).await;
    let (status, req) = call(
        &app,
        &format!("{CONTROLS}/{c1}/evidence-requests"),
        Some(&alice),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "alice",
            "requestId": "fw-ev-req-1",
            "expectedRevision": 1,
            "assigneeMemberId": "alice",
            "prompt": "Provide admin MFA export.",
            "dueOn": future_due,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{req}");

    // Link two policies to c1 and retire one without unlinking it; sectionCounts.policies counts only active policies.
    const POLICIES: &str = "/api/program/policies";
    for (req_id, title, retire) in [
        ("fw-pol-active", "Access control policy", false),
        ("fw-pol-retired", "Legacy access policy", true),
    ] {
        let (status, created_policy) = call(
            &app,
            POLICIES,
            Some(&alice),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "alice",
                "requestId": req_id,
                "title": title,
                "content": "Access to production systems is reviewed quarterly.",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{created_policy}");
        let policy_id = created_policy["revision"]["policyId"]
            .as_str()
            .unwrap()
            .to_owned();
        let (status, linked_policy) = call(
            &app,
            &format!("{POLICIES}/{policy_id}/controls"),
            Some(&alice),
            Some(json!({
                "workspaceId": workspace,
                "memberId": "alice",
                "requestId": format!("link-{req_id}"),
                "controlIds": [&c1],
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{linked_policy}");
        if retire {
            let (status, retired_policy) = call(
                &app,
                &format!("{POLICIES}/{policy_id}/retire"),
                Some(&alice),
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "alice",
                    "requestId": format!("retire-{req_id}"),
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{retired_policy}");
        }
    }

    // Unfiltered list: totalCount = 3, active workspace frameworks = [SOC 2], next_review_asc puts overdue c1 first.
    let (status, all) = call(
        &app,
        &format!("{CONTROLS}?sort=next_review_asc"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{all}");
    assert_eq!(all["totalCount"], 3);
    assert_eq!(
        all["frameworks"],
        json!([{"id": active_pack.to_string(), "name": "SOC 2", "slug": "soc2", "origin": "custom"}])
    );
    let ordered_ids: Vec<&str> = all["controls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(ordered_ids, vec![c1.as_str(), c2.as_str(), c3.as_str()]);

    let first = &all["controls"][0];
    assert_eq!(first["latestCheck"]["checkId"], check_id);
    assert_eq!(first["latestCheck"]["checkTitle"], "MFA enforced");
    assert_eq!(first["latestCheck"]["result"], "passed");
    assert_eq!(
        first["frameworks"],
        json!([{"id": active_pack.to_string(), "name": "SOC 2", "slug": "soc2", "origin": "custom"}])
    );
    assert_eq!(first["requirementRefs"], json!(["CC6.1", "CC6.2"]));
    // c3 is mapped only to the inactive pack, so it lists no requirement.
    assert_eq!(all["controls"][2]["requirementRefs"], json!([]));
    assert_eq!(first["sectionCounts"]["frameworkRequirements"], 2);
    assert_eq!(first["sectionCounts"]["policies"], 1);
    assert_eq!(first["sectionCounts"]["openEvidenceRequests"], 1);
    assert!(first["sectionCounts"]["activityEvents"].as_i64().unwrap() >= 3);

    // Filtered by active SOC 2 pack: totalCount = 2, only c1 & c2.
    let (status, filtered) = call(
        &app,
        &format!("{CONTROLS}?framework={active_pack}&sort=next_review_asc"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered}");
    assert_eq!(filtered["totalCount"], 2);
    let filtered_ids: Vec<&str> = filtered["controls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(filtered_ids, vec![c1.as_str(), c2.as_str()]);

    // Inactive pack or foreign workspace pack yields 0 controls.
    for pack in [inactive_pack, foreign_pack] {
        let (status, empty) = call(
            &app,
            &format!("{CONTROLS}?framework={pack}"),
            Some(&alice),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{empty}");
        assert_eq!(empty["totalCount"], 0);
        assert_eq!(empty["controls"], json!([]));
    }

    // Malformed framework query parameter returns 400.
    for bad in ["not-a-number", "0", "-5"] {
        let (status, err) = call(
            &app,
            &format!("{CONTROLS}?framework={bad}"),
            Some(&alice),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn filtering_controls_by_one_soc2_category_matches_the_workspaces_other_categories_only() {
    let (pool, app) = setup(Some(14)).await;
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;
    let bob = sign_in(&pool, &app, &foreign_workspace, "bob", Role::Operator).await;
    let day = utc_day(&pool, 60).await;

    // Activates a shipped SOC 2 category, maps a new control to one of its requirements and
    // returns the control and the category's pack id.
    let mapped =
        async |workspace: &str, member: &str, session: &str, category: &str, requirement: &str| {
            let (status, body) = call(
                &app,
                &format!("/api/framework-packs/shipped/aicpa-soc2-{category}/2017/activation"),
                Some(session),
                Some(json!({
                    "workspaceId": workspace, "memberId": member,
                    "requestId": format!("activate-{category}"), "active": true,
                })),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let mut control = control_payload(
                workspace,
                &format!("soc2-{category}"),
                category,
                json!({"nextReviewOn": day}),
            );
            control["memberId"] = json!(member);
            control["ownerMemberId"] = json!(member);
            let (status, body) = call(&app, CONTROLS, Some(session), Some(control)).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let control_id = body["control"]["id"].as_str().unwrap().to_owned();
            let (status, body) = call(
                &app,
                &format!("/api/framework-packs/shipped/aicpa-soc2-{category}/2017/mappings"),
                Some(session),
                Some(json!({
                    "workspaceId": workspace, "memberId": member,
                    "requestId": format!("map-{category}"),
                    "requirementIdentifier": requirement, "controlId": control_id,
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let pack: i64 = sqlx::query_scalar(
                "SELECT id FROM framework_packs WHERE workspace_id = $1 AND framework = $2",
            )
            .bind(workspace)
            .bind(format!("aicpa-soc2-{category}"))
            .fetch_one(&pool)
            .await
            .unwrap();
            (control_id, pack)
        };
    let (security_control, security) =
        mapped(&workspace, "alice", &alice, "security", "CC6.1").await;
    let (availability_control, _) =
        mapped(&workspace, "alice", &alice, "availability", "A1.2").await;
    let (_, foreign_security) = mapped(&foreign_workspace, "bob", &bob, "security", "CC6.1").await;

    let listed = async |pack: i64| {
        let (status, body) = call(
            &app,
            &format!("{CONTROLS}?framework={pack}"),
            Some(&alice),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut ids: Vec<String> = body["controls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["id"].as_str().unwrap().to_owned())
            .collect();
        ids.sort();
        ids
    };
    // One category's pack stands for SOC 2: both categories' controls are listed.
    let mut both = vec![security_control, availability_control];
    both.sort();
    assert_eq!(listed(security).await, both);
    // Another workspace's SOC 2 pack matches nothing here, not even this workspace's SOC 2.
    assert!(listed(foreign_security).await.is_empty());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn creating_control_with_review_interval_stores_schedule_and_validates_bounds() {
    let (pool, app) = setup(Some(14)).await;
    let workspace = access::random_token().unwrap();
    let alice = sign_in(&pool, &app, &workspace, "alice", Role::Operator).await;

    let body = control_payload(
        &workspace,
        "create-interval-6",
        "Quarterly key rotation",
        json!({"reviewIntervalMonths": 6}),
    );
    let (status, created) = call(&app, CONTROLS, Some(&alice), Some(body.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["control"]["reviewIntervalMonths"], 6);
    let id = created["control"]["id"].as_str().unwrap();

    let (status, reviews) = call(
        &app,
        &format!("{CONTROLS}/{id}/reviews"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reviews}");
    assert_eq!(reviews["schedule"]["intervalMonths"], 6);

    // Exact replay returns 200; same requestId with a different interval returns 409 request_id_reused.
    let (status, replay) = call(&app, CONTROLS, Some(&alice), Some(body.clone())).await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    let mut different = body;
    different["reviewIntervalMonths"] = json!(12);
    let (status, conflict) = call(&app, CONTROLS, Some(&alice), Some(different)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict, json!({"error": "request_id_reused"}));

    // Invalid intervals are rejected with 400.
    let zero = control_payload(
        &workspace,
        "create-interval-0",
        "Bad zero interval",
        json!({"reviewIntervalMonths": 0}),
    );
    let (status, err) = call(&app, CONTROLS, Some(&alice), Some(zero)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");

    let too_long = control_payload(
        &workspace,
        "create-interval-huge",
        "Too long interval",
        json!({"reviewIntervalMonths": 999_999}),
    );
    let (status, err) = call(&app, CONTROLS, Some(&alice), Some(too_long)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err, json!({"error": "review_interval_too_long"}));
}
