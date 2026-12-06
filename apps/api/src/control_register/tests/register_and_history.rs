use std::collections::BTreeSet;

use super::*;

const URL_VAR: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

async fn setup(due_soon_days: Option<u16>) -> (PgPool, Router) {
    let pool = PgPool::connect(&std::env::var(URL_VAR).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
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
