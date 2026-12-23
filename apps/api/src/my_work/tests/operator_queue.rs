use super::*;

/// Gives an internal member these presets, as "Change presets" does.
async fn set_presets(pool: &PgPool, workspace: &str, member: &str, presets: &str) {
    sqlx::query(
        "UPDATE workspace_members SET presets = string_to_array($3, ',')::member_preset[]
         WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn work_whose_owner_lost_the_capability_for_it_goes_only_to_members_who_hold_it() {
    let pool = pool().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let priya = sign_in(&pool, &app, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app, &workspace, "marcus-lee", Role::Operator).await;
    let cara = sign_in(&pool, &app, &workspace, "cara-diaz", Role::Operator).await;
    let omar = sign_in(&pool, &app, &workspace, "omar-haddad", Role::Operator).await;
    let dan = sign_in(&pool, &app, &workspace, "dan-okafor", Role::Operator).await;
    set_presets(&pool, &workspace, "omar-haddad", "control_owner").await;
    set_presets(&pool, &workspace, "dan-okafor", "contributor").await;
    let today = today(&pool).await;

    seed::remediation(
        &pool,
        &workspace,
        "Dependency review required",
        7,
        "marcus-lee",
    )
    .await;
    let expired = seed::exception(
        &pool,
        &workspace,
        "Log retention",
        8,
        "marcus-lee",
        "9 days",
        "-3 days",
    )
    .await;
    seed::approve(&pool, &workspace, expired).await;
    let control = seed::control(
        &pool,
        &workspace,
        "priya-shah",
        "Access review",
        ahead(today, 90),
    )
    .await;
    let request = seed::evidence_request(
        &pool,
        &workspace,
        control,
        "cara-diaz",
        "Upload the access review export",
        ahead(today, 20),
    )
    .await;
    let kinds = |body: &Value| -> Vec<String> {
        flat_without_setup(body)
            .into_iter()
            .map(|(_, kind, _)| kind)
            .collect()
    };
    let (_, body) = call(&app, MY_WORK, Some(&marcus), None).await;
    assert_eq!(kinds(&body), ["expired_exception", "remediation_task"]);
    let (_, body) = call(&app, MY_WORK, Some(&cara), None).await;
    assert_eq!(kinds(&body), ["evidence_request"]);

    // Marcus and Cara stay operators but keep only workspace administration: Marcus may no longer
    // follow up an exception or do a remediation task, and Cara may no longer be asked for evidence.
    set_presets(&pool, &workspace, "marcus-lee", "administrator").await;
    set_presets(&pool, &workspace, "cara-diaz", "administrator").await;
    let (status, body) = call(&app, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        flat_without_setup(&body),
        [
            entry("overdue", "expired_exception", "Log retention"),
            entry("upcoming", "evidence_request", "Access review"),
            entry("upcoming", "control_review", "Access review"),
            entry("noDate", "remediation_task", "Dependency review required"),
        ]
    );
    let orphaned = &body["groups"]["upcoming"]["items"][0];
    assert_eq!(orphaned["id"], json!(request.to_string()));
    assert_eq!(orphaned["primaryAction"], "assign_owner");
    let orphaned_remediation = body["groups"]["noDate"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "remediation_task")
        .unwrap();
    assert_eq!(orphaned_remediation["primaryAction"], "assign_owner");
    // Two sources ask Priya for evidence requests, remediation tasks, and setup steps; each kind
    // is named once.
    let asked: Vec<&str> = body["asked"]
        .as_array()
        .unwrap()
        .iter()
        .map(|kind| kind.as_str().unwrap())
        .collect();
    for kind in ["evidence_request", "remediation_task", "setup_step"] {
        assert_eq!(
            asked.iter().filter(|asked| **asked == kind).count(),
            1,
            "{asked:?}"
        );
    }

    // Members who may not reassign the work are not asked for it, nor are its former owners.
    // Administrators still see only their own connector setup step; non-admin presets see nothing.
    for (name, member, has_connector_setup) in [
        ("marcus-lee", &marcus, true),
        ("cara-diaz", &cara, true),
        ("omar-haddad", &omar, false),
        ("dan-okafor", &dan, false),
    ] {
        let (status, body) = call(&app, MY_WORK, Some(member), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(flat_without_setup(&body), [], "{name}");
        if !has_connector_setup {
            assert_eq!(flat(&body), [], "{name}");
        }
    }

    // Dan owns a vulnerability but may not open one, so it is asked of Priya and not of Dan.
    super::registers::seed_vulnerability(
        &pool,
        &workspace,
        "dan-okafor",
        "Outdated TLS library",
        "open",
        today,
        ahead(today, 5),
        None,
        None,
    )
    .await;
    for (member, sees) in [(&priya, true), (&dan, false)] {
        let (_, body) = call(&app, MY_WORK, Some(member), None).await;
        let listed = flat(&body)
            .iter()
            .any(|(_, _, title)| title == "Outdated TLS library");
        assert_eq!(listed, sees, "{body}");
    }
}
