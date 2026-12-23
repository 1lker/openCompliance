use super::*;

#[test]
fn a_degraded_connector_counts_the_test_that_read_its_whole_scope_and_not_the_one_that_read_part() {
    let direct = direct_with_new_rule(&["CC7.2"]);
    let rules = [SHIPPED[1], catalog_rule(NEW_RULE)];
    let mut items = progress(&rules, HealthState::Degraded, &[GOOGLE, NEW_RULE.id]);
    // The second test ran, but its latest result read only part of its scope.
    items[1].read_whole_scope = false;
    let result = assembled(&rules, &direct, &[pack(SOC2)], &items);
    let connector = &result.connectors[0];
    assert_eq!(connector.state, ConnectorState::Degraded);
    assert!(connector.tests[0].covers && !connector.tests[1].covers);
    assert_eq!(
        identifiers(&result.codes[0].covered),
        BTreeSet::from(["CC6.1", "CC6.3"])
    );
    assert_eq!(
        identifiers(&result.codes[0].with_test),
        BTreeSet::from(["CC6.1", "CC6.3", "CC7.2"])
    );
}

#[test]
fn assemble_keeps_unread_scopes_only_for_uncovered_tests_of_connected_connectors() {
    let rules = [SHIPPED[1]];
    let unread = UnreadScope {
        target_id: "C0123".to_owned(),
        target_name: "Google Workspace C0123".to_owned(),
        kind: ScopeKind::Tenant,
        has_run: true,
        reasons: vec![CoverageReason::MissingPermission],
        unset_settings: Vec::new(),
        overlapping_settings: Vec::new(),
        run_reason: None,
    };

    for (health, read_whole_scope, expected_empty) in [
        (HealthState::NotConfigured, false, true),
        (HealthState::Configured, false, false),
        (HealthState::Verified, false, false),
        (HealthState::Degraded, false, false),
        (HealthState::Verified, true, true),
    ] {
        let mut items = progress(
            &rules,
            health,
            if read_whole_scope { &[GOOGLE] } else { &[] },
        );
        items[0].unread_scopes = vec![unread.clone()];
        let result = assembled(&rules, shipped_direct(), &[pack(SOC2)], &items);
        assert_eq!(
            result.connectors[0].tests[0].unread_scopes.is_empty(),
            expected_empty,
            "{health:?} read_whole_scope={read_whole_scope}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_an_operator_of_the_workspace_reads_its_coverage() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    activate(&app, &operator, &workspace, SOC2, true).await;
    adopt_starter_set(&app, &operator, &workspace, &[SOC2]).await;

    for (member, role) in [
        ("reviewer", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let cookie = sign_in(&pool, &app, &workspace, member, role).await;
        let (status, body) = get(&app, ENDPOINT, &cookie).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{member}: {body}");
        assert!(body.get("connectors").is_none(), "{member}: {body}");
    }
    let (status, _) = get(&app, ENDPOINT, "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Another workspace's operator reads only its own: no framework, no control of this one.
    let stranger = sign_in(&pool, &app, &other, "operator", Role::Operator).await;
    let (status, view) = get(&app, ENDPOINT, &stranger).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["access"]["workspaceId"], other.as_str());
    assert_eq!(view["frameworks"], json!([]));
    assert_eq!(
        test_of(&view, "github", GITHUB)["intendedControls"],
        json!([])
    );
    assert_eq!(connector(&view, "github")["state"], "not_set_up");
    let (_, mine) = get(&app, ENDPOINT, &operator).await;
    assert_eq!(
        test_of(&mine, "github", GITHUB)["intendedControls"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let demo = sign_in(&pool, &app, "demo", "operator", Role::Operator).await;
    let (status, _) = get(&app, ENDPOINT, &demo).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

fn listed_rules(view: &Value) -> Vec<&str> {
    view["tests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|test| test["ruleId"].as_str().unwrap())
        .collect()
}

/// A control definition as the register takes it, with `extra` added.
pub(super) fn control_definition(
    workspace: &str,
    request: &str,
    title: &str,
    extra: Value,
) -> Value {
    let mut body = json!({
        "workspaceId": workspace, "memberId": "operator", "requestId": request, "title": title,
        "objective": "Changes reach production only once approved.", "scope": "Production repositories",
        "ownerMemberId": "operator", "applicability": "applicable", "nextReviewOn": "2027-03-01"
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    body
}

/// Maps `control` to a requirement of the pack at `pack` (`origin/framework/edition`).
pub(super) async fn map_control(
    app: &axum::Router,
    cookie: &str,
    workspace: &str,
    pack: &str,
    identifier: &str,
    control: &str,
) {
    let (status, body) = post(
        app,
        &format!("/api/framework-packs/{pack}/mappings"),
        cookie,
        json!({
            "workspaceId": workspace, "memberId": "operator",
            "requestId": access::random_token().unwrap(),
            "requirementIdentifier": identifier, "controlId": control
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

fn checked_controls(view: &Value, rule: &str) -> Value {
    view["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|test| test["ruleId"] == rule)
        .map(|test| test["controls"].clone())
        .unwrap_or(Value::Null)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_custom_pack_requirement_lists_every_test_of_its_mapped_controls_and_is_hidden_from_other_workspaces()
 {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let (status, imported) = post(
        &app,
        "/api/framework-packs/imports",
        &operator,
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "import",
            "format": "json",
            "content": include_str!("../../../framework-packs/aicpa-soc2-security-2017.json")
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["pack"]["origin"], "custom");
    let custom = format!("custom/{}/{}", SOC2.0, SOC2.1);
    let (status, created) = post(
        &app,
        "/api/controls",
        &operator,
        control_definition(
            &workspace,
            "automated",
            "Independent approval of production changes",
            json!({"evidenceCadence": "continuous_automated", "automatedRule": "github.change-approval@1"}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap().to_owned();
    map_control(&app, &operator, &workspace, &custom, "CC8.1", &control).await;

    // No test maps to a custom pack's requirement directly, so the change approval test is listed
    // at CC8.1 here though it counts for the shipped pack's CC8.1.
    assert!(shipped_direct().supports(GITHUB, SOC2.0, SOC2.1, "CC8.1"));
    let path = format!("/api/framework-packs/{custom}/requirements/CC8.1/control-tests");
    let (status, view) = get(&app, &path, &operator).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(listed_rules(&view), [GITHUB]);
    assert_eq!(
        checked_controls(&view, GITHUB),
        json!([{"controlId": control, "controlRevision": 1,
                "title": "Independent approval of production changes"}])
    );

    // Another workspace's operator gets the answer a pack that was never imported gets.
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;
    let hidden = get(&app, &path, &foreign).await;
    assert_eq!(hidden.0, StatusCode::NOT_FOUND);
    let never = get(
        &app,
        "/api/framework-packs/custom/never-imported/2017/requirements/CC8.1/control-tests",
        &foreign,
    )
    .await;
    assert_eq!(hidden, never);
}
