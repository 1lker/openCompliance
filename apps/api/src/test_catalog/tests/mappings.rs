use super::*;

#[test]
fn each_rule_supports_its_direct_mappings_and_not_what_its_starter_entries_map_to() {
    let shipped = shipped_library();
    for rule in SHIPPED {
        let listed = direct::shipped()
            .unwrap_or_else(|_| panic!("direct mappings"))
            .of(rule.rule.id);
        let unique: BTreeSet<_> = listed
            .iter()
            .map(|code| (code.framework, code.edition, code.identifier))
            .collect();
        assert_eq!(unique.len(), listed.len(), "{}", rule.rule.id);
    }
    assert!(direct_codes(GOOGLE).contains(&(
        GDPR.0.to_owned(),
        GDPR.1.to_owned(),
        "ART-32".to_owned()
    )));
    // The starter entries naming code scanning map codes its check does not read.
    let inherited = library_codes(shipped, CODE_SCANNING_VERSION);
    let direct = direct_codes(CODE_SCANNING);
    let a_8_8 = (ISO.0.to_owned(), ISO.1.to_owned(), "A.8.8".to_owned());
    assert!(inherited.contains(&a_8_8));
    assert!(!direct.contains(&a_8_8));
}

#[test]
fn a_catalog_that_disagrees_with_the_library_refuses_to_start_naming_the_rule_and_codes() {
    // A library entry names a rule version the catalog does not describe.
    let mut library = shipped_library().clone();
    naming_entry_mut(&mut library, github::RULE.version).automated_rule =
        Some("github.change-approval@9".into());
    let problems = validate(SHIPPED, &library).unwrap_err();
    let unknown = problems
        .iter()
        .find_map(|problem| match problem {
            CatalogProblem::UnknownRule { rule, codes, .. } => Some((rule, codes)),
            _ => None,
        })
        .unwrap();
    assert_eq!(unknown.0, "github.change-approval@9");
    assert!(
        unknown
            .1
            .contains(&"aicpa-soc2-security/2017 CC8.1".to_owned())
    );
    // The catalog rule it used to name is now named by no entry.
    assert!(problems.contains(&CatalogProblem::UnnamedRule(GITHUB)));

    // A catalog rule no library entry names.
    let mut library = shipped_library().clone();
    naming_entry_mut(&mut library, google::ADMIN_RULE.version).automated_rule = None;
    assert_eq!(
        validate(SHIPPED, &library),
        Err(vec![CatalogProblem::UnnamedRule(GOOGLE)])
    );

    let mut stale = SHIPPED.to_vec();
    stale[1].versions = &[];
    assert!(validate(&stale, shipped_library()).is_err());
    let duplicate = [SHIPPED[0], SHIPPED[0], SHIPPED[1]];
    assert!(validate(&duplicate, shipped_library()).is_err());
}

/// The shipped library file with one edit applied to its JSON, as a broken release would
/// carry it.
fn library_file_with(edit: impl FnOnce(&mut Value)) -> String {
    let mut file: Value = serde_json::from_str(library::SHIPPED).unwrap();
    edit(&mut file);
    file.to_string()
}

/// The entry of the library file that names `rule`.
fn file_entry<'a>(file: &'a mut Value, rule: &str) -> &'a mut Value {
    file["entries"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["automatedRule"] == rule)
        .unwrap()
}

#[test]
fn a_library_file_that_disagrees_with_the_catalog_stops_the_start_naming_the_entry_the_rule_and_the_codes()
 {
    assert!(ensure_valid(SHIPPED, library::SHIPPED).is_ok());
    let shipped = shipped_library();
    let github_entry = naming_entry(shipped, github::RULE.version).id.as_str();
    let google_entry = naming_entry(shipped, google::ADMIN_RULE.version)
        .id
        .as_str();
    let refusal = |file: String, named: &[&str]| {
        let refused = ensure_valid(SHIPPED, &file).unwrap_err().to_string();
        for named in named {
            assert!(refused.contains(named), "{named}: {refused}");
        }
    };

    // An entry names a rule version the catalog does not describe.
    refusal(
        library_file_with(|file| {
            file_entry(file, github::RULE.version)["automatedRule"] =
                "github.change-approval@9".into();
        }),
        &[
            github_entry,
            "github.change-approval@9",
            GITHUB,
            "aicpa-soc2-security/2017 CC8.1",
            "iso-iec-27001/2022 A.8.32",
        ],
    );

    // A catalog rule that no entry names: its entry became a record control.
    refusal(
        library_file_with(|file| {
            let entry = file_entry(file, google::ADMIN_RULE.version);
            entry["evidenceType"] = "record".into();
            entry.as_object_mut().unwrap().remove("automatedRule");
        }),
        &[GOOGLE],
    );

    // A code the library gives a rule that no shipped pack has.
    refusal(
        library_file_with(|file| {
            let mappings = file_entry(file, google::ADMIN_RULE.version)["mappings"]
                .as_array_mut()
                .unwrap();
            let gdpr = mappings
                .iter_mut()
                .find(|mapping| mapping["framework"] == GDPR.0)
                .unwrap();
            gdpr["requirements"]
                .as_array_mut()
                .unwrap()
                .push("ART-99".into());
        }),
        &[google_entry, "ART-99", "eu-gdpr/2016-679"],
    );

    // Both checks report in one error, and a file that is not a library is refused.
    refusal(
        library_file_with(|file| {
            file_entry(file, github::RULE.version)["automatedRule"] =
                "github.change-approval@9".into();
            let entry = file_entry(file, google::ADMIN_RULE.version);
            entry["mappings"][0]["requirements"]
                .as_array_mut()
                .unwrap()
                .push("CC99.9".into());
        }),
        &["github.change-approval@9", google_entry, "CC99.9", GITHUB],
    );
    assert!(ensure_valid(SHIPPED, "{}").is_err());
    let mut stale = SHIPPED.to_vec();
    stale[1].versions = &[];
    assert!(ensure_valid(&stale, library::SHIPPED).is_err());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_rule_lists_the_controls_that_name_it_apart_from_those_that_pin_it_and_shows_its_connector()
 {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let other_workspace = access::random_token().unwrap();
    let other = sign_in(&pool, &app, &other_workspace, "operator", Role::Operator).await;
    let github_rule = format!("{GITHUB}@1");
    let google_rule = format!("{GOOGLE}@1");
    let first = create_control(
        &app,
        &operator,
        &workspace,
        "Change approval",
        Some(&github_rule),
    )
    .await;
    let second = create_control(
        &app,
        &operator,
        &workspace,
        "Review gate",
        Some(&github_rule),
    )
    .await;
    let policy = create_control(&app, &operator, &workspace, "Access policy", None).await;
    create_control(
        &app,
        &other,
        &other_workspace,
        "Their approval",
        Some(&github_rule),
    )
    .await;
    let google = create_control(
        &app,
        &operator,
        &workspace,
        "Two-step verification",
        Some(&google_rule),
    )
    .await;

    // The list needs no result: a rule that never ran still names its intended controls.
    let (status, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    assert_eq!(status, StatusCode::OK);
    let intended: Vec<(&str, i64, &str)> = detail["intendedControls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|control| {
            (
                control["controlId"].as_str().unwrap(),
                control["controlRevision"].as_i64().unwrap(),
                control["ruleVersion"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        intended,
        [
            (first.as_str(), 1, "github.change-approval@1"),
            (second.as_str(), 1, "github.change-approval@1")
        ]
    );
    assert_eq!(detail["intendedControls"][0]["title"], "Change approval");
    assert_eq!(
        detail["controls"],
        json!([]),
        "naming a rule is not pinning a result"
    );
    let (_, google_detail) = get(&app, &format!("/api/test-catalog/{GOOGLE}"), &operator).await;
    assert_eq!(google_detail["intendedControls"][0]["controlId"], google);
    assert_eq!(
        google_detail["intendedControls"].as_array().unwrap().len(),
        1
    );
    assert!(!detail["intendedControls"].to_string().contains(&policy));

    // Pinning a result is a separate list.
    let check = record_github(
        &pool,
        &workspace,
        7,
        "2026-11-18T09:00:00Z",
        github_approval::Outcome::Passed,
    )
    .await;
    let pinned = pin_to_control(&pool, &workspace, &check).await;
    let (_, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    assert_eq!(detail["controls"][0]["controlId"], pinned);
    assert_eq!(detail["intendedControls"].as_array().unwrap().len(), 2);

    // A reviewer sees no control list, and another workspace's controls never appear.
    let (status, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &reviewer).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{detail}");
    select_for_reviewer(&pool, &workspace, "reviewer", &check).await;
    let (status, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail["intendedControls"], json!([]));
    assert_eq!(detail["starterControls"], json!([]));
    assert_eq!(detail["detachedControls"], json!([]));

    // The connector state is the one the catalog entry already carries, never a pass.
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GITHUB)["connectorHealth"], "configured");
    assert_eq!(entry(&catalog, GOOGLE)["connectorHealth"], "not_configured");
    assert_eq!(entry(&catalog, GOOGLE)["state"], "disabled");
    assert_eq!(entry(&catalog, GOOGLE)["scopes"], json!([]));
    configure_google(&pool, &workspace).await;
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(entry(&catalog, GOOGLE)["connectorHealth"], "verified");
    let (_, other_detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &other).await;
    assert_eq!(
        other_detail["intendedControls"].as_array().unwrap().len(),
        1
    );

    // A retired control is neither intended for the rule nor listed as pinning its results.
    for (control, request) in [(&second, "retire-second"), (&pinned, "retire-pinned")] {
        let (status, retired) = post(
            &app,
            &format!("/api/controls/{control}/retire"),
            &operator,
            json!({"workspaceId": workspace, "memberId": "operator", "requestId": request}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{retired}");
    }
    let (_, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    let intended: Vec<&str> = detail["intendedControls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|control| control["controlId"].as_str().unwrap())
        .collect();
    assert_eq!(intended, [first.as_str()]);
    assert_eq!(detail["controls"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn adopted_starter_controls_are_each_rules_intended_controls_apart_from_pinned_ones() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let shipped = shipped_library();
    let rules = [
        (GITHUB, github::RULE.version),
        (GOOGLE, google::ADMIN_RULE.version),
    ];

    // Before adoption each rule names the starter entries that would give it a control.
    for (rule, version) in rules {
        let (status, detail) = get(&app, &format!("/api/test-catalog/{rule}"), &operator).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["intendedControls"], json!([]));
        assert_eq!(detail["detachedControls"], json!([]));
        let entry = naming_entry(shipped, version);
        assert_eq!(
            detail["starterControls"],
            json!([{"entryId": entry.id, "title": entry.title}])
        );
    }

    // Every catalog entry and every rule's detail lists exactly the codes its direct mappings give
    // it, never what the starter entries naming it map to.
    let (_, catalog) = get(&app, "/api/test-catalog", &operator).await;
    for (rule, _) in rules {
        assert_eq!(
            listed_codes(entry(&catalog, rule)),
            direct_codes(rule),
            "{rule}"
        );
    }
    let (status, detail) = get(
        &app,
        &format!("/api/test-catalog/{CODE_SCANNING}"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let listed = listed_codes(&detail["entry"]);
    assert_eq!(listed, direct_codes(CODE_SCANNING));
    assert_eq!(
        listed_codes(entry(&catalog, CODE_SCANNING)),
        direct_codes(CODE_SCANNING)
    );
    let inherited = library_codes(shipped, CODE_SCANNING_VERSION);
    assert!(!inherited.is_subset(&listed));
    assert!(
        inherited
            .difference(&direct_codes(CODE_SCANNING))
            .all(|code| !listed.contains(code))
    );
    assert!(listed_codes(entry(&catalog, GOOGLE)).contains(&(
        GDPR.0.to_owned(),
        GDPR.1.to_owned(),
        "ART-32".to_owned()
    )));

    let (status, body) = post(
        &app,
        &format!("/api/framework-packs/shipped/{}/{}/activation", SOC2.0, SOC2.1),
        &operator,
        json!({"workspaceId": workspace, "memberId": "operator", "requestId": "activate-soc2", "active": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let entries: Vec<&str> = rules
        .iter()
        .map(|(_, version)| naming_entry(shipped, version).id.as_str())
        .collect();
    let (status, body) = post(
        &app,
        "/api/starter-controls/adoptions",
        &operator,
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "adopt-automated",
            "libraryVersion": shipped.version,
            "packs": [{"framework": SOC2.0, "edition": SOC2.1}],
            "entryIds": entries, "ownerMemberId": "operator"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // With the starter set adopted and nothing pinned, each rule lists its adopted control.
    let mut adopted = Vec::new();
    for (rule, version) in rules {
        let (_, detail) = get(&app, &format!("/api/test-catalog/{rule}"), &operator).await;
        let intended = detail["intendedControls"].as_array().unwrap();
        assert_eq!(intended.len(), 1, "{rule}");
        assert_eq!(
            intended[0]["title"],
            naming_entry(shipped, version).title.as_str()
        );
        assert_eq!(intended[0]["ruleVersion"], version);
        assert_eq!(detail["controls"], json!([]), "{rule}");
        assert_eq!(
            detail["starterControls"],
            json!([]),
            "{rule}: an adopted entry is not offered again"
        );
        assert_eq!(detail["detachedControls"], json!([]), "{rule}");
        adopted.push(intended[0]["controlId"].as_str().unwrap().to_owned());
    }

    // A pinned result shows the control as pinned, and it stays an intended control too.
    let check = record_github(
        &pool,
        &workspace,
        12,
        "2026-11-20T09:00:00Z",
        github_approval::Outcome::Passed,
    )
    .await;
    pin(&pool, &workspace, adopted[0].parse().unwrap(), &check).await;
    let (_, detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    assert_eq!(detail["controls"][0]["controlId"], adopted[0].as_str());
    assert_eq!(detail["controls"][0]["checkId"], check.as_str());
    assert_eq!(
        detail["intendedControls"][0]["controlId"],
        adopted[0].as_str()
    );
    let (_, detail) = get(&app, &format!("/api/test-catalog/{GOOGLE}"), &operator).await;
    assert_eq!(detail["controls"], json!([]));
    assert_eq!(
        detail["intendedControls"][0]["controlId"],
        adopted[1].as_str()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_adopted_entry_is_not_offered_again_when_its_control_stops_naming_the_rule() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let app = app(&pool, Some(&workspace));
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let other_operator = sign_in(&pool, &app, &other, "operator", Role::Operator).await;
    let shipped = shipped_library();
    let entry = naming_entry(shipped, google::ADMIN_RULE.version);
    let (status, body) = post(
        &app,
        &format!("/api/framework-packs/shipped/{}/{}/activation", SOC2.0, SOC2.1),
        &operator,
        json!({"workspaceId": workspace, "memberId": "operator", "requestId": "activate-soc2", "active": true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let adopt = |request: &str| {
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": request,
            "libraryVersion": shipped.version,
            "packs": [{"framework": SOC2.0, "edition": SOC2.1}],
            "entryIds": [entry.id], "ownerMemberId": "operator"
        })
    };
    let (status, body) = post(
        &app,
        "/api/starter-controls/adoptions",
        &operator,
        adopt("adopt-1"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let google_path = format!("/api/test-catalog/{GOOGLE}");
    let (_, detail) = get(&app, &google_path, &operator).await;
    let control = detail["intendedControls"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(detail["starterControls"], json!([]));

    // The operator revises the control so that it no longer names the rule.
    let (status, body) = post(
        &app,
        &format!("/api/controls/{control}/revisions"),
        &operator,
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "drop-rule",
            "expectedRevision": 1, "title": entry.title, "objective": entry.objective,
            "scope": entry.scope, "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2027-03-01", "evidenceCadence": "policy"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // The entry is adopted, so it is not offered; the control is named instead, as the
    // one that adoption gave the workspace.
    let (status, detail) = get(&app, &google_path, &operator).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["intendedControls"], json!([]));
    assert_eq!(detail["starterControls"], json!([]));
    assert_eq!(
        detail["detachedControls"],
        json!([{"controlId": control, "title": entry.title, "controlRevision": 2}])
    );
    let (status, body) = post(
        &app,
        "/api/starter-controls/adoptions",
        &operator,
        adopt("adopt-2"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // Naming the rule again makes it an intended control, no longer a detached one.
    let (status, body) = post(
        &app,
        &format!("/api/controls/{control}/revisions"),
        &operator,
        json!({
            "workspaceId": workspace, "memberId": "operator", "requestId": "name-rule",
            "expectedRevision": 2, "title": entry.title, "objective": entry.objective,
            "scope": entry.scope, "ownerMemberId": "operator", "applicability": "applicable",
            "nextReviewOn": "2027-03-01", "evidenceCadence": "continuous_automated",
            "automatedRule": google::ADMIN_RULE.version
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (_, detail) = get(&app, &google_path, &operator).await;
    assert_eq!(detail["intendedControls"][0]["controlId"], control.as_str());
    assert_eq!(detail["detachedControls"], json!([]));
    assert_eq!(detail["starterControls"], json!([]));

    // The other rule's entry was never adopted here, and another workspace has adopted
    // nothing, so each still offers its entries.
    let (_, github_detail) = get(&app, &format!("/api/test-catalog/{GITHUB}"), &operator).await;
    let github_entry = naming_entry(shipped, github::RULE.version);
    assert_eq!(
        github_detail["starterControls"],
        json!([{"entryId": github_entry.id, "title": github_entry.title}])
    );
    let (_, other_detail) = get(&app, &google_path, &other_operator).await;
    assert_eq!(
        other_detail["starterControls"],
        json!([{"entryId": entry.id, "title": entry.title}])
    );
    assert_eq!(other_detail["detachedControls"], json!([]));
}
