use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn records_ian82_checks_maps_controls_via_catalog_and_requires_operator_confirmation_for_framework_tags()
 {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(20);

    // Activate SOC 2 and ISO 27001 (leave EU GDPR inactive to test 409 framework_pack_not_active).
    activate_pack(&f.app, &f.workspace, &f.operator, SOC2_PACK, "act-soc2").await;
    activate_pack(&f.app, &f.workspace, &f.operator, ISO_PACK, "act-iso").await;

    // Link #1: Control with `automatedRule` (aws-root-no-access-keys@1).
    let ctrl_auto = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-auto",
        "Root access key automated rule control",
        "operator",
        Some("aws-root-no-access-keys@1"),
    )
    .await;

    // Link #2: Adopted starter control (`logging-and-monitoring` -> aws-guardduty-enabled@1, ...).
    let library_version = crate::control_register::starter_controls::library::require_valid()
        .unwrap()
        .version;
    let (status, adopted) = send_json(
        &f.app,
        Method::POST,
        "/api/starter-controls/adoptions",
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "adopt-logging",
            "libraryVersion": library_version,
            "packs": [{ "framework": "aicpa-soc2-security", "edition": "2017" }],
            "entryIds": ["logging-and-monitoring"],
            "shownEntryIds": ["logging-and-monitoring"],
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    let ctrl_adopted = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Link #3: Control with active `control_evidence_items` (`rule: aws-kms-keys-not-public@1`).
    let ctrl_item = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-item",
        "KMS evidence item control",
        "operator",
        None,
    )
    .await;
    let (status, item_resp) = send_json(
        &f.app,
        Method::POST,
        &format!("{CONTROLS}/{ctrl_item}/evidence-items"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "item-kms",
            "name": "KMS key policy automated test",
            "description": "Verifies KMS keys are not publicly accessible.",
            "type": "automated",
            "cadence": "continuous",
            "interval": null,
            "providingRole": "Security",
            "need": "suggested",
            "requiredWhen": null,
            "rule": "aws-kms-keys-not-public@1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item_resp}");

    // Separate target control with zero mappings for testing explicit framework tag confirmation.
    let ctrl_target = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-target",
        "Framework tag target control",
        "operator",
        None,
    )
    .await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Build findings:
    // - IAM root access key finding with SOC2, ISO27001-2022, ISO27001-2013 (legacy unmatched code -> dropped at parse time),
    //   GDPR, and CIS-3.0 (ignored)
    // - TWO findings on the SAME GuardDuty detector ARN in one scan -> must produce TWO distinct IAN-82 check IDs
    // - KMS finding (maps to ctrl_item)
    // - Unmapped >120-char custom Prowler check ID -> rule_id <= 126, rule_version <= 128
    let mut iam_spec = FindingSpec::new(
        ACCOUNT_A,
        "iam_no_root_access_key",
        "iam",
        "us-east-1",
        observed,
    );
    iam_spec.compliance = Some(json!({
        "SOC2": ["cc_6_1"],
        "ISO27001-2022": ["A.8.24"],
        "ISO27001-2013": ["A.10.1.A"],
        "GDPR": ["article_32"],
        "CIS-3.0": ["2.1.4"],
    }));

    let mut gd_one = FindingSpec::new(
        ACCOUNT_A,
        "guardduty_is_enabled",
        "guardduty",
        "us-east-1",
        observed,
    );
    gd_one.resource_uid = format!("arn:aws:guardduty:us-east-1:{ACCOUNT_A}:detector/main");
    gd_one.finding_uid = "prowler-gd-finding-1".to_owned();

    let mut gd_two = FindingSpec::new(
        ACCOUNT_A,
        "guardduty_is_enabled",
        "guardduty",
        "us-east-1",
        observed,
    );
    gd_two.resource_uid = format!("arn:aws:guardduty:us-east-1:{ACCOUNT_A}:detector/main");
    gd_two.finding_uid = "prowler-gd-finding-2".to_owned();
    gd_two.status_code = "FAIL";

    let kms_spec = FindingSpec::new(
        ACCOUNT_A,
        "kms_key_not_publicly_accessible",
        "kms",
        "eu-west-1",
        observed,
    );

    let long_check_id = format!("custom_{}", "a".repeat(121));
    assert_eq!(long_check_id.len(), 128);
    let long_spec = FindingSpec::new(ACCOUNT_A, &long_check_id, "ec2", "us-east-1", observed);

    let mappings_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM framework_requirement_mappings WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let refs_before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_framework_references WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    let (status, imported) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[iam_spec, gd_one, gd_two, kms_spec, long_spec]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();
    assert_eq!(imported["import"]["findingCount"], 5);
    assert_eq!(imported["frameworkSuggestions"]["total"], 3);
    assert_eq!(imported["frameworkSuggestions"]["pending"], 3);

    // Importing MUST create ZERO framework requirement mappings or legacy references on its own!
    let mappings_after_import: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM framework_requirement_mappings WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let refs_after_import: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_framework_references WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(mappings_after_import, mappings_before);
    assert_eq!(refs_after_import, refs_before);

    // All 3 live control mapping links resolve their Prowler findings.
    for (ctrl_id, expected_min) in [(&ctrl_auto, 1_usize), (&ctrl_adopted, 2), (&ctrl_item, 1)] {
        let (status, view) = send_json(
            &f.app,
            Method::GET,
            &format!("{CONTROLS}/{ctrl_id}/prowler-findings"),
            &f.operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{view}");
        assert!(
            view["findings"].as_array().unwrap().len() >= expected_min,
            "{view}"
        );
    }

    // Two findings on the same GuardDuty detector ARN produced two distinct check IDs, and long check rule_version <= 128.
    let (_, scan_findings) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    let finding_rows = scan_findings["findings"].as_array().unwrap();
    let check_ids: BTreeSet<&str> = finding_rows
        .iter()
        .map(|row| row["checkId"].as_str().unwrap())
        .collect();
    assert_eq!(check_ids.len(), 5);
    let max_rule_version_len: i32 = sqlx::query_scalar(
        "SELECT max(length(rule_version)) FROM connector_check_records WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert!(max_rule_version_len <= 128);

    // List framework suggestions: SOC2, ISO27001-2022, GDPR present; ISO27001-2013 and CIS-3.0 dropped at parse time.
    let (status, sugg_page) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/framework-suggestions"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sugg_page}");
    let suggestions = sugg_page["suggestions"].as_array().unwrap();
    assert_eq!(suggestions.len(), 3, "{suggestions:?}");
    assert!(
        !suggestions
            .iter()
            .any(|row| row["sourceFrameworkKey"] == "CIS-3.0")
    );
    assert!(
        !suggestions
            .iter()
            .any(|row| row["sourceFrameworkKey"] == "ISO27001-2013")
    );

    let find_suggestion = |key: &str| -> Value {
        suggestions
            .iter()
            .find(|row| row["sourceFrameworkKey"] == key)
            .cloned()
            .unwrap_or_else(|| panic!("missing suggestion for {key}: {suggestions:?}"))
    };
    let soc2_sugg = find_suggestion("SOC2");
    let iso2022_sugg = find_suggestion("ISO27001-2022");
    let gdpr_sugg = find_suggestion("GDPR");
    assert_eq!(soc2_sugg["suggestedRequirementIdentifier"], "CC6.1");
    assert_eq!(
        soc2_sugg["prowlerCheckIds"],
        json!(["iam_no_root_access_key"])
    );
    assert_eq!(iso2022_sugg["suggestedRequirementIdentifier"], "A.8.24");
    assert_eq!(gdpr_sugg["suggestedRequirementIdentifier"], "ART-32");

    // Stale expectedRevision returns 409 revision_changed.
    let soc2_id = soc2_sugg["id"].as_str().unwrap();
    let soc2_decision_path =
        format!("{IMPORTS}/{scan_id}/framework-suggestions/{soc2_id}/decision");
    let (status, stale) = send_json(
        &f.app,
        Method::POST,
        &soc2_decision_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "stale-rev",
            "decision": "confirm",
            "controlId": ctrl_target,
            "expectedRevision": 99,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"], "revision_changed");

    // Confirm SOC2 suggestion -> creates mapping AND legacy reference; exact retry returns 200; conflict returns 409.
    let confirm_soc2 = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "confirm-soc2",
        "decision": "confirm",
        "controlId": ctrl_target,
        "expectedRevision": 1,
    });
    let (status, confirmed) = send_json(
        &f.app,
        Method::POST,
        &soc2_decision_path,
        &f.operator,
        Some(confirm_soc2.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{confirmed}");
    assert_eq!(confirmed["suggestion"]["status"], "confirmed");
    assert_eq!(confirmed["suggestion"]["confirmedControlId"], ctrl_target);
    assert_eq!(
        confirmed["suggestion"]["prowlerCheckIds"],
        json!(["iam_no_root_access_key"])
    );

    let (status, retry_confirmed) = send_json(
        &f.app,
        Method::POST,
        &soc2_decision_path,
        &f.operator,
        Some(confirm_soc2),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retry_confirmed}");

    let (status, conflicting) = send_json(
        &f.app,
        Method::POST,
        &soc2_decision_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "dismiss-after-confirm",
            "decision": "dismiss",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflicting}");
    assert_eq!(conflicting["error"], "suggestion_already_decided");

    let target_control_i64 = ctrl_target.parse::<i64>().unwrap();
    let target_mappings: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM framework_requirement_mappings
         WHERE workspace_id = $1 AND control_id = $2",
    )
    .bind(&f.workspace)
    .bind(target_control_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let target_refs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_framework_references
         WHERE workspace_id = $1 AND control_id = $2 AND reference_code = 'CC6.1'",
    )
    .bind(&f.workspace)
    .bind(target_control_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(target_mappings, 1);
    assert_eq!(target_refs, 1);

    // ISO27001-2022 suggestion: explicit ISO 2022 target confirmation succeeds with 200 OK.
    let iso2022_id = iso2022_sugg["id"].as_str().unwrap();
    let iso2022_path = format!("{IMPORTS}/{scan_id}/framework-suggestions/{iso2022_id}/decision");
    let (status, iso_confirmed) = send_json(
        &f.app,
        Method::POST,
        &iso2022_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "iso-with-override",
            "decision": "confirm",
            "controlId": ctrl_target,
            "expectedRevision": 1,
            "packOrigin": "shipped",
            "packFramework": "iso-iec-27001",
            "packEdition": "2022",
            "requirementIdentifier": "A.8.24",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{iso_confirmed}");
    assert_eq!(iso_confirmed["suggestion"]["status"], "confirmed");

    // GDPR suggestion against inactive EU GDPR pack -> 409 framework_pack_not_active; dismissing succeeds with 0 new mappings.
    let gdpr_id = gdpr_sugg["id"].as_str().unwrap();
    let gdpr_path = format!("{IMPORTS}/{scan_id}/framework-suggestions/{gdpr_id}/decision");
    let (status, inactive) = send_json(
        &f.app,
        Method::POST,
        &gdpr_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "gdpr-inactive",
            "decision": "confirm",
            "controlId": ctrl_target,
            "expectedRevision": 1,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{inactive}");
    assert_eq!(inactive["error"], "framework_pack_not_active");

    let (status, dismissed) = send_json(
        &f.app,
        Method::POST,
        &gdpr_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "gdpr-dismiss",
            "decision": "dismiss",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dismissed}");
    assert_eq!(dismissed["suggestion"]["status"], "dismissed");

    let final_target_mappings: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM framework_requirement_mappings
         WHERE workspace_id = $1 AND control_id = $2",
    )
    .bind(&f.workspace)
    .bind(target_control_i64)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(final_target_mappings, 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn handles_declined_starter_controls_and_imported_controls_without_error() {
    let library_version = crate::control_register::starter_controls::library::require_valid()
        .unwrap()
        .version;

    // Part 1: Workspace with a declined starter control (`control_id IS NULL`).
    let f_declined = Fixture::new(None).await;
    activate_pack(
        &f_declined.app,
        &f_declined.workspace,
        &f_declined.operator,
        SOC2_PACK,
        "act-soc2-declined",
    )
    .await;

    let (status, adopted) = send_json(
        &f_declined.app,
        Method::POST,
        "/api/starter-controls/adoptions",
        &f_declined.operator,
        Some(json!({
            "workspaceId": f_declined.workspace,
            "memberId": "operator",
            "requestId": "adopt-with-decline-330-1",
            "libraryVersion": library_version,
            "packs": [{ "framework": "aicpa-soc2-security", "edition": "2017" }],
            "entryIds": ["logging-and-monitoring"],
            "shownEntryIds": ["logging-and-monitoring", "logging-and-monitoring-policy"],
            "ownerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{adopted}");
    assert_eq!(
        adopted["adoption"]["notAdopted"].as_array().unwrap().len(),
        1,
        "{adopted}"
    );
    let adopted_ctrl_id = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();

    let declined_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_adoption_entries
         WHERE workspace_id = $1 AND control_id IS NULL",
    )
    .bind(&f_declined.workspace)
    .fetch_one(&f_declined.pool)
    .await
    .unwrap();
    assert_eq!(declined_rows, 1);

    let (status, catalog_after_decline) = send_json(
        &f_declined.app,
        Method::GET,
        CATALOG,
        &f_declined.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{catalog_after_decline}");
    let guardduty_entry = catalog_after_decline["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["prowlerCheckId"] == "guardduty_is_enabled")
        .unwrap();
    assert!(
        guardduty_entry["matchedControls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ctrl| ctrl["controlId"] == adopted_ctrl_id),
        "{guardduty_entry}"
    );

    // Part 2: Workspace with an imported control (`library_entry_id IS NULL`).
    let f_imported = Fixture::new(None).await;
    let observed = f_imported.db_now().await - TimeDelta::minutes(10);
    activate_pack(
        &f_imported.app,
        &f_imported.workspace,
        &f_imported.operator,
        SOC2_PACK,
        "act-soc2-imported",
    )
    .await;

    let control_list = json!({
        "formatVersion": 1,
        "controls": [{
            "title": "Imported S3 public access control",
            "objective": "Block public access on AWS S3 accounts.",
            "scope": "Production AWS account",
            "reviewInterval": "quarterly",
            "requirements": ["CC6.1"],
        }],
    })
    .to_string();
    let (status, imported_resp) = send_json(
        &f_imported.app,
        Method::POST,
        "/api/starter-controls/imports",
        &f_imported.operator,
        Some(json!({
            "workspaceId": f_imported.workspace,
            "memberId": "operator",
            "requestId": "import-ctrl-330-1",
            "ownerMemberId": "operator",
            "format": "json",
            "content": control_list,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported_resp}");
    let imported_ctrl_id = imported_resp["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    let imported_ctrl_i64 = imported_ctrl_id.parse::<i64>().unwrap();

    let null_entry_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_adoption_entries
         WHERE workspace_id = $1 AND control_id = $2 AND library_entry_id IS NULL",
    )
    .bind(&f_imported.workspace)
    .bind(imported_ctrl_i64)
    .fetch_one(&f_imported.pool)
    .await
    .unwrap();
    assert_eq!(null_entry_rows, 1);

    // Link the imported control via an active evidence item rule so we also verify live resolution.
    let (status, item_resp) = send_json(
        &f_imported.app,
        Method::POST,
        &format!("{CONTROLS}/{imported_ctrl_id}/evidence-items"),
        &f_imported.operator,
        Some(json!({
            "workspaceId": f_imported.workspace,
            "memberId": "operator",
            "requestId": "item-iam-imported-330-1",
            "name": "IAM root access keys absent",
            "description": "Checks that the AWS root account has no access keys.",
            "type": "automated",
            "cadence": "continuous",
            "interval": null,
            "providingRole": "Security",
            "need": "suggested",
            "requiredWhen": null,
            "rule": "aws-root-no-access-keys@1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{item_resp}");

    let (status, _) = send_json(
        &f_imported.app,
        Method::PUT,
        SETTINGS,
        &f_imported.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, scan) = upload_report(
        &f_imported.app,
        &f_imported.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_A,
            "iam_no_root_access_key",
            "iam",
            "us-east-1",
            observed,
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan}");
    let scan_id = scan["import"]["id"].as_str().unwrap().to_owned();

    // All three catalog/control query paths must succeed (200 OK) with the imported control.
    let (status, catalog_imported) = send_json(
        &f_imported.app,
        Method::GET,
        CATALOG,
        &f_imported.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{catalog_imported}");
    let iam_entry = catalog_imported["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["prowlerCheckId"] == "iam_no_root_access_key")
        .unwrap();
    assert!(
        iam_entry["matchedControls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ctrl| ctrl["controlId"] == imported_ctrl_id),
        "{iam_entry}"
    );

    let (status, ctrl_findings) = send_json(
        &f_imported.app,
        Method::GET,
        &format!("{CONTROLS}/{imported_ctrl_id}/prowler-findings"),
        &f_imported.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ctrl_findings}");
    assert_eq!(
        ctrl_findings["catalogRuleIds"],
        json!(["aws-root-no-access-keys"])
    );
    assert_eq!(ctrl_findings["findings"].as_array().unwrap().len(), 1);

    let (status, filtered_scan_findings) = send_json(
        &f_imported.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings?controlId={imported_ctrl_id}"),
        &f_imported.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{filtered_scan_findings}");
    assert_eq!(
        filtered_scan_findings["findings"].as_array().unwrap().len(),
        1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn confirms_framework_suggestion_locking_pack_before_control_without_deadlock() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    activate_pack(
        &f.app,
        &f.workspace,
        &f.operator,
        SOC2_PACK,
        "act-soc2-lock",
    )
    .await;
    let ctrl_id = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-lock-order",
        "Lock order verification control",
        "operator",
        None,
    )
    .await;
    let control_id_i64 = ctrl_id.parse::<i64>().unwrap();

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let mut spec = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    spec.compliance = Some(json!({ "SOC2": ["cc_6_1"] }));
    let (status, imported) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[spec])).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    let (_, suggs) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/framework-suggestions"),
        &f.operator,
        None,
    )
    .await;
    let suggestion_id = suggs["suggestions"][0]["id"].as_str().unwrap().to_owned();
    let decision_path =
        format!("{IMPORTS}/{scan_id}/framework-suggestions/{suggestion_id}/decision");

    let pack_id: i64 = sqlx::query_scalar(
        "SELECT id FROM framework_packs
         WHERE workspace_id = $1 AND origin = 'shipped'
           AND framework = 'aicpa-soc2-security' AND edition = '2017'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    // Tx A holds `FOR UPDATE OF p` on the active framework pack (same first lock as `gaps::map`).
    let mut tx_a = f.pool.begin().await.unwrap();
    let tx_a_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_a)
        .await
        .unwrap();
    let locked_pack: i64 = sqlx::query_scalar(
        "SELECT p.id FROM framework_packs p
         WHERE p.workspace_id = $1 AND p.id = $2
         FOR UPDATE OF p",
    )
    .bind(&f.workspace)
    .bind(pack_id)
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();
    assert_eq!(locked_pack, pack_id);

    // Launch Tx B (`confirm` decision) concurrently.
    let app_b = f.app.clone();
    let cookie_b = f.operator.clone();
    let payload_b = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "lock-order-confirm-330-6",
        "decision": "confirm",
        "controlId": ctrl_id,
        "expectedRevision": 1,
    });
    let tx_b = tokio::spawn(async move {
        send_json(
            &app_b,
            Method::POST,
            &decision_path,
            &cookie_b,
            Some(payload_b),
        )
        .await
    });

    // Wait deterministically until Tx B is blocked on Tx A's `framework_packs` lock.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1
                 FROM pg_stat_activity a
                 WHERE a.pid <> $1
                   AND $1 = ANY(pg_blocking_pids(a.pid))
             )",
        )
        .bind(tx_a_pid)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        if blocked {
            break;
        }
        assert!(
            !tx_b.is_finished(),
            "confirm request finished before blocking on framework_packs lock"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for confirm request to block on framework_packs lock"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Because Tx B locks `framework_packs` BEFORE `program_controls`, Tx A can now acquire
    // `program_controls FOR UPDATE` with zero AB/BA deadlock (`40P01`).
    let locked_control: i64 = sqlx::query_scalar(
        "SELECT id FROM program_controls
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&f.workspace)
    .bind(control_id_i64)
    .fetch_one(&mut *tx_a)
    .await
    .expect("Tx A must acquire program_controls FOR UPDATE without deadlocking");
    assert_eq!(locked_control, control_id_i64);
    tx_a.commit().await.unwrap();

    // Once Tx A commits, Tx B finishes cleanly and confirms the suggestion.
    let (status, confirmed) = tx_b.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{confirmed}");
    assert_eq!(confirmed["suggestion"]["status"], "confirmed");
    assert_eq!(confirmed["suggestion"]["confirmedControlId"], ctrl_id);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn groups_framework_suggestions_per_requirement_with_ordered_check_ids_and_confirms_once() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    activate_pack(&f.app, &f.workspace, &f.operator, SOC2_PACK, "act-soc2-g").await;
    activate_pack(&f.app, &f.workspace, &f.operator, ISO_PACK, "act-iso-g").await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let ctrl_target = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-map-once",
        "Access Control Mapped Once",
        "operator",
        None,
    )
    .await;

    let mut s3_first = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    s3_first.finding_uid = "prowler-grp-1".to_owned();
    s3_first.compliance = Some(json!({
        "SOC2": ["cc_6_1"],
        "ISO27001-2022": ["A.8.24"],
    }));

    let mut ct_second = FindingSpec::new(
        ACCOUNT_A,
        "cloudtrail_multi_region_enabled",
        "cloudtrail",
        "us-east-1",
        observed,
    );
    ct_second.finding_uid = "prowler-grp-2".to_owned();
    ct_second.compliance = Some(json!({
        "SOC2": ["CC6.1"],
    }));

    // Repeat the first check ID on another resource to verify deduplication and stable order.
    let mut s3_repeat = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "eu-west-1",
        observed,
    );
    s3_repeat.finding_uid = "prowler-grp-3".to_owned();
    s3_repeat.resource_uid = format!("arn:aws:s3:eu-west-1:{ACCOUNT_A}:account-repeat");
    s3_repeat.compliance = Some(json!({
        "SOC2": ["cc_6_1"],
    }));

    let mut kms_third = FindingSpec::new(
        ACCOUNT_A,
        "kms_key_not_publicly_accessible",
        "kms",
        "eu-west-1",
        observed,
    );
    kms_third.finding_uid = "prowler-grp-4".to_owned();
    kms_third.compliance = Some(json!({
        "SOC2-2017": ["CC_6_1"],
        "ISO27001-2022": ["A.8.24"],
    }));

    let (status, imported) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[s3_first, ct_second, s3_repeat, kms_third]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();
    let scan_id_i64: i64 = scan_id.parse().unwrap();

    // Four findings across three checks tagged two distinct shipped requirements:
    // exactly two suggestion rows must exist for the scan.
    assert_eq!(imported["frameworkSuggestions"]["total"], 2);
    assert_eq!(imported["frameworkSuggestions"]["pending"], 2);

    let stored_rows: Vec<(String, String, Vec<String>)> = sqlx::query_as(
        "SELECT framework, suggested_requirement_identifier, prowler_check_ids
         FROM prowler_framework_tag_suggestions
         WHERE workspace_id = $1 AND scan_id = $2
         ORDER BY id ASC",
    )
    .bind(&f.workspace)
    .bind(scan_id_i64)
    .fetch_all(&f.pool)
    .await
    .unwrap();
    assert_eq!(stored_rows.len(), 2, "{stored_rows:?}");
    let stored_soc2 = stored_rows
        .iter()
        .find(|(framework, _, _)| framework == "soc2")
        .expect("stored soc2 suggestion");
    let stored_iso = stored_rows
        .iter()
        .find(|(framework, _, _)| framework == "iso27001")
        .expect("stored iso27001 suggestion");
    assert_eq!(
        *stored_soc2,
        (
            "soc2".to_owned(),
            "CC6.1".to_owned(),
            vec![
                "s3_account_level_public_access_blocks".to_owned(),
                "cloudtrail_multi_region_enabled".to_owned(),
                "kms_key_not_publicly_accessible".to_owned(),
            ],
        )
    );
    assert_eq!(
        *stored_iso,
        (
            "iso27001".to_owned(),
            "A.8.24".to_owned(),
            vec![
                "s3_account_level_public_access_blocks".to_owned(),
                "kms_key_not_publicly_accessible".to_owned(),
            ],
        )
    );

    // Database UNIQUE (workspace_id, scan_id, framework, suggested_requirement_identifier) rejects a
    // second row for the same scan requirement even under a different check list or source key.
    let dup_insert = sqlx::query(
        "INSERT INTO prowler_framework_tag_suggestions (
             workspace_id, scan_id, prowler_check_ids, framework, source_framework_key,
             source_requirement_code, suggested_pack_framework, suggested_pack_edition,
             suggested_requirement_identifier
         ) VALUES ($1, $2, ARRAY['other_check'], 'soc2', 'SOC2-2017', 'CC6.1',
                   'aicpa-soc2-security', '2017', 'CC6.1')",
    )
    .bind(&f.workspace)
    .bind(scan_id_i64)
    .execute(&f.pool)
    .await;
    let dup_err = dup_insert.expect_err("duplicate (scan, framework, requirement) must fail");
    assert_eq!(
        dup_err
            .as_database_error()
            .and_then(|err| err.code())
            .as_deref(),
        Some("23505"),
        "expected unique violation, got {dup_err}"
    );

    let (status, page) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/framework-suggestions"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let suggestions = page["suggestions"].as_array().unwrap();
    assert_eq!(suggestions.len(), 2, "{suggestions:?}");

    let soc2 = suggestions
        .iter()
        .find(|row| row["framework"] == "soc2")
        .expect("soc2 suggestion in page");
    assert_eq!(soc2["suggestedPackFramework"], "aicpa-soc2-security");
    assert_eq!(soc2["suggestedPackEdition"], "2017");
    assert_eq!(soc2["suggestedRequirementIdentifier"], "CC6.1");
    assert!(soc2.get("prowlerCheckId").is_none());
    let expected_soc2_checks = json!([
        "s3_account_level_public_access_blocks",
        "cloudtrail_multi_region_enabled",
        "kms_key_not_publicly_accessible",
    ]);
    assert_eq!(soc2["prowlerCheckIds"], expected_soc2_checks);

    let iso = suggestions
        .iter()
        .find(|row| row["framework"] == "iso27001")
        .expect("iso27001 suggestion in page");
    assert_eq!(iso["suggestedRequirementIdentifier"], "A.8.24");
    let expected_iso_checks = json!([
        "s3_account_level_public_access_blocks",
        "kms_key_not_publicly_accessible",
    ]);
    assert_eq!(iso["prowlerCheckIds"], expected_iso_checks);

    // Confirm SOC 2 CC6.1 once for the scan; decision response and idempotent retry both return
    // the ordered list of check IDs.
    let soc2_id = soc2["id"].as_str().unwrap();
    let soc2_decision_path =
        format!("{IMPORTS}/{scan_id}/framework-suggestions/{soc2_id}/decision");
    let confirm_body = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "requestId": "confirm-grouped-soc2",
        "decision": "confirm",
        "controlId": ctrl_target,
        "expectedRevision": 1,
    });
    let (status, confirmed) = send_json(
        &f.app,
        Method::POST,
        &soc2_decision_path,
        &f.operator,
        Some(confirm_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{confirmed}");
    assert_eq!(confirmed["suggestion"]["status"], "confirmed");
    assert_eq!(confirmed["suggestion"]["confirmedControlId"], ctrl_target);
    assert_eq!(
        confirmed["suggestion"]["prowlerCheckIds"],
        expected_soc2_checks
    );

    let (status, retry) = send_json(
        &f.app,
        Method::POST,
        &soc2_decision_path,
        &f.operator,
        Some(confirm_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{retry}");
    assert_eq!(retry["suggestion"]["prowlerCheckIds"], expected_soc2_checks);

    // Dismiss ISO 27001 A.8.24; decision response carries its ordered check IDs.
    let iso_id = iso["id"].as_str().unwrap();
    let iso_decision_path = format!("{IMPORTS}/{scan_id}/framework-suggestions/{iso_id}/decision");
    let (status, dismissed) = send_json(
        &f.app,
        Method::POST,
        &iso_decision_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "dismiss-grouped-iso",
            "decision": "dismiss",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{dismissed}");
    assert_eq!(dismissed["suggestion"]["status"], "dismissed");
    assert_eq!(
        dismissed["suggestion"]["prowlerCheckIds"],
        expected_iso_checks
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unmapped_overclaiming_prowler_checks_never_auto_link_to_stricter_aws_controls() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    let stricter_controls = [
        (
            "s3_account_level_public_access_blocks",
            "s3",
            "global",
            "5.51.0",
            "aws-s3-account-public-access-block",
            create_control(
                &f.app,
                &f.workspace,
                &f.operator,
                "ctrl-s3-bpa",
                "S3 all four BPA settings",
                "operator",
                Some("aws-s3-account-public-access-block@1"),
            )
            .await,
        ),
        (
            "s3_bucket_object_lock",
            "s3",
            "regional",
            "5.51.0",
            "aws-s3-object-lock-compliance",
            create_control(
                &f.app,
                &f.workspace,
                &f.operator,
                "ctrl-s3-lock",
                "S3 Object Lock compliance mode",
                "operator",
                Some("aws-s3-object-lock-compliance@1"),
            )
            .await,
        ),
        (
            "backup_vaults_lock_enabled",
            "backup",
            "regional",
            "5.52.0",
            "aws-backup-vault-lock-immutability",
            create_control(
                &f.app,
                &f.workspace,
                &f.operator,
                "ctrl-backup-lock",
                "Backup Vault Lock immutability",
                "operator",
                Some("aws-backup-vault-lock-immutability@1"),
            )
            .await,
        ),
        (
            "cloudtrail_multi_region_enabled",
            "cloudtrail",
            "regional",
            "5.51.0",
            "aws-cloudtrail-all-regions",
            create_control(
                &f.app,
                &f.workspace,
                &f.operator,
                "ctrl-ct-all",
                "CloudTrail all regions management events",
                "operator",
                Some("aws-cloudtrail-all-regions@1"),
            )
            .await,
        ),
    ];

    let mapped_control = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-gd-mapped",
        "GuardDuty enabled",
        "operator",
        Some("aws-guardduty-enabled@1"),
    )
    .await;

    // Catalog keeps all 4 checks with scope/minVersion metadata, null catalogRuleId/Version, and empty matchedControls.
    let (status, cat) = send_json(
        &f.app,
        Method::GET,
        &format!("{CATALOG}?version=5.54.0"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cat}");
    let checks = cat["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 51);
    for (check_id, service, scope_kind, min_ver, _, _) in &stricter_controls {
        let entry = checks
            .iter()
            .find(|row| row["prowlerCheckId"] == *check_id)
            .unwrap_or_else(|| panic!("missing catalog check {check_id}"));
        assert_eq!(entry["service"], *service, "{entry}");
        assert_eq!(entry["scopeKind"], *scope_kind, "{entry}");
        assert_eq!(entry["minProwlerVersion"], *min_ver, "{entry}");
        assert!(entry["catalogRuleId"].is_null(), "{entry}");
        assert!(entry["catalogRuleVersion"].is_null(), "{entry}");
        assert_eq!(entry["matchedControls"], json!([]), "{entry}");
    }
    let gd_entry = checks
        .iter()
        .find(|row| row["prowlerCheckId"] == "guardduty_is_enabled")
        .unwrap();
    assert_eq!(gd_entry["catalogRuleId"], "aws-guardduty-enabled");
    assert_eq!(gd_entry["catalogRuleVersion"], "aws-guardduty-enabled@1");
    assert!(
        gd_entry["matchedControls"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ctrl| ctrl["controlId"] == mapped_control),
        "{gd_entry}"
    );

    // Expanding any of the 4 stricter AWS catalog rules in settings is rejected (no Prowler check maps to them).
    for (_, _, _, _, rule_id, _) in &stricter_controls {
        let (status, err) = send_json(
            &f.app,
            Method::PUT,
            SETTINGS,
            &f.operator,
            Some(json!({
                "awsAccountId": ACCOUNT_A,
                "catalogRuleIds": [rule_id],
            })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rule_id}: {err}");
    }

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Import passing findings for all 4 unmapped checks plus the validly mapped GuardDuty check.
    let mut specs: Vec<FindingSpec<'_>> = stricter_controls
        .iter()
        .enumerate()
        .map(|(idx, (check_id, service, _, _, _, _))| {
            let mut spec = FindingSpec::new(
                ACCOUNT_A,
                check_id,
                service,
                "us-east-1",
                observed + TimeDelta::seconds(idx as i64),
            );
            spec.version = "5.54.0";
            spec
        })
        .collect();
    let mut gd_spec = FindingSpec::new(
        ACCOUNT_A,
        "guardduty_is_enabled",
        "guardduty",
        "us-east-1",
        observed + TimeDelta::seconds(10),
    );
    gd_spec.version = "5.54.0";
    specs.push(gd_spec);

    let (status, imported) =
        upload_report(&f.app, &f.operator, None, encode_findings(&specs)).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    let (status, findings_page) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{findings_page}");
    let finding_rows = findings_page["findings"].as_array().unwrap();
    assert_eq!(finding_rows.len(), 5);

    for (check_id, _, _, _, _, ctrl_id) in &stricter_controls {
        let row = finding_rows
            .iter()
            .find(|item| item["prowlerCheckId"] == *check_id)
            .unwrap();
        assert!(row["catalogRuleId"].is_null(), "{row}");
        assert!(row["catalogRuleVersion"].is_null(), "{row}");

        let check_record_id = row["checkId"].as_str().unwrap();
        let (stored_rule_id, stored_rule_version): (String, String) = sqlx::query_as(
            "SELECT rule_id, rule_version FROM connector_check_records
             WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&f.workspace)
        .bind(check_record_id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(stored_rule_id, format!("prowler.{check_id}"));
        assert_eq!(stored_rule_version, format!("prowler.{check_id}@1"));

        let (status, ctrl_view) = send_json(
            &f.app,
            Method::GET,
            &format!("{CONTROLS}/{ctrl_id}/prowler-findings"),
            &f.operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{ctrl_view}");
        assert_eq!(ctrl_view["findings"], json!([]), "{check_id}: {ctrl_view}");
        assert_eq!(ctrl_view["summary"]["passingCount"], 0);
        assert_eq!(ctrl_view["summary"]["hasPassingEvidence"], false);
    }

    // Validly mapped GuardDuty check still links to its AWS control and adds passing evidence.
    let (status, gd_ctrl_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{mapped_control}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gd_ctrl_view}");
    assert_eq!(gd_ctrl_view["findings"].as_array().unwrap().len(), 1);
    assert_eq!(gd_ctrl_view["summary"]["passingCount"], 1);
    assert_eq!(gd_ctrl_view["summary"]["hasPassingEvidence"], true);
}
