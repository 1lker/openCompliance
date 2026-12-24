use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn marks_unscanned_expected_scope_not_assessed_without_adding_passing_control_evidence() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(15);

    // Three controls:
    // C1 -> global IAM root access key check (will pass)
    // C2 -> GuardDuty check (expected, ZERO findings in scan)
    // C3 -> regional EBS default encryption check (expected in us-east-1 AND eu-west-1, only us-east-1 scanned)
    let ctrl_c1 = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "c1",
        "No root access keys",
        "operator",
        Some("aws-root-no-access-keys@1"),
    )
    .await;
    let ctrl_c2 = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "c2",
        "GuardDuty threat detection",
        "operator",
        Some("aws-guardduty-enabled@1"),
    )
    .await;
    let ctrl_c3 = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "c3",
        "EBS default encryption",
        "operator",
        Some("aws-ec2-ebs-default-encryption@1"),
    )
    .await;

    // Verify catalog version filtering and verified Prowler documentation links.
    let (status, cat_551) = send_json(
        &f.app,
        Method::GET,
        &format!("{CATALOG}?version=5.51.0"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cat_551}");
    assert!(
        !cat_551["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["prowlerCheckId"] == "backup_vaults_lock_enabled")
    );
    let releases = cat_551["supportedReleases"].as_array().unwrap();
    assert_eq!(releases.len(), 4);
    for release in releases {
        assert!(
            release["releaseNotesUrl"]
                .as_str()
                .unwrap()
                .starts_with("https://github.com/prowler-cloud/prowler/releases/tag/")
        );
        assert!(
            release["reportingDocsUrl"]
                .as_str()
                .unwrap()
                .starts_with("https://github.com/prowler-cloud/prowler/blob/")
        );
        assert!(
            release["mutelistDocsUrl"]
                .as_str()
                .unwrap()
                .starts_with("https://github.com/prowler-cloud/prowler/blob/")
        );
    }

    let (status, cat_552) = send_json(
        &f.app,
        Method::GET,
        &format!("{CATALOG}?version=5.52.0"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cat_552}");
    assert!(
        cat_552["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["prowlerCheckId"] == "backup_vaults_lock_enabled")
    );
    assert!(
        cat_552["services"]
            .as_array()
            .unwrap()
            .iter()
            .any(|service| service == "backup")
    );

    // Save expected scope combining catalog rule IDs + regions (ap-southeast-2 unscanned) + services (kms unscanned).
    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "catalogRuleIds": [
                "aws-root-no-access-keys",
                "aws-guardduty-enabled",
                "aws-ec2-ebs-default-encryption",
            ],
            "expectedRegions": ["us-east-1", "eu-west-1", "ap-southeast-2"],
            "expectedServices": ["iam", "ec2", "kms"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Before ANY scan is imported, control C2 shows synthesized `not_assessed` items and hasPassingEvidence == false.
    let (status, pre_c2) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_c2}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pre_c2}");
    assert_eq!(pre_c2["summary"]["passingCount"], 0);
    assert!(pre_c2["summary"]["notAssessedCount"].as_i64().unwrap() >= 1);
    assert_eq!(pre_c2["summary"]["hasPassingEvidence"], false);
    assert!(
        pre_c2["scopeAssessments"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["assessmentState"] == "not_assessed" && item["verdict"].is_null())
    );

    // Import scan:
    // - Global IAM root access key check passes in us-east-1
    // - Regional EBS encryption check passes ONLY in us-east-1 (NOT in eu-west-1 or ap-southeast-2)
    // - Another unrelated check runs in eu-west-1 (so eu-west-1 region is assessed, yet EBS@eu-west-1 is NOT!)
    // - GuardDuty has ZERO findings; ap-southeast-2 has ZERO findings; kms has ZERO findings.
    let report = encode_findings(&[
        FindingSpec::new(
            ACCOUNT_A,
            "iam_no_root_access_key",
            "iam",
            "us-east-1",
            observed,
        ),
        FindingSpec::new(
            ACCOUNT_A,
            "ec2_ebs_default_encryption",
            "ec2",
            "us-east-1",
            observed,
        ),
        FindingSpec::new(
            ACCOUNT_A,
            "rds_instance_storage_encrypted",
            "rds",
            "eu-west-1",
            observed,
        ),
    ]);
    let (status, imported) = upload_report(&f.app, &f.operator, None, report).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");

    let assessments = imported["scopeAssessments"].as_array().unwrap();
    let find_scope = |kind: &str, key: &str| -> Value {
        assessments
            .iter()
            .find(|item| item["itemKind"] == kind && item["itemKey"] == key)
            .cloned()
            .unwrap_or_else(|| panic!("missing scope assessment ({kind}, {key}): {assessments:?}"))
    };

    // Every expected item is either assessed with a verdict or not_assessed with null verdict.
    for item in assessments {
        let state = item["assessmentState"].as_str().unwrap();
        if state == "assessed" {
            assert!(item["verdict"].is_string(), "{item}");
        } else {
            assert_eq!(state, "not_assessed", "{item}");
            assert!(item["verdict"].is_null(), "{item}");
            assert_eq!(item["findingCount"], 0, "{item}");
        }
    }

    assert_eq!(
        find_scope("check", "iam_no_root_access_key")["assessmentState"],
        "assessed"
    );
    assert_eq!(
        find_scope("check", "iam_no_root_access_key")["verdict"],
        "passed"
    );
    assert_eq!(
        find_scope("check", "guardduty_is_enabled")["assessmentState"],
        "not_assessed"
    );
    assert!(find_scope("check", "guardduty_is_enabled")["verdict"].is_null());

    assert_eq!(
        find_scope("region", "us-east-1")["assessmentState"],
        "assessed"
    );
    assert_eq!(
        find_scope("region", "eu-west-1")["assessmentState"],
        "assessed"
    );
    assert_eq!(
        find_scope("region", "ap-southeast-2")["assessmentState"],
        "not_assessed"
    );
    assert!(find_scope("region", "ap-southeast-2")["verdict"].is_null());

    assert_eq!(find_scope("service", "iam")["assessmentState"], "assessed");
    assert_eq!(find_scope("service", "ec2")["assessmentState"], "assessed");
    assert_eq!(
        find_scope("service", "kms")["assessmentState"],
        "not_assessed"
    );
    assert!(find_scope("service", "kms")["verdict"].is_null());

    // Cross-dimension check_region: EBS passed in us-east-1, NOT assessed in eu-west-1 & ap-southeast-2.
    assert_eq!(
        find_scope("check_region", "ec2_ebs_default_encryption@us-east-1")["verdict"],
        "passed"
    );
    assert_eq!(
        find_scope("check_region", "ec2_ebs_default_encryption@eu-west-1")["assessmentState"],
        "not_assessed"
    );
    assert_eq!(
        find_scope("check_region", "ec2_ebs_default_encryption@ap-southeast-2")["assessmentState"],
        "not_assessed"
    );
    // Parent regional check MUST NOT be `passed` when any expected region was not assessed!
    assert_eq!(
        find_scope("check", "ec2_ebs_default_encryption")["assessmentState"],
        "assessed"
    );
    assert_eq!(
        find_scope("check", "ec2_ebs_default_encryption")["verdict"],
        "insufficient_evidence"
    );

    // Control C1 (global passing check) has passing evidence; C2 and C3 MUST NOT.
    let (_, c1_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_c1}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(c1_view["summary"]["passingCount"], 1);
    assert_eq!(c1_view["summary"]["notAssessedCount"], 0);
    assert_eq!(c1_view["summary"]["hasPassingEvidence"], true);

    let (_, c2_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_c2}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(c2_view["summary"]["passingCount"], 0);
    assert!(c2_view["summary"]["notAssessedCount"].as_i64().unwrap() >= 1);
    assert_eq!(c2_view["summary"]["hasPassingEvidence"], false);

    let (_, c3_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_c3}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert!(c3_view["summary"]["notAssessedCount"].as_i64().unwrap() >= 2);
    assert_eq!(c3_view["summary"]["hasPassingEvidence"], false);

    // Verify zero passing `checks` for GuardDuty and zero `control_evidence_links` created automatically.
    let guardduty_passing_checks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM checks c
         JOIN connector_check_records r ON (r.workspace_id, r.check_id) = (c.workspace_id, c.id)
         WHERE c.workspace_id = $1 AND r.rule_id = 'aws-guardduty-enabled' AND c.status = 'passed'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let evidence_links: i64 =
        sqlx::query_scalar("SELECT count(*) FROM control_evidence_links WHERE workspace_id = $1")
            .bind(&f.workspace)
            .fetch_one(&f.pool)
            .await
            .unwrap();
    assert_eq!(guardduty_passing_checks, 0);
    assert_eq!(evidence_links, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn keeps_native_aws_test_catalog_overview_and_remediation_disconnect_isolated() {
    let f = Fixture::new(Some(ACCOUNT_A)).await;
    let observed = f.db_now().await - TimeDelta::minutes(15);

    // Import multiple Prowler findings mapped to native AWS rules (including a failed IAM root access key finding).
    let mut failed_iam = FindingSpec::new(
        ACCOUNT_A,
        "iam_no_root_access_key",
        "iam",
        "us-east-1",
        observed,
    );
    failed_iam.status_code = "FAIL";
    let pass_ebs = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_default_encryption",
        "ec2",
        "eu-west-1",
        observed,
    );
    let pass_rds = FindingSpec::new(
        ACCOUNT_A,
        "rds_instance_storage_encrypted",
        "rds",
        "ap-southeast-2",
        observed,
    );
    let (status, imported) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[failed_iam, pass_ebs, pass_rds]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    // 1. Native AWS test_catalog stays unrun (`never_run`) and shows zero `prowler:` targets.
    let (status, catalog_list) =
        send_json(&f.app, Method::GET, "/api/test-catalog", &f.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{catalog_list}");
    let iam_rule = catalog_list["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == "aws-root-no-access-keys")
        .unwrap();
    assert_eq!(iam_rule["state"], "never_run", "{iam_rule}");
    assert!(
        !catalog_list.to_string().contains("prowler:"),
        "native catalog must not leak prowler targets"
    );

    let (status, rule_detail) = send_json(
        &f.app,
        Method::GET,
        "/api/test-catalog/aws-root-no-access-keys",
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rule_detail}");
    assert_eq!(rule_detail["entry"]["state"], "never_run", "{rule_detail}");
    assert_eq!(rule_detail["runs"].as_array().unwrap().len(), 0);

    // 2. Workspace overview counts Prowler checks in total/passed/failed, but repositoryCount stays 0!
    let (status, overview) =
        send_json(&f.app, Method::GET, "/api/overview", &f.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["total"], 3);
    assert_eq!(overview["passed"], 2);
    assert_eq!(overview["failed"], 1);
    assert_eq!(overview["repositoryCount"], 0);

    // 3. Open a remediation task on the failed Prowler check, disconnect live AWS connector,
    //    and confirm the Prowler remediation task is NOT marked disconnected and CANNOT close without proof.
    let (_, findings_page) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings?verdict=fail"),
        &f.operator,
        None,
    )
    .await;
    let failed_check_id = findings_page["findings"][0]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, task) = send_json(
        &f.app,
        Method::POST,
        "/api/remediations",
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "rem-prowler-1",
            "sourceKind": "connector_check",
            "sourceId": failed_check_id,
            "ownerMemberId": "operator",
            "severity": "high",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    let task_id = task["id"].as_str().unwrap().to_owned();

    let (status, _) = send_json(
        &f.app,
        Method::POST,
        "/api/connectors/inventory/aws/disconnect",
        &f.operator,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, read_task) = send_json(
        &f.app,
        Method::GET,
        &format!("/api/remediations/{task_id}"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{read_task}");
    assert_eq!(read_task["connectorDisconnected"], false);
    assert!(read_task["connectorDisconnectedAt"].is_null());

    let (status, close_refused) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/remediations/{task_id}/close"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "note": "Attempting close without proof after live AWS disconnect.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{close_refused}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn handles_two_scan_pass_then_not_assessed_and_multi_check_catalog_rule() {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;

    let ctrl_gd = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-f3-gd",
        "GuardDuty monitoring",
        "operator",
        Some("aws-guardduty-enabled@1"),
    )
    .await;
    let ctrl_policy = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-f3-policy",
        "Password policy",
        "operator",
        Some("aws-iam-password-policy@1"),
    )
    .await;
    let ctrl_lock = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-f3-lock",
        "Backup vault lock immutability",
        "operator",
        Some("aws-backup-vault-lock-immutability@1"),
    )
    .await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedChecks": ["guardduty_is_enabled", "backup_vaults_lock_enabled"],
            "catalogRuleIds": ["aws-iam-password-policy"],
            "expectedRegions": ["us-east-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Scan T1 (5.53.0 at now - 2h): GuardDuty PASS in us-east-1.
    let t1_bytes = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "guardduty_is_enabled",
        "guardduty",
        "us-east-1",
        now - TimeDelta::hours(2),
    )]);
    let (status, t1) = upload_report(&f.app, &f.operator, None, t1_bytes).await;
    assert_eq!(status, StatusCode::CREATED, "{t1}");
    let t1_id = t1["import"]["id"].as_str().unwrap().to_owned();

    // Scan T2 (5.51.0 at now - 10m):
    // - 0 findings for guardduty_is_enabled (now not_assessed!)
    // - Only the minimum length check PASS (omits the other checks of aws-iam-password-policy)
    // - 5.51.0 omits version-gated backup_vaults_lock_enabled (min 5.52.0)
    let mut policy_551 = FindingSpec::new(
        ACCOUNT_A,
        "iam_password_policy_minimum_length_14",
        "iam",
        "us-east-1",
        now - TimeDelta::minutes(10),
    );
    policy_551.version = "5.51.0";
    let (status, t2) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[policy_551])).await;
    assert_eq!(status, StatusCode::CREATED, "{t2}");

    // F3: GuardDuty default control view has passingCount == 0, notAssessedCount >= 1,
    // hasPassingEvidence == false, while T1's finding stays preserved under includeSuperseded=true.
    let (status, gd_current) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_gd}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gd_current}");
    assert_eq!(gd_current["summary"]["passingCount"], 0, "{gd_current}");
    assert!(
        gd_current["summary"]["notAssessedCount"].as_i64().unwrap() >= 1,
        "{gd_current}"
    );
    assert_eq!(
        gd_current["summary"]["hasPassingEvidence"], false,
        "{gd_current}"
    );
    assert_eq!(
        gd_current["findings"].as_array().unwrap().len(),
        0,
        "{gd_current}"
    );

    let (status, gd_history) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_gd}/prowler-findings?includeSuperseded=true"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gd_history}");
    let history_rows = gd_history["findings"].as_array().unwrap();
    assert_eq!(history_rows.len(), 1, "{gd_history}");
    assert_eq!(history_rows[0]["scanId"], t1_id);

    // Multi-check catalog rule (`aws-iam-password-policy`): the reuse check is not_assessed -> no pass!
    let (status, policy_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_policy}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{policy_view}");
    assert!(
        policy_view["summary"]["notAssessedCount"].as_i64().unwrap() >= 1,
        "{policy_view}"
    );
    assert_eq!(
        policy_view["summary"]["hasPassingEvidence"], false,
        "{policy_view}"
    );
    assert!(
        policy_view["scopeAssessments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| {
                row["itemKind"] == "check"
                    && row["itemKey"] == "iam_password_policy_reuse_24"
                    && row["assessmentState"] == "not_assessed"
            }),
        "{policy_view}"
    );

    // Version-gated check (`backup_vaults_lock_enabled` with 5.51.0 scan) -> not_assessed on the scan,
    // while `ctrl_lock` (`aws-backup-vault-lock-immutability@1`) stays unlinked from the weaker check.
    assert!(
        t2["scopeAssessments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| {
                row["itemKind"] == "check"
                    && row["itemKey"] == "backup_vaults_lock_enabled"
                    && row["catalogRuleId"].is_null()
                    && row["assessmentState"] == "not_assessed"
            }),
        "{t2}"
    );
    let (status, lock_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_lock}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{lock_view}");
    assert_eq!(lock_view["findings"].as_array().unwrap().len(), 0);
    assert_eq!(
        lock_view["summary"]["hasPassingEvidence"], false,
        "{lock_view}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn marks_cloudtrail_multi_region_enabled_not_assessed_in_unscanned_expected_region() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    let ctrl_ct = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-ct-regional",
        "CloudTrail multi-region logging",
        "operator",
        Some("aws-cloudtrail-all-regions@1"),
    )
    .await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedChecks": ["cloudtrail_multi_region_enabled"],
            "expectedRegions": ["us-east-1", "eu-west-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Import a scan that audited cloudtrail_multi_region_enabled in us-east-1 only; eu-west-1 is unscanned.
    let report = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "cloudtrail_multi_region_enabled",
        "cloudtrail",
        "us-east-1",
        observed,
    )]);
    let (status, imported) = upload_report(&f.app, &f.operator, None, report).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");

    let assessments = imported["scopeAssessments"].as_array().unwrap();
    let find_scope = |kind: &str, key: &str| -> Value {
        assessments
            .iter()
            .find(|item| item["itemKind"] == kind && item["itemKey"] == key)
            .cloned()
            .unwrap_or_else(|| panic!("missing scope assessment ({kind}, {key}): {assessments:?}"))
    };

    assert_eq!(
        find_scope("check_region", "cloudtrail_multi_region_enabled@us-east-1")["verdict"],
        "passed"
    );
    let eu_pair = find_scope("check_region", "cloudtrail_multi_region_enabled@eu-west-1");
    assert_eq!(eu_pair["assessmentState"], "not_assessed", "{eu_pair}");
    assert!(eu_pair["verdict"].is_null(), "{eu_pair}");
    assert!(eu_pair["catalogRuleId"].is_null(), "{eu_pair}");
    assert_eq!(eu_pair["findingCount"], 0, "{eu_pair}");

    let parent_check = find_scope("check", "cloudtrail_multi_region_enabled");
    assert_eq!(
        parent_check["assessmentState"], "assessed",
        "{parent_check}"
    );
    assert!(parent_check["catalogRuleId"].is_null(), "{parent_check}");
    assert_eq!(
        parent_check["verdict"], "insufficient_evidence",
        "{parent_check}"
    );
    assert_eq!(
        parent_check["effectiveVerdict"], "insufficient_evidence",
        "{parent_check}"
    );

    // Control linked to stricter `aws-cloudtrail-all-regions@1` does not receive passing evidence
    // from the weaker `cloudtrail_multi_region_enabled` Prowler check.
    let (status, ctrl_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_ct}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ctrl_view}");
    assert_eq!(ctrl_view["findings"].as_array().unwrap().len(), 0);
    assert_eq!(
        ctrl_view["summary"]["hasPassingEvidence"], false,
        "{ctrl_view}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn marks_scan_findings_superseded_by_scope_when_latest_scan_not_assessed() {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;

    let ctrl_gd = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-330-15-gd",
        "GuardDuty supersession consistency",
        "operator",
        Some("aws-guardduty-enabled@1"),
    )
    .await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedChecks": ["guardduty_is_enabled"],
            "expectedRegions": ["us-east-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Scan T1: guardduty_is_enabled PASS in us-east-1.
    let (status, t1) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_A,
            "guardduty_is_enabled",
            "guardduty",
            "us-east-1",
            now - TimeDelta::hours(2),
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{t1}");
    let t1_id = t1["import"]["id"].as_str().unwrap().to_owned();

    // Scan T2 (latest): guardduty_is_enabled omitted -> not_assessed.
    let (status, t2) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_A,
            "iam_root_mfa_enabled",
            "iam",
            "us-east-1",
            now - TimeDelta::minutes(10),
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{t2}");
    let t2_id = t2["import"]["id"].as_str().unwrap().to_owned();

    // Control view reports T1 finding as superseded by T2.
    let (status, ctrl_history) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_gd}/prowler-findings?includeSuperseded=true"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ctrl_history}");
    let ctrl_row = &ctrl_history["findings"][0];
    assert_eq!(ctrl_row["scanId"], t1_id);
    assert_eq!(ctrl_row["superseded"], true, "{ctrl_row}");
    assert_eq!(ctrl_row["supersededByScanId"], t2_id, "{ctrl_row}");

    // Scan findings view for T1 must report the exact same supersession status.
    let (status, t1_findings) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{t1_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{t1_findings}");
    let scan_row = &t1_findings["findings"][0];
    assert_eq!(scan_row["scanId"], t1_id);
    assert_eq!(scan_row["superseded"], true, "{scan_row}");
    assert_eq!(scan_row["supersededByScanId"], t2_id, "{scan_row}");

    // Latest scan T2's own finding is not superseded.
    let (status, t2_findings) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{t2_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{t2_findings}");
    let t2_row = &t2_findings["findings"][0];
    assert_eq!(t2_row["superseded"], false, "{t2_row}");
    assert!(t2_row["supersededByScanId"].is_null(), "{t2_row}");
}
