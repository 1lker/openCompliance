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
async fn imports_muted_finding_as_failed_until_covered_by_approved_check_exception() {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;
    let approver = sign_in_as(
        &f.pool,
        &f.app,
        &f.workspace,
        "approver",
        Role::Operator,
        &[],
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

    // Scan T1 with two muted failing findings: one will have a rejected exception and one an approved exception.
    let approved_arn = format!("arn:aws:ec2:eu-west-1:{ACCOUNT_A}:volume/vol-approved");
    let rejected_arn = format!("arn:aws:ec2:eu-west-1:{ACCOUNT_A}:volume/vol-rejected");

    let mut muted_t1_approved = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::hours(2),
    );
    muted_t1_approved.resource_uid = approved_arn.clone();
    muted_t1_approved.finding_uid = "prowler-muted-approved-t1".to_owned();
    muted_t1_approved.muted = true;
    muted_t1_approved.status_code = "FAIL";

    let mut muted_t1_rejected = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::hours(2),
    );
    muted_t1_rejected.resource_uid = rejected_arn.clone();
    muted_t1_rejected.finding_uid = "prowler-muted-rejected-t1".to_owned();
    muted_t1_rejected.muted = true;
    muted_t1_rejected.status_code = "FAIL";

    let (status, scan1) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[muted_t1_approved, muted_t1_rejected]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan1}");
    assert_eq!(scan1["import"]["failedCount"], 2);
    assert_eq!(scan1["import"]["mutedCount"], 2);
    let scan1_id = scan1["import"]["id"].as_str().unwrap().to_owned();

    let read_finding_by_resource = |scan_id: String, resource: String| {
        let app = f.app.clone();
        let cookie = f.operator.clone();
        async move {
            let (status, page) = send_json(
                &app,
                Method::GET,
                &format!("{IMPORTS}/{scan_id}/findings"),
                &cookie,
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{page}");
            page["findings"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["resourceId"] == resource)
                .cloned()
                .unwrap_or_else(|| panic!("missing finding for {resource}: {page}"))
        }
    };

    let f1_app = read_finding_by_resource(scan1_id.clone(), approved_arn.clone()).await;
    let f1_rej = read_finding_by_resource(scan1_id.clone(), rejected_arn.clone()).await;
    let check_approved = f1_app["checkId"].as_str().unwrap().to_owned();
    let check_rejected = f1_rej["checkId"].as_str().unwrap().to_owned();
    assert_eq!(f1_app["reportedVerdict"], "fail");
    assert_eq!(f1_app["scannerSuppressed"], true);
    assert!(
        f1_app["suppressionNote"]
            .as_str()
            .is_some_and(|note| !note.is_empty())
    );
    assert_eq!(f1_app["exceptionActive"], false);
    assert_eq!(f1_app["effectiveVerdict"], "failed");
    assert_eq!(f1_app["countsAsFailure"], true);

    // Verify IAN-82 check detail shows failed status + both `finding` and `scanner-suppression` observations.
    let (status, check_detail) = send_json(
        &f.app,
        Method::GET,
        &format!("/api/checks/{check_approved}"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check_detail}");
    assert_eq!(check_detail["check"]["status"], "failed");
    let obs_ids: BTreeSet<&str> = check_detail["check"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|obs| obs["id"].as_str().unwrap())
        .collect();
    assert!(
        obs_ids.contains(format!("{check_approved}:finding").as_str()),
        "{obs_ids:?}"
    );
    assert!(
        obs_ids.contains(format!("{check_approved}:scanner-suppression").as_str()),
        "{obs_ids:?}"
    );

    // Read review digests for both muted checks.
    let (_, rev_rej) = send_json(
        &f.app,
        Method::GET,
        &format!("/api/checks/{check_rejected}/review"),
        &f.operator,
        None,
    )
    .await;
    let digest_rej = rev_rej["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, rev_app) = send_json(
        &f.app,
        Method::GET,
        &format!("/api/checks/{check_approved}/review"),
        &f.operator,
        None,
    )
    .await;
    let digest_app = rev_app["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // Pending exception MUST NOT stop muted finding from counting as failure.
    let (status, proposed_rej) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{check_rejected}/exceptions"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "exc-reject-1",
            "evidenceRevisionDigest": digest_rej,
            "ownerMemberId": "operator",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Temporary exception pending review.",
            "expiresAt": (now + TimeDelta::days(30)).to_rfc3339(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed_rej}");
    let exc_rej_id = proposed_rej["exception"]["id"].as_str().unwrap().to_owned();

    let pending_view = read_finding_by_resource(scan1_id.clone(), rejected_arn.clone()).await;
    assert_eq!(pending_view["exceptionActive"], false);
    assert_eq!(pending_view["effectiveVerdict"], "failed");
    assert_eq!(pending_view["countsAsFailure"], true);

    // Rejected exception MUST NOT stop muted finding from counting as failure.
    let (status, rejected) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{check_rejected}/exceptions/{exc_rej_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "approver",
            "requestId": "dec-reject-1",
            "evidenceRevisionDigest": digest_rej,
            "decision": "rejected",
            "reason": "Missing compensating control details.",
            "singleOperator": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{rejected}");
    let rejected_view = read_finding_by_resource(scan1_id.clone(), rejected_arn.clone()).await;
    assert_eq!(rejected_view["exceptionActive"], false);
    assert_eq!(rejected_view["effectiveVerdict"], "failed");
    assert_eq!(rejected_view["countsAsFailure"], true);

    // Approved unexpired exception on check_approved stops muted finding from counting as failure.
    let (status, proposed_app) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{check_approved}/exceptions"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "exc-approve-2",
            "evidenceRevisionDigest": digest_app,
            "ownerMemberId": "operator",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Volume encryption enforced via KMS policy during migration.",
            "expiresAt": (now + TimeDelta::days(30)).to_rfc3339(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed_app}");
    let exc_app_id = proposed_app["exception"]["id"].as_str().unwrap().to_owned();
    let (status, approved) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{check_approved}/exceptions/{exc_app_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "approver",
            "requestId": "dec-approve-2",
            "evidenceRevisionDigest": digest_app,
            "decision": "approved",
            "reason": "Approved for migration window.",
            "singleOperator": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");

    let approved_view = read_finding_by_resource(scan1_id.clone(), approved_arn.clone()).await;
    assert_eq!(approved_view["exceptionActive"], true);
    assert_eq!(approved_view["effectiveVerdict"], "excepted");
    assert_eq!(approved_view["countsAsFailure"], false);

    // Place the approval timeline before scan T2 (`T1 = now - 2h`, `approved = now - 1h`,
    // `T2 = now - 15m`) so T2 is observed after `decision.decided_at` and before `expires_at`.
    let exc_app_i64 = exc_app_id.parse::<i64>().unwrap();
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '90 minutes'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(exc_app_i64)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE check_exception_decisions
         SET decided_at = statement_timestamp() - interval '60 minutes'
         WHERE workspace_id = $1 AND exception_id = $2",
    )
    .bind(&f.workspace)
    .bind(exc_app_i64)
    .execute(&f.pool)
    .await
    .unwrap();

    // Newer scan T2 repeating BOTH muted failures:
    // - vol-approved is automatically covered via check_exception_coverage
    // - vol-rejected (whose exception was rejected) still counts as failure!
    let mut muted_t2_approved = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::minutes(15),
    );
    muted_t2_approved.resource_uid = approved_arn.clone();
    muted_t2_approved.finding_uid = "prowler-muted-approved-t2".to_owned();
    muted_t2_approved.muted = true;
    muted_t2_approved.status_code = "FAIL";

    let mut muted_t2_rejected = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::minutes(15),
    );
    muted_t2_rejected.resource_uid = rejected_arn.clone();
    muted_t2_rejected.finding_uid = "prowler-muted-rejected-t2".to_owned();
    muted_t2_rejected.muted = true;
    muted_t2_rejected.status_code = "FAIL";

    let (status, scan2) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[muted_t2_approved, muted_t2_rejected]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan2}");
    let scan2_id = scan2["import"]["id"].as_str().unwrap().to_owned();

    let f2_covered = read_finding_by_resource(scan2_id.clone(), approved_arn.clone()).await;
    assert_ne!(f2_covered["checkId"], approved_view["checkId"]);
    assert_eq!(f2_covered["scannerSuppressed"], true);
    assert_eq!(f2_covered["exceptionActive"], true);
    assert_eq!(f2_covered["effectiveVerdict"], "excepted");
    assert_eq!(f2_covered["countsAsFailure"], false);

    let f2_still_failed = read_finding_by_resource(scan2_id.clone(), rejected_arn.clone()).await;
    assert_eq!(f2_still_failed["exceptionActive"], false);
    assert_eq!(f2_still_failed["effectiveVerdict"], "failed");
    assert_eq!(f2_still_failed["countsAsFailure"], true);

    // Once the approved exception expires, BOTH T1 and T2 vol-approved findings revert to counting as failure!
    sqlx::query(
        "UPDATE check_exception_proposals
         SET expires_at = statement_timestamp() - interval '10 minutes'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(exc_app_i64)
    .execute(&f.pool)
    .await
    .unwrap();

    for id in [scan1_id, scan2_id] {
        let expired = read_finding_by_resource(id, approved_arn.clone()).await;
        assert_eq!(expired["exceptionActive"], false);
        assert_eq!(expired["effectiveVerdict"], "failed");
        assert_eq!(expired["countsAsFailure"], true);
    }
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
async fn keeps_expected_regions_and_post_scan_scope_updates_blocking_control_pass() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(15);

    let ctrl_ebs = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-f2-ebs",
        "EBS encryption across expected regions",
        "operator",
        Some("aws-ec2-ebs-default-encryption@1"),
    )
    .await;
    let ctrl_rds = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-f2-rds",
        "RDS encryption across expected regions",
        "operator",
        Some("aws-rds-encrypted@1"),
    )
    .await;

    // F4: Synthetic non-AWS region shape like `aa-a-0` is refused on settings update.
    let (status, bad_region) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedRegions": ["aa-a-0"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad_region}");
    assert_eq!(bad_region["error"], "invalid_request");

    // F2A: expectedRegions configured WITHOUT expectedChecks; scan only covers us-east-1.
    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedChecks": [],
            "expectedRegions": ["us-east-1", "eu-west-1"],
            "expectedServices": ["ec2"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let scan1_bytes = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_default_encryption",
        "ec2",
        "us-east-1",
        observed,
    )]);
    let (status, scan1) = upload_report(&f.app, &f.operator, None, scan1_bytes).await;
    assert_eq!(status, StatusCode::CREATED, "{scan1}");

    let (status, ebs_f2a) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_ebs}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ebs_f2a}");
    assert!(
        ebs_f2a["summary"]["notAssessedCount"].as_i64().unwrap() >= 1,
        "{ebs_f2a}"
    );
    assert_eq!(ebs_f2a["summary"]["hasPassingEvidence"], false, "{ebs_f2a}");

    // F2B: Expanding expectedChecks and expectedRegions AFTER Scan 1 immediately blocks pass
    // on both already-scanned and newly-expected controls before Scan 2 is uploaded.
    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "expectedChecks": [
                "ec2_ebs_default_encryption",
                "rds_instance_storage_encrypted",
            ],
            "expectedRegions": ["us-east-1", "eu-west-1", "ap-southeast-2"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for ctrl_id in [&ctrl_ebs, &ctrl_rds] {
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
            view["summary"]["notAssessedCount"].as_i64().unwrap() >= 1,
            "{view}"
        );
        assert_eq!(view["summary"]["hasPassingEvidence"], false, "{view}");
    }

    // F5: Importing with aws_connector::Config, then removing aws_connector::Config allows
    // declaring the SAME account ID while refusing any different account ID.
    let f_conn = Fixture::new(Some(ACCOUNT_B)).await;
    let observed_b = f_conn.db_now().await - TimeDelta::minutes(10);
    let (status, imported_b) = upload_report(
        &f_conn.app,
        &f_conn.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_B,
            "s3_account_level_public_access_blocks",
            "s3",
            "us-east-1",
            observed_b,
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported_b}");
    assert_eq!(imported_b["import"]["accountSource"], "aws_connector");

    let app_without_aws = crate::app(
        AppState {
            pool: f_conn.pool.clone(),
            evidence_store: Some(EvidenceStore::open(f_conn._root.path().to_path_buf()).unwrap()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let (status, wrong_decl) = send_json(
        &app_without_aws,
        Method::PUT,
        SETTINGS,
        &f_conn.operator,
        Some(json!({ "awsAccountId": OTHER_ACCOUNT })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{wrong_decl}");
    assert_eq!(wrong_decl["error"], "prowler_account_locked");

    let (status, same_decl) = send_json(
        &app_without_aws,
        Method::PUT,
        SETTINGS,
        &f_conn.operator,
        Some(json!({ "awsAccountId": ACCOUNT_B })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{same_decl}");
    assert_eq!(same_decl["settings"]["expectedAccountId"], ACCOUNT_B);
    assert_eq!(same_decl["settings"]["accountSource"], "prowler_settings");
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
    let ctrl_mfa = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-f3-mfa",
        "Root MFA enforcement",
        "operator",
        Some("aws-root-mfa@1"),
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
            "catalogRuleIds": ["aws-root-mfa"],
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
    // - Only iam_root_mfa_enabled PASS (omits iam_root_hardware_mfa_enabled from aws-root-mfa)
    // - 5.51.0 omits version-gated backup_vaults_lock_enabled (min 5.52.0)
    let mut root_mfa_551 = FindingSpec::new(
        ACCOUNT_A,
        "iam_root_mfa_enabled",
        "iam",
        "us-east-1",
        now - TimeDelta::minutes(10),
    );
    root_mfa_551.version = "5.51.0";
    let (status, t2) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[root_mfa_551])).await;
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

    // Multi-check catalog rule (`aws-root-mfa`): hardware MFA check is not_assessed -> no pass!
    let (status, mfa_view) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_mfa}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{mfa_view}");
    assert!(
        mfa_view["summary"]["notAssessedCount"].as_i64().unwrap() >= 1,
        "{mfa_view}"
    );
    assert_eq!(
        mfa_view["summary"]["hasPassingEvidence"], false,
        "{mfa_view}"
    );
    assert!(
        mfa_view["scopeAssessments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| {
                row["itemKind"] == "check"
                    && row["itemKey"] == "iam_root_hardware_mfa_enabled"
                    && row["assessmentState"] == "not_assessed"
            }),
        "{mfa_view}"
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
async fn resets_exception_coverage_after_unmuted_pass_and_enforces_muted_variants() {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;
    let approver = sign_in_as(
        &f.pool,
        &f.app,
        &f.workspace,
        "approver",
        Role::Operator,
        &[],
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

    let resource_arn = format!("arn:aws:ec2:eu-west-1:{ACCOUNT_A}:volume/vol-reset");

    // T1 (now - 3h): muted FAIL -> propose & approve exception, then backdate approval to now - 2h.
    let mut t1_spec = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::hours(3),
    );
    t1_spec.resource_uid = resource_arn.clone();
    t1_spec.finding_uid = "prowler-reset-t1".to_owned();
    t1_spec.muted = true;
    t1_spec.status_code = "FAIL";
    let (status, scan1) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[t1_spec])).await;
    assert_eq!(status, StatusCode::CREATED, "{scan1}");
    let scan1_id = scan1["import"]["id"].as_str().unwrap().to_owned();

    let (_, s1_findings) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan1_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    let check1 = s1_findings["findings"][0]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, rev) = send_json(
        &f.app,
        Method::GET,
        &format!("/api/checks/{check1}/review"),
        &f.operator,
        None,
    )
    .await;
    let digest = rev["evidenceRevisionDigest"].as_str().unwrap().to_owned();

    let (status, proposed) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{check1}/exceptions"),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "exc-reset-1",
            "evidenceRevisionDigest": digest,
            "ownerMemberId": "operator",
            "reasonCode": "RESIDUAL_RISK_WITHIN_APPETITE",
            "reason": "Exception before remediation pass.",
            "expiresAt": (now + TimeDelta::days(30)).to_rfc3339(),
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{proposed}");
    let exc_id = proposed["exception"]["id"].as_str().unwrap().to_owned();
    let (status, approved) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{check1}/exceptions/{exc_id}/decision"),
        &approver,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "approver",
            "requestId": "dec-reset-1",
            "evidenceRevisionDigest": digest,
            "decision": "approved",
            "reason": "Approved prior to fix.",
            "singleOperator": false,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");

    let exc_i64 = exc_id.parse::<i64>().unwrap();
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '150 minutes'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(exc_i64)
    .execute(&f.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE check_exception_decisions
         SET decided_at = statement_timestamp() - interval '120 minutes'
         WHERE workspace_id = $1 AND exception_id = $2",
    )
    .bind(&f.workspace)
    .bind(exc_i64)
    .execute(&f.pool)
    .await
    .unwrap();

    // T2 (now - 60m): unmuted PASS clears the exception coverage chain.
    let mut t2_spec = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::minutes(60),
    );
    t2_spec.resource_uid = resource_arn.clone();
    t2_spec.finding_uid = "prowler-reset-t2".to_owned();
    t2_spec.muted = false;
    t2_spec.status_code = "PASS";
    let (status, scan2) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[t2_spec])).await;
    assert_eq!(status, StatusCode::CREATED, "{scan2}");

    // T3 (now - 15m): recurring muted FAIL MUST NOT be auto-covered after the T2 PASS!
    let mut t3_spec = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_volume_encryption",
        "ec2",
        "eu-west-1",
        now - TimeDelta::minutes(15),
    );
    t3_spec.resource_uid = resource_arn;
    t3_spec.finding_uid = "prowler-reset-t3".to_owned();
    t3_spec.muted = true;
    t3_spec.status_code = "FAIL";
    let (status, scan3) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[t3_spec])).await;
    assert_eq!(status, StatusCode::CREATED, "{scan3}");
    let scan3_id = scan3["import"]["id"].as_str().unwrap().to_owned();

    let (_, s3_findings) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan3_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    let f3 = &s3_findings["findings"][0];
    assert_eq!(f3["scannerSuppressed"], true, "{f3}");
    assert_eq!(f3["exceptionActive"], false, "{f3}");
    assert_eq!(f3["effectiveVerdict"], "failed", "{f3}");
    assert_eq!(f3["countsAsFailure"], true, "{f3}");

    // Muted PASS, MANUAL, FAIL, and MUTED (`status_id == 3`) persist with their underlying
    // verdicts (migration 0168) and deterministic suppression notes.
    let mut variants = Vec::new();
    for (idx, code) in ["PASS", "MANUAL", "FAIL", "MUTED"].into_iter().enumerate() {
        let mut spec = FindingSpec::new(
            ACCOUNT_A,
            "guardduty_is_enabled",
            "guardduty",
            "us-east-1",
            now - TimeDelta::minutes(5),
        );
        spec.version = "5.54.0";
        spec.resource_uid = format!("arn:aws:guardduty:us-east-1:{ACCOUNT_A}:detector/muted-{idx}");
        spec.finding_uid = format!("prowler-muted-variant-{code}");
        spec.muted = true;
        spec.status_code = code;
        variants.push(spec);
    }
    let variant_bytes = encode_findings(&variants);
    let (status, variant_scan) =
        upload_report(&f.app, &f.operator, None, variant_bytes.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{variant_scan}");
    assert_eq!(variant_scan["import"]["findingCount"], 4);
    assert_eq!(variant_scan["import"]["passedCount"], 1);
    assert_eq!(variant_scan["import"]["failedCount"], 2);
    assert_eq!(variant_scan["import"]["insufficientEvidenceCount"], 1);
    assert_eq!(variant_scan["import"]["mutedCount"], 4);
    let variant_scan_id = variant_scan["import"]["id"].as_str().unwrap().to_owned();

    let (_, variant_page) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{variant_scan_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    let rows = variant_page["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 4);

    let expected_variants = [
        ("PASS", "pass", "passed", false, "passed"),
        (
            "MANUAL",
            "insufficient_evidence",
            "insufficient_evidence",
            false,
            "insufficient_evidence",
        ),
        ("FAIL", "fail", "failed", true, "failed"),
        ("MUTED", "fail", "failed", true, "failed"),
    ];
    for (raw_code, reported, effective, counts_as_failure, check_status) in expected_variants {
        let row = rows
            .iter()
            .find(|item| item["rawStatusCode"] == raw_code)
            .unwrap_or_else(|| panic!("missing muted variant {raw_code}: {rows:?}"));
        assert_eq!(row["reportedVerdict"], reported, "{row}");
        assert_eq!(row["effectiveVerdict"], effective, "{row}");
        assert_eq!(row["countsAsFailure"], counts_as_failure, "{row}");
        assert_eq!(row["scannerSuppressed"], true, "{row}");
        assert!(
            row["suppressionNote"]
                .as_str()
                .is_some_and(|note| note.contains(raw_code)),
            "{row}"
        );

        let check_id = row["checkId"].as_str().unwrap();
        let (status, check_detail) = send_json(
            &f.app,
            Method::GET,
            &format!("/api/checks/{check_id}"),
            &f.operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{check_detail}");
        assert_eq!(
            check_detail["check"]["status"], check_status,
            "{check_detail}"
        );

        let finding_id = row["id"].as_str().unwrap();
        let (status, receipt) = send_json(
            &f.app,
            Method::GET,
            &format!("{IMPORTS}/{variant_scan_id}/findings/{finding_id}/verification"),
            &f.operator,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{receipt}");
        let receipt_bytes = serde_json::to_vec(&receipt).unwrap();
        let verified = legacy_offline::verify_json(
            Cursor::new(receipt_bytes.as_slice()),
            Cursor::new(variant_bytes.as_slice()),
        )
        .unwrap();
        assert_eq!(verified["sourceVerified"], true);
        assert_eq!(verified["rawStatusCode"], raw_code);
        assert_eq!(verified["scannerSuppressed"], true);
        assert_eq!(verified["reportedVerdict"], reported);
    }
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_catalog_rule_ids_excludes_non_prowler_connector_rules() {
    let f = Fixture::new(None).await;
    let github_ctrl = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "gh-approval",
        "Independent approval of production changes",
        "operator",
        Some("github.change-approval@1"),
    )
    .await;
    let aws_ctrl = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "aws-mfa",
        "Root MFA enabled",
        "operator",
        Some("aws-root-mfa@1"),
    )
    .await;

    let (status, gh_body) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{github_ctrl}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{gh_body}");
    assert_eq!(gh_body["catalogRuleIds"], json!([]), "{gh_body}");

    let (status, aws_body) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{aws_ctrl}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{aws_body}");
    assert_eq!(
        aws_body["catalogRuleIds"],
        json!(["aws-root-mfa"]),
        "{aws_body}"
    );
}
