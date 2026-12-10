use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn imports_300_finding_multi_region_report_opens_by_control_and_verifies_offline() {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;
    let canary = "SYNTHETIC_SECRET_CANARY_IAN91_DO_NOT_STORE";

    let iam_control = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-iam-mfa",
        "IAM root MFA",
        "operator",
        Some("aws-root-mfa@1"),
    )
    .await;

    let (status, saved_settings) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "catalogRuleIds": ["aws-root-mfa", "aws-ec2-ebs-default-encryption"],
            "expectedRegions": ["us-east-1", "eu-west-1", "ap-southeast-2"],
            "expectedServices": ["s3", "ec2", "rds"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved_settings}");
    assert_eq!(saved_settings["settings"]["expectedAccountId"], ACCOUNT_A);
    assert_eq!(
        saved_settings["settings"]["accountSource"],
        "prowler_settings"
    );

    let report_bytes = synthetic_300_report(ACCOUNT_A, now - TimeDelta::minutes(5), canary);
    let expected_sha = open_compliance_core::canonical_json::sha256_prefixed(&report_bytes);

    let (status, imported) = upload_report(
        &f.app,
        &f.operator,
        Some("multi-region-300.ocsf.json"),
        report_bytes.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["deduplicated"], false);
    assert_eq!(imported["import"]["findingCount"], 300);
    assert_eq!(imported["import"]["sourceDigest"], expected_sha);
    assert_eq!(imported["import"]["scannerVersion"], "5.53.0");
    assert_eq!(imported["import"]["accountId"], ACCOUNT_A);
    assert_eq!(imported["import"]["isLatestByObservationTime"], true);
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    // Scan detail returns expected-scope assessments across checks, regions, services, and check_region.
    let (status, detail) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["import"]["findingCount"], 300);
    assert!(!detail.to_string().contains(canary));

    // Paginate through all 300 findings and verify filters.
    let mut collected = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let path = match &after {
            Some(cursor) => format!("{IMPORTS}/{scan_id}/findings?after={cursor}"),
            None => format!("{IMPORTS}/{scan_id}/findings"),
        };
        let (status, page) = send_json(&f.app, Method::GET, &path, &f.operator, None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let items = page["findings"].as_array().unwrap();
        collected.extend(items.iter().cloned());
        after = page["nextAfter"].as_str().map(ToOwned::to_owned);
        if after.is_none() {
            break;
        }
    }
    assert_eq!(collected.len(), 300);
    let seen_regions: BTreeSet<&str> = collected
        .iter()
        .map(|row| row["region"].as_str().unwrap())
        .collect();
    assert_eq!(
        seen_regions,
        BTreeSet::from(["us-east-1", "eu-west-1", "ap-southeast-2"])
    );

    let (status, muted_page) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings?suppressed=true&region=eu-west-1"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{muted_page}");
    let muted_items = muted_page["findings"].as_array().unwrap();
    assert!(!muted_items.is_empty());
    assert!(
        muted_items
            .iter()
            .all(|row| row["scannerSuppressed"] == true && row["region"] == "eu-west-1")
    );

    // Open findings by control.
    let (status, by_control) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{iam_control}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{by_control}");
    assert_eq!(by_control["catalogRuleIds"], json!(["aws-root-mfa"]));
    let control_findings = by_control["findings"].as_array().unwrap();
    assert!(!control_findings.is_empty());
    assert!(
        control_findings
            .iter()
            .all(|row| row["prowlerCheckId"] == "iam_root_mfa_enabled")
    );
    assert!(!by_control.to_string().contains(canary));

    // Secret canary never landed in findings, observations, or checks tables.
    let leaked_findings: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM prowler_scan_findings
         WHERE workspace_id = $1 AND row_to_json(prowler_scan_findings)::text LIKE $2",
    )
    .bind(&f.workspace)
    .bind(format!("%{canary}%"))
    .fetch_one(&f.pool)
    .await
    .unwrap();
    let leaked_observations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM observations
         WHERE workspace_id = $1 AND row_to_json(observations)::text LIKE $2",
    )
    .bind(&f.workspace)
    .bind(format!("%{canary}%"))
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(leaked_findings, 0);
    assert_eq!(leaked_observations, 0);

    // Fetch per-finding offline verification receipt AND exact stored original report bytes.
    let target = muted_items[0].clone();
    let finding_id = target["id"].as_str().unwrap();
    let (status, receipt) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings/{finding_id}/verification"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["format"], VERIFICATION_FORMAT_V1);
    assert_eq!(receipt["finding"]["sourceDigest"], expected_sha);
    assert_eq!(receipt["finding"]["checkId"], target["checkId"]);

    let (status, source_headers, downloaded_source) = send_raw(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/source"),
        &f.operator,
        None,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(downloaded_source, report_bytes);
    assert_eq!(source_headers["x-content-sha256"], expected_sha.as_str());
    assert!(
        source_headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    assert_eq!(source_headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(
        source_headers[header::CONTENT_SECURITY_POLICY],
        "sandbox; default-src 'none'"
    );

    // Offline verification succeeds directly against the fetched receipt and fetched /source bytes.
    let receipt_bytes = serde_json::to_vec(&receipt).unwrap();
    let verified = legacy_offline::verify_json(
        Cursor::new(receipt_bytes.as_slice()),
        Cursor::new(downloaded_source.as_slice()),
    )
    .unwrap();
    assert_eq!(verified["sourceVerified"], true);
    assert_eq!(verified["format"], VERIFICATION_FORMAT_V1);
    assert_eq!(verified["checkId"], target["checkId"]);
    assert_eq!(verified["findingIndex"], target["findingIndex"]);
    assert_eq!(verified["scannerSuppressed"], true);
    assert_eq!(verified["reportedVerdict"], "fail");
}

#[test]
fn openapi_contract_describes_prowler_upload_and_source_download_wire_payloads() {
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();

    // POST /api/prowler-imports accepts a raw JSON array (not a JSON string).
    let upload_body = &contract["paths"]["/api/prowler-imports"]["post"]["requestBody"];
    assert_eq!(upload_body["required"], true, "{upload_body}");
    let upload_schema = &upload_body["content"]["application/json"]["schema"];
    assert_eq!(upload_schema["type"], "array", "{upload_schema}");
    assert_eq!(upload_schema["items"], json!({}), "{upload_schema}");

    // GET /api/prowler-imports/{id}/source returns a raw JSON array (not a byte integer array)
    // and declares X-Content-SHA256 and Content-Disposition response headers.
    let source_ok =
        &contract["paths"]["/api/prowler-imports/{id}/source"]["get"]["responses"]["200"];
    let source_schema = &source_ok["content"]["application/json"]["schema"];
    assert_eq!(source_schema["type"], "array", "{source_schema}");
    assert_eq!(source_schema["items"], json!({}), "{source_schema}");
    assert_eq!(
        source_ok["headers"]["X-Content-SHA256"]["schema"]["type"], "string",
        "{source_ok}"
    );
    assert_eq!(
        source_ok["headers"]["Content-Disposition"]["schema"]["type"], "string",
        "{source_ok}"
    );
}

#[test]
fn openapi_contract_drops_suggestion_target_required_and_exposes_prowler_check_ids() {
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();

    let error_codes = contract["components"]["schemas"]["ErrorCode"]["enum"]
        .as_array()
        .expect("ErrorCode enum");
    assert!(
        !error_codes
            .iter()
            .any(|code| code == "suggestion_target_required"),
        "dead ErrorCode suggestion_target_required must not appear in OpenAPI"
    );

    let suggestion_schema = &contract["components"]["schemas"]["ProwlerFrameworkSuggestionView"];
    let properties = suggestion_schema["properties"]
        .as_object()
        .expect("ProwlerFrameworkSuggestionView properties");
    assert!(
        !properties.contains_key("prowlerCheckId"),
        "singular prowlerCheckId must be replaced by prowlerCheckIds"
    );
    assert_eq!(properties["prowlerCheckIds"]["type"], "array");
    assert_eq!(properties["prowlerCheckIds"]["items"]["type"], "string");
    for field in [
        "suggestedPackFramework",
        "suggestedPackEdition",
        "suggestedRequirementIdentifier",
    ] {
        assert_eq!(
            properties[field]["type"], "string",
            "{field} must be a non-nullable string: {suggestion_schema}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn records_access_event_on_prowler_source_download() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let report_bytes = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    )]);
    let (status, imported) = upload_report(&f.app, &f.operator, None, report_bytes.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    let before: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = 'prowler_scan_source_downloaded'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(before, 0);

    let (status, _, downloaded) = send_raw(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/source"),
        &f.operator,
        None,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(downloaded, report_bytes);

    let after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1
           AND member_id = 'operator'
           AND kind = 'prowler_scan_source_downloaded'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(after, 1);
}

#[test]
fn openapi_contract_marks_catalog_rule_fields_nullable_and_required() {
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();
    let check_schema = &contract["components"]["schemas"]["ProwlerCatalogCheckView"];
    let required = check_schema["required"]
        .as_array()
        .expect("ProwlerCatalogCheckView required");
    for field in ["catalogRuleId", "catalogRuleVersion"] {
        assert!(
            required.iter().any(|item| item == field),
            "{field} must remain required: {check_schema}"
        );
        assert_eq!(
            check_schema["properties"][field]["type"],
            json!(["string", "null"]),
            "{field} must be nullable string: {check_schema}"
        );
    }
}
