use super::*;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rejects_unsupported_version_oversized_truncated_malformed_and_non_aws_with_distinct_errors()
 {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;
    let observed = now - TimeDelta::minutes(10);

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1. Unsupported versions (including legacy 4.2.4 with incompatible OCSF field shapes).
    let legacy_424 = serde_json::to_vec(&[json!({
        "class_uid": 2004,
        "time": "2024-05-01T00:00:00Z",
        "metadata": { "version": "1.1.0", "product": { "uid": "prowler", "version": "4.2.4" } },
        "cloud": { "provider": "aws", "account": { "uid": ACCOUNT_A } },
        "resources": "not-an-array",
    })])
    .unwrap();
    let mut spec_550 = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    spec_550.version = "5.50.0";
    let mut spec_555 = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    spec_555.version = "5.55.0";

    let mut seen_error_codes = BTreeSet::new();
    for (expected_ver, payload) in [
        ("4.2.4", legacy_424),
        ("5.50.0", encode_findings(&[spec_550])),
        ("5.55.0", encode_findings(&[spec_555])),
    ] {
        let (status, body) = upload_report(&f.app, &f.operator, None, payload).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["error"], "unsupported_prowler_version", "{body}");
        assert_eq!(body["reportVersion"], expected_ver, "{body}");
        assert_eq!(
            body["supportedRange"],
            versions::SUPPORTED_VERSION_RANGE,
            "{body}"
        );
        let versions_list: Vec<&str> = body["supportedVersions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect();
        assert_eq!(versions_list, versions::supported_versions());
        seen_error_codes.insert(body["error"].as_str().unwrap().to_owned());
    }

    // 2. Oversized via Content-Length header -> 413 prowler_report_too_large.
    let too_big_len = (MAX_OBJECT_BYTES + 1).to_string();
    let (status, _, body_bytes) = send_raw(
        &f.app,
        Method::POST,
        IMPORTS,
        &f.operator,
        Some("application/json"),
        &[("content-length", &too_big_len)],
        b"[]".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let oversized_cl: Value = serde_json::from_slice(&body_bytes).unwrap();
    assert_eq!(oversized_cl["error"], "prowler_report_too_large");
    assert_eq!(oversized_cl["maxBytes"], MAX_OBJECT_BYTES);
    seen_error_codes.insert(oversized_cl["error"].as_str().unwrap().to_owned());

    // 2b. Oversized streamed WITHOUT Content-Length and cut off mid-object -> STILL 413 prowler_report_too_large!
    let chunk_size = 64 * 1024;
    let full_chunks = MAX_OBJECT_BYTES / chunk_size;
    let mut chunks: Vec<Result<Bytes, std::io::Error>> = Vec::with_capacity(full_chunks + 2);
    chunks.push(Ok(Bytes::from_static(br#"[{"class_uid":2004,"pad":""#)));
    let pad = Bytes::from(vec![b'a'; chunk_size]);
    for _ in 0..full_chunks {
        chunks.push(Ok(pad.clone()));
    }
    let streamed_oversized = Request::builder()
        .method(Method::POST)
        .uri(IMPORTS)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &f.operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream::iter(chunks)))
        .unwrap();
    let response = f.app.clone().oneshot(streamed_oversized).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let streamed_body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(streamed_body["error"], "prowler_report_too_large");
    assert_eq!(streamed_body["maxBytes"], MAX_OBJECT_BYTES);

    // 3. Truncated JSON (mid-object, empty body, truncated multi-byte UTF-8, mid-stream I/O error).
    let valid_bytes = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    )]);
    for payload in [
        valid_bytes[..valid_bytes.len() / 2].to_vec(),
        Vec::new(),
        b"[{\"title\":\"\xE2\x82".to_vec(),
    ] {
        let (status, body) = upload_report(&f.app, &f.operator, None, payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "prowler_report_truncated", "{body}");
        seen_error_codes.insert(body["error"].as_str().unwrap().to_owned());
    }
    let broken_stream = Request::builder()
        .method(Method::POST)
        .uri(IMPORTS)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &f.operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from_stream(stream::iter(vec![
            Ok(Bytes::from_static(b"[{\"class_uid\":2004")),
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection dropped",
            )),
        ])))
        .unwrap();
    let broken_resp = f.app.clone().oneshot(broken_stream).await.unwrap();
    assert_eq!(broken_resp.status(), StatusCode::BAD_REQUEST);
    let broken_body: Value =
        serde_json::from_slice(&to_bytes(broken_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(broken_body["error"], "prowler_report_truncated");

    // 4. Malformed JSON (object root, non-object array element, nested array, bad syntax, trailing garbage).
    let mut with_trailing = valid_bytes.clone();
    with_trailing.extend_from_slice(b" junk");
    for payload in [
        b"{}".to_vec(),
        b"[123]".to_vec(),
        b"[[]]".to_vec(),
        b"{bad}".to_vec(),
        with_trailing,
    ] {
        let (status, body) = upload_report(&f.app, &f.operator, None, payload).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "prowler_report_malformed", "{body}");
        seen_error_codes.insert(body["error"].as_str().unwrap().to_owned());
    }

    // 5. Empty array `[]`.
    let (status, empty_body) = upload_report(&f.app, &f.operator, None, b"[]".to_vec()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{empty_body}");
    assert_eq!(empty_body["error"], "prowler_report_empty");
    seen_error_codes.insert(empty_body["error"].as_str().unwrap().to_owned());

    // 6. Non-AWS provider (`gcp`).
    let mut gcp_spec = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    gcp_spec.provider = "gcp";
    let (status, gcp_body) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[gcp_spec])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{gcp_body}");
    assert_eq!(gcp_body["error"], "unsupported_prowler_provider");
    assert_eq!(gcp_body["reportProvider"], "gcp");
    seen_error_codes.insert(gcp_body["error"].as_str().unwrap().to_owned());

    // 7. Non-JSON Content-Type -> 415 unsupported_media_type.
    let (status, _, plain_bytes) = send_raw(
        &f.app,
        Method::POST,
        IMPORTS,
        &f.operator,
        Some("text/plain"),
        &[],
        valid_bytes.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let plain_body: Value = serde_json::from_slice(&plain_bytes).unwrap();
    assert_eq!(plain_body["error"], "unsupported_media_type");
    seen_error_codes.insert(plain_body["error"].as_str().unwrap().to_owned());

    // 8. Future observation timestamp -> 422 prowler_observation_in_future.
    let future_spec = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        now + TimeDelta::days(1),
    );
    let (status, future_body) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[future_spec])).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{future_body}");
    assert_eq!(future_body["error"], "prowler_observation_in_future");
    seen_error_codes.insert(future_body["error"].as_str().unwrap().to_owned());

    // Every single error class returned a distinct error code.
    assert_eq!(seen_error_codes.len(), 8, "{seen_error_codes:?}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn enforces_aws_connector_account_and_settings_fallback_refusing_other_accounts() {
    // Part 1: Workspace WITHOUT AWS connector — requires declared Prowler settings account.
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(10);

    let report_a = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    )]);
    let (status, unconfigured) = upload_report(&f.app, &f.operator, None, report_a.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{unconfigured}");
    assert_eq!(unconfigured["error"], "prowler_account_not_configured");

    // Declare fallback account ACCOUNT_A in settings.
    let (status, declared) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedRegions": ["us-east-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{declared}");
    assert_eq!(declared["settings"]["expectedAccountId"], ACCOUNT_A);
    assert_eq!(declared["settings"]["accountSource"], "prowler_settings");
    assert_eq!(declared["settings"]["accountLocked"], false);

    // Wrong cloud.account.uid refused naming BOTH report and expected accounts.
    let report_other = encode_findings(&[FindingSpec::new(
        OTHER_ACCOUNT,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    )]);
    let (status, mismatch) = upload_report(&f.app, &f.operator, None, report_other).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{mismatch}");
    assert_eq!(mismatch["error"], "prowler_account_mismatch");
    assert_eq!(mismatch["reportAccountId"], OTHER_ACCOUNT);
    assert_eq!(mismatch["expectedAccountId"], ACCOUNT_A);

    // Mixed cloud.account.uid across findings in one scan is also refused naming BOTH accounts.
    let mixed_first = FindingSpec::new(
        ACCOUNT_A,
        "ec2_ebs_default_encryption",
        "ec2",
        "us-east-1",
        observed,
    );
    let mixed_second = FindingSpec::new(
        OTHER_ACCOUNT,
        "ec2_ebs_default_encryption",
        "ec2",
        "us-east-1",
        observed,
    );
    let (status, mixed_mismatch) = upload_report(
        &f.app,
        &f.operator,
        None,
        encode_findings(&[mixed_first, mixed_second]),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{mixed_mismatch}");
    assert_eq!(mixed_mismatch["error"], "prowler_account_mismatch");
    assert_eq!(mixed_mismatch["reportAccountId"], OTHER_ACCOUNT);
    assert_eq!(mixed_mismatch["expectedAccountId"], ACCOUNT_A);

    // Report for ACCOUNT_A succeeds and locks the fallback account while still allowing scope edits.
    let (status, ok_import) = upload_report(&f.app, &f.operator, None, report_a).await;
    assert_eq!(status, StatusCode::CREATED, "{ok_import}");
    assert_eq!(ok_import["import"]["accountSource"], "prowler_settings");

    let (status, scope_omit) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "expectedRegions": ["us-east-1", "eu-west-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scope_omit}");
    assert_eq!(scope_omit["settings"]["accountLocked"], true);
    assert_eq!(scope_omit["settings"]["expectedAccountId"], ACCOUNT_A);

    let (status, scope_same) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedRegions": ["us-east-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scope_same}");

    let (status, locked_change) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": OTHER_ACCOUNT })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{locked_change}");
    assert_eq!(locked_change["error"], "prowler_account_locked");

    let (status, locked_clear) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": null })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{locked_clear}");
    assert_eq!(locked_clear["error"], "prowler_account_locked");

    // Part 2: Workspace WITH configured AWS connector (ACCOUNT_B) — connector governs even if disconnected.
    let f_aws = Fixture::new(Some(ACCOUNT_B)).await;
    let observed_b = f_aws.db_now().await - TimeDelta::minutes(10);

    // Seed an older different declared fallback account directly and mark AWS connector disconnected.
    sqlx::query(
        "INSERT INTO prowler_import_settings
             (workspace_id, aws_account_id, updated_by_member_id)
         VALUES ($1, $2, 'operator')",
    )
    .bind(&f_aws.workspace)
    .bind(ACCOUNT_A)
    .execute(&f_aws.pool)
    .await
    .unwrap();
    let (status, disconnected) = send_json(
        &f_aws.app,
        Method::POST,
        "/api/connectors/inventory/aws/disconnect",
        &f_aws.operator,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{disconnected}");

    let (status, aws_settings) =
        send_json(&f_aws.app, Method::GET, SETTINGS, &f_aws.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{aws_settings}");
    assert_eq!(aws_settings["settings"]["accountSource"], "aws_connector");
    assert_eq!(aws_settings["settings"]["expectedAccountId"], ACCOUNT_B);
    assert_eq!(
        aws_settings["settings"]["configuredAwsConnectorAccountId"],
        ACCOUNT_B
    );

    // Conflicting account in PUT settings refused; scope update without conflict succeeds.
    let (status, managed_err) = send_json(
        &f_aws.app,
        Method::PUT,
        SETTINGS,
        &f_aws.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{managed_err}");
    assert_eq!(
        managed_err["error"],
        "prowler_account_managed_by_aws_connector"
    );

    let (status, scope_ok) = send_json(
        &f_aws.app,
        Method::PUT,
        SETTINGS,
        &f_aws.operator,
        Some(json!({ "expectedServices": ["s3"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{scope_ok}");

    // Report for ACCOUNT_A is refused naming both ACCOUNT_A and connector's ACCOUNT_B.
    let report_wrong_for_aws = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed_b,
    )]);
    let (status, aws_mismatch) =
        upload_report(&f_aws.app, &f_aws.operator, None, report_wrong_for_aws).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{aws_mismatch}");
    assert_eq!(aws_mismatch["error"], "prowler_account_mismatch");
    assert_eq!(aws_mismatch["reportAccountId"], ACCOUNT_A);
    assert_eq!(aws_mismatch["expectedAccountId"], ACCOUNT_B);

    // Report for connector account ACCOUNT_B succeeds even though live AWS connector is disconnected!
    let report_b = encode_findings(&[FindingSpec::new(
        ACCOUNT_B,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed_b,
    )]);
    let (status, imported_b) = upload_report(&f_aws.app, &f_aws.operator, None, report_b).await;
    assert_eq!(status, StatusCode::CREATED, "{imported_b}");
    assert_eq!(imported_b["import"]["accountSource"], "aws_connector");
    assert_eq!(imported_b["import"]["accountId"], ACCOUNT_B);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn deduplicates_byte_identical_reimports_and_supersedes_by_observation_time_preserving_history()
 {
    let f = Fixture::new(None).await;
    let now = f.db_now().await;

    let iam_control = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-iam-history",
        "IAM history control",
        "operator",
        Some("aws-root-no-access-keys@1"),
    )
    .await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({
            "awsAccountId": ACCOUNT_A,
            "expectedChecks": ["iam_no_root_access_key"],
            "expectedRegions": ["us-east-1"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let snapshot_counts = || {
        let pool = f.pool.clone();
        let workspace = f.workspace.clone();
        async move {
            let mut counts = BTreeMap::new();
            for table in [
                "prowler_scan_imports",
                "prowler_scan_findings",
                "prowler_scan_scope_assessments",
                "prowler_framework_tag_suggestions",
                "checks",
                "observations",
                "connector_check_records",
                "access_events",
            ] {
                let sql = format!("SELECT count(*) FROM {table} WHERE workspace_id = $1");
                let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(&sql[..]))
                    .bind(&workspace)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                counts.insert(table, n);
            }
            counts
        }
    };

    // Scan T1 (FAIL at now - 2h).
    let mut t1_spec = FindingSpec::new(
        ACCOUNT_A,
        "iam_no_root_access_key",
        "iam",
        "us-east-1",
        now - TimeDelta::hours(2),
    );
    t1_spec.status_code = "FAIL";
    t1_spec.compliance = Some(json!({ "SOC2": ["cc_6_1"] }));
    let bytes_t1 = encode_findings(&[t1_spec]);

    let (status, first) = upload_report(&f.app, &f.operator, None, bytes_t1.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["deduplicated"], false);
    let scan_t1_id = first["import"]["id"].as_str().unwrap().to_owned();

    let counts_after_t1 = snapshot_counts().await;

    // Byte-identical re-import returns 200 OK deduplicated=true and creates ZERO rows in ANY table!
    let (status, second) = upload_report(&f.app, &f.operator, None, bytes_t1).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["deduplicated"], true);
    assert_eq!(second["import"]["id"], scan_t1_id);
    assert_eq!(snapshot_counts().await, counts_after_t1);

    // Concurrent duplicate upload of newer scan T2 (PASS at now - 30m): exactly one 201 and one 200 deduplicated.
    let t2_spec = FindingSpec::new(
        ACCOUNT_A,
        "iam_no_root_access_key",
        "iam",
        "us-east-1",
        now - TimeDelta::minutes(30),
    );
    let bytes_t2 = encode_findings(&[t2_spec]);
    let (left, right) = tokio::join!(
        upload_report(&f.app, &f.operator, None, bytes_t2.clone()),
        upload_report(&f.app, &f.operator, None, bytes_t2),
    );
    assert!(
        matches!(
            (left.0, right.0),
            (StatusCode::CREATED, StatusCode::OK) | (StatusCode::OK, StatusCode::CREATED)
        ),
        "{left:?} {right:?}"
    );
    let created_t2 = if left.0 == StatusCode::CREATED {
        &left.1
    } else {
        &right.1
    };
    let dedup_t2 = if left.0 == StatusCode::OK {
        &left.1
    } else {
        &right.1
    };
    assert_eq!(created_t2["deduplicated"], false);
    assert_eq!(dedup_t2["deduplicated"], true);
    let scan_t2_id = created_t2["import"]["id"].as_str().unwrap().to_owned();
    assert_eq!(dedup_t2["import"]["id"], scan_t2_id);

    // T2 supersedes T1 without deleting T1 history.
    let (status, list_after_t2) = send_json(&f.app, Method::GET, IMPORTS, &f.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{list_after_t2}");
    let scans = list_after_t2["imports"].as_array().unwrap();
    assert_eq!(scans.len(), 2);
    assert_eq!(scans[0]["id"], scan_t2_id);
    assert_eq!(scans[0]["isLatestByObservationTime"], true);
    assert!(scans[0]["supersededByScanId"].is_null());
    assert_eq!(scans[1]["id"], scan_t1_id);
    assert_eq!(scans[1]["isLatestByObservationTime"], false);
    assert_eq!(scans[1]["supersededByScanId"], scan_t2_id);

    // Control view defaults to current non-superseded finding (T2 PASS); includeSuperseded=true keeps T1 FAIL.
    let (_, current_ctrl) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{iam_control}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(current_ctrl["findings"].as_array().unwrap().len(), 1);
    assert_eq!(current_ctrl["findings"][0]["scanId"], scan_t2_id);
    assert_eq!(current_ctrl["findings"][0]["reportedVerdict"], "pass");
    assert_eq!(current_ctrl["findings"][0]["superseded"], false);
    assert_eq!(current_ctrl["summary"]["hasPassingEvidence"], true);

    let (_, history_ctrl) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{iam_control}/prowler-findings?includeSuperseded=true"),
        &f.operator,
        None,
    )
    .await;
    let history_rows = history_ctrl["findings"].as_array().unwrap();
    assert_eq!(history_rows.len(), 2);
    assert_eq!(history_rows[0]["scanId"], scan_t2_id);
    assert_eq!(history_rows[1]["scanId"], scan_t1_id);
    assert_eq!(history_rows[1]["superseded"], true);
    assert_eq!(history_rows[1]["supersededByScanId"], scan_t2_id);

    // Older backfill scan T0 (FAIL at now - 5h) is preserved in history and does NOT supersede T2 or T1!
    let mut t0_spec = FindingSpec::new(
        ACCOUNT_A,
        "iam_no_root_access_key",
        "iam",
        "us-east-1",
        now - TimeDelta::hours(5),
    );
    t0_spec.status_code = "FAIL";
    let (status, backfill) =
        upload_report(&f.app, &f.operator, None, encode_findings(&[t0_spec])).await;
    assert_eq!(status, StatusCode::CREATED, "{backfill}");
    let scan_t0_id = backfill["import"]["id"].as_str().unwrap().to_owned();
    assert_eq!(backfill["import"]["isLatestByObservationTime"], false);
    assert_eq!(backfill["import"]["supersededByScanId"], scan_t2_id);

    let (_, ctrl_after_backfill) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{iam_control}/prowler-findings"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(ctrl_after_backfill["findings"].as_array().unwrap().len(), 1);
    assert_eq!(ctrl_after_backfill["findings"][0]["scanId"], scan_t2_id);
    assert_eq!(ctrl_after_backfill["summary"]["hasPassingEvidence"], true);

    let (_, list_all) = send_json(&f.app, Method::GET, IMPORTS, &f.operator, None).await;
    let ordered_ids: Vec<&str> = list_all["imports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(ordered_ids, vec![scan_t2_id, scan_t1_id, scan_t0_id]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn enforces_role_and_cross_workspace_boundaries() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(15);

    // Sign in a Reviewer, a ControlOwner, and an operator in a completely separate workspace.
    let reviewer = sign_in_as(
        &f.pool,
        &f.app,
        &f.workspace,
        "reviewer",
        Role::Reviewer,
        &[],
    )
    .await;
    let control_owner = sign_in_as(
        &f.pool,
        &f.app,
        &f.workspace,
        "owner",
        Role::Operator,
        &[Preset::ControlOwner],
    )
    .await;
    let other_workspace = access::random_token().unwrap();
    let foreign = sign_in_as(
        &f.pool,
        &f.app,
        &other_workspace,
        "operator",
        Role::Operator,
        &[],
    )
    .await;

    // Seed workspace A with settings, a control owned by `owner`, and an imported scan with a suggestion.
    let ctrl_id = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-role",
        "Role test control",
        "owner",
        Some("aws-root-no-access-keys@1"),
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

    let mut spec = FindingSpec::new(
        ACCOUNT_A,
        "iam_no_root_access_key",
        "iam",
        "us-east-1",
        observed,
    );
    spec.compliance = Some(json!({ "SOC2": ["cc_6_1"] }));
    let report = encode_findings(&[spec]);
    let (status, imported) = upload_report(&f.app, &f.operator, None, report.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    let scan_id = imported["import"]["id"].as_str().unwrap().to_owned();

    let (_, findings) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    let finding_id = findings["findings"][0]["id"].as_str().unwrap().to_owned();
    let (_, suggestions) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/framework-suggestions"),
        &f.operator,
        None,
    )
    .await;
    let suggestion_id = suggestions["suggestions"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Reviewer is refused (403 role_not_allowed) on import, settings, decision, and reads.
    let (status, rev_upload) = upload_report(&f.app, &reviewer, None, report.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{rev_upload}");
    assert_eq!(rev_upload["error"], "role_not_allowed");
    for (method, path, body) in [
        (Method::GET, SETTINGS.to_owned(), None),
        (
            Method::PUT,
            SETTINGS.to_owned(),
            Some(json!({ "awsAccountId": ACCOUNT_A })),
        ),
        (Method::GET, IMPORTS.to_owned(), None),
        (Method::GET, format!("{IMPORTS}/{scan_id}"), None),
        (Method::GET, format!("{IMPORTS}/{scan_id}/findings"), None),
        (
            Method::POST,
            format!("{IMPORTS}/{scan_id}/framework-suggestions/{suggestion_id}/decision"),
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "reviewer",
                "requestId": "rev-dec",
                "decision": "dismiss",
            })),
        ),
        (
            Method::GET,
            format!("{CONTROLS}/{ctrl_id}/prowler-findings"),
            None,
        ),
    ] {
        let (status, body) = send_json(&f.app, method, &path, &reviewer, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
        assert_eq!(body["error"], "role_not_allowed", "{path}: {body}");
    }

    // 2. ControlOwner cannot import or change settings (403), CAN read control findings, receipt, and source (200).
    let (status, owner_upload) = upload_report(&f.app, &control_owner, None, report.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{owner_upload}");
    assert_eq!(owner_upload["error"], "role_not_allowed");
    let (status, owner_put) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &control_owner,
        Some(json!({ "expectedRegions": ["us-east-1"] })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{owner_put}");
    assert_eq!(owner_put["error"], "role_not_allowed");

    let (status, owner_ctrl) = send_json(
        &f.app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_id}/prowler-findings"),
        &control_owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_ctrl}");
    assert_eq!(owner_ctrl["findings"].as_array().unwrap().len(), 1);

    let (status, owner_receipt) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/findings/{finding_id}/verification"),
        &control_owner,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{owner_receipt}");

    let (status, _, owner_source) = send_raw(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_id}/source"),
        &control_owner,
        None,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(owner_source, report);

    // 3. Cross-workspace operator sees nothing on list and byte-identical 404 on every direct read/write.
    let (status, foreign_list) = send_json(&f.app, Method::GET, IMPORTS, &foreign, None).await;
    assert_eq!(status, StatusCode::OK, "{foreign_list}");
    assert_eq!(foreign_list["imports"], json!([]));

    let (missing_status, _, missing_bytes) = send_raw(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/999999999"),
        &foreign,
        None,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);

    for (method, path, body) in [
        (Method::GET, format!("{IMPORTS}/{scan_id}"), Vec::new()),
        (
            Method::GET,
            format!("{IMPORTS}/{scan_id}/findings"),
            Vec::new(),
        ),
        (
            Method::GET,
            format!("{IMPORTS}/{scan_id}/findings/{finding_id}/verification"),
            Vec::new(),
        ),
        (
            Method::GET,
            format!("{IMPORTS}/{scan_id}/source"),
            Vec::new(),
        ),
        (
            Method::GET,
            format!("{IMPORTS}/{scan_id}/framework-suggestions"),
            Vec::new(),
        ),
        (
            Method::POST,
            format!("{IMPORTS}/{scan_id}/framework-suggestions/{suggestion_id}/decision"),
            serde_json::to_vec(&json!({
                "workspaceId": other_workspace,
                "memberId": "operator",
                "requestId": "foreign-dec",
                "decision": "dismiss",
            }))
            .unwrap(),
        ),
        (
            Method::GET,
            format!("{CONTROLS}/{ctrl_id}/prowler-findings"),
            Vec::new(),
        ),
    ] {
        let ct = if body.is_empty() {
            None
        } else {
            Some("application/json")
        };
        let (status, _, bytes) = send_raw(&f.app, method, &path, &foreign, ct, &[], body).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(
            bytes, missing_bytes,
            "{path} must return byte-identical 404 body to missing record"
        );
    }

    // 4. Legacy IAN-53 control prowler-evidence endpoint remains unaffected.
    let legacy_app = f.app.clone().layer(Extension(ImportScope {
        workspace: f.workspace.clone(),
        account_id: ACCOUNT_A.into(),
    }));
    let (status, legacy_list) = send_json(
        &legacy_app,
        Method::GET,
        &format!("{CONTROLS}/{ctrl_id}/prowler-evidence"),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{legacy_list}");
    assert_eq!(legacy_list["configuredAccountId"], ACCOUNT_A);
    assert_eq!(legacy_list["evidence"], json!([]));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn allows_cross_workspace_identical_report_imports_and_hardens_boundaries() {
    let f = Fixture::new(None).await;
    let observed = f.db_now().await - TimeDelta::minutes(15);

    let ctrl_id = create_control(
        &f.app,
        &f.workspace,
        &f.operator,
        "ctrl-bounds",
        "Boundary check control",
        "operator",
        None,
    )
    .await;
    activate_pack(&f.app, &f.workspace, &f.operator, SOC2_PACK, "act-soc2-b").await;

    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &f.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1. Exact MAX_OBJECT_BYTES (8,388,608 bytes) upload succeeds with 201 Created.
    let mut exact_spec = FindingSpec::new(
        ACCOUNT_A,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        observed,
    );
    exact_spec.compliance = Some(json!({ "SOC2": ["cc_6_1"] }));
    let mut exact_bytes = encode_findings(&[exact_spec]);
    assert!(exact_bytes.len() < MAX_OBJECT_BYTES);
    exact_bytes.resize(MAX_OBJECT_BYTES, b' ');
    assert_eq!(exact_bytes.len(), MAX_OBJECT_BYTES);

    let (status, exact_imported) = upload_report(&f.app, &f.operator, None, exact_bytes).await;
    assert_eq!(status, StatusCode::CREATED, "{exact_imported}");
    assert_eq!(
        exact_imported["import"]["sourceSizeBytes"],
        MAX_OBJECT_BYTES
    );
    let exact_scan_id = exact_imported["import"]["id"].as_str().unwrap().to_owned();

    // 2. Spoofed small Content-Length with MAX_OBJECT_BYTES + 1 streamed body returns 413.
    let chunk_size = 64 * 1024;
    let full_chunks = MAX_OBJECT_BYTES / chunk_size;
    let mut chunks: Vec<Result<Bytes, std::io::Error>> = Vec::with_capacity(full_chunks + 2);
    chunks.push(Ok(Bytes::from_static(br#"[{"pad":""#)));
    let pad = Bytes::from(vec![b'a'; chunk_size]);
    for _ in 0..full_chunks {
        chunks.push(Ok(pad.clone()));
    }
    let spoofed = Request::builder()
        .method(Method::POST)
        .uri(IMPORTS)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &f.operator)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, "100")
        .body(Body::from_stream(stream::iter(chunks)))
        .unwrap();
    let spoofed_resp = f.app.clone().oneshot(spoofed).await.unwrap();
    assert_eq!(spoofed_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let spoofed_body: Value = serde_json::from_slice(
        &to_bytes(spoofed_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(spoofed_body["error"], "prowler_report_too_large");
    assert_eq!(spoofed_body["maxBytes"], MAX_OBJECT_BYTES);

    // 3. Cross-workspace upload of identical bytes succeeds in BOTH workspaces sharing EvidenceStore.
    let workspace_b = access::random_token().unwrap();
    let operator_b = sign_in_as(
        &f.pool,
        &f.app,
        &workspace_b,
        "operator",
        Role::Operator,
        &[],
    )
    .await;
    let (status, _) = send_json(
        &f.app,
        Method::PUT,
        SETTINGS,
        &operator_b,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let shared_bytes = encode_findings(&[FindingSpec::new(
        ACCOUNT_A,
        "kms_key_not_publicly_accessible",
        "kms",
        "us-east-1",
        observed - TimeDelta::minutes(1),
    )]);
    let (status_a, scan_a) = upload_report(&f.app, &f.operator, None, shared_bytes.clone()).await;
    let (status_b, scan_b) = upload_report(&f.app, &operator_b, None, shared_bytes.clone()).await;
    assert_eq!(status_a, StatusCode::CREATED, "{scan_a}");
    assert_eq!(status_b, StatusCode::CREATED, "{scan_b}");
    assert_eq!(scan_a["deduplicated"], false);
    assert_eq!(scan_b["deduplicated"], false);

    let scan_a_id = scan_a["import"]["id"].as_str().unwrap();
    let scan_b_id = scan_b["import"]["id"].as_str().unwrap();
    let (st_a, _, dl_a) = send_raw(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_a_id}/source"),
        &f.operator,
        None,
        &[],
        Vec::new(),
    )
    .await;
    let (st_b, _, dl_b) = send_raw(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_b_id}/source"),
        &operator_b,
        None,
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(st_a, StatusCode::OK);
    assert_eq!(st_b, StatusCode::OK);
    assert_eq!(dl_a, shared_bytes);
    assert_eq!(dl_b, shared_bytes);

    // 4. F6: Whitespace-only override strings on suggestion confirmation return 400 invalid_request.
    let (_, suggs) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{exact_scan_id}/framework-suggestions"),
        &f.operator,
        None,
    )
    .await;
    let sugg_id = suggs["suggestions"][0]["id"].as_str().unwrap();
    let dec_path = format!("{IMPORTS}/{exact_scan_id}/framework-suggestions/{sugg_id}/decision");
    for (req_id, extra_key) in [
        ("ws-framework", "packFramework"),
        ("ws-edition", "packEdition"),
        ("ws-req", "requirementIdentifier"),
    ] {
        let mut payload = json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": req_id,
            "decision": "confirm",
            "controlId": ctrl_id,
            "expectedRevision": 1,
        });
        payload[extra_key] = json!("   ");
        let (status, err) =
            send_json(&f.app, Method::POST, &dec_path, &f.operator, Some(payload)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{extra_key}: {err}");
        assert_eq!(err["error"], "invalid_request", "{extra_key}: {err}");
    }

    // 5. POST /api/checks/{prowler_check_id}/connector-record returns 422 connector_export_unavailable.
    let (_, findings_a) = send_json(
        &f.app,
        Method::GET,
        &format!("{IMPORTS}/{scan_a_id}/findings"),
        &f.operator,
        None,
    )
    .await;
    let prowler_check_id = findings_a["findings"][0]["checkId"].as_str().unwrap();
    let (status, export_err) = send_json(
        &f.app,
        Method::POST,
        &format!("/api/checks/{prowler_check_id}/connector-record"),
        &f.operator,
        Some(json!({ "workspaceId": f.workspace })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{export_err}");
    assert_eq!(export_err["error"], "connector_export_unavailable");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn imports_aws_organizations_member_account_scan_with_management_account_arns() {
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

    // Member account ACCOUNT_A scan whose organization and organization-trail findings carry the
    // management account (OTHER_ACCOUNT) in their resource ARNs.
    let mut org_finding = FindingSpec::new(
        ACCOUNT_A,
        "organizations_account_part_of_organizations",
        "organizations",
        "us-east-1",
        observed,
    );
    org_finding.resource_uid =
        format!("arn:aws:organizations::{OTHER_ACCOUNT}:organization/o-abc1234567");
    org_finding.finding_uid = format!("prowler-aws-org-{ACCOUNT_A}");

    let mut org_trail = FindingSpec::new(
        ACCOUNT_A,
        "cloudtrail_multi_region_enabled",
        "cloudtrail",
        "us-east-1",
        observed,
    );
    org_trail.resource_uid =
        format!("arn:aws:cloudtrail:us-east-1:{OTHER_ACCOUNT}:trail/org-trail");
    org_trail.finding_uid = format!("prowler-aws-org-trail-{ACCOUNT_A}");

    let (status, imported) = upload_report(
        &f.app,
        &f.operator,
        Some("member-account-org.ocsf.json"),
        encode_findings(&[org_finding, org_trail]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["import"]["accountId"], ACCOUNT_A);
    assert_eq!(imported["import"]["findingCount"], 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn keeps_imported_scan_account_authoritative_across_stale_settings_and_connector_changes() {
    // Scenario A: stale awsAccountId (ACCOUNT_A) declared before connector, scan imported under
    // connector account (ACCOUNT_B), then connector removed.
    let f_a = Fixture::new(None).await;
    let observed_a = f_a.db_now().await - TimeDelta::minutes(15);

    let (status, initial_decl) = send_json(
        &f_a.app,
        Method::PUT,
        SETTINGS,
        &f_a.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{initial_decl}");

    let app_with_conn_b = f_a.router(Some(ACCOUNT_B));
    let (status, scan_b1) = upload_report(
        &app_with_conn_b,
        &f_a.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_B,
            "s3_account_level_public_access_blocks",
            "s3",
            "us-east-1",
            observed_a,
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan_b1}");
    assert_eq!(scan_b1["import"]["accountId"], ACCOUNT_B);
    assert_eq!(scan_b1["import"]["accountSource"], "aws_connector");

    // Connector removed (`f_a.app` has no AWS connector): GET returns locked scan account ACCOUNT_B.
    let (status, settings_after_removal) =
        send_json(&f_a.app, Method::GET, SETTINGS, &f_a.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{settings_after_removal}");
    assert_eq!(
        settings_after_removal["settings"]["expectedAccountId"],
        ACCOUNT_B
    );
    assert_eq!(settings_after_removal["settings"]["accountLocked"], true);
    assert_eq!(
        settings_after_removal["settings"]["accountSource"],
        "prowler_settings"
    );
    assert!(
        settings_after_removal["settings"]["configuredAwsConnectorAccountId"].is_null(),
        "{settings_after_removal}"
    );
    assert_eq!(
        settings_after_removal["settings"]["declaredAccountId"],
        ACCOUNT_A
    );

    // POST rejects stale declared ACCOUNT_A naming expectedAccountId = ACCOUNT_B.
    let (status, stale_post_err) = upload_report(
        &f_a.app,
        &f_a.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_A,
            "s3_account_level_public_access_blocks",
            "s3",
            "us-east-1",
            observed_a + TimeDelta::minutes(1),
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{stale_post_err}");
    assert_eq!(stale_post_err["error"], "prowler_account_mismatch");
    assert_eq!(stale_post_err["reportAccountId"], ACCOUNT_A);
    assert_eq!(stale_post_err["expectedAccountId"], ACCOUNT_B);

    // PUT refuses keeping stale ACCOUNT_A and accepts reconciling to scan account ACCOUNT_B.
    let (status, stale_put_err) = send_json(
        &f_a.app,
        Method::PUT,
        SETTINGS,
        &f_a.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale_put_err}");
    assert_eq!(stale_put_err["error"], "prowler_account_locked");

    let (status, reconciled) = send_json(
        &f_a.app,
        Method::PUT,
        SETTINGS,
        &f_a.operator,
        Some(json!({ "awsAccountId": ACCOUNT_B })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reconciled}");
    assert_eq!(reconciled["settings"]["expectedAccountId"], ACCOUNT_B);
    assert_eq!(reconciled["settings"]["declaredAccountId"], ACCOUNT_B);
    assert_eq!(reconciled["settings"]["accountSource"], "prowler_settings");

    let (status, scan_b2) = upload_report(
        &f_a.app,
        &f_a.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_B,
            "ec2_ebs_default_encryption",
            "ec2",
            "us-east-1",
            observed_a + TimeDelta::minutes(2),
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan_b2}");
    assert_eq!(scan_b2["import"]["accountId"], ACCOUNT_B);
    assert_eq!(scan_b2["import"]["accountSource"], "prowler_settings");

    // Scenario B: scan imported via settings for ACCOUNT_A, then aws_connector enabled/switched
    // to ACCOUNT_B -> POST rejects ACCOUNT_B scan and existing scan account ACCOUNT_A stays locked.
    let f_b = Fixture::new(None).await;
    let observed_b = f_b.db_now().await - TimeDelta::minutes(15);

    let (status, _) = send_json(
        &f_b.app,
        Method::PUT,
        SETTINGS,
        &f_b.operator,
        Some(json!({ "awsAccountId": ACCOUNT_A })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, scan_a1) = upload_report(
        &f_b.app,
        &f_b.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_A,
            "s3_account_level_public_access_blocks",
            "s3",
            "us-east-1",
            observed_b,
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan_a1}");

    let app_switched_to_b = f_b.router(Some(ACCOUNT_B));

    let (status, switched_settings) = send_json(
        &app_switched_to_b,
        Method::GET,
        SETTINGS,
        &f_b.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{switched_settings}");
    assert_eq!(
        switched_settings["settings"]["expectedAccountId"],
        ACCOUNT_A
    );
    assert_eq!(switched_settings["settings"]["accountLocked"], true);
    assert_eq!(
        switched_settings["settings"]["configuredAwsConnectorAccountId"],
        ACCOUNT_B
    );
    assert_eq!(
        switched_settings["settings"]["accountSource"],
        "prowler_settings"
    );

    let (status, switched_post_err) = upload_report(
        &app_switched_to_b,
        &f_b.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_B,
            "s3_account_level_public_access_blocks",
            "s3",
            "us-east-1",
            observed_b + TimeDelta::minutes(1),
        )]),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{switched_post_err}"
    );
    assert_eq!(switched_post_err["error"], "prowler_account_mismatch");
    assert_eq!(switched_post_err["reportAccountId"], ACCOUNT_B);
    assert_eq!(switched_post_err["expectedAccountId"], ACCOUNT_A);

    let (status, switched_put_err) = send_json(
        &app_switched_to_b,
        Method::PUT,
        SETTINGS,
        &f_b.operator,
        Some(json!({ "awsAccountId": ACCOUNT_B })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{switched_put_err}");
    assert_eq!(switched_put_err["error"], "prowler_account_locked");

    let (status, scan_a2) = upload_report(
        &app_switched_to_b,
        &f_b.operator,
        None,
        encode_findings(&[FindingSpec::new(
            ACCOUNT_A,
            "ec2_ebs_default_encryption",
            "ec2",
            "us-east-1",
            observed_b + TimeDelta::minutes(2),
        )]),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scan_a2}");
    assert_eq!(scan_a2["import"]["accountId"], ACCOUNT_A);

    let accounts_in_workspace: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT account_id FROM prowler_scan_imports WHERE workspace_id = $1",
    )
    .bind(&f_b.workspace)
    .fetch_all(&f_b.pool)
    .await
    .unwrap();
    assert_eq!(accounts_in_workspace, vec![ACCOUNT_A.to_owned()]);
}
