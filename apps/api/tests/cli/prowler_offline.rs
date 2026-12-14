use open_compliance_core::canonical_json::hex_lower;
use std::{fs, process::Command};

use serde_json::json;
use sha2::{Digest, Sha256};

#[test]
fn verifies_report_fields_and_rejects_changed_source_or_verdict() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.json");
    let receipt = dir.path().join("attachment.json");
    let account = "111122223333";
    let resource = format!("arn:aws:s3:us-east-1:{account}:account");
    let check = "s3_account_level_public_access_blocks";
    let input = json!([{
        "class_uid":2004, "status":"New", "status_id":1, "status_code":"FAIL", "time":0,
        "cloud":{"provider":"aws","account":{"uid":account}},
        "metadata":{"event_code":check,"product":{"uid":"prowler","version":"5.53.0"}},
        "resources":[{"uid":resource}]
    }])
    .to_string();
    let mut attachment = json!({"evidence":{
        "sourceDigest":format!("sha256:{}", hex_lower(Sha256::digest(input.as_bytes()))),
        "scannerVersion":"5.53.0","accountId":account,"checkId":check,"resourceId":resource,
        "observedAt":"1970-01-01T00:00:00Z","reportedVerdict":"fail"
    }});
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_open-compliance-api"))
            .arg("verify-prowler-evidence")
            .arg(&receipt)
            .arg(&source)
            .env_remove("DATABASE_URL")
            .env_remove("DATABASE_URL_FILE")
            .output()
            .unwrap()
    };
    fs::write(&receipt, attachment.to_string()).unwrap();
    fs::write(&source, &input).unwrap();
    let verified = run();
    assert!(verified.status.success());
    let output: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(
        output,
        json!({"sourceVerified":true,"reportedVerdict":"fail"})
    );
    fs::write(&source, format!("{input}\n")).unwrap();
    assert!(!run().status.success());
    fs::write(&source, input).unwrap();
    attachment["evidence"]["reportedVerdict"] = json!("pass");
    fs::write(&receipt, attachment.to_string()).unwrap();
    assert!(!run().status.success());

    // Single-check offline verification accepts all verified versions 5.51.0..=5.54.0,
    // rejects mismatched receipt/report versions, and rejects 5.50.0 and 5.55.0.
    for version in ["5.51.0", "5.52.0", "5.53.0", "5.54.0"] {
        let versioned_input = json!([{
            "class_uid":2004, "status":"New", "status_id":1, "status_code":"PASS", "time":0,
            "cloud":{"provider":"aws","account":{"uid":account}},
            "metadata":{"event_code":check,"product":{"uid":"prowler","version":version}},
            "resources":[{"uid":resource}]
        }])
        .to_string();
        let versioned_receipt = json!({"evidence":{
            "sourceDigest":format!("sha256:{}", hex_lower(Sha256::digest(versioned_input.as_bytes()))),
            "scannerVersion":version,"accountId":account,"checkId":check,"resourceId":resource,
            "observedAt":"1970-01-01T00:00:00Z","reportedVerdict":"pass"
        }});
        fs::write(&source, &versioned_input).unwrap();
        fs::write(&receipt, versioned_receipt.to_string()).unwrap();
        let ok = run();
        assert!(
            ok.status.success(),
            "version {version} must verify offline: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
        let out: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
        assert_eq!(out, json!({"sourceVerified":true,"reportedVerdict":"pass"}));

        let other_version = if version == "5.54.0" {
            "5.53.0"
        } else {
            "5.54.0"
        };
        let mut mismatched = versioned_receipt.clone();
        mismatched["evidence"]["scannerVersion"] = json!(other_version);
        fs::write(&receipt, mismatched.to_string()).unwrap();
        assert!(
            !run().status.success(),
            "mismatched receipt version {other_version} vs report {version} must fail"
        );
    }

    for unsupported in ["5.50.0", "5.55.0"] {
        let bad_input = json!([{
            "class_uid":2004, "status":"New", "status_id":1, "status_code":"PASS", "time":0,
            "cloud":{"provider":"aws","account":{"uid":account}},
            "metadata":{"event_code":check,"product":{"uid":"prowler","version":unsupported}},
            "resources":[{"uid":resource}]
        }])
        .to_string();
        let bad_receipt = json!({"evidence":{
            "sourceDigest":format!("sha256:{}", hex_lower(Sha256::digest(bad_input.as_bytes()))),
            "scannerVersion":unsupported,"accountId":account,"checkId":check,"resourceId":resource,
            "observedAt":"1970-01-01T00:00:00Z","reportedVerdict":"pass"
        }});
        fs::write(&source, &bad_input).unwrap();
        fs::write(&receipt, bad_receipt.to_string()).unwrap();
        assert!(
            !run().status.success(),
            "unsupported version {unsupported} must fail offline verification"
        );
    }
}

#[test]
fn verifies_single_finding_from_300_finding_multi_region_report_offline() {
    use std::io::Cursor;

    use open_compliance_controls::prowler_imports::{
        check_identity,
        offline::{FindingVerificationReceipt, FindingVerificationTarget, VERIFICATION_FORMAT_V1},
        parser,
    };
    use open_compliance_core::evidence_store::MAX_OBJECT_BYTES;

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("scan-300.ocsf.json");
    let receipt_path = dir.path().join("finding-receipt.json");
    let account = "111122223333";
    let regions = ["us-east-1", "eu-west-1", "ap-southeast-2"];
    let checks = [
        ("s3_account_level_public_access_blocks", "s3"),
        ("ec2_ebs_default_encryption", "ec2"),
        ("rds_instance_storage_encrypted", "rds"),
        ("iam_root_mfa_enabled", "iam"),
        ("kms_key_not_publicly_accessible", "kms"),
        ("cloudtrail_multi_region_enabled", "cloudtrail"),
    ];
    let base_epoch: i64 = 1_767_225_600;

    let mut rows = Vec::with_capacity(300);
    for idx in 0..300_usize {
        let region = regions[idx % regions.len()];
        let (check_id, service) = checks[idx % checks.len()];
        let muted = idx % 17 == 0;
        let (status, status_id, status_code) = if muted {
            ("Suppressed", 3, "FAIL")
        } else if idx % 5 == 0 {
            ("New", 1, "FAIL")
        } else if idx % 11 == 0 {
            ("New", 1, "MANUAL")
        } else {
            ("New", 1, "PASS")
        };
        let resource_uid =
            format!("arn:aws:{service}:{region}:{account}:resource/{check_id}-{idx}");
        rows.push(json!({
            "class_uid": 2004,
            "type_uid": 200401,
            "category_uid": 2,
            "activity_id": 1,
            "status": status,
            "status_id": status_id,
            "status_code": status_code,
            "time": base_epoch + i64::try_from(idx).unwrap(),
            "cloud": {
                "provider": "aws",
                "region": region,
                "account": { "uid": account },
            },
            "metadata": {
                "version": "1.5.0",
                "profiles": ["cloud", "datetime"],
                "event_code": check_id,
                "product": {
                    "uid": "prowler",
                    "version": "5.53.0",
                },
            },
            "finding_info": {
                "uid": format!("prowler-aws-{check_id}-{account}-{region}-{idx}"),
                "title": format!("Check {check_id} #{idx}"),
            },
            "resources": [{
                "uid": resource_uid,
                "region": region,
                "type": "AwsResource",
                "group": { "name": service },
            }],
        }));
    }

    let report_bytes = serde_json::to_vec(&rows).unwrap();
    let parsed = parser::parse_stream(
        Cursor::new(report_bytes.as_slice()),
        MAX_OBJECT_BYTES,
        Some(account),
        false,
    )
    .unwrap();
    assert_eq!(parsed.findings.len(), 300);

    // Pick a muted failing finding deep in the 300-finding multi-region scan (index 187 = 17 * 11).
    let target_index = 187_usize;
    let finding = &parsed.findings[target_index];
    assert!(finding.scanner_suppressed);
    let check_id = check_identity::check_id_for_parsed(&parsed, finding).unwrap();

    let receipt = FindingVerificationReceipt {
        format: VERIFICATION_FORMAT_V1.to_owned(),
        finding: FindingVerificationTarget {
            source_digest: parsed.source_digest(),
            finding_index: i32::try_from(finding.finding_index).unwrap(),
            finding_uid: finding.finding_uid.clone(),
            scanner_version: parsed.scanner_version.to_owned(),
            ocsf_schema_version: parsed.ocsf_schema_version.to_owned(),
            account_id: parsed.account_id.clone(),
            prowler_check_id: finding.prowler_check_id.clone(),
            region: finding.region.clone(),
            service: finding.service.clone(),
            resource_id: finding.resource_id.clone(),
            observed_at: finding.observed_at,
            raw_status_code: finding.raw_status_code.clone(),
            scanner_suppressed: finding.scanner_suppressed,
            reported_verdict: finding.reported_verdict,
            check_id: check_id.clone(),
        },
    };
    let receipt_value = serde_json::to_value(&receipt).unwrap();

    let run = || {
        Command::new(env!("CARGO_BIN_EXE_open-compliance-api"))
            .arg("verify-prowler-evidence")
            .arg(&receipt_path)
            .arg(&source)
            .env_remove("DATABASE_URL")
            .env_remove("DATABASE_URL_FILE")
            .output()
            .unwrap()
    };

    fs::write(&source, &report_bytes).unwrap();
    fs::write(&receipt_path, serde_json::to_vec(&receipt_value).unwrap()).unwrap();

    let verified = run();
    assert!(
        verified.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let output: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(output["sourceVerified"], true);
    assert_eq!(output["format"], VERIFICATION_FORMAT_V1);
    assert_eq!(output["checkId"], check_id);
    assert_eq!(output["findingIndex"], target_index);
    assert_eq!(output["findingUid"], finding.finding_uid);
    assert_eq!(output["prowlerCheckId"], finding.prowler_check_id);
    assert_eq!(output["scannerVersion"], "5.53.0");
    assert_eq!(output["ocsfSchemaVersion"], "1.5.0");
    assert_eq!(output["accountId"], account);
    assert_eq!(output["region"], finding.region);
    assert_eq!(output["service"], finding.service);
    assert_eq!(output["resourceId"], finding.resource_id);
    assert_eq!(output["rawStatusCode"], "FAIL");
    assert_eq!(output["scannerSuppressed"], true);
    assert_eq!(output["reportedVerdict"], "fail");

    // Tampered checkId fails.
    let mut bad_check_id = receipt_value.clone();
    bad_check_id["finding"]["checkId"] = json!(format!("prowler-{}", "0".repeat(64)));
    fs::write(&receipt_path, serde_json::to_vec(&bad_check_id).unwrap()).unwrap();
    assert!(!run().status.success());

    // Tampered reportedVerdict fails.
    let mut bad_verdict = receipt_value.clone();
    bad_verdict["finding"]["reportedVerdict"] = json!("pass");
    fs::write(&receipt_path, serde_json::to_vec(&bad_verdict).unwrap()).unwrap();
    assert!(!run().status.success());

    // Unknown receipt format fails.
    let mut bad_format = receipt_value.clone();
    bad_format["format"] = json!("open-compliance.prowler-finding.v99");
    fs::write(&receipt_path, serde_json::to_vec(&bad_format).unwrap()).unwrap();
    assert!(!run().status.success());

    // Unsupported scanner version in receipt fails.
    let mut bad_version = receipt_value.clone();
    bad_version["finding"]["scannerVersion"] = json!("5.50.0");
    fs::write(&receipt_path, serde_json::to_vec(&bad_version).unwrap()).unwrap();
    assert!(!run().status.success());

    // 1-byte tampered report file fails against the valid receipt.
    fs::write(&receipt_path, serde_json::to_vec(&receipt_value).unwrap()).unwrap();
    let mut tampered_source = report_bytes.clone();
    tampered_source.push(b' ');
    fs::write(&source, &tampered_source).unwrap();
    assert!(!run().status.success());

    // Tampered v1 receipt with duplicate JSON keys fails.
    let valid_receipt_json = serde_json::to_string(&receipt_value).unwrap();
    let dup_verdict_receipt = valid_receipt_json.replacen(
        r#""reportedVerdict":"fail""#,
        r#""reportedVerdict":"pass","reportedVerdict":"fail""#,
        1,
    );
    assert_ne!(dup_verdict_receipt, valid_receipt_json);
    fs::write(&source, &report_bytes).unwrap();
    fs::write(&receipt_path, dup_verdict_receipt.as_bytes()).unwrap();
    assert!(!run().status.success());

    // Report with unsupported scanner version fails even when the receipt digest matches it.
    let mut unsupported_rows = rows.clone();
    for row in &mut unsupported_rows {
        row["metadata"]["product"]["version"] = json!("4.2.4");
    }
    let unsupported_bytes = serde_json::to_vec(&unsupported_rows).unwrap();
    let unsupported_digest = format!("sha256:{}", hex_lower(Sha256::digest(&unsupported_bytes)));
    let mut unsupported_source_receipt = receipt_value.clone();
    unsupported_source_receipt["finding"]["sourceDigest"] = json!(&unsupported_digest);
    fs::write(&source, &unsupported_bytes).unwrap();
    fs::write(
        &receipt_path,
        serde_json::to_vec(&unsupported_source_receipt).unwrap(),
    )
    .unwrap();
    let unsupported_source_out = run();
    assert!(!unsupported_source_out.status.success());
    let unsupported_source_err = String::from_utf8_lossy(&unsupported_source_out.stderr);
    assert!(
        unsupported_source_err.contains("4.2.4")
            && unsupported_source_err
                .to_ascii_lowercase()
                .contains("not supported")
            && !unsupported_source_err
                .to_ascii_lowercase()
                .contains("digest"),
        "expected unsupported report scanner version error, got: {unsupported_source_err}"
    );

    // Receipt carrying unsupported scanner version 4.2.4 with matching digest also fails on version.
    unsupported_source_receipt["finding"]["scannerVersion"] = json!("4.2.4");
    fs::write(
        &receipt_path,
        serde_json::to_vec(&unsupported_source_receipt).unwrap(),
    )
    .unwrap();
    let unsupported_receipt_out = run();
    assert!(!unsupported_receipt_out.status.success());
    let unsupported_receipt_err = String::from_utf8_lossy(&unsupported_receipt_out.stderr);
    assert!(
        unsupported_receipt_err.contains("4.2.4")
            && unsupported_receipt_err
                .to_ascii_lowercase()
                .contains("unsupported")
            && !unsupported_receipt_err
                .to_ascii_lowercase()
                .contains("digest"),
        "expected unsupported receipt scanner version error, got: {unsupported_receipt_err}"
    );
}
