//! Offline per-finding verification for full Prowler AWS JSON-OCSF scan imports.
//!
//! Verifies an exported `open-compliance.prowler-finding.v1` receipt against the stored
//! original Prowler report file with no database or network access, confirming the exact
//! SHA-256 digest, parsed finding fields, and deterministic IAN-82 `check_id`.

use std::io::{self, Read};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;

use super::{
    check_identity,
    parser::{self, ReportedVerdict, valid_account_id},
    versions,
};
use crate::evidence_store;

/// Stable receipt format identifier for full-scan per-finding offline verification.
pub const VERIFICATION_FORMAT_V1: &str = "open-compliance.prowler-finding.v1";

/// Exported offline verification receipt returned by
/// `GET /api/prowler-imports/{id}/findings/{finding_id}/verification`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FindingVerificationReceipt {
    pub format: String,
    pub finding: FindingVerificationTarget,
}

/// Finding fields attested by a [`FindingVerificationReceipt`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FindingVerificationTarget {
    pub source_digest: String,
    pub finding_index: i32,
    pub finding_uid: String,
    pub scanner_version: String,
    pub ocsf_schema_version: String,
    pub account_id: String,
    pub prowler_check_id: String,
    pub region: String,
    pub service: String,
    pub resource_id: String,
    pub observed_at: DateTime<Utc>,
    pub raw_status_code: String,
    pub scanner_suppressed: bool,
    pub reported_verdict: ReportedVerdict,
    pub check_id: String,
}

/// Verifies raw JSON bytes of an `open-compliance.prowler-finding.v1` receipt against the raw
/// Prowler JSON-OCSF report stream and returns the deterministic verification output JSON.
///
/// Deserializes directly from raw bytes so duplicate JSON keys in the receipt are rejected
/// instead of silently overwritten.
pub fn verify_slice(receipt_bytes: &[u8], source: &mut dyn Read) -> io::Result<Value> {
    let receipt: FindingVerificationReceipt = serde_json::from_slice(receipt_bytes)
        .map_err(|_| io::Error::other("Invalid Prowler finding verification receipt"))?;
    verify_receipt(&receipt, source)
}

fn verify_receipt(
    receipt: &FindingVerificationReceipt,
    source: &mut dyn Read,
) -> io::Result<Value> {
    if receipt.format != VERIFICATION_FORMAT_V1 {
        return Err(io::Error::other(
            "Unsupported Prowler verification receipt format",
        ));
    }

    let target = &receipt.finding;
    if !valid_source_digest(&target.source_digest) {
        return Err(io::Error::other(
            "Invalid source digest in Prowler verification receipt",
        ));
    }
    if !valid_account_id(&target.account_id) {
        return Err(io::Error::other(
            "Invalid AWS account identifier in Prowler verification receipt",
        ));
    }
    let finding_index = usize::try_from(target.finding_index).map_err(|_| {
        io::Error::other("Invalid negative finding index in Prowler verification receipt")
    })?;
    let Some(release) = versions::find_release(&target.scanner_version) else {
        return Err(io::Error::other(format!(
            "Unsupported Prowler scanner version {} in verification receipt (supported range: {})",
            target.scanner_version,
            versions::SUPPORTED_VERSION_RANGE,
        )));
    };
    if target.ocsf_schema_version != release.ocsf_version {
        return Err(io::Error::other(
            "Unsupported OCSF schema version in Prowler verification receipt",
        ));
    }

    let parsed = parser::parse_stream(
        source,
        evidence_store::MAX_OBJECT_BYTES,
        Some(&target.account_id),
        false,
    )
    .map_err(|err| io::Error::other(err.to_string()))?;

    if parsed.source_digest() != target.source_digest {
        return Err(io::Error::other("Prowler report digest mismatch"));
    }
    if parsed.scanner_version != target.scanner_version
        || parsed.ocsf_schema_version != target.ocsf_schema_version
        || parsed.account_id != target.account_id
    {
        return Err(io::Error::other(
            "Prowler report metadata differs from verification receipt",
        ));
    }

    let Some(finding) = parsed.findings.get(finding_index) else {
        return Err(io::Error::other(
            "Prowler finding index out of range for report",
        ));
    };
    if finding.finding_uid != target.finding_uid
        || finding.prowler_check_id != target.prowler_check_id
        || finding.region != target.region
        || finding.service != target.service
        || finding.resource_id != target.resource_id
        || finding.observed_at != target.observed_at
        || finding.raw_status_code != target.raw_status_code
        || finding.scanner_suppressed != target.scanner_suppressed
        || finding.reported_verdict != target.reported_verdict
    {
        return Err(io::Error::other(
            "Prowler finding differs from verification receipt",
        ));
    }

    let computed_check_id = check_identity::check_id_for_parsed(&parsed, finding)
        .map_err(|err| io::Error::other(format!("Failed to compute Prowler check ID: {err}")))?;
    if computed_check_id != target.check_id {
        return Err(io::Error::other(
            "Prowler check ID differs from verification receipt",
        ));
    }

    Ok(json!({
        "sourceVerified": true,
        "format": VERIFICATION_FORMAT_V1,
        "checkId": computed_check_id,
        "findingIndex": target.finding_index,
        "findingUid": finding.finding_uid,
        "prowlerCheckId": finding.prowler_check_id,
        "scannerVersion": parsed.scanner_version,
        "ocsfSchemaVersion": parsed.ocsf_schema_version,
        "accountId": parsed.account_id,
        "region": finding.region,
        "service": finding.service,
        "resourceId": finding.resource_id,
        "observedAt": finding.observed_at,
        "rawStatusCode": finding.raw_status_code,
        "scannerSuppressed": finding.scanner_suppressed,
        "reportedVerdict": finding.reported_verdict.as_str(),
    }))
}

fn valid_source_digest(digest: &str) -> bool {
    digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| evidence_store::validate_digest(hex).is_ok())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{
        control_register::{BODY_LIMIT, prowler::offline as dispatch_offline},
        evidence_store::MAX_OBJECT_BYTES,
        prowler_imports::versions::OCSF_SCHEMA_VERSION,
    };

    const ACCOUNT: &str = "111122223333";
    const SAMPLE_EPOCH: i64 = 1_767_225_600;

    fn finding_json(
        check_id: &str,
        service: &str,
        region: &str,
        resource_uid: &str,
        muted: bool,
        status_code: &str,
        time: i64,
    ) -> Value {
        let (status, status_id) = if muted { ("Suppressed", 3) } else { ("New", 1) };
        json!({
            "class_uid": 2004,
            "type_uid": 200401,
            "category_uid": 2,
            "activity_id": 1,
            "status": status,
            "status_id": status_id,
            "status_code": status_code,
            "time": time,
            "cloud": {
                "provider": "aws",
                "region": region,
                "account": {
                    "uid": ACCOUNT,
                },
            },
            "metadata": {
                "version": OCSF_SCHEMA_VERSION,
                "profiles": ["cloud", "datetime"],
                "event_code": check_id,
                "product": {
                    "uid": "prowler",
                    "version": "5.54.0",
                },
            },
            "finding_info": {
                "uid": format!("prowler-aws-{check_id}-{ACCOUNT}-{region}-{time}"),
                "title": format!("Check {check_id}"),
            },
            "resources": [
                {
                    "uid": resource_uid,
                    "region": region,
                    "type": "AwsResource",
                    "group": {
                        "name": service,
                    },
                }
            ],
        })
    }

    fn multi_region_report() -> Vec<u8> {
        let rows = [
            finding_json(
                "s3_account_level_public_access_blocks",
                "s3",
                "us-east-1",
                "arn:aws:s3:us-east-1:111122223333:account",
                false,
                "PASS",
                SAMPLE_EPOCH,
            ),
            finding_json(
                "ec2_ebs_default_encryption",
                "ec2",
                "eu-west-1",
                "arn:aws:ec2:eu-west-1:111122223333:account",
                true,
                "FAIL",
                SAMPLE_EPOCH + 60,
            ),
            finding_json(
                "rds_instance_storage_encrypted",
                "rds",
                "ap-southeast-2",
                "arn:aws:rds:ap-southeast-2:111122223333:db:prod-db",
                false,
                "MANUAL",
                SAMPLE_EPOCH + 120,
            ),
        ];
        serde_json::to_vec(&rows).expect("serialize report")
    }

    fn receipt_for(report_bytes: &[u8], index: usize) -> FindingVerificationReceipt {
        let parsed = parser::parse_stream(
            Cursor::new(report_bytes),
            MAX_OBJECT_BYTES,
            Some(ACCOUNT),
            false,
        )
        .expect("parse fixture report");
        let finding = &parsed.findings[index];
        let check_id = check_identity::check_id_for_parsed(&parsed, finding).expect("check_id");
        FindingVerificationReceipt {
            format: VERIFICATION_FORMAT_V1.to_owned(),
            finding: FindingVerificationTarget {
                source_digest: parsed.source_digest(),
                finding_index: i32::try_from(finding.finding_index).expect("index fits i32"),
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
                check_id,
            },
        }
    }

    fn verify_value(value: &Value, source: &mut dyn Read) -> io::Result<Value> {
        let bytes = serde_json::to_vec(value).expect("encode receipt JSON");
        verify_slice(&bytes, source)
    }

    #[test]
    fn verifies_multi_region_pass_muted_fail_and_manual_findings_offline() {
        let report_bytes = multi_region_report();

        let expected_cases = [
            (0_usize, "us-east-1", "PASS", false, "pass"),
            (1_usize, "eu-west-1", "FAIL", true, "fail"),
            (
                2_usize,
                "ap-southeast-2",
                "MANUAL",
                false,
                "insufficient_evidence",
            ),
        ];

        for (index, region, raw_status_code, suppressed, verdict) in expected_cases {
            let receipt = receipt_for(&report_bytes, index);
            let receipt_value = serde_json::to_value(&receipt).expect("serialize receipt");
            let mut source = Cursor::new(report_bytes.as_slice());
            let verified = verify_value(&receipt_value, &mut source)
                .unwrap_or_else(|err| panic!("finding {index} should verify: {err}"));

            assert_eq!(
                verified,
                json!({
                    "sourceVerified": true,
                    "format": VERIFICATION_FORMAT_V1,
                    "checkId": receipt.finding.check_id,
                    "findingIndex": receipt.finding.finding_index,
                    "findingUid": receipt.finding.finding_uid,
                    "prowlerCheckId": receipt.finding.prowler_check_id,
                    "scannerVersion": "5.54.0",
                    "ocsfSchemaVersion": OCSF_SCHEMA_VERSION,
                    "accountId": ACCOUNT,
                    "region": region,
                    "service": receipt.finding.service,
                    "resourceId": receipt.finding.resource_id,
                    "observedAt": receipt.finding.observed_at,
                    "rawStatusCode": raw_status_code,
                    "scannerSuppressed": suppressed,
                    "reportedVerdict": verdict,
                })
            );

            // Dispatch through control_register::prowler::offline::verify_json produces identical output.
            let receipt_bytes = serde_json::to_vec(&receipt).expect("encode receipt bytes");
            let dispatched = dispatch_offline::verify_json(
                Cursor::new(receipt_bytes.as_slice()),
                Cursor::new(report_bytes.as_slice()),
            )
            .expect("verify_json should verify v1 receipt");
            assert_eq!(dispatched, verified);
        }
    }

    #[test]
    fn rejects_tampered_receipt_fields_and_tampered_or_invalid_sources() {
        let report_bytes = multi_region_report();
        let muted_receipt = receipt_for(&report_bytes, 1);
        let base_value = serde_json::to_value(&muted_receipt).expect("serialize muted receipt");

        let tampered_mutations = [
            (
                "/finding/checkId",
                json!(format!("prowler-{}", "0".repeat(64))),
            ),
            ("/finding/reportedVerdict", json!("pass")),
            ("/finding/scannerSuppressed", json!(false)),
            ("/finding/findingIndex", json!(0)),
            ("/finding/findingIndex", json!(99)),
            ("/finding/findingIndex", json!(-1)),
            (
                "/finding/sourceDigest",
                json!(format!("sha256:{}", "0".repeat(64))),
            ),
            ("/finding/sourceDigest", json!("not-a-digest")),
            ("/finding/accountId", json!("999988887777")),
            ("/finding/accountId", json!("bad-account")),
            ("/finding/scannerVersion", json!("5.50.0")),
            ("/finding/scannerVersion", json!("5.53.0")),
            ("/finding/ocsfSchemaVersion", json!("1.4.0")),
            ("/finding/region", json!("us-east-1")),
            ("/finding/service", json!("s3")),
            ("/finding/rawStatusCode", json!("PASS")),
            ("/format", json!("open-compliance.prowler-finding.v99")),
        ];

        for (pointer, value) in tampered_mutations {
            let mut mutated = base_value.clone();
            *mutated
                .pointer_mut(pointer)
                .unwrap_or_else(|| panic!("missing pointer {pointer}")) = value;
            let mut source = Cursor::new(report_bytes.as_slice());
            assert!(
                verify_value(&mutated, &mut source).is_err(),
                "tampered {pointer} must fail verification"
            );
        }

        // Extra unknown field on receipt root or target is rejected.
        let mut extra_root = base_value.clone();
        extra_root["unexpected"] = json!(true);
        assert!(verify_value(&extra_root, &mut Cursor::new(report_bytes.as_slice())).is_err());

        let mut extra_finding = base_value.clone();
        extra_finding["finding"]["unexpected"] = json!("x");
        assert!(verify_value(&extra_finding, &mut Cursor::new(report_bytes.as_slice())).is_err());

        // Unknown / non-string format rejected by verify_json dispatch.
        for bad_format in [
            json!({"format": "open-compliance.prowler-finding.v2", "finding": {}}),
            json!({"format": 42}),
            json!({"format": null}),
        ] {
            let bytes = serde_json::to_vec(&bad_format).expect("encode bad format");
            assert!(
                dispatch_offline::verify_json(
                    Cursor::new(bytes.as_slice()),
                    Cursor::new(report_bytes.as_slice()),
                )
                .is_err()
            );
        }

        // 1-byte source file tamper fails.
        let mut tampered_trailing_newline = report_bytes.clone();
        tampered_trailing_newline.push(b'\n');
        assert!(
            verify_value(
                &base_value,
                &mut Cursor::new(tampered_trailing_newline.as_slice()),
            )
            .is_err()
        );

        let mut flipped = report_bytes.clone();
        flipped[1] ^= 0x01;
        assert!(verify_value(&base_value, &mut Cursor::new(flipped.as_slice())).is_err());

        // Truncated, malformed, oversized, and unsupported-version sources fail.
        let truncated = &report_bytes[..report_bytes.len() / 2];
        assert!(verify_value(&base_value, &mut Cursor::new(truncated)).is_err());
        assert!(verify_value(&base_value, &mut Cursor::new(&b"{not-array}"[..])).is_err());

        let mut oversized = Vec::with_capacity(MAX_OBJECT_BYTES + 1);
        oversized.extend_from_slice(br#"[{"class_uid":2004,"msg":""#);
        oversized.resize(MAX_OBJECT_BYTES + 1, b'a');
        assert!(verify_value(&base_value, &mut Cursor::new(oversized.as_slice())).is_err());

        let unsupported_source = serde_json::to_vec(&[json!({
            "class_uid": 2004,
            "type_uid": 200401,
            "category_uid": 2,
            "activity_id": 1,
            "status": "New",
            "status_id": 1,
            "status_code": "PASS",
            "time": SAMPLE_EPOCH,
            "metadata": {
                "version": OCSF_SCHEMA_VERSION,
                "profiles": ["cloud", "datetime"],
                "event_code": "s3_account_level_public_access_blocks",
                "product": {"version": "4.2.4", "uid": "prowler"},
            },
            "cloud": {"provider": "aws", "region": "us-east-1", "account": {"uid": ACCOUNT}},
            "finding_info": {"uid": "prowler-aws-unsupported-1", "title": "Unsupported version check"},
            "resources": [{
                "uid": format!("arn:aws:s3:us-east-1:{ACCOUNT}:account"),
                "region": "us-east-1",
                "type": "AwsResource",
                "group": {"name": "s3"},
            }],
        })])
        .expect("encode unsupported source");
        let unsupported_digest = format!("sha256:{:x}", Sha256::digest(&unsupported_source));
        let mut unsupported_source_receipt = base_value.clone();
        unsupported_source_receipt["finding"]["sourceDigest"] = json!(&unsupported_digest);
        let source_err = verify_value(
            &unsupported_source_receipt,
            &mut Cursor::new(unsupported_source.as_slice()),
        )
        .expect_err("unsupported report scanner version must fail even with matching digest")
        .to_string();
        assert!(
            source_err.contains("4.2.4")
                && source_err.to_ascii_lowercase().contains("not supported")
                && !source_err.to_ascii_lowercase().contains("digest"),
            "expected unsupported report version error, got: {source_err}"
        );

        let mut unsupported_receipt = unsupported_source_receipt;
        unsupported_receipt["finding"]["scannerVersion"] = json!("4.2.4");
        let receipt_err = verify_value(
            &unsupported_receipt,
            &mut Cursor::new(unsupported_source.as_slice()),
        )
        .expect_err("unsupported receipt scanner version must fail even with matching digest")
        .to_string();
        assert!(
            receipt_err.contains("4.2.4")
                && receipt_err.to_ascii_lowercase().contains("unsupported")
                && !receipt_err.to_ascii_lowercase().contains("digest"),
            "expected unsupported receipt version error, got: {receipt_err}"
        );
    }

    #[test]
    fn rejects_duplicate_json_keys_in_v1_receipts() {
        let report_bytes = multi_region_report();
        let receipt = receipt_for(&report_bytes, 1);
        let valid_json = serde_json::to_string(&receipt).expect("serialize receipt");
        let finding_json = serde_json::to_string(&receipt.finding).expect("serialize finding");

        // Duplicate field inside `finding` (`reportedVerdict`).
        let dup_verdict = valid_json.replacen(
            r#""reportedVerdict":"fail""#,
            r#""reportedVerdict":"pass","reportedVerdict":"fail""#,
            1,
        );
        assert_ne!(dup_verdict, valid_json);
        assert!(
            verify_slice(
                dup_verdict.as_bytes(),
                &mut Cursor::new(report_bytes.as_slice())
            )
            .is_err(),
            "verify_slice must reject duplicate reportedVerdict key"
        );
        assert!(
            dispatch_offline::verify_json(
                Cursor::new(dup_verdict.as_bytes()),
                Cursor::new(report_bytes.as_slice()),
            )
            .is_err(),
            "verify_json must reject duplicate reportedVerdict key"
        );

        // Duplicate `finding` key at receipt root.
        let mut tampered_finding = serde_json::to_value(&receipt.finding).unwrap();
        tampered_finding["reportedVerdict"] = json!("pass");
        let dup_finding = format!(
            r#"{{"format":"{VERIFICATION_FORMAT_V1}","finding":{tampered_finding},"finding":{finding_json}}}"#
        );
        assert!(
            verify_slice(
                dup_finding.as_bytes(),
                &mut Cursor::new(report_bytes.as_slice())
            )
            .is_err(),
            "verify_slice must reject duplicate finding key"
        );
        assert!(
            dispatch_offline::verify_json(
                Cursor::new(dup_finding.as_bytes()),
                Cursor::new(report_bytes.as_slice()),
            )
            .is_err(),
            "verify_json must reject duplicate finding key"
        );

        // Duplicate `format` key at receipt root.
        let dup_format = format!(
            r#"{{"format":"open-compliance.prowler-finding.v99","format":"{VERIFICATION_FORMAT_V1}","finding":{finding_json}}}"#
        );
        assert!(
            verify_slice(
                dup_format.as_bytes(),
                &mut Cursor::new(report_bytes.as_slice())
            )
            .is_err(),
            "verify_slice must reject duplicate format key"
        );
        assert!(
            dispatch_offline::verify_json(
                Cursor::new(dup_format.as_bytes()),
                Cursor::new(report_bytes.as_slice()),
            )
            .is_err(),
            "verify_json must reject duplicate format key"
        );
    }

    #[test]
    fn verify_json_preserves_legacy_ian53_receipt_and_enforces_receipt_size_limit() {
        let resource = format!("arn:aws:s3:us-east-1:{ACCOUNT}:account");
        let check = "s3_account_level_public_access_blocks";
        let legacy_report = json!([{
            "class_uid": 2004,
            "status": "New",
            "status_id": 1,
            "status_code": "FAIL",
            "time": 0,
            "cloud": {"provider": "aws", "account": {"uid": ACCOUNT}},
            "metadata": {
                "event_code": check,
                "product": {"uid": "prowler", "version": "5.53.0"},
            },
            "resources": [{"uid": resource}],
        }])
        .to_string();
        let legacy_receipt = json!({
            "evidence": {
                "sourceDigest": format!("sha256:{:x}", Sha256::digest(legacy_report.as_bytes())),
                "scannerVersion": "5.53.0",
                "accountId": ACCOUNT,
                "checkId": check,
                "resourceId": resource,
                "observedAt": "1970-01-01T00:00:00Z",
                "reportedVerdict": "fail",
            }
        })
        .to_string();

        let verified = dispatch_offline::verify_json(
            Cursor::new(legacy_receipt.as_bytes()),
            Cursor::new(legacy_report.as_bytes()),
        )
        .expect("legacy IAN-53 receipt must verify identically");
        assert_eq!(
            verified,
            json!({"sourceVerified": true, "reportedVerdict": "fail"})
        );

        let oversized_receipt = vec![b' '; BODY_LIMIT + 1];
        assert!(
            dispatch_offline::verify_json(
                Cursor::new(oversized_receipt.as_slice()),
                Cursor::new(legacy_report.as_bytes()),
            )
            .is_err()
        );
    }

    #[test]
    fn verifies_muted_pass_and_muted_manual_findings_offline() {
        let rows = [
            finding_json(
                "ec2_ebs_default_encryption",
                "ec2",
                "us-east-1",
                "arn:aws:ec2:us-east-1:111122223333:account",
                true,
                "PASS",
                SAMPLE_EPOCH,
            ),
            finding_json(
                "rds_instance_storage_encrypted",
                "rds",
                "eu-west-1",
                "arn:aws:rds:eu-west-1:111122223333:db:prod-db",
                true,
                "MANUAL",
                SAMPLE_EPOCH + 60,
            ),
        ];
        let report_bytes = serde_json::to_vec(&rows).expect("serialize muted report");

        for (index, raw_code, expected_verdict) in [
            (0_usize, "PASS", "pass"),
            (1_usize, "MANUAL", "insufficient_evidence"),
        ] {
            let receipt = receipt_for(&report_bytes, index);
            let receipt_value = serde_json::to_value(&receipt).expect("serialize receipt");
            let mut source = Cursor::new(report_bytes.as_slice());
            let verified = verify_value(&receipt_value, &mut source)
                .unwrap_or_else(|err| panic!("muted {raw_code} should verify: {err}"));
            assert_eq!(verified["sourceVerified"], true);
            assert_eq!(verified["rawStatusCode"], raw_code);
            assert_eq!(verified["scannerSuppressed"], true);
            assert_eq!(verified["reportedVerdict"], expected_verdict);
        }
    }
}
