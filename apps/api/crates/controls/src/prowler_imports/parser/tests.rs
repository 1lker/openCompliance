use std::{
    collections::HashSet,
    io::{self, Cursor, Read},
};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use super::*;
use crate::{
    connector_contract::{Outcome, Provider},
    control_register::TEXT_MAX,
    evidence_store::{self, MAX_OBJECT_BYTES},
    prowler_imports::{
        catalog::{
            self, FrameworkTagKind, PROWLER_AWS_CATALOG, ProwlerCheckScope,
            checks_for_catalog_rule, checks_for_version, scope_kind_for, services_for_version,
        },
        check_identity::{
            self, FindingIdentityInput, MAX_TARGET_ID_CHARS, MAX_TARGET_NAME_CHARS,
            MAX_UNMAPPED_RULE_ID_CHARS, build_check_result, build_check_result_for_parsed,
            check_id_for_finding, check_id_for_parsed,
        },
        store::compute_scope_assessments,
        types::{AssessmentState, ScopeItemKind, ScopeVerdict},
        versions::{
            AWS_REGIONS_DOCS_URL, DOCUMENTED_AWS_REGIONS, OCSF_SCHEMA_VERSION,
            PY_OCSF_MODELS_RELEASE_URL, SUPPORTED_RELEASES, SUPPORTED_VERSION_RANGE, find_release,
            is_documented_aws_region, supported_versions, version_gte,
        },
    },
    test_catalog,
};

const ACCOUNT: &str = "111122223333";
const OTHER_ACCOUNT: &str = "999988887777";
const SAMPLE_EPOCH: i64 = 1_767_225_600;

struct ChunkedReader<'a> {
    data: &'a [u8],
    chunk_size: usize,
}

impl Read for ChunkedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.data.is_empty() {
            return Ok(0);
        }
        let count = self.data.len().min(buf.len()).min(self.chunk_size);
        buf[..count].copy_from_slice(&self.data[..count]);
        self.data = &self.data[count..];
        Ok(count)
    }
}

fn sample_finding(
    version: &str,
    check_id: &str,
    service: &str,
    region: &str,
    resource_uid: &str,
    status_code: &str,
    time: i64,
) -> Value {
    json!({
        "class_uid": 2004,
        "type_uid": 200401,
        "category_uid": 2,
        "activity_id": 1,
        "status": "New",
        "status_id": 1,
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
                "version": version,
            },
        },
        "finding_info": {
            "uid": format!("prowler-aws-{check_id}-{ACCOUNT}-{region}-{time}"),
            "title": format!("Check {check_id} title"),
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
        "unmapped": {
            "compliance": {
                "SOC2": ["cc_6_1"],
            },
        },
    })
}

fn default_finding(version: &str) -> Value {
    sample_finding(
        version,
        "s3_account_level_public_access_blocks",
        "s3",
        "us-east-1",
        "arn:aws:s3:us-east-1:111122223333:account",
        "PASS",
        SAMPLE_EPOCH,
    )
}

fn encode_report(rows: &[Value]) -> Vec<u8> {
    serde_json::to_vec(rows).expect("serialize test report")
}

#[test]
fn validates_fixture_and_schema_for_every_supported_release() {
    assert_eq!(SUPPORTED_VERSION_RANGE, "5.51.0..=5.54.0");
    assert!(PY_OCSF_MODELS_RELEASE_URL.starts_with("https://"));
    assert_eq!(
        supported_versions(),
        vec!["5.51.0", "5.52.0", "5.53.0", "5.54.0"]
    );
    assert!(version_gte("5.54.0", "5.51.0"));
    assert!(version_gte("5.52.0", "5.52.0"));
    assert!(version_gte("5.100.0", "5.54.0"));
    assert!(!version_gte("5.51.0", "5.52.0"));
    assert!(!version_gte("5.54", "5.51.0"));

    for release in SUPPORTED_RELEASES {
        assert!(find_release(release.version).is_some());
        assert_eq!(release.ocsf_version, OCSF_SCHEMA_VERSION);
        assert!(release.release_notes_url.starts_with("https://"));
        assert!(release.release_notes_url.contains(release.version));
        assert!(release.reporting_docs_url.starts_with("https://"));
        assert!(release.reporting_docs_url.contains(release.version));
        assert!(release.mutelist_docs_url.starts_with("https://"));
        assert!(release.mutelist_docs_url.contains(release.version));
        assert!(release.ocsf_schema_url.starts_with("https://"));
        assert!(release.ocsf_schema_url.contains(release.ocsf_version));

        let mut rows = vec![default_finding(release.version)];
        if release.version == "5.52.0" {
            rows.push(sample_finding(
                release.version,
                "backup_vaults_lock_enabled",
                "backup",
                "eu-west-1",
                "arn:aws:backup:eu-west-1:111122223333:backup-vault:prod-vault",
                "FAIL",
                SAMPLE_EPOCH + 60,
            ));
        }
        if release.version == "5.54.0" {
            let mut muted = sample_finding(
                release.version,
                "ec2_ebs_default_encryption",
                "ec2",
                "us-west-2",
                "arn:aws:ec2:us-west-2:111122223333:account",
                "MUTED",
                SAMPLE_EPOCH + 120,
            );
            muted["status"] = json!("Suppressed");
            muted["status_id"] = json!(3);
            rows.push(muted);
        }

        let bytes = encode_report(&rows);
        let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), true)
            .unwrap_or_else(|err| panic!("release {} fixture rejected: {err}", release.version));
        assert_eq!(parsed.scanner_version, release.version);
        assert_eq!(parsed.ocsf_schema_version, OCSF_SCHEMA_VERSION);
        assert_eq!(parsed.account_id, ACCOUNT);
        assert_eq!(parsed.source_size_bytes, bytes.len());
        assert_eq!(parsed.source_sha256, evidence_store::sha256(&bytes));
        assert_eq!(parsed.raw_bytes.as_deref(), Some(bytes.as_slice()));
        assert_eq!(parsed.finding_count(), rows.len());
    }

    // Per-release schema violations must produce SchemaMismatch (not Malformed or UnsupportedVersion).
    let base = default_finding("5.53.0");
    let invalid_mutations = [
        ("/class_uid", json!(2003)),
        ("/type_uid", json!(200402)),
        ("/category_uid", json!(3)),
        ("/activity_id", json!(2)),
        ("/metadata/version", json!("1.4.0")),
        ("/metadata/product/uid", json!("other-scanner")),
        ("/metadata/profiles", json!(["cloud"])),
        ("/metadata/event_code", json!("Bad-Check-ID!")),
        ("/status", json!("Suppressed")),
        ("/status_id", json!(3)),
        ("/status_code", json!("MUTED")),
        ("/time", json!(1_767_225_600_000_i64)),
        ("/time", json!(-1_i64)),
        ("/cloud/account/uid", json!("12345")),
        ("/finding_info/uid", json!("   ")),
        ("/finding_info/title", json!("x".repeat(TEXT_MAX + 1))),
        ("/resources", json!([])),
        ("/resources/0/uid", json!("bad\0uid")),
        ("/resources/0/group/name", json!("BAD_SERVICE!")),
        ("/resources/0/region", json!("eu-west-1")),
    ];
    for (pointer, value) in invalid_mutations {
        let mut row = base.clone();
        *row.pointer_mut(pointer)
            .unwrap_or_else(|| panic!("missing pointer {pointer}")) = value;
        let bytes = encode_report(&[row]);
        let Err(err) = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        else {
            panic!("expected schema mismatch for {pointer}");
        };
        assert!(
            matches!(err, ParseError::SchemaMismatch { .. }),
            "pointer {pointer} returned {err:?}"
        );
    }

    // Invalid region string rejected.
    let mut bad_region = base.clone();
    bad_region["cloud"]["region"] = json!("not-a-region");
    bad_region["resources"][0]["region"] = json!("not-a-region");
    let bytes = encode_report(&[bad_region]);
    assert!(matches!(
        parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false),
        Err(ParseError::SchemaMismatch { .. })
    ));

    // Mixed supported scanner versions in one report rejected with SchemaMismatch.
    let mixed_versions = encode_report(&[default_finding("5.53.0"), default_finding("5.54.0")]);
    assert!(matches!(
        parse_stream(
            Cursor::new(&mixed_versions),
            MAX_OBJECT_BYTES,
            Some(ACCOUNT),
            false
        ),
        Err(ParseError::SchemaMismatch { .. })
    ));
}

#[test]
fn catalog_entries_match_shipped_aws_rules_with_no_duplicates() {
    assert_eq!(PROWLER_AWS_CATALOG.len(), 51);

    let mut seen_checks = HashSet::new();
    let mut unmapped_checks = Vec::new();
    for entry in PROWLER_AWS_CATALOG {
        assert!(
            seen_checks.insert(entry.prowler_check_id),
            "duplicate prowler check id: {}",
            entry.prowler_check_id
        );
        assert!(
            valid_check_id(entry.prowler_check_id),
            "invalid prowler check id: {}",
            entry.prowler_check_id
        );
        assert!(
            valid_service_name(entry.service),
            "invalid service name: {}",
            entry.service
        );
        assert!(
            find_release(entry.min_prowler_version).is_some(),
            "unknown min_prowler_version {} on {}",
            entry.min_prowler_version,
            entry.prowler_check_id
        );
        assert_eq!(
            entry.catalog_rule_id.is_some(),
            entry.catalog_rule_version.is_some(),
            "catalog_rule_id and catalog_rule_version must both be Some or None on {}",
            entry.prowler_check_id
        );

        if let (Some(rule_id), Some(rule_version)) =
            (entry.catalog_rule_id, entry.catalog_rule_version)
        {
            let shipped = test_catalog::find(test_catalog::SHIPPED, rule_id).unwrap_or_else(|| {
                panic!(
                    "catalog_rule_id {rule_id} (from {}) missing from test_catalog::SHIPPED",
                    entry.prowler_check_id
                )
            });
            assert_eq!(shipped.provider(), Provider::Aws);
            assert!(
                shipped.knows_version(rule_version),
                "catalog_rule_version {rule_version} missing on rule {rule_id}"
            );
        } else {
            unmapped_checks.push(entry.prowler_check_id);
        }
        assert_eq!(catalog::find_check(entry.prowler_check_id), Some(entry));
    }

    unmapped_checks.sort_unstable();
    assert_eq!(
        unmapped_checks,
        vec![
            "backup_vaults_lock_enabled",
            "cloudtrail_multi_region_enabled",
            "s3_account_level_public_access_blocks",
            "s3_bucket_object_lock",
        ]
    );
    for stricter_rule in [
        "aws-s3-account-public-access-block",
        "aws-s3-object-lock-compliance",
        "aws-backup-vault-lock-immutability",
        "aws-cloudtrail-all-regions",
    ] {
        assert!(
            checks_for_catalog_rule(stricter_rule).is_empty(),
            "stricter AWS rule {stricter_rule} must not map to weaker Prowler checks"
        );
    }

    let checks_551 = checks_for_version("5.51.0");
    assert_eq!(checks_551.len(), 50);
    assert!(
        !checks_551
            .iter()
            .any(|item| item.prowler_check_id == "backup_vaults_lock_enabled")
    );

    for version in ["5.52.0", "5.53.0", "5.54.0"] {
        let checks = checks_for_version(version);
        assert_eq!(checks.len(), 51, "version {version}");
        assert!(
            checks
                .iter()
                .any(|item| item.prowler_check_id == "backup_vaults_lock_enabled")
        );
    }

    let services = services_for_version("5.54.0");
    assert!(!services.is_empty());
    let mut sorted_unique = services.clone();
    sorted_unique.sort_unstable();
    sorted_unique.dedup();
    assert_eq!(services, sorted_unique);

    let root_mfa_checks = checks_for_catalog_rule("aws-root-mfa");
    assert_eq!(root_mfa_checks.len(), 2);

    assert_eq!(
        scope_kind_for("iam_root_mfa_enabled"),
        ProwlerCheckScope::Global
    );
    assert_eq!(
        scope_kind_for("s3_account_level_public_access_blocks"),
        ProwlerCheckScope::Global
    );
    assert_eq!(
        scope_kind_for("cloudtrail_multi_region_enabled"),
        ProwlerCheckScope::Regional
    );
    assert_eq!(
        scope_kind_for("ec2_ebs_default_encryption"),
        ProwlerCheckScope::Regional
    );
    assert_eq!(
        scope_kind_for("s3_bucket_object_lock"),
        ProwlerCheckScope::Regional
    );
    assert_eq!(
        scope_kind_for("custom_unknown_check_not_in_catalog"),
        ProwlerCheckScope::Regional
    );
}

#[test]
fn rejects_unsupported_scanner_version_naming_version_and_range() {
    // Legacy Prowler 4.2.4 payload with OCSF 1.1.0 differences (string time, missing type_uid,
    // non-object resources[0].group, secret data) MUST still fail with UnsupportedVersion.
    let legacy_424 = encode_report(&[json!({
        "class_uid": 2004,
        "status": "New",
        "status_id": 1,
        "status_code": "PASS",
        "time": "2024-06-01T00:00:00Z",
        "cloud": {
            "provider": "aws",
            "account": {"uid": ACCOUNT},
        },
        "metadata": {
            "version": "1.1.0",
            "event_code": "s3_account_level_public_access_blocks",
            "product": {
                "uid": "prowler",
                "version": "4.2.4",
            },
        },
        "resources": [
            {
                "uid": "arn:aws:s3:us-east-1:111122223333:account",
                "group": "legacy-string-shape",
                "data": {"secret": "SYNTHETIC_LEGACY_SECRET"},
            }
        ],
    })]);
    let err = parse_stream(
        Cursor::new(&legacy_424),
        MAX_OBJECT_BYTES,
        Some(ACCOUNT),
        false,
    )
    .expect_err("legacy 4.2.4 must be refused");
    assert_eq!(
        err,
        ParseError::UnsupportedVersion {
            report_version: "4.2.4".to_owned(),
            supported_range: SUPPORTED_VERSION_RANGE,
            supported_versions: supported_versions(),
        }
    );
    let rendered = err.to_string();
    assert!(rendered.contains("4.2.4"));
    assert!(rendered.contains(SUPPORTED_VERSION_RANGE));

    for unsupported in ["5.0.0", "5.50.0", "5.55.0"] {
        let bytes = encode_report(&[default_finding(unsupported)]);
        let Err(err) = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        else {
            panic!("version {unsupported} must be refused");
        };
        assert_eq!(
            err,
            ParseError::UnsupportedVersion {
                report_version: unsupported.to_owned(),
                supported_range: SUPPORTED_VERSION_RANGE,
                supported_versions: supported_versions(),
            }
        );
        let rendered = err.to_string();
        assert!(rendered.contains(unsupported));
        assert!(rendered.contains(SUPPORTED_VERSION_RANGE));
    }
}

#[test]
fn classifies_oversized_truncated_malformed_empty_and_non_aws_distinctly() {
    let valid = encode_report(&[default_finding("5.54.0")]);

    // Exact byte limit is accepted; 1 trailing space past limit is Oversized.
    let exact = parse_stream(Cursor::new(&valid), valid.len(), Some(ACCOUNT), false)
        .expect("exact max_bytes must succeed");
    assert_eq!(exact.source_size_bytes, valid.len());

    let mut one_byte_over_whitespace = valid.clone();
    one_byte_over_whitespace.push(b' ');
    assert_eq!(
        parse_stream(
            Cursor::new(&one_byte_over_whitespace),
            valid.len(),
            Some(ACCOUNT),
            false,
        ),
        Err(ParseError::Oversized {
            max_bytes: valid.len(),
        })
    );

    // MAX_OBJECT_BYTES + 1 cut off mid-JSON-object MUST return Oversized, never Truncated/Malformed.
    let prefix = br#"[{"class_uid":2004,"message":""#;
    let mut oversized_mid_object = Vec::with_capacity(MAX_OBJECT_BYTES + 1);
    oversized_mid_object.extend_from_slice(prefix);
    oversized_mid_object.resize(MAX_OBJECT_BYTES + 1, b'a');
    assert_eq!(
        parse_stream(
            Cursor::new(&oversized_mid_object),
            MAX_OBJECT_BYTES,
            Some(ACCOUNT),
            false,
        ),
        Err(ParseError::Oversized {
            max_bytes: MAX_OBJECT_BYTES,
        })
    );

    // Truncated cases (0 bytes, whitespace only, mid-array, mid-object, trailing comma EOF,
    // truncated multi-byte UTF-8 at EOF).
    let truncated_mid_object = &valid[..valid.len() / 2];
    let missing_close_bracket = &valid[..valid.len() - 1];
    let mut trailing_comma_eof = missing_close_bracket.to_vec();
    trailing_comma_eof.push(b',');
    let truncated_utf8_in_string = b"[{\"title\":\"caf\xC3";
    let truncated_utf8_after_array = b"[]\xE2\x80";

    for (label, payload) in [
        ("empty bytes", &b""[..]),
        ("whitespace only", &b"  \n\t\r "[..]),
        ("open bracket only", &b"["[..]),
        ("mid-object", truncated_mid_object),
        ("missing close bracket", missing_close_bracket),
        ("trailing comma EOF", trailing_comma_eof.as_slice()),
        ("truncated utf8 at byte 0", &b"\xC3"[..]),
        ("truncated utf8 after bracket", &b"[\xC3"[..]),
        (
            "truncated utf8 inside string",
            truncated_utf8_in_string.as_slice(),
        ),
        (
            "truncated utf8 after array",
            truncated_utf8_after_array.as_slice(),
        ),
    ] {
        assert_eq!(
            parse_stream(
                ChunkedReader {
                    data: payload,
                    chunk_size: 3,
                },
                MAX_OBJECT_BYTES,
                Some(ACCOUNT),
                false,
            ),
            Err(ParseError::Truncated),
            "case: {label}"
        );
    }

    // Malformed cases (invalid UTF-8 mid-stream including inside ignored field, non-array root,
    // non-object element, syntax error, trailing comma, trailing bytes).
    let mut trailing_comma_closed = missing_close_bracket.to_vec();
    trailing_comma_closed.extend_from_slice(b",]");
    let mut trailing_garbage = valid.clone();
    trailing_garbage.extend_from_slice(b" trailing");
    let invalid_utf8_in_ignored_message = b"[{\"class_uid\":2004,\"message\":\"bad\xFFbyte\"}]";

    for (label, payload) in [
        ("invalid utf8 mid-stream", &b"[\xFF]"[..]),
        (
            "invalid utf8 in ignored message",
            invalid_utf8_in_ignored_message.as_slice(),
        ),
        ("object root", &b"{}"[..]),
        ("string root", &b"\"hello\""[..]),
        ("number root", &b"123"[..]),
        ("null root", &b"null"[..]),
        ("bool root", &b"true"[..]),
        ("number element", &b"[123]"[..]),
        ("null element", &b"[null]"[..]),
        ("string element", &b"[\"x\"]"[..]),
        ("nested array element", &b"[[]]"[..]),
        ("syntax error", &b"{bad}"[..]),
        ("syntax error in array", &b"[{bad}]"[..]),
        ("trailing comma closed", trailing_comma_closed.as_slice()),
        ("trailing garbage", trailing_garbage.as_slice()),
    ] {
        assert_eq!(
            parse_stream(Cursor::new(payload), MAX_OBJECT_BYTES, Some(ACCOUNT), false),
            Err(ParseError::Malformed),
            "case: {label}"
        );
    }

    // Empty JSON array `[]` returns Empty.
    for empty_payload in [&b"[]"[..], &b"  [ \n\t ]  "[..]] {
        assert_eq!(
            parse_stream(
                Cursor::new(empty_payload),
                MAX_OBJECT_BYTES,
                Some(ACCOUNT),
                false,
            ),
            Err(ParseError::Empty)
        );
    }

    // Non-AWS providers return UnsupportedProvider.
    for provider in ["gcp", "azure", "kubernetes", "m365"] {
        let mut row = default_finding("5.54.0");
        row["cloud"]["provider"] = json!(provider);
        let bytes = encode_report(&[row]);
        assert_eq!(
            parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false),
            Err(ParseError::UnsupportedProvider {
                report_provider: provider.to_owned(),
            })
        );
    }
}

#[test]
fn rejects_wrong_and_mixed_cloud_account_uids() {
    // Mismatched cloud.account.uid against expected account.
    let mut wrong_account = default_finding("5.54.0");
    wrong_account["cloud"]["account"]["uid"] = json!(OTHER_ACCOUNT);
    wrong_account["resources"][0]["uid"] =
        json!(format!("arn:aws:s3:us-east-1:{OTHER_ACCOUNT}:account"));
    let bytes = encode_report(&[wrong_account]);
    let err = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect_err("wrong account must be refused");
    assert_eq!(
        err,
        ParseError::AccountMismatch {
            report_account: OTHER_ACCOUNT.to_owned(),
            expected_account: ACCOUNT.to_owned(),
        }
    );
    let rendered = err.to_string();
    assert!(rendered.contains(OTHER_ACCOUNT));
    assert!(rendered.contains(ACCOUNT));

    // S3 bucket ARN with empty 5th segment and AWS-managed IAM policy ARN are valid.
    let s3_bucket = sample_finding(
        "5.54.0",
        "s3_bucket_object_lock",
        "s3",
        "eu-west-1",
        "arn:aws:s3:::example-compliance-bucket",
        "PASS",
        SAMPLE_EPOCH,
    );
    let managed_policy = sample_finding(
        "5.54.0",
        "iam_customer_attached_policy_no_administrative_privileges",
        "iam",
        "global",
        "arn:aws:iam::aws:policy/ReadOnlyAccess",
        "PASS",
        SAMPLE_EPOCH + 1,
    );
    let valid_arns = encode_report(&[s3_bucket, managed_policy]);
    let parsed = parse_stream(
        Cursor::new(&valid_arns),
        MAX_OBJECT_BYTES,
        Some(ACCOUNT),
        false,
    )
    .expect("empty S3 ARN segment and aws-managed IAM ARN must succeed");
    assert_eq!(parsed.finding_count(), 2);

    // Mixed cloud.account.uid in one file must fail AccountMismatch with or without expected_account.
    let first = default_finding("5.54.0");
    let mut second = default_finding("5.54.0");
    second["cloud"]["account"]["uid"] = json!(OTHER_ACCOUNT);
    second["resources"][0]["uid"] = json!(format!("arn:aws:s3:us-east-1:{OTHER_ACCOUNT}:account"));
    let mixed = encode_report(&[first, second]);
    for expected in [Some(ACCOUNT), None] {
        assert_eq!(
            parse_stream(Cursor::new(&mixed), MAX_OBJECT_BYTES, expected, false),
            Err(ParseError::AccountMismatch {
                report_account: OTHER_ACCOUNT.to_owned(),
                expected_account: ACCOUNT.to_owned(),
            })
        );
    }
}

#[test]
fn accepts_member_account_scan_with_management_account_org_and_trail_arns() {
    let org_arn = format!("arn:aws:organizations::{OTHER_ACCOUNT}:organization/o-abc123def4");
    let org_trail_arn = format!("arn:aws:cloudtrail:us-east-1:{OTHER_ACCOUNT}:trail/org-trail");

    let org_finding = sample_finding(
        "5.54.0",
        "organizations_account_part_of_organizations",
        "organizations",
        "us-east-1",
        &org_arn,
        "PASS",
        SAMPLE_EPOCH,
    );
    let trail_finding = sample_finding(
        "5.54.0",
        "cloudtrail_multi_region_enabled",
        "cloudtrail",
        "us-east-1",
        &org_trail_arn,
        "PASS",
        SAMPLE_EPOCH + 1,
    );

    let bytes = encode_report(&[org_finding.clone(), trail_finding.clone()]);
    let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect("member-account scan with management-account org and trail ARNs must succeed");
    assert_eq!(parsed.account_id, ACCOUNT);
    assert_eq!(parsed.finding_count(), 2);
    assert_eq!(parsed.findings[0].resource_id, org_arn);
    assert_eq!(parsed.findings[1].resource_id, org_trail_arn);

    // Changing cloud.account.uid on a finding still fails with AccountMismatch.
    let mut mismatched_trail = trail_finding;
    mismatched_trail["cloud"]["account"]["uid"] = json!(OTHER_ACCOUNT);
    let mixed_bytes = encode_report(&[org_finding, mismatched_trail]);
    for expected in [Some(ACCOUNT), None] {
        assert_eq!(
            parse_stream(Cursor::new(&mixed_bytes), MAX_OBJECT_BYTES, expected, false),
            Err(ParseError::AccountMismatch {
                report_account: OTHER_ACCOUNT.to_owned(),
                expected_account: ACCOUNT.to_owned(),
            })
        );
    }
}

#[test]
fn maps_muted_findings_by_raw_status_code_with_suppression_notes() {
    let cases = [
        ("FAIL", ReportedVerdict::Fail, Outcome::Failed),
        ("PASS", ReportedVerdict::Pass, Outcome::Passed),
        (
            "MANUAL",
            ReportedVerdict::InsufficientEvidence,
            Outcome::InsufficientEvidence,
        ),
        ("MUTED", ReportedVerdict::Fail, Outcome::Failed),
    ];
    let rows: Vec<Value> = cases
        .iter()
        .enumerate()
        .map(|(index, (raw_code, _, _))| {
            let mut row = sample_finding(
                "5.54.0",
                "guardduty_is_enabled",
                "guardduty",
                "us-east-1",
                &format!("arn:aws:guardduty:us-east-1:{ACCOUNT}:detector/det-{index}"),
                raw_code,
                SAMPLE_EPOCH + index as i64,
            );
            row["status"] = json!("Suppressed");
            row["status_id"] = json!(3);
            row
        })
        .collect();

    let bytes = encode_report(&rows);
    let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect("muted findings must parse");

    assert_eq!(parsed.finding_count(), 4);
    assert_eq!(parsed.passed_count, 1);
    assert_eq!(parsed.failed_count, 2);
    assert_eq!(parsed.muted_count, 4);
    assert_eq!(parsed.insufficient_evidence_count, 1);

    for (finding, (raw_code, expected_verdict, expected_outcome)) in
        parsed.findings.iter().zip(cases)
    {
        assert_eq!(finding.raw_status_code, raw_code);
        assert_eq!(finding.reported_verdict, expected_verdict);
        assert!(finding.scanner_suppressed);
        let note = finding
            .suppression_note
            .as_deref()
            .expect("muted finding must carry suppression_note");
        assert!(note.contains(raw_code), "note missing {raw_code}: {note}");

        let check_result = build_check_result_for_parsed(&parsed, finding);
        assert_eq!(check_result.outcome(), expected_outcome);
        let suppression_obs = check_result
            .observations()
            .iter()
            .find(|obs| obs.key == "scanner-suppression")
            .expect("muted finding must include scanner-suppression observation");
        assert_eq!(suppression_obs.detail, note);
    }
}

#[test]
fn rejects_suppressed_findings_with_invalid_status_code() {
    for bad_code in [json!(""), json!(null), json!("OTHER"), json!("pass")] {
        let mut row = sample_finding(
            "5.54.0",
            "guardduty_is_enabled",
            "guardduty",
            "us-east-1",
            &format!("arn:aws:guardduty:us-east-1:{ACCOUNT}:detector/det-0"),
            "FAIL",
            SAMPLE_EPOCH,
        );
        row["status"] = json!("Suppressed");
        row["status_id"] = json!(3);
        row["status_code"] = bad_code.clone();

        let bytes = encode_report(&[row]);
        let result = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false);
        let Err(ParseError::SchemaMismatch { detail }) = result else {
            panic!("expected prowler_schema_mismatch for {bad_code}, got {result:?}");
        };
        assert!(
            detail.contains("status_code"),
            "expected status_code detail for {bad_code}, got {detail}"
        );
    }
}

#[test]
fn drops_untrusted_secret_fields_from_parsed_report_and_check_result() {
    let canaries = [
        "SYNTHETIC_SECRET_CANARY_RESOURCE_DATA",
        "SYNTHETIC_SECRET_CANARY_MESSAGE",
        "SYNTHETIC_SECRET_CANARY_STATUS_DETAIL",
        "SYNTHETIC_SECRET_CANARY_UNMAPPED",
        "SYNTHETIC_SECRET_CANARY_NON_TARGET_COMPLIANCE",
        "SYNTHETIC_SECRET_CANARY_SECOND_RESOURCE",
    ];

    let mut row = default_finding("5.54.0");
    row["resources"][0]["data"] = json!({
        "credential": canaries[0],
        "nested": {"token": canaries[0]},
    });
    row["resources"]
        .as_array_mut()
        .expect("resources array")
        .push(json!({
            "uid": "arn:aws:s3:::secondary",
            "data": {"secret": canaries[5]},
        }));
    row["message"] = json!(format!("Untrusted scanner message {}", canaries[1]));
    row["status_detail"] = json!(format!("Untrusted status detail {}", canaries[2]));
    row["unmapped"]["secret_blob"] = json!(canaries[3]);
    row["unmapped"]["compliance"]["CIS-3.0"] = json!([canaries[4]]);

    let bytes = encode_report(&[row]);
    let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect("report with untrusted fields must parse cleanly");

    let debug_dump = format!("{parsed:?}");
    let check_result = build_check_result_for_parsed(&parsed, &parsed.findings[0]);
    let document_json = serde_json::to_string(&check_result.document().expect("document"))
        .expect("serialize check document");

    for canary in canaries {
        assert!(
            !debug_dump.contains(canary),
            "canary {canary} leaked into ParsedReport"
        );
        assert!(
            !document_json.contains(canary),
            "canary {canary} leaked into ImportedCheckResult document"
        );
    }
}

#[test]
fn extracts_only_soc2_iso27001_and_gdpr_tags_validating_against_shipped_packs() {
    let mut first = sample_finding(
        "5.54.0",
        "rds_instance_storage_encrypted",
        "rds",
        "us-east-1",
        "arn:aws:rds:us-east-1:111122223333:db:prod-1",
        "FAIL",
        SAMPLE_EPOCH,
    );
    first["unmapped"]["compliance"] = json!({
        "SOC2": ["cc_6_1", "CC7.2", "cc_6", "a_1_2"],
        "ISO27001-2022": ["A.8.24", "A.5.1", "A.5"],
        "ISO27001-2013": ["A.10.1.A", "A.8.2"],
        "GDPR": ["article_25", "Article 32", "article_32_1", "article_999"],
        "CIS-3.0": ["2.3.1"],
        "HIPAA": ["164_312_a_2_iv"],
        "MITRE-ATTACK": ["T1078"],
    });

    // Second finding for the same check with duplicate SOC2 tag must deduplicate.
    let mut second = sample_finding(
        "5.54.0",
        "rds_instance_storage_encrypted",
        "rds",
        "eu-west-1",
        "arn:aws:rds:eu-west-1:111122223333:db:prod-2",
        "PASS",
        SAMPLE_EPOCH + 10,
    );
    second["unmapped"]["compliance"] = json!({
        "SOC2": ["cc_6_1"],
    });

    let bytes = encode_report(&[first, second]);
    let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect("report with compliance tags must parse");

    let lookup = |framework: FrameworkTagKind, key: &str, code: &str| {
        parsed
            .framework_suggestions
            .iter()
            .find(|item| {
                item.framework == framework
                    && item.source_framework_key == key
                    && item.source_requirement_code == code
            })
            .cloned()
    };

    // Only shipped-pack-matched pairs are kept (and deduplicated per shipped requirement):
    // SOC2 (cc_6_1 -> CC6.1, CC7.2 -> CC7.2), ISO27001-2022 (A.8.24, A.5.1),
    // GDPR (article_25 -> ART-25, Article 32 -> ART-32; article_32_1 deduplicates into ART-32).
    // Unmatched tags (cc_6, a_1_2, A.5, ISO27001-2013, article_999) and non-target frameworks
    // (CIS, HIPAA, MITRE) are dropped at parse time.
    assert_eq!(parsed.framework_suggestions.len(), 6);

    // SOC 2
    let soc2_cc61 = lookup(FrameworkTagKind::Soc2, "SOC2", "cc_6_1").expect("cc_6_1");
    assert_eq!(soc2_cc61.suggested_pack_framework, "aicpa-soc2-security");
    assert_eq!(soc2_cc61.suggested_pack_edition, "2017");
    assert_eq!(soc2_cc61.suggested_requirement_identifier, "CC6.1");
    assert_eq!(
        soc2_cc61.prowler_check_ids,
        vec!["rds_instance_storage_encrypted"]
    );
    assert_eq!(
        lookup(FrameworkTagKind::Soc2, "SOC2", "CC7.2")
            .expect("CC7.2")
            .suggested_requirement_identifier,
        "CC7.2"
    );
    assert!(lookup(FrameworkTagKind::Soc2, "SOC2", "cc_6").is_none());
    assert!(lookup(FrameworkTagKind::Soc2, "SOC2", "a_1_2").is_none());

    // ISO 27001:2022 kept; section header and ISO 27001:2013 dropped.
    let iso_a824 = lookup(FrameworkTagKind::Iso27001, "ISO27001-2022", "A.8.24").expect("A.8.24");
    assert_eq!(iso_a824.suggested_pack_framework, "iso-iec-27001");
    assert_eq!(iso_a824.suggested_pack_edition, "2022");
    assert_eq!(iso_a824.suggested_requirement_identifier, "A.8.24");
    assert_eq!(
        lookup(FrameworkTagKind::Iso27001, "ISO27001-2022", "A.5.1")
            .expect("A.5.1")
            .suggested_requirement_identifier,
        "A.5.1"
    );
    assert!(lookup(FrameworkTagKind::Iso27001, "ISO27001-2022", "A.5").is_none());
    assert!(lookup(FrameworkTagKind::Iso27001, "ISO27001-2013", "A.10.1.A").is_none());
    assert!(lookup(FrameworkTagKind::Iso27001, "ISO27001-2013", "A.8.2").is_none());

    // GDPR
    let gdpr_25 = lookup(FrameworkTagKind::Gdpr, "GDPR", "article_25").expect("article_25");
    assert_eq!(gdpr_25.suggested_pack_framework, "eu-gdpr");
    assert_eq!(gdpr_25.suggested_pack_edition, "2016-679");
    assert_eq!(gdpr_25.suggested_requirement_identifier, "ART-25");
    assert_eq!(
        lookup(FrameworkTagKind::Gdpr, "GDPR", "Article 32")
            .expect("Article 32")
            .suggested_requirement_identifier,
        "ART-32"
    );
    assert!(lookup(FrameworkTagKind::Gdpr, "GDPR", "article_32_1").is_none());
    assert_eq!(
        catalog::normalize_framework_tag("GDPR", "article_32_1")
            .expect("article_32_1 normalizes to ART-32")
            .suggested_requirement_identifier,
        "ART-32"
    );
    assert!(lookup(FrameworkTagKind::Gdpr, "GDPR", "article_999").is_none());

    // CIS, HIPAA, MITRE ignored.
    assert!(!parsed.framework_suggestions.iter().any(|item| matches!(
        item.source_framework_key.as_str(),
        "CIS-3.0" | "HIPAA" | "MITRE-ATTACK" | "ISO27001-2013"
    )));
}

#[test]
fn streams_300_finding_multi_region_report() {
    let regions = ["us-east-1", "eu-west-1", "ap-southeast-2"];
    let mut rows = Vec::with_capacity(300);
    let mut expected_passed = 0_usize;
    let mut expected_failed = 0_usize;
    let mut expected_muted = 0_usize;
    let mut expected_insufficient = 0_usize;

    for index in 0..300_usize {
        let time = SAMPLE_EPOCH + (index as i64) * 5;
        let (check_id, service, region, resource_uid) = match index % 5 {
            0 => (
                "s3_account_level_public_access_blocks",
                "s3",
                "us-east-1",
                format!("arn:aws:s3:us-east-1:{ACCOUNT}:account-{index}"),
            ),
            1 => (
                "iam_root_mfa_enabled",
                "iam",
                "global",
                format!("arn:aws:iam::{ACCOUNT}:root-{index}"),
            ),
            2 => {
                let region = regions[index % regions.len()];
                (
                    "ec2_ebs_volume_encryption",
                    "ec2",
                    region,
                    format!("arn:aws:ec2:{region}:{ACCOUNT}:volume/vol-{index:06}"),
                )
            }
            3 => {
                let region = regions[index % regions.len()];
                (
                    "rds_instance_storage_encrypted",
                    "rds",
                    region,
                    format!("arn:aws:rds:{region}:{ACCOUNT}:db:db-{index:04}"),
                )
            }
            _ => {
                let region = regions[index % regions.len()];
                (
                    "backup_vaults_lock_enabled",
                    "backup",
                    region,
                    format!("arn:aws:backup:{region}:{ACCOUNT}:backup-vault:vault-{index:04}"),
                )
            }
        };

        let mut row = match index % 10 {
            0 => {
                expected_failed += 1;
                expected_muted += 1;
                let mut muted = sample_finding(
                    "5.54.0",
                    check_id,
                    service,
                    region,
                    &resource_uid,
                    "FAIL",
                    time,
                );
                muted["status"] = json!("Suppressed");
                muted["status_id"] = json!(3);
                muted
            }
            1 | 2 => {
                expected_failed += 1;
                sample_finding(
                    "5.54.0",
                    check_id,
                    service,
                    region,
                    &resource_uid,
                    "FAIL",
                    time,
                )
            }
            3 => {
                expected_insufficient += 1;
                sample_finding(
                    "5.54.0",
                    check_id,
                    service,
                    region,
                    &resource_uid,
                    "MANUAL",
                    time,
                )
            }
            _ => {
                expected_passed += 1;
                sample_finding(
                    "5.54.0",
                    check_id,
                    service,
                    region,
                    &resource_uid,
                    "PASS",
                    time,
                )
            }
        };
        // Include multi-byte UTF-8 characters to exercise chunk-boundary UTF-8 reassembly.
        row["finding_info"]["title"] = json!(format!("Check #{index} — encryption café"));
        rows.push(row);
    }

    let bytes = encode_report(&rows);
    assert!(bytes.len() < MAX_OBJECT_BYTES);

    let parsed = parse_stream(
        ChunkedReader {
            data: &bytes,
            chunk_size: 67,
        },
        MAX_OBJECT_BYTES,
        Some(ACCOUNT),
        false,
    )
    .expect("300-finding multi-region report must stream cleanly");

    assert_eq!(parsed.finding_count(), 300);
    assert_eq!(parsed.source_size_bytes, bytes.len());
    assert_eq!(parsed.source_sha256, evidence_store::sha256(&bytes));
    assert_eq!(parsed.raw_bytes, None);
    assert_eq!(parsed.passed_count, expected_passed);
    assert_eq!(parsed.failed_count, expected_failed);
    assert_eq!(parsed.muted_count, expected_muted);
    assert_eq!(parsed.insufficient_evidence_count, expected_insufficient);
    assert_eq!(
        parsed.passed_count + parsed.failed_count + parsed.insufficient_evidence_count,
        300
    );
    assert_eq!(
        parsed.observed_from,
        DateTime::from_timestamp(SAMPLE_EPOCH, 0).expect("min timestamp")
    );
    assert_eq!(
        parsed.observed_at,
        DateTime::from_timestamp(SAMPLE_EPOCH + 299 * 5, 0).expect("max timestamp")
    );

    let mut unique_check_ids = HashSet::with_capacity(300);
    for (index, finding) in parsed.findings.iter().enumerate() {
        assert_eq!(finding.finding_index, index);
        let check_id = check_id_for_parsed(&parsed, finding).expect("compute check_id");
        assert!(check_id.starts_with("prowler-"));
        assert!(unique_check_ids.insert(check_id));
    }
    assert_eq!(unique_check_ids.len(), 300);
}

#[test]
fn check_identity_bounds_ids_separates_same_resource_findings_and_is_deterministic() {
    let observed_at: DateTime<Utc> =
        DateTime::from_timestamp(SAMPLE_EPOCH, 0).expect("valid timestamp");
    let source_digest = format!("sha256:{}", "a".repeat(64));

    // Mapped catalog check uses exact shipped rule ID and version.
    let (mapped_rule_id, mapped_rule_version) =
        check_identity::bounded_rule_identity("iam_no_root_access_key");
    assert_eq!(mapped_rule_id, "aws-root-no-access-keys");
    assert_eq!(mapped_rule_version, "aws-root-no-access-keys@1");

    // Unmapped catalog checks (weaker Prowler semantics than native AWS catalog rules) use
    // `prowler.<check_id>@1` rather than equating to stricter native AWS rules.
    for unmapped_check in [
        "s3_account_level_public_access_blocks",
        "s3_bucket_object_lock",
        "backup_vaults_lock_enabled",
        "cloudtrail_multi_region_enabled",
    ] {
        let (rule_id, rule_version) = check_identity::bounded_rule_identity(unmapped_check);
        assert_eq!(rule_id, format!("prowler.{unmapped_check}"));
        assert_eq!(rule_version, format!("prowler.{unmapped_check}@1"));
    }

    // Unmapped short check uses `prowler.<check_id>` and `@1`.
    let (short_rule_id, short_rule_version) =
        check_identity::bounded_rule_identity("custom_aws_check_xyz");
    assert_eq!(short_rule_id, "prowler.custom_aws_check_xyz");
    assert_eq!(short_rule_version, "prowler.custom_aws_check_xyz@1");

    // Unmapped 128-char check bounds rule_id <= 126 and rule_version <= 128 without collisions.
    let long_check_a = format!("{}a", "x".repeat(127));
    let long_check_b = format!("{}b", "x".repeat(127));
    let (rule_id_a, rule_ver_a) = check_identity::bounded_rule_identity(&long_check_a);
    let (rule_id_b, rule_ver_b) = check_identity::bounded_rule_identity(&long_check_b);
    assert!(rule_id_a.chars().count() <= MAX_UNMAPPED_RULE_ID_CHARS);
    assert!(rule_ver_a.chars().count() <= 128);
    assert!(rule_ver_a.ends_with("@1"));
    assert_ne!(rule_id_a, rule_id_b);
    assert_ne!(rule_ver_a, rule_ver_b);

    // Very long resource ID bounds target_id <= 256 and target_name <= 256 without collisions.
    let long_resource_a = format!("arn:aws:s3:::{}-é-a", "r".repeat(400));
    let long_resource_b = format!("arn:aws:s3:::{}-é-b", "r".repeat(400));
    let target_a = check_identity::bounded_target_id(
        ACCOUNT,
        "us-east-1",
        "s3_bucket_object_lock",
        &long_resource_a,
    );
    let target_b = check_identity::bounded_target_id(
        ACCOUNT,
        "us-east-1",
        "s3_bucket_object_lock",
        &long_resource_b,
    );
    let name_a = check_identity::bounded_target_name(ACCOUNT, "us-east-1", "s3", &long_resource_a);
    assert!(target_a.starts_with("prowler:"));
    assert!(target_a.chars().count() <= MAX_TARGET_ID_CHARS);
    assert!(name_a.chars().count() <= MAX_TARGET_NAME_CHARS);
    assert_ne!(target_a, target_b);

    // Two findings on the SAME check and SAME resource in one scan share target.id (so IAN-101
    // exceptions cover the subject) yet produce distinct check_ids (via finding_index/finding_uid).
    let input_first = FindingIdentityInput {
        scanner_version: "5.54.0",
        source_digest: &source_digest,
        account_id: ACCOUNT,
        finding_index: 0,
        finding_uid: "finding-uid-0",
        prowler_check_id: "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22",
        region: "us-east-1",
        service: "ec2",
        resource_id: "arn:aws:ec2:us-east-1:111122223333:security-group/sg-12345",
        check_title: "Security group allows SSH from internet",
        observed_at,
        raw_status_code: "FAIL",
        scanner_suppressed: false,
        suppression_note: None,
        reported_verdict: ReportedVerdict::Fail,
    };
    let mut input_second = input_first.clone();
    input_second.finding_index = 1;
    input_second.finding_uid = "finding-uid-1";

    let result_first = build_check_result(&input_first);
    let result_second = build_check_result(&input_second);
    assert_eq!(
        result_first.collection().target.id,
        result_second.collection().target.id
    );
    let id_first = check_id_for_finding(&input_first).expect("first check_id");
    let id_first_repeat = check_id_for_finding(&input_first).expect("repeat check_id");
    let id_second = check_id_for_finding(&input_second).expect("second check_id");
    assert_eq!(id_first, id_first_repeat);
    assert_ne!(id_first, id_second);
    assert_eq!(
        result_first.document().expect("doc 1"),
        build_check_result(&input_first).document().expect("doc 1b")
    );

    // Validation & normalization helpers exported for store/settings.
    assert!(valid_account_id("111122223333"));
    assert!(!valid_account_id("11112222333"));
    assert!(!valid_account_id("11112222333a"));

    assert!(valid_aws_region("us-east-1"));
    assert!(valid_aws_region("ap-southeast-2"));
    assert!(valid_aws_region("us-gov-west-1"));
    assert!(valid_aws_region("me-central-1"));
    assert!(!valid_aws_region("global"));
    assert!(!valid_aws_region("US-EAST-1"));
    assert!(!valid_aws_region("us-east"));
    assert!(!valid_aws_region("usa-east-1"));

    assert!(valid_check_id("s3_account_level_public_access_blocks"));
    assert!(!valid_check_id(""));
    assert!(!valid_check_id("Invalid-Check"));

    assert!(valid_service_name("s3"));
    assert!(valid_service_name("redshift-serverless"));
    assert!(!valid_service_name(""));
    assert!(!valid_service_name("S3"));

    assert_eq!(
        normalize_scope_items(["  US-East-1 ", "eu-west-1", "us-east-1", "ap-southeast-2"]),
        vec!["ap-southeast-2", "eu-west-1", "us-east-1"]
    );
}

#[test]
fn handles_4byte_utf8_at_exact_8192_chunk_boundary_and_invalid_utf8_in_ignored_blobs() {
    // Align a 4-byte UTF-8 scalar ("🔒", bytes F0 9F 94 92) so it starts at byte 8190
    // (2 bytes at the end of the first 8192-byte chunk, 2 bytes at the start of the second).
    let mut probe = default_finding("5.54.0");
    probe["a_padding"] = json!("");
    probe["finding_info"]["title"] = json!("boundary 🔒 check");
    let probe_bytes = encode_report(&[probe]);
    let emoji_bytes = "🔒".as_bytes();
    let initial_pos = probe_bytes
        .windows(emoji_bytes.len())
        .position(|window| window == emoji_bytes)
        .expect("emoji present in serialized report");
    assert!(initial_pos < 8190);
    let pad_len = 8190 - initial_pos;

    let mut aligned = default_finding("5.54.0");
    aligned["a_padding"] = json!("p".repeat(pad_len));
    aligned["finding_info"]["title"] = json!("boundary 🔒 check");
    let bytes = encode_report(&[aligned]);
    assert_eq!(&bytes[8190..8194], emoji_bytes);

    let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect("4-byte UTF-8 straddling 8192-byte chunk boundary must parse");
    assert_eq!(parsed.finding_count(), 1);
    assert_eq!(parsed.findings[0].check_title, "boundary 🔒 check");
    assert_eq!(parsed.source_sha256, evidence_store::sha256(&bytes));

    // Invalid UTF-8 (0xFF) inside ignored resources[0].data and unmapped.extra -> Malformed.
    let marker = b"INVALID_UTF8_PLACEHOLDER";

    let mut with_data = default_finding("5.54.0");
    with_data["resources"][0]["data"] = json!({"blob": "INVALID_UTF8_PLACEHOLDER"});
    let mut data_bytes = encode_report(&[with_data]);
    let pos = data_bytes
        .windows(marker.len())
        .position(|window| window == marker)
        .expect("placeholder in resources[0].data");
    data_bytes[pos] = 0xFF;
    assert_eq!(
        parse_stream(
            Cursor::new(&data_bytes),
            MAX_OBJECT_BYTES,
            Some(ACCOUNT),
            false
        ),
        Err(ParseError::Malformed)
    );

    let mut with_unmapped = default_finding("5.54.0");
    with_unmapped["unmapped"]["extra"] = json!("INVALID_UTF8_PLACEHOLDER");
    let mut unmapped_bytes = encode_report(&[with_unmapped]);
    let pos = unmapped_bytes
        .windows(marker.len())
        .position(|window| window == marker)
        .expect("placeholder in unmapped.extra");
    unmapped_bytes[pos] = 0xFF;
    assert_eq!(
        parse_stream(
            Cursor::new(&unmapped_bytes),
            MAX_OBJECT_BYTES,
            Some(ACCOUNT),
            false
        ),
        Err(ParseError::Malformed)
    );
}

#[test]
fn skips_deeply_nested_ignored_json_and_rejects_deep_retained_or_duplicate_keys_as_malformed() {
    let mut deep = String::new();
    for _ in 0..200 {
        deep.push_str("{\"a\":");
    }
    deep.push('1');
    for _ in 0..200 {
        deep.push('}');
    }

    // 200-level nested object inside ignored resources[0].data is skipped iteratively without
    // stack overflow or panic, and the ignored blob is dropped cleanly.
    let mut nested_ignored = default_finding("5.54.0");
    nested_ignored["resources"][0]["data"] = json!("__NESTED_PLACEHOLDER__");
    let raw_ignored = serde_json::to_string(&[nested_ignored]).expect("serialize nested row");
    assert!(raw_ignored.contains("\"__NESTED_PLACEHOLDER__\""));
    let ignored_bytes = raw_ignored.replacen("\"__NESTED_PLACEHOLDER__\"", &deep, 1);
    let parsed = parse_stream(
        Cursor::new(ignored_bytes.as_bytes()),
        MAX_OBJECT_BYTES,
        Some(ACCOUNT),
        false,
    )
    .expect("200-level ignored data should skip safely without stack overflow");
    assert_eq!(parsed.findings.len(), 1);

    // 200-level nested JSON inside a retained Value field hits serde_json's recursion limit and
    // returns Malformed without panicking.
    let mut nested_retained = default_finding("5.54.0");
    nested_retained["finding_info"]["title"] = json!("__NESTED_PLACEHOLDER__");
    let raw_retained = serde_json::to_string(&[nested_retained]).expect("serialize retained row");
    assert!(raw_retained.contains("\"__NESTED_PLACEHOLDER__\""));
    let retained_bytes = raw_retained.replacen("\"__NESTED_PLACEHOLDER__\"", &deep, 1);
    assert_eq!(
        parse_stream(
            Cursor::new(retained_bytes.as_bytes()),
            MAX_OBJECT_BYTES,
            Some(ACCOUNT),
            false,
        ),
        Err(ParseError::Malformed)
    );

    // Duplicate "version" key in metadata.product -> Malformed.
    let base_raw = serde_json::to_string(&[default_finding("5.54.0")]).expect("serialize base");
    let product_needle = "\"version\":\"5.54.0\"";
    assert!(base_raw.contains(product_needle));
    let dup = base_raw.replacen(
        product_needle,
        "\"version\":\"5.54.0\",\"version\":\"5.53.0\"",
        1,
    );
    assert_eq!(
        parse_stream(
            Cursor::new(dup.as_bytes()),
            MAX_OBJECT_BYTES,
            Some(ACCOUNT),
            false
        ),
        Err(ParseError::Malformed)
    );

    // Duplicate "uid" key in cloud.account -> Malformed.
    let account_needle = format!("\"account\":{{\"uid\":\"{ACCOUNT}\"}}");
    assert!(base_raw.contains(&account_needle));
    let dup_uid = base_raw.replacen(
        &account_needle,
        &format!("\"account\":{{\"uid\":\"{ACCOUNT}\",\"uid\":\"{OTHER_ACCOUNT}\"}}"),
        1,
    );
    assert_eq!(
        parse_stream(
            Cursor::new(dup_uid.as_bytes()),
            MAX_OBJECT_BYTES,
            Some(ACCOUNT),
            false
        ),
        Err(ParseError::Malformed)
    );
}

#[test]
fn rejects_float_or_i64_max_time_null_resource_and_accepts_12_digit_s3_bucket_arn() {
    let mut float_time = default_finding("5.54.0");
    float_time["time"] = json!(1_700_000_000.5_f64);

    let mut max_time = default_finding("5.54.0");
    max_time["time"] = json!(i64::MAX);

    let mut null_resource = default_finding("5.54.0");
    null_resource["resources"] = json!([null]);

    let mut missing_group = default_finding("5.54.0");
    missing_group["resources"][0]
        .as_object_mut()
        .expect("resource object")
        .remove("group");

    for (label, row) in [
        ("float time", float_time),
        ("i64::MAX time", max_time),
        ("null resource", null_resource),
        ("missing resources[0].group", missing_group),
    ] {
        let bytes = encode_report(&[row]);
        let Err(err) = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        else {
            panic!("expected SchemaMismatch for {label}");
        };
        assert!(
            matches!(err, ParseError::SchemaMismatch { .. }),
            "{label} returned {err:?}"
        );
    }

    // Overlong invalid region detail is capped to 64 characters.
    let mut overlong_region = default_finding("5.54.0");
    let long_region = "r".repeat(500);
    overlong_region["cloud"]["region"] = json!(&long_region);
    overlong_region["resources"][0]["region"] = json!(&long_region);
    let bytes = encode_report(&[overlong_region]);
    let Err(ParseError::SchemaMismatch { detail }) =
        parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
    else {
        panic!("expected SchemaMismatch for overlong region");
    };
    assert!(detail.chars().count() <= 128, "{detail}");
    assert!(detail.contains('…'), "{detail}");
    assert!(!detail.contains(&long_region));

    // S3 bucket named with 12 digits has an empty 5th ARN account segment and is accepted.
    let bucket_12_digits = sample_finding(
        "5.54.0",
        "s3_bucket_object_lock",
        "s3",
        "us-east-1",
        "arn:aws:s3:::123456789012",
        "PASS",
        SAMPLE_EPOCH,
    );
    let bytes = encode_report(&[bucket_12_digits]);
    let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect("12-digit S3 bucket name with empty ARN account segment must succeed");
    assert_eq!(parsed.findings[0].resource_id, "arn:aws:s3:::123456789012");

    // Finding #299 (last entry in a 300-finding report) with wrong account -> AccountMismatch.
    let mut rows: Vec<Value> = (0..299_usize)
        .map(|index| {
            sample_finding(
                "5.54.0",
                "ec2_ebs_default_encryption",
                "ec2",
                "us-east-1",
                &format!("arn:aws:ec2:us-east-1:{ACCOUNT}:volume/vol-{index:04}"),
                "PASS",
                SAMPLE_EPOCH + index as i64,
            )
        })
        .collect();
    let mut last = sample_finding(
        "5.54.0",
        "ec2_ebs_default_encryption",
        "ec2",
        "us-east-1",
        &format!("arn:aws:ec2:us-east-1:{OTHER_ACCOUNT}:volume/vol-0299"),
        "PASS",
        SAMPLE_EPOCH + 299,
    );
    last["cloud"]["account"]["uid"] = json!(OTHER_ACCOUNT);
    rows.push(last);
    let bytes = encode_report(&rows);
    assert_eq!(
        parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false),
        Err(ParseError::AccountMismatch {
            report_account: OTHER_ACCOUNT.to_owned(),
            expected_account: ACCOUNT.to_owned(),
        })
    );

    // Documented AWS regions registry is strictly sorted and rejects synthetic regions.
    assert!(AWS_REGIONS_DOCS_URL.starts_with("https://"));
    assert!(
        DOCUMENTED_AWS_REGIONS
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    for region in DOCUMENTED_AWS_REGIONS {
        assert!(is_documented_aws_region(region), "missing {region}");
    }
    assert!(is_documented_aws_region("us-east-1"));
    assert!(is_documented_aws_region("eusc-de-east-1"));
    assert!(!is_documented_aws_region("zz-fake-99"));
    assert!(!is_documented_aws_region("global"));

    let eusc_finding = sample_finding(
        "5.54.0",
        "ec2_ebs_default_encryption",
        "ec2",
        "eusc-de-east-1",
        &format!("arn:aws-eusc:ec2:eusc-de-east-1:{ACCOUNT}:account"),
        "PASS",
        SAMPLE_EPOCH,
    );
    let bytes = encode_report(&[eusc_finding]);
    let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect("documented European Sovereign Cloud region must parse");
    assert_eq!(parsed.findings[0].region, "eusc-de-east-1");
}

#[test]
fn cloudtrail_multi_region_enabled_is_regional_and_missing_region_never_passes() {
    assert_eq!(
        scope_kind_for("cloudtrail_multi_region_enabled"),
        ProwlerCheckScope::Regional
    );

    let trail = sample_finding(
        "5.54.0",
        "cloudtrail_multi_region_enabled",
        "cloudtrail",
        "us-east-1",
        &format!("arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/main"),
        "PASS",
        SAMPLE_EPOCH,
    );
    let bytes = encode_report(&[trail]);
    let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect("cloudtrail finding must parse");

    let assessments = compute_scope_assessments(
        &["cloudtrail_multi_region_enabled".to_owned()],
        &["us-east-1".to_owned(), "eu-west-1".to_owned()],
        &["cloudtrail".to_owned()],
        &parsed.findings,
    )
    .expect("compute scope assessments");

    let parent = assessments
        .iter()
        .find(|item| {
            item.item_kind == ScopeItemKind::Check
                && item.item_key == "cloudtrail_multi_region_enabled"
        })
        .expect("check assessment");
    assert_eq!(parent.assessment_state, AssessmentState::Assessed);
    assert_eq!(parent.verdict, Some(ScopeVerdict::InsufficientEvidence));

    let scanned = assessments
        .iter()
        .find(|item| {
            item.item_kind == ScopeItemKind::CheckRegion
                && item.item_key == "cloudtrail_multi_region_enabled@us-east-1"
        })
        .expect("us-east-1 check_region assessment");
    assert_eq!(scanned.assessment_state, AssessmentState::Assessed);
    assert_eq!(scanned.verdict, Some(ScopeVerdict::Passed));

    let unscanned = assessments
        .iter()
        .find(|item| {
            item.item_kind == ScopeItemKind::CheckRegion
                && item.item_key == "cloudtrail_multi_region_enabled@eu-west-1"
        })
        .expect("eu-west-1 check_region assessment");
    assert_eq!(unscanned.assessment_state, AssessmentState::NotAssessed);
    assert_eq!(unscanned.verdict, None);
    assert_eq!(unscanned.finding_count, 0);
}

#[test]
fn bounds_compliance_suggestions_by_shipped_packs_and_rejects_duplicate_keys_or_control_bidi() {
    // (a) A large list of unmatched SOC2 codes is dropped at parse time with 0 kept suggestions.
    let mut unmatched_flood = default_finding("5.54.0");
    let bogus_codes: Vec<String> = (0..20_000_usize).map(|idx| idx.to_string()).collect();
    unmatched_flood["unmapped"]["compliance"] = json!({
        "SOC2": bogus_codes,
    });
    let flood_bytes = encode_report(&[unmatched_flood]);
    let parsed_flood = parse_stream(
        Cursor::new(&flood_bytes),
        MAX_OBJECT_BYTES,
        Some(ACCOUNT),
        false,
    )
    .expect("large unmatched SOC2 tag list must parse and drop unmatched pairs");
    assert!(parsed_flood.framework_suggestions.is_empty());

    // Repeated GDPR sub-article aliases mapping to the same shipped requirement collapse to 1 row.
    let mut alias_flood = default_finding("5.54.0");
    let gdpr_aliases: Vec<String> = (1..=2_000_usize)
        .map(|idx| format!("article_32_{idx}"))
        .collect();
    alias_flood["unmapped"]["compliance"] = json!({
        "GDPR": gdpr_aliases,
    });
    let alias_bytes = encode_report(&[alias_flood]);
    let parsed_aliases = parse_stream(
        Cursor::new(&alias_bytes),
        MAX_OBJECT_BYTES,
        Some(ACCOUNT),
        false,
    )
    .expect("repeated GDPR sub-article aliases must parse");
    assert_eq!(parsed_aliases.framework_suggestions.len(), 1);
    assert_eq!(
        parsed_aliases.framework_suggestions[0].suggested_requirement_identifier,
        "ART-32"
    );

    // (b) Duplicate recognised or rejected keys inside unmapped.compliance are rejected as Malformed.
    let base_raw = serde_json::to_string(&[default_finding("5.54.0")]).expect("serialize base");
    let compliance_needle = "\"compliance\":{\"SOC2\":[\"cc_6_1\"]}";
    assert!(base_raw.contains(compliance_needle));
    for dup_compliance in [
        "\"compliance\":{\"SOC2\":[\"cc_6_1\"],\"SOC2\":[\"CC7.2\"]}",
        "\"compliance\":{\"ISO27001-2022\":[\"A.8.24\"],\"ISO27001-2022\":[\"A.5.1\"]}",
        "\"compliance\":{\"GDPR\":[\"article_25\"],\"GDPR\":[\"article_32\"]}",
        "\"compliance\":{\"SOC2\\u202E\":[\"cc_6_1\"],\"SOC2\\u202E\":[\"CC7.2\"]}",
    ] {
        let dup_raw = base_raw.replacen(compliance_needle, dup_compliance, 1);
        assert_eq!(
            parse_stream(
                Cursor::new(dup_raw.as_bytes()),
                MAX_OBJECT_BYTES,
                Some(ACCOUNT),
                false,
            ),
            Err(ParseError::Malformed),
            "duplicate compliance key must be Malformed: {dup_compliance}"
        );
    }

    // (c) Control and BiDi characters in framework keys or requirement codes are rejected.
    let bad_keys = [
        "SOC2\u{202E}",
        "SOC2\n",
        "SOC2-2017\u{0007}",
        "\u{200F}GDPR",
        "ISO27001-2022\u{2066}",
    ];
    for key in bad_keys {
        assert!(catalog::classify_framework_key(key).is_none());
        assert!(catalog::normalize_framework_tag(key, "cc_6_1").is_none());
        let mut row = default_finding("5.54.0");
        let mut map = serde_json::Map::new();
        map.insert(key.to_owned(), json!(["cc_6_1"]));
        row["unmapped"]["compliance"] = Value::Object(map);
        let bytes = encode_report(&[row]);
        assert!(
            matches!(
                parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false),
                Err(ParseError::SchemaMismatch { .. })
            ),
            "framework key {key:?} must be rejected"
        );
    }

    let bad_codes = [
        ("SOC2", "cc_6_1\u{202E}"),
        ("SOC2", "cc_6_1\n"),
        ("SOC2", "\u{0007}cc_6_1"),
        ("SOC2", "\tcc_6_1"),
        ("ISO27001-2022", "\u{2066}A.8.24\u{2069}"),
        ("ISO27001-2013", "A.10.1\u{202E}"),
        ("GDPR", "article_32\u{061C}"),
    ];
    for (key, code) in bad_codes {
        assert!(catalog::normalize_framework_tag(key, code).is_none());
        let mut row = default_finding("5.54.0");
        row["unmapped"]["compliance"] = json!({ key: [code] });
        let bytes = encode_report(&[row]);
        assert!(
            matches!(
                parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false),
                Err(ParseError::SchemaMismatch { .. })
            ),
            "requirement code ({key:?}, {code:?}) must be rejected"
        );
    }
}

#[test]
fn rejects_real_kubernetes_report_without_cloud_object_as_unsupported_provider() {
    // Real Prowler 5.51.0..=5.54.0 Kubernetes JSON-OCSF omits `cloud` completely and places
    // `"provider": "kubernetes"` under `unmapped`.
    let k8s_finding = json!({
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
            "profiles": ["container", "datetime"],
            "event_code": "apiserver_anonymous_requests",
            "product": {
                "uid": "prowler",
                "version": "5.54.0",
            },
        },
        "finding_info": {
            "uid": "prowler-kubernetes-apiserver_anonymous_requests-cluster-1",
            "title": "Ensure that the --anonymous-auth argument is set to false",
        },
        "resources": [
            {
                "uid": "kube-apiserver",
                "type": "KubernetesPod",
                "group": {
                    "name": "apiserver",
                },
            }
        ],
        "unmapped": {
            "provider": "kubernetes",
        },
    });
    let bytes = encode_report(&[k8s_finding]);
    assert_eq!(
        parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false),
        Err(ParseError::UnsupportedProvider {
            report_provider: "kubernetes".to_owned(),
        })
    );

    // An AWS finding missing `cloud.provider` cannot bypass schema validation via `unmapped.provider`.
    let mut missing_cloud_provider = default_finding("5.54.0");
    missing_cloud_provider["cloud"]
        .as_object_mut()
        .expect("cloud object")
        .remove("provider");
    missing_cloud_provider["unmapped"]["provider"] = json!("aws");
    let missing_bytes = encode_report(&[missing_cloud_provider]);
    assert!(matches!(
        parse_stream(
            Cursor::new(&missing_bytes),
            MAX_OBJECT_BYTES,
            Some(ACCOUNT),
            false
        ),
        Err(ParseError::SchemaMismatch { .. })
    ));
}

#[test]
fn accepts_documented_iso_regions_eu_isoe_west_1_and_us_isob_west_1() {
    for (region, partition) in [
        ("eu-isoe-west-1", "aws-iso-e"),
        ("us-isob-west-1", "aws-iso-b"),
    ] {
        assert!(is_documented_aws_region(region), "missing {region}");
        let finding = sample_finding(
            "5.54.0",
            "ec2_ebs_default_encryption",
            "ec2",
            region,
            &format!("arn:{partition}:ec2:{region}:{ACCOUNT}:account"),
            "PASS",
            SAMPLE_EPOCH,
        );
        let bytes = encode_report(&[finding]);
        let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
            .unwrap_or_else(|err| panic!("region {region} must parse: {err}"));
        assert_eq!(parsed.findings[0].region, region);
    }
}

#[test]
fn trims_retained_ocsf_text_fields_handles_blank_resource_type_and_rejects_control_bidi() {
    let mut padded = default_finding("5.54.0");
    padded["finding_info"]["uid"] = json!("  prowler-uid-trimmed  ");
    padded["finding_info"]["title"] = json!("  Trimmed check title  ");
    padded["resources"][0]["uid"] = json!(format!("  arn:aws:s3:us-east-1:{ACCOUNT}:account  "));
    padded["resources"][0]["type"] = json!("  AwsS3Account  ");
    let bytes = encode_report(&[padded]);
    let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect("leading/trailing spaces on retained text fields must be trimmed");
    assert_eq!(parsed.findings[0].finding_uid, "prowler-uid-trimmed");
    assert_eq!(parsed.findings[0].check_title, "Trimmed check title");
    assert_eq!(
        parsed.findings[0].resource_id,
        format!("arn:aws:s3:us-east-1:{ACCOUNT}:account")
    );
    assert_eq!(
        parsed.findings[0].resource_type.as_deref(),
        Some("AwsS3Account")
    );

    // Whitespace-only resources[0].type is stored as absent (None).
    let mut blank_type = default_finding("5.54.0");
    blank_type["resources"][0]["type"] = json!("   ");
    let blank_bytes = encode_report(&[blank_type]);
    let parsed_blank = parse_stream(
        Cursor::new(&blank_bytes),
        MAX_OBJECT_BYTES,
        Some(ACCOUNT),
        false,
    )
    .expect("whitespace-only resources[0].type must succeed as None");
    assert_eq!(parsed_blank.findings[0].resource_type, None);

    // Control and BiDi characters are rejected across all retained OCSF text fields.
    let bad_values = [
        "bad\nline",
        "bad\rreturn",
        "\tleading-tab",
        "bad\u{0007}bell",
        "bad\u{001B}[31mred",
        "bad\u{007F}del",
        "bad\u{061C}alm",
        "bad\u{200E}lrm",
        "bad\u{200F}rlm",
        "bad\u{202E}rlo",
        "bad\u{2066}lri\u{2069}",
    ];
    for pointer in [
        "/finding_info/uid",
        "/finding_info/title",
        "/resources/0/uid",
        "/resources/0/type",
    ] {
        for bad in bad_values {
            let mut row = default_finding("5.54.0");
            *row.pointer_mut(pointer)
                .unwrap_or_else(|| panic!("missing {pointer}")) = json!(bad);
            let bytes = encode_report(&[row]);
            assert!(
                matches!(
                    parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false),
                    Err(ParseError::SchemaMismatch { .. })
                ),
                "expected SchemaMismatch for {pointer} = {bad:?}"
            );
        }
    }
}

#[test]
fn shape_checks_extra_resources_while_retaining_first_resource() {
    // Valid second resource is shape-checked and discarded while resources[0] is retained.
    let mut valid_multi = default_finding("5.54.0");
    valid_multi["resources"]
        .as_array_mut()
        .expect("resources array")
        .push(json!({
            "uid": "arn:aws:s3:::secondary-resource",
            "region": "us-east-1",
            "type": "AwsS3Bucket",
            "group": { "name": "s3" },
            "data": { "secret": "SYNTHETIC_EXTRA_RESOURCE_SECRET" },
        }));
    let bytes = encode_report(&[valid_multi]);
    let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect("valid extra resource must be accepted");
    assert_eq!(
        parsed.findings[0].resource_id,
        format!("arn:aws:s3:us-east-1:{ACCOUNT}:account")
    );
    assert!(!format!("{parsed:?}").contains("SYNTHETIC_EXTRA_RESOURCE_SECRET"));

    // Malformed extra resources at resources[1] or resources[2] are refused as SchemaMismatch.
    let invalid_extras = [
        ("null element", json!(null)),
        ("number element", json!(42)),
        ("string element", json!("not-an-object")),
        ("array element", json!([])),
        ("missing uid", json!({})),
        ("blank uid", json!({"uid": "   "})),
        ("non-string uid", json!({"uid": 123})),
        ("bidi uid", json!({"uid": "arn:aws:s3:::bad\u{202E}"})),
        (
            "non-string type",
            json!({"uid": "arn:aws:s3:::ok", "type": 99}),
        ),
        (
            "control type",
            json!({"uid": "arn:aws:s3:::ok", "type": "bad\n"}),
        ),
        (
            "invalid region",
            json!({"uid": "arn:aws:s3:::ok", "region": "not-a-region"}),
        ),
        (
            "non-string region",
            json!({"uid": "arn:aws:s3:::ok", "region": 7}),
        ),
        (
            "non-object group",
            json!({"uid": "arn:aws:s3:::ok", "group": "s3"}),
        ),
        (
            "bad group service",
            json!({"uid": "arn:aws:s3:::ok", "group": {"name": "BAD_SVC!"}}),
        ),
    ];
    for (label, extra) in invalid_extras {
        let mut row = default_finding("5.54.0");
        row["resources"]
            .as_array_mut()
            .expect("resources array")
            .push(extra);
        let bytes = encode_report(&[row]);
        assert!(
            matches!(
                parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false),
                Err(ParseError::SchemaMismatch { .. })
            ),
            "expected SchemaMismatch for extra resource case: {label}"
        );
    }

    // Malformed resources[2] after a valid resources[1] is also refused.
    let mut bad_third = default_finding("5.54.0");
    let resources = bad_third["resources"]
        .as_array_mut()
        .expect("resources array");
    resources.push(json!({"uid": "arn:aws:s3:::valid-second"}));
    resources.push(json!(null));
    let third_bytes = encode_report(&[bad_third]);
    assert!(matches!(
        parse_stream(
            Cursor::new(&third_bytes),
            MAX_OBJECT_BYTES,
            Some(ACCOUNT),
            false
        ),
        Err(ParseError::SchemaMismatch { .. })
    ));

    // Duplicate key inside resources[1] is rejected as Malformed.
    let mut with_second = default_finding("5.54.0");
    with_second["resources"]
        .as_array_mut()
        .expect("resources array")
        .push(json!({"uid": "arn:aws:s3:::second"}));
    let raw = serde_json::to_string(&[with_second]).expect("serialize");
    let needle = "{\"uid\":\"arn:aws:s3:::second\"}";
    assert!(raw.contains(needle));
    let dup_extra = raw.replacen(
        needle,
        "{\"uid\":\"arn:aws:s3:::second\",\"uid\":\"arn:aws:s3:::dup\"}",
        1,
    );
    assert_eq!(
        parse_stream(
            Cursor::new(dup_extra.as_bytes()),
            MAX_OBJECT_BYTES,
            Some(ACCOUNT),
            false,
        ),
        Err(ParseError::Malformed)
    );
}

#[test]
fn groups_framework_suggestions_per_scan_requirement_across_many_checks() {
    let mut soc2_reqs: Vec<&'static str> = catalog::mappable_set(FrameworkTagKind::Soc2)
        .iter()
        .copied()
        .collect();
    let mut iso_reqs: Vec<&'static str> = catalog::mappable_set(FrameworkTagKind::Iso27001)
        .iter()
        .copied()
        .collect();
    let mut gdpr_reqs: Vec<&'static str> = catalog::mappable_set(FrameworkTagKind::Gdpr)
        .iter()
        .copied()
        .collect();
    soc2_reqs.sort_unstable();
    iso_reqs.sort_unstable();
    gdpr_reqs.sort_unstable();
    assert!(!soc2_reqs.is_empty());
    assert!(!iso_reqs.is_empty());
    assert!(!gdpr_reqs.is_empty());

    let expected_total = soc2_reqs.len() + iso_reqs.len() + gdpr_reqs.len();
    let check_ids: Vec<String> = (0..250_usize)
        .map(|idx| format!("custom_check_{idx:03}"))
        .collect();

    let all_tags = json!({
        "SOC2": soc2_reqs,
        "ISO27001-2022": iso_reqs,
        "GDPR": gdpr_reqs,
    });

    let mut rows = Vec::with_capacity(check_ids.len() + 1);
    for (idx, check_id) in check_ids.iter().enumerate() {
        let mut finding = sample_finding(
            "5.54.0",
            check_id,
            "s3",
            "us-east-1",
            &format!("arn:aws:s3:::bucket-{idx}"),
            "PASS",
            SAMPLE_EPOCH + idx as i64,
        );
        finding["unmapped"]["compliance"] = all_tags.clone();
        rows.push(finding);
    }

    // Repeat the first check ID at the end on a second resource to confirm deduplication and
    // first-seen ordering within `prowler_check_ids`.
    let mut repeat_first = sample_finding(
        "5.54.0",
        &check_ids[0],
        "s3",
        "eu-west-1",
        "arn:aws:s3:::bucket-repeat-first",
        "PASS",
        SAMPLE_EPOCH + 10_000,
    );
    repeat_first["unmapped"]["compliance"] = json!({
        "SOC2": [soc2_reqs[0]],
    });
    rows.push(repeat_first);

    let bytes = encode_report(&rows);
    let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect("many-check report tagging every shipped requirement must parse");

    assert_eq!(parsed.findings.len(), check_ids.len() + 1);
    assert_eq!(parsed.framework_suggestions.len(), expected_total);

    let mut seen_pairs = HashSet::with_capacity(expected_total);
    for suggestion in &parsed.framework_suggestions {
        let (expected_pack_framework, expected_pack_edition) = suggestion.framework.shipped_pack();
        assert_eq!(suggestion.suggested_pack_framework, expected_pack_framework);
        assert_eq!(suggestion.suggested_pack_edition, expected_pack_edition);
        assert!(
            seen_pairs.insert((
                suggestion.framework,
                suggestion.suggested_requirement_identifier.clone(),
            )),
            "duplicate suggestion key for {:?}",
            suggestion.suggested_requirement_identifier
        );
        assert_eq!(
            suggestion.prowler_check_ids, check_ids,
            "suggestion {} must list all checks in first-seen order without duplicates",
            suggestion.suggested_requirement_identifier
        );
    }
    assert_eq!(seen_pairs.len(), expected_total);
}

#[test]
fn skips_many_distinct_ignored_compliance_keys_without_storing_them() {
    let mut compliance_json = String::from("{");
    for idx in 0..5_000_usize {
        compliance_json.push_str(&format!("\"ignored_fw_{idx}\":[\"1.1\"],"));
    }
    // Include one recognised key and a repeated ignored key to prove ignored keys are skipped
    // without being stored in `seen_keys`.
    compliance_json.push_str("\"CIS-3.0\":[\"1.1\"],\"SOC2\":[\"cc_6_1\"],\"CIS-3.0\":[\"1.2\"]}");

    let raw_compliance: RawCompliance =
        serde_json::from_str(&compliance_json).expect("ignored keys must deserialize cleanly");
    assert_eq!(
        raw_compliance.tracked_key_count, 1,
        "only recognised SOC2 key may be stored in seen_keys"
    );
    assert_eq!(raw_compliance.tags.len(), 1);
    assert_eq!(
        raw_compliance.tags[0].suggested_requirement_identifier,
        "CC6.1"
    );
    assert!(raw_compliance.invalid_text.is_none());

    // Stream the exact same compliance object through parse_stream inside a full finding.
    let base_raw = serde_json::to_string(&[default_finding("5.54.0")]).expect("serialize base");
    let needle = "\"compliance\":{\"SOC2\":[\"cc_6_1\"]}";
    assert!(base_raw.contains(needle));
    let full_report = base_raw.replacen(needle, &format!("\"compliance\":{compliance_json}"), 1);
    let parsed = parse_stream(
        Cursor::new(full_report.as_bytes()),
        MAX_OBJECT_BYTES,
        Some(ACCOUNT),
        false,
    )
    .expect("report with many ignored compliance keys must parse");
    assert_eq!(parsed.framework_suggestions.len(), 1);
    assert_eq!(
        parsed.framework_suggestions[0].suggested_requirement_identifier,
        "CC6.1"
    );

    // A rejected control/BiDi key alongside many ignored keys is still tracked (only 1 entry)
    // and fails schema validation, while duplicating it fails as Malformed.
    let mut rejected_json = String::from("{");
    for idx in 0..5_000_usize {
        rejected_json.push_str(&format!("\"ignored_other_{idx}\":[\"2.1\"],"));
    }
    rejected_json.push_str("\"BAD\\u202E\":[\"1.1\"]}");
    let raw_rejected: RawCompliance =
        serde_json::from_str(&rejected_json).expect("single rejected key records invalid_text");
    assert_eq!(raw_rejected.tracked_key_count, 1);
    assert!(raw_rejected.invalid_text.is_some());

    let dup_rejected_json = "{\"BAD\\u202E\":[\"1.1\"],\"BAD\\u202E\":[\"1.2\"]}";
    assert!(serde_json::from_str::<RawCompliance>(dup_rejected_json).is_err());
}

#[test]
fn parses_four_unmapped_prowler_checks_without_catalog_rule_and_preserves_valid_mappings() {
    let rows = vec![
        sample_finding(
            "5.54.0",
            "s3_account_level_public_access_blocks",
            "s3",
            "us-east-1",
            &format!("arn:aws:s3:us-east-1:{ACCOUNT}:account"),
            "PASS",
            SAMPLE_EPOCH,
        ),
        sample_finding(
            "5.54.0",
            "s3_bucket_object_lock",
            "s3",
            "us-east-1",
            "arn:aws:s3:::archive-bucket",
            "PASS",
            SAMPLE_EPOCH + 1,
        ),
        sample_finding(
            "5.54.0",
            "backup_vaults_lock_enabled",
            "backup",
            "us-east-1",
            &format!("arn:aws:backup:us-east-1:{ACCOUNT}:backup-vault:prod"),
            "PASS",
            SAMPLE_EPOCH + 2,
        ),
        sample_finding(
            "5.54.0",
            "cloudtrail_multi_region_enabled",
            "cloudtrail",
            "us-east-1",
            &format!("arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/main"),
            "PASS",
            SAMPLE_EPOCH + 3,
        ),
        sample_finding(
            "5.54.0",
            "guardduty_is_enabled",
            "guardduty",
            "us-east-1",
            &format!("arn:aws:guardduty:us-east-1:{ACCOUNT}:detector/det-1"),
            "PASS",
            SAMPLE_EPOCH + 4,
        ),
    ];

    let bytes = encode_report(&rows);
    let parsed = parse_stream(Cursor::new(&bytes), MAX_OBJECT_BYTES, Some(ACCOUNT), false)
        .expect("report must parse");
    assert_eq!(parsed.findings.len(), 5);

    for finding in &parsed.findings[..4] {
        assert_eq!(
            finding.catalog_rule_id, None,
            "{}",
            finding.prowler_check_id
        );
        assert_eq!(
            finding.catalog_rule_version, None,
            "{}",
            finding.prowler_check_id
        );
        let result = build_check_result_for_parsed(&parsed, finding);
        assert_eq!(
            result.collection().rule.id,
            format!("prowler.{}", finding.prowler_check_id)
        );
        assert_eq!(
            result.collection().rule.version,
            format!("prowler.{}@1", finding.prowler_check_id)
        );
    }

    let mapped = &parsed.findings[4];
    assert_eq!(mapped.catalog_rule_id, Some("aws-guardduty-enabled"));
    assert_eq!(mapped.catalog_rule_version, Some("aws-guardduty-enabled@1"));
    let mapped_result = build_check_result_for_parsed(&parsed, mapped);
    assert_eq!(mapped_result.collection().rule.id, "aws-guardduty-enabled");
    assert_eq!(
        mapped_result.collection().rule.version,
        "aws-guardduty-enabled@1"
    );
}
