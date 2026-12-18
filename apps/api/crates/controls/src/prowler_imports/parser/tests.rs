use std::io::{self, Cursor, Read};

use serde_json::{Value, json};

use super::*;
use crate::{
    evidence_store::MAX_OBJECT_BYTES,
    prowler_imports::{
        catalog::{self},
        check_identity::build_check_result_for_parsed,
        versions::OCSF_SCHEMA_VERSION,
    },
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
