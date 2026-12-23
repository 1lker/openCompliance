use axum::http::StatusCode;
use serde_json::json;

use super::{
    redact_check_payload, redact_csv_terms_bounded, replace_case_insensitive_terms,
    replace_case_insensitive_terms_bounded,
};
use crate::{ErrorCode, evidence_retention::types::canonical_sha256_prefixed};

#[test]
fn check_payload_redaction_masks_paths_and_nested_keys_while_preserving_protected_fields() {
    let original = json!({
        "id": "gh-pr-42",
        "status": "passed",
        "rule": "change-approval",
        "checkedAt": "2026-01-10T00:00:00Z",
        "title": "PR #42 by alice@example.com",
        "repository": "acme/payroll-service",
        "description": "Private payroll deployment",
        "finding": { "unit": "target", "total": 1, "failing": 1, "itemLabels": ["acme/payroll-service"] },
        "observations": [
            {
                "id": "obs-1",
                "label": "PR author",
                "detail": "alice@example.com merged commit abc",
                "source": "https://github.com/acme/payroll-service/pull/42"
            }
        ]
    });

    let fields = vec![
        "observations.detail".to_owned(),
        "observations.source".to_owned(),
        "repository".to_owned(),
        "id".to_owned(),
        "status".to_owned(),
    ];
    let (redacted, changed) = redact_check_payload(&original, &fields);
    assert!(changed);
    // Protected root fields remain intact.
    assert_eq!(redacted["id"], "gh-pr-42");
    assert_eq!(redacted["status"], "passed");
    assert_eq!(redacted["rule"], "change-approval");
    assert_eq!(redacted["checkedAt"], "2026-01-10T00:00:00Z");
    assert!(redacted.get("finding").is_none());
    assert!(original.get("finding").is_some());
    // Matched fields are masked.
    assert_eq!(redacted["repository"], "[REDACTED]");
    assert_eq!(redacted["observations"][0]["detail"], "[REDACTED]");
    assert_eq!(redacted["observations"][0]["source"], "[REDACTED]");
    assert_eq!(redacted["observations"][0]["id"], "obs-1");
    assert_eq!(redacted["observations"][0]["label"], "PR author");
    // Canonical SHA-256 is deterministic.
    let d1 = canonical_sha256_prefixed(&redacted);
    let (redacted_again, _) = redact_check_payload(&original, &fields);
    let d2 = canonical_sha256_prefixed(&redacted_again);
    assert_eq!(d1, d2);
    assert_ne!(d1, canonical_sha256_prefixed(&original));
}

#[test]
fn check_payload_redaction_reports_unchanged_when_no_mutable_field_matches() {
    let original = json!({
        "id": "chk-1",
        "status": "passed",
        "rule": "r1",
        "checkedAt": "2026-01-10T00:00:00Z",
    });
    let (_, changed_protected) = redact_check_payload(&original, &["id".to_owned()]);
    assert!(!changed_protected);
    let (_, changed_missing) = redact_check_payload(&original, &["nonexistent".to_owned()]);
    assert!(!changed_missing);
}

#[test]
fn text_redaction_replaces_terms_case_insensitively_longest_first() {
    let input = "User Alice@Example.com (Alice) accessed payroll for café user.\n";
    let (out, changed) = replace_case_insensitive_terms(
        input,
        &[
            "alice".to_owned(),
            "alice@example.com".to_owned(),
            "CAFÉ".to_owned(),
        ],
    );
    assert!(changed);
    assert_eq!(
        out,
        "User [REDACTED] ([REDACTED]) accessed payroll for [REDACTED] user.\n"
    );

    let (unchanged_out, unchanged) =
        replace_case_insensitive_terms(input, &["not-present".to_owned()]);
    assert!(!unchanged);
    assert_eq!(unchanged_out, input);
}

#[test]
fn text_redaction_does_not_rescan_emitted_redacted_placeholders() {
    let (out, changed) = replace_case_insensitive_terms(
        "alice@example.com, red team",
        &["alice@example.com".to_owned(), "red".to_owned()],
    );
    assert!(changed);
    assert_eq!(out, "[REDACTED], [REDACTED] team");
}

#[test]
fn text_redaction_with_nested_placeholder_substrings_stays_linear() {
    let terms: Vec<String> = [
        "x", "redacted", "redact", "acted", "red", "act", "ted", "ed", "re", "da", "ct", "te",
        "ac", "e", "d", "r", "a", "c", "t", "[", "]",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let (out, changed) = replace_case_insensitive_terms("x", &terms);
    assert!(changed);
    assert_eq!(out, "[REDACTED]");
}

#[test]
fn text_redaction_bounded_rejects_output_exceeding_max_bytes() {
    let Err(error) = replace_case_insensitive_terms_bounded("a b c", &["a".to_owned()], 10) else {
        panic!("expected payload too large error");
    };
    assert_eq!(error.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(error.code(), ErrorCode::DocumentTooLarge);

    let Err(multi) = replace_case_insensitive_terms_bounded("a a a", &["a".to_owned()], 25) else {
        panic!("expected payload too large error during scan");
    };
    assert_eq!(multi.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(multi.code(), ErrorCode::DocumentTooLarge);
}

#[test]
fn text_redaction_resolves_overlapping_leftmost_longest_and_unicode_folding() {
    let (axbc, changed) = replace_case_insensitive_terms(
        "axbc",
        &[
            "ax".to_owned(),
            "xbc".to_owned(),
            "bc".to_owned(),
            "abcdef".to_owned(),
        ],
    );
    assert!(changed);
    assert_eq!(axbc, "[REDACTED][REDACTED]");

    let (aaa, changed) = replace_case_insensitive_terms("aaa", &["a".to_owned(), "aa".to_owned()]);
    assert!(changed);
    assert_eq!(aaa, "[REDACTED][REDACTED]");

    // Multi-char Unicode case folding ('İ' -> "i\u{0307}") never splits a UTF-8 char.
    let (turkish_single, changed) =
        replace_case_insensitive_terms("İx", &["i".to_owned(), "ix".to_owned()]);
    assert!(changed);
    assert_eq!(turkish_single, "[REDACTED]x");

    let (turkish_full, changed) =
        replace_case_insensitive_terms("İx", &["i".to_owned(), "İX".to_owned()]);
    assert!(changed);
    assert_eq!(turkish_full, "[REDACTED]");
}

#[test]
fn text_redaction_handles_eight_mib_pathological_input_linearly() {
    // 1 MiB + 8 bytes (> 3,900x the 255-byte adversarial prefix length, congruent to 8 mod 10)
    // proves linear matching and max_bytes enforcement without paying 8 MiB debug overhead.
    let input = "a".repeat(1_000_008);
    let mut terms: Vec<String> = (0u8..50)
        .map(|i| {
            let mut term = "a".repeat(255);
            term.push(char::from(b'b' + (i % 25)));
            term
        })
        .collect();
    terms.push("a".repeat(10));

    let (out, changed) = replace_case_insensitive_terms_bounded(&input, &terms, 2 * 1024 * 1024)
        .expect("pathological input must finish cleanly within max_bytes");
    assert!(changed);
    // 1_000_008 / 10 = 100_000 matches of 10-byte "aaaaaaaaaa" replaced by 10-byte
    // "[REDACTED]", plus 8 trailing 'a' bytes.
    assert_eq!(out.len(), input.len());
    assert!(out.starts_with("[REDACTED][REDACTED]"));
    assert!(out.ends_with("aaaaaaaa"));
}

#[test]
fn csv_redaction_preserves_rfc4180_quoting_and_columns() {
    let input = "\u{feff}name,notes,email\n\"Smith, \"\"Alice\"\"\",\"Contains \"\"secret\"\", kept\",alice@example.com\n";
    let (out, changed) = redact_csv_terms_bounded(
        input,
        &["\"secret\"".to_owned(), "alice@example.com".to_owned()],
        4096,
    )
    .expect("RFC 4180 CSV redaction succeeds");
    assert!(changed);
    assert!(out.starts_with("\u{feff}name,"));

    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(out.as_bytes());
    let rows: Vec<Vec<String>> = reader
        .records()
        .map(|row| row.unwrap().iter().map(str::to_owned).collect())
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0], vec!["name", "notes", "email"]);
    assert_eq!(
        rows[1],
        vec![
            "Smith, \"Alice\"",
            "Contains [REDACTED], kept",
            "[REDACTED]"
        ]
    );
}

#[test]
fn check_payload_redaction_protects_nested_observation_id() {
    let original = json!({
        "id": "chk-nested",
        "status": "passed",
        "rule": "r1",
        "checkedAt": "2026-01-10T00:00:00Z",
        "observations": [{ "id": "obs-99", "detail": "keep" }]
    });
    let (redacted, changed) = redact_check_payload(&original, &["id".to_owned()]);
    assert!(!changed);
    assert_eq!(redacted["id"], "chk-nested");
    assert_eq!(redacted["observations"][0]["id"], "obs-99");
}

#[test]
fn csv_redaction_reuses_matcher_across_many_cells_and_bounds_single_huge_row() {
    let mut terms: Vec<String> = (0u8..50)
        .map(|i| {
            let mut term = "a".repeat(255);
            term.push(char::from(b'b' + (i % 25)));
            term
        })
        .collect();
    terms.push("alice@example.com".to_owned());

    let mut csv_input = String::with_capacity(100_000);
    for row_idx in 0..2_000 {
        csv_input.push_str(&format!("row-{row_idx},alice@example.com,ok,kept\n"));
    }

    let (out, changed) = redact_csv_terms_bounded(&csv_input, &terms, 2 * 1024 * 1024)
        .expect("multi-thousand-cell CSV with 50x256 terms must complete linearly");
    assert!(changed);
    assert!(out.starts_with("row-0,[REDACTED],ok,kept\n"));
    assert!(out.ends_with("row-1999,[REDACTED],ok,kept\n"));
    assert!(!out.contains("alice@example.com"));

    // Single huge row of 5,000 short cells expanding on replacement must fail fast with 413
    // before buffering the entire row.
    let mut wide_row = String::with_capacity(10_000);
    for i in 0..5_000 {
        if i > 0 {
            wide_row.push(',');
        }
        wide_row.push('a');
    }
    wide_row.push('\n');
    let Err(err) = redact_csv_terms_bounded(&wide_row, &["a".to_owned()], 4096) else {
        panic!("expected 413 document_too_large for oversized single-row CSV");
    };
    assert_eq!(err.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(err.code(), ErrorCode::DocumentTooLarge);
}
