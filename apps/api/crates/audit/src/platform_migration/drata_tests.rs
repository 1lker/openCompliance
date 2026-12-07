//! Unit tests for Drata Public API v2 snapshot parsing, dry-run planning, no-inferred-pass
//! enforcement, idempotent reuse, and the read-only Drata API v2 fetch helper (tested strictly
//! against an in-process local mock HTTP server — never a live Drata account).

use std::{
    collections::HashMap,
    io::Write,
    sync::{Arc, Mutex},
};

use axum::{
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use chrono::NaiveDate;
use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};
use tokio::net::TcpListener;

use crate::{
    access::{Member, Role},
    evidence_documents::{Classification, settings::DocumentLimits},
    evidence_store,
    framework_packs::catalogue,
};

use super::{
    archive::{ArchiveError, AttachmentPayload},
    constants::MAX_ARCHIVE_TAR_BYTES,
    drata_fetch::{
        DRATA_API_BASE_APAC, DRATA_API_BASE_EU, DRATA_API_BASE_US, DRATA_API_TOKEN_ENV,
        DrataFetchConfig, DrataFetchError, DrataRegion, DrataToken, fetch_drata_snapshot, run_cli,
        run_cli_with_io, sanitize_bundle_filename,
    },
    drata_plan::{
        build_artifact_file_name, match_drata_shipped_framework, plan_drata_with_snapshot,
    },
    drata_snapshot::{
        DRATA_SNAPSHOT_JSON_NAME, DrataEvidenceArtifact, parse_drata_snapshot,
        parse_drata_snapshot_file,
        test_support::{
            DRATA_CTRL_ACCESS_ID, DRATA_CTRL_ARCHIVED_ID, DRATA_EV_VALID_ID,
            DRATA_POLICY_BUILDER_ID, DRATA_TEST_FAILED_ID, DRATA_TEST_PASSED_ID,
            build_minimal_drata_update_bundle, recorded_drata_v2_bundle, recorded_drata_v2_json,
        },
    },
    plan::{
        ExistingLinkRow, MigrationOptions, MigrationPlan, PackKey, PackOriginKey,
        PackRequirementLookup, WorkspaceSnapshot,
    },
    test_support::build_tar_gz,
    types::{
        MigrationFindingCategory, MigrationObservationPeriod, MigrationRecordAction,
        MigrationSourcePlatform,
    },
};

fn gzip_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// Builds a raw ustar `.tar.gz` with configurable typeflag so unit tests can construct
/// adversarial entries (`..`, absolute paths, symlinks, duplicate paths, oversized streams).
fn build_raw_ustar_gz(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for (name, typeflag, data) in entries {
        let mut header = [0_u8; 512];
        let name_bytes = name.as_bytes();
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        header[148..156].fill(b' ');
        header[156] = *typeflag;
        if *typeflag == b'2' {
            header[157..168].copy_from_slice(b"/etc/passwd");
        }
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let checksum = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(checksum.as_bytes());
        tar.extend_from_slice(&header);
        tar.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            tar.resize(tar.len() + (512 - rem), 0);
        }
    }
    tar.resize(tar.len() + 1024, 0);
    gzip_bytes(&tar)
}

fn test_member() -> Member {
    Member::new("ws-northwind", "priya", Role::Operator, &[])
}

fn unwrap_plan(result: Result<MigrationPlan, crate::AppError>) -> MigrationPlan {
    match result {
        Ok(plan) => plan,
        Err(error) => panic!("expected migration plan, got HTTP {}", error.status()),
    }
}

fn empty_workspace_snapshot() -> WorkspaceSnapshot {
    let mut pack_lookups = HashMap::new();
    let mut pack_names = HashMap::new();
    for pack in catalogue::all() {
        let key = PackKey {
            origin: PackOriginKey::Shipped,
            framework: pack.framework().to_owned(),
            edition: pack.edition().to_owned(),
        };
        pack_names.insert(key.clone(), pack.name().to_owned());
        if let Some(reqs) = catalogue::shipped_requirements(pack.framework(), pack.edition()) {
            let mut requirements = HashMap::new();
            for (identifier, is_section) in reqs {
                requirements.insert(
                    identifier.to_ascii_uppercase(),
                    (identifier, is_section, None),
                );
            }
            pack_lookups.insert(key, PackRequirementLookup { requirements });
        }
    }
    let mut owner_emails = HashMap::new();
    owner_emails.insert("priya@northwind.example".to_owned(), "priya".to_owned());

    WorkspaceSnapshot {
        existing_import_id: None,
        owner_emails,
        source_links: HashMap::new(),
        document_digests: HashMap::new(),
        existing_pins: HashMap::new(),
        existing_req_mappings: HashMap::new(),
        existing_policy_links: HashMap::new(),
        pack_lookups,
        pack_names,
        active_custom_packs: Vec::new(),
    }
}

fn drata_options(
    period: Option<MigrationObservationPeriod>,
    include_outside: bool,
) -> MigrationOptions {
    MigrationOptions {
        source_platform: MigrationSourcePlatform::Drata,
        archive_file_name: Some("northwind-drata-snapshot.tar.gz".to_owned()),
        observation_period: period,
        include_outside_period_evidence: include_outside,
        default_classification: Classification::Confidential,
        default_next_review_on: NaiveDate::from_ymd_opt(2027, 3, 1).unwrap(),
    }
}

fn contains_raw_uuid(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 36 {
        return false;
    }
    for window in bytes.windows(36) {
        let hyphens_ok =
            window[8] == b'-' && window[13] == b'-' && window[18] == b'-' && window[23] == b'-';
        if !hyphens_ok {
            continue;
        }
        let hex_ok = window
            .iter()
            .enumerate()
            .all(|(i, &b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit());
        if hex_ok {
            return true;
        }
    }
    false
}

#[test]
fn parses_recorded_drata_v2_bundle_standalone_json_and_root_prefix() {
    let bundle = recorded_drata_v2_bundle();
    let parsed = parse_drata_snapshot(&bundle).unwrap();
    assert_eq!(parsed.archive_digest, evidence_store::sha256(&bundle));
    assert_eq!(parsed.source_workspace_id, "101");
    assert_eq!(
        parsed.source_workspace_name.as_deref(),
        Some("Northwind Security Program")
    );
    assert_eq!(parsed.snapshot.controls.len(), 2);
    assert_eq!(parsed.snapshot.evidence.len(), 7);
    assert_eq!(parsed.snapshot.policies.len(), 2);
    assert_eq!(parsed.snapshot.monitoring_tests.len(), 2);

    // Oversized file (> 8 MiB) must be flagged without buffering into memory.
    let oversized = parsed
        .bundled_files
        .get("files/evidence/707/8007_v1_oversized-export.pdf")
        .unwrap();
    assert!(matches!(
        oversized.payload,
        AttachmentPayload::Oversized {
            declared_size: 8_388_617
        }
    ));

    // Streaming file parser must yield the exact same digest and contents.
    let dir = tempfile::tempdir().unwrap();
    let file_path = dir.path().join("drata.tar.gz");
    std::fs::write(&file_path, &bundle).unwrap();
    let from_file = parse_drata_snapshot_file(&file_path).unwrap();
    assert_eq!(from_file.archive_digest, parsed.archive_digest);
    assert_eq!(from_file.source_workspace_id, parsed.source_workspace_id);
    assert_eq!(from_file.bundled_files.len(), parsed.bundled_files.len());

    // Standalone JSON snapshot parses without gzip/tar wrapper.
    let json_bytes = recorded_drata_v2_json();
    let parsed_json = parse_drata_snapshot(&json_bytes).unwrap();
    assert_eq!(
        parsed_json.archive_digest,
        evidence_store::sha256(&json_bytes)
    );
    assert_eq!(parsed_json.source_workspace_id, "101");
    assert!(parsed_json.bundled_files.is_empty());

    // Common single root directory prefix inside `.tar.gz` is stripped cleanly.
    let wrapped = build_tar_gz(&[
        ("drata-export-2026/drata-snapshot.json", &json_bytes),
        (
            "drata-export-2026/files/evidence/701/8001_v1_notes.txt",
            b"synthetic notes",
        ),
    ]);
    let parsed_wrapped = parse_drata_snapshot(&wrapped).unwrap();
    assert!(
        parsed_wrapped
            .bundled_files
            .contains_key("files/evidence/701/8001_v1_notes.txt")
    );
}

#[test]
fn rejects_untrusted_malformed_traversal_symlink_duplicate_bomb_and_credential_url_snapshots() {
    assert_eq!(parse_drata_snapshot(&[]).unwrap_err(), ArchiveError::Empty);
    assert!(matches!(
        parse_drata_snapshot(b"plain text not json"),
        Err(ArchiveError::Invalid(_))
    ));

    let valid_json = recorded_drata_v2_json();

    // Unsupported schemaVersion, wrong sourcePlatform, wrong apiVersion, workspace id 0, credential URL.
    for bad in [
        json!({
            "schemaVersion": 2,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "workspace": { "id": 101 }
        }),
        json!({
            "schemaVersion": 1,
            "sourcePlatform": "vanta",
            "apiVersion": "v2",
            "workspace": { "id": 101 }
        }),
        json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v1",
            "workspace": { "id": 101 }
        }),
        json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "workspace": { "id": 0 }
        }),
        json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "apiBaseUrl": "https://user:secret@public-api.drata.com/public/v2",
            "workspace": { "id": 101 }
        }),
        json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "apiBaseUrl": "https://public-api.drata.com/public/v2?token=leaked",
            "workspace": { "id": 101 }
        }),
        json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "workspace": { "id": 101 },
            "evidence": [{
                "id": 1,
                "name": "Bad path",
                "artifacts": {
                    "data": [{
                        "id": 2,
                        "artifactVersion": 1,
                        "artifactType": "S3_FILE",
                        "bundlePath": "../etc/passwd"
                    }]
                }
            }]
        }),
        json!({
            "schemaVersion": 1,
            "sourcePlatform": "drata",
            "apiVersion": "v2",
            "workspace": { "id": 101 },
            "evidence": [{
                "id": 1,
                "name": "Outside files prefix",
                "artifacts": {
                    "data": [{
                        "id": 2,
                        "artifactVersion": 1,
                        "artifactType": "S3_FILE",
                        "bundlePath": "other/report.pdf"
                    }]
                }
            }]
        }),
    ] {
        let bytes = serde_json::to_vec(&bad).unwrap();
        assert!(
            matches!(parse_drata_snapshot(&bytes), Err(ArchiveError::Invalid(_))),
            "expected Invalid for {bad}"
        );
    }

    // Missing drata-snapshot.json
    let missing_json = build_raw_ustar_gz(&[("files/evidence/1/a.txt", b'0', b"hi")]);
    assert!(matches!(
        parse_drata_snapshot(&missing_json),
        Err(ArchiveError::Invalid(_))
    ));

    // Path traversal inside tar
    let traversal = build_raw_ustar_gz(&[
        (DRATA_SNAPSHOT_JSON_NAME, b'0', &valid_json),
        ("../outside.txt", b'0', b"evil"),
    ]);
    assert!(matches!(
        parse_drata_snapshot(&traversal),
        Err(ArchiveError::Invalid(_))
    ));

    // Absolute path inside tar
    let absolute = build_raw_ustar_gz(&[
        (DRATA_SNAPSHOT_JSON_NAME, b'0', &valid_json),
        ("/etc/passwd", b'0', b"evil"),
    ]);
    assert!(matches!(
        parse_drata_snapshot(&absolute),
        Err(ArchiveError::Invalid(_))
    ));

    // Symlink entry inside tar
    let symlink = build_raw_ustar_gz(&[
        (DRATA_SNAPSHOT_JSON_NAME, b'0', &valid_json),
        ("files/evidence/link.pdf", b'2', b""),
    ]);
    assert!(matches!(
        parse_drata_snapshot(&symlink),
        Err(ArchiveError::Invalid(_))
    ));

    // Duplicate path inside tar
    let duplicate = build_raw_ustar_gz(&[
        (DRATA_SNAPSHOT_JSON_NAME, b'0', &valid_json),
        (DRATA_SNAPSHOT_JSON_NAME, b'0', &valid_json),
    ]);
    assert!(matches!(
        parse_drata_snapshot(&duplicate),
        Err(ArchiveError::Invalid(_))
    ));

    // Gzip bomb expanding past MAX_ARCHIVE_TAR_BYTES (16 MiB) — both raw stream and valid tar entry.
    let bomb_tar = vec![0_u8; MAX_ARCHIVE_TAR_BYTES + 4096];
    let bomb_gz = gzip_bytes(&bomb_tar);
    assert_eq!(
        parse_drata_snapshot(&bomb_gz).unwrap_err(),
        ArchiveError::TooLarge
    );
    let oversized_entry = vec![b'A'; MAX_ARCHIVE_TAR_BYTES + 4096];
    let tar_entry_bomb = build_raw_ustar_gz(&[
        (DRATA_SNAPSHOT_JSON_NAME, b'0', &valid_json),
        ("files/evidence/1/bomb.pdf", b'0', &oversized_entry),
    ]);
    assert_eq!(
        parse_drata_snapshot(&tar_entry_bomb).unwrap_err(),
        ArchiveError::TooLarge
    );
}

#[test]
fn handles_multibyte_utf8_artifact_names_without_char_boundary_panics() {
    // "üa" is 3 UTF-8 bytes (`[0xC3, 0xBC, b'a']`); with extension "p", suffix ".p" is 2 bytes,
    // so `len - suffix.len() == 1` falls inside the multi-byte character 'ü'.
    let artifact = DrataEvidenceArtifact {
        id: 42,
        artifact_version: 1,
        artifact_type: "S3_FILE".to_owned(),
        artifact_name: Some("üa".to_owned()),
        extension: Some("p".to_owned()),
        filed_at: None,
        created_at: None,
        archived_at: None,
        bundle_path: None,
        sha256: None,
        size_bytes: None,
    };
    assert_eq!(build_artifact_file_name(&artifact, None), "üa.p");
    assert_eq!(sanitize_bundle_filename(Some("üa"), Some("p"), 42), "üa.p");

    let turkish_pdf = DrataEvidenceArtifact {
        artifact_name: Some("çalışma-raporu.PDF".to_owned()),
        extension: Some("pdf".to_owned()),
        ..artifact.clone()
    };
    assert_eq!(
        build_artifact_file_name(&turkish_pdf, None),
        "çalışma-raporu.PDF"
    );
    assert_eq!(
        sanitize_bundle_filename(Some("çalışma-raporu.PDF"), Some("pdf"), 42),
        "çalışma-raporu.PDF"
    );
}

#[test]
fn matches_drata_shipped_frameworks_strictly_without_substrings_or_legacy_misclassification() {
    assert_eq!(
        match_drata_shipped_framework(Some("SOC_2"), Some("soc-2"), Some("SOC 2")),
        Some(("aicpa-soc2-security", "2017"))
    );
    assert_eq!(
        match_drata_shipped_framework(
            Some("ISO270012022"),
            Some("iso-27001-2022"),
            Some("ISO/IEC 27001:2022"),
        ),
        Some(("iso-iec-27001", "2022"))
    );
    assert_eq!(
        match_drata_shipped_framework(Some("GDPR"), Some("gdpr"), Some("GDPR")),
        Some(("eu-gdpr", "2016-679"))
    );
    // UK_GDPR must match uk-gdpr and NEVER eu-gdpr.
    assert_eq!(
        match_drata_shipped_framework(Some("UK_GDPR"), Some("uk-gdpr"), Some("UK GDPR")),
        Some(("uk-gdpr", "2016-679-uk-2026-09-30"))
    );
    assert_eq!(
        match_drata_shipped_framework(Some("NIS2"), None, None),
        Some(("eu-nis2", "2022-2555-2024-2690"))
    );
    assert_eq!(
        match_drata_shipped_framework(Some("DORA"), None, None),
        Some(("eu-dora", "2022-2554-l2-2024-2025"))
    );
    assert_eq!(
        match_drata_shipped_framework(Some("EU_AI_ACT"), None, None),
        Some(("eu-ai-act", "2024-1689-2026-07-27"))
    );
    assert_eq!(
        match_drata_shipped_framework(Some("EU_CRA"), None, None),
        Some(("eu-cra", "2024-2847"))
    );
    assert_eq!(
        match_drata_shipped_framework(Some("CYBER_ESSENTIALS"), None, None),
        Some(("uk-cyber-essentials", "v3.3"))
    );
    assert_eq!(
        match_drata_shipped_framework(Some("ESSENTIAL_EIGHT"), None, None),
        Some(("au-essential-eight", "2023-11-ism-2026.09.4"))
    );
    assert_eq!(
        match_drata_shipped_framework(Some("KVKK"), None, None),
        Some(("tr-kvkk", "6698-2024"))
    );

    // Drata legacy ISO27001 (2013) MUST stay unmapped even when display name says "ISO/IEC 27001".
    assert_eq!(
        match_drata_shipped_framework(Some("ISO27001"), Some("iso-27001"), Some("ISO/IEC 27001")),
        None
    );
    // Unmapped commercial/custom frameworks must never match by substring.
    assert_eq!(
        match_drata_shipped_framework(Some("HIPAA"), Some("hipaa"), Some("HIPAA")),
        None
    );
    assert_eq!(
        match_drata_shipped_framework(Some("PCI4"), Some("pci-dss-4"), Some("PCI DSS 4.0")),
        None
    );
    assert_eq!(
        match_drata_shipped_framework(Some("CUSTOM"), Some("custom-soc2"), Some("SOC 2")),
        None
    );
}

#[test]
fn plans_recorded_drata_v2_bundle_with_period_filtering_and_strict_no_inferred_pass() {
    let parsed = parse_drata_snapshot(&recorded_drata_v2_bundle()).unwrap();
    let snapshot = empty_workspace_snapshot();
    let member = test_member();
    let limits = DocumentLimits::default();
    let period = Some(MigrationObservationPeriod::Period {
        period_from: NaiveDate::from_ymd_opt(2026, 7, 1).unwrap(),
        period_until: NaiveDate::from_ymd_opt(2026, 10, 1).unwrap(),
    });

    let plan = unwrap_plan(plan_drata_with_snapshot(
        &snapshot,
        &member,
        &limits,
        &parsed,
        &drata_options(period, false),
    ));

    // Preserved counts: 2 controls (501 active + 502 excluded), 1 valid evidence doc + 1 version + 1 pin,
    // 1 BUILDER draft policy + 1 policy-control link, 2 requirement mappings (CC6.1 + A.5.15).
    assert_eq!(plan.counts.controls_created, 2);
    assert_eq!(plan.counts.controls_reused, 0);
    assert_eq!(plan.counts.evidence_documents_created, 1);
    assert_eq!(plan.counts.evidence_versions_created, 1);
    assert_eq!(plan.counts.control_document_pins_created, 1);
    assert_eq!(plan.counts.policies_created, 1);
    assert_eq!(plan.counts.policy_control_links_created, 1);
    assert_eq!(plan.counts.requirement_mappings_created, 2);
    assert_eq!(plan.counts.outside_period_evidence, 2);

    // Control 501 keeps DCF-1002 external_code and matched owner; 502 is excluded with rationale.
    let c501 = plan
        .controls
        .iter()
        .find(|c| c.source_id == DRATA_CTRL_ACCESS_ID.to_string())
        .unwrap();
    assert_eq!(c501.external_code.as_deref(), Some("DCF-1002"));
    assert!(!c501.excluded);
    assert_eq!(c501.owner_member_id, "priya");

    let c502 = plan
        .controls
        .iter()
        .find(|c| c.source_id == DRATA_CTRL_ARCHIVED_ID.to_string())
        .unwrap();
    assert_eq!(c502.external_code.as_deref(), Some("DCF-1099"));
    assert!(c502.excluded);
    assert_eq!(
        c502.applicability_rationale.as_deref(),
        Some("Superseded by SSO zero-trust proxy.")
    );

    // Evidence 701 uses backdated `filedAt` (2026-08-15), NOT `createdAt` (2026-08-20).
    assert_eq!(plan.evidence_documents.len(), 1);
    assert_eq!(
        plan.evidence_documents[0].source_id,
        DRATA_EV_VALID_ID.to_string()
    );
    assert_eq!(
        plan.evidence_documents[0].versions[0].governing_date,
        NaiveDate::from_ymd_opt(2026, 8, 15).unwrap()
    );
    assert_eq!(
        plan.pins[0].evidence_on,
        NaiveDate::from_ymd_opt(2026, 8, 15).unwrap()
    );

    // Missing links include unmapped framework, section, unmapped code, unresolved owner,
    // missing file, skipped policy link, and unmigrated monitoring test links.
    let missing_codes: Vec<&str> = plan
        .missing_links
        .iter()
        .map(|f| f.reason_code.as_str())
        .collect();
    for expected in [
        "unmapped_framework",
        "requirement_is_section",
        "unmapped_requirement_code",
        "unresolved_owner_email",
        "missing_attachment_file",
        "policy_not_imported_for_link",
        "unmigrated_monitoring_test_link",
    ] {
        assert!(
            missing_codes.contains(&expected),
            "expected missing link {expected} in {missing_codes:?}"
        );
    }

    // Unsupported items include multi-owner, control fields, URL artifact, xlsx, oversized PDF,
    // UPLOADED binary policy, and vendor entity.
    let unsupported_codes: Vec<&str> = plan
        .unsupported_items
        .iter()
        .map(|f| f.reason_code.as_str())
        .collect();
    for expected in [
        "multiple_owners_not_supported",
        "unsupported_field",
        "unsupported_artifact_type",
        "unsupported_file_type",
        "file_too_large",
        "binary_only_policy",
        "unsupported_source_entity",
    ] {
        assert!(
            unsupported_codes.contains(&expected),
            "expected unsupported finding {expected} in {unsupported_codes:?}"
        );
    }

    // Strict No-Inferred-Pass: framework isReady, control flags.isReady, PASSED & FAILED monitoring
    // tests, and ACTIVE audit are ALL classified as `NoInferredPass`.
    assert_eq!(plan.counts.provenance_only_items, 5);
    assert!(
        plan.provenance_only_items
            .iter()
            .all(|item| item.category == MigrationFindingCategory::NoInferredPass)
    );
    assert!(plan.provenance_only_items.iter().any(|item| {
        item.source_entity_type == "monitoring_test"
            && item.source_id == DRATA_TEST_PASSED_ID.to_string()
            && item.reason_code == "source_monitoring_test_not_imported"
    }));
    assert!(plan.provenance_only_items.iter().any(|item| {
        item.source_entity_type == "monitoring_test"
            && item.source_id == DRATA_TEST_FAILED_ID.to_string()
    }));
    assert!(plan.provenance_only_items.iter().any(|item| {
        item.source_entity_type == "framework_readiness"
            && item.reason_code == "source_readiness_flag_not_imported"
    }));
    assert!(plan.provenance_only_items.iter().any(|item| {
        item.source_entity_type == "control_readiness"
            && item.reason_code == "source_readiness_flag_not_imported"
    }));
    assert!(plan.provenance_only_items.iter().any(|item| {
        item.source_entity_type == "audit" && item.reason_code == "source_audit_status_not_imported"
    }));

    // All human labels must avoid raw UUIDs and ASCII arrows.
    for item in &plan.preserved_records {
        assert!(!contains_raw_uuid(&item.label), "UUID in {}", item.label);
        assert!(
            !item.label.contains("->") && !item.label.contains("<-"),
            "arrow in {}",
            item.label
        );
    }
    for finding in plan.all_unresolved_findings() {
        assert!(
            !contains_raw_uuid(&finding.source_label),
            "UUID in {}",
            finding.source_label
        );
        assert!(
            !finding.source_label.contains("->") && !finding.source_label.contains("<-"),
            "arrow in {}",
            finding.source_label
        );
    }

    // `include_outside_period_evidence: true` keeps the 2 outside-period artifacts in the plan
    // while still flagging both in `outside_period_evidence`.
    let included_plan = unwrap_plan(plan_drata_with_snapshot(
        &snapshot,
        &member,
        &limits,
        &parsed,
        &drata_options(period, true),
    ));
    assert_eq!(included_plan.counts.evidence_documents_created, 3);
    assert_eq!(included_plan.counts.outside_period_evidence, 2);

    // `AsOf` cutoff `<= 2026-08-15` includes 2026-03-10 and 2026-08-15 while excluding 2026-10-01.
    let as_of = Some(MigrationObservationPeriod::AsOf {
        as_of_on: NaiveDate::from_ymd_opt(2026, 8, 15).unwrap(),
    });
    let as_of_plan = unwrap_plan(plan_drata_with_snapshot(
        &snapshot,
        &member,
        &limits,
        &parsed,
        &drata_options(as_of, false),
    ));
    assert_eq!(as_of_plan.counts.evidence_documents_created, 2);
    assert_eq!(as_of_plan.counts.outside_period_evidence, 1);
}

#[test]
fn plans_expand_truncation_missing_policy_expand_digest_mismatch_and_external_discarded_policies() {
    let valid_pdf = b"%PDF-1.7\n% synthetic\n";
    let bad_digest_path = "files/evidence/1/10_v1_bad-digest.pdf";
    let bad_size_path = "files/evidence/1/11_v1_bad-size.pdf";

    let snapshot_json = json!({
        "schemaVersion": 1,
        "sourcePlatform": "drata",
        "apiVersion": "v2",
        "workspace": { "id": 202, "name": "Truncation Test Workspace" },
        "frameworks": [{
            "id": 10,
            "tag": "SOC_2",
            "name": "SOC 2",
            "requirements": [{
                "id": 1001,
                "code": "CC6.1",
                "controlsTruncated": true,
                "controls": [{ "id": 501 }]
            }]
        }],
        "controls": [{
            "id": 501,
            "code": "DCF-2001",
            "name": "Access control",
            "description": "Access control description.",
            "owners": {
                "data": [{ "id": 1, "email": "priya@northwind.example" }],
                "totalCount": 12
            }
        }],
        "evidence": [{
            "id": 1,
            "name": "Integrity checks",
            "controls": {
                "data": [{ "id": 501 }],
                "totalCount": 12
            },
            "artifacts": {
                "data": [
                    {
                        "id": 10,
                        "artifactVersion": 1,
                        "artifactType": "S3_FILE",
                        "artifactName": "bad-digest",
                        "extension": "pdf",
                        "filedAt": "2026-08-01T00:00:00Z",
                        "bundlePath": bad_digest_path,
                        "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                        "sizeBytes": valid_pdf.len()
                    },
                    {
                        "id": 11,
                        "artifactVersion": 1,
                        "artifactType": "S3_FILE",
                        "artifactName": "bad-size",
                        "extension": "pdf",
                        "filedAt": "2026-08-02T00:00:00Z",
                        "bundlePath": bad_size_path,
                        "sizeBytes": valid_pdf.len() + 42
                    },
                    {
                        "id": 12,
                        "artifactVersion": 1,
                        "artifactType": "S3_FILE",
                        "artifactName": "fetcher-skipped-oversized",
                        "extension": "pdf",
                        "filedAt": "2026-08-03T00:00:00Z",
                        "bundlePath": null,
                        "sizeBytes": evidence_store::MAX_OBJECT_BYTES + 500
                    }
                ],
                "totalCount": 12
            }
        }],
        "policies": [
            {
                "id": 401,
                "name": "External Wiki Policy",
                "controls": [{ "id": 501 }],
                "controlsExpanded": false,
                "versions": [{
                    "id": 4011,
                    "version": 1,
                    "type": "EXTERNAL",
                    "policyVersionStatus": "PUBLISHED"
                }]
            },
            {
                "id": 402,
                "name": "Discarded Draft Policy",
                "controls": [{ "id": 501 }],
                "controlsExpanded": true,
                "versions": [{
                    "id": 4021,
                    "version": 1,
                    "type": "BUILDER",
                    "policyVersionStatus": "DISCARDED",
                    "htmlContent": "<p>Discarded text</p>"
                }]
            }
        ]
    });

    let bundle = build_tar_gz(&[
        (
            DRATA_SNAPSHOT_JSON_NAME,
            &serde_json::to_vec(&snapshot_json).unwrap(),
        ),
        (bad_digest_path, valid_pdf),
        (bad_size_path, valid_pdf),
    ]);
    let parsed = parse_drata_snapshot(&bundle).unwrap();
    let plan = unwrap_plan(plan_drata_with_snapshot(
        &empty_workspace_snapshot(),
        &test_member(),
        &DocumentLimits::default(),
        &parsed,
        &drata_options(None, false),
    ));

    // 4 expand_truncation_detected findings: requirement controls, control owners, evidence controls, evidence artifacts.
    let truncation_count = plan
        .missing_links
        .iter()
        .filter(|f| f.reason_code == "expand_truncation_detected")
        .count();
    assert_eq!(truncation_count, 4);
    assert!(
        plan.missing_links
            .iter()
            .any(|f| f.reason_code == "missing_policy_control_expand")
    );

    let unsupported_codes: Vec<&str> = plan
        .unsupported_items
        .iter()
        .map(|f| f.reason_code.as_str())
        .collect();
    for expected in [
        "attachment_digest_mismatch",
        "attachment_size_mismatch",
        "file_too_large",
        "external_policy_not_supported",
        "discarded_policy_version",
        "multiple_owners_not_supported",
    ] {
        assert!(
            unsupported_codes.contains(&expected),
            "expected {expected} in {unsupported_codes:?}"
        );
    }
}

#[test]
fn plans_idempotent_rerun_reuse_when_prior_links_and_digests_exist() {
    let v1_pdf = b"%PDF-1.7\n% Northwind synthetic Drata Q3 2026 access review sign-off\n";
    let v1_digest = evidence_store::sha256(v1_pdf);
    let v1_date = NaiveDate::from_ymd_opt(2026, 8, 15).unwrap();

    let mut snapshot = empty_workspace_snapshot();
    snapshot.source_links.insert(
        (
            "control".to_owned(),
            DRATA_CTRL_ACCESS_ID.to_string(),
            String::new(),
        ),
        ExistingLinkRow {
            source_entity_type: "control".to_owned(),
            source_id: DRATA_CTRL_ACCESS_ID.to_string(),
            source_version: String::new(),
            target_id: "10".to_owned(),
        },
    );
    snapshot.source_links.insert(
        (
            "evidence_document".to_owned(),
            DRATA_EV_VALID_ID.to_string(),
            String::new(),
        ),
        ExistingLinkRow {
            source_entity_type: "evidence_document".to_owned(),
            source_id: DRATA_EV_VALID_ID.to_string(),
            source_version: String::new(),
            target_id: "20".to_owned(),
        },
    );
    snapshot.source_links.insert(
        (
            "policy".to_owned(),
            DRATA_POLICY_BUILDER_ID.to_string(),
            String::new(),
        ),
        ExistingLinkRow {
            source_entity_type: "policy".to_owned(),
            source_id: DRATA_POLICY_BUILDER_ID.to_string(),
            source_version: String::new(),
            target_id: "30".to_owned(),
        },
    );
    snapshot.document_digests.insert((20, v1_digest.clone()), 1);
    snapshot
        .existing_pins
        .insert((10, 20, v1_digest, v1_date), (40, 1));
    snapshot.existing_policy_links.insert((30, 10), 50);

    let bundle = build_minimal_drata_update_bundle(true);
    let parsed = parse_drata_snapshot(&bundle).unwrap();
    let plan = unwrap_plan(plan_drata_with_snapshot(
        &snapshot,
        &test_member(),
        &DocumentLimits::default(),
        &parsed,
        &drata_options(None, false),
    ));

    assert_eq!(plan.counts.controls_reused, 1);
    assert_eq!(plan.counts.controls_created, 0);
    assert_eq!(plan.counts.evidence_documents_reused, 1);
    assert_eq!(plan.counts.evidence_documents_created, 0);
    assert_eq!(plan.counts.evidence_versions_reused, 1);
    assert_eq!(plan.counts.evidence_versions_created, 1);
    assert_eq!(plan.counts.control_document_pins_reused, 1);
    assert_eq!(plan.counts.control_document_pins_created, 1);
    assert_eq!(plan.counts.policies_reused, 1);
    assert_eq!(plan.counts.policies_created, 0);
    assert_eq!(plan.counts.policy_control_links_reused, 1);
    assert_eq!(plan.counts.policy_control_links_created, 0);

    assert!(plan.preserved_records.iter().any(|item| {
        item.source_entity_type == "evidence_version"
            && item.source_version.as_deref() == Some("1")
            && item.action == MigrationRecordAction::Reuse
    }));
    assert!(plan.preserved_records.iter().any(|item| {
        item.source_entity_type == "evidence_version"
            && item.source_version.as_deref() == Some("2")
            && item.action == MigrationRecordAction::Create
    }));
}

#[derive(Clone)]
struct MockReply {
    status: StatusCode,
    content_type: String,
    body: Vec<u8>,
    headers: Vec<(String, String)>,
}

impl MockReply {
    fn json(status: StatusCode, value: Value) -> Self {
        Self {
            status,
            content_type: "application/json".to_owned(),
            body: serde_json::to_vec(&value).unwrap(),
            headers: Vec::new(),
        }
    }

    fn html(body: &str) -> Self {
        Self {
            status: StatusCode::OK,
            content_type: "text/html".to_owned(),
            body: body.as_bytes().to_vec(),
            headers: Vec::new(),
        }
    }

    fn bytes(content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status: StatusCode::OK,
            content_type: content_type.to_owned(),
            body,
            headers: Vec::new(),
        }
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }
}

#[derive(Default)]
struct MockDrataState {
    expected_token: String,
    routes: HashMap<String, MockReply>,
    observed_methods: Vec<Method>,
    s3_received_auth: bool,
    hit_paths: Vec<String>,
}

async fn mock_drata_handler(
    State(state): State<Arc<Mutex<MockDrataState>>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| uri.path().to_owned());

    let reply = {
        let mut guard = state.lock().unwrap();
        guard.observed_methods.push(method.clone());
        guard.hit_paths.push(path_and_query.clone());

        if uri.path().starts_with("/signed-s3/") {
            if headers.contains_key(header::AUTHORIZATION) {
                guard.s3_received_auth = true;
            }
            guard.routes.get(&path_and_query).cloned()
        } else {
            let expected_header = format!("Bearer {}", guard.expected_token);
            let actual = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if actual != Some(expected_header.as_str()) {
                Some(MockReply::json(
                    StatusCode::UNAUTHORIZED,
                    json!({ "message": "Invalid API key" }),
                ))
            } else {
                guard
                    .routes
                    .get(&path_and_query)
                    .or_else(|| guard.routes.get(uri.path()))
                    .cloned()
            }
        }
    };

    let Some(reply) = reply else {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(json!({ "message": format!("unmocked path {path_and_query}") })),
        )
            .into_response();
    };

    let mut response = (reply.status, reply.body).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, reply.content_type.parse().unwrap());
    for (name, value) in reply.headers {
        response.headers_mut().append(
            header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    response
}

async fn start_mock_drata(
    expected_token: &str,
    routes: HashMap<String, MockReply>,
) -> (String, Arc<Mutex<MockDrataState>>) {
    let state = Arc::new(Mutex::new(MockDrataState {
        expected_token: expected_token.to_owned(),
        routes,
        ..MockDrataState::default()
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = mock_drata_handler.with_state(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });
    (format!("http://{addr}"), state)
}

#[tokio::test]
async fn fetches_paginated_drata_snapshot_from_local_mock_http_server_and_redacts_secrets() {
    let secret_token = "drata_secret_test_token_never_leak_999";
    let signed_secret = "top-secret-amz-sig-999";
    let valid_pdf = b"%PDF-1.7\n% Mock Drata fetched PDF evidence\n".to_vec();

    // Start listener first so signed S3 URLs point at the local mock host.
    let state = Arc::new(Mutex::new(MockDrataState {
        expected_token: secret_token.to_owned(),
        ..MockDrataState::default()
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_origin = format!("http://{}", listener.local_addr().unwrap());
    let base_api = format!("{base_origin}/public/v2");
    let app = mock_drata_handler.with_state(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });

    let signed_valid_url =
        format!("{base_origin}/signed-s3/q3.pdf?X-Amz-Signature={signed_secret}");
    let signed_oversized_url =
        format!("{base_origin}/signed-s3/huge.pdf?X-Amz-Signature={signed_secret}");

    {
        let mut guard = state.lock().unwrap();
        let routes = &mut guard.routes;
        routes.insert(
            "/public/v2/workspaces?size=1".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{ "id": 101, "name": "Northwind Mock Workspace", "primary": true }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/users?size=1".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{ "id": 1, "email": "priya@northwind.example", "firstName": "Priya", "lastName": "Shah" }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/frameworks?size=1&includeTotalCount=true".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{ "id": 10, "tag": "SOC_2", "slug": "soc-2", "name": "SOC 2", "isEnabled": true, "isReady": true }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/frameworks/10/requirements?size=1&includeTotalCount=true"
                .to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{ "id": 1001, "code": "CC6.1", "name": "Logical access controls" }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/frameworks/10/requirements/1001/controls?size=1&includeTotalCount=true".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{ "id": 501, "code": "DCF-1002", "name": "Quarterly access review" }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        // Two paginated pages of controls (page 1 -> cursor "ctrl-p2" -> page 2).
        routes.insert(
            "/public/v2/workspaces/101/controls?size=1&includeTotalCount=true&expand%5B%5D=flags&expand%5B%5D=frameworkTags&expand%5B%5D=topics&expand%5B%5D=owners&expand%5B%5D=requirements&expand%5B%5D=evidenceIds&expand%5B%5D=testIds".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 501,
                        "code": "DCF-1002",
                        "name": "Quarterly access review",
                        "description": "Review production access quarterly.",
                        "owners": {
                            "data": [{ "id": 1, "email": "priya@northwind.example" }],
                            "totalCount": 2
                        },
                        "evidenceIds": { "validExternalEvidenceIds": [701] },
                        "flags": { "isReady": true }
                    }],
                    "pagination": { "nextCursor": "ctrl-p2" }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/controls?size=1&cursor=ctrl-p2&expand%5B%5D=flags&expand%5B%5D=frameworkTags&expand%5B%5D=topics&expand%5B%5D=owners&expand%5B%5D=requirements&expand%5B%5D=evidenceIds&expand%5B%5D=testIds".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 502,
                        "code": "DCF-1099",
                        "name": "Legacy control",
                        "description": "Retired control.",
                        "archivedAt": "2026-04-01T00:00:00Z",
                        "rationale": "Retired."
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        // Companion owners endpoint triggered because control 501 had totalCount=2 > data.len()=1.
        routes.insert(
            "/public/v2/workspaces/101/controls/501/owners?size=1".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{ "id": 1, "email": "priya@northwind.example" }],
                    "pagination": { "nextCursor": "own-p2" }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/controls/501/owners?size=1&cursor=own-p2".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{ "id": 2, "email": "backup@northwind.example" }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/evidence?size=1&expand%5B%5D=owners&expand%5B%5D=artifacts&expand%5B%5D=controls".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 701,
                        "name": "Q3 access review sign-off",
                        "controls": { "data": [{ "id": 501 }], "totalCount": 1 },
                        "createdAt": "2026-08-20T09:00:00Z"
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/evidence/701/artifacts?size=1".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 8001,
                        "artifactVersion": 1,
                        "artifactType": "S3_FILE",
                        "artifactName": "q3-access-review",
                        "extension": "pdf",
                        "filedAt": "2026-08-15T14:30:00Z",
                        "createdAt": "2026-08-20T09:00:00Z",
                        "source": signed_valid_url
                    }],
                    "pagination": { "nextCursor": "art-p2" }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/evidence/701/artifacts?size=1&cursor=art-p2".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 8002,
                        "artifactVersion": 1,
                        "artifactType": "S3_FILE",
                        "artifactName": "huge-export",
                        "extension": "pdf",
                        "filedAt": "2026-08-16T00:00:00Z",
                        "source": signed_oversized_url
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            format!("/signed-s3/q3.pdf?X-Amz-Signature={signed_secret}"),
            MockReply::bytes("application/pdf", valid_pdf.clone()),
        );
        // Oversized artifact (> 8 MiB): fetcher detects Content-Length > MAX_OBJECT_BYTES
        // and skips buffering it while recording its declared size for preview reporting.
        routes.insert(
            format!("/signed-s3/huge.pdf?X-Amz-Signature={signed_secret}"),
            MockReply::bytes(
                "application/pdf",
                vec![b'0'; evidence_store::MAX_OBJECT_BYTES + 100],
            ),
        );
        routes.insert(
            "/public/v2/policies?size=1&includeTotalCount=true&expand%5B%5D=owner&expand%5B%5D=groups"
                .to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 301,
                        "name": "Access Control Policy",
                        "status": "ACTIVE",
                        "currentVersionId": 3011,
                        "owner": { "id": 1, "email": "priya@northwind.example" }
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/policies/301?expand%5B%5D=controls&expand%5B%5D=owner&expand%5B%5D=groups"
                .to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "controls": [{ "id": 501, "code": "DCF-1002" }],
                    "owner": { "id": 1, "email": "priya@northwind.example" },
                    "groups": []
                }),
            ),
        );
        routes.insert(
            "/public/v2/policies/301/policy-versions?size=1&expand%5B%5D=owner".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 3011,
                        "version": 1,
                        "subVersion": 0,
                        "current": true,
                        "type": "BUILDER",
                        "policyVersionStatus": "PUBLISHED",
                        "publishedAt": "2026-08-01T12:00:00Z"
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/policies/301/policy-versions/3011".to_owned(),
            MockReply::html("<h1>Access Control Policy</h1><p>Least privilege enforced.</p>"),
        );
        routes.insert(
            "/public/v2/workspaces/101/monitoring-tests?size=1&includeTotalCount=true&expand%5B%5D=controls&draft=false".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "testId": 9001,
                        "id": 99001,
                        "name": "MFA enforced",
                        "checkResultStatus": "PASSED",
                        "checkStatus": "ENABLED",
                        "testSource": "DRATA",
                        "draft": false,
                        "controls": [{ "id": 501 }]
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/audits?size=1".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": "a1b2c3d4-0000-4000-8000-000000000001",
                        "frameworkType": "SOC_2_TYPE_2",
                        "startDate": "2026-07-01",
                        "endDate": "2026-09-30",
                        "status": "ACTIVE"
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
    }

    let token = DrataToken::new(secret_token).unwrap();
    // Token Debug formatting must NEVER leak raw secret bytes.
    let token_debug = format!("{token:?}");
    assert_eq!(token_debug, "DrataToken(..)");
    assert!(!token_debug.contains(secret_token));

    let config = DrataFetchConfig::with_base_url(&base_api)
        .unwrap()
        .with_page_size(1)
        .unwrap();
    let fetched = fetch_drata_snapshot(&config, &token).await.unwrap();

    // Every single HTTP request must be GET, companion endpoints must be called,
    // and S3 download must NOT receive Drata's Bearer header.
    {
        let guard = state.lock().unwrap();
        assert!(guard.observed_methods.iter().all(|m| *m == Method::GET));
        assert!(
            !guard.s3_received_auth,
            "Drata Bearer token must never be forwarded to signed artifact download URLs"
        );
        for expected_endpoint in [
            "/public/v2/workspaces/101/frameworks/10/requirements/1001/controls",
            "/public/v2/workspaces/101/controls/501/owners",
            "/public/v2/workspaces/101/evidence/701/artifacts",
            "/public/v2/policies/301?expand%5B%5D=controls",
            "/public/v2/policies/301/policy-versions/3011",
        ] {
            assert!(
                guard
                    .hit_paths
                    .iter()
                    .any(|path| path.starts_with(expected_endpoint)),
                "expected companion endpoint {expected_endpoint} to be called; hits: {:?}",
                guard.hit_paths
            );
        }
    }

    assert_eq!(fetched.document.controls.len(), 2);
    assert_eq!(
        fetched.document.controls[0]
            .owners
            .as_ref()
            .unwrap()
            .data
            .len(),
        2
    );
    assert_eq!(fetched.bundled_file_count, 2); // 1 PDF + 1 policy HTML
    assert_eq!(fetched.skipped_oversized_artifacts, 1);

    // Neither the Bearer token nor the signed URL signature may appear anywhere in the snapshot JSON.
    let serialized = serde_json::to_string(&fetched.document).unwrap();
    assert!(!serialized.contains(secret_token));
    assert!(!serialized.contains(signed_secret));

    // Round-trip the fetched `.tar.gz` directly through `parse_drata_snapshot` + `plan_drata_with_snapshot`.
    let parsed = parse_drata_snapshot(&fetched.tar_gz_bytes).unwrap();
    assert_eq!(parsed.archive_digest, fetched.archive_digest);
    let plan = unwrap_plan(plan_drata_with_snapshot(
        &empty_workspace_snapshot(),
        &test_member(),
        &DocumentLimits::default(),
        &parsed,
        &drata_options(None, false),
    ));
    assert_eq!(plan.counts.controls_created, 2);
    assert_eq!(plan.counts.evidence_documents_created, 1);
    assert_eq!(plan.counts.evidence_versions_created, 1);
    assert_eq!(plan.counts.control_document_pins_created, 1);
    assert_eq!(plan.counts.policies_created, 1);
    assert_eq!(plan.counts.policy_control_links_created, 1);
    assert_eq!(plan.counts.requirement_mappings_created, 1);
    // Oversized artifact skipped by fetcher is reported cleanly as `file_too_large`.
    assert!(
        plan.unsupported_items
            .iter()
            .any(|f| f.reason_code == "file_too_large")
    );
    // PASSED monitoring test stays strictly provenance-only (`NoInferredPass`).
    assert!(plan.provenance_only_items.iter().any(|f| {
        f.source_entity_type == "monitoring_test"
            && f.category == MigrationFindingCategory::NoInferredPass
    }));
}

#[tokio::test]
async fn classifies_drata_http_errors_accurately_and_refuses_redirects_and_cursor_loops() {
    let secret = "drata_secret_error_classification_test";
    let token = DrataToken::new(secret).unwrap();

    // Regional URLs and config validation.
    assert_eq!(DrataRegion::Us.base_url(), DRATA_API_BASE_US);
    assert_eq!(DrataRegion::Eu.base_url(), DRATA_API_BASE_EU);
    assert_eq!(DrataRegion::Apac.base_url(), DRATA_API_BASE_APAC);
    assert!(DrataFetchConfig::with_base_url("http://public-api.drata.com/public/v2").is_err());
    assert!(
        DrataFetchConfig::with_base_url("https://user:pass@public-api.drata.com/public/v2")
            .is_err()
    );
    assert!(
        DrataFetchConfig::for_region(DrataRegion::Us)
            .with_page_size(0)
            .is_err()
    );
    assert!(
        DrataFetchConfig::for_region(DrataRegion::Us)
            .with_page_size(501)
            .is_err()
    );
    assert!(
        DrataFetchConfig::for_region(DrataRegion::Us)
            .with_workspace_id(0)
            .is_err()
    );

    type ErrorCase = (MockReply, fn(&DrataFetchError) -> bool);
    let cases: Vec<ErrorCase> = vec![
        // 401 expired credential -> ExpiredCredential (never MissingPermission)
        (
            MockReply::json(
                StatusCode::UNAUTHORIZED,
                json!({ "message": "API token has expired" }),
            ),
            |e| matches!(e, DrataFetchError::ExpiredCredential { .. }),
        ),
        // 401 invalid credential -> InvalidCredential (never MissingPermission)
        (
            MockReply::json(
                StatusCode::UNAUTHORIZED,
                json!({ "message": "Invalid bearer credential" }),
            ),
            |e| matches!(e, DrataFetchError::InvalidCredential { .. }),
        ),
        // 403 missing permission
        (
            MockReply::json(
                StatusCode::FORBIDDEN,
                json!({ "message": "Missing read:workspace scope" }),
            ),
            |e| {
                matches!(
                    e,
                    DrataFetchError::MissingPermission {
                        required_scope: "read:workspace",
                        ip_restricted: false,
                        ..
                    }
                )
            },
        ),
        // 403 IP allowlist restriction
        (
            MockReply::json(
                StatusCode::FORBIDDEN,
                json!({ "message": "Source IP is not on the API key allowlist" }),
            ),
            |e| {
                matches!(
                    e,
                    DrataFetchError::MissingPermission {
                        ip_restricted: true,
                        ..
                    }
                )
            },
        ),
        // 429 rate limit with Retry-After
        (
            MockReply::json(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "message": "Rate limit exceeded" }),
            )
            .with_header("retry-after", "45"),
            |e| {
                matches!(
                    e,
                    DrataFetchError::RateLimited {
                        retry_after_seconds: Some(45),
                        ..
                    }
                )
            },
        ),
        // 503 upstream unavailable
        (
            MockReply::json(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({ "message": "Maintenance" }),
            ),
            |e| matches!(e, DrataFetchError::ProviderUnavailable { status: 503, .. }),
        ),
        // 302 redirect must NOT be followed (prevents Bearer token forwarding)
        (
            MockReply::json(StatusCode::FOUND, json!({}))
                .with_header("location", "https://attacker.example/steal"),
            |e| matches!(e, DrataFetchError::UnexpectedStatus { status: 302, .. }),
        ),
        // Unknown 4xx status never grants permission
        (
            MockReply::json(StatusCode::IM_A_TEAPOT, json!({ "code": "UNKNOWN_CODE" })),
            |e| matches!(e, DrataFetchError::UnexpectedStatus { status: 418, .. }),
        ),
        // Repeated pagination cursor must abort cleanly instead of looping forever
        (
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{ "id": 101, "name": "Loop" }],
                    "pagination": { "nextCursor": "same-cursor" }
                }),
            ),
            |e| {
                matches!(
                    e,
                    DrataFetchError::InvalidResponse {
                        reason: "pagination cursor repeated",
                        ..
                    }
                )
            },
        ),
    ];

    for (reply, check) in cases {
        let mut routes = HashMap::new();
        routes.insert("/public/v2/workspaces".to_owned(), reply);
        let (origin, _) = start_mock_drata(secret, routes).await;
        let config = DrataFetchConfig::with_base_url(&format!("{origin}/public/v2")).unwrap();
        let err = fetch_drata_snapshot(&config, &token).await.unwrap_err();
        assert!(check(&err), "unexpected error classification: {err:?}");
        let rendered = format!("{err} | {err:?}");
        assert!(
            !rendered.contains(secret),
            "error output leaked secret token: {rendered}"
        );
    }
}

async fn start_minimal_mock_drata(
    secret_token: &str,
    artifact_source: impl FnOnce(&str) -> String,
    s3_reply: MockReply,
) -> (String, Arc<Mutex<MockDrataState>>) {
    let state = Arc::new(Mutex::new(MockDrataState {
        expected_token: secret_token.to_owned(),
        ..MockDrataState::default()
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let base_api = format!("http://{addr}/public/v2");
    let app = mock_drata_handler.with_state(state.clone());
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service())
            .await
            .unwrap();
    });

    let signed_path = "/signed-s3/q3.pdf?X-Amz-Signature=top-secret-amz-sig-cli";
    let source_url = artifact_source(&addr);

    {
        let mut guard = state.lock().unwrap();
        let routes = &mut guard.routes;
        routes.insert(
            "/public/v2/workspaces".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 101,
                        "name": "Northwind CLI Workspace",
                        "primary": true
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/users".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 1,
                        "email": "priya@northwind.example",
                        "firstName": "Priya",
                        "lastName": "Shah"
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/frameworks".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({ "data": [], "pagination": { "nextCursor": null } }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/controls".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 501,
                        "code": "DCF-1002",
                        "name": "Quarterly access review",
                        "description": "Review production access quarterly."
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/evidence".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 701,
                        "name": "Q3 access review sign-off",
                        "createdAt": "2026-08-20T09:00:00Z"
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/evidence/701/artifacts".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({
                    "data": [{
                        "id": 8001,
                        "artifactVersion": 1,
                        "artifactType": "S3_FILE",
                        "artifactName": "q3-access-review",
                        "extension": "pdf",
                        "filedAt": "2026-08-15T14:30:00Z",
                        "createdAt": "2026-08-20T09:00:00Z",
                        "source": source_url
                    }],
                    "pagination": { "nextCursor": null }
                }),
            ),
        );
        routes.insert(signed_path.to_owned(), s3_reply);
        routes.insert(
            "/public/v2/policies".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({ "data": [], "pagination": { "nextCursor": null } }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/monitoring-tests".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({ "data": [], "pagination": { "nextCursor": null } }),
            ),
        );
        routes.insert(
            "/public/v2/workspaces/101/audits".to_owned(),
            MockReply::json(
                StatusCode::OK,
                json!({ "data": [], "pagination": { "nextCursor": null } }),
            ),
        );
    }

    (base_api, state)
}

#[test]
fn sanitize_bundle_filename_preserves_extension_for_long_artifact_names() {
    let long_stem = "a".repeat(130);
    let sanitized = sanitize_bundle_filename(Some(&long_stem), Some("pdf"), 42);
    assert!(
        sanitized.chars().count() <= 128,
        "expected <= 128 chars, got {}",
        sanitized.chars().count()
    );
    assert!(
        sanitized.ends_with(".pdf"),
        "expected .pdf extension to survive truncation, got {sanitized}"
    );

    let long_with_ext = format!("{}.PDF", "b".repeat(130));
    let sanitized_with_ext = sanitize_bundle_filename(Some(&long_with_ext), Some("pdf"), 42);
    assert!(sanitized_with_ext.chars().count() <= 128);
    assert!(
        sanitized_with_ext.ends_with(".PDF"),
        "expected existing .PDF extension to survive truncation, got {sanitized_with_ext}"
    );

    let long_utf8 = "ç".repeat(130);
    let sanitized_utf8 = sanitize_bundle_filename(Some(&long_utf8), Some("pdf"), 42);
    assert!(sanitized_utf8.chars().count() <= 128);
    assert!(
        sanitized_utf8.ends_with(".pdf"),
        "expected .pdf extension on multibyte UTF-8 name, got {sanitized_utf8}"
    );
}

#[tokio::test]
async fn rejects_embedded_credentials_and_classifies_artifact_storage_403_distinctly() {
    let secret = "drata_secret_ssrf_and_storage_test_token";
    let token = DrataToken::new(secret).unwrap();

    // 1. Embedded credentials in `source` URL must be rejected before connecting.
    let signed_sig = "top-secret-amz-sig-cli";
    let (cred_api, cred_state) = start_minimal_mock_drata(
        secret,
        |addr| format!("http://user:pass@{addr}/signed-s3/q3.pdf?X-Amz-Signature={signed_sig}"),
        MockReply::bytes("application/pdf", b"%PDF-1.7\n% ok\n".to_vec()),
    )
    .await;
    let cred_config = DrataFetchConfig::with_base_url(&cred_api).unwrap();
    let cred_err = fetch_drata_snapshot(&cred_config, &token)
        .await
        .expect_err("artifact URL with embedded credentials must be rejected");
    assert!(
        matches!(cred_err, DrataFetchError::InvalidResponse { .. }),
        "expected InvalidResponse for embedded credentials, got {cred_err:?}"
    );
    {
        let guard = cred_state.lock().unwrap();
        let hit_s3 = guard.hit_paths.iter().any(|p| p.starts_with("/signed-s3/"));
        assert!(
            !hit_s3,
            "fetcher connected to artifact URL with embedded credentials: {:?}",
            guard.hit_paths
        );
    }

    // 2. S3/storage HTTP 403 must be reported as an artifact-storage failure, NOT `read:evidence`.
    let mut s3_forbidden = MockReply::bytes(
        "application/xml",
        b"<Error><Code>AccessDenied</Code><Message>Request has expired</Message></Error>".to_vec(),
    );
    s3_forbidden.status = StatusCode::FORBIDDEN;
    let (s3_api, _) = start_minimal_mock_drata(
        secret,
        |addr| format!("http://{addr}/signed-s3/q3.pdf?X-Amz-Signature={signed_sig}"),
        s3_forbidden,
    )
    .await;
    let s3_config = DrataFetchConfig::with_base_url(&s3_api).unwrap();
    let s3_err = fetch_drata_snapshot(&s3_config, &token)
        .await
        .expect_err("S3 403 must fail artifact download");
    assert!(
        !matches!(s3_err, DrataFetchError::MissingPermission { .. }),
        "S3 403 must not be classified as Drata MissingPermission: {s3_err:?}"
    );
    let rendered = format!("{s3_err} | {s3_err:?}");
    assert!(
        !rendered.contains("read:evidence"),
        "S3 403 error must not blame Drata read:evidence scope: {rendered}"
    );
    assert!(
        rendered.to_ascii_lowercase().contains("storage"),
        "S3 403 error should identify artifact storage failure: {rendered}"
    );
    assert!(
        rendered.contains("403"),
        "S3 403 error should report HTTP status 403: {rendered}"
    );
    assert!(!rendered.contains("top-secret-amz-sig-cli"));
    assert!(!rendered.contains(secret));
}

#[tokio::test]
async fn run_cli_enforces_help_exit_code_mutual_exclusion_and_owner_only_output() {
    assert_eq!(run_cli(&["--help".to_owned()]).await, 0);
    assert_eq!(run_cli(&["-h".to_owned()]).await, 0);
    assert_eq!(run_cli(&["--unknown-flag".to_owned()]).await, 1);

    let secret = "drata_secret_run_cli_unit_token";
    let (base_api, state) = start_minimal_mock_drata(
        secret,
        |addr| format!("http://{addr}/signed-s3/q3.pdf?X-Amz-Signature=top-secret-amz-sig-cli"),
        MockReply::bytes("application/pdf", b"%PDF-1.7\n% CLI unit PDF\n".to_vec()),
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let token_file = dir.path().join("drata.token");
    std::fs::write(&token_file, format!("{secret}\n")).unwrap();

    // Combining `--region` and `--base-url` must be refused.
    let conflict_out = dir.path().join("conflict.tar.gz");
    let conflict_code = run_cli(&[
        "--region".to_owned(),
        "us".to_owned(),
        "--base-url".to_owned(),
        base_api.clone(),
        "--output".to_owned(),
        conflict_out.display().to_string(),
        "--token-file".to_owned(),
        token_file.display().to_string(),
    ])
    .await;
    assert_eq!(conflict_code, 1);
    assert!(!conflict_out.exists());

    // Valid `--token-file` run writes a parseable `.tar.gz` with owner-only `0600` mode.
    let fresh_out = dir.path().join("fresh.tar.gz");
    let fresh_code = run_cli(&[
        "--base-url".to_owned(),
        base_api.clone(),
        "--output".to_owned(),
        fresh_out.display().to_string(),
        "--token-file".to_owned(),
        token_file.display().to_string(),
    ])
    .await;
    assert_eq!(fresh_code, 0);
    let fresh_bytes = std::fs::read(&fresh_out).unwrap();
    let parsed = parse_drata_snapshot(&fresh_bytes).unwrap();
    assert_eq!(parsed.bundled_files.len(), 1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        assert_eq!(
            std::fs::symlink_metadata(&fresh_out)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // Overwriting an existing `0644` file must tighten mode to `0600`.
        let loose_out = dir.path().join("loose.tar.gz");
        std::fs::write(&loose_out, b"stale-content").unwrap();
        std::fs::set_permissions(&loose_out, std::fs::Permissions::from_mode(0o644)).unwrap();
        let loose_code = run_cli(&[
            "--base-url".to_owned(),
            base_api.clone(),
            "--output".to_owned(),
            loose_out.display().to_string(),
            "--token-file".to_owned(),
            token_file.display().to_string(),
            "--no-artifacts".to_owned(),
        ])
        .await;
        assert_eq!(loose_code, 0);
        assert_eq!(
            std::fs::symlink_metadata(&loose_out)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let parsed_no_art = parse_drata_snapshot(&std::fs::read(&loose_out).unwrap()).unwrap();
        assert!(parsed_no_art.bundled_files.is_empty());

        // Symlink at `--output` must be replaced atomically; target file stays untouched.
        let victim = dir.path().join("victim.txt");
        std::fs::write(&victim, b"untouched-target").unwrap();
        let link_out = dir.path().join("symlink.tar.gz");
        symlink(&victim, &link_out).unwrap();
        let link_code = run_cli(&[
            "--base-url".to_owned(),
            base_api.clone(),
            "--output".to_owned(),
            link_out.display().to_string(),
            "--token-file".to_owned(),
            token_file.display().to_string(),
        ])
        .await;
        assert_eq!(link_code, 0);
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched-target");
        let link_meta = std::fs::symlink_metadata(&link_out).unwrap();
        assert!(link_meta.file_type().is_file());
        assert!(!link_meta.file_type().is_symlink());
        assert_eq!(link_meta.permissions().mode() & 0o777, 0o600);
    }

    // Confirm `--no-artifacts` skipped signed S3 downloads on its run.
    let s3_hits = {
        let guard = state.lock().unwrap();
        guard
            .hit_paths
            .iter()
            .filter(|p| p.starts_with("/signed-s3/"))
            .count()
    };
    #[cfg(unix)]
    assert_eq!(s3_hits, 2);
    #[cfg(not(unix))]
    assert_eq!(s3_hits, 1);

    // Direct `run_cli_with_io` assertions for stdout/stderr separation and `DRATA_API_TOKEN`.
    let mut help_out = Vec::new();
    let mut help_err = Vec::new();
    let help_code = run_cli_with_io(
        &["--help".to_owned()],
        |_| None,
        &mut help_out,
        &mut help_err,
    )
    .await;
    assert_eq!(help_code, 0);
    assert!(help_err.is_empty());
    let help_stdout = String::from_utf8(help_out).unwrap();
    assert!(help_stdout.contains("usage: open-compliance-api fetch-drata-snapshot"));

    let env_out_path = dir.path().join("env-unit.tar.gz");
    let mut env_out = Vec::new();
    let mut env_err = Vec::new();
    let env_code = run_cli_with_io(
        &[
            "--base-url".to_owned(),
            base_api.clone(),
            "--output".to_owned(),
            env_out_path.display().to_string(),
        ],
        |key| (key == DRATA_API_TOKEN_ENV).then(|| secret.to_owned()),
        &mut env_out,
        &mut env_err,
    )
    .await;
    assert_eq!(env_code, 0);
    assert!(env_err.is_empty());
    let summary: Value = serde_json::from_slice(&env_out).unwrap();
    assert_eq!(summary["sourcePlatform"], "drata");
    assert_eq!(summary["workspaceId"], "101");
    assert_eq!(summary["bundledFiles"], 1);

    let wrong_secret = "drata_secret_unit_io_wrong_token";
    let mut fail_out = Vec::new();
    let mut fail_err = Vec::new();
    let fail_code = run_cli_with_io(
        &[
            "--base-url".to_owned(),
            base_api,
            "--output".to_owned(),
            dir.path().join("fail-unit.tar.gz").display().to_string(),
        ],
        |key| (key == DRATA_API_TOKEN_ENV).then(|| wrong_secret.to_owned()),
        &mut fail_out,
        &mut fail_err,
    )
    .await;
    assert_eq!(fail_code, 1);
    assert!(fail_out.is_empty());
    let fail_stderr = String::from_utf8(fail_err).unwrap();
    assert!(!fail_stderr.is_empty());
    assert!(!fail_stderr.contains(wrong_secret));
}
