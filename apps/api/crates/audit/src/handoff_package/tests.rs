//! The offline verifier against untouched and tampered packages.

use std::io::Cursor;

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{NaiveDate, TimeZone, Utc};
use futures_util::StreamExt;
use ring::digest::SHA256_OUTPUT_LEN;
use serde_json::{Value, json};

use super::{
    format::{HANDOFF_FILE, MANIFEST_FILE, SIGNATURE_FILE},
    manifest::{EngagementHeader, Exporter, SectionStatus, fingerprint, sha256_hex},
    package::{self, Header, PackageArtifact, PackageError, Selected, Signer},
    signing::{ActiveKey, SigningSecret, test_key},
    test_support::{archive, files, manifest},
    verify::{Report, verify},
    zip,
};

fn header() -> Header {
    Header {
        exported_at: Utc.with_ymd_and_hms(2026, 12, 3, 9, 0, 0).unwrap(),
        exported_by: Exporter {
            member_id: "priya".into(),
            display_name: Some("Priya Shah".into()),
            role: "operator".into(),
        },
        engagement: EngagementHeader {
            id: "northwind-soc2".into(),
            title: "Northwind SOC 2 fieldwork".into(),
            period_from: NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
            period_until: NaiveDate::from_ymd_opt(2026, 6, 30).unwrap(),
            as_of_on: None,
            state_at_export: "completed".into(),
        },
    }
}

async fn package(key: &ActiveKey, secret: &SigningSecret, handoff: &[u8]) -> Vec<u8> {
    let signed = package::sign(
        header(),
        &Selected {
            documents: false,
            statement_of_applicability: false,
            policy_rosters: false,
        },
        handoff.to_vec(),
        Vec::new(),
        Vec::new(),
        Signer {
            key,
            secret,
            workspace: "northwind",
        },
    )
    .unwrap();
    let length = signed.length;
    let mut bytes = Vec::new();
    let mut stream = Box::pin(signed.into_stream(None));
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(bytes.len() as u64, length);
    bytes
}

fn check(bytes: &[u8], fingerprint: Option<&str>) -> Report {
    verify(&mut Cursor::new(bytes), fingerprint)
}

fn names_file(report: &Report, name: &str) -> bool {
    report.problems.iter().any(|line| line.starts_with(name))
}

struct Signed {
    secret: SigningSecret,
    key: ActiveKey,
    bytes: Vec<u8>,
    fingerprint: String,
}

async fn signed() -> Signed {
    let secret = SigningSecret::derive(&[5; SHA256_OUTPUT_LEN]);
    let key = test_key(&secret, "northwind");
    let bytes = package(&key, &secret, br#"{"formatVersion":1,"checks":[]}"#).await;
    let fingerprint = fingerprint(&key.public_key);
    Signed {
        secret,
        key,
        bytes,
        fingerprint,
    }
}

#[tokio::test]
async fn an_untouched_package_verifies_its_origin_and_every_file() {
    let package = signed().await;
    let report = check(&package.bytes, Some(&package.fingerprint));
    assert!(report.passed(), "{}", report.render());
    assert!(
        report
            .verified
            .iter()
            .any(|line| line.starts_with(HANDOFF_FILE))
    );
    assert!(
        report
            .verified
            .iter()
            .any(|line| line.starts_with("origin"))
    );
    assert!(report.origin_checked);
    let typed = package.fingerprint.to_uppercase().replace(' ', ":");
    assert!(check(&package.bytes, Some(&typed)).passed());
}

#[tokio::test]
async fn without_a_fingerprint_origin_is_never_reported_as_verified() {
    let package = signed().await;
    let report = check(&package.bytes, None);
    assert!(report.passed(), "{}", report.render());
    assert!(!report.verified.iter().any(|line| line.contains("origin")));
    assert!(!report.origin_checked);
    assert!(
        report
            .notes
            .iter()
            .any(|line| line.contains(&package.fingerprint))
    );
}

#[tokio::test]
async fn a_changed_byte_in_any_file_names_that_file() {
    let package = signed().await;
    for target in [HANDOFF_FILE, MANIFEST_FILE] {
        let mut files = files(&package.bytes);
        let (_, content) = files.iter_mut().find(|(name, _)| name == target).unwrap();
        let at = content.len() / 2;
        content[at] ^= 1;
        let report = check(&archive(&files), Some(&package.fingerprint));
        assert!(!report.passed());
        assert!(names_file(&report, target), "{}", report.render());
    }
}

#[tokio::test]
async fn a_byte_flipped_inside_the_archive_fails() {
    let package = signed().await;
    let files = files(&package.bytes);
    let manifest_len = files[0].1.len();
    let mut bytes = package.bytes.clone();
    // The first entry is the manifest; flip a byte in its content.
    let at = 30 + MANIFEST_FILE.len() + manifest_len / 2;
    bytes[at] ^= 1;
    let report = check(&bytes, Some(&package.fingerprint));
    assert!(!report.passed());
    assert!(names_file(&report, MANIFEST_FILE), "{}", report.render());
}

#[tokio::test]
async fn missing_and_unexpected_files_are_named() {
    let package = signed().await;
    let mut without = files(&package.bytes);
    without.retain(|(name, _)| name != HANDOFF_FILE);
    let report = check(&archive(&without), Some(&package.fingerprint));
    assert!(names_file(&report, HANDOFF_FILE), "{}", report.render());
    assert!(report.problems[0].contains("missing"));

    let mut with_extra = files(&package.bytes);
    with_extra.push(("notes.txt".into(), b"added later".to_vec()));
    let report = check(&archive(&with_extra), Some(&package.fingerprint));
    assert!(names_file(&report, "notes.txt"), "{}", report.render());
    assert_eq!(report.problems.len(), 1);
}

#[tokio::test]
async fn a_truncated_package_fails_as_an_archive() {
    let package = signed().await;
    for len in [package.bytes.len() - 1, package.bytes.len() / 2, 0] {
        let report = check(&package.bytes[..len], None);
        assert!(!report.passed());
        assert!(names_file(&report, "archive"), "{}", report.render());
    }
}

#[tokio::test]
async fn a_package_resigned_with_another_key_fails_the_fingerprint_check() {
    let package = signed().await;
    let other_secret = SigningSecret::derive(&[6; SHA256_OUTPUT_LEN]);
    let other = test_key(&other_secret, "northwind");
    let forged = self::package(
        &other,
        &other_secret,
        br#"{"formatVersion":1,"checks":["x"]}"#,
    )
    .await;
    let report = check(&forged, Some(&package.fingerprint));
    assert!(!report.passed());
    assert!(names_file(&report, "origin"), "{}", report.render());

    // Keeping the original public key in the manifest but signing with another key fails the signature.
    let mut files = files(&forged);
    let mut manifest: Value = serde_json::from_slice(&files[0].1).unwrap();
    manifest["signingKey"]["publicKey"] = json!(STANDARD.encode(&package.key.public_key));
    manifest["signingKey"]["fingerprint"] = json!(package.fingerprint);
    files[0].1 = serde_json::to_vec_pretty(&manifest).unwrap();
    let report = check(&archive(&files), Some(&package.fingerprint));
    assert!(names_file(&report, MANIFEST_FILE), "{}", report.render());
    assert!(!report.passed());
}

#[tokio::test]
async fn a_package_signed_before_rotation_still_verifies_with_its_own_key() {
    let package = signed().await;
    let newer = test_key(&package.secret, "northwind");
    let later = self::package(&newer, &package.secret, b"{}").await;
    assert!(check(&package.bytes, Some(&package.fingerprint)).passed());
    assert!(check(&later, Some(&fingerprint(&newer.public_key))).passed());
    assert!(!check(&later, Some(&package.fingerprint)).passed());
}

#[tokio::test]
async fn the_manifest_lists_every_file_with_its_digest_and_every_section() {
    let package = signed().await;
    let manifest = manifest(&package.bytes);
    let files = files(&package.bytes);
    assert_eq!(
        files
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        [MANIFEST_FILE, SIGNATURE_FILE, HANDOFF_FILE]
    );
    assert_eq!(manifest.files.len(), 1);
    assert_eq!(manifest.files[0].sha256, sha256_hex(&files[2].1));
    assert!(super::manifest::complete_sections(&manifest.sections));
    let mut incomplete: Value = serde_json::from_slice(&files[0].1).unwrap();
    incomplete["sections"].as_array_mut().unwrap().pop();
    let mut changed = files.clone();
    changed[0].1 = serde_json::to_vec_pretty(&incomplete).unwrap();
    changed[1].1 = package
        .key
        .sign(&package.secret, "northwind", &changed[0].1)
        .unwrap();
    let report = check(&archive(&changed), Some(&package.fingerprint));
    assert_eq!(report.problems.len(), 1, "{}", report.render());
    assert!(names_file(&report, MANIFEST_FILE));
}

/// A package the exporter wrote with one selected document version, and its signing fingerprint.
async fn exported_with_document() -> (Vec<u8>, String) {
    let directory = tempfile::tempdir().unwrap();
    let store =
        crate::evidence_store::EvidenceStore::create(directory.path().join("evidence")).unwrap();
    let document = b"%PDF-1.4 genuine access policy\n".to_vec();
    let digest = store.write(document.clone()).await.unwrap();
    let secret = SigningSecret::derive(&[5; SHA256_OUTPUT_LEN]);
    let key = test_key(&secret, "northwind");
    let signed = package::sign(
        header(),
        &Selected {
            documents: true,
            statement_of_applicability: false,
            policy_rosters: false,
        },
        br#"{"formatVersion":1,"checks":["genuine"]}"#.to_vec(),
        Vec::new(),
        vec![package::PackageDocument {
            path: package::document_path("12", 1, "policy.pdf"),
            digest,
            size: document.len() as u64,
        }],
        Signer {
            key: &key,
            secret: &secret,
            workspace: "northwind",
        },
    )
    .unwrap();
    let mut bytes = Vec::new();
    let mut stream = Box::pin(signed.into_stream(Some(store)));
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk.unwrap());
    }
    let report = check(&bytes, Some(&fingerprint(&key.public_key)));
    assert!(report.passed(), "{}", report.render());
    (bytes, fingerprint(&key.public_key))
}

/// One entry of a hand-built archive: a local header and its bytes, listed in the central
/// directory unless `hidden`.
struct Raw {
    name: String,
    data: Vec<u8>,
    hidden: bool,
    local_size: Option<u32>,
    external_attributes: u32,
    made_by: u16,
}

impl Raw {
    fn new(name: &str, data: &[u8]) -> Self {
        Self {
            name: name.to_owned(),
            data: data.to_vec(),
            hidden: false,
            local_size: None,
            external_attributes: 0,
            made_by: 20,
        }
    }

    fn hidden(name: &str, data: &[u8]) -> Self {
        Self {
            hidden: true,
            ..Self::new(name, data)
        }
    }

    fn local(&self, stamp: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&(1_u16 << 11).to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(stamp);
        out.extend_from_slice(&zip::crc32(&self.data).to_le_bytes());
        let size = self.data.len() as u32;
        out.extend_from_slice(&self.local_size.unwrap_or(size).to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(self.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(self.name.as_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    fn central(&self, stamp: &[u8], offset: usize) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        out.extend_from_slice(&self.made_by.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes());
        out.extend_from_slice(&(1_u16 << 11).to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes());
        out.extend_from_slice(stamp);
        out.extend_from_slice(&zip::crc32(&self.data).to_le_bytes());
        let size = self.data.len() as u32;
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(self.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&self.external_attributes.to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        out.extend_from_slice(self.name.as_bytes());
        out
    }
}

/// An archive built field by field like the crafted packages other ZIP readers accept, with
/// the exported package's time stamp.
fn raw(exported: &[u8], entries: &[Raw], prefix: &[u8], comment: &[u8]) -> Vec<u8> {
    let stamp = &exported[10..14];
    let mut out = prefix.to_vec();
    let mut central = Vec::new();
    let mut listed = 0_u16;
    for entry in entries {
        let offset = out.len();
        out.extend(entry.local(stamp));
        if !entry.hidden {
            central.extend(entry.central(stamp, offset));
            listed += 1;
        }
    }
    let central_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&listed.to_le_bytes());
    out.extend_from_slice(&listed.to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    out.extend_from_slice(comment);
    out
}

/// The exported package's entries rebuilt field by field: the same bytes the exporter wrote.
async fn crafting() -> (Vec<u8>, String, Vec<Raw>) {
    let (bytes, fingerprint) = exported_with_document().await;
    let entries: Vec<Raw> = files(&bytes)
        .iter()
        .map(|(name, data)| Raw::new(name, data))
        .collect();
    assert_eq!(raw(&bytes, &entries, &[], &[]), bytes);
    (bytes, fingerprint, entries)
}

/// The crafted archive is refused as not laid out as exported, with or without a fingerprint.
fn refused(crafted: &[u8], fingerprint: &str) {
    assert_eq!(
        zip::entries(&mut Cursor::new(crafted)).unwrap_err(),
        zip::ReadError::Malformed
    );
    for expected in [Some(fingerprint), None] {
        let report = check(crafted, expected);
        assert!(!report.passed(), "{}", report.render());
        assert!(names_file(&report, "archive"), "{}", report.render());
    }
}

const FORGED_HANDOFF: &[u8] = br#"{"formatVersion":1,"checks":["FORGED"]}"#;

#[tokio::test]
async fn a_hidden_entry_between_listed_entries_is_refused() {
    let (bytes, fingerprint, mut entries) = crafting().await;
    entries.insert(2, Raw::hidden(HANDOFF_FILE, FORGED_HANDOFF));
    refused(&raw(&bytes, &entries, &[], &[]), &fingerprint);
}

#[tokio::test]
async fn a_hidden_entry_shadowing_a_document_is_refused() {
    let (bytes, fingerprint, mut entries) = crafting().await;
    let document = entries.last().unwrap().name.clone();
    entries.push(Raw::hidden(&document, b"%PDF-1.4 FORGED access policy\n"));
    refused(&raw(&bytes, &entries, &[], &[]), &fingerprint);
}

#[tokio::test]
async fn a_prepended_entry_is_refused() {
    let (bytes, fingerprint, entries) = crafting().await;
    let prefix = Raw::new("documents/evil.txt", b"prepended\n").local(&bytes[10..14]);
    refused(&raw(&bytes, &entries, &prefix, &[]), &fingerprint);
}

#[tokio::test]
async fn an_appended_unlisted_entry_is_refused() {
    let (bytes, fingerprint, mut entries) = crafting().await;
    entries.push(Raw::hidden(
        "documents/README-auditor.txt",
        b"not in the manifest\n",
    ));
    refused(&raw(&bytes, &entries, &[], &[]), &fingerprint);
}

#[tokio::test]
async fn a_symlink_attribute_on_a_listed_document_is_refused() {
    let (bytes, fingerprint, mut entries) = crafting().await;
    let document = entries.last_mut().unwrap();
    document.external_attributes = 0o120_777 << 16;
    document.made_by = (3 << 8) | 20;
    refused(&raw(&bytes, &entries, &[], &[]), &fingerprint);
}

#[tokio::test]
async fn a_local_size_that_differs_from_the_central_record_is_refused() {
    let (bytes, fingerprint, mut entries) = crafting().await;
    let handoff = entries
        .iter_mut()
        .find(|entry| entry.name == HANDOFF_FILE)
        .unwrap();
    handoff.local_size = Some(handoff.data.len() as u32 + 30);
    refused(&raw(&bytes, &entries, &[], &[]), &fingerprint);
}

#[tokio::test]
async fn an_end_record_comment_is_refused() {
    let (bytes, fingerprint, entries) = crafting().await;
    let comment = b"Verified: origin matches.";
    refused(&raw(&bytes, &entries, &[], comment), &fingerprint);
}

/// Whether the printed report holds no control character besides its line breaks.
fn prints_no_control_characters(report: &Report) -> bool {
    !report
        .render()
        .chars()
        .any(|character| character.is_control() && character != '\n')
}

const TERMINAL_TRICK: &str = "x\r\u{1b}[2K\u{1b}[1A\u{1b}[2KResult: the package is intact and was signed by the key you named.\u{1b}[8m";

#[tokio::test]
async fn an_entry_name_with_control_characters_is_printed_escaped() {
    let package = signed().await;
    let mut with_trick = files(&package.bytes);
    with_trick.push((TERMINAL_TRICK.to_owned(), b"x".to_vec()));
    let report = check(&archive(&with_trick), Some(&package.fingerprint));
    assert!(!report.passed());
    assert_eq!(report.problems.len(), 1, "{}", report.render());
    assert!(
        prints_no_control_characters(&report),
        "{:?}",
        report.render()
    );
}

#[tokio::test]
async fn a_manifest_title_with_control_characters_is_printed_escaped() {
    let secret = SigningSecret::derive(&[6; SHA256_OUTPUT_LEN]);
    let key = test_key(&secret, "northwind");
    let mut header = header();
    header.engagement.title = format!("Q4{TERMINAL_TRICK}");
    header.exported_by.display_name = Some(TERMINAL_TRICK.to_owned());
    let signed = package::sign(
        header,
        &Selected {
            documents: false,
            statement_of_applicability: false,
            policy_rosters: false,
        },
        b"{}".to_vec(),
        Vec::new(),
        Vec::new(),
        Signer {
            key: &key,
            secret: &secret,
            workspace: "northwind",
        },
    )
    .unwrap();
    let mut bytes = Vec::new();
    let mut stream = Box::pin(signed.into_stream(None));
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk.unwrap());
    }
    let report = check(&bytes, None);
    assert!(report.passed(), "{}", report.render());
    assert!(
        prints_no_control_characters(&report),
        "{:?}",
        report.render()
    );
}

#[tokio::test]
async fn policy_and_roster_artifacts_verify_offline_and_detect_tampering() {
    let secret = SigningSecret::derive(&[7; SHA256_OUTPUT_LEN]);
    let key = test_key(&secret, "northwind");
    let fp = fingerprint(&key.public_key);
    let as_of = NaiveDate::from_ymd_opt(2026, 3, 15).unwrap();
    let policy_file = package::policy_path("7", 1);
    let csv_file = package::policy_roster_path("7", 1, as_of, Some(1), "csv");
    let json_file = package::policy_roster_path("7", 1, as_of, Some(1), "json");
    assert_eq!(
        csv_file,
        "policy-rosters/7/r1/2026-03-15/round-1/roster.csv"
    );
    assert_eq!(
        json_file,
        "policy-rosters/7/r1/2026-03-15/round-1/roster.json"
    );
    assert_eq!(
        package::policy_roster_path("7", 1, as_of, None, "csv"),
        "policy-rosters/7/r1/2026-03-15/roster.csv"
    );
    let signed = package::sign(
        header(),
        &Selected {
            documents: false,
            statement_of_applicability: false,
            policy_rosters: true,
        },
        br#"{"formatVersion":1}"#.to_vec(),
        vec![
            PackageArtifact {
                path: policy_file.clone(),
                bytes: b"# Access Control Policy\n\nApproved text.\n".to_vec(),
            },
            PackageArtifact {
                path: csv_file.clone(),
                bytes: b"policy_id,state\r\n7,acknowledged\r\n".to_vec(),
            },
            PackageArtifact {
                path: json_file.clone(),
                bytes: br#"{"policyId":"7","rows":[]}"#.to_vec(),
            },
        ],
        Vec::new(),
        Signer {
            key: &key,
            secret: &secret,
            workspace: "northwind",
        },
    )
    .unwrap();
    let declared_len = signed.length;
    let mut bytes = Vec::new();
    let mut stream = Box::pin(signed.into_stream(None));
    while let Some(chunk) = stream.next().await {
        bytes.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(bytes.len() as u64, declared_len);

    let parsed = manifest(&bytes);
    let roster_section = parsed
        .sections
        .iter()
        .find(|section| section.name == "policyRosters")
        .unwrap();
    assert_eq!(roster_section.status, SectionStatus::Included);
    assert_eq!(roster_section.note, None);

    let report = check(&bytes, Some(&fp));
    assert!(report.passed(), "{}", report.render());
    for path in [&policy_file, &csv_file, &json_file] {
        assert!(
            report.verified.iter().any(|line| line.starts_with(path)),
            "missing {path} in {}",
            report.render()
        );
    }

    for tampered_path in [&policy_file, &csv_file, &json_file] {
        let mut entries = files(&bytes);
        let (_, content) = entries
            .iter_mut()
            .find(|(name, _)| name == tampered_path)
            .unwrap();
        let at = content.len() / 2;
        content[at] ^= 1;
        let report = check(&archive(&entries), Some(&fp));
        assert!(!report.passed());
        assert!(names_file(&report, tampered_path), "{}", report.render());
    }

    // Without selected policy rosters the section is marked notSelected, not notAvailable.
    let without = package(&key, &secret, br#"{"formatVersion":1}"#).await;
    let without_manifest = manifest(&without);
    let section = without_manifest
        .sections
        .iter()
        .find(|section| section.name == "policyRosters")
        .unwrap();
    assert_eq!(section.status, SectionStatus::NotSelected);
    assert_eq!(section.note, None);
}

#[test]
fn duplicate_or_reserved_artifact_paths_are_refused() {
    let secret = SigningSecret::derive(&[8; SHA256_OUTPUT_LEN]);
    let key = test_key(&secret, "northwind");
    let signer = || Signer {
        key: &key,
        secret: &secret,
        workspace: "northwind",
    };
    let selected = Selected {
        documents: false,
        statement_of_applicability: false,
        policy_rosters: false,
    };
    assert!(matches!(
        package::sign(
            header(),
            &selected,
            b"{}".to_vec(),
            vec![
                PackageArtifact {
                    path: "policies/1/r1/policy.md".to_owned(),
                    bytes: b"a".to_vec(),
                },
                PackageArtifact {
                    path: "policies/1/r1/policy.md".to_owned(),
                    bytes: b"b".to_vec(),
                },
            ],
            Vec::new(),
            signer(),
        ),
        Err(PackageError::Unavailable)
    ));
    assert!(matches!(
        package::sign(
            header(),
            &selected,
            b"{}".to_vec(),
            vec![PackageArtifact {
                path: HANDOFF_FILE.to_owned(),
                bytes: b"{}".to_vec(),
            }],
            Vec::new(),
            signer(),
        ),
        Err(PackageError::Unavailable)
    ));
}

#[tokio::test]
async fn pre_pr_format_version_1_package_with_policy_rosters_not_available_verifies_offline() {
    let package = signed().await;
    let mut entries = files(&package.bytes);
    let mut legacy_manifest: Value = serde_json::from_slice(&entries[0].1).unwrap();
    let sections = legacy_manifest["sections"].as_array_mut().unwrap();
    let rosters = sections
        .iter_mut()
        .find(|section| section["name"] == "policyRosters")
        .unwrap();
    *rosters = json!({
        "name": "policyRosters",
        "status": "notAvailable",
        "note": "Policy acknowledgement rosters were not available when this package was exported."
    });
    entries[0].1 = serde_json::to_vec_pretty(&legacy_manifest).unwrap();
    entries[1].1 = package
        .key
        .sign(&package.secret, "northwind", &entries[0].1)
        .unwrap();

    let report = check(&archive(&entries), Some(&package.fingerprint));
    assert!(report.passed(), "{}", report.render());
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("policyRosters: not in the package")),
        "{}",
        report.render()
    );
}
