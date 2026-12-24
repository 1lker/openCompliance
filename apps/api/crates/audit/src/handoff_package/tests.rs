//! The offline verifier against untouched and tampered packages.

use std::io::Cursor;

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{NaiveDate, TimeZone, Utc};
use futures_util::StreamExt;
use ring::digest::SHA256_OUTPUT_LEN;
use serde_json::{Value, json};

use super::{
    format::{HANDOFF_FILE, MANIFEST_FILE, ML_SIGNATURE_FILE, SIGNATURE_FILE},
    manifest::{EngagementHeader, Exporter, SectionStatus, fingerprint, sha256_hex},
    package::{self, Header, PackageArtifact, PackageError, Selected, Signer},
    signing::{ActiveKey, SigningSecret, test_key},
    test_support::{archive, files, manifest},
    verify::{self, Report, verify},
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
            redacted: false,
            policy_rosters: false,
            populations: false,
            requests: false,
            withheld_feedback_attachments: 0,
            not_included_note: None,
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
    assert_eq!(
        report.render().lines().last(),
        Some(
            "Result: the package is intact. Only the Ed25519 signature was verified against a named key. The ML-DSA-65 key was not checked against a fingerprint."
        )
    );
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
    for target in [SIGNATURE_FILE, ML_SIGNATURE_FILE] {
        let mut damaged = files(&package.bytes);
        damaged
            .iter_mut()
            .find(|(name, _)| name == target)
            .unwrap()
            .1[0] ^= 1;
        let report = check(&archive(&damaged), Some(&package.fingerprint));
        assert!(!report.passed() && !report.origin_checked);
        assert!(
            report.problems.iter().any(|line| line.contains(target)),
            "{}",
            report.render()
        );

        let mut missing = files(&package.bytes);
        missing.retain(|(name, _)| name != target);
        let report = check(&archive(&missing), None);
        assert!(
            !report.passed() && names_file(&report, target),
            "{}",
            report.render()
        );
    }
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

/// A package file that counts the bytes the verifier reads from it.
struct Counted {
    file: Cursor<Vec<u8>>,
    read: u64,
}

impl std::io::Read for Counted {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = std::io::Read::read(&mut self.file, buffer)?;
        self.read += read as u64;
        Ok(read)
    }
}

impl std::io::Seek for Counted {
    fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
        std::io::Seek::seek(&mut self.file, position)
    }
}

#[tokio::test]
async fn an_oversized_manifest_or_handoff_is_refused_before_it_is_read() {
    let limit = crate::audit_engagement::handoff::MAX_DOWNLOAD_BYTES;
    let package = signed().await;
    for name in [MANIFEST_FILE, HANDOFF_FILE] {
        let mut oversized = files(&package.bytes);
        for (file, bytes) in &mut oversized {
            if file == name {
                *bytes = vec![b' '; limit + 1];
            }
        }
        let mut file = Counted {
            file: Cursor::new(archive(&oversized)),
            read: 0,
        };
        let report = verify(&mut file, Some(&package.fingerprint));
        assert!(names_file(&report, name), "{}", report.render());
        assert!(
            file.read < limit as u64,
            "{name} was read ({} bytes) before it was refused",
            file.read
        );
    }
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
        [
            MANIFEST_FILE,
            SIGNATURE_FILE,
            ML_SIGNATURE_FILE,
            HANDOFF_FILE
        ]
    );
    assert_eq!(manifest.format_version, 2);
    let ml = manifest.ml_dsa_signing_key.unwrap().fingerprint;
    let pinned = |bytes: &[u8], pin: &str| {
        verify::verify_with_pins(
            &mut Cursor::new(bytes),
            Some(&package.fingerprint),
            Some(pin),
        )
    };
    let both = pinned(&package.bytes, &ml);
    assert!(both.passed());
    assert!(
        !both
            .render()
            .lines()
            .last()
            .unwrap()
            .contains("not checked")
    );
    assert!(!pinned(&package.bytes, &package.fingerprint).passed());

    // Even a fresh Ed25519 signature cannot authorize a mixed version.
    let mut legacy = files.clone();
    let mut header: Value = serde_json::from_slice(&legacy[0].1).unwrap();
    header["formatVersion"] = json!(1);
    legacy[0].1 = serde_json::to_vec_pretty(&header).unwrap();
    legacy[1].1 = package
        .key
        .sign(&package.secret, "northwind", &legacy[0].1)
        .unwrap();
    assert!(!check(&archive(&legacy), None).passed());
    legacy.remove(2);
    assert!(!check(&archive(&legacy), None).passed());
    header.as_object_mut().unwrap().remove("mlDsaSigningKey");
    legacy[0].1 = serde_json::to_vec_pretty(&header).unwrap();
    assert!(!check(&archive(&legacy), None).passed());
    legacy[1].1 = package
        .key
        .sign(&package.secret, "northwind", &legacy[0].1)
        .unwrap();
    let original = check(&archive(&legacy), Some(&package.fingerprint));
    assert!(original.passed());
    assert!(!original.render().contains("ML-DSA"));
    assert!(!pinned(&archive(&legacy), &ml).passed());
    assert_eq!(manifest.files.len(), 1);
    assert_eq!(manifest.files[0].sha256, sha256_hex(&files[3].1));
    assert!(super::manifest::complete_sections(&manifest.sections));
    let mut incomplete: Value = serde_json::from_slice(&files[0].1).unwrap();
    incomplete["sections"].as_array_mut().unwrap().pop();
    let mut changed = files.clone();
    changed[0].1 = serde_json::to_vec_pretty(&incomplete).unwrap();
    changed[2].1 = package
        .key
        .sign_ml_dsa(&package.secret, "northwind", &changed[0].1)
        .unwrap();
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
            redacted: false,
            policy_rosters: false,
            populations: false,
            requests: false,
            withheld_feedback_attachments: 0,
            not_included_note: None,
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
            redacted: false,
            policy_rosters: false,
            populations: false,
            requests: false,
            withheld_feedback_attachments: 0,
            not_included_note: None,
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
async fn pre_redaction_manifest_with_redaction_not_available_still_verifies() {
    let package = signed().await;
    let mut entries = files(&package.bytes);
    let mut manifest_json: Value = serde_json::from_slice(&entries[0].1).unwrap();
    let redaction = manifest_json["sections"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|section| section["name"] == "redaction")
        .unwrap();
    redaction["status"] = json!("notAvailable");
    redaction["note"] = json!("The product cannot redact records yet.");
    entries[0].1 = serde_json::to_vec_pretty(&manifest_json).unwrap();
    entries[2].1 = package
        .key
        .sign_ml_dsa(&package.secret, "northwind", &entries[0].1)
        .unwrap();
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
            .any(|line| line.starts_with("redaction: not in the package.")),
        "{}",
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
            redacted: false,
            policy_rosters: true,
            populations: false,
            requests: false,
            withheld_feedback_attachments: 0,
            not_included_note: None,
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
        redacted: false,
        policy_rosters: false,
        populations: false,
        requests: false,
        withheld_feedback_attachments: 0,
        not_included_note: None,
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
async fn legacy_signed_package_with_report_recorded_by_active_still_verifies() {
    let secret = SigningSecret::derive(&[9; SHA256_OUTPUT_LEN]);
    let key = test_key(&secret, "northwind");
    let fp = fingerprint(&key.public_key);
    let legacy_handoff_json = json!({
        "formatVersion": 1,
        "checks": [],
        "reports": [
            {
                "id": "report-1",
                "findingId": "finding-1",
                "revisionNumber": 1,
                "recordedByMemberId": "tester-active",
                "assessedOn": "2026-01-10",
                "recordedAt": "2026-01-10T12:00:00Z",
                "documentReference": "fixture-1.pdf",
                "documentDigest": format!("sha256:{}", "a".repeat(64)),
                "summary": "Synthetic report recorded by an active member",
                "outcome": "finding_confirmed",
                "recordedBy": {
                    "id": "tester-active",
                    "displayName": "Samira Patel",
                    "active": true
                }
            },
            {
                "id": "report-2",
                "findingId": "finding-1",
                "revisionNumber": 2,
                "recordedByMemberId": "tester-former",
                "assessedOn": "2026-01-15",
                "recordedAt": "2026-01-15T12:00:00Z",
                "documentReference": "fixture-2.pdf",
                "documentDigest": format!("sha256:{}", "b".repeat(64)),
                "summary": "Synthetic report recorded by a former member",
                "outcome": "still_open",
                "recordedBy": {
                    "id": "tester-former",
                    "displayName": "Jordan Rivera",
                    "active": false
                }
            }
        ]
    });
    let legacy_handoff = serde_json::to_vec(&legacy_handoff_json).unwrap();
    let bytes = package(&key, &secret, &legacy_handoff).await;

    let report = check(&bytes, Some(&fp));
    assert!(report.passed(), "{}", report.render());
    assert!(report.origin_checked, "{}", report.render());

    let active_recorder = legacy_handoff_json["reports"][0]["recordedBy"].clone();
    assert_eq!(
        serde_json::from_value::<crate::people::PersonRef>(active_recorder).unwrap(),
        crate::people::PersonRef {
            id: "tester-active".to_owned(),
            display_name: "Samira Patel".to_owned(),
            active: Some(true),
            can_open: None,
        }
    );
    let former_recorder = legacy_handoff_json["reports"][1]["recordedBy"].clone();
    assert_eq!(
        serde_json::from_value::<crate::people::PersonRef>(former_recorder).unwrap(),
        crate::people::PersonRef {
            id: "tester-former".to_owned(),
            display_name: "Jordan Rivera".to_owned(),
            active: Some(false),
            can_open: None,
        }
    );
    let current_recorder = json!({
        "id": "tester-active",
        "displayName": "Samira Patel"
    });
    assert_eq!(
        serde_json::from_value::<crate::people::PersonRef>(current_recorder).unwrap(),
        crate::people::PersonRef {
            id: "tester-active".to_owned(),
            display_name: "Samira Patel".to_owned(),
            active: None,
            can_open: None,
        }
    );
}

async fn signed_redacted_package() -> (Vec<u8>, String, ActiveKey, SigningSecret, String) {
    let directory = tempfile::tempdir().unwrap();
    let store =
        crate::evidence_store::EvidenceStore::create(directory.path().join("evidence")).unwrap();
    let original_doc = b"%PDF-1.4 original policy with alice@example.com\n";
    let redacted_doc = b"%PDF-1.4 redacted policy with [REDACTED]\n".to_vec();
    let original_doc_digest = format!("sha256:{}", sha256_hex(original_doc));
    let redacted_doc_hex = store.write(redacted_doc.clone()).await.unwrap();
    let redacted_doc_digest = format!("sha256:{redacted_doc_hex}");
    let doc_path = package::document_path("12", 1, "policy-redacted.pdf");

    let original_check = json!({
        "id": "gh-pr-42",
        "status": "passed",
        "rule": "change-approval",
        "checkedAt": "2026-01-10T00:00:00Z",
        "repository": "northwind/payroll",
        "observations": [{ "id": "obs-1", "detail": "alice@example.com" }]
    });
    let original_check_digest =
        crate::evidence_retention::types::canonical_sha256_prefixed(&original_check);
    let (redacted_check, changed) = crate::evidence_retention::redactions::redact_check_payload(
        &original_check,
        &["repository".to_owned(), "observations.detail".to_owned()],
    );
    assert!(changed);
    let redacted_check_digest =
        crate::evidence_retention::types::canonical_sha256_prefixed(&redacted_check);

    let handoff = json!({
        "formatVersion": 1,
        "restrictedExportClasses": ["document_versions", "check_receipts"],
        "redactions": [
            {
                "targetKind": "document_version",
                "recordId": "12:v1",
                "originalDigest": original_doc_digest,
                "redactedDigest": redacted_doc_digest,
                "redactedFields": ["email"],
                "file": doc_path,
                "reason": "Remove personal email before sharing"
            },
            {
                "targetKind": "check_receipt",
                "recordId": "gh-pr-42",
                "originalDigest": original_check_digest,
                "redactedDigest": redacted_check_digest,
                "redactedFields": ["repository", "observations.detail"],
                "reason": "Hide repository and author details"
            }
        ],
        "documentVersions": [
            {
                "documentId": "12",
                "version": 1,
                "digest": redacted_doc_digest,
                "originalDigest": original_doc_digest,
                "redacted": true,
                "redactedDigest": redacted_doc_digest,
                "redactedFields": ["email"],
                "file": doc_path
            }
        ],
        "checks": [
            {
                "checkId": "gh-pr-42",
                "evidenceRevisionDigest": redacted_check_digest,
                "evidence": redacted_check,
                "captureDigest": null,
                "redacted": true,
                "originalDigest": original_check_digest,
                "redactedDigest": redacted_check_digest,
                "redactedFields": ["repository", "observations.detail"]
            }
        ]
    });

    let secret = SigningSecret::derive(&[7; SHA256_OUTPUT_LEN]);
    let key = test_key(&secret, "northwind");
    let signed = package::sign(
        header(),
        &Selected {
            documents: true,
            statement_of_applicability: false,
            redacted: true,
            policy_rosters: false,
            populations: false,
            requests: false,
            withheld_feedback_attachments: 0,
            not_included_note: None,
        },
        serde_json::to_vec(&handoff).unwrap(),
        Vec::new(),
        vec![package::PackageDocument {
            path: doc_path.clone(),
            digest: redacted_doc_hex,
            size: redacted_doc.len() as u64,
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
    let fp = fingerprint(&key.public_key);
    (bytes, fp, key, secret, doc_path)
}

fn resign_handoff(
    original_bytes: &[u8],
    key: &ActiveKey,
    secret: &SigningSecret,
    mutate: impl FnOnce(&mut Value),
) -> Vec<u8> {
    let mut entries = files(original_bytes);
    let mut handoff: Value = serde_json::from_slice(&entries[3].1).unwrap();
    mutate(&mut handoff);
    let new_handoff = serde_json::to_vec(&handoff).unwrap();
    let mut manifest_json: Value = serde_json::from_slice(&entries[0].1).unwrap();
    let handoff_entry = manifest_json["files"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|file| file["path"] == HANDOFF_FILE)
        .unwrap();
    handoff_entry["size"] = json!(new_handoff.len() as u64);
    handoff_entry["sha256"] = json!(sha256_hex(&new_handoff));
    entries[0].1 = serde_json::to_vec_pretty(&manifest_json).unwrap();
    entries[2].1 = key.sign_ml_dsa(secret, "northwind", &entries[0].1).unwrap();
    entries[1].1 = key.sign(secret, "northwind", &entries[0].1).unwrap();
    entries[3].1 = new_handoff;
    archive(&entries)
}

#[tokio::test]
async fn redacted_package_with_document_and_check_verifies_offline() {
    let (bytes, fp, _, _, _) = signed_redacted_package().await;
    let report = check(&bytes, Some(&fp));
    assert!(report.passed(), "{}", report.render());
    assert!(
        report
            .verified
            .iter()
            .any(|line| line.contains("redaction: 2 redacted derivative(s) verified")),
        "{}",
        report.render()
    );
}

#[tokio::test]
async fn tampered_redacted_check_payload_fails_even_when_resigned() {
    let (bytes, fp, key, secret, _) = signed_redacted_package().await;
    let tampered = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["checks"][0]["evidence"]["repository"] = json!("forged/repo");
    });
    let report = check(&tampered, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("gh-pr-42") && line.contains("redactedDigest")),
        "{}",
        report.render()
    );
}

#[tokio::test]
async fn tampered_redaction_digest_links_and_empty_ledgers_are_rejected() {
    let (bytes, fp, key, secret, _) = signed_redacted_package().await;

    // Unchanged digest (redactedDigest == originalDigest) must fail.
    let same_digest = resign_handoff(&bytes, &key, &secret, |handoff| {
        let orig = handoff["redactions"][0]["originalDigest"].clone();
        handoff["redactions"][0]["redactedDigest"] = orig;
    });
    assert!(!check(&same_digest, Some(&fp)).passed());

    // Empty redactedFields must fail.
    let empty_fields = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["redactions"][0]["redactedFields"] = json!([]);
    });
    assert!(!check(&empty_fields, Some(&fp)).passed());

    // Manifest claims redaction included but handoff.json lists no redactions.
    let empty_ledger = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["redactions"] = json!([]);
    });
    assert!(!check(&empty_ledger, Some(&fp)).passed());
}

fn resign_package(
    original_bytes: &[u8],
    key: &ActiveKey,
    secret: &SigningSecret,
    mutate: impl FnOnce(&mut Value, &mut Value),
) -> Vec<u8> {
    let mut entries = files(original_bytes);
    let mut manifest_json: Value = serde_json::from_slice(&entries[0].1).unwrap();
    let mut handoff: Value = serde_json::from_slice(&entries[3].1).unwrap();
    mutate(&mut manifest_json, &mut handoff);
    let new_handoff = serde_json::to_vec(&handoff).unwrap();
    let handoff_entry = manifest_json["files"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|file| file["path"] == HANDOFF_FILE)
        .unwrap();
    handoff_entry["size"] = json!(new_handoff.len() as u64);
    handoff_entry["sha256"] = json!(sha256_hex(&new_handoff));
    entries[0].1 = serde_json::to_vec_pretty(&manifest_json).unwrap();
    entries[2].1 = key.sign_ml_dsa(secret, "northwind", &entries[0].1).unwrap();
    entries[1].1 = key.sign(secret, "northwind", &entries[0].1).unwrap();
    entries[3].1 = new_handoff;
    archive(&entries)
}

#[tokio::test]
async fn redaction_marked_not_selected_or_not_available_rejects_redacted_handoff_content() {
    let (bytes, fp, key, secret, _) = signed_redacted_package().await;

    // Bypass 1a: manifest marks redaction=notSelected while handoff still carries redactions[].
    let not_selected = resign_package(&bytes, &key, &secret, |manifest_json, _| {
        let section = manifest_json["sections"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|section| section["name"] == "redaction")
            .unwrap();
        section["status"] = json!("notSelected");
        section.as_object_mut().unwrap().remove("note");
    });
    assert!(!check(&not_selected, Some(&fp)).passed());

    // Bypass 1b: redaction=notAvailable and redactions=[] while checks[0].redacted=true.
    let not_available = resign_package(&bytes, &key, &secret, |manifest_json, handoff| {
        let section = manifest_json["sections"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|section| section["name"] == "redaction")
            .unwrap();
        section["status"] = json!("notAvailable");
        section["note"] = json!("The product cannot redact records yet.");
        handoff["redactions"] = json!([]);
    });
    assert!(!check(&not_available, Some(&fp)).passed());
}

#[tokio::test]
async fn unlisted_redacted_entries_in_checks_or_document_versions_are_rejected() {
    let (bytes, fp, key, secret, _) = signed_redacted_package().await;

    // Bypass 2a: extra redacted=true check omitted from redactions[].
    let extra_check = resign_handoff(&bytes, &key, &secret, |handoff| {
        let mut rogue = handoff["checks"][0].clone();
        rogue["checkId"] = json!("gh-pr-99");
        rogue["evidence"]["repository"] = json!("unverified/leak");
        handoff["checks"].as_array_mut().unwrap().push(rogue);
    });
    assert!(!check(&extra_check, Some(&fp)).passed());

    // Bypass 2b: extra redacted=true document version omitted from redactions[].
    let extra_doc = resign_handoff(&bytes, &key, &secret, |handoff| {
        let mut rogue = handoff["documentVersions"][0].clone();
        rogue["documentId"] = json!("99");
        rogue["file"] = json!("documents/99-v1-rogue.pdf");
        handoff["documentVersions"]
            .as_array_mut()
            .unwrap()
            .push(rogue);
    });
    assert!(!check(&extra_doc, Some(&fp)).passed());
}

#[tokio::test]
async fn duplicate_check_entries_for_same_check_id_are_rejected() {
    let (bytes, fp, key, secret, _) = signed_redacted_package().await;

    // Bypass 3a: duplicate unredacted entry alongside the valid redacted entry.
    let with_unredacted_dup = resign_handoff(&bytes, &key, &secret, |handoff| {
        let orig_digest = handoff["checks"][0]["originalDigest"].clone();
        handoff["checks"].as_array_mut().unwrap().push(json!({
            "checkId": "gh-pr-42",
            "evidenceRevisionDigest": orig_digest,
            "evidence": {
                "id": "gh-pr-42",
                "status": "passed",
                "rule": "change-approval",
                "checkedAt": "2026-01-10T00:00:00Z",
                "repository": "northwind/payroll"
            }
        }));
    });
    assert!(!check(&with_unredacted_dup, Some(&fp)).passed());

    // Bypass 3b: duplicate redacted entry for the same checkId and originalDigest.
    let with_redacted_dup = resign_handoff(&bytes, &key, &secret, |handoff| {
        let mut dup = handoff["checks"][0].clone();
        dup["evidence"]["repository"] = json!("forged/repo");
        handoff["checks"].as_array_mut().unwrap().push(dup);
    });
    assert!(!check(&with_redacted_dup, Some(&fp)).passed());
}

#[tokio::test]
async fn missing_or_empty_document_versions_for_redacted_document_fails() {
    let (bytes, fp, key, secret, _) = signed_redacted_package().await;

    // Bypass 4a: documentVersions set to empty array.
    let empty_docs = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["documentVersions"] = json!([]);
    });
    assert!(!check(&empty_docs, Some(&fp)).passed());

    // Bypass 4b: documentVersions key removed completely.
    let missing_docs = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff.as_object_mut().unwrap().remove("documentVersions");
    });
    assert!(!check(&missing_docs, Some(&fp)).passed());
}

#[tokio::test]
async fn document_redaction_pointing_outside_documents_folder_is_rejected() {
    let (bytes, fp, key, secret, _) = signed_redacted_package().await;

    // Bypass 5: add a valid top-level file outside documents/ and reference it as a redaction.
    let mut entries = files(&bytes);
    let decoy_bytes = b"decoy top-level file\n".to_vec();
    let decoy_hex = sha256_hex(&decoy_bytes);
    let decoy_digest = format!("sha256:{decoy_hex}");
    entries.push(("decoy.txt".to_owned(), decoy_bytes.clone()));

    let mut manifest_json: Value = serde_json::from_slice(&entries[0].1).unwrap();
    let mut handoff: Value = serde_json::from_slice(&entries[3].1).unwrap();
    handoff["redactions"][0]["file"] = json!("decoy.txt");
    handoff["redactions"][0]["redactedDigest"] = json!(decoy_digest);
    handoff["documentVersions"][0]["file"] = json!("decoy.txt");
    handoff["documentVersions"][0]["digest"] = json!(decoy_digest);
    handoff["documentVersions"][0]["redactedDigest"] = json!(decoy_digest);

    let new_handoff = serde_json::to_vec(&handoff).unwrap();
    let files_array = manifest_json["files"].as_array_mut().unwrap();
    let handoff_entry = files_array
        .iter_mut()
        .find(|file| file["path"] == HANDOFF_FILE)
        .unwrap();
    handoff_entry["size"] = json!(new_handoff.len() as u64);
    handoff_entry["sha256"] = json!(sha256_hex(&new_handoff));
    files_array.push(json!({
        "path": "decoy.txt",
        "size": decoy_bytes.len() as u64,
        "sha256": decoy_hex,
    }));

    entries[0].1 = serde_json::to_vec_pretty(&manifest_json).unwrap();
    entries[2].1 = key
        .sign_ml_dsa(&secret, "northwind", &entries[0].1)
        .unwrap();
    entries[1].1 = key.sign(&secret, "northwind", &entries[0].1).unwrap();
    entries[3].1 = new_handoff;

    let report = check(&archive(&entries), Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("documents/")),
        "{}",
        report.render()
    );
}

#[tokio::test]
async fn duplicate_redaction_ledger_entries_and_withdrawn_redacted_contradictions_fail() {
    let (bytes, fp, key, secret, _) = signed_redacted_package().await;

    // Bypass 6: duplicate (targetKind, recordId, originalDigest) entry in redactions[].
    let duplicate_ledger = resign_handoff(&bytes, &key, &secret, |handoff| {
        let first = handoff["redactions"][0].clone();
        handoff["redactions"].as_array_mut().unwrap().push(first);
    });
    assert!(!check(&duplicate_ledger, Some(&fp)).passed());

    // Withdrawn + redacted contradiction on a document version.
    let withdrawn_doc = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["documentVersions"][0]["withdrawnAt"] = json!("2026-01-15T00:00:00Z");
    });
    assert!(!check(&withdrawn_doc, Some(&fp)).passed());

    // Withdrawn + redacted contradiction on a check receipt.
    let withdrawn_check = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["checks"][0]["withdrawn"] = json!(true);
    });
    assert!(!check(&withdrawn_check, Some(&fp)).passed());
}

#[tokio::test]
async fn withdrawn_or_tombstoned_entries_carrying_file_or_evidence_fail_offline_verification() {
    let (bytes, fp, key, secret, _) = signed_redacted_package().await;

    // 1. Stamping tombstonedAt onto an unredacted documentVersions entry that still carries `file`
    // under restrictedExportClasses (with redaction marked notSelected) must fail.
    let tombstoned_doc_with_file =
        resign_package(&bytes, &key, &secret, |manifest_json, handoff| {
            let section = manifest_json["sections"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|section| section["name"] == "redaction")
                .unwrap();
            section["status"] = json!("notSelected");
            section.as_object_mut().unwrap().remove("note");
            handoff["redactions"] = json!([]);
            handoff["documentVersions"][0]["redacted"] = json!(false);
            handoff["documentVersions"][0]["tombstonedAt"] = json!("2026-01-15T00:00:00Z");
            handoff["checks"][0] = json!({
                "checkId": "gh-pr-42",
                "evidenceRevisionDigest": handoff["checks"][0]["originalDigest"],
                "tombstoned": true,
            });
        });
    let report = check(&tombstoned_doc_with_file, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("documentVersions[0]") && line.contains("file payload")),
        "{}",
        report.render()
    );

    // 2. Stamping withdrawnAt onto a documentVersions entry that still carries `file` must fail.
    let withdrawn_doc_with_file =
        resign_package(&bytes, &key, &secret, |manifest_json, handoff| {
            let section = manifest_json["sections"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|section| section["name"] == "redaction")
                .unwrap();
            section["status"] = json!("notSelected");
            section.as_object_mut().unwrap().remove("note");
            handoff["redactions"] = json!([]);
            handoff["documentVersions"][0]["redacted"] = json!(false);
            handoff["documentVersions"][0]["withdrawnAt"] = json!("2026-01-15T00:00:00Z");
            handoff["checks"][0] = json!({
                "checkId": "gh-pr-42",
                "evidenceRevisionDigest": handoff["checks"][0]["originalDigest"],
                "withdrawn": true,
            });
        });
    let report = check(&withdrawn_doc_with_file, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("documentVersions[0]") && line.contains("file payload")),
        "{}",
        report.render()
    );

    // 3. Stamping tombstoned=true onto an unredacted check that still carries `evidence` must fail.
    let tombstoned_check_with_evidence =
        resign_package(&bytes, &key, &secret, |manifest_json, handoff| {
            let section = manifest_json["sections"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|section| section["name"] == "redaction")
                .unwrap();
            section["status"] = json!("notSelected");
            section.as_object_mut().unwrap().remove("note");
            handoff["redactions"] = json!([]);
            handoff["documentVersions"][0]["redacted"] = json!(false);
            handoff["documentVersions"][0]["file"] = Value::Null;
            handoff["documentVersions"][0]["tombstonedAt"] = json!("2026-01-15T00:00:00Z");
            handoff["checks"][0]["redacted"] = json!(false);
            handoff["checks"][0]["tombstoned"] = json!(true);
        });
    let report = check(&tombstoned_check_with_evidence, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("checks[0]") && line.contains("evidence payload")),
        "{}",
        report.render()
    );

    // 4. Stamping withdrawn=true onto an unredacted check that still carries `evidence` must fail.
    let withdrawn_check_with_evidence =
        resign_package(&bytes, &key, &secret, |manifest_json, handoff| {
            let section = manifest_json["sections"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|section| section["name"] == "redaction")
                .unwrap();
            section["status"] = json!("notSelected");
            section.as_object_mut().unwrap().remove("note");
            handoff["redactions"] = json!([]);
            handoff["documentVersions"][0]["redacted"] = json!(false);
            handoff["documentVersions"][0]["file"] = Value::Null;
            handoff["documentVersions"][0]["withdrawnAt"] = json!("2026-01-15T00:00:00Z");
            handoff["checks"][0]["redacted"] = json!(false);
            handoff["checks"][0]["withdrawn"] = json!(true);
        });
    let report = check(&withdrawn_check_with_evidence, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("checks[0]") && line.contains("evidence payload")),
        "{}",
        report.render()
    );

    // 5. Properly omitted file/evidence on withdrawn/tombstoned entries passes cleanly.
    let properly_omitted = resign_package(&bytes, &key, &secret, |manifest_json, handoff| {
        let section = manifest_json["sections"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|section| section["name"] == "redaction")
            .unwrap();
        section["status"] = json!("notSelected");
        section.as_object_mut().unwrap().remove("note");
        handoff["redactions"] = json!([]);
        handoff["documentVersions"][0]["redacted"] = json!(false);
        handoff["documentVersions"][0]["file"] = Value::Null;
        handoff["documentVersions"][0]["withdrawnAt"] = json!("2026-01-15T00:00:00Z");
        handoff["checks"][0] = json!({
            "checkId": "gh-pr-42",
            "evidenceRevisionDigest": handoff["checks"][0]["originalDigest"],
            "tombstoned": true,
        });
    });
    let report = check(&properly_omitted, Some(&fp));
    assert!(report.passed(), "{}", report.render());
}

#[tokio::test]
async fn tombstoned_document_with_verified_redacted_copy_passes_while_originals_and_forgeries_fail()
{
    let (bytes, fp, key, secret, doc_path) = signed_redacted_package().await;
    let original_doc = b"%PDF-1.4 original policy with alice@example.com\n";
    let original_doc_hex = sha256_hex(original_doc);

    // 1. Tombstoned original with a verified redacted derivative passes offline verification.
    let tombstoned_redacted = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["documentVersions"][0]["tombstonedAt"] = json!("2026-01-15T00:00:00Z");
    });
    let report = check(&tombstoned_redacted, Some(&fp));
    assert!(report.passed(), "{}", report.render());
    assert!(
        report
            .verified
            .iter()
            .any(|line| line.contains("redaction: 2 redacted derivative(s) verified")),
        "{}",
        report.render()
    );

    // 2. Unredacted tombstoned document carrying a file still fails even when manifest marks
    //    redaction included for another record (the redacted check).
    let unredacted_tombstoned_with_file =
        resign_handoff(&tombstoned_redacted, &key, &secret, |handoff| {
            handoff["redactions"]
                .as_array_mut()
                .unwrap()
                .retain(|entry| entry["targetKind"] != "document_version");
            let doc = handoff["documentVersions"][0].as_object_mut().unwrap();
            doc.remove("redacted");
            doc.remove("originalDigest");
            doc.remove("redactedDigest");
            doc.remove("redactedFields");
        });
    let report = check(&unredacted_tombstoned_with_file, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("documentVersions[0]") && line.contains("file payload")),
        "{}",
        report.render()
    );

    // 3. Tombstoned original's bytes packed under the redacted filename with unchanged digest
    //    (redactedDigest == originalDigest) must fail.
    let original_disguised_as_redacted = {
        let mut entries = files(&tombstoned_redacted);
        let mut manifest_json: Value = serde_json::from_slice(&entries[0].1).unwrap();
        let mut handoff: Value = serde_json::from_slice(&entries[3].1).unwrap();
        let orig_digest = handoff["redactions"][0]["originalDigest"].clone();
        handoff["redactions"][0]["redactedDigest"] = orig_digest.clone();
        handoff["documentVersions"][0]["digest"] = orig_digest.clone();
        handoff["documentVersions"][0]["redactedDigest"] = orig_digest;

        let (_, doc_bytes) = entries
            .iter_mut()
            .find(|(name, _)| name == &doc_path)
            .unwrap();
        *doc_bytes = original_doc.to_vec();

        let new_handoff = serde_json::to_vec(&handoff).unwrap();
        let files_array = manifest_json["files"].as_array_mut().unwrap();
        let handoff_entry = files_array
            .iter_mut()
            .find(|file| file["path"] == HANDOFF_FILE)
            .unwrap();
        handoff_entry["size"] = json!(new_handoff.len() as u64);
        handoff_entry["sha256"] = json!(sha256_hex(&new_handoff));
        let doc_entry = files_array
            .iter_mut()
            .find(|file| file["path"] == doc_path)
            .unwrap();
        doc_entry["size"] = json!(original_doc.len() as u64);
        doc_entry["sha256"] = json!(original_doc_hex);

        entries[0].1 = serde_json::to_vec_pretty(&manifest_json).unwrap();
        entries[2].1 = key
            .sign_ml_dsa(&secret, "northwind", &entries[0].1)
            .unwrap();
        entries[1].1 = key.sign(&secret, "northwind", &entries[0].1).unwrap();
        entries[3].1 = new_handoff;
        archive(&entries)
    };
    let report = check(&original_disguised_as_redacted, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("documentVersions[0]") && line.contains("file payload")),
        "{}",
        report.render()
    );

    // 4. Substituting the tombstoned original's bytes into the archive without re-signing fails
    //    and never marks redactions as verified.
    let substituted_without_resign = {
        let mut entries = files(&tombstoned_redacted);
        let (_, doc_bytes) = entries
            .iter_mut()
            .find(|(name, _)| name == &doc_path)
            .unwrap();
        *doc_bytes = original_doc.to_vec();
        archive(&entries)
    };
    let report = check(&substituted_without_resign, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(names_file(&report, &doc_path), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("documentVersions[0]") && line.contains("file payload")),
        "{}",
        report.render()
    );
    assert!(
        !report
            .verified
            .iter()
            .any(|line| line.contains("redacted derivative(s) verified")),
        "{}",
        report.render()
    );

    // 5. Sneaking a sibling original file under documents/12/v1/ alongside the redacted copy fails.
    let sibling_original = {
        let mut entries = files(&tombstoned_redacted);
        let sibling_path = package::document_path("12", 1, "policy-original.pdf");
        entries.push((sibling_path.clone(), original_doc.to_vec()));
        let mut manifest_json: Value = serde_json::from_slice(&entries[0].1).unwrap();
        manifest_json["files"].as_array_mut().unwrap().push(json!({
            "path": sibling_path,
            "size": original_doc.len() as u64,
            "sha256": original_doc_hex,
        }));
        entries[0].1 = serde_json::to_vec_pretty(&manifest_json).unwrap();
        entries[2].1 = key
            .sign_ml_dsa(&secret, "northwind", &entries[0].1)
            .unwrap();
        entries[1].1 = key.sign(&secret, "northwind", &entries[0].1).unwrap();
        archive(&entries)
    };
    let report = check(&sibling_original, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("documentVersions[0]") && line.contains("file payload")),
        "{}",
        report.render()
    );

    // 6. Withdrawn document carrying a file still fails even when tombstoned and redacted.
    let withdrawn_and_tombstoned = resign_handoff(&tombstoned_redacted, &key, &secret, |handoff| {
        handoff["documentVersions"][0]["withdrawnAt"] = json!("2026-01-16T00:00:00Z");
    });
    let report = check(&withdrawn_and_tombstoned, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("documentVersions[0]") && line.contains("file payload")),
        "{}",
        report.render()
    );

    // 7. Manifest marking redaction included while redactions[] is empty still rejects a
    //    tombstoned document carrying a file.
    let empty_redactions_tombstoned =
        resign_handoff(&tombstoned_redacted, &key, &secret, |handoff| {
            handoff["redactions"] = json!([]);
        });
    let report = check(&empty_redactions_tombstoned, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("documentVersions[0]") && line.contains("file payload")),
        "{}",
        report.render()
    );
}

fn command_status(bytes: &[u8], fp: &str) -> i32 {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("package.zip");
    std::fs::write(&path, bytes).unwrap();
    verify::command(&[
        path.to_str().unwrap().to_owned(),
        "--fingerprint".to_owned(),
        fp.to_owned(),
    ])
}

fn resign_tombstoned_redacted_at_path(
    tombstoned_redacted: &[u8],
    key: &ActiveKey,
    secret: &SigningSecret,
    old_doc_path: &str,
    new_doc_path: &str,
    mutate_handoff: impl FnOnce(&mut Value),
) -> Vec<u8> {
    let mut entries = files(tombstoned_redacted);
    let mut manifest_json: Value = serde_json::from_slice(&entries[0].1).unwrap();
    let mut handoff: Value = serde_json::from_slice(&entries[3].1).unwrap();

    let (entry_name, _) = entries
        .iter_mut()
        .find(|(name, _)| name == old_doc_path)
        .unwrap();
    *entry_name = new_doc_path.to_owned();

    let files_array = manifest_json["files"].as_array_mut().unwrap();
    let doc_entry = files_array
        .iter_mut()
        .find(|file| file["path"] == old_doc_path)
        .unwrap();
    doc_entry["path"] = json!(new_doc_path);

    handoff["redactions"][0]["file"] = json!(new_doc_path);
    handoff["documentVersions"][0]["file"] = json!(new_doc_path);
    mutate_handoff(&mut handoff);

    let new_handoff = serde_json::to_vec(&handoff).unwrap();
    let handoff_entry = files_array
        .iter_mut()
        .find(|file| file["path"] == HANDOFF_FILE)
        .unwrap();
    handoff_entry["size"] = json!(new_handoff.len() as u64);
    handoff_entry["sha256"] = json!(sha256_hex(&new_handoff));

    entries[0].1 = serde_json::to_vec_pretty(&manifest_json).unwrap();
    entries[2].1 = key.sign_ml_dsa(secret, "northwind", &entries[0].1).unwrap();
    entries[1].1 = key.sign(secret, "northwind", &entries[0].1).unwrap();
    entries[3].1 = new_handoff;
    archive(&entries)
}

#[tokio::test]
async fn tombstoned_redaction_pointing_to_another_document_folder_fails() {
    let (bytes, fp, key, secret, doc_path) = signed_redacted_package().await;
    let tombstoned_redacted = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["documentVersions"][0]["tombstonedAt"] = json!("2026-01-15T00:00:00Z");
    });

    // Point document 12:v1's redaction record at another document's folder (documents/99/v2/...).
    let wrong_doc_folder = resign_tombstoned_redacted_at_path(
        &tombstoned_redacted,
        &key,
        &secret,
        &doc_path,
        "documents/99/v2/other-redacted.pdf",
        |_| {},
    );
    let report = check(&wrong_doc_folder, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("must be directly under documents/12/v1/")),
        "{}",
        report.render()
    );
    assert!(
        report.problems.iter().any(|line| {
            line.contains("documentVersions[0]")
                && line.contains("is withdrawn or tombstoned and must not carry a file payload")
        }),
        "{}",
        report.render()
    );
    assert!(
        !report
            .verified
            .iter()
            .any(|line| line.contains("redacted derivative(s) verified")),
        "{}",
        report.render()
    );
    assert_eq!(command_status(&wrong_doc_folder, &fp), 1);
}

#[tokio::test]
async fn tombstoned_redaction_pointing_to_another_version_folder_fails() {
    let (bytes, fp, key, secret, doc_path) = signed_redacted_package().await;
    let tombstoned_redacted = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["documentVersions"][0]["tombstonedAt"] = json!("2026-01-15T00:00:00Z");
    });

    // Point document 12:v1's redaction record at another version's folder (documents/12/v2/...).
    let wrong_version_folder = resign_tombstoned_redacted_at_path(
        &tombstoned_redacted,
        &key,
        &secret,
        &doc_path,
        "documents/12/v2/policy-redacted.pdf",
        |_| {},
    );
    let report = check(&wrong_version_folder, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("must be directly under documents/12/v1/")),
        "{}",
        report.render()
    );
    assert!(
        report.problems.iter().any(|line| {
            line.contains("documentVersions[0]")
                && line.contains("is withdrawn or tombstoned and must not carry a file payload")
        }),
        "{}",
        report.render()
    );
    assert!(
        !report
            .verified
            .iter()
            .any(|line| line.contains("redacted derivative(s) verified")),
        "{}",
        report.render()
    );
    assert_eq!(command_status(&wrong_version_folder, &fp), 1);
}

#[tokio::test]
async fn tombstoned_redaction_pointing_to_nested_path_fails() {
    let (bytes, fp, key, secret, doc_path) = signed_redacted_package().await;
    let tombstoned_redacted = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["documentVersions"][0]["tombstonedAt"] = json!("2026-01-15T00:00:00Z");
    });

    for bad_path in [
        "documents/12/v1/nested/policy-redacted.pdf",
        "documents/flat.pdf",
    ] {
        let bad_zip = resign_tombstoned_redacted_at_path(
            &tombstoned_redacted,
            &key,
            &secret,
            &doc_path,
            bad_path,
            |_| {},
        );
        let report = check(&bad_zip, Some(&fp));
        assert!(!report.passed(), "{bad_path}: {}", report.render());
        assert!(
            report
                .problems
                .iter()
                .any(|line| line.contains("must be directly under documents/12/v1/")),
            "{bad_path}: {}",
            report.render()
        );
        assert!(
            report.problems.iter().any(|line| {
                line.contains("documentVersions[0]")
                    && line.contains("is withdrawn or tombstoned and must not carry a file payload")
            }),
            "{bad_path}: {}",
            report.render()
        );
        assert!(
            !report
                .verified
                .iter()
                .any(|line| line.contains("redacted derivative(s) verified")),
            "{bad_path}: {}",
            report.render()
        );
        assert_eq!(command_status(&bad_zip, &fp), 1, "{bad_path}");
    }
}

#[tokio::test]
async fn tombstoned_redaction_rejects_mismatched_record_id_and_invalid_doc_id_or_version() {
    let (bytes, fp, key, secret, doc_path) = signed_redacted_package().await;
    let tombstoned_redacted = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["documentVersions"][0]["tombstonedAt"] = json!("2026-01-15T00:00:00Z");
    });

    // Mismatched recordId naming another document or version must fail.
    for wrong_record_id in ["99:v1", "12:v2"] {
        let mismatched = resign_handoff(&tombstoned_redacted, &key, &secret, |handoff| {
            handoff["redactions"][0]["recordId"] = json!(wrong_record_id);
        });
        let report = check(&mismatched, Some(&fp));
        assert!(!report.passed(), "{wrong_record_id}: {}", report.render());
        assert!(
            report.problems.iter().any(|line| {
                line.contains("documentVersions[0]")
                    && line.contains("is withdrawn or tombstoned and must not carry a file payload")
            }),
            "{wrong_record_id}: {}",
            report.render()
        );
        assert_eq!(command_status(&mismatched, &fp), 1, "{wrong_record_id}");
    }

    // Invalid documentId (empty or containing `/`) or version <= 0 must fail.
    for (bad_doc_id, bad_version, bad_path) in [
        ("12/3", 1i64, "documents/12/3/v1/policy-redacted.pdf"),
        ("", 1i64, "documents/v1/policy-redacted.pdf"),
        ("12", 0i64, "documents/12/v0/policy-redacted.pdf"),
    ] {
        let bad_record_id = format!("{bad_doc_id}:v{bad_version}");
        let invalid = resign_tombstoned_redacted_at_path(
            &tombstoned_redacted,
            &key,
            &secret,
            &doc_path,
            bad_path,
            |handoff| {
                handoff["redactions"][0]["recordId"] = json!(bad_record_id);
                handoff["documentVersions"][0]["documentId"] = json!(bad_doc_id);
                handoff["documentVersions"][0]["version"] = json!(bad_version);
            },
        );
        let report = check(&invalid, Some(&fp));
        assert!(
            !report.passed(),
            "({bad_doc_id:?}, {bad_version}): {}",
            report.render()
        );
        assert!(
            report.problems.iter().any(|line| {
                line.contains("documentVersions[0]")
                    && line.contains("is withdrawn or tombstoned and must not carry a file payload")
            }),
            "({bad_doc_id:?}, {bad_version}): {}",
            report.render()
        );
        assert_eq!(
            command_status(&invalid, &fp),
            1,
            "({bad_doc_id:?}, {bad_version})"
        );
    }
}

#[tokio::test]
async fn unsigned_handoff_tampering_does_not_exempt_tombstoned_document_file() {
    let (bytes, fp, key, secret, _) = signed_redacted_package().await;
    let tombstoned_redacted = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["documentVersions"][0]["tombstonedAt"] = json!("2026-01-15T00:00:00Z");
    });

    // Signed package whose manifest marks redaction=included (for the redacted check) and lists the
    // document file, while handoff.json has documentVersions[0] as an unredacted tombstoned entry.
    let signed_unredacted = resign_handoff(&tombstoned_redacted, &key, &secret, |handoff| {
        handoff["redactions"]
            .as_array_mut()
            .unwrap()
            .retain(|entry| entry["targetKind"] != "document_version");
        let doc = handoff["documentVersions"][0].as_object_mut().unwrap();
        doc.remove("redacted");
        doc.remove("originalDigest");
        doc.remove("redactedDigest");
        doc.remove("redactedFields");
    });

    // Tamper only handoff.json without re-signing, splicing in a forged redactions[] entry whose
    // redactedDigest matches the manifest's existing document file digest.
    let forged_handoff = files(&tombstoned_redacted)
        .into_iter()
        .find(|(name, _)| name == HANDOFF_FILE)
        .unwrap()
        .1;
    let mut entries = files(&signed_unredacted);
    let (_, handoff_bytes) = entries
        .iter_mut()
        .find(|(name, _)| name == HANDOFF_FILE)
        .unwrap();
    *handoff_bytes = forged_handoff;
    let tampered_zip = archive(&entries);

    let report = check(&tampered_zip, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(names_file(&report, HANDOFF_FILE), "{}", report.render());
    assert!(
        report.problems.iter().any(|line| {
            line.contains("documentVersions[0]")
                && line.contains("is withdrawn or tombstoned and must not carry a file payload")
        }),
        "{}",
        report.render()
    );
    assert!(
        !report
            .verified
            .iter()
            .any(|line| line.contains("redacted derivative(s) verified")),
        "{}",
        report.render()
    );
    assert_eq!(command_status(&tampered_zip, &fp), 1);
}

#[tokio::test]
async fn unlisted_archive_sibling_rejects_tombstoned_redacted_document() {
    let (bytes, fp, key, secret, _) = signed_redacted_package().await;
    let tombstoned_redacted = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["documentVersions"][0]["tombstonedAt"] = json!("2026-01-15T00:00:00Z");
    });

    // Append an unlisted sibling original under documents/12/v1/ without updating manifest.json.
    let sibling_path = package::document_path("12", 1, "policy-original.pdf");
    let mut entries = files(&tombstoned_redacted);
    entries.push((
        sibling_path.clone(),
        b"%PDF-1.4 original policy with alice@example.com\n".to_vec(),
    ));
    let unlisted_sibling_zip = archive(&entries);

    let report = check(&unlisted_sibling_zip, Some(&fp));
    assert!(!report.passed(), "{}", report.render());
    assert!(names_file(&report, &sibling_path), "{}", report.render());
    assert!(
        report
            .problems
            .iter()
            .any(|line| line.contains("archive holds another file under documents/12/v1/")),
        "{}",
        report.render()
    );
    assert!(
        report.problems.iter().any(|line| {
            line.contains("documentVersions[0]")
                && line.contains("is withdrawn or tombstoned and must not carry a file payload")
        }),
        "{}",
        report.render()
    );
    assert!(
        !report
            .verified
            .iter()
            .any(|line| line.contains("redacted derivative(s) verified")),
        "{}",
        report.render()
    );
    assert_eq!(command_status(&unlisted_sibling_zip, &fp), 1);
}

#[tokio::test]
async fn resigned_package_rejects_mismatched_control_or_document_artifact_links() {
    let (bytes, fp, key, secret, _) = signed_redacted_package().await;
    // 1. Tamper documentVersions[0].digest while keeping manifest.json freshly signed.
    let bad_doc = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["documentVersions"][0]["digest"] =
            json!("sha256:0000000000000000000000000000000000000000000000000000000000000000");
    });
    let doc_report = check(&bad_doc, Some(&fp));
    assert!(!doc_report.passed(), "{}", doc_report.render());
    assert!(
        doc_report
            .problems
            .iter()
            .any(|line| line.contains("documentVersions[0]") && line.contains("digest")),
        "{}",
        doc_report.render()
    );

    // 2. Add a controls[0] record pointing to an artifact file not present in manifest.json.
    let bad_control = resign_handoff(&bytes, &key, &secret, |handoff| {
        handoff["controls"] = json!([{
            "controlId": "42",
            "revision": 1,
            "revisionDigest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "file": "controls/42/r1/control.json",
        }]);
    });
    let ctrl_report = check(&bad_control, Some(&fp));
    assert!(!ctrl_report.passed(), "{}", ctrl_report.render());
    assert!(
        ctrl_report.problems.iter().any(
            |line| line.contains("controls[0]") && line.contains("not listed in manifest.json")
        ),
        "{}",
        ctrl_report.render()
    );
}

#[tokio::test]
async fn population_files_verify_offline_and_the_digest_must_match() {
    let secret = SigningSecret::derive(&[9; SHA256_OUTPUT_LEN]);
    let key = test_key(&secret, "northwind");
    let fp = fingerprint(&key.public_key);
    let json_file = package::population_path("41", 2, "json");
    let csv_file = package::population_path("41", 2, "csv");
    assert_eq!(json_file, "populations/41/v2/population.json");
    let canonical = br#"{"kind":"people_joined","rows":[]}"#.to_vec();
    let digest = format!("sha256:{}", sha256_hex(&canonical));
    let handoff = json!({"formatVersion":1,"populations":[{
        "id":"41","version":2,"digest":digest,"draws":[],
        "jsonFile":json_file,"csvFile":csv_file
    }]});
    let build = |populations: bool, handoff: &Value| {
        package::sign(
            header(),
            &Selected {
                documents: false,
                statement_of_applicability: false,
                redacted: false,
                policy_rosters: false,
                populations,
                requests: false,
                withheld_feedback_attachments: 0,
                not_included_note: None,
            },
            serde_json::to_vec(handoff).unwrap(),
            vec![
                PackageArtifact {
                    path: json_file.clone(),
                    bytes: canonical.clone(),
                },
                PackageArtifact {
                    path: csv_file.clone(),
                    bytes: b"ordinal,item,label,occurred_at,sampled_by_draw,facts\r\n".to_vec(),
                },
            ],
            Vec::new(),
            Signer {
                key: &key,
                secret: &secret,
                workspace: "northwind",
            },
        )
        .unwrap()
    };
    let collect = |signed: package::SignedPackage| async move {
        let mut bytes = Vec::new();
        let mut stream = Box::pin(signed.into_stream(None));
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        bytes
    };

    let bytes = collect(build(true, &handoff)).await;
    let section = manifest(&bytes)
        .sections
        .into_iter()
        .find(|section| section.name == "populationsAndSampling")
        .unwrap();
    assert_eq!(section.status, SectionStatus::Included);
    let report = check(&bytes, Some(&fp));
    assert!(report.passed(), "{}", report.render());

    // The digest in handoff.json must be the SHA-256 of the canonical rows.
    let mut wrong = handoff.clone();
    wrong["populations"][0]["digest"] = json!(format!("sha256:{}", "0".repeat(64)));
    let report = check(&collect(build(true, &wrong)).await, Some(&fp));
    assert!(!report.passed());
    assert!(
        report.problems.iter().any(|line| line.contains("digest")),
        "{}",
        report.render()
    );

    // Populations in handoff.json need the manifest to include the section.
    let report = check(&collect(build(false, &handoff)).await, Some(&fp));
    assert!(!report.passed());

    // A changed population file is named.
    let mut entries = files(&bytes);
    let (_, content) = entries
        .iter_mut()
        .find(|(name, _)| *name == json_file)
        .unwrap();
    content[0] ^= 1;
    let report = check(&archive(&entries), Some(&fp));
    assert!(!report.passed());
    assert!(names_file(&report, &json_file), "{}", report.render());

    // Without released populations the section is not selected.
    let without = package(&key, &secret, br#"{"formatVersion":1}"#).await;
    let section = manifest(&without)
        .sections
        .into_iter()
        .find(|section| section.name == "populationsAndSampling")
        .unwrap();
    assert_eq!(section.status, SectionStatus::NotSelected);
    assert_eq!(section.note, None);
}
