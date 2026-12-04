//! The offline verifier against untouched and tampered packages, plus helpers the route tests
//! use to open a package as an auditor would.

use std::{io::Cursor, path::Path, sync::Arc};

use axum::{Extension, Router};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{NaiveDate, TimeZone, Utc};
use futures_util::StreamExt;
use ring::digest::SHA256_OUTPUT_LEN;
use serde_json::{Value, json};

use super::{
    format::{HANDOFF_FILE, MANIFEST_FILE, SIGNATURE_FILE},
    manifest::{EngagementHeader, Exporter, Manifest, fingerprint, sha256_hex},
    package::{self, Header, Selected, Signer},
    signing::{ActiveKey, SigningSecret, test_key},
    verify::{Report, verify},
    zip,
};
use crate::AppState;

/// The signing secret every route test server uses.
pub(crate) fn secret() -> Arc<SigningSecret> {
    Arc::new(SigningSecret::derive(&[9; SHA256_OUTPUT_LEN]))
}

/// The application with signing set up, as a configured server runs it.
pub(crate) fn signed_app(state: AppState, web_dist: &Path) -> Router {
    crate::app(state, web_dist).layer(Extension(secret()))
}

/// Every file of a package by name, in archive order.
pub(crate) fn files(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut file = Cursor::new(bytes);
    let entries = zip::entries(&mut file).unwrap();
    entries
        .iter()
        .map(|entry| {
            let mut content = Vec::new();
            assert!(
                zip::read_entry(&mut file, entry, |chunk| content.extend_from_slice(chunk))
                    .unwrap()
            );
            (entry.name.clone(), content)
        })
        .collect()
}

/// A package's archive with exactly these files.
pub(crate) fn archive(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut writer = zip::Writer::new(Utc::now());
    let mut out = Vec::new();
    for (name, bytes) in files {
        out.extend(writer.entry(name, bytes).unwrap());
        out.extend_from_slice(bytes);
    }
    out.extend(writer.finish().unwrap());
    out
}

/// Verifies `bytes` as the auditor would and returns handoff.json, with each shipped document
/// version's bytes as `contentBase64` read from its file in the package.
pub(crate) fn unpack(bytes: &[u8]) -> Value {
    let report = verify(&mut Cursor::new(bytes), None);
    assert!(report.passed(), "{}", report.render());
    let files = files(bytes);
    let file = |name: &str| {
        files
            .iter()
            .find(|(path, _)| path == name)
            .map(|(_, content)| content.clone())
            .unwrap_or_else(|| panic!("{name} is not in the package"))
    };
    let mut handoff: Value = serde_json::from_slice(&file(HANDOFF_FILE)).unwrap();
    if let Some(versions) = handoff["documentVersions"].as_array_mut() {
        for version in versions {
            if let Some(path) = version["file"].as_str() {
                version["contentBase64"] = json!(STANDARD.encode(file(path)));
            }
        }
    }
    handoff
}

/// The parsed manifest of a package.
pub(crate) fn manifest(bytes: &[u8]) -> Manifest {
    let files = files(bytes);
    let (_, manifest) = files
        .iter()
        .find(|(name, _)| name == MANIFEST_FILE)
        .unwrap();
    serde_json::from_slice(manifest).unwrap()
}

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
        },
        handoff.to_vec(),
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
