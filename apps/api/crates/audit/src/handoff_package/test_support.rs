//! Helpers for tests that open a handoff package as an auditor would: the signing secret every
//! route test server uses, the files of a package, an archive of chosen files, the verified
//! handoff document and the manifest.

use std::{io::Cursor, sync::Arc};

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use ring::digest::SHA256_OUTPUT_LEN;
use serde_json::{Value, json};

use super::{
    format::{HANDOFF_FILE, MANIFEST_FILE},
    manifest::Manifest,
    signing::SigningSecret,
    verify::verify,
    zip,
};

/// The signing secret every route test server uses.
pub fn secret() -> Arc<SigningSecret> {
    Arc::new(SigningSecret::derive(&[9; SHA256_OUTPUT_LEN]))
}

/// Every file of a package by name, in archive order.
pub fn files(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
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
pub fn archive(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut writer = zip::Writer::new(Utc::now());
    let mut out = Vec::new();
    for (name, bytes) in files {
        out.extend(writer.entry(name, bytes).unwrap());
        out.extend_from_slice(bytes);
    }
    out.extend(writer.finish());
    out
}

/// Verifies `bytes` as the auditor would and returns handoff.json, with each shipped document
/// version's bytes as `contentBase64` read from its file in the package.
pub fn unpack(bytes: &[u8]) -> Value {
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
pub fn manifest(bytes: &[u8]) -> Manifest {
    let files = files(bytes);
    let (_, manifest) = files
        .iter()
        .find(|(name, _)| name == MANIFEST_FILE)
        .unwrap();
    serde_json::from_slice(manifest).unwrap()
}
