//! Offline verification of a handoff package: no database, no network, no configuration.
//!
//! The verifier checks the manifest's signature with the key the manifest names, every file's
//! size and SHA-256, that no listed file is missing and no unlisted file is present, and that the
//! manifest accounts for every section of its format. Origin is checked only against a
//! fingerprint the auditor received out of band.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    io::{Read, Seek},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    format::{ALGORITHM, FORMAT, FORMAT_VERSION, HANDOFF_FILE, MANIFEST_FILE, SIGNATURE_FILE},
    manifest::{
        Manifest, SectionStatus, complete_sections, fingerprint, normalized_fingerprint,
        sha256_hex, valid_path,
    },
    zip::{self, ReadError},
};
use crate::evidence_retention::types::canonical_sha256_prefixed;

/// What the verifier found. The package verified only when `problems` is empty.
#[derive(Debug, Default)]
pub struct Report {
    /// Lines describing what was verified.
    pub verified: Vec<String>,
    /// Lines describing what could not be verified, each naming the file or check.
    pub problems: Vec<String>,
    /// Lines describing what was not checked or is not in the package.
    pub notes: Vec<String>,
    /// Whether the signing key matched the fingerprint the auditor supplied.
    pub origin_checked: bool,
}

impl Report {
    pub fn passed(&self) -> bool {
        self.problems.is_empty()
    }

    /// The report as printed by `verify-handoff`. Names and manifest fields come from the
    /// package, so every control character in them is printed escaped: a package cannot move the
    /// cursor, erase a line or hide text on the auditor's terminal.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for line in &self.verified {
            let _ = writeln!(out, "Verified: {}", printable(line));
        }
        for line in &self.notes {
            let _ = writeln!(out, "Note: {}", printable(line));
        }
        for line in &self.problems {
            let _ = writeln!(out, "Problem: {}", printable(line));
        }
        if self.passed() && self.origin_checked {
            let _ = writeln!(
                out,
                "Result: the package is intact and was signed by the key you named."
            );
        } else if self.passed() {
            let _ = writeln!(
                out,
                "Result: the package is intact, but its origin was not checked."
            );
        } else {
            let _ = writeln!(
                out,
                "Result: the package did not verify ({} {}).",
                self.problems.len(),
                if self.problems.len() == 1 {
                    "problem"
                } else {
                    "problems"
                }
            );
        }
        out
    }

    fn problem(&mut self, line: impl Into<String>) {
        self.problems.push(line.into());
    }
}

/// `line` with each control character replaced by its Rust escape, such as `\u{1b}`.
fn printable(line: &str) -> String {
    line.chars()
        .map(|character| {
            if character.is_control() {
                character.escape_default().to_string()
            } else {
                character.to_string()
            }
        })
        .collect()
}

/// Exit status when the package verified.
const VERIFIED: i32 = 0;
/// Exit status when anything did not verify.
const NOT_VERIFIED: i32 = 1;
/// Exit status when the command line is wrong.
const USAGE: i32 = 2;
const USAGE_TEXT: &str =
    "usage: open-compliance-api verify-handoff <package.zip> [--fingerprint <fingerprint>]";

/// `verify-handoff <package> [--fingerprint <fingerprint>]`: prints the report and returns the
/// exit status. Reads only the file it is given.
pub fn command(arguments: &[String]) -> i32 {
    let (path, fingerprint) = match arguments {
        [path] => (path, None),
        [path, flag, fingerprint] if flag == "--fingerprint" => (path, Some(fingerprint.as_str())),
        [flag, fingerprint, path] if flag == "--fingerprint" => (path, Some(fingerprint.as_str())),
        _ => {
            eprintln!("{USAGE_TEXT}");
            return USAGE;
        }
    };
    let report = match std::fs::File::open(path) {
        Ok(file) => verify(&mut std::io::BufReader::new(file), fingerprint),
        Err(error) => {
            let mut report = Report::default();
            report.problem(format!("{path}: could not be opened ({})", error.kind()));
            report
        }
    };
    print!("{}", report.render());
    if report.passed() {
        VERIFIED
    } else {
        NOT_VERIFIED
    }
}

/// Verifies the package in `file`. `expected_fingerprint` is the fingerprint the auditor received
/// out of band; without it the origin is reported as not checked.
pub fn verify(file: &mut (impl Read + Seek), expected_fingerprint: Option<&str>) -> Report {
    let mut report = Report::default();
    let entries = match zip::entries(file) {
        Ok(entries) => entries,
        Err(error) => {
            report.problem(match error {
                ReadError::Truncated => {
                    "archive: the package is cut short or is not a ZIP archive".to_owned()
                }
                ReadError::Malformed => {
                    "archive: the ZIP layout is not exactly what the exporter writes; it holds hidden or extra bytes, comments, attributes or records that contradict each other"
                        .to_owned()
                }
                ReadError::Unsupported(name) => format!(
                    "{name}: compressed, encrypted or split entries are not part of a package as exported"
                ),
                ReadError::Io(kind) => format!("archive: the file could not be read ({kind})"),
            });
            return report;
        }
    };

    let mut by_name = BTreeMap::new();
    for entry in &entries {
        if by_name.insert(entry.name.as_str(), entry).is_some() {
            report.problem(format!(
                "{}: the archive holds this name more than once",
                entry.name
            ));
        }
    }
    if !report.passed() {
        return report;
    }

    let read_whole = |file: &mut _, name: &str, report: &mut Report| -> Option<Vec<u8>> {
        let Some(entry) = by_name.get(name) else {
            report.problem(format!("{name}: missing from the package"));
            return None;
        };
        let mut bytes = Vec::new();
        match zip::read_entry(file, entry, |chunk| bytes.extend_from_slice(chunk)) {
            Ok(_) => Some(bytes),
            Err(_) => {
                report.problem(format!("{name}: could not be read from the archive"));
                None
            }
        }
    };
    let manifest_bytes = read_whole(file, MANIFEST_FILE, &mut report);
    let signature = read_whole(file, SIGNATURE_FILE, &mut report);
    let (Some(manifest_bytes), Some(signature)) = (manifest_bytes, signature) else {
        return report;
    };
    let manifest = match serde_json::from_slice::<Manifest>(&manifest_bytes) {
        Ok(manifest) => manifest,
        Err(_) => {
            report.problem(format!(
                "{MANIFEST_FILE}: not a handoff manifest this verifier reads"
            ));
            return report;
        }
    };
    if manifest.format != FORMAT || manifest.format_version != FORMAT_VERSION {
        report.problem(format!(
            "{MANIFEST_FILE}: format {} version {} is not one this verifier reads",
            manifest.format, manifest.format_version
        ));
        return report;
    }

    check_signature(
        &manifest,
        &manifest_bytes,
        &signature,
        expected_fingerprint,
        &mut report,
    );
    check_files(file, &manifest, &by_name, &mut report);
    check_sections(&manifest, &mut report);
    if manifest
        .sections
        .iter()
        .any(|section| section.name == "redaction" && section.status == SectionStatus::Included)
    {
        check_redactions(file, &manifest, &by_name, &mut report);
    }
    report.verified.insert(
        0,
        format!(
            "manifest digest sha256:{} (SHA-256 of {MANIFEST_FILE}, as listed in the export history)",
            sha256_hex(&manifest_bytes)
        ),
    );
    report.notes.insert(
        0,
        format!(
            "exported {} by {} ({}); engagement {} \"{}\", {}, {} at export",
            manifest.exported_at.format("%-d %b %Y, %H:%M UTC"),
            manifest
                .exported_by
                .display_name
                .as_deref()
                .filter(|name| !name.is_empty())
                .unwrap_or(&manifest.exported_by.member_id),
            manifest.exported_by.role,
            manifest.engagement.id,
            manifest.engagement.title,
            match manifest.engagement.as_of_on {
                Some(as_of_on) => format!("as of {}", as_of_on.format("%-d %b %Y")),
                None => format!(
                    "{} to {}",
                    manifest.engagement.period_from.format("%-d %b %Y"),
                    manifest.engagement.period_until.format("%-d %b %Y")
                ),
            },
            manifest.engagement.state_at_export,
        ),
    );
    report.notes.push(manifest.statement.clone());
    report
}

fn check_signature(
    manifest: &Manifest,
    manifest_bytes: &[u8],
    signature: &[u8],
    expected_fingerprint: Option<&str>,
    report: &mut Report,
) {
    let key = &manifest.signing_key;
    let public_key = match STANDARD.decode(&key.public_key) {
        Ok(bytes) if key.algorithm == ALGORITHM && bytes.len() == 32 => bytes,
        _ => {
            report.problem(format!(
                "{MANIFEST_FILE}: the signing key is not an {ALGORITHM} public key"
            ));
            return;
        }
    };
    let computed = fingerprint(&public_key);
    if normalized_fingerprint(&key.fingerprint) != normalized_fingerprint(&computed) {
        report.problem(format!(
            "{MANIFEST_FILE}: the fingerprint it states does not belong to its public key"
        ));
    }
    if UnparsedPublicKey::new(&ED25519, &public_key)
        .verify(manifest_bytes, signature)
        .is_err()
    {
        report.problem(format!(
            "{MANIFEST_FILE} or {SIGNATURE_FILE}: the signature does not match the manifest; one of them was changed or the package was signed by another key"
        ));
        return;
    }
    report.verified.push(format!(
        "signature over {MANIFEST_FILE} by the {ALGORITHM} key with fingerprint {computed}"
    ));
    match expected_fingerprint {
        Some(expected)
            if normalized_fingerprint(expected) == normalized_fingerprint(&computed) =>
        {
            report.origin_checked = true;
            report.verified.push(
                "origin: the signing key matches the fingerprint you supplied".to_owned(),
            );
        }
        Some(expected) => report.problem(format!(
            "origin: the package was signed by the key with fingerprint {computed}, not by the key with the fingerprint you supplied ({})",
            expected.trim()
        )),
        None => report.notes.push(format!(
            "origin NOT checked: no --fingerprint was given. Compare {computed} with the fingerprint the workspace operator gave you."
        )),
    }
}

fn check_files(
    file: &mut (impl Read + Seek),
    manifest: &Manifest,
    by_name: &BTreeMap<&str, &zip::Entry>,
    report: &mut Report,
) {
    let mut listed = BTreeSet::new();
    for item in &manifest.files {
        let path = item.path.as_str();
        if !valid_path(path) || path == MANIFEST_FILE || path == SIGNATURE_FILE {
            report.problem(format!("{path}: not a path a package lists"));
            continue;
        }
        if !listed.insert(path) {
            report.problem(format!("{path}: listed more than once in the manifest"));
            continue;
        }
        let Some(entry) = by_name.get(path) else {
            report.problem(format!(
                "{path}: missing; the manifest lists it but the package does not hold it"
            ));
            continue;
        };
        let mut hash = Sha256::new();
        let read = zip::read_entry(file, entry, |chunk| hash.update(chunk));
        let digest = format!("{:x}", hash.finalize());
        match read {
            Err(_) => report.problem(format!("{path}: could not be read from the archive")),
            Ok(_) if entry.size != item.size || digest != item.sha256 => {
                report.problem(format!(
                    "{path}: changed; its size or SHA-256 does not match the manifest"
                ));
            }
            Ok(_) => report
                .verified
                .push(format!("{path} ({} bytes, sha256:{digest})", item.size)),
        }
    }
    for name in by_name.keys() {
        if *name != MANIFEST_FILE && *name != SIGNATURE_FILE && !listed.contains(name) {
            report.problem(format!(
                "{name}: unexpected; the package holds it but the manifest does not list it"
            ));
        }
    }
}

fn check_sections(manifest: &Manifest, report: &mut Report) {
    if !complete_sections(&manifest.sections) {
        report.problem(format!(
            "{MANIFEST_FILE}: the section list is incomplete or out of order for format version {FORMAT_VERSION}"
        ));
        return;
    }
    report
        .verified
        .push("the manifest accounts for every section of its format".to_owned());
    for section in &manifest.sections {
        match section.status {
            SectionStatus::Included => {}
            SectionStatus::NotSelected => report.notes.push(format!(
                "{}: not selected for this engagement",
                section.name
            )),
            SectionStatus::NotAvailable => report.notes.push(format!(
                "{}: not in the package. {}",
                section.name,
                section.note.as_deref().unwrap_or_default()
            )),
        }
    }
}

fn valid_sha256_prefixed(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn check_redactions(
    file: &mut (impl Read + Seek),
    manifest: &Manifest,
    by_name: &BTreeMap<&str, &zip::Entry>,
    report: &mut Report,
) {
    let problems_before = report.problems.len();
    let Some(entry) = by_name.get(HANDOFF_FILE) else {
        report.problem(format!(
            "redaction: {HANDOFF_FILE} is missing so redacted derivatives cannot be verified"
        ));
        return;
    };
    let mut bytes = Vec::new();
    if zip::read_entry(file, entry, |chunk| bytes.extend_from_slice(chunk)).is_err() {
        report.problem(format!(
            "redaction: {HANDOFF_FILE} could not be read from the archive"
        ));
        return;
    }
    let Ok(handoff) = serde_json::from_slice::<Value>(&bytes) else {
        report.problem(format!(
            "redaction: {HANDOFF_FILE} is not valid JSON and cannot be verified"
        ));
        return;
    };

    let Some(entries) = handoff.get("redactions").and_then(Value::as_array) else {
        report.problem(
            "redaction: manifest marks redaction included, but handoff.json has no redactions array",
        );
        return;
    };
    if entries.is_empty() {
        report.problem(
            "redaction: manifest marks redaction included, but handoff.json lists no redacted derivatives",
        );
        return;
    }

    let manifest_files: BTreeMap<&str, &str> = manifest
        .files
        .iter()
        .map(|item| (item.path.as_str(), item.sha256.as_str()))
        .collect();
    let doc_versions = handoff
        .get("documentVersions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let checks = handoff
        .get("checks")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    for (idx, item) in entries.iter().enumerate() {
        let target_kind = item
            .get("targetKind")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let record_id = item
            .get("recordId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let original_digest = item
            .get("originalDigest")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let redacted_digest = item
            .get("redactedDigest")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let redacted_fields =
            item.get("redactedFields")
                .and_then(Value::as_array)
                .filter(|fields| {
                    !fields.is_empty()
                        && fields
                            .iter()
                            .all(|field| field.as_str().is_some_and(|text| !text.trim().is_empty()))
                });

        if record_id.trim().is_empty()
            || !valid_sha256_prefixed(original_digest)
            || !valid_sha256_prefixed(redacted_digest)
            || redacted_digest == original_digest
            || redacted_fields.is_none()
        {
            report.problem(format!(
                "redaction: entry #{idx} has invalid or unchanged digests or missing redactedFields"
            ));
            continue;
        }

        match target_kind {
            "document_version" => {
                let Some(path) = item
                    .get("file")
                    .and_then(Value::as_str)
                    .filter(|path| !path.is_empty())
                else {
                    report.problem(format!(
                        "redaction: document_version {record_id} is missing its package file path"
                    ));
                    continue;
                };
                match manifest_files.get(path) {
                    Some(manifest_sha) if format!("sha256:{manifest_sha}") == redacted_digest => {}
                    _ => {
                        report.problem(format!(
                            "{path}: redacted document digest in manifest.json does not match redactedDigest in handoff.json"
                        ));
                        continue;
                    }
                }
                if !doc_versions.is_empty() {
                    let matched_doc = doc_versions
                        .iter()
                        .find(|doc| doc.get("file").and_then(Value::as_str) == Some(path));
                    let valid_doc = matched_doc.is_some_and(|doc| {
                        doc.get("redacted").and_then(Value::as_bool) == Some(true)
                            && doc.get("digest").and_then(Value::as_str) == Some(redacted_digest)
                            && doc.get("originalDigest").and_then(Value::as_str)
                                == Some(original_digest)
                    });
                    if !valid_doc {
                        report.problem(format!(
                            "{path}: documentVersions metadata does not match redacted derivative digest link"
                        ));
                    }
                }
            }
            "check_receipt" => {
                let matched_check = checks.iter().find(|check| {
                    check.get("checkId").and_then(Value::as_str) == Some(record_id)
                        && check.get("redacted").and_then(Value::as_bool) == Some(true)
                        && check.get("evidenceRevisionDigest").and_then(Value::as_str)
                            == Some(redacted_digest)
                });
                let Some(check) = matched_check else {
                    report.problem(format!(
                        "redaction: check_receipt {record_id} is not present as a redacted check in handoff.json"
                    ));
                    continue;
                };
                let metadata_ok = check.get("originalDigest").and_then(Value::as_str)
                    == Some(original_digest)
                    && check.get("redactedDigest").and_then(Value::as_str) == Some(redacted_digest);
                if !metadata_ok {
                    report.problem(format!(
                        "redaction: check_receipt {record_id} digest link in checks does not match redactions ledger"
                    ));
                    continue;
                }
                let Some(evidence) = check.get("evidence").filter(|value| value.is_object()) else {
                    report.problem(format!(
                        "redaction: check_receipt {record_id} is missing its redacted evidence object"
                    ));
                    continue;
                };
                let computed = canonical_sha256_prefixed(evidence);
                if computed != redacted_digest {
                    report.problem(format!(
                        "redaction: check_receipt {record_id} evidence canonical SHA-256 ({computed}) does not match redactedDigest ({redacted_digest})"
                    ));
                }
            }
            other => {
                report.problem(format!(
                    "redaction: entry #{idx} names unknown targetKind \"{other}\""
                ));
            }
        }
    }

    if report.problems.len() == problems_before {
        report.verified.push(format!(
            "redaction: {} redacted derivative(s) verified with original digest links",
            entries.len()
        ));
    }
}
