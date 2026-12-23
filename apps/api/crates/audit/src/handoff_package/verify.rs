//! Offline verification of a handoff package: no database, no network, no configuration.
//!
//! The verifier checks the manifest's signatures with the named keys, every file's
//! size and SHA-256, that no listed file is missing and no unlisted file is present, and that the
//! manifest accounts for every section of its format. Origin is checked only against a
//! fingerprint the auditor received out of band.

use open_compliance_core::canonical_json::hex_lower;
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
    format::{
        ALGORITHM, CONTROLS_FOLDER, DOCUMENTS_FOLDER, FORMAT, FORMAT_VERSION, HANDOFF_FILE,
        MANIFEST_FILE, ML_ALGORITHM, ML_SIGNATURE_FILE, POLICIES_FOLDER, POLICY_ROSTERS_FOLDER,
        POPULATIONS_FOLDER, RECORDS_FOLDER, SIGNATURE_FILE,
    },
    manifest::{
        Manifest, SectionStatus, complete_sections, fingerprint, normalized_fingerprint,
        sha256_hex, valid_path,
    },
    package,
    zip::{self, ReadError},
};
use crate::evidence_retention::types::canonical_sha256_prefixed;

/// Largest manifest, signature or `handoff.json` the verifier reads into memory: the exporter's
/// 8 MiB download budget for `handoff.json` and its generated artifacts
/// (`audit_engagement::handoff::MAX_DOWNLOAD_BYTES`).
const MAX_BUFFERED_ENTRY_BYTES: u64 = crate::audit_engagement::handoff::MAX_DOWNLOAD_BYTES as u64;

/// What the verifier found. The package verified only when `problems` is empty.
#[derive(Debug, Default)]
pub struct Report {
    /// Lines describing what was verified.
    pub verified: Vec<String>,
    /// Lines describing what could not be verified, each naming the file or check.
    pub problems: Vec<String>,
    /// Lines describing what was not checked or is not in the package.
    pub notes: Vec<String>,
    /// Whether the Ed25519 key matched the fingerprint the auditor supplied.
    pub origin_checked: bool,
    /// A valid ML-DSA signature was present without an independently supplied fingerprint.
    ml_dsa_unpinned: bool,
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
        if self.passed() && self.origin_checked && self.ml_dsa_unpinned {
            let _ = writeln!(
                out,
                "Result: the package is intact. Only the {ALGORITHM} signature was verified against a named key. The {ML_ALGORITHM} key was not checked against a fingerprint."
            );
        } else if self.passed() && self.origin_checked {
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
const USAGE_TEXT: &str = "usage: open-compliance-api verify-handoff <package.zip> [--fingerprint <Ed25519> [--ml-dsa-fingerprint <ML-DSA-65>]]";

/// `verify-handoff <package> [--fingerprint <fingerprint> [--ml-dsa-fingerprint <fingerprint>]]`:
/// prints the report and returns the exit status. Reads only the file it is given.
pub fn command(arguments: &[String]) -> i32 {
    let (arguments, expected_ml) = match arguments {
        [args @ .., flag, pin] if args.len() == 3 && flag == "--ml-dsa-fingerprint" => {
            (args, Some(pin.as_str()))
        }
        _ => (arguments, None),
    };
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
        Ok(file) => verify_with_pins(&mut std::io::BufReader::new(file), fingerprint, expected_ml),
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
    verify_with_pins(file, expected_fingerprint, None)
}

pub(super) fn verify_with_pins(
    file: &mut (impl Read + Seek),
    expected_fingerprint: Option<&str>,
    expected_ml: Option<&str>,
) -> Report {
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
                ReadError::TooLarge => {
                    "archive: the ZIP central directory exceeds the verifier's size limit"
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
    for name in [
        MANIFEST_FILE,
        SIGNATURE_FILE,
        ML_SIGNATURE_FILE,
        HANDOFF_FILE,
    ] {
        if by_name
            .get(name)
            .is_some_and(|entry| entry.size > MAX_BUFFERED_ENTRY_BYTES)
        {
            report.problem(format!("{name}: exceeds the verifier's size limit"));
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
    if manifest.format != FORMAT || !matches!(manifest.format_version, 1 | FORMAT_VERSION) {
        report.problem(format!(
            "{MANIFEST_FILE}: format {} version {} is not one this verifier reads",
            manifest.format, manifest.format_version
        ));
        return report;
    }

    match (manifest.format_version, &manifest.ml_dsa_signing_key) {
        (1, None) if !by_name.contains_key(ML_SIGNATURE_FILE) && expected_ml.is_none() => {}
        (FORMAT_VERSION, Some(key)) => {
            let Some(signature) = read_whole(file, ML_SIGNATURE_FILE, &mut report) else {
                return report;
            };
            let Ok(public) = STANDARD.decode(&key.public_key) else {
                report.problem(format!(
                    "{MANIFEST_FILE}: invalid {ML_ALGORITHM} public key"
                ));
                return report;
            };
            let computed = fingerprint(&public);
            if key.algorithm != ML_ALGORITHM
                || public.len() != 1952
                || normalized_fingerprint(&computed) != normalized_fingerprint(&key.fingerprint)
                || aws_lc_rs::signature::UnparsedPublicKey::new(
                    &aws_lc_rs::signature::ML_DSA_65,
                    &public,
                )
                .verify(&manifest_bytes, &signature)
                .is_err()
            {
                report.problem(format!("{MANIFEST_FILE} or {ML_SIGNATURE_FILE}: invalid {ML_ALGORITHM} key, fingerprint or signature"));
            } else if expected_ml
                .is_some_and(|pin| normalized_fingerprint(pin) != normalized_fingerprint(&computed))
            {
                report.problem(format!("origin: {ML_ALGORITHM} fingerprint mismatch"));
            } else {
                if expected_ml.is_some() {
                    report.verified.push(format!(
                        "origin: the {ML_ALGORITHM} key matches the fingerprint you supplied"
                    ));
                } else {
                    report.ml_dsa_unpinned = true;
                    report.notes.push(format!(
                        "{ML_ALGORITHM} origin NOT checked: no --ml-dsa-fingerprint was given. Compare {computed} with the fingerprint the workspace operator gave you."
                    ));
                }
                report.verified.push(format!("signature over {MANIFEST_FILE} by the {ML_ALGORITHM} key with fingerprint {computed}"));
            }
        }
        _ => {
            report.problem(format!(
                "{MANIFEST_FILE}: signing keys and signatures do not match the required format"
            ));
            return report;
        }
    }
    check_ed25519_signature(
        &manifest,
        &manifest_bytes,
        &signature,
        expected_fingerprint,
        &mut report,
    );
    let verified_files = check_files(file, &manifest, &by_name, &mut report);
    check_sections(&manifest, &mut report);
    let redaction_included = manifest
        .sections
        .iter()
        .any(|section| section.name == "redaction" && section.status == SectionStatus::Included);
    check_redactions(
        file,
        &manifest,
        &by_name,
        &verified_files,
        redaction_included,
        &mut report,
    );
    check_artifact_links(file, &manifest, &by_name, &verified_files, &mut report);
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
                // The manifest holds the first day after the period, as the database does.
                None => format!(
                    "{} to {}",
                    manifest.engagement.period_from.format("%-d %b %Y"),
                    manifest
                        .engagement
                        .period_until
                        .pred_opt()
                        .unwrap_or(manifest.engagement.period_until)
                        .format("%-d %b %Y")
                ),
            },
            manifest.engagement.state_at_export,
        ),
    );
    report.notes.push(manifest.statement.clone());
    report
}

fn check_ed25519_signature(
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
            if !report.passed() {
                return;
            }
            report.origin_checked = true;
            report.verified.push(
                "origin: the Ed25519 key matches the fingerprint you supplied".to_owned(),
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

fn check_files<'a>(
    file: &mut (impl Read + Seek),
    manifest: &'a Manifest,
    by_name: &BTreeMap<&str, &zip::Entry>,
    report: &mut Report,
) -> BTreeSet<&'a str> {
    let mut listed = BTreeSet::new();
    let mut verified = BTreeSet::new();
    for item in &manifest.files {
        let path = item.path.as_str();
        if !valid_path(path)
            || path == MANIFEST_FILE
            || path == SIGNATURE_FILE
            || path == ML_SIGNATURE_FILE
        {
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
        let digest = hex_lower(hash.finalize());
        match read {
            Err(_) => report.problem(format!("{path}: could not be read from the archive")),
            Ok(_) if entry.size != item.size || digest != item.sha256 => {
                report.problem(format!(
                    "{path}: changed; its size or SHA-256 does not match the manifest"
                ));
            }
            Ok(_) => {
                verified.insert(path);
                report
                    .verified
                    .push(format!("{path} ({} bytes, sha256:{digest})", item.size));
            }
        }
    }
    for name in by_name.keys() {
        if *name != MANIFEST_FILE
            && *name != SIGNATURE_FILE
            && *name != ML_SIGNATURE_FILE
            && !listed.contains(name)
        {
            report.problem(format!(
                "{name}: unexpected; the package holds it but the manifest does not list it"
            ));
        }
    }
    verified
}

fn check_sections(manifest: &Manifest, report: &mut Report) {
    if !complete_sections(&manifest.sections) {
        report.problem(format!(
            "{MANIFEST_FILE}: the section list is incomplete or out of order for format version {}",
            manifest.format_version
        ));
        return;
    }
    report
        .verified
        .push("the manifest accounts for every section of its format".to_owned());
    for section in &manifest.sections {
        match section.status {
            SectionStatus::Included => {
                if let Some(note) = &section.note {
                    report.notes.push(format!("{}: {note}", section.name));
                }
            }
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

fn is_withdrawn(value: &Value) -> bool {
    value.get("withdrawn").and_then(Value::as_bool) == Some(true)
        || value.get("withdrawnAt").is_some_and(|at| !at.is_null())
}

fn is_tombstoned(value: &Value) -> bool {
    value.get("tombstoned").and_then(Value::as_bool) == Some(true)
        || value.get("tombstonedAt").is_some_and(|at| !at.is_null())
}

fn is_withheld(value: &Value) -> bool {
    value.get("withheld").and_then(Value::as_bool) == Some(true)
}

fn non_empty_redacted_fields(value: &Value) -> Option<Vec<&str>> {
    let fields = value.get("redactedFields").and_then(Value::as_array)?;
    if fields.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(fields.len());
    for field in fields {
        let text = field.as_str()?;
        if text.trim().is_empty() {
            return None;
        }
        out.push(text);
    }
    Some(out)
}

fn document_record_id(doc: &Value) -> Option<String> {
    let doc_id = doc.get("documentId").and_then(Value::as_str)?;
    let version = doc.get("version").and_then(Value::as_i64)?;
    Some(format!("{doc_id}:v{version}"))
}

fn restricts_class(handoff: &Value, class_name: &str) -> bool {
    handoff
        .get("restrictedExportClasses")
        .and_then(Value::as_array)
        .is_some_and(|classes| {
            classes
                .iter()
                .any(|class| class.as_str() == Some(class_name))
        })
}

fn check_redactions(
    file: &mut (impl Read + Seek),
    manifest: &Manifest,
    by_name: &BTreeMap<&str, &zip::Entry>,
    verified_files: &BTreeSet<&str>,
    redaction_included: bool,
    report: &mut Report,
) {
    let problems_before = report.problems.len();
    let Some(entry) = by_name.get(HANDOFF_FILE) else {
        if redaction_included {
            report.problem(format!(
                "redaction: {HANDOFF_FILE} is missing so redacted derivatives cannot be verified"
            ));
        }
        return;
    };
    let mut bytes = Vec::new();
    if zip::read_entry(file, entry, |chunk| bytes.extend_from_slice(chunk)).is_err() {
        if redaction_included {
            report.problem(format!(
                "redaction: {HANDOFF_FILE} could not be read from the archive"
            ));
        }
        return;
    }
    let Ok(handoff) = serde_json::from_slice::<Value>(&bytes) else {
        if redaction_included {
            report.problem(format!(
                "redaction: {HANDOFF_FILE} is not valid JSON and cannot be verified"
            ));
        }
        return;
    };

    let doc_versions = handoff
        .get("documentVersions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let feedback_attachments: Vec<(usize, &Value)> = handoff
        .get("feedback")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .enumerate()
                .filter_map(|(idx, entry)| {
                    entry
                        .get("attachment")
                        .filter(|att| att.is_object())
                        .map(|att| (idx, att))
                })
                .collect()
        })
        .unwrap_or_default();
    let checks = handoff
        .get("checks")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let restricts_documents = restricts_class(&handoff, "document_versions");
    let restricts_checks = restricts_class(&handoff, "check_receipts");

    for (check_idx, check) in checks.iter().enumerate() {
        if (is_withdrawn(check) || is_tombstoned(check))
            && check.get("evidence").is_some_and(|value| !value.is_null())
        {
            report.problem(format!(
                "redaction: checks[{check_idx}] is withdrawn or tombstoned and must not carry an evidence payload"
            ));
        }
    }

    let mut matched_doc_indices = BTreeSet::new();
    let mut matched_attachment_indices = BTreeSet::new();
    let mut verified_redaction_count = 0usize;

    if !redaction_included {
        if let Some(redactions_value) = handoff.get("redactions")
            && !redactions_value.is_null()
            && redactions_value
                .as_array()
                .is_none_or(|entries| !entries.is_empty())
        {
            report.problem(
                "redaction: handoff.json lists redactions while manifest marks redaction not included",
            );
        }
        for (doc_idx, doc) in doc_versions.iter().enumerate() {
            if doc.get("redacted").and_then(Value::as_bool) == Some(true) {
                report.problem(format!(
                    "redaction: documentVersions[{doc_idx}] claims redacted=true while manifest marks redaction not included"
                ));
            } else if restricts_documents && !is_withdrawn(doc) && !is_tombstoned(doc) {
                report.problem(format!(
                    "redaction: documentVersions[{doc_idx}] is unredacted while restrictedExportClasses restricts document_versions"
                ));
            }
        }
        for &(fb_idx, att) in &feedback_attachments {
            if att.get("redacted").and_then(Value::as_bool) == Some(true) {
                report.problem(format!(
                    "redaction: feedback[{fb_idx}].attachment claims redacted=true while manifest marks redaction not included"
                ));
            } else if restricts_documents
                && !is_withdrawn(att)
                && !is_tombstoned(att)
                && !is_withheld(att)
            {
                report.problem(format!(
                    "redaction: feedback[{fb_idx}].attachment is unredacted while restrictedExportClasses restricts document_versions"
                ));
            }
        }
        for (check_idx, check) in checks.iter().enumerate() {
            if check.get("redacted").and_then(Value::as_bool) == Some(true) {
                report.problem(format!(
                    "redaction: checks[{check_idx}] claims redacted=true while manifest marks redaction not included"
                ));
            } else if restricts_checks && !is_withdrawn(check) && !is_tombstoned(check) {
                report.problem(format!(
                    "redaction: checks[{check_idx}] is unredacted while restrictedExportClasses restricts check_receipts"
                ));
            }
        }
    } else {
        match handoff.get("redactions").and_then(Value::as_array) {
            None => {
                report.problem(
                    "redaction: manifest marks redaction included, but handoff.json has no redactions array",
                );
            }
            Some(entries) if entries.is_empty() => {
                report.problem(
                    "redaction: manifest marks redaction included, but handoff.json lists no redacted derivatives",
                );
            }
            Some(entries) => {
                let manifest_files: BTreeMap<&str, &str> = manifest
                    .files
                    .iter()
                    .map(|item| (item.path.as_str(), item.sha256.as_str()))
                    .collect();
                let documents_prefix = format!("{DOCUMENTS_FOLDER}/");
                let mut seen_keys = BTreeSet::new();
                let mut matched_check_indices = BTreeSet::new();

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
                    let Some(expected_fields) = non_empty_redacted_fields(item).filter(|_| {
                        !record_id.trim().is_empty()
                            && valid_sha256_prefixed(original_digest)
                            && valid_sha256_prefixed(redacted_digest)
                            && redacted_digest != original_digest
                    }) else {
                        report.problem(format!(
                            "redaction: entry #{idx} has invalid or unchanged digests or missing redactedFields"
                        ));
                        continue;
                    };

                    if !seen_keys.insert((target_kind, record_id, original_digest)) {
                        report.problem(format!(
                            "redaction: duplicate ledger entry for {target_kind} {record_id} ({original_digest})"
                        ));
                        continue;
                    }

                    match target_kind {
                        "document_version" => verify_document_redaction(
                            item,
                            record_id,
                            original_digest,
                            redacted_digest,
                            &expected_fields,
                            &documents_prefix,
                            &manifest_files,
                            by_name,
                            verified_files,
                            doc_versions,
                            &feedback_attachments,
                            &mut matched_doc_indices,
                            &mut matched_attachment_indices,
                            report,
                        ),
                        "check_receipt" => verify_check_redaction(
                            record_id,
                            original_digest,
                            redacted_digest,
                            &expected_fields,
                            checks,
                            &mut matched_check_indices,
                            report,
                        ),
                        other => {
                            report.problem(format!(
                                "redaction: entry #{idx} names unknown targetKind \"{other}\""
                            ));
                        }
                    }
                }

                verify_redacted_reverse_links(
                    doc_versions,
                    &feedback_attachments,
                    checks,
                    &matched_doc_indices,
                    &matched_attachment_indices,
                    &matched_check_indices,
                    restricts_documents,
                    restricts_checks,
                    report,
                );
                verified_redaction_count = entries.len();
            }
        }
    }

    let handoff_verified = verified_files.contains(HANDOFF_FILE);
    for (doc_idx, doc) in doc_versions.iter().enumerate() {
        if doc.get("file").is_some_and(|value| !value.is_null())
            && (is_withdrawn(doc)
                || (is_tombstoned(doc)
                    && !(handoff_verified && matched_doc_indices.contains(&doc_idx))))
        {
            report.problem(format!(
                "redaction: documentVersions[{doc_idx}] is withdrawn or tombstoned and must not carry a file payload"
            ));
        }
    }
    for &(fb_idx, att) in &feedback_attachments {
        if att.get("file").is_some_and(|value| !value.is_null())
            && (is_withdrawn(att)
                || is_withheld(att)
                || (is_tombstoned(att)
                    && !(handoff_verified && matched_attachment_indices.contains(&fb_idx))))
        {
            report.problem(format!(
                "redaction: feedback[{fb_idx}].attachment is withdrawn, withheld, or tombstoned and must not carry a file payload"
            ));
        }
    }

    if redaction_included
        && verified_redaction_count > 0
        && handoff_verified
        && report.problems.len() == problems_before
    {
        report.verified.push(format!(
            "redaction: {verified_redaction_count} redacted derivative(s) verified with original digest links"
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_document_redaction(
    item: &Value,
    record_id: &str,
    original_digest: &str,
    redacted_digest: &str,
    expected_fields: &[&str],
    documents_prefix: &str,
    manifest_files: &BTreeMap<&str, &str>,
    by_name: &BTreeMap<&str, &zip::Entry>,
    verified_files: &BTreeSet<&str>,
    doc_versions: &[Value],
    feedback_attachments: &[(usize, &Value)],
    matched_doc_indices: &mut BTreeSet<usize>,
    matched_attachment_indices: &mut BTreeSet<usize>,
    report: &mut Report,
) {
    let Some(path) = item
        .get("file")
        .and_then(Value::as_str)
        .filter(|path| !path.is_empty())
    else {
        report.problem(format!(
            "redaction: document_version {record_id} is missing its package file path"
        ));
        return;
    };
    if !valid_path(path) || !path.starts_with(documents_prefix) {
        report.problem(format!(
            "redaction: document_version {record_id} path \"{path}\" must be under {documents_prefix}"
        ));
        return;
    }
    match manifest_files.get(path) {
        Some(manifest_sha) if format!("sha256:{manifest_sha}") == redacted_digest => {}
        _ => {
            report.problem(format!(
                "{path}: redacted document digest in manifest.json does not match redactedDigest in handoff.json"
            ));
            return;
        }
    }
    if !verified_files.contains(HANDOFF_FILE) {
        report.problem(format!(
            "{path}: {HANDOFF_FILE} did not pass archive integrity verification"
        ));
        return;
    }
    if !verified_files.contains(path) {
        report.problem(format!(
            "{path}: redacted document file did not pass archive integrity verification"
        ));
        return;
    }

    let matching_docs: Vec<(usize, &Value)> = doc_versions
        .iter()
        .enumerate()
        .filter(|(_, doc)| {
            doc.get("file").and_then(Value::as_str) == Some(path)
                || document_record_id(doc).as_deref() == Some(record_id)
        })
        .collect();
    let matching_attachments: Vec<(usize, &Value)> = feedback_attachments
        .iter()
        .copied()
        .filter(|(_, att)| {
            att.get("file").and_then(Value::as_str) == Some(path)
                || (document_record_id(att).as_deref() == Some(record_id)
                    && !is_withdrawn(att)
                    && !is_withheld(att))
        })
        .collect();
    if matching_docs.is_empty() && matching_attachments.is_empty() {
        report.problem(format!(
            "{path}: documentVersions is missing metadata for redacted document_version {record_id}"
        ));
        return;
    }
    if matching_docs.len() > 1 {
        report.problem(format!(
            "{path}: documentVersions contains duplicate entries for redacted document_version {record_id}"
        ));
        return;
    }
    let verify_doc_entry = |entry: &Value, label: &str, report: &mut Report| -> bool {
        if is_withdrawn(entry) || is_withheld(entry) {
            report.problem(format!(
                "{path}: {label} for {record_id} cannot be both withdrawn/withheld and redacted"
            ));
            return false;
        }
        let summary_ok = match entry.get("redaction") {
            None | Some(Value::Null) => true,
            Some(summary) => {
                summary.get("originalDigest").and_then(Value::as_str) == Some(original_digest)
                    && summary.get("redactedDigest").and_then(Value::as_str)
                        == Some(redacted_digest)
                    && non_empty_redacted_fields(summary).as_deref() == Some(expected_fields)
            }
        };
        let valid_doc = entry.get("file").and_then(Value::as_str) == Some(path)
            && document_record_id(entry).as_deref() == Some(record_id)
            && entry.get("redacted").and_then(Value::as_bool) == Some(true)
            && entry.get("digest").and_then(Value::as_str) == Some(redacted_digest)
            && entry.get("originalDigest").and_then(Value::as_str) == Some(original_digest)
            && entry.get("redactedDigest").and_then(Value::as_str) == Some(redacted_digest)
            && non_empty_redacted_fields(entry).as_deref() == Some(expected_fields)
            && summary_ok;
        if !valid_doc {
            report.problem(format!(
                "{path}: {label} metadata does not match redacted derivative digest link"
            ));
            return false;
        }
        let Some(version_prefix) = entry
            .get("documentId")
            .and_then(Value::as_str)
            .zip(
                entry
                    .get("version")
                    .and_then(Value::as_i64)
                    .and_then(|version| i32::try_from(version).ok()),
            )
            .and_then(|(doc_id, version)| package::document_version_prefix(doc_id, version))
        else {
            report.problem(format!(
                "{path}: {label} for {record_id} has an invalid documentId or version"
            ));
            return false;
        };
        if !package::is_direct_child_file(path, &version_prefix) {
            report.problem(format!(
                "redaction: document_version {record_id} path \"{path}\" must be directly under {version_prefix}"
            ));
            return false;
        }
        if manifest_files
            .keys()
            .chain(by_name.keys())
            .any(|other| *other != path && other.starts_with(&version_prefix))
        {
            report.problem(format!(
                "{path}: archive holds another file under {version_prefix} alongside redacted document_version {record_id}"
            ));
            return false;
        }
        true
    };
    if let Some(&(doc_idx, doc)) = matching_docs.first()
        && verify_doc_entry(doc, "documentVersions entry", report)
        && !matched_doc_indices.insert(doc_idx)
    {
        report.problem(format!(
            "{path}: documentVersions entry for {record_id} is referenced by multiple redactions"
        ));
    }
    for (fb_idx, att) in matching_attachments {
        if verify_doc_entry(att, &format!("feedback[{fb_idx}].attachment"), report)
            && !matched_attachment_indices.insert(fb_idx)
        {
            report.problem(format!(
                "{path}: feedback[{fb_idx}].attachment for {record_id} is referenced by multiple redactions"
            ));
        }
    }
}

fn verify_check_redaction(
    record_id: &str,
    original_digest: &str,
    redacted_digest: &str,
    expected_fields: &[&str],
    checks: &[Value],
    matched_check_indices: &mut BTreeSet<usize>,
    report: &mut Report,
) {
    let matching_checks: Vec<(usize, &Value)> = checks
        .iter()
        .enumerate()
        .filter(|(_, check)| {
            let matches_id = check.get("checkId").and_then(Value::as_str) == Some(record_id);
            let orig = check.get("originalDigest").and_then(Value::as_str);
            let rev = check.get("evidenceRevisionDigest").and_then(Value::as_str);
            let red = check.get("redactedDigest").and_then(Value::as_str);
            matches_id
                && (orig == Some(original_digest)
                    || rev == Some(original_digest)
                    || rev == Some(redacted_digest)
                    || red == Some(redacted_digest))
        })
        .collect();
    if matching_checks.is_empty() {
        report.problem(format!(
            "redaction: check_receipt {record_id} is not present as a redacted check in handoff.json"
        ));
        return;
    }
    if matching_checks.len() > 1 {
        report.problem(format!(
            "redaction: check_receipt {record_id} has duplicate or conflicting entries in checks"
        ));
        return;
    }
    let (check_idx, check) = matching_checks[0];
    if is_withdrawn(check) {
        report.problem(format!(
            "redaction: check_receipt {record_id} cannot be both withdrawn and redacted"
        ));
        return;
    }
    let metadata_ok = check.get("redacted").and_then(Value::as_bool) == Some(true)
        && check.get("evidenceRevisionDigest").and_then(Value::as_str) == Some(redacted_digest)
        && check.get("originalDigest").and_then(Value::as_str) == Some(original_digest)
        && check.get("redactedDigest").and_then(Value::as_str) == Some(redacted_digest)
        && non_empty_redacted_fields(check).as_deref() == Some(expected_fields);
    if !metadata_ok {
        report.problem(format!(
            "redaction: check_receipt {record_id} digest link in checks does not match redactions ledger"
        ));
        return;
    }
    let Some(evidence) = check.get("evidence").filter(|value| value.is_object()) else {
        report.problem(format!(
            "redaction: check_receipt {record_id} is missing its redacted evidence object"
        ));
        return;
    };
    let computed = canonical_sha256_prefixed(evidence);
    if computed != redacted_digest {
        report.problem(format!(
            "redaction: check_receipt {record_id} evidence canonical SHA-256 ({computed}) does not match redactedDigest ({redacted_digest})"
        ));
        return;
    }
    if !matched_check_indices.insert(check_idx) {
        report.problem(format!(
            "redaction: check_receipt {record_id} is referenced by multiple redactions"
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_redacted_reverse_links(
    doc_versions: &[Value],
    feedback_attachments: &[(usize, &Value)],
    checks: &[Value],
    matched_doc_indices: &BTreeSet<usize>,
    matched_attachment_indices: &BTreeSet<usize>,
    matched_check_indices: &BTreeSet<usize>,
    restricts_documents: bool,
    restricts_checks: bool,
    report: &mut Report,
) {
    for (doc_idx, doc) in doc_versions.iter().enumerate() {
        let is_redacted = doc.get("redacted").and_then(Value::as_bool) == Some(true);
        let withdrawn = is_withdrawn(doc);
        let tombstoned = is_tombstoned(doc);
        if is_redacted && withdrawn {
            report.problem(format!(
                "redaction: documentVersions[{doc_idx}] cannot be both withdrawn and redacted"
            ));
        } else if is_redacted && !matched_doc_indices.contains(&doc_idx) {
            report.problem(format!(
                "redaction: documentVersions[{doc_idx}] claims redacted=true without a matching entry in redactions"
            ));
        } else if restricts_documents && !withdrawn && !tombstoned && !is_redacted {
            report.problem(format!(
                "redaction: documentVersions[{doc_idx}] is unredacted while restrictedExportClasses restricts document_versions"
            ));
        }
    }

    for &(fb_idx, att) in feedback_attachments {
        let is_redacted = att.get("redacted").and_then(Value::as_bool) == Some(true);
        let withdrawn = is_withdrawn(att);
        let withheld = is_withheld(att);
        let tombstoned = is_tombstoned(att);
        if is_redacted && (withdrawn || withheld) {
            report.problem(format!(
                "redaction: feedback[{fb_idx}].attachment cannot be both withdrawn/withheld and redacted"
            ));
        } else if is_redacted && !matched_attachment_indices.contains(&fb_idx) {
            report.problem(format!(
                "redaction: feedback[{fb_idx}].attachment claims redacted=true without a matching entry in redactions"
            ));
        } else if restricts_documents && !withdrawn && !withheld && !tombstoned && !is_redacted {
            report.problem(format!(
                "redaction: feedback[{fb_idx}].attachment is unredacted while restrictedExportClasses restricts document_versions"
            ));
        }
    }

    for (check_idx, check) in checks.iter().enumerate() {
        let is_redacted = check.get("redacted").and_then(Value::as_bool) == Some(true);
        let withdrawn = is_withdrawn(check);
        let tombstoned = is_tombstoned(check);
        if is_redacted && withdrawn {
            report.problem(format!(
                "redaction: checks[{check_idx}] cannot be both withdrawn and redacted"
            ));
        } else if is_redacted && !matched_check_indices.contains(&check_idx) {
            report.problem(format!(
                "redaction: checks[{check_idx}] claims redacted=true without a matching entry in redactions"
            ));
        } else if restricts_checks && !withdrawn && !tombstoned && !is_redacted {
            report.problem(format!(
                "redaction: checks[{check_idx}] is unredacted while restrictedExportClasses restricts check_receipts"
            ));
        }
    }
}

/// Cross-checks that every evidence artifact referenced in `handoff.json` (`documentVersions`,
/// `policies`, `policyRosters`, `controls`, `populations`) is listed in `manifest.json`, verified
/// in the archive, and (for document versions, pinned control records and populations) matches
/// its recorded SHA-256 digest.
fn check_artifact_links(
    file: &mut (impl Read + Seek),
    manifest: &Manifest,
    by_name: &BTreeMap<&str, &zip::Entry>,
    verified_files: &BTreeSet<&str>,
    report: &mut Report,
) {
    if !verified_files.contains(HANDOFF_FILE) {
        return;
    }
    let Some(entry) = by_name.get(HANDOFF_FILE) else {
        return;
    };
    let mut bytes = Vec::new();
    if zip::read_entry(file, entry, |chunk| bytes.extend_from_slice(chunk)).is_err() {
        return;
    }
    let Ok(handoff) = serde_json::from_slice::<Value>(&bytes) else {
        return;
    };
    let manifest_files: BTreeMap<&str, &str> = manifest
        .files
        .iter()
        .map(|item| (item.path.as_str(), item.sha256.as_str()))
        .collect();

    if let Some(doc_versions) = handoff.get("documentVersions").and_then(Value::as_array) {
        let documents_prefix = format!("{DOCUMENTS_FOLDER}/");
        for (idx, doc) in doc_versions.iter().enumerate() {
            let is_redacted = doc.get("redacted").and_then(Value::as_bool) == Some(true);
            if is_withdrawn(doc) || (is_tombstoned(doc) && !is_redacted) {
                continue;
            }
            let Some(path) = doc
                .get("file")
                .and_then(Value::as_str)
                .filter(|path| !path.is_empty())
            else {
                report.problem(format!(
                    "documentVersions[{idx}]: missing package file path for included document version"
                ));
                continue;
            };
            if !valid_path(path) || !path.starts_with(&documents_prefix) {
                report.problem(format!(
                    "documentVersions[{idx}]: file path \"{path}\" must be under {documents_prefix}"
                ));
                continue;
            }
            let Some(manifest_sha) = manifest_files.get(path) else {
                report.problem(format!(
                    "documentVersions[{idx}]: file \"{path}\" is not listed in {MANIFEST_FILE}"
                ));
                continue;
            };
            if !verified_files.contains(path) {
                report.problem(format!(
                    "documentVersions[{idx}]: file \"{path}\" did not pass archive integrity verification"
                ));
                continue;
            }
            let expected_digest = format!("sha256:{manifest_sha}");
            if doc.get("digest").and_then(Value::as_str) != Some(expected_digest.as_str()) {
                report.problem(format!(
                    "documentVersions[{idx}]: digest in {HANDOFF_FILE} does not match manifest SHA-256 of \"{path}\""
                ));
            }
        }
    }

    if let Some(feedback) = handoff.get("feedback").and_then(Value::as_array) {
        let documents_prefix = format!("{DOCUMENTS_FOLDER}/");
        for (idx, entry) in feedback.iter().enumerate() {
            let Some(att) = entry.get("attachment").filter(|att| att.is_object()) else {
                continue;
            };
            let is_redacted = att.get("redacted").and_then(Value::as_bool) == Some(true);
            if is_withdrawn(att) || is_withheld(att) || (is_tombstoned(att) && !is_redacted) {
                continue;
            }
            let Some(path) = att
                .get("file")
                .and_then(Value::as_str)
                .filter(|path| !path.is_empty())
            else {
                report.problem(format!(
                    "feedback[{idx}].attachment: missing package file path for included response attachment"
                ));
                continue;
            };
            if !valid_path(path) || !path.starts_with(&documents_prefix) {
                report.problem(format!(
                    "feedback[{idx}].attachment: file path \"{path}\" must be under {documents_prefix}"
                ));
                continue;
            }
            let Some(manifest_sha) = manifest_files.get(path) else {
                report.problem(format!(
                    "feedback[{idx}].attachment: file \"{path}\" is not listed in {MANIFEST_FILE}"
                ));
                continue;
            };
            if !verified_files.contains(path) {
                report.problem(format!(
                    "feedback[{idx}].attachment: file \"{path}\" did not pass archive integrity verification"
                ));
                continue;
            }
            let expected_digest = format!("sha256:{manifest_sha}");
            if att.get("digest").and_then(Value::as_str) != Some(expected_digest.as_str()) {
                report.problem(format!(
                    "feedback[{idx}].attachment: digest in {HANDOFF_FILE} does not match manifest SHA-256 of \"{path}\""
                ));
            }
        }
    }

    if let Some(policies) = handoff.get("policies").and_then(Value::as_array) {
        let policies_prefix = format!("{POLICIES_FOLDER}/");
        for (idx, policy) in policies.iter().enumerate() {
            let Some(path) = policy
                .get("file")
                .and_then(Value::as_str)
                .filter(|path| !path.is_empty())
            else {
                report.problem(format!(
                    "policies[{idx}]: missing package file path for pinned policy revision"
                ));
                continue;
            };
            if !valid_path(path) || !path.starts_with(&policies_prefix) {
                report.problem(format!(
                    "policies[{idx}]: file path \"{path}\" must be under {policies_prefix}"
                ));
            } else if !manifest_files.contains_key(path) || !verified_files.contains(path) {
                report.problem(format!(
                    "policies[{idx}]: file \"{path}\" is missing or did not verify in the package"
                ));
            }
        }
    }

    if let Some(rosters) = handoff.get("policyRosters").and_then(Value::as_array) {
        let rosters_prefix = format!("{POLICY_ROSTERS_FOLDER}/");
        for (idx, roster) in rosters.iter().enumerate() {
            for field in ["csvFile", "jsonFile"] {
                let Some(path) = roster
                    .get(field)
                    .and_then(Value::as_str)
                    .filter(|path| !path.is_empty())
                else {
                    report.problem(format!(
                        "policyRosters[{idx}]: missing {field} path for frozen policy roster"
                    ));
                    continue;
                };
                if !valid_path(path) || !path.starts_with(&rosters_prefix) {
                    report.problem(format!(
                        "policyRosters[{idx}]: {field} path \"{path}\" must be under {rosters_prefix}"
                    ));
                } else if !manifest_files.contains_key(path) || !verified_files.contains(path) {
                    report.problem(format!(
                        "policyRosters[{idx}]: {field} \"{path}\" is missing or did not verify in the package"
                    ));
                }
            }
        }
    }

    if handoff
        .get("requests")
        .and_then(Value::as_array)
        .is_some_and(|requests| !requests.is_empty())
        && !manifest.sections.iter().any(|section| {
            section.name == "requestList" && section.status == SectionStatus::Included
        })
    {
        report.problem(format!(
            "{HANDOFF_FILE}: requests are present but {MANIFEST_FILE} does not include requestList"
        ));
    }

    if let Some(populations) = handoff.get("populations").and_then(Value::as_array) {
        let included = manifest.sections.iter().any(|section| {
            section.name == "populationsAndSampling" && section.status == SectionStatus::Included
        });
        if !populations.is_empty() && !included {
            report.problem(format!(
                "{HANDOFF_FILE}: populations are present but {MANIFEST_FILE} does not include populationsAndSampling"
            ));
        }
        let populations_prefix = format!("{POPULATIONS_FOLDER}/");
        for (idx, population) in populations.iter().enumerate() {
            for field in ["jsonFile", "csvFile"] {
                let Some(path) = population
                    .get(field)
                    .and_then(Value::as_str)
                    .filter(|path| !path.is_empty())
                else {
                    report.problem(format!(
                        "populations[{idx}]: missing {field} path for released population"
                    ));
                    continue;
                };
                if !valid_path(path) || !path.starts_with(&populations_prefix) {
                    report.problem(format!(
                        "populations[{idx}]: {field} path \"{path}\" must be under {populations_prefix}"
                    ));
                    continue;
                }
                let Some(manifest_sha) = manifest_files.get(path) else {
                    report.problem(format!(
                        "populations[{idx}]: {field} \"{path}\" is not listed in {MANIFEST_FILE}"
                    ));
                    continue;
                };
                if !verified_files.contains(path) {
                    report.problem(format!(
                        "populations[{idx}]: {field} \"{path}\" did not pass archive integrity verification"
                    ));
                    continue;
                }
                if field == "jsonFile"
                    && population.get("digest").and_then(Value::as_str)
                        != Some(format!("sha256:{manifest_sha}").as_str())
                {
                    report.problem(format!(
                        "populations[{idx}]: digest in {HANDOFF_FILE} does not match the SHA-256 of \"{path}\""
                    ));
                }
            }
        }
    }

    for (list, folder, digest_field, what) in [
        (
            "controls",
            CONTROLS_FOLDER,
            "revisionDigest",
            "pinned control revision",
        ),
        ("records", RECORDS_FOLDER, "digest", "selected record"),
    ] {
        let Some(items) = handoff.get(list).and_then(Value::as_array) else {
            continue;
        };
        let prefix = format!("{folder}/");
        for (idx, item) in items.iter().enumerate() {
            let Some(path) = item
                .get("file")
                .and_then(Value::as_str)
                .filter(|path| !path.is_empty())
            else {
                report.problem(format!(
                    "{list}[{idx}]: missing package file path for {what}"
                ));
                continue;
            };
            if !valid_path(path) || !path.starts_with(&prefix) {
                report.problem(format!(
                    "{list}[{idx}]: file path \"{path}\" must be under {prefix}"
                ));
                continue;
            }
            let Some(manifest_sha) = manifest_files.get(path) else {
                report.problem(format!(
                    "{list}[{idx}]: file \"{path}\" is not listed in {MANIFEST_FILE}"
                ));
                continue;
            };
            if !verified_files.contains(path) {
                report.problem(format!(
                    "{list}[{idx}]: file \"{path}\" did not pass archive integrity verification"
                ));
                continue;
            }
            let expected_digest = format!("sha256:{manifest_sha}");
            if item.get(digest_field).and_then(Value::as_str) != Some(expected_digest.as_str()) {
                report.problem(format!(
                    "{list}[{idx}]: {digest_field} in {HANDOFF_FILE} does not match manifest SHA-256 of \"{path}\""
                ));
            }
        }
    }
}
