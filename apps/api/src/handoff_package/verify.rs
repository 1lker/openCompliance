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
use sha2::{Digest, Sha256};

use super::{
    format::{ALGORITHM, FORMAT, FORMAT_VERSION, MANIFEST_FILE, SIGNATURE_FILE},
    manifest::{
        Manifest, SectionStatus, complete_sections, fingerprint, normalized_fingerprint,
        sha256_hex, valid_path,
    },
    zip::{self, ReadError},
};

/// What the verifier found. The package verified only when `problems` is empty.
#[derive(Debug, Default)]
pub(crate) struct Report {
    /// Lines describing what was verified.
    pub(crate) verified: Vec<String>,
    /// Lines describing what could not be verified, each naming the file or check.
    pub(crate) problems: Vec<String>,
    /// Lines describing what was not checked or is not in the package.
    pub(crate) notes: Vec<String>,
    /// Whether the signing key matched the fingerprint the auditor supplied.
    pub(crate) origin_checked: bool,
}

impl Report {
    pub(crate) fn passed(&self) -> bool {
        self.problems.is_empty()
    }

    /// The report as printed by `verify-handoff`. Names and manifest fields come from the
    /// package, so every control character in them is printed escaped: a package cannot move the
    /// cursor, erase a line or hide text on the auditor's terminal.
    pub(crate) fn render(&self) -> String {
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
pub(crate) fn command(arguments: &[String]) -> i32 {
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
pub(crate) fn verify(file: &mut (impl Read + Seek), expected_fingerprint: Option<&str>) -> Report {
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
