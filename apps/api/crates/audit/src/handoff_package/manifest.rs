//! The signed manifest: who exported what, when, with which key, and every file with its size
//! and SHA-256.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

pub use open_compliance_core::canonical_json::sha256_hex;

use super::format::{FINGERPRINT_GROUP, SECTIONS};

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    pub(crate) format: String,
    pub(crate) format_version: u32,
    pub signing_key: SigningKeyHeader,
    #[serde(
        default,
        deserialize_with = "present_key",
        skip_serializing_if = "Option::is_none"
    )]
    pub ml_dsa_signing_key: Option<SigningKeyHeader>,
    pub(crate) exported_at: DateTime<Utc>,
    pub exported_by: Exporter,
    pub engagement: EngagementHeader,
    pub(crate) statement: String,
    pub sections: Vec<Section>,
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningKeyHeader {
    pub(crate) algorithm: String,
    /// The raw public key, base64-encoded.
    pub(crate) public_key: String,
    /// SHA-256 of the raw public key in groups for reading aloud.
    pub fingerprint: String,
}

// Version 1 omits this field entirely. Explicit null is not a signing key.
fn present_key<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<SigningKeyHeader>, D::Error> {
    SigningKeyHeader::deserialize(d).map(Some)
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Exporter {
    pub member_id: String,
    pub display_name: Option<String>,
    pub role: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EngagementHeader {
    pub id: String,
    pub title: String,
    pub period_from: NaiveDate,
    pub period_until: NaiveDate,
    /// The date a point-in-time engagement is judged at; its period is that one day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_on: Option<NaiveDate>,
    /// completed, revoked or open when the package was exported.
    pub state_at_export: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Section {
    pub(crate) name: String,
    pub(crate) status: SectionStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) note: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum SectionStatus {
    Included,
    NotSelected,
    NotAvailable,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileEntry {
    pub(crate) path: String,
    pub(crate) size: u64,
    /// Lowercase hexadecimal SHA-256 of the file's bytes.
    pub sha256: String,
}

/// The fingerprint of a raw public key: its SHA-256 in lowercase hexadecimal groups.
pub fn fingerprint(public_key: &[u8]) -> String {
    let hex = sha256_hex(public_key);
    hex.as_bytes()
        .chunks(FINGERPRINT_GROUP)
        .map(|group| std::str::from_utf8(group).expect("hex digest is valid ASCII"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A fingerprint as typed by a person: spaces, colons, case and a leading `SHA256:` ignored.
pub(crate) fn normalized_fingerprint(value: &str) -> String {
    let value = value.trim();
    let value = value
        .strip_prefix("SHA256:")
        .or_else(|| value.strip_prefix("sha256:"))
        .unwrap_or(value);
    value
        .chars()
        .filter(|character| !character.is_whitespace() && *character != ':')
        .flat_map(char::to_lowercase)
        .collect()
}

/// A path the package may hold: relative, forward slashes, no control character, no empty, `.`
/// or `..` component.
pub(crate) fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Whether the sections are exactly the version's sections, each once, in order.
pub fn complete_sections(sections: &[Section]) -> bool {
    sections.len() == SECTIONS.len()
        && sections
            .iter()
            .zip(SECTIONS)
            .all(|(section, name)| section.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_relative_plain_paths_are_valid() {
        assert!(valid_path("documents/12/v3/policy.pdf"));
        for path in [
            "",
            "/etc/passwd",
            "../x",
            "a//b",
            "a/./b",
            "a\\b",
            "a/",
            "a\u{1b}[2Kb",
            "a\rb",
        ] {
            assert!(!valid_path(path), "{path}");
        }
    }
}
