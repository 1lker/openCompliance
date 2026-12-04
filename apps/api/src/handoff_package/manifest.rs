//! The signed manifest: who exported what, when, with which key, and every file with its size
//! and SHA-256.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::format::{FINGERPRINT_GROUP, SECTIONS};

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Manifest {
    pub(crate) format: String,
    pub(crate) format_version: u32,
    pub(crate) signing_key: SigningKeyHeader,
    pub(crate) exported_at: DateTime<Utc>,
    pub(crate) exported_by: Exporter,
    pub(crate) engagement: EngagementHeader,
    pub(crate) statement: String,
    pub(crate) sections: Vec<Section>,
    pub(crate) files: Vec<FileEntry>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SigningKeyHeader {
    pub(crate) algorithm: String,
    /// The raw 32-byte Ed25519 public key, base64-encoded.
    pub(crate) public_key: String,
    /// SHA-256 of the raw public key in groups for reading aloud.
    pub(crate) fingerprint: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Exporter {
    pub(crate) member_id: String,
    pub(crate) display_name: Option<String>,
    pub(crate) role: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EngagementHeader {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) period_from: NaiveDate,
    pub(crate) period_until: NaiveDate,
    /// The date a point-in-time engagement is judged at; its period is that one day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) as_of_on: Option<NaiveDate>,
    /// completed, revoked or open when the package was exported.
    pub(crate) state_at_export: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Section {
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
pub(crate) struct FileEntry {
    pub(crate) path: String,
    pub(crate) size: u64,
    /// Lowercase hexadecimal SHA-256 of the file's bytes.
    pub(crate) sha256: String,
}

/// The fingerprint of a raw public key: its SHA-256 in lowercase hexadecimal groups.
pub(crate) fn fingerprint(public_key: &[u8]) -> String {
    let hex = format!("{:x}", Sha256::digest(public_key));
    hex.as_bytes()
        .chunks(FINGERPRINT_GROUP)
        .map(|group| String::from_utf8_lossy(group).into_owned())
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

/// Lowercase hexadecimal SHA-256.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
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
pub(crate) fn complete_sections(sections: &[Section]) -> bool {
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
    fn fingerprints_group_and_normalize() {
        let printed = fingerprint(&[7; 32]);
        assert_eq!(printed.split(' ').count(), 64 / FINGERPRINT_GROUP);
        let typed = format!("SHA256:{}", printed.to_uppercase().replace(' ', ":"));
        assert_eq!(normalized_fingerprint(&typed), printed.replace(' ', ""));
    }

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
