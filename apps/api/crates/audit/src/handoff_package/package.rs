//! Assembles a signed package: the manifest is built and signed before any byte is sent, then the
//! archive streams with one selected document in memory at a time.

use std::{
    collections::{BTreeSet, VecDeque},
    io,
};

use axum::body::Bytes;
use chrono::{DateTime, NaiveDate, Utc};
use futures_util::{Stream, stream};

use super::{
    format::{
        ALGORITHM, CONTROLS_FOLDER, DOCUMENTS_FOLDER, FALLBACK_DOCUMENT_NAME, FORMAT,
        FORMAT_VERSION, HANDOFF_FILE, MANIFEST_FILE, ML_ALGORITHM, ML_SIGNATURE_FILE,
        NOT_AVAILABLE, POLICIES_FOLDER, POLICY_ROSTERS_FOLDER, POPULATIONS_FOLDER, RECORDS_FOLDER,
        REDACTION_INCLUDED_NOTE, SECTIONS, SIGNATURE_FILE, STATEMENT,
    },
    manifest::{
        EngagementHeader, Exporter, FileEntry, Manifest, Section, SectionStatus, SigningKeyHeader,
        fingerprint, sha256_hex, valid_path,
    },
    signing::{ActiveKey, SigningError, SigningSecret},
    zip,
};
use crate::evidence_store::EvidenceStore;

/// A generated in-memory file carried inside the package (such as a pinned policy document or a
/// frozen acknowledgement roster in CSV or JSON) and listed in its signed manifest.
pub struct PackageArtifact {
    pub path: String,
    pub bytes: Vec<u8>,
}

/// A selected document version whose exact bytes the package carries.
pub struct PackageDocument {
    pub path: String,
    /// Lowercase hexadecimal SHA-256 the evidence store keeps the bytes under.
    pub digest: String,
    pub size: u64,
}

/// The package path of a pinned policy Markdown document.
pub fn policy_path(policy_id: &str, revision: i32) -> String {
    format!("{POLICIES_FOLDER}/{policy_id}/r{revision}/policy.md")
}

/// The package path of a picture of a pinned policy, named by its digest.
pub fn policy_picture_path(policy_id: &str, revision: i32, name: &str) -> String {
    format!(
        "{POLICIES_FOLDER}/{policy_id}/r{revision}/{}",
        policy_picture_link(name)
    )
}

/// How the policy document beside it names that picture.
pub fn policy_picture_link(name: &str) -> String {
    format!("pictures/{name}")
}

/// The package path of a pinned control revision JSON record.
pub fn control_path(control_id: &str, revision: i32) -> String {
    format!("{CONTROLS_FOLDER}/{control_id}/r{revision}/control.json")
}

/// The package path of a selected record's JSON file, in the folder of its kind.
pub fn record_path(kind_folder: &str, record_id: i64) -> String {
    format!("{RECORDS_FOLDER}/{kind_folder}/{record_id}.json")
}

/// The package path of a released population version (`json` or `csv`).
pub fn population_path(population_id: &str, version: i32, extension: &str) -> String {
    format!("{POPULATIONS_FOLDER}/{population_id}/v{version}/population.{extension}")
}

/// The package path of a frozen dated policy acknowledgement roster (`csv` or `json`).
pub fn policy_roster_path(
    policy_id: &str,
    revision: i32,
    as_of_on: NaiveDate,
    round_number: Option<i32>,
    extension: &str,
) -> String {
    match round_number {
        Some(number) => format!(
            "{POLICY_ROSTERS_FOLDER}/{policy_id}/r{revision}/{}/round-{number}/roster.{extension}",
            as_of_on.format("%Y-%m-%d")
        ),
        None => format!(
            "{POLICY_ROSTERS_FOLDER}/{policy_id}/r{revision}/{}/roster.{extension}",
            as_of_on.format("%Y-%m-%d")
        ),
    }
}

/// The folder prefix `documents/<document_id>/v<version>/` when `document_id` is a single valid
/// path segment (non-empty, no `/`) and `version > 0`. Shared by [`document_path`] and the offline
/// verifier so export and verification apply the exact same rules.
pub(crate) fn document_version_prefix(document_id: &str, version: i32) -> Option<String> {
    if !valid_path(document_id) || document_id.contains('/') || version <= 0 {
        return None;
    }
    Some(format!("{DOCUMENTS_FOLDER}/{document_id}/v{version}/"))
}

/// Whether `path` is a direct child file inside `version_prefix` (as produced by
/// [`document_version_prefix`]).
pub(crate) fn is_direct_child_file(path: &str, version_prefix: &str) -> bool {
    valid_path(path)
        && path
            .strip_prefix(version_prefix)
            .is_some_and(|file_name| !file_name.is_empty() && !file_name.contains('/'))
}

/// The package path of a document version: its own file name, reduced to characters every
/// operating system accepts. Returns an empty string (rejected by [`sign`]) when `document_id`
/// or `version` fails [`document_version_prefix`].
pub fn document_path(document_id: &str, version: i32, file_name: &str) -> String {
    let Some(prefix) = document_version_prefix(document_id, version) else {
        return String::new();
    };
    let name: String = file_name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect();
    let name = name.trim_start_matches('.');
    let name = if name.is_empty() {
        FALLBACK_DOCUMENT_NAME
    } else {
        name
    };
    format!("{prefix}{name}")
}

/// Which optional sections this engagement selected.
pub struct Selected {
    pub documents: bool,
    pub statement_of_applicability: bool,
    pub redacted: bool,
    pub policy_rosters: bool,
    /// Populations released to the audit team, with their draws.
    pub populations: bool,
    /// The audit team's request list, with sent answers and the shared thread.
    pub requests: bool,
    pub withheld_feedback_attachments: u32,
    /// Names the selected records the package does not carry.
    pub not_included_note: Option<String>,
}

/// Everything the manifest header states besides the key and the files.
pub struct Header {
    pub exported_at: DateTime<Utc>,
    pub exported_by: Exporter,
    pub engagement: EngagementHeader,
}

#[derive(Debug)]
pub enum PackageError {
    /// A file name is longer than a ZIP entry name can be.
    TooLarge,
    Signing(SigningError),
    Unavailable,
}

/// A package whose manifest is signed, ready to stream.
pub struct SignedPackage {
    /// Lowercase hexadecimal SHA-256 of the signed manifest bytes.
    pub(crate) digest: String,
    pub length: u64,
    archive: Archive,
}

impl SignedPackage {
    /// See [`Archive::into_stream`].
    pub fn into_stream(
        self,
        store: Option<EvidenceStore>,
    ) -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
        self.archive.into_stream(store)
    }
}

/// A ZIP archive whose generated files are laid out and whose stored documents still stream. It
/// carries no signature of its own: [`sign`] adds one, an evidence archive has none.
pub(crate) struct Archive {
    pub(crate) length: u64,
    prefix: Vec<u8>,
    writer: zip::Writer,
    documents: Vec<PackageDocument>,
}

impl Archive {
    /// Lays out the `generated` files, then the stored `documents`, in this order. Refuses invalid
    /// or duplicate paths.
    pub(crate) fn new(
        written_at: DateTime<Utc>,
        generated: &[(&str, &[u8])],
        documents: Vec<PackageDocument>,
    ) -> Result<Self, PackageError> {
        let mut seen = BTreeSet::new();
        for path in generated
            .iter()
            .map(|(path, _)| *path)
            .chain(documents.iter().map(|document| document.path.as_str()))
        {
            if !valid_path(path) || !seen.insert(path) {
                return Err(PackageError::Unavailable);
            }
        }
        let length = zip::archive_len(
            generated
                .iter()
                .map(|(path, bytes)| (*path, bytes.len() as u64))
                .chain(
                    documents
                        .iter()
                        .map(|document| (document.path.as_str(), document.size)),
                ),
        )
        .map_err(|_| PackageError::TooLarge)?;
        let mut writer = zip::Writer::new(written_at);
        let mut prefix = Vec::new();
        for (path, bytes) in generated {
            prefix.extend(
                writer
                    .entry(path, bytes)
                    .map_err(|_| PackageError::TooLarge)?,
            );
            prefix.extend_from_slice(bytes);
        }
        Ok(Self {
            length,
            prefix,
            writer,
            documents,
        })
    }
}

pub struct Signer<'a> {
    pub key: &'a ActiveKey,
    pub secret: &'a SigningSecret,
    pub workspace: &'a str,
}

fn sections(selected: &Selected) -> Vec<Section> {
    SECTIONS
        .iter()
        .map(|name| {
            let not_available = NOT_AVAILABLE.iter().find(|(section, _)| section == name);
            let (status, note) = match (*name, not_available) {
                (_, Some((_, note))) => (SectionStatus::NotAvailable, Some((*note).to_owned())),
                ("selectedEvidence", None) => (
                    SectionStatus::Included,
                    selected.not_included_note.clone(),
                ),
                ("documentVersions", None) if !selected.documents => {
                    (SectionStatus::NotSelected, None)
                }
                ("statementOfApplicability", None) if !selected.statement_of_applicability => {
                    (SectionStatus::NotSelected, None)
                }
                ("redaction", None) if selected.redacted => (
                    SectionStatus::Included,
                    Some(REDACTION_INCLUDED_NOTE.to_owned()),
                ),
                ("redaction", None) => (SectionStatus::NotSelected, None),
                ("policyRosters", None) if !selected.policy_rosters => {
                    (SectionStatus::NotSelected, None)
                }
                ("populationsAndSampling", None) if !selected.populations => {
                    (SectionStatus::NotSelected, None)
                }
                ("requestList", None) if !selected.requests => (SectionStatus::NotSelected, None),
                ("dispositionsAndFollowUps", None)
                    if selected.withheld_feedback_attachments > 0 =>
                {
                    let count = selected.withheld_feedback_attachments;
                    (
                        SectionStatus::Included,
                        Some(format!(
                            "{count} follow-up response {} withheld because the attached document or parent selection was withdrawn or tombstoned.",
                            if count == 1 {
                                "attachment was"
                            } else {
                                "attachments were"
                            }
                        )),
                    )
                }
                _ => (SectionStatus::Included, None),
            };
            Section {
                name: (*name).to_owned(),
                status,
                note,
            }
        })
        .collect()
}

/// Builds and signs the manifest over `handoff`, generated in-memory `artifacts`, and streamed
/// `documents`. Refuses invalid or duplicate archive entry paths.
pub fn sign(
    header: Header,
    selected: &Selected,
    handoff: Vec<u8>,
    artifacts: Vec<PackageArtifact>,
    documents: Vec<PackageDocument>,
    signer: Signer<'_>,
) -> Result<SignedPackage, PackageError> {
    use base64::Engine;
    let mut seen = BTreeSet::from([
        MANIFEST_FILE,
        SIGNATURE_FILE,
        ML_SIGNATURE_FILE,
        HANDOFF_FILE,
    ]);
    for path in artifacts
        .iter()
        .map(|artifact| artifact.path.as_str())
        .chain(documents.iter().map(|document| document.path.as_str()))
    {
        if !valid_path(path) || !seen.insert(path) {
            return Err(PackageError::Unavailable);
        }
    }
    let mut files = Vec::with_capacity(1 + artifacts.len() + documents.len());
    files.push(FileEntry {
        path: HANDOFF_FILE.to_owned(),
        size: handoff.len() as u64,
        sha256: sha256_hex(&handoff),
    });
    files.extend(artifacts.iter().map(|artifact| FileEntry {
        path: artifact.path.clone(),
        size: artifact.bytes.len() as u64,
        sha256: sha256_hex(&artifact.bytes),
    }));
    files.extend(documents.iter().map(|document| FileEntry {
        path: document.path.clone(),
        size: document.size,
        sha256: document.digest.clone(),
    }));
    let manifest = Manifest {
        format: FORMAT.to_owned(),
        format_version: FORMAT_VERSION,
        signing_key: SigningKeyHeader {
            algorithm: ALGORITHM.to_owned(),
            public_key: base64::engine::general_purpose::STANDARD.encode(&signer.key.public_key),
            fingerprint: fingerprint(&signer.key.public_key),
        },
        ml_dsa_signing_key: Some(SigningKeyHeader {
            algorithm: ML_ALGORITHM.to_owned(),
            public_key: base64::engine::general_purpose::STANDARD
                .encode(&signer.key.ml_dsa_public_key),
            fingerprint: fingerprint(&signer.key.ml_dsa_public_key),
        }),
        exported_at: header.exported_at,
        exported_by: header.exported_by,
        engagement: header.engagement,
        statement: STATEMENT.to_owned(),
        sections: sections(selected),
        files,
    };
    let manifest = serde_json::to_vec_pretty(&manifest).map_err(|_| PackageError::Unavailable)?;
    let signature = signer
        .key
        .sign(signer.secret, signer.workspace, &manifest)
        .map_err(PackageError::Signing)?;
    let ml_signature = signer
        .key
        .sign_ml_dsa(signer.secret, signer.workspace, &manifest)
        .map_err(PackageError::Signing)?;
    let mut generated: Vec<(&str, &[u8])> = vec![
        (MANIFEST_FILE, &manifest),
        (SIGNATURE_FILE, signature.as_slice()),
        (ML_SIGNATURE_FILE, ml_signature.as_slice()),
        (HANDOFF_FILE, &handoff),
    ];
    generated.extend(
        artifacts
            .iter()
            .map(|artifact| (artifact.path.as_str(), artifact.bytes.as_slice())),
    );
    let archive = Archive::new(header.exported_at, &generated, documents)?;
    Ok(SignedPackage {
        digest: sha256_hex(&manifest),
        length: archive.length,
        archive,
    })
}

struct Streaming {
    prefix: Option<Vec<u8>>,
    writer: Option<zip::Writer>,
    documents: VecDeque<PackageDocument>,
    store: Option<EvidenceStore>,
}

impl Archive {
    /// The archive bytes. A document that can no longer be read with its digest and size ends
    /// the body early, short of its declared length.
    pub(crate) fn into_stream(
        self,
        store: Option<EvidenceStore>,
    ) -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
        let state = Streaming {
            prefix: Some(self.prefix),
            writer: Some(self.writer),
            documents: self.documents.into(),
            store,
        };
        stream::unfold(state, |mut state| async move {
            if let Some(prefix) = state.prefix.take() {
                return Some((Ok(Bytes::from(prefix)), state));
            }
            let mut writer = state.writer.take()?;
            if let Some(document) = state.documents.pop_front() {
                let chunk = read(state.store.as_ref(), &document)
                    .await
                    .and_then(|bytes| {
                        let mut chunk = writer
                            .entry(&document.path, &bytes)
                            .map_err(|_| io::Error::other("document file name too long"))?;
                        chunk.extend_from_slice(&bytes);
                        Ok(Bytes::from(chunk))
                    });
                if chunk.is_ok() {
                    state.writer = Some(writer);
                }
                return Some((chunk, state));
            }
            Some((Ok(Bytes::from(writer.finish())), state))
        })
    }
}

async fn read(store: Option<&EvidenceStore>, document: &PackageDocument) -> io::Result<Vec<u8>> {
    let store = store.ok_or_else(|| io::Error::other("document storage unavailable"))?;
    let bytes = store.read(&document.digest).await.inspect_err(|_| {
        tracing::error!("Selected evidence document bytes are missing or changed")
    })?;
    if bytes.len() as u64 != document.size {
        tracing::error!("Selected evidence document bytes are missing or changed");
        return Err(io::Error::other("selected document size changed"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_paths_keep_only_portable_characters() {
        assert_eq!(
            document_path("12", 3, "Access policy (v3).pdf"),
            "documents/12/v3/Access_policy__v3_.pdf"
        );
        assert_eq!(
            document_path("12", 3, "../../etc"),
            "documents/12/v3/_.._etc"
        );
        assert_eq!(document_path("12", 3, "..."), "documents/12/v3/content");
    }
}
