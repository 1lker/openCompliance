//! Assembles a signed package: the manifest is built and signed before any byte is sent, then the
//! archive streams with one selected document in memory at a time.

use std::{collections::VecDeque, io};

use axum::body::Bytes;
use chrono::{DateTime, Utc};
use futures_util::{Stream, stream};

use super::{
    format::{
        ALGORITHM, DOCUMENTS_FOLDER, FALLBACK_DOCUMENT_NAME, FORMAT, FORMAT_VERSION, HANDOFF_FILE,
        MANIFEST_FILE, NOT_AVAILABLE, REDACTION_INCLUDED_NOTE, SECTIONS, SIGNATURE_FILE, STATEMENT,
    },
    manifest::{
        EngagementHeader, Exporter, FileEntry, Manifest, Section, SectionStatus, SigningKeyHeader,
        fingerprint, sha256_hex,
    },
    signing::{ActiveKey, SigningError, SigningSecret},
    zip,
};
use crate::evidence_store::EvidenceStore;

/// A selected document version whose exact bytes the package carries.
pub struct PackageDocument {
    pub path: String,
    /// Lowercase hexadecimal SHA-256 the evidence store keeps the bytes under.
    pub digest: String,
    pub size: u64,
}

/// The package path of a document version: its own file name, reduced to characters every
/// operating system accepts.
pub fn document_path(document_id: &str, version: i32, file_name: &str) -> String {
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
    format!("{DOCUMENTS_FOLDER}/{document_id}/v{version}/{name}")
}

/// Which optional sections this engagement selected.
pub struct Selected {
    pub documents: bool,
    pub statement_of_applicability: bool,
    pub redacted: bool,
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
    prefix: Vec<u8>,
    writer: zip::Writer,
    documents: Vec<PackageDocument>,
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

/// Builds and signs the manifest over `handoff` and `documents`.
pub fn sign(
    header: Header,
    selected: &Selected,
    handoff: Vec<u8>,
    documents: Vec<PackageDocument>,
    signer: Signer<'_>,
) -> Result<SignedPackage, PackageError> {
    use base64::Engine;
    let mut files = vec![FileEntry {
        path: HANDOFF_FILE.to_owned(),
        size: handoff.len() as u64,
        sha256: sha256_hex(&handoff),
    }];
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
    let length = zip::archive_len(
        [
            (MANIFEST_FILE, manifest.len() as u64),
            (SIGNATURE_FILE, signature.len() as u64),
            (HANDOFF_FILE, handoff.len() as u64),
        ]
        .into_iter()
        .chain(
            documents
                .iter()
                .map(|document| (document.path.as_str(), document.size)),
        ),
    )
    .map_err(|_| PackageError::TooLarge)?;
    let mut writer = zip::Writer::new(header.exported_at);
    let mut prefix = Vec::new();
    for (name, bytes) in [
        (MANIFEST_FILE, manifest.as_slice()),
        (SIGNATURE_FILE, signature.as_slice()),
        (HANDOFF_FILE, handoff.as_slice()),
    ] {
        prefix.extend(
            writer
                .entry(name, bytes)
                .map_err(|_| PackageError::TooLarge)?,
        );
        prefix.extend_from_slice(bytes);
    }
    Ok(SignedPackage {
        digest: sha256_hex(&manifest),
        length,
        prefix,
        writer,
        documents,
    })
}

struct Streaming {
    prefix: Option<Vec<u8>>,
    writer: Option<zip::Writer>,
    documents: VecDeque<PackageDocument>,
    store: Option<EvidenceStore>,
}

impl SignedPackage {
    /// The archive bytes. A document that can no longer be read with its digest and size ends
    /// the body early, short of its declared length.
    pub fn into_stream(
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
