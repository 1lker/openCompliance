//! Assembles a signed package: the manifest is built and signed before any byte is sent, then the
//! archive streams with one selected document in memory at a time.

use std::{collections::VecDeque, io};

use axum::body::Bytes;
use chrono::{DateTime, Utc};
use futures_util::{Stream, stream};

use super::{
    format::{
        ALGORITHM, DOCUMENTS_FOLDER, FALLBACK_DOCUMENT_NAME, FORMAT, FORMAT_VERSION, HANDOFF_FILE,
        MANIFEST_FILE, NOT_AVAILABLE, SECTIONS, SIGNATURE_FILE, STATEMENT,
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
pub(crate) struct PackageDocument {
    pub(crate) path: String,
    /// Lowercase hexadecimal SHA-256 the evidence store keeps the bytes under.
    pub(crate) digest: String,
    pub(crate) size: u64,
}

/// The package path of a document version: its own file name, reduced to characters every
/// operating system accepts.
pub(crate) fn document_path(document_id: &str, version: i32, file_name: &str) -> String {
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
pub(crate) struct Selected {
    pub(crate) documents: bool,
    pub(crate) statement_of_applicability: bool,
}

/// Everything the manifest header states besides the key and the files.
pub(crate) struct Header {
    pub(crate) exported_at: DateTime<Utc>,
    pub(crate) exported_by: Exporter,
    pub(crate) engagement: EngagementHeader,
}

#[derive(Debug)]
pub(crate) enum PackageError {
    /// The archive would pass the classic ZIP limits of 4 GiB and 65,535 entries.
    TooLarge,
    Signing(SigningError),
    Unavailable,
}

/// A package whose manifest is signed, ready to stream.
pub(crate) struct SignedPackage {
    /// Lowercase hexadecimal SHA-256 of the signed manifest bytes.
    pub(crate) digest: String,
    pub(crate) length: u64,
    prefix: Vec<u8>,
    writer: zip::Writer,
    documents: Vec<PackageDocument>,
}

pub(crate) struct Signer<'a> {
    pub(crate) key: &'a ActiveKey,
    pub(crate) secret: &'a SigningSecret,
    pub(crate) workspace: &'a str,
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
pub(crate) fn sign(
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
            (MANIFEST_FILE.len(), manifest.len() as u64),
            (SIGNATURE_FILE.len(), signature.len() as u64),
            (HANDOFF_FILE.len(), handoff.len() as u64),
        ]
        .into_iter()
        .chain(
            documents
                .iter()
                .map(|document| (document.path.len(), document.size)),
        ),
    );
    if length > u64::from(u32::MAX) {
        return Err(PackageError::TooLarge);
    }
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
                            .map_err(|_| io::Error::other("package too large"))?;
                        chunk.extend_from_slice(&bytes);
                        Ok(Bytes::from(chunk))
                    });
                if chunk.is_ok() {
                    state.writer = Some(writer);
                }
                return Some((chunk, state));
            }
            let end = writer
                .finish()
                .map(Bytes::from)
                .map_err(|_| io::Error::other("package too large"));
            Some((end, state))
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
