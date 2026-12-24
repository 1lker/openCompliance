use std::{fmt, io::Read, num::NonZeroU64};

use chrono::{DateTime, Utc};
use open_compliance_core::canonical_json::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    checks::Check,
    github_approval::{self, ApprovalSnapshot, Outcome},
    github_source::has_required_facts,
    github_store,
    github_transport::{GitHubServer, Repository},
};

const FORMAT: &str = "open-compliance.evidence-bundle";
const FORMAT_VERSION: u64 = 1;
const CAPTURE_VERSION: u64 = 1;
const TAR_BLOCK: usize = 512;
const MAX_ARCHIVE_BYTES: usize = 16 * 1024 * 1024;
const MEMBERS: [(&str, usize); 3] = [
    ("manifest.json", 32 * 1024),
    ("capture.json", 8 * 1024 * 1024),
    ("evidence.json", 64 * 1024),
];

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum BundleError {
    TooLarge,
    InvalidArchive,
    MissingFile,
    UnexpectedFile,
    DuplicateFile,
    InvalidManifest,
    InvalidCapture,
    InvalidEvidence,
    UnsupportedFormat,
    UnsupportedRule,
    DigestMismatch,
    CheckMismatch,
    OutcomeMismatch,
    Io,
}

impl BundleError {
    pub fn code(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::InvalidArchive => "invalid_archive",
            Self::MissingFile => "missing_file",
            Self::UnexpectedFile => "unexpected_file",
            Self::DuplicateFile => "duplicate_file",
            Self::InvalidManifest => "invalid_manifest",
            Self::InvalidCapture => "invalid_capture",
            Self::InvalidEvidence => "invalid_evidence",
            Self::UnsupportedFormat => "unsupported_format",
            Self::UnsupportedRule => "unsupported_rule",
            Self::DigestMismatch => "digest_mismatch",
            Self::CheckMismatch => "check_mismatch",
            Self::OutcomeMismatch => "outcome_mismatch",
            Self::Io => "io_error",
        }
    }
}

impl fmt::Display for BundleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for BundleError {}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionWindow {
    pub from: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub complete: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
    check_id: String,
    rule_version: String,
    recorded_outcome: Outcome,
    outcome: Outcome,
    source: Provenance,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    format: String,
    format_version: u64,
    capture_version: u64,
    check_id: String,
    rule_version: String,
    recorded_outcome: Outcome,
    scope: Scope,
    collected_at: DateTime<Utc>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    window: Option<CollectionWindow>,
    source: Provenance,
    files: Files,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Scope {
    workspace_id: String,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Provenance {
    kind: SourceKind,
    repository: String,
    repository_id: Option<NonZeroU64>,
    pull_request: NonZeroU64,
    url: Option<String>,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum SourceKind {
    Github,
    SyntheticExample,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Files {
    #[serde(rename = "capture.json")]
    capture: FileDigest,
    #[serde(rename = "evidence.json")]
    evidence: FileDigest,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FileDigest {
    sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CaptureRecord {
    format_version: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<SyntheticOrigin>,
    /// The host of the GitHub it was read from; absent for github.com.
    #[serde(skip_serializing_if = "Option::is_none")]
    server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repository_id: Option<NonZeroU64>,
    repository: String,
    pull_request: NonZeroU64,
    evaluation: RecordedEvaluation,
    snapshot: ApprovalSnapshot,
    review_failure: Option<CaptureFailure>,
    dismissal_failure: Option<CaptureFailure>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum SyntheticOrigin {
    SyntheticExample,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedEvaluation {
    rule_version: String,
    outcome: Outcome,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum CaptureFailure {
    Configuration,
    Authentication,
    ScopeDenied,
    RateLimited,
    Unavailable,
    InvalidResponse,
    PageLimit,
    WindowLimit,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Evidence {
    id: String,
    repository: String,
    checked_at: DateTime<Utc>,
    status: Outcome,
    workspace_id: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    window: Option<CollectionWindow>,
}

pub fn build(
    check: &Check,
    workspace: &str,
    capture: &Value,
    window: Option<CollectionWindow>,
) -> Result<Vec<u8>, BundleError> {
    // Read the immutable check receipt. The capture contains the typed evidence facts.
    let mut check = serde_json::to_value(check).map_err(|_| BundleError::InvalidEvidence)?;
    let fields = check.as_object_mut().ok_or(BundleError::InvalidEvidence)?;
    fields.retain(|key, _| matches!(key.as_str(), "id" | "repository" | "checkedAt" | "status"));
    fields.insert(
        "workspaceId".to_owned(),
        Value::String(workspace.to_owned()),
    );
    fields.insert(
        "window".to_owned(),
        serde_json::to_value(window).map_err(|_| BundleError::InvalidEvidence)?,
    );
    let evidence = serde_json::from_value(check).map_err(|_| BundleError::InvalidEvidence)?;

    build_bundle(evidence, capture)
}

fn build_bundle(evidence: Evidence, capture: &Value) -> Result<Vec<u8>, BundleError> {
    let record = read_capture(capture)?;
    let source = provenance(&record)?;
    let document = capture_document(&record)?;
    let capture_bytes = encode(&document, BundleError::InvalidCapture)?;
    let evidence_bytes = encode(&evidence, BundleError::InvalidEvidence)?;
    let manifest = Manifest {
        format: FORMAT.to_owned(),
        format_version: FORMAT_VERSION,
        capture_version: record.format_version,
        check_id: evidence.id.clone(),
        rule_version: record.evaluation.rule_version.clone(),
        recorded_outcome: evidence.status,
        scope: Scope {
            workspace_id: evidence.workspace_id.clone(),
        },
        collected_at: evidence.checked_at,
        window: evidence.window.clone(),
        source,
        files: Files {
            capture: FileDigest {
                sha256: sha256_hex(&capture_bytes),
            },
            evidence: FileDigest {
                sha256: sha256_hex(&evidence_bytes),
            },
        },
    };
    validate(&manifest, &record, &evidence, document)?;

    let manifest_bytes = encode(&manifest, BundleError::InvalidManifest)?;
    pack([&manifest_bytes, &capture_bytes, &evidence_bytes])
}

pub fn verify(reader: impl Read) -> Result<Verification, BundleError> {
    let [manifest, capture, evidence] = unpack(reader)?;
    let manifest: Manifest =
        serde_json::from_slice(&manifest).map_err(|_| BundleError::InvalidManifest)?;
    if manifest.format != FORMAT
        || manifest.format_version != FORMAT_VERSION
        || manifest.capture_version != CAPTURE_VERSION
    {
        return Err(BundleError::UnsupportedFormat);
    }
    if manifest.files.capture.sha256 != sha256_hex(&capture)
        || manifest.files.evidence.sha256 != sha256_hex(&evidence)
    {
        return Err(BundleError::DigestMismatch);
    }

    let capture_json: Value =
        serde_json::from_slice(&capture).map_err(|_| BundleError::InvalidCapture)?;
    let record = read_capture(&capture_json)?;
    if encode(&capture_document(&record)?, BundleError::InvalidCapture)? != capture {
        return Err(BundleError::InvalidCapture);
    }
    let evidence = serde_json::from_slice(&evidence).map_err(|_| BundleError::InvalidEvidence)?;
    let outcome = validate(&manifest, &record, &evidence, capture_json)?;

    Ok(Verification {
        check_id: manifest.check_id,
        rule_version: manifest.rule_version,
        recorded_outcome: manifest.recorded_outcome,
        outcome,
        source: manifest.source,
    })
}

fn read_capture(value: &Value) -> Result<CaptureRecord, BundleError> {
    match value.get("formatVersion").and_then(Value::as_u64) {
        Some(CAPTURE_VERSION) => {}
        Some(_) => return Err(BundleError::UnsupportedFormat),
        None => return Err(BundleError::InvalidCapture),
    }
    let record: CaptureRecord =
        CaptureRecord::deserialize(value).map_err(|_| BundleError::InvalidCapture)?;
    if capture_document(&record)? != *value {
        return Err(BundleError::InvalidCapture);
    }
    Ok(record)
}

fn capture_document(record: &CaptureRecord) -> Result<Value, BundleError> {
    let mut document = serde_json::to_value(record).map_err(|_| BundleError::InvalidCapture)?;
    document.sort_all_objects();
    Ok(document)
}

fn provenance(record: &CaptureRecord) -> Result<Provenance, BundleError> {
    let (owner, name) = record
        .repository
        .split_once('/')
        .ok_or(BundleError::InvalidCapture)?;
    if !(Repository { owner, name }).valid() || record.repository.len() > 150 {
        return Err(BundleError::InvalidCapture);
    }

    let server = match &record.server {
        None => GitHubServer::github_com(),
        Some(host) => GitHubServer::parse(&format!("https://{host}"))
            .filter(|server| !server.is_github_com() && server.host() == host)
            .ok_or(BundleError::InvalidCapture)?,
    };
    let (kind, url) = match record.source {
        Some(SyntheticOrigin::SyntheticExample) if record.repository_id.is_none() => {
            (SourceKind::SyntheticExample, None)
        }
        Some(_) => return Err(BundleError::InvalidCapture),
        None => (
            SourceKind::Github,
            Some(format!(
                "{}/{owner}/{name}/pull/{}",
                server.web(),
                record.pull_request,
            )),
        ),
    };
    Ok(Provenance {
        kind,
        repository: record.repository.clone(),
        repository_id: record.repository_id,
        pull_request: record.pull_request,
        url,
    })
}

fn validate(
    manifest: &Manifest,
    record: &CaptureRecord,
    evidence: &Evidence,
    capture: Value,
) -> Result<Outcome, BundleError> {
    let snapshot = &record.snapshot;
    if snapshot.reviews_complete && (record.review_failure.is_some() || snapshot.reviews.is_none())
        || snapshot.dismissal_history_complete
            && (record.dismissal_failure.is_some() || snapshot.dismissals.is_none())
    {
        return Err(BundleError::InvalidCapture);
    }

    let workspace = &manifest.scope.workspace_id;
    if !crate::valid_id(workspace)
        || evidence.workspace_id != *workspace
        || evidence.window != manifest.window
        || manifest.source != provenance(record)?
        || manifest.collected_at != evidence.checked_at
    {
        return Err(BundleError::InvalidManifest);
    }
    if let Some(window) = &manifest.window
        && (window.from >= window.until
            || record
                .snapshot
                .merged_at
                .is_none_or(|at| at < window.from || at >= window.until)
            || window.complete
                && (!snapshot.reviews_complete
                    || !snapshot.dismissal_history_complete
                    || !has_required_facts(snapshot)))
    {
        return Err(BundleError::InvalidManifest);
    }
    let (check_id, _) =
        github_store::capture_identity(capture).map_err(|_| BundleError::InvalidCapture)?;
    if manifest.check_id != evidence.id
        || evidence.id != check_id
        || evidence.repository != record.repository
    {
        return Err(BundleError::CheckMismatch);
    }
    if manifest.rule_version != github_approval::RULE_VERSION
        || record.evaluation.rule_version != github_approval::RULE_VERSION
    {
        return Err(BundleError::UnsupportedRule);
    }

    let replay = github_approval::evaluate(&record.snapshot);
    if manifest.recorded_outcome != record.evaluation.outcome
        || evidence.status != record.evaluation.outcome
        || replay.outcome != record.evaluation.outcome
    {
        return Err(BundleError::OutcomeMismatch);
    }
    Ok(replay.outcome)
}

fn encode<T: Serialize>(value: &T, error: BundleError) -> Result<Vec<u8>, BundleError> {
    serde_json::to_vec(value).map_err(|_| error)
}

fn pack(contents: [&[u8]; 3]) -> Result<Vec<u8>, BundleError> {
    let mut archive = tar::Builder::new(Vec::new());
    for ((name, max_size), bytes) in MEMBERS.into_iter().zip(contents) {
        if bytes.len() > max_size {
            return Err(BundleError::TooLarge);
        }
        let mut header = tar::Header::new_ustar();
        header
            .set_path(name)
            .map_err(|_| BundleError::InvalidArchive)?;
        header.set_size(bytes.len() as u64);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_cksum();

        archive
            .append(&header, bytes)
            .map_err(|_| BundleError::Io)?;
    }
    archive.into_inner().map_err(|_| BundleError::Io)
}

fn unpack(reader: impl Read) -> Result<[Vec<u8>; 3], BundleError> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_ARCHIVE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| BundleError::Io)?;
    if bytes.len() > MAX_ARCHIVE_BYTES {
        return Err(BundleError::TooLarge);
    }
    if !bytes.len().is_multiple_of(TAR_BLOCK) {
        return Err(BundleError::InvalidArchive);
    }

    let mut archive = tar::Archive::new(bytes.as_slice());
    let entries = archive
        .entries()
        .map_err(|_| BundleError::InvalidArchive)?
        .raw(true);
    let mut contents = [None, None, None];
    let mut last_end = 0;
    for entry in entries {
        let mut entry = entry.map_err(|_| BundleError::InvalidArchive)?;
        if !entry.header().entry_type().is_file() {
            return Err(BundleError::UnexpectedFile);
        }
        let name = entry.path_bytes();
        let index = MEMBERS
            .iter()
            .position(|(path, _)| path.as_bytes() == name.as_ref())
            .ok_or(BundleError::UnexpectedFile)?;
        if contents[index].is_some() {
            return Err(BundleError::DuplicateFile);
        }
        let size = usize::try_from(entry.size()).map_err(|_| BundleError::TooLarge)?;
        if size > MEMBERS[index].1 {
            return Err(BundleError::TooLarge);
        }
        let data_start =
            usize::try_from(entry.raw_file_position()).map_err(|_| BundleError::InvalidArchive)?;
        let data_end = data_start
            .checked_add(size)
            .ok_or(BundleError::InvalidArchive)?;
        last_end = data_start
            .checked_add(size.next_multiple_of(TAR_BLOCK))
            .ok_or(BundleError::InvalidArchive)?;
        if bytes
            .get(data_end..last_end)
            .is_none_or(|padding| padding.iter().any(|byte| *byte != 0))
        {
            return Err(BundleError::InvalidArchive);
        }
        let mut payload = Vec::with_capacity(size);
        entry
            .read_to_end(&mut payload)
            .map_err(|_| BundleError::InvalidArchive)?;
        if payload.len() != size {
            return Err(BundleError::InvalidArchive);
        }
        contents[index] = Some(payload);
    }

    let end = bytes.get(last_end..).ok_or(BundleError::InvalidArchive)?;
    if end.len() < 2 * TAR_BLOCK || end.iter().any(|byte| *byte != 0) {
        return Err(BundleError::InvalidArchive);
    }
    let [Some(manifest), Some(capture), Some(evidence)] = contents else {
        return Err(BundleError::MissingFile);
    };
    Ok([manifest, capture, evidence])
}

#[cfg(test)]
mod tests;
