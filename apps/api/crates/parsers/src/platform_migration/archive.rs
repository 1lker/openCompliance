//! Safe streaming bounded parser for CISO Assistant `clica.py backup-full` `.tar.gz` archives:
//! - `backup.json.gz`: Django `dumpdata` JSON array
//! - `backup-manifest.jsonl` (optional): per-attachment metadata lines
//! - `attachments/evidence-revisions/{evidence_id}_v{version}_{filename}`: raw attachment payloads
//!
//! Also exposes shared streaming gzip/tar helpers reused by the Drata snapshot parser so both
//! platforms enforce identical decompression bounds, path-traversal/symlink checks, and full-stream
//! SHA-256 hashing without buffering the compressed archive or raw tar stream in RAM.

use open_compliance_core::canonical_json::hex_lower;
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, BufReader, Cursor, Read},
    path::{Component, Path},
};

use flate2::read::GzDecoder;
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{ErrorCode, evidence_documents::unsafe_file_name_char, evidence_store};

use super::constants::{
    DEFAULT_SOURCE_WORKSPACE_ID, ENTRY_PATH_BYTES_MAX, HELD_BYTES_FLOOR, HELD_BYTES_PER_COMPRESSED,
    HELD_BYTES_PER_ENTRY, HELD_BYTES_PER_PATH_PART, HELD_PATH_COPIES, MAX_ARCHIVE_TAR_BYTES,
    MAX_BACKUP_JSON_BYTES, MAX_MANIFEST_BYTES,
};

pub(crate) const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const ATTACHMENTS_PREFIX: &str = "attachments/evidence-revisions/";

/// Failure parsing a migration archive or snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArchiveError {
    Empty,
    TooLarge,
    Invalid(&'static str),
}

impl ArchiveError {
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Empty => ErrorCode::ArchiveEmpty,
            Self::TooLarge => ErrorCode::ArchiveTooLarge,
            Self::Invalid(_) => ErrorCode::ArchiveInvalid,
        }
    }
}

/// Raw attachment payload read from an archive entry.
#[derive(Clone, Debug)]
pub enum AttachmentPayload {
    /// Bytes within `evidence_store::MAX_OBJECT_BYTES` (8 MiB).
    Bytes(Vec<u8>),
    /// Declared size exceeded `evidence_store::MAX_OBJECT_BYTES`; bytes were not buffered.
    Oversized { declared_size: u64 },
}

/// One attachment file present in the archive.
#[derive(Clone, Debug)]
pub struct ArchiveAttachment {
    pub archive_path: String,
    pub file_name: String,
    pub payload: AttachmentPayload,
}

/// One line of `backup-manifest.jsonl` emitted by `clica.py backup-full`.
#[derive(Clone, Debug, Deserialize)]
pub struct ManifestEntry {
    pub id: String,
    pub evidence_id: String,
    pub version: i32,
    pub filename: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub attachment_hash: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
}

/// One Django `dumpdata` object from `backup.json.gz`.
#[derive(Clone, Debug)]
pub struct DjangoObject {
    pub model: String,
    pub pk: String,
    pub fields: Map<String, Value>,
}

/// Parsed CISO Assistant `backup-full` archive ready for planning.
#[derive(Clone, Debug)]
pub struct ParsedArchive {
    /// Lowercase 64-hex SHA-256 of the uploaded `.tar.gz` bytes.
    pub archive_digest: String,
    pub source_workspace_id: String,
    pub source_workspace_name: Option<String>,
    pub objects: Vec<DjangoObject>,
    pub manifest: Vec<ManifestEntry>,
    /// Keyed by normalized archive path (`attachments/evidence-revisions/...`).
    pub attachments_by_path: BTreeMap<String, ArchiveAttachment>,
    /// Secondary lookup by `(evidence_id, version)` when the filename follows `{evidence_id}_v{version}_{filename}`.
    pub attachments_by_key: BTreeMap<(String, i32), String>,
}

#[derive(Deserialize)]
struct RawDjangoObject {
    model: String,
    pk: Value,
    fields: Map<String, Value>,
}

/// One regular file entry extracted from a streamed gzipped tar archive.
pub(crate) struct RawTarMember {
    pub(crate) segments: Vec<String>,
    pub(crate) payload: AttachmentPayload,
}

/// Streaming reader that computes SHA-256 over an underlying stream.
pub(crate) struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> HashingReader<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    /// Drains any unread trailing bytes (such as gzip trailer or padding after tar EOF) into the
    /// digest, ensuring the SHA-256 covers the entire underlying byte stream.
    pub(crate) fn finish_digest(mut self) -> io::Result<String> {
        let mut sink = io::sink();
        io::copy(&mut self, &mut sink)?;
        Ok(hex_lower(self.hasher.finalize()))
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.inner.read(buf) {
                Ok(count) => {
                    if count > 0 {
                        self.hasher.update(&buf[..count]);
                    }
                    return Ok(count);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }
}

/// Streaming reader enforcing a strict maximum number of decompressed bytes.
struct BoundedReader<'a, R> {
    inner: R,
    remaining: &'a Cell<u64>,
    exceeded: &'a Cell<bool>,
}

impl<R: Read> BoundedReader<'_, R> {
    fn drain_remaining(&mut self) -> Result<(), ArchiveError> {
        let mut buf = [0_u8; 8192];
        loop {
            match self.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) if self.exceeded.get() => return Err(ArchiveError::TooLarge),
                Err(_) => return Err(ArchiveError::Invalid("corrupt gzip stream")),
            }
        }
    }
}

impl<R: Read> Read for BoundedReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = self.remaining.get();
        if rem == 0 {
            let mut probe = [0_u8; 1];
            match self.inner.read(&mut probe) {
                Ok(0) => return Ok(0),
                Ok(_) => {
                    self.exceeded.set(true);
                    return Err(io::Error::other("decompressed_limit_exceeded"));
                }
                Err(error) => return Err(error),
            }
        }
        let max_len = usize::try_from(rem).unwrap_or(usize::MAX).min(buf.len());
        let count = self.inner.read(&mut buf[..max_len])?;
        self.remaining.set(rem.saturating_sub(count as u64));
        Ok(count)
    }
}

/// Parses an in-memory gzipped tar archive containing a CISO Assistant `backup-full` export.
/// Enforces the single-request `MAX_ARCHIVE_TAR_BYTES` decompression cap and rejects unsafe paths
/// or links.
pub fn parse_ciso_backup_archive(archive_bytes: &[u8]) -> Result<ParsedArchive, ArchiveError> {
    parse_ciso_backup_reader_with_limit(
        Cursor::new(archive_bytes),
        archive_bytes.len() as u64,
        Some(MAX_ARCHIVE_TAR_BYTES as u64),
    )
}

/// Parses a staged CISO Assistant `.tar.gz` archive directly from disk without buffering the
/// compressed archive or raw tar stream in RAM.
pub fn parse_ciso_backup_file(path: &Path) -> Result<ParsedArchive, ArchiveError> {
    let file = File::open(path).map_err(|_| ArchiveError::Invalid("archive could not be read"))?;
    let compressed_bytes = file
        .metadata()
        .map_err(|_| ArchiveError::Invalid("archive metadata could not be read"))?
        .len();
    parse_ciso_backup_reader(BufReader::new(file), compressed_bytes)
}

/// Streams a staged CISO Assistant `.tar.gz` archive from any `Read`, hashing the exact compressed
/// byte stream while decompressing and extracting tar entries under per-entry bounds.
pub fn parse_ciso_backup_reader<R: Read>(
    reader: R,
    compressed_bytes: u64,
) -> Result<ParsedArchive, ArchiveError> {
    parse_ciso_backup_reader_with_limit(reader, compressed_bytes, None)
}

fn parse_ciso_backup_reader_with_limit<R: Read>(
    reader: R,
    compressed_bytes: u64,
    max_total_tar_bytes: Option<u64>,
) -> Result<ParsedArchive, ArchiveError> {
    if compressed_bytes == 0 {
        return Err(ArchiveError::Empty);
    }
    let mut hashing = HashingReader::new(reader);
    let mut magic = [0_u8; 2];
    let magic_len = read_up_to(&mut hashing, &mut magic)?;
    if magic_len == 0 {
        return Err(ArchiveError::Empty);
    }
    if magic_len < 2 || magic != GZIP_MAGIC {
        return Err(ArchiveError::Invalid(
            "archive must be gzip-compressed (.tar.gz)",
        ));
    }

    let raw_members = read_gzipped_tar_members(
        Cursor::new(magic).chain(&mut hashing),
        max_total_tar_bytes,
        compressed_bytes,
    )?;
    let archive_digest = hashing
        .finish_digest()
        .map_err(|_| ArchiveError::Invalid("archive stream could not be read"))?;

    if raw_members.is_empty() {
        return Err(ArchiveError::Invalid("archive contains no files"));
    }

    let strip_prefix = common_single_root_prefix(&raw_members);
    let mut normalized_paths = BTreeSet::new();
    let mut backup_json_gz: Option<Vec<u8>> = None;
    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut attachments_by_path = BTreeMap::new();
    let mut attachments_by_key = BTreeMap::new();

    for member in raw_members {
        let rel_segments = if strip_prefix {
            &member.segments[1..]
        } else {
            &member.segments[..]
        };
        if rel_segments.is_empty() {
            return Err(ArchiveError::Invalid("archive contains an empty file path"));
        }
        let path = rel_segments.join("/");
        if !normalized_paths.insert(path.clone()) {
            return Err(ArchiveError::Invalid(
                "archive contains duplicate file paths",
            ));
        }

        if path == "backup.json.gz" {
            match member.payload {
                AttachmentPayload::Bytes(bytes) => {
                    if bytes.len() > MAX_BACKUP_JSON_BYTES {
                        return Err(ArchiveError::TooLarge);
                    }
                    backup_json_gz = Some(bytes);
                }
                AttachmentPayload::Oversized { .. } => return Err(ArchiveError::TooLarge),
            }
        } else if path == "backup-manifest.jsonl" {
            match member.payload {
                AttachmentPayload::Bytes(bytes) => {
                    if bytes.len() > MAX_MANIFEST_BYTES {
                        return Err(ArchiveError::TooLarge);
                    }
                    manifest_bytes = Some(bytes);
                }
                AttachmentPayload::Oversized { .. } => return Err(ArchiveError::TooLarge),
            }
        } else if let Some(rest) = path.strip_prefix(ATTACHMENTS_PREFIX) {
            if rest.is_empty() || rest.contains('/') {
                return Err(ArchiveError::Invalid("invalid attachment path in archive"));
            }
            let (parsed_key, logical_name) = parse_attachment_filename(rest);
            if let Some(key) = parsed_key {
                attachments_by_key
                    .entry(key)
                    .or_insert_with(|| path.clone());
            }
            attachments_by_path.insert(
                path.clone(),
                ArchiveAttachment {
                    archive_path: path,
                    file_name: logical_name,
                    payload: member.payload,
                },
            );
        }
    }

    let backup_gz =
        backup_json_gz.ok_or(ArchiveError::Invalid("archive is missing backup.json.gz"))?;
    if !backup_gz.starts_with(&GZIP_MAGIC) {
        return Err(ArchiveError::Invalid(
            "backup.json.gz must be gzip-compressed",
        ));
    }
    let backup_json = decompress_gzip_bounded(&backup_gz, MAX_BACKUP_JSON_BYTES)?;
    let raw_objects: Vec<RawDjangoObject> = serde_json::from_slice(&backup_json)
        .map_err(|_| ArchiveError::Invalid("backup.json.gz is not a valid Django fixture array"))?;

    let mut objects = Vec::with_capacity(raw_objects.len());
    for raw in raw_objects {
        let model = sanitize_single_line(&raw.model).to_ascii_lowercase();
        if model.is_empty() {
            return Err(ArchiveError::Invalid(
                "backup.json.gz contains an object with an empty model name",
            ));
        }
        let pk = value_to_pk(&raw.pk).ok_or(ArchiveError::Invalid(
            "backup.json.gz contains an object with an invalid primary key",
        ))?;
        objects.push(DjangoObject {
            model,
            pk,
            fields: sanitize_object_fields(raw.fields),
        });
    }

    let manifest = match manifest_bytes {
        Some(bytes) => parse_manifest_jsonl(&bytes)?,
        None => Vec::new(),
    };

    let (source_workspace_id, source_workspace_name) = derive_source_workspace(&objects);

    Ok(ParsedArchive {
        archive_digest,
        source_workspace_id,
        source_workspace_name,
        objects,
        manifest,
        attachments_by_path,
        attachments_by_key,
    })
}

pub(crate) fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, ArchiveError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ArchiveError::Invalid("archive stream could not be read")),
        }
    }
    Ok(filled)
}

pub(crate) fn decompress_gzip_bounded(
    input: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, ArchiveError> {
    let limit = u64::try_from(max_bytes)
        .ok()
        .and_then(|v| v.checked_add(1))
        .ok_or(ArchiveError::TooLarge)?;
    let decoder = GzDecoder::new(Cursor::new(input));
    let mut output = Vec::new();
    decoder
        .take(limit)
        .read_to_end(&mut output)
        .map_err(|_| ArchiveError::Invalid("corrupt gzip stream"))?;
    if output.len() > max_bytes {
        return Err(ArchiveError::TooLarge);
    }
    Ok(output)
}

/// Most bytes the files of one archive may hold in memory together: what `HELD_BYTES_FLOOR` allows
/// any archive, and more for one whose files take that much space packed too.
fn held_bytes_max(compressed_bytes: u64) -> u64 {
    compressed_bytes
        .saturating_mul(HELD_BYTES_PER_COMPRESSED)
        .max(HELD_BYTES_FLOOR)
}

/// What an entry counts for beside its content while the archive is read.
fn held_for_entry(path: &[u8], segments: &[String]) -> u64 {
    HELD_BYTES_PER_ENTRY
        + HELD_PATH_COPIES * path.len() as u64
        + HELD_BYTES_PER_PATH_PART * segments.len() as u64
}

/// Streams regular file entries directly out of a gzipped tar stream.
///
/// When `max_total_tar_bytes` is `Some(limit)` (single-request uploads), the total decompressed
/// tar stream (including trailing padding after tar EOF) is capped at `limit`. When `None`
/// (staged multi-part uploads), there is no total stream decompression cap; each individual tar
/// entry and trailing EOF section is bounded by `MAX_ARCHIVE_TAR_BYTES`, and entries above
/// `evidence_store::MAX_OBJECT_BYTES` are drained without buffering them in RAM. The entries, with
/// their paths and the content that is buffered, may hold `held_bytes_max(compressed_bytes)`
/// together.
pub(crate) fn read_gzipped_tar_members<R: Read>(
    reader: R,
    max_total_tar_bytes: Option<u64>,
    compressed_bytes: u64,
) -> Result<Vec<RawTarMember>, ArchiveError> {
    let mut room = held_bytes_max(compressed_bytes);
    let per_entry_limit = MAX_ARCHIVE_TAR_BYTES as u64;
    let initial_limit = max_total_tar_bytes.unwrap_or(per_entry_limit);
    let remaining = Cell::new(initial_limit);
    let exceeded = Cell::new(false);
    let decoder = GzDecoder::new(reader);
    let mut bounded = BoundedReader {
        inner: decoder,
        remaining: &remaining,
        exceeded: &exceeded,
    };
    let members = (|| -> Result<Vec<RawTarMember>, ArchiveError> {
        let mut archive = tar::Archive::new(&mut bounded);
        let mut members = Vec::new();
        let entries = archive
            .entries()
            .map_err(|_| ArchiveError::Invalid("corrupt tar archive"))?;
        for entry_result in entries {
            let mut entry = entry_result.map_err(|_| ArchiveError::Invalid("corrupt tar entry"))?;
            let entry_type = entry.header().entry_type();
            if entry_type.is_dir() {
                if max_total_tar_bytes.is_none() {
                    remaining.set(per_entry_limit);
                }
                continue;
            }
            if !entry_type.is_file() {
                return Err(ArchiveError::Invalid(
                    "archive contains a symlink, hardlink, or non-regular entry",
                ));
            }
            let path_bytes = entry.path_bytes().into_owned();
            // Checked before the path is split into its parts.
            if path_bytes.len() > ENTRY_PATH_BYTES_MAX {
                return Err(ArchiveError::Invalid("archive entry path is too long"));
            }
            let raw_path = std::str::from_utf8(&path_bytes)
                .map_err(|_| ArchiveError::Invalid("archive entry path is not valid UTF-8"))?;
            let segments = normalize_tar_path(raw_path)?;
            // An entry takes memory whatever its content, also when it is empty.
            room = room
                .checked_sub(held_for_entry(&path_bytes, &segments))
                .ok_or(ArchiveError::TooLarge)?;
            let declared_size = entry
                .header()
                .size()
                .map_err(|_| ArchiveError::Invalid("invalid tar entry size"))?;
            if declared_size > per_entry_limit {
                return Err(ArchiveError::TooLarge);
            }

            let payload = if declared_size > evidence_store::MAX_OBJECT_BYTES as u64 {
                // Drain entry inside tar reader without buffering > 8 MiB into RAM.
                let mut sink = io::sink();
                io::copy(&mut entry, &mut sink)
                    .map_err(|_| ArchiveError::Invalid("failed reading tar entry"))?;
                AttachmentPayload::Oversized { declared_size }
            } else {
                room = room
                    .checked_sub(declared_size)
                    .ok_or(ArchiveError::TooLarge)?;
                let capacity =
                    usize::try_from(declared_size).map_err(|_| ArchiveError::TooLarge)?;
                let mut bytes = Vec::with_capacity(capacity);
                entry
                    .read_to_end(&mut bytes)
                    .map_err(|_| ArchiveError::Invalid("failed reading tar entry"))?;
                if bytes.len() as u64 != declared_size {
                    return Err(ArchiveError::Invalid("tar entry truncated"));
                }
                AttachmentPayload::Bytes(bytes)
            };

            members.push(RawTarMember { segments, payload });
            if max_total_tar_bytes.is_none() {
                remaining.set(per_entry_limit);
            }
        }
        Ok(members)
    })();

    if exceeded.get() {
        return Err(ArchiveError::TooLarge);
    }
    let members = members?;
    // Drain any remaining tar EOF padding and force GzDecoder to validate the gzip CRC32 trailer.
    bounded.drain_remaining()?;
    Ok(members)
}

pub(crate) fn normalize_tar_path(raw_path: &str) -> Result<Vec<String>, ArchiveError> {
    if raw_path.is_empty()
        || raw_path.contains('\0')
        || raw_path.contains('\\')
        || raw_path.starts_with('/')
    {
        return Err(ArchiveError::Invalid("archive contains an unsafe path"));
    }
    let mut segments = Vec::new();
    for component in Path::new(raw_path).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                let text = part
                    .to_str()
                    .ok_or(ArchiveError::Invalid("archive path is not valid UTF-8"))?;
                if text.is_empty() {
                    return Err(ArchiveError::Invalid(
                        "archive contains an empty path segment",
                    ));
                }
                segments.push(text.to_owned());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ArchiveError::Invalid(
                    "archive contains a path traversal or absolute path",
                ));
            }
        }
    }
    if segments.is_empty() {
        return Err(ArchiveError::Invalid("archive contains an empty file path"));
    }
    Ok(segments)
}

pub(crate) fn common_single_root_prefix(members: &[RawTarMember]) -> bool {
    let Some(first) = members.first() else {
        return false;
    };
    if first.segments.len() < 2 {
        return false;
    }
    let root = &first.segments[0];
    if root == "attachments" || root == "files" {
        return false;
    }
    members
        .iter()
        .all(|member| member.segments.len() >= 2 && member.segments[0] == *root)
}

fn parse_attachment_filename(name: &str) -> (Option<(String, i32)>, String) {
    let mut offset = 0;
    while let Some(pos) = name[offset..].find("_v") {
        let idx = offset + pos;
        let evidence_id = &name[..idx];
        let after_v = &name[idx + 2..];
        if !evidence_id.is_empty()
            && let Some((version_str, file_name)) = after_v.split_once('_')
            && !version_str.is_empty()
            && version_str.bytes().all(|byte| byte.is_ascii_digit())
            && let Ok(version) = version_str.parse::<i32>()
            && version > 0
            && !file_name.is_empty()
        {
            return (
                Some((evidence_id.to_owned(), version)),
                file_name.to_owned(),
            );
        }
        offset = idx + 2;
        if offset >= name.len() {
            break;
        }
    }
    (None, name.to_owned())
}

fn parse_manifest_jsonl(bytes: &[u8]) -> Result<Vec<ManifestEntry>, ArchiveError> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(ArchiveError::TooLarge);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ArchiveError::Invalid("backup-manifest.jsonl is not valid UTF-8"))?;
    let mut entries = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut entry: ManifestEntry = serde_json::from_str(trimmed)
            .map_err(|_| ArchiveError::Invalid("backup-manifest.jsonl contains malformed JSON"))?;
        entry.id = sanitize_single_line(&entry.id);
        entry.evidence_id = sanitize_single_line(&entry.evidence_id);
        entry.filename = sanitize_single_line(&entry.filename);
        entry.attachment_hash = entry
            .attachment_hash
            .as_deref()
            .map(sanitize_single_line)
            .filter(|hash| !hash.is_empty());
        entry.created_at = entry
            .created_at
            .as_deref()
            .map(sanitize_single_line)
            .filter(|ts| !ts.is_empty());
        entries.push(entry);
    }
    Ok(entries)
}

fn value_to_pk(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => {
            let clean = sanitize_single_line(s);
            (!clean.is_empty()).then_some(clean)
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn derive_source_workspace(objects: &[DjangoObject]) -> (String, Option<String>) {
    // Prefer a ROOT/GLOBAL folder, otherwise the first `core.folder` row, else `"default"`.
    let folders: Vec<&DjangoObject> = objects
        .iter()
        .filter(|obj| obj.model == "core.folder")
        .collect();
    let chosen = folders
        .iter()
        .find(|obj| {
            obj.fields
                .get("content_type")
                .and_then(Value::as_str)
                .is_some_and(|ct| ct.eq_ignore_ascii_case("GL") || ct.eq_ignore_ascii_case("ROOT"))
        })
        .or_else(|| folders.first())
        .copied();
    match chosen {
        Some(folder) => {
            let name = folder
                .fields
                .get("name")
                .and_then(Value::as_str)
                .map(sanitize_single_line)
                .filter(|name| !name.is_empty())
                .map(|name| truncate_chars(&name, 255));
            let workspace_id = sanitize_single_line(&folder.pk);
            let workspace_id = if workspace_id.is_empty() {
                DEFAULT_SOURCE_WORKSPACE_ID.to_owned()
            } else {
                truncate_chars(&workspace_id, 255)
            };
            (workspace_id, name)
        }
        None => (DEFAULT_SOURCE_WORKSPACE_ID.to_owned(), None),
    }
}

const MULTILINE_FIELDS: [&str; 6] = [
    "description",
    "content",
    "observation",
    "notes",
    "comment",
    "comments",
];

fn sanitize_object_fields(fields: Map<String, Value>) -> Map<String, Value> {
    let mut clean = Map::with_capacity(fields.len());
    for (key, value) in fields {
        let clean_key = sanitize_single_line(&key);
        if clean_key.is_empty() {
            continue;
        }
        let preserve_newlines = MULTILINE_FIELDS.contains(&clean_key.as_str());
        clean.insert(clean_key, sanitize_json_value(value, preserve_newlines));
    }
    clean
}

/// Recursively strips NUL and disallowed control characters from every string and object key in
/// untrusted JSON values, optionally preserving newlines and tabs in long text.
pub fn sanitize_json_value(value: Value, preserve_newlines: bool) -> Value {
    match value {
        Value::String(s) => Value::String(if preserve_newlines {
            sanitize_multiline(&s)
        } else {
            sanitize_single_line(&s)
        }),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| sanitize_json_value(item, preserve_newlines))
                .collect(),
        ),
        Value::Object(map) => {
            let mut clean = Map::with_capacity(map.len());
            for (k, v) in map {
                let clean_key = sanitize_single_line(&k);
                if !clean_key.is_empty() {
                    clean.insert(clean_key, sanitize_json_value(v, preserve_newlines));
                }
            }
            Value::Object(clean)
        }
        other => other,
    }
}

/// Removes NUL, disallowed control characters, and Unicode bidi controls from single-line text,
/// converting line breaks and tabs to spaces and collapsing repeated whitespace.
pub fn sanitize_single_line(raw: &str) -> String {
    raw.chars()
        .filter_map(|ch| {
            if matches!(ch, '\n' | '\r' | '\t') {
                Some(' ')
            } else if ch.is_control() || unsafe_file_name_char(ch) {
                None
            } else {
                Some(ch)
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Removes NUL, disallowed control characters, and Unicode bidi controls from long text while
/// preserving normalized newlines (`\n`) and tabs (`\t`).
pub fn sanitize_multiline(raw: &str) -> String {
    raw.replace("\r\n", "\n")
        .replace('\r', "\n")
        .chars()
        .filter(|&ch| matches!(ch, '\n' | '\t') || (!ch.is_control() && !unsafe_file_name_char(ch)))
        .collect::<String>()
        .trim()
        .to_owned()
}

pub fn truncate_chars(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}
