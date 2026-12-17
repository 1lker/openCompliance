//! Optional example documents, validated as untrusted input before the first upload.

use std::{
    collections::{HashMap, HashSet},
    env,
    error::Error,
    fs::File,
    io::{self, Read},
    path::{Component, Path},
};

use axum::Router;
use rustix::fs::{Mode, OFlags};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;

use super::{
    WORKSPACE,
    content::{Actor, send, string, upload},
    evidence_readiness,
    program::{first_day, write},
    roster,
};
use crate::{evidence_store, valid_id};
use open_compliance_controls::evidence_documents::{self, settings::DocumentLimits};

const DIRECTORY: &str = "OPEN_COMPLIANCE_DEMO_PACK_DIRECTORY";
const MAX_MANIFEST: u64 = 256 * 1024;
const MAX_FILES: usize = 100;
const MAX_TOTAL: usize = 60 * 1024 * 1024;
const REQUEST_PREFIX: &str = "example-pack-";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    files: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Entry {
    key: String,
    title: String,
    source: String,
    output: String,
    render: String,
    classification: String,
    owner_role: String,
    kind: String,
    starter_entry: Option<String>,
    library_item_id: Option<String>,
}

struct Document {
    entry: Entry,
    bytes: Vec<u8>,
    media: String,
}
pub(super) struct Pack {
    files: Vec<Document>,
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("demo pack: {message}"))
}

pub(super) fn configured() -> io::Result<Option<Pack>> {
    match env::var_os(DIRECTORY) {
        None => Ok(None),
        Some(value) if value.is_empty() => Ok(None),
        Some(value) => load(
            Path::new(&value),
            &evidence_documents::settings::configure()?,
        )
        .map(Some),
    }
}

fn read_file(root: &impl std::os::fd::AsFd, name: &str, limit: u64) -> io::Result<Vec<u8>> {
    let fd = rustix::fs::openat(
        root,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let file = File::from(fd);
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(invalid("file is not regular or exceeds its size limit"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() as u64 > limit {
        return Err(invalid("file is empty or exceeds its size limit"));
    }
    Ok(bytes)
}

fn relative_source(source: &str) -> bool {
    !source.is_empty()
        && Path::new(source)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        && !source.contains('\\')
}

fn expected_media(entry: &Entry) -> Option<&'static str> {
    let (render, extension) = (entry.render.as_str(), entry.output.rsplit_once('.')?.1);
    match (render, extension) {
        ("pdf", "pdf") => Some("application/pdf"),
        ("docx", "docx") => {
            Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
        }
        ("pptx", "pptx") => {
            Some("application/vnd.openxmlformats-officedocument.presentationml.presentation")
        }
        ("xlsx", "xlsx") => {
            Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        }
        ("copy", "txt") => Some("text/plain"),
        ("copy", "csv") => Some("text/csv"),
        _ => None,
    }
}

pub(super) fn load(directory: &Path, limits: &DocumentLimits) -> io::Result<Pack> {
    let directory = directory.canonicalize()?;
    let root = rustix::fs::open(
        &directory,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let manifest = read_file(&root, "manifest.json", MAX_MANIFEST)?;
    let manifest: Manifest =
        serde_json::from_slice(&manifest).map_err(|_| invalid("invalid manifest schema"))?;
    if manifest.files.is_empty() || manifest.files.len() > MAX_FILES {
        return Err(invalid("invalid file count"));
    }
    let mut keys = HashSet::new();
    let mut names = HashSet::new();
    let mut total = 0usize;
    let mut files = Vec::new();
    for entry in manifest.files {
        let expected = expected_media(&entry)
            .ok_or_else(|| invalid("unsupported render or output extension"))?;
        let file_name_safe = !entry.output.is_empty()
            && entry.output.len() <= 120
            && entry.output.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
            })
            && !entry.output.starts_with('.');
        let library_safe = entry.library_item_id.as_deref().is_none_or(|id| {
            let Some((starter, item)) = id.split_once('/') else {
                return false;
            };
            valid_id(starter)
                && valid_id(item)
                && entry
                    .starter_entry
                    .as_deref()
                    .is_none_or(|value| value == starter)
        });
        if !valid_id(&entry.key)
            || entry.key.len() > 40
            || !keys.insert(entry.key.clone())
            || !file_name_safe
            || !names.insert(entry.output.to_ascii_lowercase())
            || !relative_source(&entry.source)
            || entry.title.trim() != entry.title
            || entry.title.is_empty()
            || entry.title.chars().count() > 160
            || entry.title.chars().any(char::is_control)
            || !matches!(
                entry.classification.as_str(),
                "internal" | "confidential" | "restricted"
            )
            || entry.owner_role != "operator"
            || !matches!(
                entry.kind.as_str(),
                "policy" | "procedure" | "evidence" | "report" | "register" | "deck"
            )
            || entry
                .starter_entry
                .as_deref()
                .is_some_and(|id| !valid_id(id))
            || !library_safe
        {
            return Err(invalid("invalid or duplicate manifest entry"));
        }
        let bytes = read_file(&root, &entry.output, limits.max_bytes() as u64)?;
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| invalid("total size overflow"))?;
        if total > MAX_TOTAL {
            return Err(invalid("total size limit exceeded"));
        }
        let verified = evidence_documents::verify_import_file(limits, &entry.output, &bytes)
            .map_err(|_| invalid("file does not match an allowed document type"))?;
        if verified.content_type != expected {
            return Err(invalid("file media type does not match its render"));
        }
        files.push(Document {
            entry,
            bytes,
            media: verified.content_type,
        });
    }
    Ok(Pack { files })
}

pub(super) async fn seed(
    app: &Router,
    pool: &PgPool,
    actor: &Actor,
    pack: Pack,
) -> Result<(), Box<dyn Error>> {
    let needs_pins = pack
        .files
        .iter()
        .any(|file| file.entry.library_item_id.is_some());
    let items = if needs_pins {
        evidence_readiness::adopted_items(app, actor).await?
    } else {
        HashMap::new()
    };
    for document in &pack.files {
        if let Some(id) = &document.entry.library_item_id {
            if !items.contains_key(id) {
                return Err(invalid("a starter evidence item was not adopted").into());
            }
        }
    }
    let evidence_on = if needs_pins {
        Some(first_day(pool).await?)
    } else {
        None
    };
    for document in pack.files {
        let entry = document.entry;
        let mut location = url::Url::parse("http://localhost/api/documents")?;
        location
            .query_pairs_mut()
            .append_pair("workspaceId", WORKSPACE)
            .append_pair("memberId", actor.member_id)
            .append_pair("requestId", &format!("{REQUEST_PREFIX}{}", entry.key))
            .append_pair("title", &entry.title)
            .append_pair("classification", &entry.classification)
            .append_pair("ownerMemberId", roster::OPERATOR)
            .append_pair("fileName", &entry.output)
            .append_pair(
                "sha256",
                &format!("sha256:{}", evidence_store::sha256(&document.bytes)),
            );
        let uploaded = upload(
            app,
            actor,
            &format!(
                "{}?{}",
                location.path(),
                location.query().unwrap_or_default()
            ),
            &document.media,
            document.bytes,
        )
        .await?;
        if let Some(id) = entry.library_item_id {
            let (control, item) = &items[&id];
            send(app, actor, &format!("/api/controls/{control}/evidence-items/{}/documents", string(item, "id")?),
                write(actor, &format!("{REQUEST_PREFIX}{}-pin", entry.key), json!({"documentId": string(&uploaded["document"], "id")?, "version": uploaded["version"]["version"], "evidenceOn": evidence_on}))).await?;
        }
    }
    Ok(())
}
