//! Optional example documents, validated as untrusted input before the first upload.

use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fs::File,
    io::{self, Read},
    os::unix::fs::MetadataExt,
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
    match crate::config::environment_os(DIRECTORY) {
        None => Ok(None),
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
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > limit {
        return Err(invalid(
            "file is not a single-link regular file or exceeds its size limit",
        ));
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
    let directory = directory.canonicalize().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("demo pack directory {}: {error}", directory.display()),
        )
    })?;
    let root = rustix::fs::open(
        &directory,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let manifest = read_file(&root, "manifest.json", MAX_MANIFEST)
        .map_err(|error| invalid(&format!("manifest.json: {error}")))?;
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
        let label = if valid_id(&entry.key) {
            entry.key.as_str()
        } else {
            "<invalid key>"
        };
        let expected = expected_media(&entry)
            .ok_or_else(|| invalid(&format!("{label}: unsupported render or output extension")))?;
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
            || entry.title.chars().count() > open_compliance_core::limits::TITLE_MAX
            || entry
                .title
                .chars()
                .any(evidence_documents::unsafe_file_name_char)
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
            return Err(invalid(&format!(
                "{label}: invalid or duplicate manifest entry"
            )));
        }
        let bytes = read_file(&root, &entry.output, limits.max_bytes() as u64)
            .map_err(|error| invalid(&format!("{label} ({}): {error}", entry.output)))?;
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| invalid(&format!("{label}: total size overflow")))?;
        if total > MAX_TOTAL {
            return Err(invalid(&format!("{label}: total size limit exceeded")));
        }
        let verified = evidence_documents::verify_import_file(limits, &entry.output, &bytes)
            .map_err(|_| {
                invalid(&format!(
                    "{label} ({}): file does not match an allowed document type",
                    entry.output
                ))
            })?;
        if verified.content_type != expected {
            return Err(invalid(&format!(
                "{label} ({}): file media type does not match its render",
                entry.output
            )));
        }
        files.push(Document {
            entry,
            bytes,
            media: verified.content_type,
        });
    }
    Ok(Pack { files })
}

/// Distinguish retired items and controls from invalid IDs, including items still listed under a retired control.
async fn retired_targets(pool: &PgPool, ids: &[String]) -> Result<HashSet<String>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(HashSet::new());
    }
    let retired = sqlx::query_scalar::<_, String>(
        "SELECT i.library_item_id FROM control_evidence_items i
         JOIN control_adoption_entries a ON a.workspace_id = i.workspace_id
           AND a.control_id = i.control_id AND a.library_entry_id = split_part(i.library_item_id, '/', 1)
         JOIN program_controls c ON c.workspace_id = i.workspace_id AND c.id = i.control_id
         JOIN LATERAL (
           SELECT r.status FROM control_evidence_item_revisions r
           WHERE r.workspace_id = i.workspace_id AND r.item_id = i.id
           ORDER BY r.revision DESC LIMIT 1
         ) latest ON true
         WHERE i.workspace_id = $1 AND i.library_item_id = ANY($2)
           AND (latest.status = 'retired' OR c.retired_at IS NOT NULL)",
    )
    .bind(WORKSPACE)
    .bind(ids)
    .fetch_all(pool)
    .await?;
    Ok(retired.into_iter().collect())
}

fn upload_requests(pack: &Pack) -> Vec<String> {
    pack.files
        .iter()
        .map(|file| format!("{REQUEST_PREFIX}{}", file.entry.key))
        .collect()
}

/// The pack's documents `member_id` already uploaded, by the request that stored each.
async fn uploaded(
    pool: &PgPool,
    member_id: &str,
    requests: &[String],
) -> Result<HashMap<String, String>, sqlx::Error> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT request_id, id::text FROM evidence_documents
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = ANY($3)",
    )
    .bind(WORKSPACE)
    .bind(member_id)
    .bind(requests)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().collect())
}

/// Whether a file of the pack still has to be uploaded.
pub(super) async fn needs_upload(pool: &PgPool, pack: &Pack) -> Result<bool, sqlx::Error> {
    let requests = upload_requests(pack);
    let uploaded = uploaded(pool, roster::OPERATOR, &requests).await?;
    Ok(requests
        .iter()
        .any(|request| !uploaded.contains_key(request)))
}

pub(super) async fn seed(
    app: &Router,
    pool: &PgPool,
    actor: &Actor,
    pack: Pack,
) -> Result<(), Box<dyn Error>> {
    let requests = upload_requests(&pack);
    let pin_requests: Vec<String> = requests
        .iter()
        .map(|request| format!("{request}-pin"))
        .collect();
    let existing = uploaded(pool, actor.member_id, &requests).await?;
    let pins: HashSet<String> = sqlx::query_scalar(
        "SELECT request_id FROM control_document_pins
         WHERE workspace_id = $1 AND pinned_by_member_id = $2 AND request_id = ANY($3)",
    )
    .bind(WORKSPACE)
    .bind(actor.member_id)
    .bind(&pin_requests)
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect();
    let needs_pins = pack.files.iter().any(|file| {
        file.entry.library_item_id.is_some()
            && !pins.contains(&format!("{REQUEST_PREFIX}{}-pin", file.entry.key))
    });
    let items = if needs_pins {
        evidence_readiness::adopted_items(app, actor).await?
    } else {
        HashMap::new()
    };
    let pending_items: Vec<String> = pack
        .files
        .iter()
        .filter_map(|document| {
            let id = document.entry.library_item_id.as_ref()?;
            (!pins.contains(&format!("{REQUEST_PREFIX}{}-pin", document.entry.key)))
                .then_some(id.clone())
        })
        .collect();
    let retired = retired_targets(pool, &pending_items).await?;
    for document in &pack.files {
        if let Some(id) = &document.entry.library_item_id
            && !pins.contains(&format!("{REQUEST_PREFIX}{}-pin", document.entry.key))
            && !items.contains_key(id)
            && !retired.contains(id)
        {
            return Err(invalid(&format!(
                "{}: starter evidence item {id} was not adopted",
                document.entry.key
            ))
            .into());
        }
    }
    let evidence_on = if needs_pins {
        Some(first_day(pool).await?)
    } else {
        None
    };
    for document in pack.files {
        let entry = document.entry;
        let request_id = format!("{REQUEST_PREFIX}{}", entry.key);
        let pin_request = format!("{request_id}-pin");
        let pin_missing = entry.library_item_id.is_some() && !pins.contains(&pin_request);
        if existing.contains_key(&request_id) && !pin_missing {
            continue;
        }
        let document_id = if let Some(id) = existing.get(&request_id) {
            id.clone()
        } else {
            let mut location = url::Url::parse("http://localhost/api/documents")?;
            location
                .query_pairs_mut()
                .append_pair("workspaceId", WORKSPACE)
                .append_pair("memberId", actor.member_id)
                .append_pair("requestId", &request_id)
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
            string(&uploaded["document"], "id")?.to_owned()
        };
        if let Some(id) = entry.library_item_id.filter(|_| pin_missing) {
            if retired.contains(&id) {
                tracing::warn!(key = %entry.key, library_item_id = %id, "demo pack evidence item or its control is retired; skipping pin");
                continue;
            }
            let (control, item) = &items[&id];
            let path = format!(
                "/api/controls/{control}/evidence-items/{}/documents",
                string(item, "id")?
            );
            let body = write(
                actor,
                &pin_request,
                json!({
                    "documentId": document_id,
                    "version": 1,
                    "evidenceOn": evidence_on,
                }),
            );
            if let Err(error) = send(app, actor, &path, body).await {
                // The item or control may have been retired before the link request.
                if retired_targets(pool, std::slice::from_ref(&id))
                    .await?
                    .contains(&id)
                {
                    tracing::warn!(key = %entry.key, library_item_id = %id, "demo pack evidence item or its control was retired; skipping pin");
                } else {
                    return Err(error);
                }
            }
        }
    }
    Ok(())
}
