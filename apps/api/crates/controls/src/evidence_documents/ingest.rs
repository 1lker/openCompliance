use std::{future::poll_fn, pin::Pin};

use axum::{
    Extension, Json,
    body::{Body, Bytes, HttpBody},
    http::{HeaderMap, StatusCode},
};
use sqlx::{PgConnection, Postgres, Transaction};

use super::{
    DIGEST_PREFIX, FILE_NAME_LIMIT, VERSION_FIELDS, file_type,
    settings::DocumentLimits,
    storage::{discard_unreferenced, lock_evidence_object_shared, storage, workspace_document},
    types::{
        DocumentUpload, DocumentVersion, ImportFileError, NewDocumentFields, Received, Upload,
        VerifiedImportFile,
    },
    upload::finish,
};
use crate::{
    AppError, AppState, ErrorCode,
    access::Member,
    errors::{self, database_input, database_unavailable, forbidden, invalid, not_found},
    evidence_store::{self, EvidenceStore},
    valid_id,
    validation::positive_id,
};

/// The document and version an earlier upload with this request ID and credential created.
pub(crate) async fn existing_upload(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
    api_token_id: Option<i64>,
) -> Result<Option<Upload>, AppError> {
    upload_by_request(connection, member, request_id, api_token_id).await
}

/// The upload limits the router carries, resolved only after the caller is authorized. A router
/// built without them serves the documented defaults, so a refusal never depends on them.
pub fn configured(limits: Option<Extension<DocumentLimits>>) -> DocumentLimits {
    limits.map_or_else(DocumentLimits::default, |Extension(limits)| limits)
}

/// The limits a reader is shown: none when private document storage is not configured, because
/// then no file can be stored or read.
pub(crate) fn offered(
    state: &AppState,
    limits: Option<Extension<DocumentLimits>>,
) -> Option<DocumentLimits> {
    state.evidence_store.is_some().then(|| configured(limits))
}

pub fn bind_request(
    member: &Member,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(request_id) {
        return Err(invalid());
    }
    Ok(())
}

/// Checks name, type, size, content and, when the client declares one, its hash before anything
/// is stored. The digest kept is always the one the server computes over the bytes it received.
pub async fn receive(
    limits: &DocumentLimits,
    headers: &HeaderMap,
    file_name: &str,
    declared: Option<&str>,
    body: Body,
) -> Result<Received, AppError> {
    let file_name = validate_file_name(file_name).map_err(|_| invalid())?;
    let declared = declared
        .map(|declared| {
            declared
                .strip_prefix(DIGEST_PREFIX)
                .filter(|digest| evidence_store::validate_digest(digest).is_ok())
                .ok_or_else(invalid)
        })
        .transpose()?;
    let type_not_allowed = || {
        AppError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::DocumentTypeNotAllowed,
        )
    };
    let content_type = limits
        .allowed_type(headers)
        .filter(|content_type| file_type::name_matches(content_type, &file_name))
        .ok_or_else(type_not_allowed)?;
    let bytes = read_limited(body, limits.max_bytes()).await?;
    if bytes.is_empty() {
        return Err(errors::invalid_code(ErrorCode::DocumentEmpty));
    }
    if !file_type::content_matches(&content_type, &bytes) {
        return Err(type_not_allowed());
    }
    let digest = evidence_store::sha256(&bytes);
    if declared.is_some_and(|declared| declared != digest) {
        return Err(errors::invalid_code(ErrorCode::DocumentHashMismatch));
    }
    Ok(Received {
        digest,
        content_type,
        file_name,
        bytes,
    })
}

/// Reads the request body, refusing it as soon as it exceeds the configured size limit.
pub async fn read_limited(mut body: Body, max_bytes: usize) -> Result<Bytes, AppError> {
    let mut bytes = Vec::new();
    while let Some(frame) = poll_fn(|context| Pin::new(&mut body).poll_frame(context)).await {
        let Ok(data) = frame.map_err(|_| invalid())?.into_data() else {
            continue;
        };
        if data.len() > max_bytes - bytes.len() {
            return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
        }
        bytes.extend_from_slice(&data);
    }
    Ok(Bytes::from(bytes))
}

/// Whether an earlier document upload with this request ID carries the same title,
/// classification, owner and file as the request being replayed.
pub fn same_document_upload(
    upload: &Upload,
    fields: &NewDocumentFields<'_>,
    received: &Received,
) -> bool {
    upload.document.title == fields.title
        && upload.document.classification == fields.classification
        && upload.document.owner_member_id == fields.owner_member_id
        && upload.version.version == 1
        && received.matches(&upload.version)
}

/// Stores the version and commits. When the request fails after its object was written, rolls
/// back `tx` before removing the object unless a stored version or capture still names it.
pub(super) async fn store_and_finish(
    state: &AppState,
    mut tx: Transaction<'static, Postgres>,
    member: Member,
    (document, version): (i64, i32),
    request_id: &str,
    received: Received,
) -> Result<(StatusCode, Json<DocumentUpload>), AppError> {
    let store = storage(state)?;
    let digest = received.digest.clone();
    let mut wrote_object = false;
    let stored = store_version(
        &mut tx,
        store,
        &member,
        (document, version),
        request_id,
        received,
        None,
        &mut wrote_object,
    )
    .await;
    let upload = match stored {
        Ok(()) => upload_by_request(&mut tx, &member, request_id, None)
            .await
            .and_then(|upload| {
                upload.ok_or_else(|| database_unavailable(sqlx::Error::RowNotFound))
            }),
        Err(failure) => Err(failure),
    };
    let upload = match upload {
        Ok(upload) => upload,
        Err(failure) => {
            let _ = tx.rollback().await;
            if wrote_object {
                discard_unreferenced(&state.pool, store, &digest).await;
            }
            return Err(failure);
        }
    };
    let outcome = finish(tx, member, upload, true, StatusCode::CREATED).await;
    if outcome.is_err() && wrote_object {
        discard_unreferenced(&state.pool, store, &digest).await;
    }
    outcome
}

/// Validates an uploaded or imported file name: rejects control or Unicode bidirectional
/// characters before trimming ordinary spaces, then rejects empty names, names longer than
/// [`FILE_NAME_LIMIT`] characters, path separators (`/` or `\`), dot-only names (such as `.` or
/// `..`), and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`,
/// `LPT1`–`LPT9`, with or without an extension).
pub fn validate_file_name(file_name: &str) -> Result<String, ImportFileError> {
    if file_name.chars().any(file_type::unsafe_name_character) {
        return Err(ImportFileError::UnsafeFileName);
    }
    let trimmed = file_name.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > FILE_NAME_LIMIT
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed
            .chars()
            .all(|character| character == '.' || character.is_whitespace())
        || is_windows_reserved_name(trimmed)
    {
        return Err(ImportFileError::UnsafeFileName);
    }
    Ok(trimmed.to_owned())
}

fn is_windows_reserved_name(file_name: &str) -> bool {
    let stem = file_name.split('.').next().unwrap_or(file_name).trim_end();
    if stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
    {
        return true;
    }
    let bytes = stem.as_bytes();
    bytes.len() == 4
        && (bytes[..3].eq_ignore_ascii_case(b"COM") || bytes[..3].eq_ignore_ascii_case(b"LPT"))
        && matches!(bytes[3], b'1'..=b'9')
}

/// Checks a file name and raw bytes against the same rules as `POST /api/documents`.
pub fn verify_import_file(
    limits: &DocumentLimits,
    file_name: &str,
    bytes: &[u8],
) -> Result<VerifiedImportFile, ImportFileError> {
    let trimmed = validate_file_name(file_name)?;
    if bytes.is_empty() {
        return Err(ImportFileError::Empty);
    }
    if bytes.len() > limits.max_bytes() {
        return Err(ImportFileError::TooLarge);
    }
    let Some(content_type) = limits.content_types().iter().find(|media_type| {
        file_type::name_matches(media_type, &trimmed)
            && file_type::content_matches(media_type, bytes)
    }) else {
        return Err(ImportFileError::UnsupportedType);
    };
    Ok(VerifiedImportFile {
        file_name: trimmed,
        content_type: content_type.clone(),
        digest: evidence_store::sha256(bytes),
    })
}

/// True when `character` is a control or Unicode bidirectional control disallowed in file names.
pub fn unsafe_file_name_char(character: char) -> bool {
    file_type::unsafe_name_character(character)
}

/// Writes the bytes and the version, and records the upload in Activity: under the member, and
/// naming the API token when the member's token uploaded it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn store_version(
    connection: &mut PgConnection,
    store: &EvidenceStore,
    member: &Member,
    (document, version): (i64, i32),
    request_id: &str,
    received: Received,
    api_token_id: Option<i64>,
    wrote_object: &mut bool,
) -> Result<(), AppError> {
    let size = received.size()?;
    lock_evidence_object_shared(connection, &received.digest).await?;
    received.write(store).await?;
    *wrote_object = true;
    sqlx::query(
        "INSERT INTO evidence_document_versions
            (workspace_id, document_id, version, content_digest, size_bytes, content_type, file_name,
             uploaded_by_member_id, request_id, api_token_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(&member.workspace_id)
    .bind(document)
    .bind(version)
    .bind(&received.digest)
    .bind(size)
    .bind(&received.content_type)
    .bind(&received.file_name)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(api_token_id)
    .execute(&mut *connection)
    .await
    .map_err(database_input)?;
    sqlx::query(
        "INSERT INTO access_events
             (workspace_id, member_id, kind, document_id, document_version, api_token_id)
         VALUES ($1,$2,'document_uploaded',$3,$4,$5)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(document)
    .bind(version)
    .bind(api_token_id)
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

/// The document and version an earlier upload with this request ID and credential created.
pub(super) async fn upload_by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
    api_token_id: Option<i64>,
) -> Result<Option<Upload>, AppError> {
    let found = sqlx::query_as::<_, (String, i32)>(
        "SELECT document_id::text, version FROM evidence_document_versions
         WHERE workspace_id = $1 AND uploaded_by_member_id = $2 AND request_id = $3
           AND api_token_id IS NOT DISTINCT FROM $4",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(api_token_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let Some((document, version)) = found else {
        return Ok(None);
    };
    let document = positive_id(&document)?;
    let current = workspace_document(connection, member, document, false).await?;
    let version = sqlx::query_as::<_, DocumentVersion>(&format!(
        "SELECT {VERSION_FIELDS} FROM evidence_document_versions v
         WHERE (v.workspace_id, v.document_id, v.version) = ($1, $2, $3)"
    ))
    .bind(&member.workspace_id)
    .bind(document)
    .bind(version)
    .fetch_one(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    Ok(Some(Upload {
        document: current,
        version,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_file_name_refuses_leading_or_trailing_control_chars_and_trims_spaces() {
        assert_eq!(validate_file_name(" report.pdf "), Ok("report.pdf".into()));
        for bad in [
            "report.pdf\r\n",
            "\r\nreport.pdf",
            "\treport.pdf",
            "report.pdf\n",
            "\x0Breport.pdf",
            "\x0Creport.pdf",
            "\u{0085}report.pdf",
        ] {
            assert_eq!(
                validate_file_name(bad),
                Err(ImportFileError::UnsafeFileName),
                "expected {bad:?} to be refused"
            );
        }
    }

    #[test]
    fn validate_file_name_refuses_windows_reserved_device_names() {
        let mut reserved = vec![
            "CON".to_owned(),
            "PRN".to_owned(),
            "AUX".to_owned(),
            "NUL".to_owned(),
        ];
        for digit in 1..=9 {
            reserved.push(format!("COM{digit}"));
            reserved.push(format!("LPT{digit}"));
        }
        for stem in &reserved {
            let lower = stem.to_ascii_lowercase();
            let mixed = format!(
                "{}{}",
                stem[..1].to_ascii_uppercase(),
                stem[1..].to_ascii_lowercase()
            );
            for candidate in [
                stem.clone(),
                lower.clone(),
                mixed.clone(),
                format!("{stem}.pdf"),
                format!("{lower}.txt"),
                format!("{mixed}.tar.gz"),
                format!("{stem}."),
                format!("{lower} .pdf"),
                format!(" {stem}.pdf "),
            ] {
                assert_eq!(
                    validate_file_name(&candidate),
                    Err(ImportFileError::UnsafeFileName),
                    "expected Windows device name {candidate:?} to be refused"
                );
            }
        }

        for allowed in [
            "COM0.pdf",
            "COM10.pdf",
            "LPT0.pdf",
            "LPT10.pdf",
            "console.pdf",
            "control.pdf",
            "null.pdf",
            "prn-2026.csv",
            "report.con",
        ] {
            assert_eq!(
                validate_file_name(allowed),
                Ok(allowed.to_owned()),
                "expected ordinary name {allowed:?} to be accepted"
            );
        }
    }
}
