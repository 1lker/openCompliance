//! Approved ISO/IEC 27001:2022 Statement of Applicability versions as files: canonical JSON for other
//! tools, and a document to read as PDF or Word.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, header},
    response::Response,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    Iso27001SoaEntry, Iso27001SoaHeader, document,
    store::{read_approved_export, record_event},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    control_register::policies::pdf::MissingCharacters,
    document_files,
    errors::{self, forbidden, invalid, not_found, unprocessable},
    people::{NamesPeople, PersonRef},
    validation::positive_id,
};

const MAX_DOWNLOAD_BYTES: usize = 8 * 1024 * 1024;
const CONTENT_DIGEST_HEADER: header::HeaderName =
    header::HeaderName::from_static("x-content-digest");

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExportIso27001SoaRequest {
    workspace_id: String,
    member_id: String,
    /// Leave it out for the JSON file.
    #[serde(default)]
    format: Iso27001SoaExportFormat,
    /// The language of the document's own words, such as `tr` or `pt-BR`: one of the app's languages.
    /// Without it, or in any other language, they are in English. The JSON file has none.
    #[serde(default)]
    language: String,
    /// Take a PDF with a mark in the place of each character it cannot show. Without it such a file
    /// is refused with those characters named.
    #[serde(default)]
    allow_missing_characters: bool,
}

/// The file a Statement of Applicability is downloaded as.
#[derive(Clone, Copy, Default, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Iso27001SoaExportFormat {
    /// Every field of the version, for other tools.
    #[default]
    Json,
    /// A document to read or print.
    Pdf,
    /// The same document for Word.
    Docx,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Iso27001SoaExport {
    #[schema(minimum = 1, maximum = 1)]
    pub format_version: u8,
    pub version: Iso27001SoaHeader,
    pub entries: Vec<Iso27001SoaEntry>,
}

impl NamesPeople for Iso27001SoaExport {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.version.people()
    }
}

#[utoipa::path(
    post,
    path = "/api/iso-27001/soa-versions/{id}/export",
    operation_id = "exportIso27001SoaVersion",
    params(("id" = String, Path, description = "Approved SoA version ID")),
    request_body = ExportIso27001SoaRequest,
    responses(
        (status = 200, description = "The approved 93-control ISO 27001 SoA as an attachment: canonical JSON, or a document as PDF or DOCX",
         content(
             (Iso27001SoaExport = "application/json"),
             (Vec<u8> = "application/pdf"),
             (Vec<u8> = "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
         ),
         headers(
             ("Content-Disposition" = String, description = "Version-based attachment filename"),
             ("X-Content-Digest" = String, description = "SHA-256 hex digest of the frozen SoA content")
         )),
        (status = 400, description = "Invalid actor binding or SoA version ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "SoA version unavailable in this scope", body = ApiError),
        (status = 409, description = "Only approved SoA versions may be exported", body = ApiError),
        (status = 422, description = "The PDF cannot show some characters of the text (pdf_characters_missing), or the file exceeds the 8 MiB export limit (export_too_large)", body = MissingCharacters),
        (status = 500, description = "SoA export or activity could not be recorded", body = ApiError),
        (status = 503, description = "Other documents are being written (`server_busy`); try again shortly", body = ApiError)
    )
)]
pub async fn download(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportIso27001SoaRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    let turn = open_compliance_core::file_turns::document(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(binding) = payload.map_err(|_| invalid())?;
    if binding.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if binding.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }

    let snapshot = read_approved_export(&mut tx, &member.workspace_id, id).await?;
    let digest = snapshot
        .version
        .content_digest
        .as_deref()
        .ok_or_else(|| AppError::internal(ErrorCode::ExportUnavailable))?;
    let digest_header = HeaderValue::from_str(digest)
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
    let (logo, organization) = match binding.format {
        Iso27001SoaExportFormat::Json => (None, None),
        Iso27001SoaExportFormat::Pdf | Iso27001SoaExportFormat::Docx => {
            let logo =
                open_compliance_core::workspace_logo::load(&mut tx, &member.workspace_id).await;
            let organization: Result<Option<String>, _> =
                sqlx::query_scalar("SELECT display_name FROM workspaces WHERE id = $1")
                    .bind(&member.workspace_id)
                    .fetch_one(&mut *tx)
                    .await;
            (
                logo.map_err(errors::database_unavailable)?,
                organization
                    .map_err(errors::database_unavailable)?
                    .filter(|name| !name.trim().is_empty()),
            )
        }
    };
    // The file is written with no transaction open: the sign-in policy row is held again only to
    // record the export once the file exists.
    tx.commit().await.map_err(errors::database_unavailable)?;
    let version_number = snapshot.version.version_number;
    let ExportIso27001SoaRequest {
        format,
        language,
        allow_missing_characters,
        ..
    } = binding;
    let unavailable = || AppError::internal(ErrorCode::ExportUnavailable);
    let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, AppError> {
        let _turn = turn;
        let logo = logo.and_then(open_compliance_core::workspace_logo::StoredLogo::decode);
        let document = || document::document(&snapshot, organization.as_deref(), &language);
        match format {
            Iso27001SoaExportFormat::Json => {
                serde_json::to_vec(&snapshot).map_err(|_| unavailable())
            }
            Iso27001SoaExportFormat::Pdf => document_files::pdf::render(&document(), logo.as_ref())
                .map_err(|_| unavailable())?
                .accepted(allow_missing_characters),
            Iso27001SoaExportFormat::Docx => {
                document_files::docx::render(&document(), logo.as_ref()).map_err(|_| unavailable())
            }
        }
    })
    .await
    .map_err(|_| unavailable())??;
    if bytes.len() > MAX_DOWNLOAD_BYTES {
        return Err(unprocessable(ErrorCode::ExportTooLarge));
    }
    let (content_type, extension) = match format {
        Iso27001SoaExportFormat::Json => ("application/json", "json"),
        Iso27001SoaExportFormat::Pdf => ("application/pdf", "pdf"),
        Iso27001SoaExportFormat::Docx => (document_files::DOCX, "docx"),
    };

    let mut tx = open_compliance_core::connection_wait::begin(&state.pool)
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    record_event(&mut tx, &member, "iso27001_soa_exported", id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok(open_compliance_core::attachment::response_with_headers(
        content_type,
        &format!("iso-27001-soa-v{version_number}.{extension}"),
        bytes,
        [(CONTENT_DIGEST_HEADER, digest_header)],
    ))
}
