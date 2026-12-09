//! Canonical JSON export for approved ISO/IEC 27001:2022 Statement of Applicability versions.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, header},
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    Iso27001SoaEntry, Iso27001SoaHeader,
    store::{read_approved_export, record_event},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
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
        (status = 200, description = "Canonical JSON attachment of the approved 93-control ISO 27001 SoA", body = Iso27001SoaExport,
         headers(
             ("Content-Disposition" = String, description = "Version-based attachment filename"),
             ("X-Content-Digest" = String, description = "SHA-256 hex digest of the frozen SoA content")
         )),
        (status = 400, description = "Invalid actor binding or SoA version ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or session binding refused", body = ApiError),
        (status = 404, description = "SoA version unavailable in this scope", body = ApiError),
        (status = 409, description = "Only approved SoA versions may be exported", body = ApiError),
        (status = 422, description = "Export exceeds 8 MiB limit", body = ApiError),
        (status = 500, description = "SoA export or activity could not be recorded", body = ApiError)
    )
)]
pub async fn download(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportIso27001SoaRequest>, JsonRejection>,
) -> Result<([(header::HeaderName, HeaderValue); 3], Vec<u8>), AppError> {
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
    let filename = HeaderValue::from_str(&format!(
        "attachment; filename=iso-27001-soa-v{}.json",
        snapshot.version.version_number
    ))
    .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
    let bytes = serde_json::to_vec(&snapshot)
        .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
    if bytes.len() > MAX_DOWNLOAD_BYTES {
        return Err(unprocessable(ErrorCode::ExportTooLarge));
    }

    record_event(&mut tx, &member, "iso27001_soa_exported", id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (header::CONTENT_DISPOSITION, filename),
            (CONTENT_DIGEST_HEADER, digest_header),
        ],
        bytes,
    ))
}
