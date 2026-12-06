use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::{
    ApiFailure, AppState, access, api_error,
    checks::export::{ExportRequest, finish_export, scoped_export},
    connector_contract::portable::{self, Bundle},
    test_catalog,
};

/// The OpenAPI tag the published contract groups this route under.
const OPENAPI_TAG: &str = "connector_contract::routes";

#[utoipa::path(
    post,
    path = "/api/checks/{id}/connector-record",
    operation_id = "exportConnectorCheck",
    tag = OPENAPI_TAG,
    params(("id" = String, Path, description = "Check identifier within the session workspace")),
    request_body = ExportRequest,
    responses(
        (status = 200, description = "Portable connector check record with X-Content-SHA256 integrity pin", body = Bundle, content_type = "application/json",
            headers(("X-Content-SHA256" = String, description = "SHA-256 of the complete download, prefixed by sha256:"))),
        (status = 400, description = "Invalid request", body = crate::ApiError),
        (status = 401, description = "A session is required", body = crate::ApiError),
        (status = 403, description = "Request origin is not allowed", body = crate::ApiError),
        (status = 404, description = "No connector record for this check in the session scope", body = crate::ApiError),
        (status = 422, description = "Stored record cannot be replayed", body = crate::ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportRequest>, JsonRejection>,
) -> Result<Response, ApiFailure> {
    let (mut tx, member, _) = scoped_export(&state, &id, &headers, payload).await?;
    let record = sqlx::query_scalar::<_, sqlx::types::Json<serde_json::Value>>(
        "SELECT record.record FROM connector_check_records record
         JOIN checks ON checks.workspace_id = record.workspace_id AND checks.id = record.check_id
         WHERE record.workspace_id = $1 AND record.check_id = $2
           AND record.record->>'outcome' = checks.status::text",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "not_found"))?;
    let refused = || {
        api_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "connector_export_unavailable",
        )
    };
    let bundle = Bundle {
        format: portable::FORMAT.into(),
        workspace_id: member.workspace_id.clone(),
        check_id: id.clone(),
        record: record.0,
    };
    bundle
        .replay_judged(
            test_catalog::replayable_rules(),
            &test_catalog::replay_judges(),
        )
        .map_err(|_| refused())?;
    let bytes = serde_json::to_vec(&bundle).map_err(|_| refused())?;
    if bytes.len() > open_compliance_google_workspace::portable::MAX_BYTES {
        return Err(refused());
    }
    finish_export(tx, &member, &id).await?;
    let hash = open_compliance_google_workspace::portable::digest(&bytes);
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"connector-check.json\"",
            ),
            (
                header::HeaderName::from_static("x-content-sha256"),
                hash.as_str(),
            ),
        ],
        bytes,
    )
        .into_response())
}
