use axum::{Json, extract::State, http::HeaderMap};

use super::{Coverage, store};
use crate::{
    ApiError, ApiFailure, AppState, access,
    control_register::starter_controls::library,
    test_catalog::{
        SHIPPED,
        routes::{AzureConfig, GoogleCloudConfig, sources},
    },
};

#[utoipa::path(
    get,
    path = "/api/connector-coverage",
    operation_id = "readConnectorCoverage",
    responses(
        (status = 200, description = "Every connector the release supports with its state and tests, and for each active framework how many requirements have an intended automated test, only manual evidence, or a connected test whose latest run read its whole scope", body = Coverage),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError),
        (status = 500, description = "The coverage could not be read", body = ApiError)
    )
)]
pub(crate) async fn read(
    State(state): State<AppState>,
    google_cloud: GoogleCloudConfig,
    azure: AzureConfig,
    headers: HeaderMap,
) -> Result<Json<Coverage>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let library = library::shipped()?;
    let sources = sources(&state, &google_cloud, azure, &mut tx, &member.workspace_id).await?;
    let coverage = store::read(&mut tx, member, &sources, SHIPPED, library)
        .await
        .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(coverage))
}
