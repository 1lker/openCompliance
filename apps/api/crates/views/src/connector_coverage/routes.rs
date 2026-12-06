use axum::{Json, extract::State, http::HeaderMap};

use super::{
    Coverage,
    scopes::{Configured, GoogleWorkspaceConfig},
    store,
};
use crate::{
    ApiError, ApiFailure, AppState, access,
    control_register::starter_controls::library,
    github_routes,
    test_catalog::{SHIPPED, direct},
    test_catalog_routes::{
        AwsConfig, AzureConfig, EntraConfig, GoogleCloudConfig, OktaConfig, RipplingConfig, sources,
    },
};

#[utoipa::path(
    get,
    path = "/api/connector-coverage",
    operation_id = "readConnectorCoverage",
    responses(
        (status = 200, description = "Every connector the release supports with its state and tests, and for each active framework how many requirements a shipped test maps to directly, how many have only manual evidence, and how many are covered by such a test whose connector is connected and whose latest run read its whole scope in every scope the connector reads now", body = Coverage),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError),
        (status = 500, description = "The coverage could not be read", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn read(
    State(state): State<AppState>,
    google_cloud: GoogleCloudConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    okta: OktaConfig,
    google_workspace: GoogleWorkspaceConfig,
    entra: EntraConfig,
    rippling: RipplingConfig,
    headers: HeaderMap,
) -> Result<Json<Coverage>, ApiFailure> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let library = library::shipped()?;
    let direct = direct::shipped()?;
    let sources = sources(
        &state,
        &google_cloud,
        azure.clone(),
        &aws,
        entra.clone(),
        &okta,
        &rippling,
        &mut tx,
        &member.workspace_id,
    )
    .await?;
    let github = github_routes::connection(&state)
        .filter(|connection| connection.workspace() == member.workspace_id)
        .map(|connection| connection.installation_id());
    let configured = Configured::read(
        &mut tx,
        &member.workspace_id,
        github,
        &google_cloud,
        azure,
        &aws,
        &okta,
        &google_workspace,
        &entra,
        &rippling,
    )
    .await
    .map_err(access::unavailable)?;
    let coverage = store::read(
        &mut tx,
        member,
        &sources,
        &configured,
        SHIPPED,
        library,
        direct,
    )
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)?;
    Ok(Json(coverage))
}
