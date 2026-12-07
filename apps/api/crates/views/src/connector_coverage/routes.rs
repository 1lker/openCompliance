use axum::{Json, extract::State, http::HeaderMap};
use sqlx::{Postgres, Transaction};

use super::{
    ConnectorState, Coverage,
    scopes::{Configured, GoogleWorkspaceConfig},
    store,
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    connector_contract::Provider,
    control_register::starter_controls::library,
    errors, github_routes,
    test_catalog::{SHIPPED, direct},
    test_catalog_routes::{
        AwsConfig, AzureConfig, DigitaloceanConfig, EntraConfig, GoogleCloudConfig, HerokuConfig,
        MongodbAtlasConfig, OktaConfig, RenderConfig, RipplingConfig, sources,
    },
    test_catalog_view::Sources,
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
    heroku: HerokuConfig,
    render: RenderConfig,
    digitalocean: DigitaloceanConfig,
    mongodb_atlas: MongodbAtlasConfig,
    headers: HeaderMap,
) -> Result<Json<Coverage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let coverage = coverage(
        &state,
        &mut tx,
        member,
        Configs {
            google_cloud,
            azure,
            aws,
            okta,
            google_workspace,
            entra,
            rippling,
            heroku,
            render,
            digitalocean,
            mongodb_atlas,
        },
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(coverage))
}

/// The deployment's connector settings a coverage read takes from the request.
pub(crate) struct Configs {
    pub(crate) google_cloud: GoogleCloudConfig,
    pub(crate) azure: AzureConfig,
    pub(crate) aws: AwsConfig,
    pub(crate) okta: OktaConfig,
    pub(crate) google_workspace: GoogleWorkspaceConfig,
    pub(crate) entra: EntraConfig,
    pub(crate) rippling: RipplingConfig,
    pub(crate) heroku: HerokuConfig,
    pub(crate) render: RenderConfig,
    pub(crate) digitalocean: DigitaloceanConfig,
    pub(crate) mongodb_atlas: MongodbAtlasConfig,
}

/// What every connector read takes from the deployment and the workspace: the test catalog's
/// sources and the scopes each connector is configured to read.
async fn inputs(
    state: &AppState,
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    Configs {
        google_cloud,
        azure,
        aws,
        okta,
        google_workspace,
        entra,
        rippling,
        heroku,
        render,
        digitalocean,
        mongodb_atlas,
    }: Configs,
) -> Result<(Sources, Configured), AppError> {
    let sources = sources(
        state,
        &google_cloud,
        azure.clone(),
        &aws,
        entra.clone(),
        &okta,
        &rippling,
        &heroku,
        &render,
        &digitalocean,
        &mongodb_atlas,
        tx,
        &member.workspace_id,
    )
    .await?;
    let github = github_routes::connection(state)
        .filter(|connection| connection.workspace() == member.workspace_id)
        .map(|connection| connection.installation_id());
    let configured = Configured::read(
        tx,
        &member.workspace_id,
        github,
        &google_cloud,
        azure,
        &aws,
        &okta,
        &google_workspace,
        &entra,
        &rippling,
        &heroku,
        &render,
        &digitalocean,
        &mongodb_atlas,
    )
    .await
    .map_err(errors::database_unavailable)?;
    Ok((sources, configured))
}

/// The workspace's connector coverage, read in the guard's transaction.
async fn coverage(
    state: &AppState,
    tx: &mut Transaction<'static, Postgres>,
    member: Member,
    configs: Configs,
) -> Result<Coverage, AppError> {
    let library = library::shipped()?;
    let direct = direct::shipped()?;
    let (sources, configured) = inputs(state, tx, &member, configs).await?;
    store::read(tx, member, &sources, &configured, SHIPPED, library, direct)
        .await
        .map_err(errors::database_unavailable)
}

/// Where each connector stands for the member's workspace, read in the caller's transaction: the
/// state the coverage view gives it, without the framework counts and controls it adds.
pub(crate) async fn connector_states(
    state: &AppState,
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    configs: Configs,
) -> Result<Vec<(Provider, ConnectorState)>, AppError> {
    let (sources, configured) = inputs(state, tx, member, configs).await?;
    store::states(tx, &member.workspace_id, &sources, &configured, SHIPPED)
        .await
        .map_err(errors::database_unavailable)
}
