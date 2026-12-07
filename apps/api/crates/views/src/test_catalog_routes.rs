use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::HeaderMap,
};
use sqlx::{Postgres, Transaction};

use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    aws_connector, azure,
    connector_contract::{
        Provider,
        health::{self, HealthState},
    },
    connector_inventory::{self, CollectionState},
    control_register::starter_controls::library,
    digitalocean_connector, errors, github_inventory as github, google_cloud, heroku_connector,
    mongodb_atlas_connector, okta_connector,
    page_cursor::{AfterQuery, after_cursor},
    render_connector, rippling,
    test_catalog::{SHIPPED, direct},
    test_catalog_view::{self as view, Catalog, DetailError, RuleDetail, Sources, Viewer},
};

/// The OpenAPI tag the published contract groups these routes under.
const OPENAPI_TAG: &str = "test_catalog::routes";

fn viewer(member: &Member) -> Viewer<'_> {
    Viewer {
        workspace: &member.workspace_id,
        reviewer: member.reviewer_scope(),
    }
}

pub(crate) type GoogleCloudConfig = Option<Extension<Arc<google_cloud::Config>>>;
pub(crate) type AzureConfig = Option<Extension<Arc<azure::Config>>>;
pub(crate) type AwsConfig = Option<Extension<Arc<aws_connector::Config>>>;
pub(crate) type EntraConfig = Option<Extension<Arc<crate::entra::Config>>>;
pub(crate) type OktaConfig = Option<Extension<Arc<okta_connector::Config>>>;
pub(crate) type RipplingConfig = Option<Extension<Arc<rippling::Config>>>;
pub(crate) type HerokuConfig = Option<Extension<Arc<heroku_connector::Config>>>;
pub(crate) type RenderConfig = Option<Extension<Arc<render_connector::Config>>>;
pub(crate) type DigitaloceanConfig = Option<Extension<Arc<digitalocean_connector::Config>>>;
pub(crate) type MongodbAtlasConfig = Option<Extension<Arc<mongodb_atlas_connector::Config>>>;

/// Each source's connection health for the workspace, as the connector inventory gates it. A
/// source the deployment does not configure, one an operator disconnected, or GitHub with its
/// configured repository left out of the selection reads as not configured: its rules are
/// disabled and no view calls it connected. A source that collects reads its recorded health;
/// GitHub, Google Cloud, Azure, AWS, Microsoft Entra ID and Okta, configured by the deployment,
/// read as configured until a run or validation records one.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn sources(
    state: &AppState,
    google_cloud: &GoogleCloudConfig,
    azure: AzureConfig,
    aws: &AwsConfig,
    entra: EntraConfig,
    okta: &OktaConfig,
    rippling: &RipplingConfig,
    heroku: &HerokuConfig,
    render: &RenderConfig,
    digitalocean: &DigitaloceanConfig,
    mongodb_atlas: &MongodbAtlasConfig,
    tx: &mut Transaction<'static, Postgres>,
    workspace: &str,
) -> Result<Sources, AppError> {
    let github_connection = crate::github_routes::connection(state)
        .filter(|connection| connection.workspace() == workspace);
    let github_installation = github_connection.map(|connection| connection.installation_id());
    let github = match github_connection {
        Some(connection)
            if github::collecting(tx, connection)
                .await
                .map_err(errors::database_unavailable)? =>
        {
            match health::current(tx, workspace, Provider::Github)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            }
        }
        _ => HealthState::NotConfigured,
    };
    let recorded = health::current(tx, workspace, Provider::GoogleWorkspace)
        .await
        .map_err(errors::database_unavailable)?;
    let google = match connector_inventory::collection_state(
        tx,
        workspace,
        Provider::GoogleWorkspace,
        recorded != HealthState::NotConfigured,
    )
    .await
    .map_err(errors::database_unavailable)?
    {
        CollectionState::Connected => recorded,
        CollectionState::NotConfigured | CollectionState::Disconnected => {
            HealthState::NotConfigured
        }
    };
    let slack = health::current(tx, workspace, Provider::Slack)
        .await
        .map_err(errors::database_unavailable)?;
    let github_interval_hours = sqlx::query_scalar::<_, i32>(
        "SELECT interval_hours FROM github_check_schedules WHERE workspace_id = $1 AND enabled",
    )
    .bind(workspace)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    let google_cloud = google_cloud
        .as_ref()
        .map(|Extension(config)| config)
        .filter(|config| config.workspace == workspace);
    let cloud = match google_cloud {
        Some(_) => match health::current(tx, workspace, Provider::GoogleCloud)
            .await
            .map_err(errors::database_unavailable)?
        {
            HealthState::NotConfigured => HealthState::Configured,
            recorded => recorded,
        },
        None => HealthState::NotConfigured,
    };
    let google_cloud_interval_hours = match google_cloud {
        Some(_) => sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM google_cloud_schedules WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?,
        None => None,
    };
    let email_domain = health::current(tx, workspace, Provider::EmailDomain)
        .await
        .map_err(errors::database_unavailable)?;
    let email_domain_interval_hours = sqlx::query_scalar::<_, i32>(
        "SELECT interval_hours FROM email_domain_schedules
         WHERE workspace_id = $1 AND interval_hours IS NOT NULL",
    )
    .bind(workspace)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    let azure = azure::routes::configured_for(azure, workspace);
    let azure_health = match azure {
        Some(_) => {
            match connector_inventory::collection_state(tx, workspace, Provider::Azure, true)
                .await
                .map_err(errors::database_unavailable)?
            {
                CollectionState::Connected => {
                    match health::current(tx, workspace, Provider::Azure)
                        .await
                        .map_err(errors::database_unavailable)?
                    {
                        HealthState::NotConfigured => HealthState::Configured,
                        recorded => recorded,
                    }
                }
                CollectionState::NotConfigured | CollectionState::Disconnected => {
                    HealthState::NotConfigured
                }
            }
        }
        None => HealthState::NotConfigured,
    };
    let azure_interval_hours = if azure.is_some() && azure_health != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM azure_check_schedules WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // AWS reads as configured where the deployment configures an account for this workspace and
    // an operator has not disconnected it, until a run or verification records health.
    let aws_configured = aws
        .as_ref()
        .is_some_and(|Extension(config)| config.workspace() == workspace);
    let aws =
        match connector_inventory::collection_state(tx, workspace, Provider::Aws, aws_configured)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Aws)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        };
    let aws_interval_hours = if aws != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM aws_check_schedules WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // Microsoft Entra ID is configured by the deployment for one workspace; before its first
    // run it reads as configured.
    let entra_configured = crate::entra::routes::configured_for(entra, workspace).is_some();
    let entra = if entra_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::Entra, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Entra)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let entra_interval_hours = if entra != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM entra_check_schedules WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // Okta is configured by the deployment for one workspace; before its first run it reads as
    // configured.
    let okta_configured = okta_connector::routes::configured_for(okta, workspace).is_some();
    let okta = if okta_configured {
        match connector_inventory::collection_state(tx, workspace, Provider::Okta, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Okta)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let okta_interval_hours = if okta != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM okta_check_schedules WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // Rippling is configured by the deployment for one workspace; before its first run it reads
    // as configured.
    let rippling = if rippling::routes::configured_for(rippling, workspace).is_some() {
        match connector_inventory::collection_state(tx, workspace, Provider::Rippling, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Rippling)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let rippling_interval_hours = if rippling != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM rippling_check_schedules
             WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // Heroku: configured by the deployment for this workspace and connected with a sealed token.
    let heroku_configured = heroku_connector::routes::configured_for(heroku, workspace).is_some();
    let heroku_connected: bool = if heroku_configured {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM heroku_connections WHERE workspace_id = $1)",
        )
        .bind(workspace)
        .fetch_one(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        false
    };
    let heroku = if heroku_connected {
        match connector_inventory::collection_state(tx, workspace, Provider::Heroku, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Heroku)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let heroku_interval_hours = if heroku != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM heroku_check_schedules
             WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // Render: configured by the deployment for this workspace and connected with a sealed token.
    let render_configured = render_connector::routes::configured_for(render, workspace).is_some();
    let render_connected: bool = if render_configured {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM render_connections WHERE workspace_id = $1)",
        )
        .bind(workspace)
        .fetch_one(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        false
    };
    let render = if render_connected {
        match connector_inventory::collection_state(tx, workspace, Provider::Render, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => match health::current(tx, workspace, Provider::Render)
                .await
                .map_err(errors::database_unavailable)?
            {
                HealthState::NotConfigured => HealthState::Configured,
                recorded => recorded,
            },
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let render_interval_hours = if render != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM render_check_schedules
             WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // DigitalOcean: configured by the deployment for this workspace and connected with a sealed token.
    let digitalocean_configured =
        digitalocean_connector::routes::configured_for(digitalocean, workspace).is_some();
    let digitalocean_connected: bool = if digitalocean_configured {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM digitalocean_connections WHERE workspace_id = $1)",
        )
        .bind(workspace)
        .fetch_one(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        false
    };
    let digitalocean = if digitalocean_connected {
        match connector_inventory::collection_state(tx, workspace, Provider::Digitalocean, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => {
                match health::current(tx, workspace, Provider::Digitalocean)
                    .await
                    .map_err(errors::database_unavailable)?
                {
                    HealthState::NotConfigured => HealthState::Configured,
                    recorded => recorded,
                }
            }
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let digitalocean_interval_hours = if digitalocean != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM digitalocean_check_schedules
             WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    // MongoDB Atlas: configured by the deployment for this workspace and connected with a sealed client secret.
    let mongodb_atlas_configured =
        mongodb_atlas_connector::routes::configured_for(mongodb_atlas, workspace).is_some();
    let mongodb_atlas_connected: bool = if mongodb_atlas_configured {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM mongodb_atlas_connections WHERE workspace_id = $1)",
        )
        .bind(workspace)
        .fetch_one(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        false
    };
    let mongodb_atlas = if mongodb_atlas_connected {
        match connector_inventory::collection_state(tx, workspace, Provider::MongodbAtlas, true)
            .await
            .map_err(errors::database_unavailable)?
        {
            CollectionState::Connected => {
                match health::current(tx, workspace, Provider::MongodbAtlas)
                    .await
                    .map_err(errors::database_unavailable)?
                {
                    HealthState::NotConfigured => HealthState::Configured,
                    recorded => recorded,
                }
            }
            CollectionState::NotConfigured | CollectionState::Disconnected => {
                HealthState::NotConfigured
            }
        }
    } else {
        HealthState::NotConfigured
    };
    let mongodb_atlas_interval_hours = if mongodb_atlas != HealthState::NotConfigured {
        sqlx::query_scalar::<_, i32>(
            "SELECT interval_hours FROM mongodb_atlas_check_schedules
             WHERE workspace_id = $1 AND enabled",
        )
        .bind(workspace)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        None
    };
    Ok(Sources {
        health: vec![
            (Provider::Github, github),
            (Provider::GoogleWorkspace, google),
            (Provider::GoogleCloud, cloud),
            (Provider::Slack, slack),
            (Provider::EmailDomain, email_domain),
            (Provider::Azure, azure_health),
            (Provider::Aws, aws),
            (Provider::Entra, entra),
            (Provider::Okta, okta),
            (Provider::Rippling, rippling),
            (Provider::Heroku, heroku),
            (Provider::Render, render),
            (Provider::Digitalocean, digitalocean),
            (Provider::MongodbAtlas, mongodb_atlas),
        ],
        github_installation,
        github_interval_hours,
        google_cloud_interval_hours,
        email_domain_interval_hours,
        azure_interval_hours,
        aws_interval_hours,
        entra_interval_hours,
        okta_interval_hours,
        rippling_interval_hours,
        heroku_interval_hours,
        render_interval_hours,
        digitalocean_interval_hours,
        mongodb_atlas_interval_hours,
    })
}

#[utoipa::path(
    get,
    path = "/api/test-catalog",
    operation_id = "listTestCatalog",
    tag = OPENAPI_TAG,
    responses(
        (status = 200, description = "Shipped rules with their versions, permissions, cadence, the requirements each maps to directly and per-scope state, plus stored results of unknown rules. The workspace's custom rules page through /api/test-catalog/custom-rules", body = Catalog),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator or reviewer access is required", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The catalog could not be read", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn list(
    State(state): State<AppState>,
    google_cloud: GoogleCloudConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    entra: EntraConfig,
    okta: OktaConfig,
    rippling: RipplingConfig,
    heroku: HerokuConfig,
    render: RenderConfig,
    digitalocean: DigitaloceanConfig,
    mongodb_atlas: MongodbAtlasConfig,
    headers: HeaderMap,
) -> Result<Json<Catalog>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let direct = direct::shipped()?;
    let sources = sources(
        &state,
        &google_cloud,
        azure,
        &aws,
        entra,
        &okta,
        &rippling,
        &heroku,
        &render,
        &digitalocean,
        &mongodb_atlas,
        &mut tx,
        &member.workspace_id,
    )
    .await?;
    let mut catalog = view::catalog(&mut tx, viewer(&member), &sources, SHIPPED, direct)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    catalog.access = Some(member);
    Ok(Json(catalog))
}

#[utoipa::path(
    get,
    path = "/api/test-catalog/{ruleId}",
    operation_id = "readTestCatalogRule",
    tag = OPENAPI_TAG,
    params(
        ("ruleId" = String, Path, description = "Rule identifier, such as github.change-approval"),
        ("after" = Option<String>, Query, description = "The nextAfter value of the previous page of runs")
    ),
    responses(
        (status = 200, description = "The rule's entry, its runs newest first, the controls that pin it and name it, the starter controls that name it, and its settings; a reviewer gets no settings and reads the values recorded on each result", body = RuleDetail),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Operator or reviewer access is required", body = ApiError),
        (status = 404, description = "Unknown rule, or no selected record of it for this reviewer", body = ApiError),
        (status = 500, description = "The rule could not be read", body = ApiError)
    )
)]
#[allow(clippy::too_many_arguments)]
pub async fn read(
    State(state): State<AppState>,
    google_cloud: GoogleCloudConfig,
    azure: AzureConfig,
    aws: AwsConfig,
    entra: EntraConfig,
    okta: OktaConfig,
    rippling: RipplingConfig,
    heroku: HerokuConfig,
    render: RenderConfig,
    digitalocean: DigitaloceanConfig,
    mongodb_atlas: MongodbAtlasConfig,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<AfterQuery>, QueryRejection>,
) -> Result<Json<RuleDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(rule_id) = path.map_err(|_| errors::not_found())?;
    let after = after_cursor(query)?;
    let library = library::shipped()?;
    let direct = direct::shipped()?;
    let sources = sources(
        &state,
        &google_cloud,
        azure,
        &aws,
        entra,
        &okta,
        &rippling,
        &heroku,
        &render,
        &digitalocean,
        &mongodb_atlas,
        &mut tx,
        &member.workspace_id,
    )
    .await?;
    let mut detail = view::rule(
        &mut tx,
        viewer(&member),
        &sources,
        SHIPPED,
        library,
        direct,
        &rule_id,
        after.as_deref(),
    )
    .await
    .map_err(|error| match error {
        DetailError::NotFound => errors::not_found(),
        DetailError::InvalidCursor => errors::invalid(),
        DetailError::Database(error) => errors::database_unavailable(error),
    })?;
    // A reviewer reads the values recorded on each result shared with them, never the
    // workspace's live settings.
    if !member.is_reviewer() {
        detail.settings =
            crate::test_settings_routes::read(&mut tx, &member.workspace_id, &rule_id, member.role)
                .await
                .map_err(errors::database_unavailable)?;
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    detail.access = Some(member);
    Ok(Json(detail))
}
