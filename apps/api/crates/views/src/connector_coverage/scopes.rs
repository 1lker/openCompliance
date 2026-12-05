//! The scopes each connector is configured to read now, by the target ID its results carry.
//!
//! A result of a scope that was taken out of the configuration stays recorded, but it neither
//! counts as coverage nor holds a test's count back.

use std::collections::BTreeSet;

use axum::Extension;
use sqlx::PgConnection;

use crate::{
    azure,
    connector_contract::Provider,
    google_cloud::Scope,
    test_catalog_routes::{AwsConfig, AzureConfig, EntraConfig, GoogleCloudConfig},
};

/// The scopes of each connector that lists them. A connector that reads one scope, or that the
/// deployment does not configure, has no entry, and every scope it recorded counts as read.
pub(super) struct Configured(Vec<(Provider, BTreeSet<String>)>);

impl Configured {
    pub(super) async fn read(
        connection: &mut PgConnection,
        workspace: &str,
        google_cloud: &GoogleCloudConfig,
        azure: AzureConfig,
        aws: &AwsConfig,
        entra: &EntraConfig,
    ) -> Result<Self, sqlx::Error> {
        let mut scopes = vec![
            (Provider::Github, repositories(connection, workspace).await?),
            (Provider::EmailDomain, domains(connection, workspace).await?),
        ];
        if let Some(config) = azure::routes::configured_for(azure, workspace) {
            scopes.push((
                Provider::Azure,
                config.subscriptions.iter().cloned().collect(),
            ));
        }
        if let Some(Extension(config)) = aws
            && config.workspace() == workspace
        {
            scopes.push((
                Provider::Aws,
                BTreeSet::from([config.account_id().to_owned()]),
            ));
        }
        // Microsoft Entra ID reads the deployment's tenant; with no tenant set for this
        // workspace, no earlier tenant's result counts.
        scopes.push((
            Provider::Entra,
            match entra {
                Some(Extension(config)) if config.workspace == workspace => {
                    BTreeSet::from([config.tenant_id.clone()])
                }
                _ => BTreeSet::new(),
            },
        ));
        if let Some(projects) = projects(connection, workspace, google_cloud).await? {
            scopes.push((Provider::GoogleCloud, projects));
        }
        Ok(Self(scopes))
    }

    /// Whether a result for `target` is of a scope the connector reads now.
    pub(super) fn holds(&self, provider: Provider, target: &str) -> bool {
        self.0
            .iter()
            .find(|(listed, _)| *listed == provider)
            .is_none_or(|(_, scopes)| scopes.contains(target))
    }
}

/// The repositories the GitHub schedule collects: those selected in its installation, or, while
/// nothing in the installation is decided, the repository the schedule was set for.
async fn repositories(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<BTreeSet<String>, sqlx::Error> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT repo.repository_id::text
         FROM github_check_schedules schedule
         JOIN github_repositories repo
           ON (repo.workspace_id, repo.installation_id)
            = (schedule.workspace_id, schedule.installation_id)
         WHERE schedule.workspace_id = $1 AND repo.decision = 'selected'
         UNION
         SELECT schedule.repository_id::text
         FROM github_check_schedules schedule
         WHERE schedule.workspace_id = $1 AND schedule.repository_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM github_repositories decided
                           WHERE (decided.workspace_id, decided.installation_id)
                               = (schedule.workspace_id, schedule.installation_id)
                             AND decided.decision IS NOT NULL)",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    Ok(ids.into_iter().collect())
}

/// The domains the workspace lists.
async fn domains(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<BTreeSet<String>, sqlx::Error> {
    let names: Vec<String> =
        sqlx::query_scalar("SELECT name FROM email_domains WHERE workspace_id = $1")
            .bind(workspace)
            .fetch_all(connection)
            .await?;
    Ok(names.into_iter().collect())
}

/// The projects the Google Cloud connection shows as in scope: the configured list, or, under an
/// organization, those its latest complete listing named. None before an organization is listed.
async fn projects(
    connection: &mut PgConnection,
    workspace: &str,
    google_cloud: &GoogleCloudConfig,
) -> Result<Option<BTreeSet<String>>, sqlx::Error> {
    let Some(Extension(config)) = google_cloud else {
        return Ok(None);
    };
    if config.workspace != workspace {
        return Ok(None);
    }
    Ok(match &config.scope {
        Scope::Projects(ids) => Some(ids.iter().cloned().collect()),
        Scope::Organization(_) => sqlx::query_scalar::<_, Vec<String>>(
            "SELECT listed_projects FROM google_cloud_runs
             WHERE workspace_id = $1 AND listed_projects IS NOT NULL
             ORDER BY id DESC LIMIT 1",
        )
        .bind(workspace)
        .fetch_optional(connection)
        .await?
        .map(|listed| listed.into_iter().collect()),
    })
}
