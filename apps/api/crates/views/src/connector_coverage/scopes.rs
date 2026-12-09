//! The scopes each connector is configured to read now, by the target ID its results carry.
//!
//! A test counts only when the latest result of every scope it applies to read it whole, so the
//! scopes come from the configuration and never from the results: a configured scope with no
//! result is not read whole. A result of a scope that was taken out of the configuration stays
//! recorded, but it neither counts as coverage nor holds a test's count back.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
    sync::Arc,
};

use axum::Extension;
use sqlx::PgConnection;

use crate::{
    azure, azure_devops, bitbucket, cloudflare,
    connector_contract::Provider,
    connector_inventory::{self, CollectionState},
    crowdstrike_falcon, digitalocean_connector,
    github_tests::rules::ORGANIZATION_RULES,
    gitlab,
    google_cloud::Scope,
    google_routes, heroku_connector, intune, jamf_pro, jira, jumpcloud_connector, linear,
    microsoft_defender_endpoint, mongodb_atlas_connector, netlify, okta_connector,
    render_connector, rippling, supabase,
    test_catalog::reads_email_domain,
    test_catalog_routes::{
        AwsConfig, AzureConfig, AzureDevopsConfig, BitbucketConfig, EntraConfig, GitlabConfig,
        GoogleCloudConfig, JumpcloudConfig, OktaConfig, PlatformConfigs, RipplingConfig,
    },
    test_settings, vercel,
};

pub(crate) type GoogleWorkspaceConfig = Option<Extension<Arc<google_routes::Config>>>;

/// What a test must have read: the scopes its connector is configured to read for it.
pub(super) enum Scopes<'a> {
    /// The connector is not configured for the workspace, so it lists none and the latest
    /// result of every scope it recorded stands.
    Recorded,
    /// Exactly these scopes. A test counts when every one has a complete latest result.
    Only(&'a BTreeSet<String>),
    /// The connector reads scopes it cannot list now, so no test counts and every scope it
    /// recorded shows what it read.
    Unlisted,
}

impl Scopes<'_> {
    /// Whether a result for `target` is of a scope the test is read in now.
    pub(super) fn holds(&self, target: &str) -> bool {
        match self {
            Self::Recorded | Self::Unlisted => true,
            Self::Only(scopes) => scopes.contains(target),
        }
    }
}

/// A connector that reads one list of scopes for every one of its tests.
enum Listed {
    Only(BTreeSet<String>),
    Unlisted,
}

/// The scopes of each connector that lists them. GitHub reads repositories for its repository
/// rules and an organization for its organization rule, email domains split by whether the
/// domain sends mail, and Rippling's end-date rule needs none of its device parameters, so those
/// three answer per rule.
pub(super) struct Configured {
    github_repositories: BTreeSet<String>,
    github_organization: BTreeSet<String>,
    rippling_workers: BTreeSet<String>,
    intune_rules: BTreeMap<&'static str, BTreeSet<String>>,
    jamf_pro_rules: BTreeMap<&'static str, BTreeSet<String>>,
    empty: BTreeSet<String>,
    sending_domains: BTreeSet<String>,
    parked_domains: BTreeSet<String>,
    ado_organization: BTreeSet<String>,
    ado_projects: BTreeSet<String>,
    ado_repositories: BTreeSet<String>,
    bitbucket_workspace: BTreeSet<String>,
    bitbucket_repositories: BTreeSet<String>,
    listed: Vec<(Provider, Listed)>,
}

impl Configured {
    /// `github` is the installation of the deployment's GitHub connection when it serves the
    /// workspace.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn read(
        connection: &mut PgConnection,
        workspace: &str,
        github: Option<NonZeroU64>,
        google_cloud: &GoogleCloudConfig,
        azure: AzureConfig,
        aws: &AwsConfig,
        okta: &OktaConfig,
        google: &GoogleWorkspaceConfig,
        entra: &EntraConfig,
        rippling: &RipplingConfig,
        jumpcloud: &JumpcloudConfig,
        platforms: &PlatformConfigs,
    ) -> Result<Self, sqlx::Error> {
        let (sending_domains, parked_domains) = domains(connection, workspace).await?;
        let mut listed = Vec::new();
        if let Some(config) = azure::routes::configured_for(azure, workspace) {
            listed.push((
                Provider::Azure,
                Listed::Only(config.subscriptions.iter().cloned().collect()),
            ));
        }
        if let Some(Extension(config)) = aws
            && config.workspace() == workspace
        {
            listed.push((
                Provider::Aws,
                Listed::Only(BTreeSet::from([config.account_id().to_owned()])),
            ));
        }
        // Microsoft Entra ID reads the deployment's tenant; with no tenant set for this
        // workspace, no earlier tenant's result counts.
        listed.push((
            Provider::Entra,
            Listed::Only(match entra {
                Some(Extension(config)) if config.workspace == workspace => {
                    BTreeSet::from([config.tenant_id.clone()])
                }
                _ => BTreeSet::new(),
            }),
        ));
        // Okta reads the deployment's org; with no org set for this workspace, no earlier org's
        // result counts.
        listed.push((
            Provider::Okta,
            Listed::Only(
                match okta_connector::routes::configured_for(okta, workspace) {
                    Some(config) => BTreeSet::from([config.org().to_owned()]),
                    None => BTreeSet::new(),
                },
            ),
        ));
        // Rippling reads the deployment's company. With none set for this workspace, while a
        // parameter that decides which devices are in scope is unset, or while the latest run was
        // made with one unset, no result counts: that run decided no device, and setting the
        // parameter afterwards does not decide it.
        // The end-date rule reads the workers, which no device parameter decides: it counts
        // whenever Rippling reads this workspace's company.
        let mut rippling_scopes = BTreeSet::new();
        let mut rippling_workers = BTreeSet::new();
        if let Some(_config) = rippling::routes::configured_for(rippling, workspace) {
            rippling_workers.insert(rippling::rules::TARGET.to_owned());
            let settings =
                test_settings::resolve(connection, workspace, &rippling::rules::PARAMETERS).await?;
            if rippling::rules::Parameters::from_settings(&settings).decided()
                && rippling::latest_run_decided(connection, workspace).await?
            {
                rippling_scopes.insert(rippling::rules::TARGET.to_owned());
            }
        }
        listed.push((Provider::Rippling, Listed::Only(rippling_scopes)));
        let jumpcloud_scopes =
            match jumpcloud_connector::routes::configured_for(jumpcloud, workspace) {
                Some(_) => {
                    match jumpcloud_connector::store::connected_org(connection, workspace).await? {
                        Some(org_id) => BTreeSet::from([org_id]),
                        None => BTreeSet::new(),
                    }
                }
                None => BTreeSet::new(),
            };
        listed.push((Provider::Jumpcloud, Listed::Only(jumpcloud_scopes)));
        listed.push((
            Provider::Supabase,
            Listed::Only(
                match supabase::routes::configured_for(&platforms.supabase, workspace) {
                    Some(config) => BTreeSet::from([config.target().to_owned()]),
                    None => BTreeSet::new(),
                },
            ),
        ));
        listed.push((
            Provider::Vercel,
            Listed::Only(
                match vercel::routes::configured_for(&platforms.vercel, workspace) {
                    Some(config) => BTreeSet::from([config.target().to_owned()]),
                    None => BTreeSet::new(),
                },
            ),
        ));
        listed.push((
            Provider::Cloudflare,
            Listed::Only(
                match cloudflare::routes::configured_for(&platforms.cloudflare, workspace) {
                    Some(config) => BTreeSet::from([config.target().to_owned()]),
                    None => BTreeSet::new(),
                },
            ),
        ));
        listed.push((
            Provider::Netlify,
            Listed::Only(
                match netlify::routes::configured_for(&platforms.netlify, workspace) {
                    Some(config) => BTreeSet::from([config.target().to_owned()]),
                    None => BTreeSet::new(),
                },
            ),
        ));
        let mut intune_rules = BTreeMap::new();
        if let Some(config) = intune::routes::configured_for(&platforms.intune, workspace) {
            for rule in intune::rules::RULES {
                let mut scopes = BTreeSet::new();
                if intune::rule_scope_decided(connection, workspace, config.tenant_id(), rule.id)
                    .await?
                {
                    scopes.insert(config.tenant_id().to_owned());
                }
                intune_rules.insert(rule.id, scopes);
            }
        }
        let mut jamf_pro_rules = BTreeMap::new();
        if let Some(config) = jamf_pro::routes::configured_for(&platforms.jamf_pro, workspace) {
            for rule in jamf_pro::rules::RULES {
                let mut scopes = BTreeSet::new();
                if jamf_pro::rule_scope_decided(
                    connection,
                    workspace,
                    config.server_host(),
                    rule.id,
                )
                .await?
                {
                    scopes.insert(config.server_host().to_owned());
                }
                jamf_pro_rules.insert(rule.id, scopes);
            }
        }
        // CrowdStrike Falcon reads the deployment's cloud base URL. With none set for this
        // workspace, or while the latest run for that base URL did not reach a decided outcome
        // under current settings, no result counts.
        let mut crowdstrike_scopes = BTreeSet::new();
        if let Some(config) =
            crowdstrike_falcon::routes::configured_for(&platforms.crowdstrike_falcon, workspace)
        {
            let settings =
                test_settings::resolve(connection, workspace, &crowdstrike_falcon::PARAMETERS)
                    .await?;
            if crowdstrike_falcon::latest_run_decided(
                connection,
                workspace,
                config.base_url(),
                &settings,
            )
            .await?
            {
                crowdstrike_scopes.insert(config.base_url().to_owned());
            }
        }
        listed.push((
            Provider::CrowdstrikeFalcon,
            Listed::Only(crowdstrike_scopes),
        ));
        // Microsoft Defender for Endpoint reads the deployment's tenant. With none set for this
        // workspace, or while the latest run for that tenant did not reach a decided outcome under
        // current settings, no result counts.
        let mut defender_scopes = BTreeSet::new();
        if let Some(config) = microsoft_defender_endpoint::routes::configured_for(
            &platforms.microsoft_defender_endpoint,
            workspace,
        ) {
            let settings = test_settings::resolve(
                connection,
                workspace,
                &microsoft_defender_endpoint::PARAMETERS,
            )
            .await?;
            if microsoft_defender_endpoint::latest_run_decided(
                connection,
                workspace,
                config.tenant_id(),
                &settings,
            )
            .await?
            {
                defender_scopes.insert(config.tenant_id().to_owned());
            }
        }
        listed.push((
            Provider::MicrosoftDefenderEndpoint,
            Listed::Only(defender_scopes),
        ));
        // Jira Cloud reads the deployment's Atlassian Cloud ID. With none set for this workspace,
        // or while the latest run for that Cloud ID did not reach a decided outcome under current
        // settings, no result counts.
        let mut jira_scopes = BTreeSet::new();
        if let Some(config) = jira::routes::configured_for(&platforms.jira, workspace) {
            let settings = test_settings::resolve(connection, workspace, &jira::PARAMETERS).await?;
            if jira::latest_run_decided(connection, workspace, config.cloud_id(), &settings).await?
            {
                jira_scopes.insert(config.cloud_id().to_owned());
            }
        }
        listed.push((Provider::Jira, Listed::Only(jira_scopes)));
        // Linear reads the deployment's organization slug. With none set for this workspace, or
        // while the latest run for that organization did not reach a decided outcome under current
        // settings, no result counts.
        let mut linear_scopes = BTreeSet::new();
        if let Some(config) = linear::routes::configured_for(&platforms.linear, workspace) {
            let settings =
                test_settings::resolve(connection, workspace, &linear::PARAMETERS).await?;
            if linear::latest_run_decided(connection, workspace, config.organization(), &settings)
                .await?
            {
                linear_scopes.insert(config.organization().to_owned());
            }
        }
        listed.push((Provider::Linear, Listed::Only(linear_scopes)));
        if let Some(projects) = projects(connection, workspace, google_cloud).await? {
            listed.push((Provider::GoogleCloud, projects));
        }
        if let Some(team) = slack_team(connection, workspace).await? {
            listed.push((Provider::Slack, Listed::Only(BTreeSet::from([team]))));
        }
        let heroku_scopes =
            if heroku_connector::routes::configured_for(&platforms.heroku, workspace).is_some()
                && connector_inventory::collection_state(
                    connection,
                    workspace,
                    Provider::Heroku,
                    true,
                )
                .await?
                    == CollectionState::Connected
            {
                connected_target(connection, "heroku_connections", workspace)
                    .await?
                    .into_iter()
                    .collect()
            } else {
                BTreeSet::new()
            };
        listed.push((Provider::Heroku, Listed::Only(heroku_scopes)));
        let render_scopes =
            if render_connector::routes::configured_for(&platforms.render, workspace).is_some()
                && connector_inventory::collection_state(
                    connection,
                    workspace,
                    Provider::Render,
                    true,
                )
                .await?
                    == CollectionState::Connected
            {
                connected_target(connection, "render_connections", workspace)
                    .await?
                    .into_iter()
                    .collect()
            } else {
                BTreeSet::new()
            };
        listed.push((Provider::Render, Listed::Only(render_scopes)));
        let digitalocean_scopes =
            if digitalocean_connector::routes::configured_for(&platforms.digitalocean, workspace)
                .is_some()
                && connector_inventory::collection_state(
                    connection,
                    workspace,
                    Provider::Digitalocean,
                    true,
                )
                .await?
                    == CollectionState::Connected
            {
                connected_target(connection, "digitalocean_connections", workspace)
                    .await?
                    .into_iter()
                    .collect()
            } else {
                BTreeSet::new()
            };
        listed.push((Provider::Digitalocean, Listed::Only(digitalocean_scopes)));
        let mongodb_atlas_scopes =
            if mongodb_atlas_connector::routes::configured_for(&platforms.mongodb_atlas, workspace)
                .is_some()
                && connector_inventory::collection_state(
                    connection,
                    workspace,
                    Provider::MongodbAtlas,
                    true,
                )
                .await?
                    == CollectionState::Connected
            {
                connected_target(connection, "mongodb_atlas_connections", workspace)
                    .await?
                    .into_iter()
                    .collect()
            } else {
                BTreeSet::new()
            };
        listed.push((Provider::MongodbAtlas, Listed::Only(mongodb_atlas_scopes)));
        if let Some(Extension(config)) = google
            && config.workspace() == workspace
        {
            listed.push((
                Provider::GoogleWorkspace,
                Listed::Only(BTreeSet::from([config.customer().to_owned()])),
            ));
        }
        listed.push((
            Provider::Gitlab,
            Listed::Only(gitlab_projects(connection, workspace, &platforms.gitlab).await?),
        ));
        let (ado_organization, ado_projects, ado_repositories) =
            azure_devops_scopes(connection, workspace, &platforms.azure_devops).await?;
        let (bitbucket_workspace, bitbucket_repositories) =
            bitbucket_scopes(connection, workspace, &platforms.bitbucket).await?;
        Ok(Self {
            github_repositories: repositories(connection, workspace, github).await?,
            github_organization: organization(connection, workspace, github).await?,
            rippling_workers,
            intune_rules,
            jamf_pro_rules,
            empty: BTreeSet::new(),
            sending_domains,
            parked_domains,
            ado_organization,
            ado_projects,
            ado_repositories,
            bitbucket_workspace,
            bitbucket_repositories,
            listed,
        })
    }

    /// The scopes the rule must have read.
    pub(super) fn of(&self, provider: Provider, rule_id: &str) -> Scopes<'_> {
        match provider {
            Provider::Github if ORGANIZATION_RULES.iter().any(|rule| rule.id == rule_id) => {
                Scopes::Only(&self.github_organization)
            }
            Provider::Github => Scopes::Only(&self.github_repositories),
            Provider::AzureDevops
                if matches!(
                    rule_id,
                    "ado-auditing-on"
                        | "ado-collection-admins-approved"
                        | "ado-users-linked-to-current-people"
                        | "ado-in-scope-repositories-covered"
                ) =>
            {
                Scopes::Only(&self.ado_organization)
            }
            Provider::AzureDevops if rule_id == "ado-public-projects-approved" => {
                Scopes::Only(&self.ado_projects)
            }
            Provider::AzureDevops => Scopes::Only(&self.ado_repositories),
            Provider::Bitbucket
                if matches!(
                    rule_id,
                    "bitbucket-workspace-2fa-required"
                        | "bitbucket-members-2fa"
                        | "bitbucket-workspace-admins-approved"
                        | "bitbucket-accounts-linked-to-current-people"
                        | "bitbucket-in-scope-repositories-covered"
                ) =>
            {
                Scopes::Only(&self.bitbucket_workspace)
            }
            Provider::Bitbucket => Scopes::Only(&self.bitbucket_repositories),
            Provider::Rippling if rule_id == rippling::leavers::END_DATE_RULE.id => {
                Scopes::Only(&self.rippling_workers)
            }
            Provider::Intune => Scopes::Only(self.intune_rules.get(rule_id).unwrap_or(&self.empty)),
            Provider::JamfPro => {
                Scopes::Only(self.jamf_pro_rules.get(rule_id).unwrap_or(&self.empty))
            }
            Provider::EmailDomain if reads_email_domain(rule_id, true) => {
                Scopes::Only(&self.sending_domains)
            }
            Provider::EmailDomain => Scopes::Only(&self.parked_domains),
            _ => match self.listed.iter().find(|(listed, _)| *listed == provider) {
                Some((_, Listed::Only(scopes))) => Scopes::Only(scopes),
                Some((_, Listed::Unlisted)) => Scopes::Unlisted,
                None => Scopes::Recorded,
            },
        }
    }
}

/// The repositories selected in the installation of the deployment's GitHub connection or, while
/// nothing in that installation is decided, the repository the installation's schedule was set
/// for. None without a connection that serves the workspace.
async fn repositories(
    connection: &mut PgConnection,
    workspace: &str,
    installation: Option<NonZeroU64>,
) -> Result<BTreeSet<String>, sqlx::Error> {
    let Some(installation) = installation else {
        return Ok(BTreeSet::new());
    };
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT repository_id::text FROM github_repositories
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric AND decision = 'selected'
         UNION
         SELECT schedule.repository_id::text
         FROM github_check_schedules schedule
         WHERE schedule.workspace_id = $1 AND schedule.installation_id = $2::text::numeric
           AND schedule.repository_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM github_repositories decided
                           WHERE decided.workspace_id = $1
                             AND decided.installation_id = $2::text::numeric
                             AND decided.decision IS NOT NULL)",
    )
    .bind(workspace)
    .bind(installation.to_string())
    .fetch_all(connection)
    .await?;
    Ok(ids.into_iter().collect())
}

/// The account of the organization the installation of the deployment's GitHub connection is on:
/// the target of the newest result of an organization rule read through that installation. None
/// before an organization rule ran through it (a personal account never runs one), or without a
/// connection that serves the workspace, so a result read through an earlier installation never
/// counts.
async fn organization(
    connection: &mut PgConnection,
    workspace: &str,
    installation: Option<NonZeroU64>,
) -> Result<BTreeSet<String>, sqlx::Error> {
    let Some(installation) = installation else {
        return Ok(BTreeSet::new());
    };
    let rules: Vec<&str> = ORGANIZATION_RULES.iter().map(|rule| rule.id).collect();
    let account: Option<String> = sqlx::query_scalar(
        "SELECT record.target_id
         FROM connector_check_records record
         JOIN github_organization_reads link
           ON (link.workspace_id, link.check_id) = (record.workspace_id, record.check_id)
         JOIN checks ON (checks.workspace_id, checks.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.provider = $2 AND record.rule_id = ANY($3)
           AND link.installation_id = $4::text::numeric
         ORDER BY checks.checked_at DESC, record.check_id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .bind(Provider::Github.as_str())
    .bind(&rules)
    .bind(installation.to_string())
    .fetch_optional(connection)
    .await?;
    Ok(account.into_iter().collect())
}

/// The domains the workspace lists: those that send mail, then the parked ones.
async fn domains(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(BTreeSet<String>, BTreeSet<String>), sqlx::Error> {
    let rows: Vec<(String, bool)> =
        sqlx::query_as("SELECT name, sends_mail FROM email_domains WHERE workspace_id = $1")
            .bind(workspace)
            .fetch_all(connection)
            .await?;
    let (sending, parked): (Vec<_>, Vec<_>) = rows.into_iter().partition(|(_, sends)| *sends);
    Ok((
        sending.into_iter().map(|(name, _)| name).collect(),
        parked.into_iter().map(|(name, _)| name).collect(),
    ))
}

/// The Slack workspace the connection reads now. None without a Slack connection.
async fn slack_team(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT read_team_id FROM slack_connections WHERE workspace_id = $1")
        .bind(workspace)
        .fetch_optional(connection)
        .await
}

/// The target ID of a workspace-connected platform connector (`heroku`, `render`, `digitalocean`,
/// or `mongodb_atlas`), or `None` when not connected.
async fn connected_target(
    connection: &mut PgConnection,
    table: &'static str,
    workspace: &str,
) -> Result<Option<String>, sqlx::Error> {
    let sql = match table {
        "heroku_connections" => "SELECT target_id FROM heroku_connections WHERE workspace_id = $1",
        "render_connections" => "SELECT target_id FROM render_connections WHERE workspace_id = $1",
        "digitalocean_connections" => {
            "SELECT target_id FROM digitalocean_connections WHERE workspace_id = $1"
        }
        "mongodb_atlas_connections" => {
            "SELECT target_id FROM mongodb_atlas_connections WHERE workspace_id = $1"
        }
        _ => return Ok(None),
    };
    sqlx::query_scalar(sql)
        .bind(workspace)
        .fetch_optional(connection)
        .await
}

/// Selected GitLab project IDs when GitLab is configured and connected for `workspace`.
async fn gitlab_projects(
    connection: &mut PgConnection,
    workspace: &str,
    gitlab: &GitlabConfig,
) -> Result<BTreeSet<String>, sqlx::Error> {
    if gitlab::routes::configured_for(gitlab, workspace).is_none() {
        return Ok(BTreeSet::new());
    }
    let connected = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
             SELECT 1 FROM gitlab_connections
             WHERE workspace_id = $1 AND disconnected_at IS NULL
         )",
    )
    .bind(workspace)
    .fetch_one(&mut *connection)
    .await?;
    if !connected {
        return Ok(BTreeSet::new());
    }
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT project_id::text FROM gitlab_projects
         WHERE workspace_id = $1 AND decision = 'selected'",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    Ok(ids.into_iter().collect())
}

/// Active Azure DevOps organisation, project and selected repository scopes for `workspace`.
/// Projects include both repo-less projects persisted in `azure_devops_projects` and projects
/// referenced by accessible repositories in `azure_devops_repositories`.
async fn azure_devops_scopes(
    connection: &mut PgConnection,
    workspace: &str,
    azure_devops: &AzureDevopsConfig,
) -> Result<(BTreeSet<String>, BTreeSet<String>, BTreeSet<String>), sqlx::Error> {
    if azure_devops::routes::configured_for(azure_devops, workspace).is_none() {
        return Ok((BTreeSet::new(), BTreeSet::new(), BTreeSet::new()));
    }
    let Some(org) = sqlx::query_scalar::<_, String>(
        "SELECT organization FROM azure_devops_connections
         WHERE workspace_id = $1 AND disconnected_at IS NULL",
    )
    .bind(workspace)
    .fetch_optional(&mut *connection)
    .await?
    else {
        return Ok((BTreeSet::new(), BTreeSet::new(), BTreeSet::new()));
    };
    let project_ids: Vec<String> = sqlx::query_scalar(
        "SELECT project_id FROM azure_devops_projects
         WHERE workspace_id = $1 AND accessible
         UNION
         SELECT project_id FROM azure_devops_repositories
         WHERE workspace_id = $1 AND accessible",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await?;
    let repo_ids: Vec<String> = sqlx::query_scalar(
        "SELECT repository_id FROM azure_devops_repositories
         WHERE workspace_id = $1 AND decision = 'selected'",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    Ok((
        BTreeSet::from([org]),
        project_ids.into_iter().collect(),
        repo_ids.into_iter().collect(),
    ))
}

/// Active Bitbucket Cloud workspace and selected repository UUID scopes for `workspace`.
async fn bitbucket_scopes(
    connection: &mut PgConnection,
    workspace: &str,
    bitbucket: &BitbucketConfig,
) -> Result<(BTreeSet<String>, BTreeSet<String>), sqlx::Error> {
    if bitbucket::routes::configured_for(bitbucket, workspace).is_none() {
        return Ok((BTreeSet::new(), BTreeSet::new()));
    }
    let Some(bb_workspace) = sqlx::query_scalar::<_, String>(
        "SELECT bb_workspace FROM bitbucket_connections
         WHERE workspace_id = $1 AND disconnected_at IS NULL",
    )
    .bind(workspace)
    .fetch_optional(&mut *connection)
    .await?
    else {
        return Ok((BTreeSet::new(), BTreeSet::new()));
    };
    let repos: Vec<String> = sqlx::query_scalar(
        "SELECT repository_uuid FROM bitbucket_repositories
         WHERE workspace_id = $1 AND decision = 'selected'",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    Ok((BTreeSet::from([bb_workspace]), repos.into_iter().collect()))
}

/// The projects the Google Cloud connection shows as in scope: the configured list, or, under an
/// organization, those the walk of its latest finished run listed. When that walk did not list
/// every project, or no run has finished, the scope cannot be named. None when the deployment
/// does not configure Google Cloud for the workspace.
async fn projects(
    connection: &mut PgConnection,
    workspace: &str,
    google_cloud: &GoogleCloudConfig,
) -> Result<Option<Listed>, sqlx::Error> {
    let Some(Extension(config)) = google_cloud else {
        return Ok(None);
    };
    if config.workspace != workspace {
        return Ok(None);
    }
    Ok(Some(match &config.scope {
        Scope::Projects(ids) => Listed::Only(ids.iter().cloned().collect()),
        Scope::Organization(_) => {
            let walk: Option<Option<Vec<String>>> = sqlx::query_scalar(
                "SELECT listed_projects FROM google_cloud_runs
                 WHERE workspace_id = $1 AND finished_at IS NOT NULL
                 ORDER BY id DESC LIMIT 1",
            )
            .bind(workspace)
            .fetch_optional(connection)
            .await?;
            match walk.flatten() {
                Some(listed) => Listed::Only(listed.into_iter().collect()),
                None => Listed::Unlisted,
            }
        }
    }))
}
