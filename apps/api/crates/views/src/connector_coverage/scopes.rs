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

use super::ScopeKind;
use crate::{
    anthropic, azure_devops::rules::project_list_target, clerk, confluence, doppler, hetzner,
    kubernetes, notion, oci, openai, posthog, sentry, terraform, zendesk,
};
use crate::{
    auth0, aws_connector, azure, azure_devops, bamboohr, bitbucket,
    connector_contract::{CoverageReason, Provider},
    connector_inventory::{self, CollectionState},
    crowdstrike_falcon, datadog, deel, digitalocean_connector, fleet,
    github_tests::rules::ORGANIZATION_RULES,
    gitlab,
    google_cloud::Scope,
    google_routes, hibob, intune, jamf_pro, jira, jumpcloud_connector, kandji, knowbe4, linear,
    microsoft_defender_endpoint, mongodb_atlas_connector, okta_connector, onepassword,
    pagerduty_connector, personio, qualys_vmdr, render_connector, rippling, sentinelone, snowflake,
    snyk, sophos_central, tailscale, tenable_vm,
    test_catalog::reads_email_domain,
    test_catalog_routes::{
        AwsConfig, AzureConfig, AzureDevopsConfig, BitbucketConfig, EntraConfig, GitlabConfig,
        GoogleCloudConfig, JumpcloudConfig, OktaConfig, PlatformConfigs, RipplingConfig,
    },
    test_settings,
    token_account::{self, TokenAccount},
};

pub(crate) type GoogleWorkspaceConfig = Option<Extension<Arc<google_routes::Config>>>;

/// What a test must have read: the scopes its connector is configured to read for it.
#[derive(Clone, Copy)]
pub(super) enum Scopes<'a> {
    /// The connector is not configured for the workspace, so it lists none and the latest
    /// result of every scope it recorded stands.
    Recorded,
    /// Exactly these scopes. A test counts when every one has a complete latest result.
    Only(&'a BTreeSet<String>),
    /// The connector reads scopes it cannot list now, so no test counts and every scope it
    /// recorded shows what it read.
    Unlisted,
    /// The connector could not list child scopes of `org` in its latest run, so the test cannot
    /// count as coverage while `known` keeps earlier child scopes for `last_complete_run_at`.
    /// When `run_failure` is `Some(reason)`, the latest run short-circuited without writing a new
    /// org-level gap check.
    UnlistedOrg {
        known: &'a BTreeSet<String>,
        org: &'a str,
        run_failure: Option<Option<CoverageReason>>,
    },
}

impl Scopes<'_> {
    /// Whether a result for `target` is of a scope the test is read in now.
    pub(super) fn holds(&self, target: &str) -> bool {
        match self {
            Self::Recorded | Self::Unlisted => true,
            Self::Only(scopes) => scopes.contains(target),
            Self::UnlistedOrg {
                known,
                org,
                run_failure,
            } => {
                if run_failure.is_some() {
                    known.contains(target) && target != *org
                } else {
                    known.contains(target) || target == *org
                }
            }
        }
    }

    /// The coverage reason recorded when a short-circuited run failed before listing scopes.
    pub(super) fn run_failure_reason(self) -> Option<CoverageReason> {
        match self {
            Self::UnlistedOrg { run_failure, .. } => run_failure.flatten(),
            _ => None,
        }
    }
}

/// State of the latest Azure DevOps project-listing attempt for the connected organisation.
#[derive(Default)]
enum AdoProjectListing {
    /// Latest run listed projects (or no org-level listing failure is recorded).
    #[default]
    Listed,
    /// Latest run recorded a non-complete check for `ado-public-projects-approved` on `org`, the
    /// organisation's project list ([`project_list_target`]; for example `MissingPermission`, `SourceUnavailable`, or
    /// `PaginationGap`).
    OrgCheckFailed { org: String },
    /// Latest `azure_devops_runs` row for `(workspace, org)` short-circuited (`failure IS NOT
    /// NULL`) without writing new checks.
    RunFailed {
        org: String,
        reason: Option<CoverageReason>,
    },
}

#[derive(Default)]
struct AzureDevopsScopes {
    organization: BTreeSet<String>,
    projects: BTreeSet<String>,
    project_listing: AdoProjectListing,
    repositories: BTreeSet<String>,
}

/// A connector that reads one list of scopes for every one of its tests.
enum Listed {
    Only(BTreeSet<String>),
    Unlisted,
}

/// The one account a connector without a connection of its own reads, if any.
fn one_account<A: TokenAccount>(account: Option<&A>) -> (Provider, Listed) {
    let read = account.map(|account| account.target().to_owned());
    (A::PROVIDER, Listed::Only(read.into_iter().collect()))
}

/// [`one_account`] for `workspace`.
async fn account_read<A: TokenAccount>(
    connector: &Option<Extension<Arc<token_account::Connector<A>>>>,
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(Provider, Listed), sqlx::Error> {
    let account = token_account::configured_for(connector, connection, workspace).await?;
    Ok(one_account(account.as_deref()))
}

const ADO_ORGANIZATION_RULES: &[&str] = &[
    "ado-auditing-on",
    "azure-devops-auditing-and-stream-protection",
    "ado-collection-admins-approved",
    "ado-users-linked-to-current-people",
    "ado-in-scope-repositories-covered",
];

const BITBUCKET_WORKSPACE_RULES: &[&str] = &[
    "bitbucket-workspace-2fa-required",
    "bitbucket-members-2fa",
    "bitbucket-workspace-admins-approved",
    "bitbucket-accounts-linked-to-current-people",
    "bitbucket-in-scope-repositories-covered",
];

/// What kind of scope a connector test reads.
pub(super) fn kind_of(provider: Provider, rule_id: &str) -> ScopeKind {
    match provider {
        Provider::Github if ORGANIZATION_RULES.iter().any(|rule| rule.id == rule_id) => {
            ScopeKind::Organization
        }
        Provider::Github => ScopeKind::Repository,
        Provider::GoogleWorkspace => ScopeKind::Tenant,
        Provider::GoogleCloud => ScopeKind::Project,
        Provider::Slack => ScopeKind::Workspace,
        Provider::EmailDomain | Provider::Websites => ScopeKind::Domain,
        Provider::Azure => ScopeKind::Subscription,
        Provider::Aws => ScopeKind::Account,
        Provider::Entra => ScopeKind::Tenant,
        Provider::Okta => ScopeKind::Org,
        Provider::Rippling => ScopeKind::Company,
        Provider::Jumpcloud => ScopeKind::Organization,
        Provider::Supabase => ScopeKind::Organization,
        Provider::Vercel => ScopeKind::Team,
        Provider::Cloudflare => ScopeKind::Account,
        Provider::Netlify => ScopeKind::Team,
        Provider::Render => ScopeKind::Workspace,
        Provider::Digitalocean => ScopeKind::Team,
        Provider::MongodbAtlas => ScopeKind::Organization,
        Provider::Intune => ScopeKind::Tenant,
        Provider::JamfPro => ScopeKind::Server,
        Provider::Kandji => ScopeKind::Tenant,
        Provider::Fleet => ScopeKind::Server,
        Provider::Personio => ScopeKind::Company,
        Provider::Hibob => ScopeKind::Company,
        Provider::Auth0 => ScopeKind::Tenant,
        Provider::Tailscale => ScopeKind::Organization,
        Provider::Sentinelone => ScopeKind::Server,
        Provider::Oci => ScopeKind::Server,
        Provider::Anthropic => ScopeKind::Server,
        Provider::Openai => ScopeKind::Server,
        Provider::Clerk => ScopeKind::Server,
        Provider::Doppler => ScopeKind::Server,
        Provider::Hetzner => ScopeKind::Server,
        Provider::Terraform => ScopeKind::Server,
        Provider::Kubernetes => ScopeKind::Server,
        Provider::Sentry => ScopeKind::Server,
        Provider::Posthog => ScopeKind::Server,
        Provider::Notion => ScopeKind::Server,
        Provider::Confluence => ScopeKind::Server,
        Provider::Zendesk => ScopeKind::Server,
        Provider::AzureDevops if ADO_ORGANIZATION_RULES.contains(&rule_id) => {
            ScopeKind::Organization
        }
        Provider::AzureDevops if rule_id == "ado-public-projects-approved" => ScopeKind::Project,
        Provider::AzureDevops => ScopeKind::Repository,
        Provider::Bitbucket if BITBUCKET_WORKSPACE_RULES.contains(&rule_id) => ScopeKind::Workspace,
        Provider::Bitbucket => ScopeKind::Repository,
        Provider::Gitlab => ScopeKind::Project,
        Provider::CrowdstrikeFalcon => ScopeKind::Tenant,
        Provider::MicrosoftDefenderEndpoint => ScopeKind::Tenant,
        Provider::Datadog => ScopeKind::Organization,
        Provider::Knowbe4 => ScopeKind::Account,
        Provider::Onepassword => ScopeKind::Account,
        Provider::Pagerduty => ScopeKind::Account,
        Provider::Bamboohr => ScopeKind::Company,
        Provider::Deel => ScopeKind::Organization,
        Provider::Jira => ScopeKind::Tenant,
        Provider::Linear => ScopeKind::Organization,
        Provider::Snyk => ScopeKind::Organization,
        Provider::SophosCentral => ScopeKind::Tenant,
        Provider::PeopleJoins | Provider::CustomLists => ScopeKind::Workspace,
        Provider::Snowflake => ScopeKind::Account,
        Provider::TenableVm => ScopeKind::Account,
        Provider::QualysVmdr => ScopeKind::Account,
    }
}

/// The scopes of each connector that lists them, plus whether settings and latest runs are
/// decided enough to count as coverage. GitHub, Azure DevOps, Bitbucket, and email domains split
/// configured scopes per rule, while Rippling devices, Intune, Jamf Pro, Kandji, CrowdStrike
/// Falcon, Microsoft Defender for Endpoint, Datadog, KnowBe4, 1Password, Jira Cloud, Linear, and
/// People joins track decidedness separately so partial or unset-setting runs still report unread
/// scopes, partial reasons, unset settings, and earlier complete run times.
pub(super) struct Configured {
    github_repositories: BTreeSet<String>,
    github_organization: BTreeSet<String>,
    rippling_devices_decided: bool,
    jumpcloud_disk_encryption_decided: bool,
    intune_decided: BTreeSet<&'static str>,
    jamf_pro_decided: BTreeSet<&'static str>,
    kandji_decided: BTreeSet<&'static str>,
    fleet_decided: BTreeSet<&'static str>,
    personio_decided: BTreeSet<&'static str>,
    hibob_decided: BTreeSet<&'static str>,
    auth0_decided: BTreeSet<&'static str>,
    tailscale_decided: BTreeSet<&'static str>,
    sentinelone_decided: BTreeSet<&'static str>,
    oci_decided: BTreeSet<&'static str>,
    anthropic_decided: BTreeSet<&'static str>,
    openai_decided: BTreeSet<&'static str>,
    clerk_decided: BTreeSet<&'static str>,
    doppler_decided: BTreeSet<&'static str>,
    terraform_decided: BTreeSet<&'static str>,
    kubernetes_decided: BTreeSet<&'static str>,
    sentry_decided: BTreeSet<&'static str>,
    posthog_decided: BTreeSet<&'static str>,
    notion_decided: BTreeSet<&'static str>,
    confluence_decided: BTreeSet<&'static str>,
    zendesk_decided: BTreeSet<&'static str>,
    crowdstrike_decided: BTreeSet<&'static str>,
    defender_decided: BTreeSet<&'static str>,
    datadog_decided: bool,
    knowbe4_decided: bool,
    onepassword_decided: BTreeSet<&'static str>,
    jira_decided: BTreeSet<&'static str>,
    linear_decided: BTreeSet<&'static str>,
    snyk_decided: BTreeSet<&'static str>,
    sophos_central_decided: bool,
    snowflake_decided: BTreeSet<&'static str>,
    people_joins_decided: BTreeSet<&'static str>,
    tenable_vm_decided: BTreeSet<&'static str>,
    qualys_vmdr_decided: BTreeSet<&'static str>,
    sending_domains: BTreeSet<String>,
    parked_domains: BTreeSet<String>,
    ado_organization: BTreeSet<String>,
    ado_projects: BTreeSet<String>,
    ado_project_listing: AdoProjectListing,
    ado_repositories: BTreeSet<String>,
    bitbucket_workspace: BTreeSet<String>,
    bitbucket_repositories: BTreeSet<String>,
    listed: Vec<(Provider, Listed)>,
    /// Display names resolved directly from connector configuration or inventory tables, keyed by
    /// `(provider.as_str(), kind, target_id)`.
    names: BTreeMap<(&'static str, ScopeKind, String), String>,
    /// Whether this is the approval example, whose connectors have results and no settings.
    example: bool,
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
        let websites: BTreeSet<String> =
            sqlx::query_scalar("SELECT name FROM websites WHERE workspace_id = $1")
                .bind(workspace)
                .fetch_all(&mut *connection)
                .await?
                .into_iter()
                .collect();
        let mut listed = Vec::new();
        let mut names: BTreeMap<(&'static str, ScopeKind, String), String> = BTreeMap::new();
        for domain in sending_domains.iter().chain(parked_domains.iter()) {
            names.insert(
                (
                    Provider::EmailDomain.as_str(),
                    ScopeKind::Domain,
                    domain.clone(),
                ),
                domain.clone(),
            );
        }
        for website in &websites {
            names.insert(
                (
                    Provider::Websites.as_str(),
                    ScopeKind::Domain,
                    website.clone(),
                ),
                website.clone(),
            );
        }
        listed.push((Provider::Websites, Listed::Only(websites)));
        if let Some(config) = azure::routes::configured_for(azure, workspace) {
            listed.push((
                Provider::Azure,
                Listed::Only(config.subscriptions.iter().cloned().collect()),
            ));
        }
        if let Some(Extension(config)) = aws
            && config.workspace() == workspace
        {
            let accounts = aws_connector::accounts::connected(connection, config).await?;
            for account in &accounts {
                names.insert(
                    (
                        Provider::Aws.as_str(),
                        ScopeKind::Account,
                        account.account_id.clone(),
                    ),
                    account.target_name.clone(),
                );
            }
            listed.push((
                Provider::Aws,
                Listed::Only(
                    accounts
                        .into_iter()
                        .map(|account| account.account_id)
                        .collect(),
                ),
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
        // Rippling reads the deployment's company. Keeping the target in scope lets partial or
        // unset-setting runs report unread scopes, partial reasons, unset settings, and any
        // earlier complete run time, while `rippling_devices_decided` keeps the device test
        // uncovered until current settings and the latest run are both decided.
        // The end-date rule reads the workers, which no device parameter decides.
        let mut rippling_scopes = BTreeSet::new();
        let mut rippling_devices_decided = false;
        if rippling::routes::configured_for(rippling, workspace).is_some() {
            names.insert(
                (
                    Provider::Rippling.as_str(),
                    ScopeKind::Company,
                    rippling::rules::TARGET.to_owned(),
                ),
                "Rippling".to_owned(),
            );
            rippling_scopes.insert(rippling::rules::TARGET.to_owned());
            let settings =
                test_settings::resolve(connection, workspace, &rippling::rules::PARAMETERS).await?;
            let params = rippling::rules::Parameters::from_settings(&settings);
            rippling_devices_decided =
                params.decided() && rippling::latest_run_decided(connection, workspace).await?;
        }
        listed.push((Provider::Rippling, Listed::Only(rippling_scopes)));
        let mut jumpcloud_scopes = BTreeSet::new();
        let mut jumpcloud_disk_encryption_decided = false;
        if jumpcloud_connector::routes::configured_for(jumpcloud, connection, workspace)
            .await?
            .is_some()
            && let Some((org_id, org_name)) = jumpcloud_org(connection, workspace).await?
        {
            names.insert(
                (
                    Provider::Jumpcloud.as_str(),
                    ScopeKind::Organization,
                    org_id.clone(),
                ),
                org_name,
            );
            jumpcloud_disk_encryption_decided =
                jumpcloud_connector::disk_encryption_scope_decided(connection, workspace, &org_id)
                    .await?;
            jumpcloud_scopes.insert(org_id);
        }
        listed.push((Provider::Jumpcloud, Listed::Only(jumpcloud_scopes)));
        listed.push(account_read(&platforms.supabase, connection, workspace).await?);
        listed.push(account_read(&platforms.vercel, connection, workspace).await?);
        listed.push(account_read(&platforms.cloudflare, connection, workspace).await?);
        listed.push(account_read(&platforms.netlify, connection, workspace).await?);
        let mut intune_scopes = BTreeSet::new();
        let mut intune_decided = BTreeSet::new();
        if let Some(config) = intune::routes::configured_for(&platforms.intune, workspace) {
            intune_scopes.insert(config.tenant_id().to_owned());
            intune_decided =
                intune::decided_rules(connection, workspace, config.tenant_id()).await?;
        }
        listed.push((Provider::Intune, Listed::Only(intune_scopes)));
        let mut jamf_pro_scopes = BTreeSet::new();
        let mut jamf_pro_decided = BTreeSet::new();
        if let Some(config) = jamf_pro::routes::configured_for(&platforms.jamf_pro, workspace) {
            jamf_pro_scopes.insert(config.server_host().to_owned());
            for rule in jamf_pro::rules::RULES {
                if jamf_pro::rule_scope_decided(
                    connection,
                    workspace,
                    config.server_host(),
                    rule.id,
                )
                .await?
                {
                    jamf_pro_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::JamfPro, Listed::Only(jamf_pro_scopes)));
        let mut kandji_scopes = BTreeSet::new();
        let mut kandji_decided = BTreeSet::new();
        if let Some(config) = kandji::routes::configured_for(&platforms.kandji, workspace) {
            kandji_scopes.insert(config.api_host().to_owned());
            for rule in kandji::rules::RULES {
                if kandji::rule_scope_decided(connection, workspace, config.api_host(), rule.id)
                    .await?
                {
                    kandji_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Kandji, Listed::Only(kandji_scopes)));
        let mut fleet_scopes = BTreeSet::new();
        let mut fleet_decided = BTreeSet::new();
        if let Some(config) = fleet::routes::configured_for(&platforms.fleet, workspace) {
            fleet_scopes.insert(config.api_host().to_owned());
            for rule in fleet::rules::RULES {
                if fleet::rule_scope_decided(connection, workspace, config.api_host(), rule.id)
                    .await?
                {
                    fleet_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Fleet, Listed::Only(fleet_scopes)));
        let mut personio_scopes = BTreeSet::new();
        let mut personio_decided = BTreeSet::new();
        if let Some(config) = personio::routes::configured_for(&platforms.personio, workspace) {
            personio_scopes.insert(config.scope_id().to_owned());
            for rule in personio::rules::RULES {
                if personio::rule_scope_decided(connection, workspace, config.scope_id(), rule.id)
                    .await?
                {
                    personio_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Personio, Listed::Only(personio_scopes)));
        let mut hibob_scopes = BTreeSet::new();
        let mut hibob_decided = BTreeSet::new();
        if let Some(config) = hibob::routes::configured_for(&platforms.hibob, workspace) {
            hibob_scopes.insert(config.scope_id().to_owned());
            for rule in hibob::rules::RULES {
                if hibob::rule_scope_decided(connection, workspace, config.scope_id(), rule.id)
                    .await?
                {
                    hibob_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Hibob, Listed::Only(hibob_scopes)));
        let mut auth0_scopes = BTreeSet::new();
        let mut auth0_decided = BTreeSet::new();
        if let Some(config) = auth0::routes::configured_for(&platforms.auth0, workspace) {
            auth0_scopes.insert(config.scope_id().to_owned());
            for rule in auth0::rules::RULES {
                if auth0::rule_scope_decided(connection, workspace, config.scope_id(), rule.id)
                    .await?
                {
                    auth0_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Auth0, Listed::Only(auth0_scopes)));
        let mut tailscale_scopes = BTreeSet::new();
        let mut tailscale_decided = BTreeSet::new();
        if let Some(config) = tailscale::routes::configured_for(&platforms.tailscale, workspace) {
            tailscale_scopes.insert(config.scope_id().to_owned());
            for rule in tailscale::rules::RULES {
                if tailscale::rule_scope_decided(connection, workspace, config.scope_id(), rule.id)
                    .await?
                {
                    tailscale_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Tailscale, Listed::Only(tailscale_scopes)));
        let mut sentinelone_scopes = BTreeSet::new();
        let mut sentinelone_decided = BTreeSet::new();
        if let Some(config) = sentinelone::routes::configured_for(&platforms.sentinelone, workspace)
        {
            sentinelone_scopes.insert(config.scope_id().to_owned());
            for rule in sentinelone::rules::RULES {
                if sentinelone::rule_scope_decided(
                    connection,
                    workspace,
                    config.scope_id(),
                    rule.id,
                )
                .await?
                {
                    sentinelone_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Sentinelone, Listed::Only(sentinelone_scopes)));
        let mut oci_scopes = BTreeSet::new();
        let mut oci_decided = BTreeSet::new();
        if let Some(config) = oci::routes::configured_for(&platforms.oci, workspace) {
            oci_scopes.insert(config.target().to_owned());
            for rule in oci::rules::RULES {
                if oci::rule_scope_decided(connection, workspace, config.target(), rule.id).await? {
                    oci_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Oci, Listed::Only(oci_scopes)));
        let mut anthropic_decided = BTreeSet::new();
        let anthropic =
            token_account::configured_for(&platforms.anthropic, connection, workspace).await?;
        if let Some(config) = &anthropic {
            for rule in anthropic::rules::RULES {
                if anthropic::rule_scope_decided(connection, workspace, config.target(), rule.id)
                    .await?
                {
                    anthropic_decided.insert(rule.id);
                }
            }
        }
        listed.push(one_account(anthropic.as_deref()));
        let mut openai_decided = BTreeSet::new();
        let openai =
            token_account::configured_for(&platforms.openai, connection, workspace).await?;
        if let Some(config) = &openai {
            for rule in openai::rules::RULES {
                if openai::rule_scope_decided(connection, workspace, config.target(), rule.id)
                    .await?
                {
                    openai_decided.insert(rule.id);
                }
            }
        }
        listed.push(one_account(openai.as_deref()));
        let mut clerk_decided = BTreeSet::new();
        let clerk = token_account::configured_for(&platforms.clerk, connection, workspace).await?;
        if let Some(config) = &clerk {
            for rule in clerk::rules::RULES {
                if clerk::rule_scope_decided(connection, workspace, config.target(), rule.id)
                    .await?
                {
                    clerk_decided.insert(rule.id);
                }
            }
        }
        listed.push(one_account(clerk.as_deref()));
        let mut doppler_decided = BTreeSet::new();
        let doppler =
            token_account::configured_for(&platforms.doppler, connection, workspace).await?;
        if let Some(config) = &doppler {
            for rule in doppler::rules::RULES {
                if doppler::rule_scope_decided(connection, workspace, config.target(), rule.id)
                    .await?
                {
                    doppler_decided.insert(rule.id);
                }
            }
        }
        listed.push(one_account(doppler.as_deref()));
        let mut hetzner_scopes = BTreeSet::new();
        if let Some(config) = hetzner::routes::configured_for(&platforms.hetzner, workspace) {
            hetzner_scopes.insert(config.target().to_owned());
        }
        listed.push((Provider::Hetzner, Listed::Only(hetzner_scopes)));
        let mut terraform_scopes = BTreeSet::new();
        let mut terraform_decided = BTreeSet::new();
        if let Some(config) = terraform::routes::configured_for(&platforms.terraform, workspace) {
            terraform_scopes.insert(config.target().to_owned());
            for rule in terraform::rules::RULES {
                if terraform::rule_scope_decided(connection, workspace, config.target(), rule.id)
                    .await?
                {
                    terraform_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Terraform, Listed::Only(terraform_scopes)));
        let mut kubernetes_scopes = BTreeSet::new();
        let mut kubernetes_decided = BTreeSet::new();
        if let Some(config) = kubernetes::routes::configured_for(&platforms.kubernetes, workspace) {
            kubernetes_scopes.insert(config.target().to_owned());
            for rule in kubernetes::rules::RULES {
                if kubernetes::rule_scope_decided(connection, workspace, config.target(), rule.id)
                    .await?
                {
                    kubernetes_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Kubernetes, Listed::Only(kubernetes_scopes)));
        let mut sentry_scopes = BTreeSet::new();
        let mut sentry_decided = BTreeSet::new();
        if let Some(config) = sentry::routes::configured_for(&platforms.sentry, workspace) {
            sentry_scopes.insert(config.target().to_owned());
            for rule in sentry::rules::RULES {
                if sentry::rule_scope_decided(connection, workspace, config.target(), rule.id)
                    .await?
                {
                    sentry_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Sentry, Listed::Only(sentry_scopes)));
        let mut posthog_scopes = BTreeSet::new();
        let mut posthog_decided = BTreeSet::new();
        if let Some(config) = posthog::routes::configured_for(&platforms.posthog, workspace) {
            posthog_scopes.insert(config.target().to_owned());
            posthog_decided.extend(posthog::rules::RULES.map(|rule| rule.id));
        }
        listed.push((Provider::Posthog, Listed::Only(posthog_scopes)));
        let mut notion_scopes = BTreeSet::new();
        let mut notion_decided = BTreeSet::new();
        if let Some(config) = notion::routes::configured_for(&platforms.notion, workspace) {
            notion_scopes.insert(config.target().to_owned());
            for rule in notion::rules::RULES {
                if notion::rule_scope_decided(connection, workspace, config.target(), rule.id)
                    .await?
                {
                    notion_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Notion, Listed::Only(notion_scopes)));
        let mut confluence_scopes = BTreeSet::new();
        let mut confluence_decided = BTreeSet::new();
        if let Some(config) = confluence::routes::configured_for(&platforms.confluence, workspace) {
            confluence_scopes.insert(config.target().to_owned());
            for rule in confluence::rules::RULES {
                if confluence::rule_scope_decided(connection, workspace, config.target(), rule.id)
                    .await?
                {
                    confluence_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Confluence, Listed::Only(confluence_scopes)));
        let mut zendesk_scopes = BTreeSet::new();
        let mut zendesk_decided = BTreeSet::new();
        if let Some(config) = zendesk::routes::configured_for(&platforms.zendesk, workspace) {
            zendesk_scopes.insert(config.target().to_owned());
            for rule in zendesk::rules::RULES {
                if zendesk::rule_scope_decided(connection, workspace, config.target(), rule.id)
                    .await?
                {
                    zendesk_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Zendesk, Listed::Only(zendesk_scopes)));
        // CrowdStrike Falcon reads the deployment's cloud base URL. Keeping that target in scope
        // preserves unread scopes, partial reasons, and earlier complete run times while
        // `crowdstrike_decided` tracks per-rule decidedness so each rule stays uncovered unless
        // the latest run replays to a decided outcome under that rule's current settings.
        let mut crowdstrike_scopes = BTreeSet::new();
        let crowdstrike_decided = if let Some(config) =
            crowdstrike_falcon::routes::configured_for(&platforms.crowdstrike_falcon, workspace)
        {
            crowdstrike_scopes.insert(config.base_url().to_owned());
            crowdstrike_falcon::decided_rules(connection, workspace, config.base_url()).await?
        } else {
            BTreeSet::new()
        };
        listed.push((
            Provider::CrowdstrikeFalcon,
            Listed::Only(crowdstrike_scopes),
        ));
        // Microsoft Defender for Endpoint reads the deployment's tenant. Keeping that target in
        // scope preserves unread scopes, partial reasons, and earlier complete run times while
        // `defender_decided` keeps each test uncovered unless the latest run replays to a decided
        // outcome under that rule's current settings.
        let mut defender_scopes = BTreeSet::new();
        let mut defender_decided = BTreeSet::new();
        if let Some(config) = microsoft_defender_endpoint::routes::configured_for(
            &platforms.microsoft_defender_endpoint,
            workspace,
        ) {
            defender_scopes.insert(config.tenant_id().to_owned());
            for rule in microsoft_defender_endpoint::ALL_RULES {
                if microsoft_defender_endpoint::rule_scope_decided(
                    connection,
                    workspace,
                    config.tenant_id(),
                    rule.id,
                )
                .await?
                {
                    defender_decided.insert(rule.id);
                }
            }
        }
        listed.push((
            Provider::MicrosoftDefenderEndpoint,
            Listed::Only(defender_scopes),
        ));
        // Datadog reads the deployment's official Datadog site. Keeping that target in scope
        // preserves unread scopes, partial reasons, and earlier complete run times while
        // `datadog_decided` keeps the test uncovered unless the latest run replays to a decided
        // outcome under current settings.
        let mut datadog_scopes = BTreeSet::new();
        let mut datadog_decided = false;
        if let Some(config) = datadog::routes::configured_for(&platforms.datadog, workspace) {
            datadog_scopes.insert(config.site().to_owned());
            let settings =
                test_settings::resolve(connection, workspace, &datadog::PARAMETERS).await?;
            datadog_decided =
                datadog::latest_run_decided(connection, workspace, config.site(), &settings)
                    .await?;
        }
        listed.push((Provider::Datadog, Listed::Only(datadog_scopes)));
        // KnowBe4 reads the deployment's regional base URL. Keeping that target in scope preserves
        // unread scopes, partial reasons, unset settings, and earlier complete run times while
        // `knowbe4_decided` keeps the test uncovered unless the latest run replays to a decided
        // outcome under current settings.
        let mut knowbe4_scopes = BTreeSet::new();
        let mut knowbe4_decided = false;
        if let Some(config) = knowbe4::routes::configured_for(&platforms.knowbe4, workspace) {
            names.insert(
                (
                    Provider::Knowbe4.as_str(),
                    ScopeKind::Account,
                    config.base_url().to_owned(),
                ),
                config.target_name(),
            );
            knowbe4_scopes.insert(config.base_url().to_owned());
            let settings =
                test_settings::resolve(connection, workspace, &knowbe4::PARAMETERS).await?;
            knowbe4_decided =
                knowbe4::latest_run_decided(connection, workspace, config.base_url(), &settings)
                    .await?;
        }
        listed.push((Provider::Knowbe4, Listed::Only(knowbe4_scopes)));
        // 1Password reads the deployment's account. Keeping that target in scope preserves unread
        // scopes, partial reasons, unset settings, and earlier complete run times while
        // `onepassword_decided` keeps the test uncovered unless the latest run replays to a decided
        // outcome under current settings.
        let mut onepassword_scopes = BTreeSet::new();
        let mut onepassword_decided = BTreeSet::new();
        if let Some(config) = onepassword::routes::configured_for(&platforms.onepassword, workspace)
        {
            onepassword_scopes.insert(config.account_id().to_owned());
            for params in &onepassword::ALL_PARAMETERS {
                let settings = test_settings::resolve(connection, workspace, params).await?;
                if onepassword::rule_scope_decided(
                    connection,
                    workspace,
                    config.account_id(),
                    config.base_url(),
                    params.rule_id,
                    &settings,
                )
                .await?
                {
                    onepassword_decided.insert(params.rule_id);
                }
            }
        }
        listed.push((Provider::Onepassword, Listed::Only(onepassword_scopes)));
        // PagerDuty reads the deployment's account target. Keeping that target in scope preserves
        // unread scopes, partial reasons, and earlier complete run times on partial or plan-gated
        // runs.
        let mut pagerduty_scopes = BTreeSet::new();
        if let Some(config) =
            pagerduty_connector::routes::configured_for(&platforms.pagerduty, workspace)
        {
            let target_id = config.target_id();
            names.insert(
                (
                    Provider::Pagerduty.as_str(),
                    ScopeKind::Account,
                    target_id.clone(),
                ),
                config.target_name(),
            );
            pagerduty_scopes.insert(target_id);
        }
        listed.push((Provider::Pagerduty, Listed::Only(pagerduty_scopes)));
        listed.push((
            Provider::Bamboohr,
            Listed::Only(
                match bamboohr::routes::configured_for(&platforms.bamboohr, workspace) {
                    Some(config) => BTreeSet::from([config.subdomain().to_owned()]),
                    None => BTreeSet::new(),
                },
            ),
        ));
        listed.push((
            Provider::Deel,
            Listed::Only(
                match deel::routes::configured_for(&platforms.deel, workspace) {
                    Some(_) => {
                        names.insert(
                            (
                                Provider::Deel.as_str(),
                                ScopeKind::Organization,
                                deel::rules::TARGET_ID.to_owned(),
                            ),
                            deel::rules::TARGET_NAME.to_owned(),
                        );
                        BTreeSet::from([deel::rules::TARGET_ID.to_owned()])
                    }
                    None => BTreeSet::new(),
                },
            ),
        ));
        // Jira Cloud reads the deployment's Atlassian Cloud ID. Keeping that target in scope
        // preserves unread scopes, partial reasons, unset/overlapping settings, and earlier
        // complete run times while `jira_decided` keeps each Jira test uncovered unless the latest
        // run replays to a decided outcome under that test's current settings.
        let mut jira_scopes = BTreeSet::new();
        let mut jira_decided = BTreeSet::new();
        if let Some(config) = jira::routes::configured_for(&platforms.jira, workspace) {
            let target_id = config.cloud_id().to_owned();
            names.insert(
                (
                    Provider::Jira.as_str(),
                    ScopeKind::Tenant,
                    target_id.clone(),
                ),
                config.target_name(),
            );
            jira_scopes.insert(target_id);
            for rule in jira::RULES {
                if jira::rule_scope_decided(connection, workspace, config.cloud_id(), rule.id)
                    .await?
                {
                    jira_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Jira, Listed::Only(jira_scopes)));
        // Linear reads the deployment's organization slug. Keeping that target in scope preserves
        // unread scopes, partial reasons, unset/overlapping settings, and earlier complete run
        // times while `linear_decided` keeps each Linear test uncovered unless the latest run
        // replays to a decided outcome under that test's current settings.
        let mut linear_scopes = BTreeSet::new();
        let mut linear_decided = BTreeSet::new();
        if let Some(config) = linear::routes::configured_for(&platforms.linear, workspace) {
            let target_id = config.organization().to_owned();
            names.insert(
                (
                    Provider::Linear.as_str(),
                    ScopeKind::Organization,
                    target_id.clone(),
                ),
                config.target_name(),
            );
            linear_scopes.insert(target_id);
            for rule in linear::RULES {
                if linear::rule_scope_decided(connection, workspace, config.organization(), rule.id)
                    .await?
                {
                    linear_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Linear, Listed::Only(linear_scopes)));
        // Snyk reads accessible organizations in the deployment's configured regional scope
        // (or pinned organization UUID). Keeping that scope listed preserves unread scopes,
        // partial reasons, unset settings, and earlier complete run times while `snyk_decided`
        // keeps each rule uncovered unless current settings and the latest run are decided.
        let mut snyk_scopes = BTreeSet::new();
        let mut snyk_decided = BTreeSet::new();
        if let Some(config) = snyk::routes::configured_for(&platforms.snyk, workspace) {
            let scope_id = config.scope_id();
            let display_name = match config.org_id() {
                Some(org_id) => format!("Snyk {} ({org_id})", config.region().as_str()),
                None => format!("Snyk {}", config.region().as_str()),
            };
            names.insert(
                (
                    Provider::Snyk.as_str(),
                    ScopeKind::Organization,
                    scope_id.clone(),
                ),
                display_name,
            );
            snyk_scopes.insert(scope_id.clone());
            for rule in snyk::rules::RULES {
                if snyk::rule_scope_decided(connection, workspace, &scope_id, rule.id).await? {
                    snyk_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Snyk, Listed::Only(snyk_scopes)));
        let mut sophos_central_scopes = BTreeSet::new();
        let mut sophos_central_decided = false;
        if sophos_central::routes::configured_for(&platforms.sophos_central, workspace).is_some() {
            names.insert(
                (
                    Provider::SophosCentral.as_str(),
                    ScopeKind::Tenant,
                    sophos_central::TARGET_ID.to_owned(),
                ),
                sophos_central::TARGET_NAME.to_owned(),
            );
            sophos_central_scopes.insert(sophos_central::TARGET_ID.to_owned());
            let settings =
                test_settings::resolve(connection, workspace, &sophos_central::PARAMETERS).await?;
            sophos_central_decided =
                sophos_central::latest_run_decided(connection, workspace, &settings).await?;
        }
        listed.push((Provider::SophosCentral, Listed::Only(sophos_central_scopes)));
        let mut snowflake_scopes = BTreeSet::new();
        let mut snowflake_decided = BTreeSet::new();
        if let Some(config) = snowflake::routes::configured_for(&platforms.snowflake, workspace) {
            let account = config.account().to_owned();
            names.insert(
                (
                    Provider::Snowflake.as_str(),
                    ScopeKind::Account,
                    account.clone(),
                ),
                config.target_name(),
            );
            snowflake_scopes.insert(account.clone());
            for rule in snowflake::RULES {
                if snowflake::rule_scope_decided(connection, workspace, &account, rule.id).await? {
                    snowflake_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::Snowflake, Listed::Only(snowflake_scopes)));
        // Tenable VM reads assets and vulnerability exports from the deployment's official cloud
        // origin (`cloud` or `fedcloud`). Keeping that scope listed preserves unread scopes,
        // partial reasons, unset settings, and earlier complete run times while
        // `tenable_vm_decided` keeps each rule uncovered unless current settings and the latest
        // run are decided.
        let mut tenable_vm_scopes = BTreeSet::new();
        let mut tenable_vm_decided = BTreeSet::new();
        if let Some(config) = tenable_vm::routes::configured_for(&platforms.tenable_vm, workspace) {
            let scope_id = config.scope_id();
            let display_name = format!("Tenable VM ({})", config.deployment().as_str());
            names.insert(
                (
                    Provider::TenableVm.as_str(),
                    ScopeKind::Account,
                    scope_id.clone(),
                ),
                display_name,
            );
            tenable_vm_scopes.insert(scope_id.clone());
            for rule in tenable_vm::rules::RULES {
                if tenable_vm::rule_scope_decided(connection, workspace, &scope_id, rule.id).await?
                {
                    tenable_vm_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::TenableVm, Listed::Only(tenable_vm_scopes)));
        // Qualys VMDR reads hosts and VM detections from the deployment's official regional pod.
        // Keeping that scope listed preserves unread scopes, partial reasons, unset settings, and
        // earlier complete run times while `qualys_vmdr_decided` keeps each rule uncovered unless
        // current settings and the latest run are decided.
        let mut qualys_vmdr_scopes = BTreeSet::new();
        let mut qualys_vmdr_decided = BTreeSet::new();
        if let Some(config) = qualys_vmdr::routes::configured_for(&platforms.qualys_vmdr, workspace)
        {
            let scope_id = config.scope_id();
            let display_name = format!("Qualys VMDR {}", config.platform().as_str());
            names.insert(
                (
                    Provider::QualysVmdr.as_str(),
                    ScopeKind::Account,
                    scope_id.clone(),
                ),
                display_name,
            );
            qualys_vmdr_scopes.insert(scope_id.clone());
            for rule in qualys_vmdr::rules::RULES {
                if qualys_vmdr::rule_scope_decided(connection, workspace, &scope_id, rule.id)
                    .await?
                {
                    qualys_vmdr_decided.insert(rule.id);
                }
            }
        }
        listed.push((Provider::QualysVmdr, Listed::Only(qualys_vmdr_scopes)));
        if let Some(projects) = projects(connection, workspace, google_cloud).await? {
            listed.push((Provider::GoogleCloud, projects));
        }
        if let Some((team_id, team_name)) = slack_team(connection, workspace).await? {
            names.insert(
                (
                    Provider::Slack.as_str(),
                    ScopeKind::Workspace,
                    team_id.clone(),
                ),
                team_name,
            );
            listed.push((Provider::Slack, Listed::Only(BTreeSet::from([team_id]))));
        }
        let render_configured =
            render_connector::routes::configured_for(&platforms.render, connection, workspace)
                .await?
                .is_some();
        let render_scopes = if render_configured
            && connector_inventory::collection_state(connection, workspace, Provider::Render, true)
                .await?
                == CollectionState::Connected
        {
            connected_target(connection, "render_connections", workspace)
                .await?
                .into_iter()
                .map(|(target_id, target_name)| {
                    names.insert(
                        (
                            Provider::Render.as_str(),
                            ScopeKind::Workspace,
                            target_id.clone(),
                        ),
                        target_name,
                    );
                    target_id
                })
                .collect()
        } else {
            BTreeSet::new()
        };
        listed.push((Provider::Render, Listed::Only(render_scopes)));
        let digitalocean_configured = digitalocean_connector::routes::configured_for(
            &platforms.digitalocean,
            connection,
            workspace,
        )
        .await?
        .is_some();
        let digitalocean_scopes = if digitalocean_configured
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
                .map(|(target_id, target_name)| {
                    names.insert(
                        (
                            Provider::Digitalocean.as_str(),
                            ScopeKind::Team,
                            target_id.clone(),
                        ),
                        target_name,
                    );
                    target_id
                })
                .collect()
        } else {
            BTreeSet::new()
        };
        listed.push((Provider::Digitalocean, Listed::Only(digitalocean_scopes)));
        let mongodb_atlas_configured = mongodb_atlas_connector::routes::configured_for(
            &platforms.mongodb_atlas,
            connection,
            workspace,
        )
        .await?
        .is_some();
        let mongodb_atlas_scopes = if mongodb_atlas_configured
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
                .map(|(target_id, target_name)| {
                    names.insert(
                        (
                            Provider::MongodbAtlas.as_str(),
                            ScopeKind::Organization,
                            target_id.clone(),
                        ),
                        target_name,
                    );
                    target_id
                })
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
        let gitlab_scopes = gitlab_projects(connection, workspace, &platforms.gitlab)
            .await?
            .into_iter()
            .map(|(project_id, path)| {
                names.insert(
                    (
                        Provider::Gitlab.as_str(),
                        ScopeKind::Project,
                        project_id.clone(),
                    ),
                    path,
                );
                project_id
            })
            .collect();
        listed.push((Provider::Gitlab, Listed::Only(gitlab_scopes)));
        // People joins reads the workspace's composed HR roster and imports. Keeping the workspace
        // target in scope preserves unread scopes, partial reasons, unset settings, and earlier
        // complete run times while `people_joins_decided` keeps each test uncovered unless the
        // latest run recorded a decided outcome (`Passed` or `Failed`) that still replays as
        // decided under current settings.
        let mut people_joins_scopes = BTreeSet::new();
        let mut people_joins_decided = BTreeSet::new();
        if open_compliance_hr::people_joins::store::has_workspace_activity(connection, workspace)
            .await?
        {
            names.insert(
                (
                    Provider::PeopleJoins.as_str(),
                    ScopeKind::Workspace,
                    open_compliance_hr::people_joins::rules::TARGET_ID.to_owned(),
                ),
                open_compliance_hr::people_joins::rules::TARGET_NAME.to_owned(),
            );
            people_joins_scopes
                .insert(open_compliance_hr::people_joins::rules::TARGET_ID.to_owned());
            let background_check = test_settings::resolve(
                connection,
                workspace,
                &open_compliance_hr::people_joins::rules::BACKGROUND_CHECK_PARAMETERS,
            )
            .await?;
            let training_on_hire = test_settings::resolve(
                connection,
                workspace,
                &open_compliance_hr::people_joins::rules::TRAINING_ON_HIRE_PARAMETERS,
            )
            .await?;
            let training_annual = test_settings::resolve(
                connection,
                workspace,
                &open_compliance_hr::people_joins::rules::TRAINING_ANNUAL_PARAMETERS,
            )
            .await?;
            people_joins_decided = open_compliance_hr::people_joins::store::latest_decided_rules(
                connection,
                workspace,
                open_compliance_hr::people_joins::rules::RunSettings {
                    background_check: &background_check,
                    training_on_hire: &training_on_hire,
                    training_annual: &training_annual,
                },
            )
            .await?;
        }
        listed.push((Provider::PeopleJoins, Listed::Only(people_joins_scopes)));
        let ado =
            azure_devops_scopes(connection, workspace, &platforms.azure_devops, &mut names).await?;
        let (bitbucket_workspace, bitbucket_repositories) =
            bitbucket_scopes(connection, workspace, &platforms.bitbucket, &mut names).await?;
        let github_repositories = repositories(connection, workspace, github, &mut names).await?;
        let github_organization = organization(connection, workspace, github, &mut names).await?;
        Ok(Self {
            github_repositories,
            github_organization,
            rippling_devices_decided,
            jumpcloud_disk_encryption_decided,
            intune_decided,
            jamf_pro_decided,
            kandji_decided,
            fleet_decided,
            personio_decided,
            hibob_decided,
            auth0_decided,
            tailscale_decided,
            sentinelone_decided,
            oci_decided,
            anthropic_decided,
            openai_decided,
            clerk_decided,
            doppler_decided,
            terraform_decided,
            kubernetes_decided,
            sentry_decided,
            posthog_decided,
            notion_decided,
            confluence_decided,
            zendesk_decided,
            crowdstrike_decided,
            defender_decided,
            datadog_decided,
            knowbe4_decided,
            onepassword_decided,
            jira_decided,
            linear_decided,
            snyk_decided,
            sophos_central_decided,
            snowflake_decided,
            people_joins_decided,
            tenable_vm_decided,
            qualys_vmdr_decided,
            sending_domains,
            parked_domains,
            ado_organization: ado.organization,
            ado_projects: ado.projects,
            ado_project_listing: ado.project_listing,
            ado_repositories: ado.repositories,
            bitbucket_workspace,
            bitbucket_repositories,
            listed,
            names,
            example: false,
        })
    }

    /// Reads each connector the approval example leaves unconfigured by the scopes its seed
    /// recorded, as the inventory and the test catalog do, so all three say the same of it.
    pub(super) fn fill_example(&mut self) {
        self.example = true;
    }

    /// Whether the rule's connector is one the approval example has results and no settings for.
    fn is_example_only(&self, provider: Provider, rule_id: &str) -> bool {
        self.example
            && matches!(self.set_up(provider, rule_id), Scopes::Only(scopes) if scopes.is_empty())
    }

    /// The display name known from configuration or inventory tables for `(provider, kind,
    /// target_id)`, if any.
    pub(super) fn name_of(
        &self,
        provider: Provider,
        kind: ScopeKind,
        target_id: &str,
    ) -> Option<&str> {
        self.names
            .get(&(provider.as_str(), kind, target_id.to_owned()))
            .map(String::as_str)
    }

    /// Whether current settings and the latest run for `(provider, rule_id)` are decided enough
    /// to count as coverage. Kept separate from [`Self::of`] so undecided or partial runs still
    /// keep their configured target in scope for unread scopes, partial reasons, unset settings,
    /// and `last_complete_run_at`.
    pub(super) fn is_decided(&self, provider: Provider, rule_id: &str) -> bool {
        if self.is_example_only(provider, rule_id) {
            return true;
        }
        match provider {
            Provider::Rippling if rule_id == rippling::leavers::END_DATE_RULE.id => true,
            Provider::Rippling => self.rippling_devices_decided,
            Provider::Jumpcloud if rule_id == jumpcloud_connector::rules::DISK_ENCRYPTION.id => {
                self.jumpcloud_disk_encryption_decided
            }
            Provider::Intune => self.intune_decided.contains(rule_id),
            Provider::JamfPro => self.jamf_pro_decided.contains(rule_id),
            Provider::Kandji => self.kandji_decided.contains(rule_id),
            Provider::Fleet => self.fleet_decided.contains(rule_id),
            Provider::Personio => self.personio_decided.contains(rule_id),
            Provider::Hibob => self.hibob_decided.contains(rule_id),
            Provider::Auth0 => self.auth0_decided.contains(rule_id),
            Provider::Tailscale => self.tailscale_decided.contains(rule_id),
            Provider::Sentinelone => self.sentinelone_decided.contains(rule_id),
            Provider::Oci => self.oci_decided.contains(rule_id),
            Provider::Anthropic => self.anthropic_decided.contains(rule_id),
            Provider::Openai => self.openai_decided.contains(rule_id),
            Provider::Clerk => self.clerk_decided.contains(rule_id),
            Provider::Doppler => self.doppler_decided.contains(rule_id),
            Provider::Terraform => self.terraform_decided.contains(rule_id),
            Provider::Kubernetes => self.kubernetes_decided.contains(rule_id),
            Provider::Sentry => self.sentry_decided.contains(rule_id),
            Provider::Posthog => self.posthog_decided.contains(rule_id),
            Provider::Notion => self.notion_decided.contains(rule_id),
            Provider::Confluence => self.confluence_decided.contains(rule_id),
            Provider::Zendesk => self.zendesk_decided.contains(rule_id),
            Provider::CrowdstrikeFalcon => self.crowdstrike_decided.contains(rule_id),
            Provider::MicrosoftDefenderEndpoint => self.defender_decided.contains(rule_id),
            Provider::Datadog => self.datadog_decided,
            Provider::Knowbe4 => self.knowbe4_decided,
            Provider::Onepassword => self.onepassword_decided.contains(rule_id),
            Provider::Jira => self.jira_decided.contains(rule_id),
            Provider::Linear => self.linear_decided.contains(rule_id),
            Provider::Snyk => self.snyk_decided.contains(rule_id),
            Provider::SophosCentral => self.sophos_central_decided,
            Provider::Snowflake => self.snowflake_decided.contains(rule_id),
            Provider::PeopleJoins => self.people_joins_decided.contains(rule_id),
            Provider::TenableVm => self.tenable_vm_decided.contains(rule_id),
            Provider::QualysVmdr => self.qualys_vmdr_decided.contains(rule_id),
            _ => true,
        }
    }

    /// The scopes the rule must have read.
    pub(super) fn of(&self, provider: Provider, rule_id: &str) -> Scopes<'_> {
        if self.is_example_only(provider, rule_id) {
            return Scopes::Recorded;
        }
        self.set_up(provider, rule_id)
    }

    /// The scopes the connector's settings name for the rule.
    fn set_up(&self, provider: Provider, rule_id: &str) -> Scopes<'_> {
        match provider {
            Provider::Github if ORGANIZATION_RULES.iter().any(|rule| rule.id == rule_id) => {
                Scopes::Only(&self.github_organization)
            }
            Provider::Github => Scopes::Only(&self.github_repositories),
            Provider::AzureDevops if ADO_ORGANIZATION_RULES.contains(&rule_id) => {
                Scopes::Only(&self.ado_organization)
            }
            Provider::AzureDevops if rule_id == "ado-public-projects-approved" => {
                match &self.ado_project_listing {
                    AdoProjectListing::Listed => Scopes::Only(&self.ado_projects),
                    AdoProjectListing::OrgCheckFailed { org } => Scopes::UnlistedOrg {
                        known: &self.ado_projects,
                        org,
                        run_failure: None,
                    },
                    AdoProjectListing::RunFailed { org, reason } => Scopes::UnlistedOrg {
                        known: &self.ado_projects,
                        org,
                        run_failure: Some(*reason),
                    },
                }
            }
            Provider::AzureDevops => Scopes::Only(&self.ado_repositories),
            Provider::Bitbucket if BITBUCKET_WORKSPACE_RULES.contains(&rule_id) => {
                Scopes::Only(&self.bitbucket_workspace)
            }
            Provider::Bitbucket => Scopes::Only(&self.bitbucket_repositories),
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
    names: &mut BTreeMap<(&'static str, ScopeKind, String), String>,
) -> Result<BTreeSet<String>, sqlx::Error> {
    let Some(installation) = installation else {
        return Ok(BTreeSet::new());
    };
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT repository_id::text, full_name FROM github_repositories
         WHERE workspace_id = $1 AND installation_id = $2::text::numeric AND decision = 'selected'
         UNION
         SELECT schedule.repository_id::text, repo.full_name
         FROM github_check_schedules schedule
         LEFT JOIN github_repositories repo
           ON (repo.workspace_id, repo.installation_id, repo.repository_id)
            = (schedule.workspace_id, schedule.installation_id, schedule.repository_id)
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
    let mut ids = BTreeSet::new();
    for (id, full_name) in rows {
        if let Some(full_name) = full_name {
            names.insert(
                (Provider::Github.as_str(), ScopeKind::Repository, id.clone()),
                full_name,
            );
        }
        ids.insert(id);
    }
    Ok(ids)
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
    names: &mut BTreeMap<(&'static str, ScopeKind, String), String>,
) -> Result<BTreeSet<String>, sqlx::Error> {
    let Some(installation) = installation else {
        return Ok(BTreeSet::new());
    };
    let rules: Vec<&str> = ORGANIZATION_RULES.iter().map(|rule| rule.id).collect();
    let account: Option<(String, String)> = sqlx::query_as(
        "SELECT record.target_id, record.target_name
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
    let mut ids = BTreeSet::new();
    if let Some((target_id, target_name)) = account {
        names.insert(
            (
                Provider::Github.as_str(),
                ScopeKind::Organization,
                target_id.clone(),
            ),
            target_name,
        );
        ids.insert(target_id);
    }
    Ok(ids)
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

/// The JumpCloud organization the connection reads now, with its display name.
async fn jumpcloud_org(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<(String, String)>, sqlx::Error> {
    sqlx::query_as("SELECT org_id, org_name FROM jumpcloud_connections WHERE workspace_id = $1")
        .bind(workspace)
        .fetch_optional(connection)
        .await
}

/// The Slack workspace the connection reads now, with its display name. None without a Slack
/// connection.
async fn slack_team(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Option<(String, String)>, sqlx::Error> {
    sqlx::query_as("SELECT read_team_id, team_name FROM slack_connections WHERE workspace_id = $1")
        .bind(workspace)
        .fetch_optional(connection)
        .await
}

/// The target ID and display name of a workspace-connected platform connector (`render`,
/// `digitalocean`, or `mongodb_atlas`), or `None` when not connected.
async fn connected_target(
    connection: &mut PgConnection,
    table: &'static str,
    workspace: &str,
) -> Result<Option<(String, String)>, sqlx::Error> {
    let sql = match table {
        "render_connections" => {
            "SELECT target_id, target_name FROM render_connections WHERE workspace_id = $1"
        }
        "digitalocean_connections" => {
            "SELECT target_id, target_name FROM digitalocean_connections WHERE workspace_id = $1"
        }
        "mongodb_atlas_connections" => {
            "SELECT target_id, target_name FROM mongodb_atlas_connections WHERE workspace_id = $1"
        }
        _ => return Ok(None),
    };
    sqlx::query_as(sql)
        .bind(workspace)
        .fetch_optional(connection)
        .await
}

/// Selected GitLab project IDs and paths when GitLab is configured and connected for `workspace`.
async fn gitlab_projects(
    connection: &mut PgConnection,
    workspace: &str,
    gitlab: &GitlabConfig,
) -> Result<Vec<(String, String)>, sqlx::Error> {
    if gitlab::routes::configured_for(gitlab, workspace).is_none() {
        return Ok(Vec::new());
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
        return Ok(Vec::new());
    }
    sqlx::query_as(
        "SELECT project_id::text, path_with_namespace FROM gitlab_projects
         WHERE workspace_id = $1 AND decision = 'selected'",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await
}

/// Active Azure DevOps organisation, project and selected repository scopes for `workspace`,
/// together with whether the latest run failed to list projects.
/// Projects include both repo-less projects persisted in `azure_devops_projects` and projects
/// referenced by accessible repositories in `azure_devops_repositories`.
async fn azure_devops_scopes(
    connection: &mut PgConnection,
    workspace: &str,
    azure_devops: &AzureDevopsConfig,
    names: &mut BTreeMap<(&'static str, ScopeKind, String), String>,
) -> Result<AzureDevopsScopes, sqlx::Error> {
    if azure_devops::routes::configured_for(azure_devops, workspace).is_none() {
        return Ok(AzureDevopsScopes::default());
    }
    let Some(org) = sqlx::query_scalar::<_, String>(
        "SELECT organization FROM azure_devops_connections
         WHERE workspace_id = $1 AND disconnected_at IS NULL",
    )
    .bind(workspace)
    .fetch_optional(&mut *connection)
    .await?
    else {
        return Ok(AzureDevopsScopes::default());
    };
    names.insert(
        (
            Provider::AzureDevops.as_str(),
            ScopeKind::Organization,
            org.clone(),
        ),
        org.clone(),
    );
    let direct_projects: Vec<(String, String)> = sqlx::query_as(
        "SELECT project_id, name FROM azure_devops_projects
         WHERE workspace_id = $1 AND accessible",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await?;
    let repo_projects: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT project_id, project_name FROM azure_devops_repositories
         WHERE workspace_id = $1 AND accessible",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await?;
    let mut project_ids = BTreeSet::new();
    for (project_id, name) in direct_projects {
        names.insert(
            (
                Provider::AzureDevops.as_str(),
                ScopeKind::Project,
                project_id.clone(),
            ),
            name,
        );
        project_ids.insert(project_id);
    }
    for (project_id, project_name) in repo_projects {
        names
            .entry((
                Provider::AzureDevops.as_str(),
                ScopeKind::Project,
                project_id.clone(),
            ))
            .or_insert(project_name);
        project_ids.insert(project_id);
    }
    let repo_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT repository_id, project_name || '/' || name FROM azure_devops_repositories
         WHERE workspace_id = $1 AND decision = 'selected'",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await?;
    let mut repo_ids = BTreeSet::new();
    for (repo_id, full_name) in repo_rows {
        names.insert(
            (
                Provider::AzureDevops.as_str(),
                ScopeKind::Repository,
                repo_id.clone(),
            ),
            full_name,
        );
        repo_ids.insert(repo_id);
    }
    let project_list = project_list_target(&org);
    names.insert(
        (
            Provider::AzureDevops.as_str(),
            ScopeKind::Organization,
            project_list.clone(),
        ),
        org.clone(),
    );
    let latest_run: Option<(Option<String>, bool)> = sqlx::query_as(
        "SELECT failure,
                EXISTS (
                    SELECT 1
                    FROM jsonb_array_elements(checks) AS item
                    WHERE item->>'ruleId' = 'ado-public-projects-approved'
                      -- A run from before migration 0623 names the organization itself.
                      AND item->>'targetId' IN (organization, $3)
                      AND item->>'coverage' <> 'complete'
                ) AS org_gap
         FROM azure_devops_runs
         WHERE workspace_id = $1 AND organization = $2
         ORDER BY id DESC
         LIMIT 1",
    )
    .bind(workspace)
    .bind(&org)
    .bind(&project_list)
    .fetch_optional(&mut *connection)
    .await?;
    let project_listing = match latest_run {
        Some((Some(failure), _)) => {
            let reason = match failure.as_str() {
                "rate_limited" => Some(CoverageReason::RateLimit),
                "unavailable" => Some(CoverageReason::SourceUnavailable),
                "missing_permission" => Some(CoverageReason::MissingPermission),
                _ => None,
            };
            AdoProjectListing::RunFailed {
                org: org.clone(),
                reason,
            }
        }
        Some((None, true)) => AdoProjectListing::OrgCheckFailed { org: project_list },
        Some((None, false)) => AdoProjectListing::Listed,
        None => {
            let org_gap: Option<bool> = sqlx::query_scalar(
                "SELECT record.target_id = $2 AND record.coverage <> 'complete'
                 FROM connector_check_records record
                 JOIN checks ON (checks.workspace_id, checks.id)
                              = (record.workspace_id, record.check_id)
                 WHERE record.workspace_id = $1
                   AND record.provider = 'azure_devops'
                   AND record.rule_id = 'ado-public-projects-approved'
                 ORDER BY checks.checked_at DESC, record.check_id DESC
                 LIMIT 1",
            )
            .bind(workspace)
            .bind(&project_list)
            .fetch_optional(connection)
            .await?;
            if org_gap == Some(true) {
                AdoProjectListing::OrgCheckFailed { org: project_list }
            } else {
                AdoProjectListing::Listed
            }
        }
    };
    Ok(AzureDevopsScopes {
        organization: BTreeSet::from([org]),
        projects: project_ids,
        project_listing,
        repositories: repo_ids,
    })
}

/// Active Bitbucket Cloud workspace and selected repository UUID scopes for `workspace`.
async fn bitbucket_scopes(
    connection: &mut PgConnection,
    workspace: &str,
    bitbucket: &BitbucketConfig,
    names: &mut BTreeMap<(&'static str, ScopeKind, String), String>,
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
    let repo_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT repository_uuid, full_name FROM bitbucket_repositories
         WHERE workspace_id = $1 AND decision = 'selected'",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    let mut repos = BTreeSet::new();
    for (repo_uuid, full_name) in repo_rows {
        names.insert(
            (
                Provider::Bitbucket.as_str(),
                ScopeKind::Repository,
                repo_uuid.clone(),
            ),
            full_name,
        );
        repos.insert(repo_uuid);
    }
    Ok((BTreeSet::from([bb_workspace]), repos))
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
