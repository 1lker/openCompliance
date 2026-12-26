//! Background scheduler spawning, connector config layering, and graceful task cancellation.

use std::{error::Error, io, sync::Arc};

use axum::{Extension, Router};
use open_compliance_audit::vendors::signal_schedule;
use open_compliance_connectors::{
    connector_contract::Provider,
    repository_scope::ScmDeploymentScope,
    startup::enabled_or_off,
    token_account::{self, Connector, TokenAccount},
};
use open_compliance_core::server_secret::{self, EncryptionSecret};
use open_compliance_email_domain::public_signals::breaches;
use tokio::task::JoinHandle;

use crate::{
    AppState, access::AccessPolicy, access_reviews, audit_engagement, auth0, aws_connector, azure,
    azure_devops, azure_entra_groups, bamboohr, bitbucket, check_drafts, cloudflare,
    config::DueSoonWindow, control_register, crowdstrike_falcon, datadog, deel, devices,
    digitalocean_connector, email_domain, entra, evidence_documents, evidence_retention, fleet,
    github_routes, github_schedule, gitlab, google_cloud, google_routes, google_schedule,
    handoff_package, hibob, intune, jamf_pro, jira, jumpcloud_connector, kandji, knowbe4, linear,
    microsoft_defender_endpoint, mongodb_atlas_connector, netlify, new_hires, notifications,
    offboarding, okta_connector, onepassword, ops_metrics, pagerduty_connector, people_source,
    personio, platform_migration, qualys_vmdr, render_connector, rippling, sentinelone,
    signin_throttle, slack_connector, snowflake, snyk, sophos_central, supabase, tailscale,
    tenable_vm, test_owners, vercel, vulnerabilities, websites,
};
use crate::{
    anthropic, clerk, confluence, doppler, hetzner, kubernetes, notion, oci, openai, posthog,
    sentry, terraform, zendesk,
};

pub(super) struct StartupExtensions {
    pub(super) prowler: Option<control_register::prowler::ImportScope>,
    pub(super) due_soon: Option<DueSoonWindow>,
    pub(super) control_import: Option<control_register::starter_controls::import::ImportBodyLimit>,
    pub(super) audit_access_window: Option<audit_engagement::team::MaxAccessWindow>,
    pub(super) document_limits: evidence_documents::settings::DocumentLimits,
    pub(super) migration_uploads: platform_migration::uploads::MigrationUploadConfig,
    pub(super) handoff_signing: Option<Arc<handoff_package::signing::SigningSecret>>,
    pub(super) notification_seal: Option<Arc<notifications::destinations::NotificationSeal>>,
    pub(super) api_token_settings: open_compliance_core::api_tokens::Settings,
    pub(super) sign_in_throttle: signin_throttle::SignInThrottle,
    pub(super) metrics_settings: ops_metrics::Settings,
    /// GitHub's settings were refused, so GitHub is off although they are set.
    pub(super) github_refused: bool,
}

pub(super) struct BackgroundTasks {
    handles: Vec<JoinHandle<()>>,
}

impl BackgroundTasks {
    /// Stops every task without waiting for it: a reload stops the old connectors' schedulers
    /// as soon as it is asked for, so none of them claims a run that a save made due for the
    /// connectors loaded with the new settings.
    pub(super) fn stoppers(&self) -> Vec<tokio::task::AbortHandle> {
        self.handles.iter().map(JoinHandle::abort_handle).collect()
    }

    pub(super) async fn abort_all(self) {
        for handle in self.handles {
            handle.abort();
            let _ = handle.await;
        }
    }
}

/// The connector configurations the routes read from their request, kept for a background job that
/// reads the same connectors.
#[derive(Default)]
struct ConnectorConfigs(axum::http::Extensions);

impl ConnectorConfigs {
    fn layer<T: Clone + Send + Sync + 'static>(&mut self, router: Router, config: T) -> Router {
        self.0.insert(config.clone());
        router.layer(Extension(config))
    }
}

/// The workspace a connector's settings name, when they name a valid one. A refused connector
/// still counts for it.
fn named_workspace(setting: Option<String>) -> Option<String> {
    setting
        .map(|workspace| workspace.trim().to_owned())
        .filter(|id| crate::valid_id(id) && id != crate::access::DEMO_WORKSPACE)
}

/// Which source-control connectors' settings were refused at startup.
#[derive(Clone, Copy, Default)]
struct RefusedSourceControl {
    github: bool,
    azure_devops: bool,
    bitbucket: bool,
    gitlab: bool,
}

/// Each refused source-control connector with the workspace its own settings name (read through
/// `setting`). A refused connector still holds repositories for that workspace, so the checks that
/// read the repository scope treat them as missing rather than absent; one that names no valid
/// workspace counts for every workspace.
fn refused_source_control(
    refused: RefusedSourceControl,
    setting: impl Fn(&str) -> Option<String>,
) -> Vec<(Provider, Option<String>)> {
    [
        (
            Provider::Github,
            refused.github,
            github_routes::WORKSPACE_SETTING,
        ),
        (
            Provider::AzureDevops,
            refused.azure_devops,
            azure_devops::ENV_WORKSPACE,
        ),
        (
            Provider::Bitbucket,
            refused.bitbucket,
            bitbucket::WORKSPACE_ENV,
        ),
        (Provider::Gitlab, refused.gitlab, gitlab::WORKSPACE_SETTING),
    ]
    .into_iter()
    .filter(|(_, refused, _)| *refused)
    .map(|(provider, _, key)| (provider, named_workspace(setting(key))))
    .collect()
}

/// A connector that each workspace connects with a credential of its own (`multi` mode). Workspaces
/// save theirs sealed with the server's encryption secret. Without the secret none can, so there is
/// nothing to serve.
fn for_each_workspace<T>(
    configure: impl FnOnce(&EncryptionSecret) -> io::Result<T>,
) -> io::Result<Option<T>> {
    server_secret::configure()?
        .map(|secret| configure(&secret))
        .transpose()
}

/// A connector that reads one account with a token and keeps no connection of its own, with its
/// schedule: on the installation's settings or, in `multi` mode, on those each workspace saved.
fn account_connector<A: TokenAccount>(
    state: &AppState,
    oidc: bool,
    name: &'static str,
    load: fn(&AccessPolicy, bool) -> io::Result<Option<Arc<A>>>,
) -> (Option<Arc<Connector<A>>>, Option<JoinHandle<()>>) {
    let connector = enabled_or_off(
        name,
        if state.access.multi_workspace {
            for_each_workspace(|secret| Connector::for_each_workspace(secret, state.pool.clone()))
        } else {
            load(&state.access, oidc).map(|account| account.map(Connector::of))
        },
    );
    let schedule = connector
        .clone()
        .map(|connector| tokio::spawn(token_account::schedule(state.pool.clone(), connector)));
    (connector, schedule)
}

pub(super) async fn start_and_layer(
    state: &AppState,
    mut router: Router,
    startup: StartupExtensions,
    hr_connectors: open_compliance_hr::LoadedHrConnectors,
) -> Result<(Router, BackgroundTasks), Box<dyn Error>> {
    // Read before any background task starts, so a refused value stops the server cleanly.
    let breach_notices = breaches::enabled(
        crate::config::environment_os(breaches::SETTING)
            .map(|value| value.to_string_lossy().into_owned())
            .as_deref(),
    )?;
    let signal_schedule = signal_schedule::configured(
        crate::config::environment_os(signal_schedule::SETTING)
            .map(|value| value.to_string_lossy().into_owned())
            .as_deref(),
    )?
    .filter(|_| !state.access.read_only);
    open_compliance_views::release_update::enabled(
        crate::config::environment(open_compliance_views::release_update::SETTING).as_deref(),
    )?;
    let reads_exploited_list = vulnerabilities::exploited::enabled(
        crate::config::environment(vulnerabilities::exploited::SETTING).as_deref(),
    )?;
    open_compliance_views::feedback::configured(
        crate::config::environment(open_compliance_views::feedback::SETTING).as_deref(),
    )?;
    let (rippling, bamboohr, deel) = hr_connectors;
    // A connector whose settings are refused stays off; the server and the others start.
    // Connectors start without shared sign-in: an administrator connects them from the app on any
    // server (the connector settings routes admit administrators only).
    let oidc = true;
    let scheduler = if github_routes::connection(state).is_some() {
        let catch_up = github_schedule::settings()?;
        Some(tokio::spawn(github_schedule::run(state.clone(), catch_up)))
    } else {
        None
    };
    // The public example refuses every change and holds only synthetic data that never ages out,
    // so nothing runs in its background: on the small machine it runs on, these jobs only competed
    // with visitors for the database.
    let background = !state.access.read_only;
    let evidence_schedule = background
        .then(|| tokio::spawn(control_register::evidence_schedule::job::run(state.clone())));
    if let Err(error) = vulnerabilities::exploited::store_shipped(&state.pool).await {
        tracing::warn!(%error, "The shipped list of known exploited vulnerabilities was not stored");
    }
    let exploited_list = (background && reads_exploited_list && !state.access.approval_example)
        .then(|| tokio::spawn(vulnerabilities::exploited::run(state.pool.clone())));
    // The scores that come with the release are for every server, also one that reads nothing.
    let exploit_likelihoods = Some(tokio::spawn(vulnerabilities::likelihood::run(
        state.pool.clone(),
        background && reads_exploited_list && !state.access.approval_example,
    )));
    let custom_tests = background.then(|| {
        tokio::spawn(
            open_compliance_controls::custom_tests::evaluate::run_schedule(state.pool.clone()),
        )
    });
    let failing_tests = background.then(|| tokio::spawn(test_owners::run(state.pool.clone())));
    let ticket_statuses =
        background.then(|| tokio::spawn(open_compliance_views::test_tickets::run(state.clone())));
    let new_hire_checklists =
        background.then(|| tokio::spawn(new_hires::run_new_hire_sweep(state.pool.clone())));
    let computer_statements = background
        .then(|| tokio::spawn(devices::statements::run_askable_sweep(state.pool.clone())));
    let overdue_offboarding =
        background.then(|| tokio::spawn(offboarding::run_overdue_sweep(state.pool.clone())));
    let overdue_access_reviews = background
        .then(|| tokio::spawn(access_reviews::work::run_overdue_sweep(state.pool.clone())));
    let ending_proofs = background.then(|| {
        tokio::spawn(crate::trust_center::proof_expiry::run_sweep(
            state.pool.clone(),
        ))
    });
    let ending_policy_exceptions = background.then(|| {
        tokio::spawn(control_register::policies::exceptions::ending::run_sweep(
            state.pool.clone(),
        ))
    });
    let backup_watch = open_compliance_views::backup_watch::configured()
        .filter(|_| background && !state.access.approval_example)
        .map(|file| {
            tokio::spawn(open_compliance_views::backup_watch::run(
                state.pool.clone(),
                file,
                state.access.multi_workspace,
            ))
        });
    let interrupted_reads = background.then(|| {
        tokio::spawn(
            open_compliance_connectors::connector_contract::schedule::run_resume(
                state.pool.clone(),
            ),
        )
    });
    let receipt_cleanup = background.then(|| {
        tokio::spawn(
            open_compliance_core::route_guard::record_writes::run_cleanup(state.pool.clone()),
        )
    });
    let evidence_retention_job = background.then(|| {
        tokio::spawn(evidence_retention::job::run(
            state.pool.clone(),
            state.evidence_store.clone(),
            startup.due_soon,
        ))
    });
    let evidence_prechecks = (background && !state.access.approval_example).then(|| {
        tokio::spawn(open_compliance_controls::evidence_prechecks::run(
            state.clone(),
        ))
    });
    let dns = email_domain::system_resolver();
    let email_domains = background.then(|| {
        tokio::spawn(email_domain::run_scheduled(
            state.pool.clone(),
            Arc::clone(&dns),
        ))
    });
    let website_reader = websites::public_reader();
    let website_runs = background.then(|| {
        tokio::spawn(websites::run_scheduled(
            state.pool.clone(),
            Arc::clone(&website_reader),
        ))
    });
    let google = enabled_or_off(
        "Google Workspace",
        google_routes::Config::load(&state.access, oidc),
    );
    if let Some(config) = google.as_deref() {
        if let Some(user_ids) = config.legacy_user_ids() {
            google_routes::roster::seed_legacy(&state.pool, config.workspace(), user_ids).await?;
        }
        if let Err(error) = google_schedule::schedule_existing(&state.pool, config).await {
            tracing::warn!(%error, "Could not set the default Google Workspace schedule at startup");
        }
    }
    let google_scheduler = google
        .clone()
        .map(|config| tokio::spawn(google_schedule::run(state.clone(), config)));
    let google_cloud = enabled_or_off(
        "Google Cloud",
        google_cloud::Config::load(&state.access, oidc),
    );
    let google_cloud_schedule = google_cloud
        .clone()
        .map(|config| tokio::spawn(google_cloud::schedule::run(state.pool.clone(), config)));
    let slack = enabled_or_off("Slack", slack_connector::Config::load(&state.access, oidc));
    let slack_schedule = slack
        .clone()
        .map(|config| tokio::spawn(slack_connector::schedule::run(state.pool.clone(), config)));
    let azure = enabled_or_off("Azure", azure::Config::load(&state.access, oidc));
    let aws = enabled_or_off("AWS", aws_connector::Config::load(state.access.public_demo));
    let aws_schedule = aws
        .clone()
        .map(|config| tokio::spawn(aws_connector::schedule(state.pool.clone(), config)));
    let entra = enabled_or_off(
        "Microsoft Entra ID",
        entra::Config::load(&state.access, oidc),
    );
    entra::roster::apply_legacy_accounts_at_startup(
        &state.pool,
        entra.as_deref(),
        entra::legacy_accounts_setting_present(),
    )
    .await?;
    let entra_groups: Option<Arc<dyn azure::groups::GroupDirectory>> = entra
        .clone()
        .map(|config| Arc::new(azure_entra_groups::EntraGroupDirectory::new(config)) as _);
    let azure_schedule = azure.clone().map(|config| {
        tokio::spawn(azure::schedule::run(
            state.pool.clone(),
            config,
            entra_groups.clone(),
        ))
    });
    let entra_schedule = entra
        .clone()
        .map(|config| tokio::spawn(entra::schedule::run(state.pool.clone(), config)));
    let okta = enabled_or_off("Okta", okta_connector::Config::load(&state.access, oidc));
    let okta_schedule = okta
        .clone()
        .map(|config| tokio::spawn(okta_connector::schedule(state.pool.clone(), config)));
    let people_source_schedule = background.then(|| {
        tokio::spawn(people_source::schedule::run(
            state.clone(),
            people_source::Directories {
                google: google.clone(),
                okta: okta.clone(),
                entra: entra.clone(),
            },
        ))
    });
    let rippling_schedule = rippling
        .clone()
        .map(|config| tokio::spawn(rippling::schedule(state.pool.clone(), config)));
    let jumpcloud = enabled_or_off(
        "JumpCloud",
        if state.access.multi_workspace {
            for_each_workspace(jumpcloud_connector::Config::for_each_workspace)
        } else {
            jumpcloud_connector::Config::load(&state.access, oidc)
        },
    );
    let jumpcloud_schedule = jumpcloud.clone().map(|config| {
        tokio::spawn(jumpcloud_connector::schedule::run(
            state.pool.clone(),
            config,
        ))
    });
    let (supabase, supabase_schedule) =
        account_connector(state, oidc, "Supabase", supabase::Config::load);
    let (vercel, vercel_schedule) = account_connector(state, oidc, "Vercel", vercel::Config::load);
    let (cloudflare, cloudflare_schedule) =
        account_connector(state, oidc, "Cloudflare", cloudflare::Config::load);
    let (netlify, netlify_schedule) =
        account_connector(state, oidc, "Netlify", netlify::Config::load);
    let render = enabled_or_off(
        "Render",
        if state.access.multi_workspace {
            for_each_workspace(render_connector::Config::for_each_workspace)
        } else {
            render_connector::Config::load(&state.access, oidc)
        },
    );
    let render_schedule = render
        .clone()
        .map(|config| tokio::spawn(render_connector::schedule(state.pool.clone(), config)));
    let digitalocean = enabled_or_off(
        "DigitalOcean",
        if state.access.multi_workspace {
            for_each_workspace(digitalocean_connector::Config::for_each_workspace)
        } else {
            digitalocean_connector::Config::load(&state.access, oidc)
        },
    );
    let digitalocean_schedule = digitalocean
        .clone()
        .map(|config| tokio::spawn(digitalocean_connector::schedule(state.pool.clone(), config)));
    let mongodb_atlas = enabled_or_off(
        "MongoDB Atlas",
        if state.access.multi_workspace {
            for_each_workspace(mongodb_atlas_connector::Config::for_each_workspace)
        } else {
            mongodb_atlas_connector::Config::load(&state.access, oidc)
        },
    );
    let mongodb_atlas_schedule = mongodb_atlas.clone().map(|config| {
        tokio::spawn(mongodb_atlas_connector::schedule(
            state.pool.clone(),
            config,
        ))
    });
    let intune = enabled_or_off(
        "Microsoft Intune",
        intune::Config::load(&state.access, oidc),
    );
    let intune_schedule = intune
        .clone()
        .map(|config| tokio::spawn(intune::schedule(state.pool.clone(), config)));
    let jamf_pro = enabled_or_off("Jamf Pro", jamf_pro::Config::load(&state.access, oidc));
    let jamf_pro_schedule = jamf_pro
        .clone()
        .map(|config| tokio::spawn(jamf_pro::schedule(state.pool.clone(), config)));
    let kandji = enabled_or_off("Kandji", kandji::Config::load(&state.access, oidc));
    let kandji_schedule = kandji
        .clone()
        .map(|config| tokio::spawn(kandji::schedule(state.pool.clone(), config)));
    let fleet = enabled_or_off("Fleet", fleet::Config::load(&state.access, oidc));
    let fleet_schedule = fleet
        .clone()
        .map(|config| tokio::spawn(fleet::schedule(state.pool.clone(), config)));
    let personio = enabled_or_off("Personio", personio::Config::load(&state.access, oidc));
    let personio_schedule = personio
        .clone()
        .map(|config| tokio::spawn(personio::schedule(state.pool.clone(), config)));
    let hibob = enabled_or_off("HiBob", hibob::Config::load(&state.access, oidc));
    let hibob_schedule = hibob
        .clone()
        .map(|config| tokio::spawn(hibob::schedule(state.pool.clone(), config)));
    let auth0 = enabled_or_off("Auth0", auth0::Config::load(&state.access, oidc));
    let auth0_schedule = auth0
        .clone()
        .map(|config| tokio::spawn(auth0::schedule(state.pool.clone(), config)));
    let tailscale = enabled_or_off("Tailscale", tailscale::Config::load(&state.access, oidc));
    let tailscale_schedule = tailscale
        .clone()
        .map(|config| tokio::spawn(tailscale::schedule(state.pool.clone(), config)));
    let sentinelone = enabled_or_off(
        "SentinelOne",
        sentinelone::Config::load(&state.access, oidc),
    );
    let sentinelone_schedule = sentinelone
        .clone()
        .map(|config| tokio::spawn(sentinelone::schedule(state.pool.clone(), config)));
    let oci = enabled_or_off("OCI", oci::Config::load(&state.access, oidc));
    let oci_schedule = oci
        .clone()
        .map(|config| tokio::spawn(oci::schedule(state.pool.clone(), config)));
    let (anthropic, anthropic_schedule) =
        account_connector(state, oidc, "Anthropic", anthropic::Config::load);
    let (openai, openai_schedule) = account_connector(state, oidc, "OpenAI", openai::Config::load);
    let (clerk, clerk_schedule) = account_connector(state, oidc, "Clerk", clerk::Config::load);
    let (doppler, doppler_schedule) =
        account_connector(state, oidc, "Doppler", doppler::Config::load);
    let hetzner = enabled_or_off("Hetzner", hetzner::Config::load(&state.access, oidc));
    let hetzner_schedule = hetzner
        .clone()
        .map(|config| tokio::spawn(hetzner::schedule(state.pool.clone(), config)));
    let terraform = enabled_or_off("Terraform", terraform::Config::load(&state.access, oidc));
    let terraform_schedule = terraform
        .clone()
        .map(|config| tokio::spawn(terraform::schedule(state.pool.clone(), config)));
    let kubernetes = enabled_or_off("Kubernetes", kubernetes::Config::load(&state.access, oidc));
    let kubernetes_schedule = kubernetes
        .clone()
        .map(|config| tokio::spawn(kubernetes::schedule(state.pool.clone(), config)));
    let sentry = enabled_or_off("Sentry", sentry::Config::load(&state.access, oidc));
    let sentry_schedule = sentry
        .clone()
        .map(|config| tokio::spawn(sentry::schedule(state.pool.clone(), config)));
    let posthog = enabled_or_off("PostHog", posthog::Config::load(&state.access, oidc));
    let posthog_schedule = posthog
        .clone()
        .map(|config| tokio::spawn(posthog::schedule(state.pool.clone(), config)));
    let notion = enabled_or_off("Notion", notion::Config::load(&state.access, oidc));
    let notion_schedule = notion
        .clone()
        .map(|config| tokio::spawn(notion::schedule(state.pool.clone(), config)));
    let confluence = enabled_or_off("Confluence", confluence::Config::load(&state.access, oidc));
    let confluence_schedule = confluence
        .clone()
        .map(|config| tokio::spawn(confluence::schedule(state.pool.clone(), config)));
    let zendesk = enabled_or_off("Zendesk", zendesk::Config::load(&state.access, oidc));
    let zendesk_schedule = zendesk
        .clone()
        .map(|config| tokio::spawn(zendesk::schedule(state.pool.clone(), config)));
    let azure_devops = azure_devops::Config::load(&state.access, oidc);
    let azure_devops_refused = azure_devops.is_err();
    let azure_devops = enabled_or_off("Azure DevOps", azure_devops);
    let azure_devops_schedule = azure_devops
        .clone()
        .map(|config| tokio::spawn(azure_devops::schedule(state.pool.clone(), config)));
    let bitbucket = bitbucket::Config::load(&state.access, oidc);
    let bitbucket_refused = bitbucket.is_err();
    let bitbucket = enabled_or_off("Bitbucket", bitbucket);
    let bitbucket_schedule = bitbucket
        .clone()
        .map(|config| tokio::spawn(bitbucket::schedule(state.pool.clone(), config)));
    let gitlab = gitlab::Config::load(&state.access, oidc);
    let gitlab_refused = gitlab.is_err();
    let gitlab = enabled_or_off("GitLab", gitlab);
    let gitlab_schedule = gitlab
        .clone()
        .map(|config| tokio::spawn(gitlab::schedule(state.pool.clone(), config)));
    let falcon = enabled_or_off(
        "CrowdStrike Falcon",
        crowdstrike_falcon::Config::load(&state.access, oidc),
    );
    let falcon_schedule = falcon
        .clone()
        .map(|config| tokio::spawn(crowdstrike_falcon::schedule(state.pool.clone(), config)));
    let defender = enabled_or_off(
        "Microsoft Defender for Endpoint",
        microsoft_defender_endpoint::Config::load(&state.access, oidc),
    );
    let defender_schedule = defender.clone().map(|config| {
        let pool = state.pool.clone();
        tokio::spawn(microsoft_defender_endpoint::schedule(pool, config))
    });
    let datadog = enabled_or_off("Datadog", datadog::Config::load(&state.access, oidc));
    let datadog_schedule = datadog
        .clone()
        .map(|config| tokio::spawn(datadog::schedule(state.pool.clone(), config)));
    let knowbe4 = enabled_or_off("KnowBe4", knowbe4::Config::load(&state.access, oidc));
    let knowbe4_schedule = knowbe4
        .clone()
        .map(|config| tokio::spawn(knowbe4::schedule(state.pool.clone(), config)));
    let onepassword = enabled_or_off("1Password", onepassword::Config::load(&state.access, oidc));
    let onepassword_schedule = onepassword
        .clone()
        .map(|config| tokio::spawn(onepassword::schedule(state.pool.clone(), config)));
    let pagerduty = enabled_or_off(
        "PagerDuty",
        pagerduty_connector::Config::load(&state.access, oidc),
    );
    let pagerduty_schedule = pagerduty
        .clone()
        .map(|config| tokio::spawn(pagerduty_connector::schedule(state.pool.clone(), config)));
    let bamboohr_schedule = bamboohr
        .clone()
        .map(|config| tokio::spawn(bamboohr::schedule(state.pool.clone(), config)));
    let deel_schedule = deel
        .clone()
        .map(|config| tokio::spawn(deel::schedule(state.pool.clone(), config)));
    let jira = enabled_or_off("Jira", jira::Config::load(&state.access, oidc));
    let jira_schedule = jira
        .clone()
        .map(|config| tokio::spawn(jira::schedule(state.pool.clone(), config)));
    let linear = enabled_or_off("Linear", linear::Config::load(&state.access, oidc));
    let linear_schedule = linear
        .clone()
        .map(|config| tokio::spawn(linear::schedule(state.pool.clone(), config)));
    let scm_scope = Arc::new(ScmDeploymentScope {
        github: github_routes::connection(state).map(|connection| {
            (
                connection.workspace().to_owned(),
                connection.installation_id(),
            )
        }),
        azure_devops_workspace: azure_devops
            .as_deref()
            .map(|config| config.workspace().to_owned()),
        bitbucket_workspace: bitbucket
            .as_deref()
            .map(|config| config.workspace().to_owned()),
        gitlab_workspace: gitlab
            .as_deref()
            .map(|config| config.workspace().to_owned()),
        refused: refused_source_control(
            RefusedSourceControl {
                github: startup.github_refused,
                azure_devops: azure_devops_refused,
                bitbucket: bitbucket_refused,
                gitlab: gitlab_refused,
            },
            crate::config::setting,
        ),
    });
    let snyk = enabled_or_off("Snyk", snyk::Config::load(&state.access, oidc));
    let snyk_schedule = snyk.clone().map(|config| {
        let active_scm = scm_scope.for_workspace(config.workspace());
        tokio::spawn(snyk::schedule(state.pool.clone(), config, active_scm))
    });
    let sophos_central = enabled_or_off(
        "Sophos Central",
        sophos_central::Config::load(&state.access, oidc),
    );
    let sophos_central_schedule = sophos_central
        .clone()
        .map(|config| tokio::spawn(sophos_central::schedule(state.pool.clone(), config)));
    let snowflake = enabled_or_off("Snowflake", snowflake::Config::load(&state.access, oidc));
    let snowflake_schedule = snowflake
        .clone()
        .map(|config| tokio::spawn(snowflake::schedule(state.pool.clone(), config)));
    let tenable_vm = enabled_or_off("Tenable VM", tenable_vm::Config::load(&state.access, oidc));
    let tenable_vm_schedule = tenable_vm
        .clone()
        .map(|config| tokio::spawn(tenable_vm::schedule(state.pool.clone(), config)));
    let qualys_vmdr = enabled_or_off(
        "Qualys VMDR",
        qualys_vmdr::Config::load(&state.access, oidc),
    );
    let qualys_vmdr_schedule = qualys_vmdr
        .clone()
        .map(|config| tokio::spawn(qualys_vmdr::schedule(state.pool.clone(), config)));
    // A probe is independent of the run and has no way to change its result.
    // A reload aborts the worker before replacing the runtime credential files.
    let identity_worker = (background && !state.access.approval_example).then(|| {
        let pool = state.pool.clone();
        let loaded = open_compliance_connectors::saved_settings::loaded_at()
            .unwrap_or_else(chrono::Utc::now);
        let datadog = datadog.clone();
        let tenable_vm = tenable_vm.clone();
        let qualys_vmdr = qualys_vmdr.clone();
        let notion = notion.clone();
        let knowbe4 = knowbe4.clone();
        let pagerduty = pagerduty.clone();
        let snyk = snyk.clone();
        let rippling = rippling.clone();
        let deel = deel.clone();
        tokio::spawn(async move {
            use open_compliance_connectors::account_identity;
            use std::time::Duration;
            macro_rules! check {
                ($config:ident,$provider:ident) => {
                    if let Some(config) = &$config {
                        let workspace = config.workspace();
                        let provider = Provider::$provider;
                        if let Ok(Some(request)) =
                            account_identity::claim(&pool, workspace, provider, loaded).await
                        {
                            let account = tokio::time::timeout(
                                Duration::from_secs(10),
                                Box::pin(config.verified_account()),
                            )
                            .await
                            .ok()
                            .flatten();
                            let _ = account_identity::finish(
                                &pool,
                                workspace,
                                provider,
                                request,
                                account.as_deref(),
                            )
                            .await;
                        }
                    }
                };
            }
            loop {
                if matches!(
                    crate::installation_identity::is_paused(&pool).await,
                    Ok(false)
                ) {
                    check!(datadog, Datadog);
                    check!(tenable_vm, TenableVm);
                    check!(qualys_vmdr, QualysVmdr);
                    check!(notion, Notion);
                    check!(knowbe4, Knowbe4);
                    check!(pagerduty, Pagerduty);
                    check!(snyk, Snyk);
                    check!(rippling, Rippling);
                    check!(deel, Deel);
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        })
    });
    let notifier_config = notifications::config::configure_runtime(state.access.origin())?;
    let usage_worker = state
        .access
        .multi_workspace
        .then(|| tokio::spawn(open_compliance_views::workspace_usage::run(state.clone())));
    let signup_worker = state.access.multi_workspace.then(|| {
        tokio::spawn(open_compliance_identity::platform::signup::run(
            state.clone(),
            notifications::mailer::mailer(&notifier_config),
        ))
    });
    let invitation_delivery = notifications::mailer::mailer(&notifier_config)
        .filter(|_| state.access.multi_workspace)
        .map(|mailer| {
            tokio::spawn(open_compliance_identity::platform::delivery::run(
                state.clone(),
                mailer,
            ))
        });
    let trust_mail = (background && !state.access.public_demo).then(|| {
        tokio::spawn(crate::trust_center::mail::run(
            state.clone(),
            notifications::mailer::mailer(&notifier_config),
        ))
    });
    let notifier = background.then(|| {
        tokio::spawn(notifications::worker::run(
            state.clone(),
            notifier_config.clone(),
            startup.notification_seal.clone(),
        ))
    });

    let public_signals = open_compliance_email_domain::public_signals::system_signal_reader(
        Arc::clone(&dns),
        breach_notices,
    );
    let vendor_signals = signal_schedule.map(|schedule| {
        router = std::mem::take(&mut router).layer(Extension(schedule));
        tokio::spawn(signal_schedule::run(
            state.pool.clone(),
            Arc::clone(&public_signals),
            schedule,
        ))
    });
    let mut configs = ConnectorConfigs::default();
    router = router
        .layer(Extension(public_signals))
        .layer(Extension(dns))
        .layer(Extension(website_reader))
        .layer(Extension(scm_scope))
        .layer(Extension(notifier_config));
    if let Some(public_metrics) = startup.metrics_settings.public_metrics() {
        router = router.layer(Extension(public_metrics));
    }
    if let Some(seal) = startup.notification_seal {
        router = router.layer(Extension(seal));
    }
    if let Some(config) = google {
        router = configs.layer(router, config);
    }
    if let Some(config) = google_cloud {
        router = configs.layer(router, config);
    }
    if let Some(config) = slack {
        router = configs.layer(router, config);
    }
    if let Some(scope) = startup.prowler {
        router = router.layer(Extension(scope));
    }
    match check_drafts::provider::Provider::from_env() {
        Ok(Some(provider)) => router = router.layer(Extension(provider)),
        Ok(None) => {}
        Err(_) => {
            tracing::warn!(
                "Follow-up request drafting is off because the model provider configuration is incomplete or unsafe"
            );
            router = router.layer(Extension(check_drafts::provider::Provider::Misconfigured));
        }
    }
    router = router.layer(Extension(startup.document_limits));
    router = router.layer(Extension(startup.migration_uploads));
    if let Some(window) = startup.due_soon {
        router = router.layer(Extension(window));
    }
    if let Some(limit) = startup.control_import {
        router = router.layer(Extension(limit));
    }
    if let Some(window) = startup.audit_access_window {
        router = router.layer(Extension(window));
    }
    if let Some(secret) = startup.handoff_signing {
        router = router.layer(Extension(secret));
    }
    router = router.layer(Extension(startup.api_token_settings));
    router = router.layer(Extension(startup.sign_in_throttle));
    if let Some(config) = azure {
        router = configs.layer(router, config);
    }
    if let Some(config) = aws {
        router = configs.layer(router, config);
    }
    if let Some(config) = entra {
        router = configs.layer(router, config);
    }
    if let Some(groups) = entra_groups {
        router = router.layer(Extension(groups));
    }
    if let Some(config) = okta {
        router = configs.layer(router, config);
    }
    if let Some(config) = rippling {
        router = configs.layer(router, config);
    }
    if let Some(config) = jumpcloud {
        router = configs.layer(router, config);
    }
    if let Some(config) = supabase {
        router = configs.layer(router, config);
    }
    if let Some(config) = vercel {
        router = configs.layer(router, config);
    }
    if let Some(config) = cloudflare {
        router = configs.layer(router, config);
    }
    if let Some(config) = netlify {
        router = configs.layer(router, config);
    }
    if let Some(config) = render {
        router = configs.layer(router, config);
    }
    if let Some(config) = digitalocean {
        router = configs.layer(router, config);
    }
    if let Some(config) = mongodb_atlas {
        router = configs.layer(router, config);
    }
    if let Some(config) = intune {
        router = configs.layer(router, config);
    }
    if let Some(config) = jamf_pro {
        router = configs.layer(router, config);
    }
    if let Some(config) = kandji {
        router = configs.layer(router, config);
    }
    if let Some(config) = fleet {
        router = configs.layer(router, config);
    }
    if let Some(config) = personio {
        router = configs.layer(router, config);
    }
    if let Some(config) = hibob {
        router = configs.layer(router, config);
    }
    if let Some(config) = auth0 {
        router = configs.layer(router, config);
    }
    if let Some(config) = tailscale {
        router = configs.layer(router, config);
    }
    if let Some(config) = sentinelone {
        router = configs.layer(router, config);
    }
    if let Some(config) = oci {
        router = configs.layer(router, config);
    }
    if let Some(config) = anthropic {
        router = configs.layer(router, config);
    }
    if let Some(config) = openai {
        router = configs.layer(router, config);
    }
    if let Some(config) = clerk {
        router = configs.layer(router, config);
    }
    if let Some(config) = doppler {
        router = configs.layer(router, config);
    }
    if let Some(config) = hetzner {
        router = configs.layer(router, config);
    }
    if let Some(config) = terraform {
        router = configs.layer(router, config);
    }
    if let Some(config) = kubernetes {
        router = configs.layer(router, config);
    }
    if let Some(config) = sentry {
        router = configs.layer(router, config);
    }
    if let Some(config) = posthog {
        router = configs.layer(router, config);
    }
    if let Some(config) = notion {
        router = configs.layer(router, config);
    }
    if let Some(config) = confluence {
        router = configs.layer(router, config);
    }
    if let Some(config) = zendesk {
        router = configs.layer(router, config);
    }
    if let Some(config) = azure_devops {
        router = configs.layer(router, config);
    }
    if let Some(config) = bitbucket {
        router = configs.layer(router, config);
    }
    if let Some(config) = gitlab {
        router = configs.layer(router, config);
    }
    if let Some(config) = falcon {
        router = configs.layer(router, config);
    }
    if let Some(config) = defender {
        router = configs.layer(router, config);
    }
    if let Some(config) = datadog {
        router = configs.layer(router, config);
    }
    if let Some(config) = knowbe4 {
        router = configs.layer(router, config);
    }
    if let Some(config) = onepassword {
        router = configs.layer(router, config);
    }
    if let Some(config) = pagerduty {
        router = configs.layer(router, config);
    }
    if let Some(config) = bamboohr {
        router = configs.layer(router, config);
    }
    if let Some(config) = deel {
        router = configs.layer(router, config);
    }
    if let Some(config) = jira {
        router = configs.layer(router, config);
    }
    if let Some(config) = linear {
        router = configs.layer(router, config);
    }
    if let Some(config) = snyk {
        router = configs.layer(router, config);
    }
    if let Some(config) = sophos_central {
        router = configs.layer(router, config);
    }
    if let Some(config) = snowflake {
        router = configs.layer(router, config);
    }
    if let Some(config) = tenable_vm {
        router = configs.layer(router, config);
    }
    if let Some(config) = qualys_vmdr {
        router = configs.layer(router, config);
    }

    // The public example runs it too: its accounts are made up and read from no connector, and
    // without it the list of accounts would stay empty there.
    let system_accounts = (background || state.access.approval_example).then(|| {
        tokio::spawn(open_compliance_audit::system_accounts::schedule::run(
            state.clone(),
            crate::router::account_readers::registry,
            configs.0.clone(),
        ))
    });
    let access_review_schedule = background.then(|| {
        tokio::spawn(access_reviews::schedule::run(
            state.clone(),
            crate::router::account_readers::registry,
            configs.0,
        ))
    });
    let task_sync = crate::task_sync::start(state);
    let audit_phases =
        background.then(|| tokio::spawn(audit_engagement::phases::schedule(state.pool.clone())));
    let handles = [
        identity_worker,
        usage_worker,
        signup_worker,
        audit_phases,
        vendor_signals,
        exploited_list,
        exploit_likelihoods,
        task_sync,
        scheduler,
        evidence_schedule,
        custom_tests,
        failing_tests,
        ticket_statuses,
        overdue_offboarding,
        new_hire_checklists,
        computer_statements,
        people_source_schedule,
        overdue_access_reviews,
        ending_proofs,
        ending_policy_exceptions,
        backup_watch,
        access_review_schedule,
        system_accounts,
        interrupted_reads,
        receipt_cleanup,
        evidence_retention_job,
        evidence_prechecks,
        email_domains,
        website_runs,
        google_scheduler,
        google_cloud_schedule,
        slack_schedule,
        notifier,
        trust_mail,
        invitation_delivery,
        azure_schedule,
        aws_schedule,
        entra_schedule,
        okta_schedule,
        rippling_schedule,
        jumpcloud_schedule,
        supabase_schedule,
        vercel_schedule,
        cloudflare_schedule,
        netlify_schedule,
        render_schedule,
        digitalocean_schedule,
        mongodb_atlas_schedule,
        intune_schedule,
        jamf_pro_schedule,
        kandji_schedule,
        fleet_schedule,
        personio_schedule,
        hibob_schedule,
        auth0_schedule,
        tailscale_schedule,
        sentinelone_schedule,
        oci_schedule,
        anthropic_schedule,
        openai_schedule,
        clerk_schedule,
        doppler_schedule,
        hetzner_schedule,
        terraform_schedule,
        kubernetes_schedule,
        sentry_schedule,
        posthog_schedule,
        notion_schedule,
        confluence_schedule,
        zendesk_schedule,
        azure_devops_schedule,
        bitbucket_schedule,
        gitlab_schedule,
        falcon_schedule,
        defender_schedule,
        datadog_schedule,
        knowbe4_schedule,
        onepassword_schedule,
        pagerduty_schedule,
        bamboohr_schedule,
        deel_schedule,
        jira_schedule,
        linear_schedule,
        snyk_schedule,
        sophos_central_schedule,
        snowflake_schedule,
        tenable_vm_schedule,
        qualys_vmdr_schedule,
    ]
    .into_iter()
    .flatten()
    .collect();

    Ok((router, BackgroundTasks { handles }))
}

#[cfg(test)]
mod tests;
