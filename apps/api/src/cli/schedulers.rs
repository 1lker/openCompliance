//! Background scheduler spawning, connector config layering, and graceful task cancellation.

use std::{error::Error, sync::Arc};

use axum::{Extension, Router};
use open_compliance_connectors::repository_scope::ScmDeploymentScope;
use tokio::task::JoinHandle;

use crate::{
    AppState, audit_engagement, aws_connector, azure, azure_devops, azure_entra_groups, bamboohr,
    bitbucket, check_drafts, cloudflare, config::DueSoonWindow, control_register,
    crowdstrike_falcon, datadog, deel, digitalocean_connector, email_domain, entra,
    evidence_documents, evidence_retention, github_routes, github_schedule, gitlab, google_cloud,
    google_routes, google_schedule, handoff_package, heroku_connector, intune, jamf_pro, jira,
    jumpcloud_connector, kandji, knowbe4, linear, microsoft_defender_endpoint,
    mongodb_atlas_connector, netlify, notifications, okta_connector, onepassword, ops_metrics,
    pagerduty_connector, platform_migration, render_connector, rippling, signin_throttle,
    slack_connector, snowflake, snyk, sophos_central, supabase, vercel,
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
}

pub(super) struct BackgroundTasks {
    handles: Vec<JoinHandle<()>>,
}

impl BackgroundTasks {
    pub(super) async fn abort_all(self) {
        for handle in self.handles {
            handle.abort();
            let _ = handle.await;
        }
    }
}

pub(super) async fn start_and_layer(
    state: &AppState,
    mut router: Router,
    startup: StartupExtensions,
    hr_connectors: open_compliance_hr::LoadedHrConnectors,
) -> Result<(Router, BackgroundTasks), Box<dyn Error>> {
    let (rippling, bamboohr, deel) = hr_connectors;
    let scheduler = if github_routes::connection(state).is_some() {
        let catch_up = github_schedule::settings()?;
        Some(tokio::spawn(github_schedule::run(state.clone(), catch_up)))
    } else {
        None
    };
    let evidence_schedule =
        tokio::spawn(control_register::evidence_schedule::job::run(state.clone()));
    let evidence_retention_job = tokio::spawn(evidence_retention::job::run(
        state.pool.clone(),
        state.evidence_store.clone(),
    ));
    let policy_distribution_schedule = tokio::spawn(
        control_register::policies::distribution::run_schedule(state.pool.clone()),
    );
    let dns = email_domain::system_resolver();
    let email_domains = tokio::spawn(email_domain::run_scheduled(
        state.pool.clone(),
        Arc::clone(&dns),
    ));
    let google = google_routes::Config::load(&state.access, state.oidc.is_some())?;
    if let Some(config) = google.as_deref()
        && let Some(user_ids) = config.legacy_user_ids()
    {
        google_routes::roster::seed_legacy(&state.pool, config.workspace(), user_ids).await?;
    }
    let google_scheduler = google
        .clone()
        .map(|config| tokio::spawn(google_schedule::run(state.clone(), config)));
    let google_cloud = google_cloud::Config::load(&state.access, state.oidc.is_some())?;
    let google_cloud_schedule = google_cloud
        .clone()
        .map(|config| tokio::spawn(google_cloud::schedule::run(state.pool.clone(), config)));
    let slack = slack_connector::Config::load(&state.access, state.oidc.is_some())?;
    let slack_schedule = slack
        .clone()
        .map(|config| tokio::spawn(slack_connector::schedule::run(state.pool.clone(), config)));
    let azure = azure::Config::load(&state.access, state.oidc.is_some())?;
    let aws = aws_connector::Config::load(state.access.public_demo, state.oidc.is_some())?;
    let aws_schedule = aws
        .clone()
        .map(|config| tokio::spawn(aws_connector::schedule(state.pool.clone(), config)));
    let entra = entra::Config::load(&state.access, state.oidc.is_some())?;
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
    let okta = okta_connector::Config::load(&state.access, state.oidc.is_some())?;
    let okta_schedule = okta
        .clone()
        .map(|config| tokio::spawn(okta_connector::schedule(state.pool.clone(), config)));
    let rippling_schedule = rippling
        .clone()
        .map(|config| tokio::spawn(rippling::schedule(state.pool.clone(), config)));
    let jumpcloud = jumpcloud_connector::Config::load(&state.access, state.oidc.is_some())?;
    let jumpcloud_schedule = jumpcloud.clone().map(|config| {
        tokio::spawn(jumpcloud_connector::schedule::run(
            state.pool.clone(),
            config,
        ))
    });
    let supabase = supabase::Config::load(&state.access, state.oidc.is_some())?;
    let supabase_schedule = supabase
        .clone()
        .map(|config| tokio::spawn(supabase::schedule(state.pool.clone(), config)));
    let vercel = vercel::Config::load(&state.access, state.oidc.is_some())?;
    let vercel_schedule = vercel
        .clone()
        .map(|config| tokio::spawn(vercel::schedule(state.pool.clone(), config)));
    let cloudflare = cloudflare::Config::load(&state.access, state.oidc.is_some())?;
    let cloudflare_schedule = cloudflare
        .clone()
        .map(|config| tokio::spawn(cloudflare::schedule(state.pool.clone(), config)));
    let netlify = netlify::Config::load(&state.access, state.oidc.is_some())?;
    let netlify_schedule = netlify
        .clone()
        .map(|config| tokio::spawn(netlify::schedule(state.pool.clone(), config)));
    let heroku = heroku_connector::Config::load(&state.access, state.oidc.is_some())?;
    let heroku_schedule = heroku
        .clone()
        .map(|config| tokio::spawn(heroku_connector::schedule(state.pool.clone(), config)));
    let render = render_connector::Config::load(&state.access, state.oidc.is_some())?;
    let render_schedule = render
        .clone()
        .map(|config| tokio::spawn(render_connector::schedule(state.pool.clone(), config)));
    let digitalocean = digitalocean_connector::Config::load(&state.access, state.oidc.is_some())?;
    let digitalocean_schedule = digitalocean
        .clone()
        .map(|config| tokio::spawn(digitalocean_connector::schedule(state.pool.clone(), config)));
    let mongodb_atlas = mongodb_atlas_connector::Config::load(&state.access, state.oidc.is_some())?;
    let mongodb_atlas_schedule = mongodb_atlas.clone().map(|config| {
        tokio::spawn(mongodb_atlas_connector::schedule(
            state.pool.clone(),
            config,
        ))
    });
    let intune = intune::Config::load(&state.access, state.oidc.is_some())?;
    let intune_schedule = intune
        .clone()
        .map(|config| tokio::spawn(intune::schedule(state.pool.clone(), config)));
    let jamf_pro = jamf_pro::Config::load(&state.access, state.oidc.is_some())?;
    let jamf_pro_schedule = jamf_pro
        .clone()
        .map(|config| tokio::spawn(jamf_pro::schedule(state.pool.clone(), config)));
    let kandji = kandji::Config::load(&state.access, state.oidc.is_some())?;
    let kandji_schedule = kandji
        .clone()
        .map(|config| tokio::spawn(kandji::schedule(state.pool.clone(), config)));
    let azure_devops = azure_devops::Config::load(&state.access, state.oidc.is_some())?;
    let azure_devops_schedule = azure_devops
        .clone()
        .map(|config| tokio::spawn(azure_devops::schedule(state.pool.clone(), config)));
    let bitbucket = bitbucket::Config::load(&state.access, state.oidc.is_some())?;
    let bitbucket_schedule = bitbucket
        .clone()
        .map(|config| tokio::spawn(bitbucket::schedule(state.pool.clone(), config)));
    let gitlab = gitlab::Config::load(&state.access, state.oidc.is_some())?;
    let gitlab_schedule = gitlab
        .clone()
        .map(|config| tokio::spawn(gitlab::schedule(state.pool.clone(), config)));
    let falcon = crowdstrike_falcon::Config::load(&state.access, state.oidc.is_some())?;
    let falcon_schedule = falcon
        .clone()
        .map(|config| tokio::spawn(crowdstrike_falcon::schedule(state.pool.clone(), config)));
    let defender = microsoft_defender_endpoint::Config::load(&state.access, state.oidc.is_some())?;
    let defender_schedule = defender.clone().map(|config| {
        let pool = state.pool.clone();
        tokio::spawn(microsoft_defender_endpoint::schedule(pool, config))
    });
    let datadog = datadog::Config::load(&state.access, state.oidc.is_some())?;
    let datadog_schedule = datadog
        .clone()
        .map(|config| tokio::spawn(datadog::schedule(state.pool.clone(), config)));
    let knowbe4 = knowbe4::Config::load(&state.access, state.oidc.is_some())?;
    let knowbe4_schedule = knowbe4
        .clone()
        .map(|config| tokio::spawn(knowbe4::schedule(state.pool.clone(), config)));
    let onepassword = onepassword::Config::load(&state.access, state.oidc.is_some())?;
    let onepassword_schedule = onepassword
        .clone()
        .map(|config| tokio::spawn(onepassword::schedule(state.pool.clone(), config)));
    let pagerduty = pagerduty_connector::Config::load(&state.access, state.oidc.is_some())?;
    let pagerduty_schedule = pagerduty
        .clone()
        .map(|config| tokio::spawn(pagerduty_connector::schedule(state.pool.clone(), config)));
    let bamboohr_schedule = bamboohr
        .clone()
        .map(|config| tokio::spawn(bamboohr::schedule(state.pool.clone(), config)));
    let deel_schedule = deel
        .clone()
        .map(|config| tokio::spawn(deel::schedule(state.pool.clone(), config)));
    let jira = jira::Config::load(&state.access, state.oidc.is_some())?;
    let jira_schedule = jira
        .clone()
        .map(|config| tokio::spawn(jira::schedule(state.pool.clone(), config)));
    let linear = linear::Config::load(&state.access, state.oidc.is_some())?;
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
    });
    let snyk = snyk::Config::load(&state.access, state.oidc.is_some())?;
    let snyk_schedule = snyk.clone().map(|config| {
        let active_scm = scm_scope.for_workspace(config.workspace());
        tokio::spawn(snyk::schedule(state.pool.clone(), config, active_scm))
    });
    let sophos_central = sophos_central::Config::load(&state.access, state.oidc.is_some())?;
    let sophos_central_schedule = sophos_central
        .clone()
        .map(|config| tokio::spawn(sophos_central::schedule(state.pool.clone(), config)));
    let snowflake = snowflake::Config::load(&state.access, state.oidc.is_some())?;
    let snowflake_schedule = snowflake
        .clone()
        .map(|config| tokio::spawn(snowflake::schedule(state.pool.clone(), config)));
    let notifier_config = notifications::config::configure_runtime(state.access.origin())?;
    let notifier = tokio::spawn(notifications::worker::run(
        state.clone(),
        notifier_config.clone(),
        startup.notification_seal.clone(),
    ));

    router = router
        .layer(Extension(dns))
        .layer(Extension(scm_scope))
        .layer(Extension(notifier_config));
    if let Some(public_metrics) = startup.metrics_settings.public_metrics() {
        router = router.layer(Extension(public_metrics));
    }
    if let Some(seal) = startup.notification_seal {
        router = router.layer(Extension(seal));
    }
    if let Some(config) = google {
        router = router.layer(Extension(config));
    }
    if let Some(config) = google_cloud {
        router = router.layer(Extension(config));
    }
    if let Some(config) = slack {
        router = router.layer(Extension(config));
    }
    if let Some(scope) = startup.prowler {
        router = router.layer(Extension(scope));
    }
    match check_drafts::provider::Provider::from_env() {
        Ok(Some(provider)) => router = router.layer(Extension(provider)),
        Ok(None) => {}
        Err(_) => tracing::warn!(
            "Follow-up request drafting is off because the model provider configuration is incomplete or unsafe"
        ),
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
        router = router.layer(Extension(config));
    }
    if let Some(config) = aws {
        router = router.layer(Extension(config));
    }
    if let Some(config) = entra {
        router = router.layer(Extension(config));
    }
    if let Some(groups) = entra_groups {
        router = router.layer(Extension(groups));
    }
    if let Some(config) = okta {
        router = router.layer(Extension(config));
    }
    if let Some(config) = rippling {
        router = router.layer(Extension(config));
    }
    if let Some(config) = jumpcloud {
        router = router.layer(Extension(config));
    }
    if let Some(config) = supabase {
        router = router.layer(Extension(config));
    }
    if let Some(config) = vercel {
        router = router.layer(Extension(config));
    }
    if let Some(config) = cloudflare {
        router = router.layer(Extension(config));
    }
    if let Some(config) = netlify {
        router = router.layer(Extension(config));
    }
    if let Some(config) = heroku {
        router = router.layer(Extension(config));
    }
    if let Some(config) = render {
        router = router.layer(Extension(config));
    }
    if let Some(config) = digitalocean {
        router = router.layer(Extension(config));
    }
    if let Some(config) = mongodb_atlas {
        router = router.layer(Extension(config));
    }
    if let Some(config) = intune {
        router = router.layer(Extension(config));
    }
    if let Some(config) = jamf_pro {
        router = router.layer(Extension(config));
    }
    if let Some(config) = kandji {
        router = router.layer(Extension(config));
    }
    if let Some(config) = azure_devops {
        router = router.layer(Extension(config));
    }
    if let Some(config) = bitbucket {
        router = router.layer(Extension(config));
    }
    if let Some(config) = gitlab {
        router = router.layer(Extension(config));
    }
    if let Some(config) = falcon {
        router = router.layer(Extension(config));
    }
    if let Some(config) = defender {
        router = router.layer(Extension(config));
    }
    if let Some(config) = datadog {
        router = router.layer(Extension(config));
    }
    if let Some(config) = knowbe4 {
        router = router.layer(Extension(config));
    }
    if let Some(config) = onepassword {
        router = router.layer(Extension(config));
    }
    if let Some(config) = pagerduty {
        router = router.layer(Extension(config));
    }
    if let Some(config) = bamboohr {
        router = router.layer(Extension(config));
    }
    if let Some(config) = deel {
        router = router.layer(Extension(config));
    }
    if let Some(config) = jira {
        router = router.layer(Extension(config));
    }
    if let Some(config) = linear {
        router = router.layer(Extension(config));
    }
    if let Some(config) = snyk {
        router = router.layer(Extension(config));
    }
    if let Some(config) = sophos_central {
        router = router.layer(Extension(config));
    }
    if let Some(config) = snowflake {
        router = router.layer(Extension(config));
    }

    let handles = [
        scheduler,
        Some(evidence_schedule),
        Some(evidence_retention_job),
        Some(policy_distribution_schedule),
        Some(email_domains),
        google_scheduler,
        google_cloud_schedule,
        slack_schedule,
        Some(notifier),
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
        heroku_schedule,
        render_schedule,
        digitalocean_schedule,
        mongodb_atlas_schedule,
        intune_schedule,
        jamf_pro_schedule,
        kandji_schedule,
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
    ]
    .into_iter()
    .flatten()
    .collect();

    Ok((router, BackgroundTasks { handles }))
}
