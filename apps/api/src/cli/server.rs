//! HTTP server startup, listener binding, evidence verification, and graceful shutdown.

use std::{any::Any, error::Error, io, path::Path, sync::Arc};

use axum::{Router, serve::ListenerExt};
use open_compliance_audit::trust_center::custom_domain;
use open_compliance_connectors::{saved_settings, startup::enabled_or_off};
use open_compliance_core::malware_scan;
use sqlx::PgPool;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
};

use super::{
    connections::{Connection, Connections},
    schedulers,
};
use crate::{
    AppState, approval_example, audit_engagement, checks,
    config::{self, DueSoonWindow},
    connector_contract, control_register, evidence_documents,
    evidence_store::EvidenceStore,
    first_setup, github_inventory, github_routes, handoff_package, installation_identity, my_work,
    notifications, oidc_routes, ops_metrics, platform_migration,
    route_guard_app::{app, trust_center_site, with_mailer},
    runtime_config::{
        DEFAULT_BIND, RuntimeAccess, environment_evidence_store, runtime_access_configuration,
    },
    signin_throttle, vendors,
};

pub(super) struct StartupConfig {
    pub(super) prowler: Option<control_register::prowler::ImportScope>,
    pub(super) due_soon: Option<DueSoonWindow>,
    pub(super) control_import: Option<control_register::starter_controls::import::ImportBodyLimit>,
    pub(super) audit_access_window: Option<audit_engagement::team::MaxAccessWindow>,
    pub(super) runtime_access: RuntimeAccess,
    pub(super) evidence_store: Option<EvidenceStore>,
    pub(super) document_limits: evidence_documents::settings::DocumentLimits,
    pub(super) malware_scanner: Option<malware_scan::Scanner>,
    pub(super) migration_uploads: platform_migration::uploads::MigrationUploadConfig,
    pub(super) handoff_signing: Option<Arc<handoff_package::signing::SigningSecret>>,
    pub(super) notification_seal: Option<Arc<notifications::destinations::NotificationSeal>>,
    pub(super) api_token_settings: open_compliance_core::api_tokens::Settings,
    pub(super) sign_in_throttle: signin_throttle::SignInThrottle,
    pub(super) metrics_settings: ops_metrics::Settings,
}

impl StartupConfig {
    pub(super) fn load() -> Result<Self, Box<dyn Error>> {
        let deployment = crate::deployment::Settings::read();
        let platform = deployment.validate()?;
        let prowler = control_register::prowler::configure()?;
        let _connector_response_limit =
            open_compliance_core::connector_response_limit::configure()?;
        let due_soon = my_work::configure()?;
        let control_import = control_register::starter_controls::configure()?;
        let audit_access_window = audit_engagement::team::configure()?;
        vendors::tiering::require_valid()?;
        vendors::catalog::require_valid()?;
        vendors::questions::require_valid()?;
        open_compliance_connectors::lifecycle_catalog::require_valid()?;
        control_register::policy_templates::require_valid()?;
        open_compliance_controls::framework_packs::crosswalks::require_valid()?;
        let mut runtime_access = runtime_access_configuration()?;
        runtime_access.policy.platform = platform;
        if let Some(limit) = deployment.workspace_budget()? {
            runtime_access.policy.workspace_requests_per_minute = limit;
        }
        runtime_access.policy.signup_approval = deployment.signup == "approval";
        runtime_access.policy.signup_open = deployment.signup == "open";
        runtime_access.policy.signup_mail_per_hour = deployment.signup_mail_limit()?;
        let evidence_store = environment_evidence_store(true)?;
        let document_limits = evidence_documents::settings::configure()?;
        let malware_scanner = malware_scan::configure()?;
        let migration_uploads = platform_migration::uploads::configure()?;
        let handoff_signing = handoff_package::signing::configure()?;
        let notification_seal = notifications::destinations::configure()?;
        let api_token_settings = open_compliance_core::api_tokens::configure()?;
        let sign_in_throttle = signin_throttle::SignInThrottle::from_env()?;
        let metrics_settings = ops_metrics::configure(runtime_access.policy.public_demo)?;
        Ok(Self {
            prowler,
            due_soon,
            control_import,
            audit_access_window,
            runtime_access,
            evidence_store,
            document_limits,
            malware_scanner,
            migration_uploads,
            handoff_signing,
            notification_seal,
            api_token_settings,
            sign_in_throttle,
            metrics_settings,
        })
    }
}

/// How a run of [`serve`] ended.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Ended {
    /// A signal asked the server to stop.
    Stopped,
    /// An administrator changed the connector settings; the server loads its connectors again.
    Reload,
}

pub(super) async fn serve(pool: PgPool, startup: StartupConfig) -> Result<Ended, Box<dyn Error>> {
    if let Some(store) = &startup.evidence_store {
        let digests =
            sqlx::query_scalar::<_, String>("SELECT DISTINCT digest FROM live_evidence_objects")
                .fetch_all(&pool)
                .await?;
        store.verify_references(digests).await.map_err(|_| {
            io::Error::other("The private evidence directory is missing required artifacts")
        })?;
    } else if sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT FROM live_evidence_objects)")
        .fetch_one(&pool)
        .await?
    {
        return Err(io::Error::other(
            "OPEN_COMPLIANCE_EVIDENCE_DIRECTORY is required for this database",
        )
        .into());
    }

    let RuntimeAccess {
        policy: mut access,
        seed_demo,
        seed_example,
        public_example,
        trust_center_bind,
    } = startup.runtime_access;
    let evidence_store = startup.evidence_store;
    let (oidc, github, github_refused) = if seed_example {
        approval_example::seed(&pool, evidence_store.as_ref()).await?;
        access.approval_example = true;
        (None, None, false)
    } else {
        let oidc = oidc_routes::configure(&access, &pool)
            .await?
            .map(|(provider, policy)| {
                access.oidc = Some(policy);
                Arc::new(provider)
            });
        // Connectors start without shared sign-in (see `cli::schedulers`).
        let github = match github_routes::configure(&access, true) {
            Ok(Some(connection)) => github_inventory::use_server(&pool, &connection)
                .await?
                .map(|()| Some(connection)),
            loaded => loaded,
        };
        let github_refused = github.is_err();
        (
            oidc,
            enabled_or_off("GitHub", github).map(Arc::new),
            github_refused,
        )
    };
    if let Some(connection) = github.as_deref() {
        github_inventory::load_at_startup(&pool, connection).await?;
    }
    let hr_connectors = open_compliance_hr::load_hr_connectors(&access, true);
    open_compliance_hr::register_configured_hr_providers(&hr_connectors);
    if let Some(workspace) = crate::personio::configured_workspace() {
        open_compliance_connectors::hr_roster::add_configured_provider(
            workspace,
            connector_contract::Provider::Personio,
        );
    }
    if let Some(workspace) = crate::hibob::configured_workspace() {
        open_compliance_connectors::hr_roster::add_configured_provider(
            workspace,
            connector_contract::Provider::Hibob,
        );
    }
    if seed_demo {
        checks::seed_demo(&pool).await?;
    }
    connector_contract::google::record_stored_runs(&pool).await?;

    let malware_scanner = startup.malware_scanner;
    if let Some(scanner) = malware_scanner.clone() {
        // The server starts all the same: a scanner that started with it loads its signatures for
        // minutes, and until it answers every upload is refused.
        tokio::spawn(async move {
            match scanner.ping().await {
                Ok(()) => tracing::info!("Uploaded files are scanned for malware"),
                Err(error) => tracing::warn!(
                    %error,
                    "The malware scanner does not answer yet; uploads are refused until it does"
                ),
            }
        });
    }

    let bind = config::environment("APP_BIND").unwrap_or_else(|| DEFAULT_BIND.into());
    let web_dist = config::environment("WEB_DIST").unwrap_or_else(|| "apps/web/dist".into());
    let listener = TcpListener::bind(bind).await?;
    tracing::info!(address = %listener.local_addr()?, "Listening");
    let metrics_listener = match startup.metrics_settings.bind {
        Some(address) => {
            let token = startup.metrics_settings.token.clone();
            let listener = ops_metrics::MetricsListener::bind(address, token).await?;
            tracing::info!(address = %listener.local_addr()?, "Metrics listening");
            Some(listener)
        }
        None => None,
    };
    let trust_center_listener = match trust_center_bind {
        Some(address) => {
            let listener = TcpListener::bind(address).await?;
            tracing::info!(address = %listener.local_addr()?, "Trust Center site listening");
            Some(listener)
        }
        None => None,
    };

    let state = AppState {
        pool,
        evidence_store,
        access,
        oidc,
        github: github.map(|connection| connection as Arc<dyn Any + Send + Sync>),
    };
    let identity =
        installation_identity::reconcile_on_startup(&state.pool, state.access.origin()).await?;
    if identity.collection_paused {
        tracing::warn!(
            mode = identity.mode.as_str(),
            restored_from_backup_at = ?identity.restored_from_backup_at,
            "Installation collection is paused until an administrator confirms this instance"
        );
    }
    let mut state = state;
    if seed_example {
        // The example's files go in through the routes, which refuse them while the scanner loads.
        let ready = match &malware_scanner {
            Some(scanner) if approval_example::content::incomplete(&state).await? => {
                scanner.wait_until_answering().await
            }
            _ => true,
        };
        if ready {
            approval_example::content::seed(&state).await?;
        } else {
            tracing::warn!(
                "The malware scanner does not answer, so the example's content is left out until the next start"
            );
        }
        if public_example {
            approval_example::content::renew(&state).await?;
        }
        // The example's content goes in through the routes; only then does the public example
        // start refusing changes.
        state.access.read_only = public_example;
    } else if !state.access.public_demo
        && !state.access.multi_workspace
        && let Some(link) = first_setup::new_link(&state.pool, state.access.origin()).await?
    {
        // Printed outside the log pipeline, whose redactor hides the one-time code.
        eprintln!("{}", first_setup::announcement(&link));
    }

    let mailer = notifications::mailer::mailer(&notifications::config::configure_runtime(
        state.access.origin(),
    )?);
    let router = with_mailer(app(state.clone(), Path::new(&web_dist)), mailer.as_ref());
    let router = match open_compliance_core::server_secret::configure()? {
        Some(secret) => router.layer(axum::Extension(Arc::new(secret))),
        None => router,
    };
    // Read before the first request, then kept current: the address a workspace chose for its
    // Trust Center, where this server takes it from the settings.
    if let Err(error) = custom_domain::refresh_site(&state).await {
        tracing::warn!(%error, "Could not read the Trust Center site's address");
    }
    let site_address = tokio::spawn(custom_domain::keep_site_current(state.clone()));
    let (stop, _) = watch::channel(false);
    let trust_center_server = trust_center_listener.map(|listener| {
        let site = trust_center_site(
            state.clone(),
            Path::new(&web_dist),
            startup.sign_in_throttle.clone(),
        );
        serve_site(listener, with_mailer(site, mailer.as_ref()), &stop)
    });
    let extensions = schedulers::StartupExtensions {
        prowler: startup.prowler,
        due_soon: startup.due_soon,
        control_import: startup.control_import,
        audit_access_window: startup.audit_access_window,
        document_limits: startup.document_limits,
        migration_uploads: startup.migration_uploads,
        handoff_signing: startup.handoff_signing,
        notification_seal: startup.notification_seal,
        api_token_settings: startup.api_token_settings,
        sign_in_throttle: startup.sign_in_throttle,
        metrics_settings: startup.metrics_settings,
        github_refused,
    };
    let (router, tasks) =
        schedulers::start_and_layer(&state, router, extensions, hr_connectors).await?;
    // The public example keeps its heavy reads once answered; read them now, while nobody waits.
    let warming = state.access.read_only.then(|| {
        let (state, router) = (state.clone(), router.clone());
        tokio::spawn(async move {
            if let Err(error) = approval_example::content::warm(&state, &router).await {
                tracing::warn!(%error, "Could not read the public example's heavy reads ahead");
            }
        })
    });
    let metrics_server = metrics_listener.map(|listener| listener.spawn(state));
    let signal = tokio::spawn({
        let stop = stop.clone();
        async move {
            shutdown().await;
            stop.send_replace(true);
        }
    });
    let reload = tokio::spawn({
        let stop = stop.clone();
        let mut reloads = saved_settings::reloads();
        let stoppers = tasks.stoppers();
        async move {
            reloads.borrow_and_update();
            reloads.changed().await.ok()?;
            for stopper in stoppers {
                stopper.abort();
            }
            // The request that asked for the reload gets its answer first.
            tokio::time::sleep(RELOAD_DELAY).await;
            tracing::info!("Connector settings changed; loading the connectors again");
            (!stop.send_replace(true)).then_some(())
        }
    });
    let result = serve_until_stopped(listener, router, stop.subscribe()).await;
    if let Some(server) = metrics_server {
        server.shutdown().await;
    }
    let site = finish_site(trust_center_server, &stop).await;
    signal.abort();
    site_address.abort();
    if let Some(warming) = warming {
        warming.abort();
    }
    let ended = if reload.is_finished() {
        reload
            .await
            .ok()
            .flatten()
            .map_or(Ended::Stopped, |()| Ended::Reload)
    } else {
        reload.abort();
        Ended::Stopped
    };
    tasks.abort_all().await;
    result?;
    site?;
    Ok(ended)
}

/// How long a reload waits so the request that asked for it is answered first.
const RELOAD_DELAY: std::time::Duration = std::time::Duration::from_millis(300);

/// How long a stop waits for accepted requests. A connection that stays open (a slow download, a
/// browser that keeps its connection) must not keep the listener closed: a reload after a saved
/// connector setting answered nothing for over a minute that way.
const DRAIN_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Sends each answer as soon as it is written. Without this the kernel holds a small answer on a
/// connection that is already in use until the browser confirms the one before, about 40 ms each.
fn send_at_once(connection: &mut Connection<TcpStream>) {
    if let Err(error) = connection.stream.set_nodelay(true) {
        tracing::debug!(%error, "Could not turn off delayed sending for a connection");
    }
}

/// Serves `router` on `listener` until `stop` is set, then finishes the requests it has accepted,
/// for at most [`DRAIN_LIMIT`].
async fn serve_until_stopped(
    listener: TcpListener,
    router: Router,
    mut stop: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut stopping = stop.clone();
    let served = axum::serve(
        Connections(listener).tap_io(send_at_once),
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = stop.wait_for(|stopping| *stopping).await;
    })
    .into_future();
    tokio::select! {
        result = served => result,
        () = async {
            let _ = stopping.wait_for(|stopping| *stopping).await;
            tokio::time::sleep(DRAIN_LIMIT).await;
        } => {
            tracing::warn!("Stopped waiting for open connections");
            Ok(())
        }
    }
}

/// Serves the Trust Center site next to the app, stopping when `stop` is set like the app does.
fn serve_site(
    listener: TcpListener,
    site: Router,
    stop: &watch::Sender<bool>,
) -> JoinHandle<io::Result<()>> {
    run_site(serve_until_stopped(listener, site, stop.subscribe()), stop)
}

/// Runs the site's `served` future as a task that stops the app however it ends: with a result
/// ([`site_ended`]) or by panicking.
fn run_site(
    served: impl Future<Output = io::Result<()>> + Send + 'static,
    stop: &watch::Sender<bool>,
) -> JoinHandle<io::Result<()>> {
    let stop = stop.clone();
    tokio::spawn(async move {
        let _stops_the_app = StopOnDrop(stop.clone());
        site_ended(served.await, &stop)
    })
}

/// Sets `stop` when dropped, which a task that panics does on its way out, so a site that dies
/// never leaves the app serving without it.
struct StopOnDrop(watch::Sender<bool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

/// The site listener's result once it has ended. It sets `stop` so the app stops too; a site that
/// ended before anything asked for a stop has failed, however it ended.
fn site_ended(served: io::Result<()>, stop: &watch::Sender<bool>) -> io::Result<()> {
    if stop.send_replace(true) {
        return served;
    }
    let error = served
        .err()
        .unwrap_or_else(|| io::Error::other("The Trust Center site listener stopped"));
    tracing::error!(%error, "The Trust Center site listener ended before shutdown");
    Err(error)
}

/// Asks the site to stop and waits for it to finish the requests it has accepted.
async fn finish_site(
    site: Option<JoinHandle<io::Result<()>>>,
    stop: &watch::Sender<bool>,
) -> io::Result<()> {
    stop.send_replace(true);
    match site {
        Some(site) => site
            .await
            .unwrap_or_else(|error| Err(io::Error::other(error))),
        None => Ok(()),
    }
}

async fn shutdown() {
    let interrupt = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = interrupt => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = interrupt.await;
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    const WAIT: Duration = Duration::from_secs(10);

    async fn a_site_that_panics() -> io::Result<()> {
        panic!("the site listener broke")
    }

    #[tokio::test]
    async fn a_site_that_panics_stops_the_app_and_fails_the_run() {
        let (stop, mut app) = watch::channel(false);
        let site = run_site(a_site_that_panics(), &stop);

        timeout(WAIT, app.wait_for(|stopping| *stopping))
            .await
            .expect("the app is told to stop")
            .unwrap();
        let failure = timeout(WAIT, finish_site(Some(site), &stop))
            .await
            .unwrap()
            .expect_err("a site that panicked is a failed run");
        assert!(failure.to_string().contains("panic"), "{failure}");
    }
}
