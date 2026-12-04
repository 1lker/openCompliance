mod access;
mod approval_example;
mod assignment_members;
mod audit_engagement;
mod check_drafts;
mod check_review;
mod check_review_store;
mod checks;
mod collection_catch_up;
mod connector_contract;
mod connector_inventory;
mod control_register;
mod deployment_check;
mod evidence_documents;
mod evidence_store;
mod external_findings;
mod framework_packs;
mod github_approval;
mod github_remediation;
mod github_remediation_store;
mod github_repositories;
mod github_routes;
mod github_schedule;
mod github_schedule_store;
mod github_source;
mod github_store;
mod github_transport;
mod github_window_store;
mod google_routes;
mod google_schedule;
mod handoff_package;
mod members;
mod my_work;
mod notifications;
mod oidc_provider;
mod oidc_routes;
mod oidc_store;
mod page_cursor;
mod people;
mod portable_bundle;
mod remediation_tasks;
mod server_secret;
mod setup_check;
mod slack_connector;
mod test_catalog;
mod vendors;
mod workspace_activity;

use std::{
    env,
    error::Error,
    fs::{self, File},
    io::{self, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    extract::{
        DefaultBodyLimit, Path as RoutePath, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    routing::{delete, get, post, put},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{
    PgPool, Postgres, Transaction,
    migrate::Migrator,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tokio::net::TcpListener;
use tower_http::{
    services::{ServeDir, ServeFile},
    set_header::SetResponseHeaderLayer,
};
use utoipa::{OpenApi, ToSchema};

use access::{AccessPolicy, Role};
use checks::{Check, CheckCursor, CheckDetail, CheckSummaries, Overview};
use evidence_store::EvidenceStore;

static MIGRATIONS: Migrator = sqlx::migrate!();

const DEFAULT_BIND: &str = "127.0.0.1:3000";

#[derive(Clone)]
pub(crate) struct AppState {
    pool: PgPool,
    evidence_store: Option<EvidenceStore>,
    access: AccessPolicy,
    oidc: Option<Arc<oidc_provider::Provider>>,
    github: Option<Arc<github_routes::Connection>>,
}

#[derive(OpenApi)]
#[openapi(
    paths(
        health,
        workspace_overview,
        list_check_summaries,
        check_detail,
        export_check,
        export_bundle,
        access::current_session,
        approval_example::switch::roster_list,
        approval_example::switch::switch,
        assignment_members::list,
        members::routes::list,
        members::routes::add,
        members::routes::reissue_code,
        members::routes::change_role,
        members::routes::deactivate,
        workspace_activity::list,
        control_register::list,
        control_register::policies::list,
        control_register::policies::create,
        control_register::policies::detail,
        control_register::policies::history,
        control_register::policies::revise,
        control_register::policies::transitions::review,
        control_register::policies::transitions::publish,
        control_register::policies::acknowledgements::list_for_policy,
        control_register::policies::acknowledgements::assign,
        control_register::policies::acknowledgements::list_mine,
        control_register::policies::acknowledgements::detail,
        control_register::policies::acknowledgements::acknowledge,
        control_register::policies::transitions::submit,
        control_register::policies::governance::update,
        control_register::policies::governance::retire,
        control_register::policies::governance::record_review,
        control_register::policies::governance::review_due,
        control_register::policies::comparison::compare,
        control_register::policies::comparison::export,
        control_register::applicability_statements::list,
        control_register::applicability_statements::create,
        control_register::applicability_statements::detail,
        control_register::applicability_statements::export::download,
        control_register::create,
        control_register::revisions::list,
        control_register::revisions::append,
        control_register::evidence_links::for_receipt,
        control_register::evidence_links::list,
        control_register::evidence_links::attach,
        control_register::framework_references::list,
        control_register::framework_references::attach,
        control_register::program_scope::list,
        control_register::program_scope::create,
        control_register::program_scope::detail,
        control_register::program_scope::revisions::list,
        control_register::program_scope::revisions::append,
        control_register::program_scope::periods::retire,
        control_register::program_scope::periods::reenter,
        control_register::program_scope::periods::coverage,
        control_register::program_scope::periods::open_work,
        control_register::program_risks::list,
        control_register::program_risks::create,
        control_register::program_risks::revisions::list,
        control_register::program_risks::revisions::append,
        control_register::program_risks::treatment_controls::list,
        control_register::program_risks::treatment_controls::attach,
        control_register::scope_links::list,
        control_register::scope_links::attach,
        control_register::manual_evidence::list,
        control_register::manual_evidence::record,
        control_register::prowler::list,
        control_register::prowler::attach,
        control_register::evidence_requests::list,
        control_register::evidence_requests::readiness::list,
        control_register::readiness::list,
        control_register::needs_attention::list,
        control_register::evidence_requests::create,
        control_register::evidence_requests::submit,
        control_register::evidence_requests::detail,
        control_register::evidence_requests::review::record,
        control_register::evidence_requests::reassign::record,
        control_register::evidence_requests::files::upload,
        control_register::evidence_schedule::periods::list,
        control_register::evidence_schedule::periods::request,
        access::sign_in,
        access::sign_out,
        google_routes::start,
        google_routes::callback,
        google_routes::complete,
        google_routes::latest,
        google_routes::export,
        google_routes::screen::status,
        google_routes::screen::configure_schedule,
        google_routes::screen::decide,
        google_routes::screen::disconnect,
        slack_connector::routes::read,
        slack_connector::routes::start,
        slack_connector::routes::callback,
        slack_connector::routes::complete,
        slack_connector::routes::reschedule,
        slack_connector::routes::verify,
        slack_connector::routes::run_now,
        slack_connector::routes::disconnect,
        connector_contract::routes::export,
        oidc_routes::options,
        oidc_routes::start,
        oidc_routes::callback,
        github_routes::status,
        github_routes::coverage::read,
        github_routes::verify,
        github_routes::capture,
        github_routes::capture_window,
        github_repositories::routes::list,
        github_repositories::routes::verify,
        github_repositories::routes::decisions,
        github_schedule::history,
        github_schedule::configure,
        github_remediation::history,
        github_remediation::assign,
        github_remediation::verify,
        remediation_tasks::list,
        remediation_tasks::assign,
        remediation_tasks::fix,
        remediation_tasks::due_dates,
        remediation_tasks::close,
        check_review::read,
        check_review::exceptions::read,
        check_review::exceptions::earlier,
        check_review::exceptions::readiness::list,
        check_review::exceptions::propose,
        check_review::exceptions::decide,
        check_review::exceptions::retest::link,
        check_review::exceptions::coverage::list,
        check_review::read_revision,
        check_review::disposition,
        check_review::request_follow_up,
        check_review::respond,
        check_review::resolve,
        external_findings::list,
        external_findings::create,
        external_findings::read,
        external_findings::record_report,
        external_findings::report_files::upload,
        external_findings::report_files::download,
        audit_engagement::list,
        audit_engagement::create,
        audit_engagement::period::preview,
        audit_engagement::read,
        audit_engagement::github_window_sample::list,
        audit_engagement::github_window_sample::detail,
        audit_engagement::github_window_sample::attach,
        audit_engagement::revoke,
        audit_engagement::team::invite,
        audit_engagement::team::remove,
        audit_engagement::team::release,
        audit_engagement::team::extend,
        audit_engagement::team::complete,
        audit_engagement::team::reopen,
        audit_engagement::read_check,
        audit_engagement::read_report,
        audit_engagement::read_report_file,
        audit_engagement::manual_evidence::read,
        audit_engagement::applicability_statement::read,
        audit_engagement::feedback::list,
        audit_engagement::feedback::thread,
        audit_engagement::feedback::record,
        audit_engagement::handoff::export,
        evidence_documents::list,
        evidence_documents::upload,
        evidence_documents::detail,
        evidence_documents::upload_version,
        evidence_documents::download,
        evidence_documents::holders::delete_version,
        control_register::document_pins::list,
        control_register::document_pins::pin,
        audit_engagement::document_versions::download,
        audit_engagement::document_versions::withdraw,
        framework_packs::packs::list,
        framework_packs::packs::preview,
        framework_packs::packs::import,
        framework_packs::packs::set_activation,
        framework_packs::gaps::requirements,
        framework_packs::gaps::map,
        framework_packs::gaps::for_control,
        check_drafts::read,
        check_drafts::generate,
        check_drafts::decide,
        my_work::list,
        my_work::list_group,
        setup_check::read,
        control_register::starter_controls::adoption::list,
        control_register::starter_controls::adoption::adopt,
        control_register::starter_controls::import::import,
        control_register::starter_controls::updates::read,
        control_register::starter_controls::updates::apply_update,
        connector_inventory::routes::list,
        connector_inventory::routes::validate,
        connector_inventory::routes::change_scope,
        connector_inventory::routes::rotate_secret_reference,
        connector_inventory::routes::disconnect,
        connector_inventory::routes::reconnect,
        notifications::routes::list,
        notifications::routes::send_test,
        test_catalog::routes::list,
        test_catalog::routes::read,
        vendors::list,
        vendors::create,
        vendors::detail,
        vendors::revisions,
        vendors::edit,
        vendors::answer_tier,
        vendors::approve,
        vendors::start_use,
        vendors::offboard,
        vendors::reviews::record,
        vendors::reviews::for_risk,
        audit_engagement::handoff_history::list,
        handoff_package::routes::list,
        handoff_package::routes::rotate
    ),
    components(schemas(
        Health,
        ApiError,
        my_work::WorkState,
        vendors::VendorView,
        audit_engagement::handoff::Handoff
    )),
    info(title = "Open Compliance API")
)]
struct Api;

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
enum Health {
    Ok,
}

#[derive(Serialize, ToSchema)]
struct HealthResponse {
    status: Health,
}

#[derive(Serialize, ToSchema)]
struct ApiError {
    error: &'static str,
}

type ApiFailure = (StatusCode, Json<ApiError>);

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    if arguments == ["check-deployment"] {
        let report = deployment_check::inspect().await;
        println!("{}", serde_json::to_string(&report)?);
        if !report.ready() {
            std::process::exit(1);
        }
        return Ok(());
    }
    if arguments == ["check-deployment", "--live"] {
        let output = deployment_check::inspect_live().await;
        println!("{}", serde_json::to_string(&output)?);
        if !output.ready() {
            std::process::exit(1);
        }
        return Ok(());
    }
    if arguments == ["healthcheck"] {
        if !deployment_check::container_health::healthy().await {
            std::process::exit(1);
        }
        return Ok(());
    }
    if arguments == ["verify-recovery"] {
        let report = deployment_check::recovery::inspect().await;
        println!("{}", serde_json::to_string(&report)?);
        if !report.ready() {
            std::process::exit(1);
        }
        return Ok(());
    }
    if arguments == ["--print-openapi"] {
        test_catalog::ensure_shipped_valid()?;
        println!("{}", Api::openapi().to_pretty_json()?);
        return Ok(());
    }
    if let [command, path] = arguments.as_slice()
        && command == "verify-bundle"
    {
        let file = io::BufReader::new(File::open(path)?);
        let result = portable_bundle::verify(file)
            .map_err(|error| io::Error::other(format!("{}: {error}", error.code())))?;
        println!("{}", serde_json::to_string(&result)?);
        return Ok(());
    }
    if let Some(command) = arguments.first()
        && command == "verify-handoff"
    {
        std::process::exit(handoff_package::verify::command(&arguments[1..]));
    }
    if let [command, path, digest] = arguments.as_slice()
        && command == "verify-google-directory"
    {
        let result =
            open_compliance_api::google_workspace::portable::verify(File::open(path)?, digest)?;
        println!("{}", serde_json::to_string(&result)?);
        return Ok(());
    }
    if let [command, path, digest] = arguments.as_slice()
        && command == "verify-connector-check"
    {
        let result = connector_contract::portable::verify(File::open(path)?, digest)?;
        println!("{}", serde_json::to_string(&result)?);
        return Ok(());
    }
    if let [command, receipt, source] = arguments.as_slice()
        && command == "verify-prowler-evidence"
    {
        let verdict =
            control_register::prowler::offline::verify(File::open(receipt)?, File::open(source)?)?;
        println!(
            "{}",
            serde_json::json!({ "sourceVerified": true, "reportedVerdict": verdict })
        );
        return Ok(());
    }
    match arguments.as_slice() {
        [command] if command == "archive-evidence" => {
            let mut output = io::stdout().lock();
            required_evidence_store()?.archive(&mut output)?;
            output.flush()?;
            return Ok(());
        }
        [command, digest] if command == "restore-evidence" => {
            required_evidence_store()?.restore(io::stdin().lock(), digest)?;
            return Ok(());
        }
        _ => {}
    }

    let command = access_command(&arguments)?;
    test_catalog::ensure_shipped_valid()?;
    let prowler = if command.is_none() {
        control_register::prowler::configure()?
    } else {
        None
    };
    let due_soon = if command.is_none() {
        my_work::configure()?
    } else {
        None
    };
    let control_import = if command.is_none() {
        control_register::starter_controls::configure()?
    } else {
        None
    };
    let audit_access_window = if command.is_none() {
        audit_engagement::team::configure()?
    } else {
        None
    };
    if command.is_none() {
        vendors::tiering::require_valid()?;
    }
    let runtime_access = if command.is_none() {
        Some(runtime_access_configuration()?)
    } else {
        None
    };
    let evidence_store = if runtime_access.is_some() {
        environment_evidence_store(true)?
    } else {
        None
    };
    let document_limits = if command.is_none() {
        Some(evidence_documents::settings::configure()?)
    } else {
        None
    };
    let handoff_signing = if command.is_none() {
        handoff_package::signing::configure()?
    } else {
        None
    };

    tracing_subscriber::fmt().with_writer(io::stderr).init();
    let options = database_options()?;
    let pool = database_pool()
        .connect_with(options)
        .await
        .map_err(|_| io::Error::other("Could not connect to the configured PostgreSQL database"))?;
    MIGRATIONS.run(&pool).await?;

    if let Some(command) = command {
        match command {
            AccessCommand::Issue {
                workspace,
                member,
                role,
                check,
            } => {
                println!(
                    "{}",
                    access::issue_code(&pool, workspace, member, role, check).await?
                );
            }
            AccessCommand::Revoke { workspace, member } => {
                access::revoke(&pool, workspace, member).await?
            }
            AccessCommand::Link {
                workspace,
                member,
                subject,
                role,
                check,
            } => {
                let issuer =
                    oidc_routes::setting("OPEN_COMPLIANCE_OIDC_ISSUER").ok_or_else(|| {
                        io::Error::other("configure the OIDC issuer before linking identities")
                    })?;
                let mut tx = pool.begin().await?;
                access::grant(&mut tx, workspace, member, role, check).await?;
                members::store::link_identity(
                    &mut tx, workspace, member, &issuer, subject, None, check,
                )
                .await
                .map_err(|_| io::Error::other("could not link the configured OIDC identity"))?;
                tx.commit().await?;
            }
        }
        return Ok(());
    }

    if let Some(store) = &evidence_store {
        let digests = sqlx::query_scalar::<_, String>(
            "SELECT artifact_digest FROM github_change_captures WHERE artifact_digest IS NOT NULL
             UNION SELECT content_digest FROM evidence_document_versions
             UNION SELECT content_digest FROM external_finding_report_files",
        )
        .fetch_all(&pool)
        .await?;
        store.verify_references(digests).await.map_err(|_| {
            io::Error::other("The private evidence directory is missing required artifacts")
        })?;
    } else if sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM github_change_captures WHERE artifact_digest IS NOT NULL)
             OR EXISTS (SELECT 1 FROM evidence_document_versions)
             OR EXISTS (SELECT 1 FROM external_finding_report_files)",
    )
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
    } = runtime_access.expect("server access policy was validated before startup");
    let (oidc, github) = if seed_example {
        approval_example::seed(&pool, evidence_store.as_ref()).await?;
        access.approval_example = true;
        (None, None)
    } else {
        let oidc = oidc_routes::configure(&access, &pool)
            .await?
            .map(|(provider, policy)| {
                access.oidc = Some(policy);
                Arc::new(provider)
            });
        (
            oidc,
            github_routes::configure(&access, access.oidc.is_some())?.map(Arc::new),
        )
    };
    if let Some(connection) = github.as_deref() {
        connector_inventory::github::load_at_startup(&pool, connection).await?;
    }
    if seed_demo {
        checks::seed_demo(&pool).await?;
    }
    connector_contract::google::record_stored_runs(&pool).await?;

    let bind = env::var("APP_BIND").unwrap_or_else(|_| DEFAULT_BIND.into());
    let web_dist = env::var("WEB_DIST").unwrap_or_else(|_| "apps/web/dist".into());
    let listener = TcpListener::bind(bind).await?;
    tracing::info!(address = %listener.local_addr()?, "Listening");

    let state = AppState {
        pool,
        evidence_store,
        access,
        oidc,
        github,
    };
    if seed_example {
        approval_example::content::seed(&state).await?;
    }
    let scheduler = if state.github.is_some() {
        let catch_up = github_schedule::settings()?;
        Some(tokio::spawn(github_schedule::run(state.clone(), catch_up)))
    } else {
        None
    };
    let evidence_schedule =
        tokio::spawn(control_register::evidence_schedule::job::run(state.clone()));
    let google = google_routes::Config::load(&state.access, state.oidc.is_some())?;
    if let Some(config) = google.as_deref()
        && let Some(user_ids) = config.legacy_user_ids()
    {
        google_routes::roster::seed_legacy(&state.pool, config.workspace(), user_ids).await?;
    }
    let google_scheduler = google
        .clone()
        .map(|config| tokio::spawn(google_schedule::run(state.clone(), config)));
    let slack = slack_connector::Config::load(&state.access, state.oidc.is_some())?;
    let slack_schedule = slack
        .clone()
        .map(|config| tokio::spawn(slack_connector::schedule::run(state.pool.clone(), config)));
    let notifier_config = notifications::config::configure(state.access.origin())?;
    let notifier = notifier_config
        .clone()
        .map(|config| tokio::spawn(notifications::worker::run(state.pool.clone(), config)));
    let mut router = app(state, Path::new(&web_dist));
    if let Some(config) = notifier_config {
        router = router.layer(Extension(config));
    }
    if let Some(config) = google {
        router = router.layer(Extension(config));
    }
    if let Some(config) = slack {
        router = router.layer(Extension(config));
    }
    if let Some(scope) = prowler {
        router = router.layer(Extension(scope));
    }
    match check_drafts::provider::Provider::from_env() {
        Ok(Some(provider)) => router = router.layer(Extension(provider)),
        Ok(None) => {}
        Err(_) => tracing::warn!(
            "Follow-up request drafting is off because the model provider configuration is incomplete or unsafe"
        ),
    }
    if let Some(limits) = document_limits {
        router = router.layer(Extension(limits));
    }
    if let Some(window) = due_soon {
        router = router.layer(Extension(window));
    }
    if let Some(limit) = control_import {
        router = router.layer(Extension(limit));
    }
    if let Some(window) = audit_access_window {
        router = router.layer(Extension(window));
    }
    if let Some(secret) = handoff_signing {
        router = router.layer(Extension(secret));
    }
    let result = axum::serve(listener, router)
        .with_graceful_shutdown(shutdown())
        .await;
    if let Some(scheduler) = scheduler {
        scheduler.abort();
        let _ = scheduler.await;
    }
    evidence_schedule.abort();
    let _ = evidence_schedule.await;
    if let Some(scheduler) = google_scheduler {
        scheduler.abort();
        let _ = scheduler.await;
    }
    if let Some(schedule) = slack_schedule {
        schedule.abort();
        let _ = schedule.await;
    }
    if let Some(notifier) = notifier {
        notifier.abort();
        let _ = notifier.await;
    }
    result?;
    Ok(())
}

struct RuntimeAccess {
    policy: AccessPolicy,
    seed_demo: bool,
    seed_example: bool,
}

fn runtime_access_configuration() -> io::Result<RuntimeAccess> {
    let seed_demo = env::var("DEMO_DATA").is_ok_and(|value| value == "true");
    let seed_example = approval_example::requested();
    let policy = AccessPolicy::new(
        &env::var("APP_ORIGIN").unwrap_or_else(|_| "http://127.0.0.1:3000".into()),
        seed_demo,
        env::var("PUBLIC_DEMO").is_ok_and(|value| value == "true"),
    )?;
    if seed_example {
        if seed_demo || policy.secure() {
            return Err(io::Error::other(
                "the approval example requires a private loopback HTTP origin",
            ));
        }
        approval_example::require_local_settings()?;
    }
    Ok(RuntimeAccess {
        policy,
        seed_demo,
        seed_example,
    })
}

/// The server's connection pool. A request that waits longer than the acquire timeout for a
/// connection fails, so no request may hold one while a client is still sending.
fn database_pool() -> PgPoolOptions {
    PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(3))
}

fn database_options() -> io::Result<PgConnectOptions> {
    let invalid_url = || io::Error::other("Invalid PostgreSQL connection URL");
    let source = match (
        env::var_os("DATABASE_URL"),
        env::var_os("DATABASE_URL_FILE"),
    ) {
        (Some(url), None) => url.into_string().map_err(|_| invalid_url())?,
        (None, Some(path)) => fs::read_to_string(path)
            .map_err(|_| io::Error::other("Could not read the PostgreSQL connection URL file"))?,
        _ => {
            return Err(io::Error::other(
                "Configure exactly one of DATABASE_URL or DATABASE_URL_FILE",
            ));
        }
    };
    let url = source
        .strip_suffix("\r\n")
        .or_else(|| source.strip_suffix('\n'))
        .unwrap_or(&source);
    if url.is_empty() || url.chars().any(char::is_control) {
        return Err(invalid_url());
    }
    Ok(url
        .parse::<PgConnectOptions>()
        .map_err(|_| invalid_url())?
        .options([("timezone", "UTC")]))
}

/// The private evidence store the commands and the check use: the one
/// `OPEN_COMPLIANCE_EVIDENCE_DIRECTORY` names or, in the approval example, its default directory.
fn configured_evidence_store() -> io::Result<Option<EvidenceStore>> {
    environment_evidence_store(false)
}

/// Only the app's own start creates the example's default directory (`create_example_default`).
fn environment_evidence_store(create_example_default: bool) -> io::Result<Option<EvidenceStore>> {
    let working_directory = approval_example::requested()
        .then(env::current_dir)
        .transpose()?;
    approval_example::evidence_store(
        env::var_os("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY"),
        working_directory.as_deref(),
        create_example_default,
    )
}

fn required_evidence_store() -> io::Result<EvidenceStore> {
    configured_evidence_store()?
        .ok_or_else(|| io::Error::other("OPEN_COMPLIANCE_EVIDENCE_DIRECTORY is required"))
}

enum AccessCommand<'a> {
    Issue {
        workspace: &'a str,
        member: &'a str,
        role: Role,
        check: Option<&'a str>,
    },
    Revoke {
        workspace: &'a str,
        member: &'a str,
    },
    Link {
        workspace: &'a str,
        member: &'a str,
        subject: &'a str,
        role: Role,
        check: Option<&'a str>,
    },
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn access_command(arguments: &[String]) -> io::Result<Option<AccessCommand<'_>>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: open-compliance-api [--print-openapi | check-deployment [--live] | healthcheck | verify-recovery | verify-bundle <path> | verify-handoff <package> [--fingerprint <fingerprint>] | verify-google-directory <file> <sha256:digest> | verify-connector-check <file> <sha256:digest> | verify-prowler-evidence <attachment-response> <report> | archive-evidence | restore-evidence <sha256> | issue-access <workspace> <member> <operator|tester|participant> | issue-access <workspace> <member> reviewer [<check-id>] | revoke-access <workspace> <member> | link-oidc-identity <workspace> <member> <subject> <operator|tester|participant> | link-oidc-identity <workspace> <member> <subject> reviewer [<check-id>]]",
        )
    };
    let valid_subject = members::types::valid_subject;
    let standalone_role = |role: &str| match role {
        "operator" => Ok(Role::Operator),
        "reviewer" => Ok(Role::Reviewer),
        "tester" => Ok(Role::Tester),
        "participant" => Ok(Role::Participant),
        _ => Err(invalid()),
    };
    match arguments {
        [] => Ok(None),
        [verb, workspace, member, role]
            if verb == "issue-access" && valid_id(workspace) && valid_id(member) =>
        {
            Ok(Some(AccessCommand::Issue {
                workspace,
                member,
                role: standalone_role(role)?,
                check: None,
            }))
        }
        [verb, workspace, member, role, check]
            if verb == "issue-access"
                && role == "reviewer"
                && valid_id(workspace)
                && valid_id(member)
                && !check.is_empty() =>
        {
            Ok(Some(AccessCommand::Issue {
                workspace,
                member,
                role: Role::Reviewer,
                check: Some(check),
            }))
        }
        [verb, workspace, member]
            if verb == "revoke-access" && valid_id(workspace) && valid_id(member) =>
        {
            Ok(Some(AccessCommand::Revoke { workspace, member }))
        }
        [verb, workspace, member, subject, role]
            if verb == "link-oidc-identity"
                && valid_id(workspace)
                && valid_id(member)
                && valid_subject(subject) =>
        {
            Ok(Some(AccessCommand::Link {
                workspace,
                member,
                subject,
                role: standalone_role(role)?,
                check: None,
            }))
        }
        [verb, workspace, member, subject, role, check]
            if verb == "link-oidc-identity"
                && role == "reviewer"
                && !check.is_empty()
                && valid_id(workspace)
                && valid_id(member)
                && valid_subject(subject) =>
        {
            Ok(Some(AccessCommand::Link {
                workspace,
                member,
                subject,
                role: Role::Reviewer,
                check: Some(check),
            }))
        }
        _ => Err(invalid()),
    }
}

fn app(state: AppState, web_dist: &Path) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route(
            "/connectors/google-workspace/runs/{id}/export",
            post(google_routes::export),
        )
        .route(
            "/connectors/google-workspace/start",
            post(google_routes::start),
        )
        .route(
            "/connectors/google-workspace/callback",
            get(google_routes::callback),
        )
        .route(
            "/connectors/google-workspace/complete",
            post(google_routes::complete).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/connectors/google-workspace/latest",
            get(google_routes::latest),
        )
        .route(
            "/connectors/google-workspace/status",
            get(google_routes::screen::status),
        )
        .route(
            "/connectors/google-workspace/schedule",
            put(google_routes::screen::configure_schedule),
        )
        .route(
            "/connectors/google-workspace/roster/{user_id}",
            post(google_routes::screen::decide),
        )
        .route(
            "/connectors/google-workspace/disconnect",
            post(google_routes::screen::disconnect),
        )
        .route("/connectors/github", get(github_routes::status))
        .route("/connectors/slack", get(slack_connector::routes::read))
        .route(
            "/connectors/slack/start",
            post(slack_connector::routes::start),
        )
        .route(
            "/connectors/slack/callback",
            get(slack_connector::routes::callback),
        )
        .route(
            "/connectors/slack/complete",
            post(slack_connector::routes::complete).layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/connectors/slack/schedule",
            post(slack_connector::routes::reschedule),
        )
        .route(
            "/connectors/slack/verify",
            post(slack_connector::routes::verify),
        )
        .route(
            "/connectors/slack/run",
            post(slack_connector::routes::run_now),
        )
        .route(
            "/connectors/slack/disconnect",
            post(slack_connector::routes::disconnect),
        )
        .route(
            "/connectors/inventory",
            get(connector_inventory::routes::list),
        )
        .route(
            "/connectors/inventory/{provider}/validate",
            post(connector_inventory::routes::validate),
        )
        .route(
            "/connectors/inventory/{provider}/scope",
            put(connector_inventory::routes::change_scope),
        )
        .route(
            "/connectors/inventory/{provider}/secret-reference",
            put(connector_inventory::routes::rotate_secret_reference),
        )
        .route(
            "/connectors/inventory/{provider}/disconnect",
            post(connector_inventory::routes::disconnect),
        )
        .route(
            "/connectors/inventory/{provider}/reconnect",
            post(connector_inventory::routes::reconnect),
        )
        .route(
            "/connectors/github/coverage",
            get(github_routes::coverage::read),
        )
        .route(
            "/connectors/github/verify",
            post(github_routes::verify).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/connectors/github/repositories",
            get(github_repositories::routes::list),
        )
        .route(
            "/connectors/github/repositories/verify",
            post(github_repositories::routes::verify).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/connectors/github/repositories/decisions",
            post(github_repositories::routes::decisions)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/connectors/github/capture",
            post(github_routes::capture).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/connectors/github/window",
            post(github_routes::capture_window).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/connectors/github/schedule",
            get(github_schedule::history)
                .post(github_schedule::configure)
                .layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/remediations/github",
            get(github_remediation::history)
                .post(github_remediation::assign)
                .layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/remediations/github/{id}/verify",
            post(github_remediation::verify).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/remediations",
            get(remediation_tasks::list)
                .post(remediation_tasks::assign)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route("/remediations/due-dates", get(remediation_tasks::due_dates))
        .route(
            "/remediations/{id}/fix",
            post(remediation_tasks::fix).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/remediations/{id}/close",
            post(remediation_tasks::close)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route("/checks/{id}/review", get(check_review::read))
        .route(
            "/checks/{id}/exceptions",
            get(check_review::exceptions::read)
                .post(check_review::exceptions::propose)
                .layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/checks/{id}/exceptions/earlier",
            get(check_review::exceptions::earlier),
        )
        .route(
            "/checks/{id}/exceptions/{exception_id}/decision",
            post(check_review::exceptions::decide).layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/checks/{id}/exceptions/{exception_id}/retest",
            post(check_review::exceptions::retest::link).layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/checks/{id}/exceptions/{exception_id}/covered-runs",
            get(check_review::exceptions::coverage::list),
        )
        .route(
            "/checks/{id}/review/revisions/{digest}",
            get(check_review::read_revision),
        )
        .route(
            "/checks/{id}/review/revisions/{digest}/control-links",
            get(control_register::evidence_links::for_receipt),
        )
        .route(
            "/checks/{id}/review/disposition",
            post(check_review::disposition).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/checks/{id}/review/follow-ups",
            post(check_review::request_follow_up).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/checks/{id}/review/follow-ups/{follow_up_id}/responses",
            post(check_review::respond).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/checks/{id}/review/follow-ups/{follow_up_id}/resolve",
            post(check_review::resolve).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/external-findings",
            get(external_findings::list)
                .post(external_findings::create)
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/external-findings/{id}", get(external_findings::read))
        .route(
            "/external-findings/{id}/reports",
            post(external_findings::record_report).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/external-findings/{id}/report-files",
            post(external_findings::report_files::upload),
        )
        .route(
            "/external-findings/{id}/reports/{report_id}/file",
            get(external_findings::report_files::download),
        )
        .route(
            "/audit-engagements",
            get(audit_engagement::list)
                .post(audit_engagement::create)
                .layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/audit-engagements/period-preview",
            post(audit_engagement::period::preview).layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/audit-engagements/github-windows",
            get(audit_engagement::github_window_sample::list),
        )
        .route(
            "/audit-engagements/github-windows/{runId}",
            get(audit_engagement::github_window_sample::detail),
        )
        .route("/audit-engagements/{id}", get(audit_engagement::read))
        .route(
            "/audit-engagements/{id}/github-window-sample",
            post(audit_engagement::github_window_sample::attach)
                .layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/audit-engagements/{id}/applicability-statement",
            get(audit_engagement::applicability_statement::read),
        )
        .route(
            "/audit-engagements/{id}/export",
            post(audit_engagement::handoff::export).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/audit-engagements/{id}/revoke",
            post(audit_engagement::revoke).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/audit-engagements/{id}/reviewers",
            post(audit_engagement::team::invite).layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/audit-engagements/{id}/reviewers/{memberId}/remove",
            post(audit_engagement::team::remove).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/audit-engagements/{id}/release",
            post(audit_engagement::team::release).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/audit-engagements/{id}/access",
            post(audit_engagement::team::extend).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/audit-engagements/{id}/complete",
            post(audit_engagement::team::complete).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/audit-engagements/{id}/reopen",
            post(audit_engagement::team::reopen).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/audit-engagements/{id}/checks/{check_id}/revisions/{digest}",
            get(audit_engagement::read_check),
        )
        .route(
            "/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}",
            get(audit_engagement::read_report),
        )
        .route(
            "/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}/file",
            get(audit_engagement::read_report_file),
        )
        .route(
            "/audit-engagements/{id}/controls/{control_id}/manual-evidence/{manual_evidence_id}",
            get(audit_engagement::manual_evidence::read),
        )
        .route(
            "/audit-engagements/{id}/feedback",
            get(audit_engagement::feedback::list)
                .post(audit_engagement::feedback::record)
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/audit-engagements/{id}/feedback/{follow_up_id}",
            get(audit_engagement::feedback::thread),
        )
        .route("/overview", get(workspace_overview))
        .route(
            "/controls/{id}/revisions",
            get(control_register::revisions::list)
                .post(control_register::revisions::append)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/controls/{id}/evidence-links",
            get(control_register::evidence_links::list)
                .post(control_register::evidence_links::attach)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/controls/{id}/manual-evidence",
            get(control_register::manual_evidence::list)
                .post(control_register::manual_evidence::record)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/controls/{id}/evidence-periods",
            get(control_register::evidence_schedule::periods::list)
                .post(control_register::evidence_schedule::periods::request)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/controls/{id}/framework-references",
            get(control_register::framework_references::list)
                .post(control_register::framework_references::attach)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/program/scope",
            get(control_register::program_scope::list)
                .post(control_register::program_scope::create)
                .layer(DefaultBodyLimit::max(
                    control_register::program_scope::BODY_LIMIT,
                )),
        )
        .route(
            "/program/scope/{id}",
            get(control_register::program_scope::detail),
        )
        .route(
            "/program/scope/{id}/revisions",
            get(control_register::program_scope::revisions::list)
                .post(control_register::program_scope::revisions::append)
                .layer(DefaultBodyLimit::max(
                    control_register::program_scope::BODY_LIMIT,
                )),
        )
        .route(
            "/program/scope/{id}/retirement",
            post(control_register::program_scope::periods::retire).layer(DefaultBodyLimit::max(
                control_register::program_scope::BODY_LIMIT,
            )),
        )
        .route(
            "/program/scope/{id}/periods",
            post(control_register::program_scope::periods::reenter).layer(DefaultBodyLimit::max(
                control_register::program_scope::BODY_LIMIT,
            )),
        )
        .route(
            "/program/scope/{id}/coverage",
            get(control_register::program_scope::periods::coverage),
        )
        .route(
            "/program/scope/{id}/open-work",
            get(control_register::program_scope::periods::open_work),
        )
        .route(
            "/controls/{id}/prowler-evidence",
            get(control_register::prowler::list)
                .post(control_register::prowler::attach)
                .layer(DefaultBodyLimit::max(control_register::prowler::BODY_LIMIT)),
        )
        .route(
            "/controls/{id}/scope-links",
            get(control_register::scope_links::list)
                .post(control_register::scope_links::attach)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/program/risks",
            get(control_register::program_risks::list)
                .post(control_register::program_risks::create)
                .layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/program/risks/{id}/revisions",
            get(control_register::program_risks::revisions::list)
                .post(control_register::program_risks::revisions::append)
                .layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/program/risks/{id}/treatment-controls",
            get(control_register::program_risks::treatment_controls::list)
                .post(control_register::program_risks::treatment_controls::attach)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/program/applicability-statements",
            get(control_register::applicability_statements::list)
                .post(control_register::applicability_statements::create)
                .layer(DefaultBodyLimit::max(3 * 1024 * 1024)),
        )
        .route(
            "/program/applicability-statements/{id}",
            get(control_register::applicability_statements::detail),
        )
        .route(
            "/program/applicability-statements/{id}/export",
            post(control_register::applicability_statements::export::download)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/controls/{id}/evidence-requests",
            get(control_register::evidence_requests::list)
                .post(control_register::evidence_requests::create)
                .layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/controls/{id}/evidence-requests/{evidence_request_id}/submit",
            post(control_register::evidence_requests::submit)
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/controls/{id}/evidence-requests/{evidence_request_id}",
            get(control_register::evidence_requests::detail),
        )
        .route(
            "/controls/{id}/evidence-requests/{evidence_request_id}/review",
            post(control_register::evidence_requests::review::record)
                .layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/controls/{id}/evidence-requests/{evidence_request_id}/reassign",
            post(control_register::evidence_requests::reassign::record)
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/controls/{id}/evidence-requests/{evidence_request_id}/documents",
            post(control_register::evidence_requests::files::upload),
        )
        .route(
            "/program/policies",
            get(control_register::policies::list)
                .post(control_register::policies::create)
                .layer(DefaultBodyLimit::max(256 * 1024)),
        )
        .route(
            "/program/policies/{id}",
            get(control_register::policies::detail),
        )
        .route(
            "/program/policies/{id}/revisions",
            get(control_register::policies::history)
                .post(control_register::policies::revise)
                .layer(DefaultBodyLimit::max(256 * 1024)),
        )
        .route(
            "/program/policies/{id}/revisions/{revision}/review",
            post(control_register::policies::transitions::review)
                .layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/program/policies/{id}/revisions/{revision}/publish",
            post(control_register::policies::transitions::publish)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/program/policies/{id}/revisions/{revision}/acknowledgements",
            get(control_register::policies::acknowledgements::list_for_policy)
                .post(control_register::policies::acknowledgements::assign)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/program/policies/review-due",
            get(control_register::policies::governance::review_due),
        )
        .route(
            "/program/policies/{id}/governance",
            post(control_register::policies::governance::update)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/program/policies/{id}/retire",
            post(control_register::policies::governance::retire)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/program/policies/{id}/periodic-reviews",
            post(control_register::policies::governance::record_review)
                .layer(DefaultBodyLimit::max(32 * 1024)),
        )
        .route(
            "/program/policies/{id}/comparison",
            get(control_register::policies::comparison::compare),
        )
        .route(
            "/program/policies/{id}/revisions/{revision}/submit",
            post(control_register::policies::transitions::submit)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/program/policies/{id}/revisions/{revision}/export",
            get(control_register::policies::comparison::export),
        )
        .route(
            "/policy-acknowledgements",
            get(control_register::policies::acknowledgements::list_mine),
        )
        .route(
            "/policy-acknowledgements/{id}",
            get(control_register::policies::acknowledgements::detail),
        )
        .route(
            "/policy-acknowledgements/{id}/acknowledge",
            post(control_register::policies::acknowledgements::acknowledge)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/workspace/readiness/evidence-requests",
            get(control_register::evidence_requests::readiness::list),
        )
        .route(
            "/workspace/readiness/control-evidence",
            get(control_register::readiness::list),
        )
        .route(
            "/workspace/readiness/needs-attention",
            get(control_register::needs_attention::list),
        )
        .route(
            "/workspace/readiness/exceptions",
            get(check_review::exceptions::readiness::list),
        )
        .route("/workspace/members", get(assignment_members::list))
        .route(
            "/members",
            get(members::routes::list)
                .post(members::routes::add)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/members/{member_id}/access-code",
            post(members::routes::reissue_code).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/members/{member_id}/role",
            post(members::routes::change_role).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/members/{member_id}/deactivate",
            post(members::routes::deactivate).layer(DefaultBodyLimit::max(1024)),
        )
        .route("/workspace/activity", get(workspace_activity::list))
        .route("/workspace/setup-check", get(setup_check::read))
        .route(
            "/documents",
            get(evidence_documents::list).post(evidence_documents::upload),
        )
        .route("/documents/{id}", get(evidence_documents::detail))
        .route(
            "/documents/{id}/versions",
            post(evidence_documents::upload_version),
        )
        .route(
            "/documents/{id}/versions/{version}/download",
            get(evidence_documents::download),
        )
        .route(
            "/documents/{id}/versions/{version}",
            delete(evidence_documents::holders::delete_version),
        )
        .route(
            "/controls/{id}/document-pins",
            get(control_register::document_pins::list)
                .post(control_register::document_pins::pin)
                .layer(DefaultBodyLimit::max(2 * 1024)),
        )
        .route(
            "/audit-engagements/{id}/documents/{document_id}/versions/{version}/download",
            get(audit_engagement::document_versions::download),
        )
        .route(
            "/audit-engagements/{id}/documents/{document_id}/versions/{version}/withdraw",
            post(audit_engagement::document_versions::withdraw).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/controls",
            get(control_register::list)
                .post(control_register::create)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route("/check-summaries", get(list_check_summaries))
        .route("/checks/{id}", get(check_detail))
        .route("/authentication", get(oidc_routes::options))
        .route(
            "/oidc/start",
            post(oidc_routes::start).layer(DefaultBodyLimit::max(1024)),
        )
        .route("/oidc/callback", get(oidc_routes::callback))
        .route(
            "/checks/{id}/export",
            post(export_check).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/checks/{id}/bundle",
            post(export_bundle).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/checks/{id}/connector-record",
            post(connector_contract::routes::export).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/session",
            get(access::current_session)
                .post(access::sign_in)
                .delete(access::sign_out)
                .layer(DefaultBodyLimit::max(1024)),
        )
        .route("/test-catalog", get(test_catalog::routes::list))
        .route("/test-catalog/{ruleId}", get(test_catalog::routes::read))
        .route("/framework-packs", get(framework_packs::packs::list))
        .route(
            "/framework-packs/imports/preview",
            post(framework_packs::packs::preview),
        )
        .route(
            "/framework-packs/imports",
            post(framework_packs::packs::import),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/activation",
            post(framework_packs::packs::set_activation).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/requirements",
            get(framework_packs::gaps::requirements),
        )
        .route(
            "/framework-packs/{origin}/{framework}/{edition}/mappings",
            post(framework_packs::gaps::map).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/framework-packs/controls/{id}/requirements",
            get(framework_packs::gaps::for_control),
        )
        .route(
            "/checks/{id}/drafts",
            get(check_drafts::read)
                .post(check_drafts::generate)
                .layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/checks/{id}/drafts/{draft_id}/decisions",
            post(check_drafts::decide).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/my-work", get(my_work::list))
        .route("/my-work/{group}", get(my_work::list_group))
        .route("/notifications", get(notifications::routes::list))
        .route(
            "/notifications/test",
            post(notifications::routes::send_test).layer(DefaultBodyLimit::max(1024)),
        )
        .merge(approval_example::switch::routes(&state.access))
        .route(
            "/starter-controls",
            get(control_register::starter_controls::adoption::list),
        )
        .route(
            "/starter-controls/adoptions",
            post(control_register::starter_controls::adoption::adopt)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/starter-controls/imports",
            post(control_register::starter_controls::import::import)
                .layer(DefaultBodyLimit::disable())
                .layer(axum::middleware::from_fn(
                    control_register::starter_controls::import::limit_body,
                )),
        )
        .route(
            "/starter-controls/controls/{id}/library-update",
            get(control_register::starter_controls::updates::read)
                .post(control_register::starter_controls::updates::apply_update)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors",
            get(vendors::list)
                .post(vendors::create)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route("/vendors/{id}", get(vendors::detail))
        .route(
            "/vendors/{id}/revisions",
            get(vendors::revisions)
                .post(vendors::edit)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/tier",
            post(vendors::answer_tier).layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/approval",
            post(vendors::approve).layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/use",
            post(vendors::start_use).layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/offboarding",
            post(vendors::offboard).layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/vendors/{id}/reviews",
            post(vendors::reviews::record)
                .layer(DefaultBodyLimit::max(control_register::BODY_LIMIT)),
        )
        .route(
            "/program/risks/{id}/vendor-findings",
            get(vendors::reviews::for_risk),
        )
        .route(
            "/audit-engagements/{id}/exports",
            get(audit_engagement::handoff_history::list),
        )
        .route("/handoff-signing-keys", get(handoff_package::routes::list))
        .route(
            "/handoff-signing-keys/rotate",
            post(handoff_package::routes::rotate).layer(DefaultBodyLimit::max(1024)),
        )
        .fallback(api_not_found)
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state);

    Router::new()
        .nest("/api", api)
        .nest_service("/assets", ServeDir::new(web_dist.join("assets")))
        .fallback_service(
            ServeDir::new(web_dist).fallback(ServeFile::new(web_dist.join("index.html"))),
        )
}

#[utoipa::path(
    get,
    path = "/api/health",
    operation_id = "getHealth",
    responses(
        (status = 200, description = "Application and database are ready", body = HealthResponse),
        (status = 503, description = "Database is unavailable", body = ApiError)
    )
)]
async fn health(State(state): State<AppState>) -> Result<Json<HealthResponse>, ApiFailure> {
    sqlx::query("SELECT 1")
        .execute(&state.pool)
        .await
        .map_err(|_| {
            tracing::warn!("Database health check failed");
            api_error(StatusCode::SERVICE_UNAVAILABLE, "database_unavailable")
        })?;

    Ok(Json(HealthResponse { status: Health::Ok }))
}

#[utoipa::path(
    get,
    path = "/api/overview",
    operation_id = "getWorkspaceOverview",
    responses(
        (status = 200, description = "Totals for all authorized checks and up to five recent check summaries", body = Overview),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 500, description = "Overview could not be read", body = ApiError)
    )
)]
async fn workspace_overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Overview>, ApiFailure> {
    let (mut tx, member) = begin_checks_read(&state, &headers).await?;
    let mut overview = checks::overview(&mut tx, member.as_ref())
        .await
        .map_err(access::unavailable)?;
    finish_checks_read(tx, member.as_ref(), None).await?;
    overview.access = member;
    Ok(Json(overview))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckSummaryQuery {
    limit: Option<u16>,
    after_checked_at: Option<DateTime<Utc>>,
    after_id: Option<String>,
    search: Option<String>,
}

#[utoipa::path(
    get, path = "/api/check-summaries", operation_id = "listCheckSummaries",
    params(
        ("limit" = Option<u16>, Query, description = "Page size from 1 to 100. Defaults to 25."),
        ("search" = Option<String>, Query, description = "Text the check title or repository contains, ignoring case and surrounding whitespace"),
        ("afterCheckedAt" = Option<DateTime<Utc>>, Query, description = "Copy checkedAt verbatim from nextCursor. Requires afterId."),
        ("afterId" = Option<String>, Query, description = "Copy id from nextCursor. Requires afterCheckedAt.")
    ),
    responses(
        (status = 200, description = "Authorized check summaries ordered by checkedAt descending and ID ascending. Only the first page of an unfiltered list is recorded as an Evidence viewed activity event", body = CheckSummaries),
        (status = 400, description = "Invalid page size or exclusive cursor", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 500, description = "Check summaries could not be read", body = ApiError)
    )
)]
async fn list_check_summaries(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<CheckSummaryQuery>, QueryRejection>,
) -> Result<Json<CheckSummaries>, ApiFailure> {
    let (mut tx, member) = begin_checks_read(&state, &headers).await?;
    let invalid = || api_error(StatusCode::BAD_REQUEST, "invalid_request");
    let Query(query) = query.map_err(|_| invalid())?;
    let limit = query.limit.unwrap_or(checks::DEFAULT_PAGE_SIZE);
    if !(1..=checks::MAX_PAGE_SIZE).contains(&limit) {
        return Err(invalid());
    }
    let search = query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|search| !search.is_empty());
    if search.is_some_and(|search| search.contains('\0')) {
        return Err(invalid());
    }
    let cursor = match (query.after_checked_at, query.after_id) {
        (None, None) => None,
        (Some(checked_at), Some(id))
            if checked_at.timestamp_subsec_nanos().is_multiple_of(1_000) && !id.contains('\0') =>
        {
            Some(CheckCursor { checked_at, id })
        }
        _ => return Err(invalid()),
    };
    // Later pages and searches are reads inside one visit; only opening the list leaves an event.
    let opens_list = cursor.is_none() && search.is_none();
    let mut summaries = checks::summaries(&mut tx, member.as_ref(), limit, cursor, search)
        .await
        .map_err(access::unavailable)?;
    if opens_list {
        finish_checks_read(tx, member.as_ref(), None).await?;
    } else {
        tx.commit().await.map_err(access::unavailable)?;
    }
    summaries.access = member;
    Ok(Json(summaries))
}

#[utoipa::path(
    get, path = "/api/checks/{id}", operation_id = "getCheckDetail",
    params(("id" = String, Path, description = "Check identifier within the session workspace")),
    responses(
        (status = 200, description = "Authorized check with its recorded observations", body = CheckDetail),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 404, description = "Check is unavailable in this scope", body = ApiError),
        (status = 500, description = "Check could not be read", body = ApiError)
    )
)]
async fn check_detail(
    State(state): State<AppState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
) -> Result<Json<CheckDetail>, ApiFailure> {
    let (mut tx, member) = begin_checks_read(&state, &headers).await?;
    let not_found = || api_error(StatusCode::NOT_FOUND, "not_found");
    if id.contains('\0') {
        return Err(not_found());
    }
    let check = checks::read(&mut tx, member.as_ref(), &id)
        .await
        .map_err(access::unavailable)?
        .pop()
        .ok_or_else(not_found)?;
    finish_checks_read(tx, member.as_ref(), Some(&id)).await?;
    Ok(Json(CheckDetail {
        check,
        access: member,
    }))
}

async fn begin_checks_read(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(Transaction<'static, Postgres>, Option<access::Member>), ApiFailure> {
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    let member = if state.access.public_demo {
        None
    } else {
        access::member(&mut tx, &state.access, headers).await?
    };
    if member.is_none() && !state.access.public_demo {
        return Err(api_error(StatusCode::UNAUTHORIZED, "sign_in_required"));
    }
    Ok((tx, member))
}

async fn finish_checks_read(
    mut tx: Transaction<'_, Postgres>,
    member: Option<&access::Member>,
    check_id: Option<&str>,
) -> Result<(), ApiFailure> {
    if let Some(member) = member {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "evidence_read",
            check_id,
        )
        .await
        .map_err(access::unavailable)?;
    }
    tx.commit().await.map_err(access::unavailable)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct ExportRequest {
    workspace_id: String,
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/export",
    params(("id" = String, Path, description = "Check identifier within the session workspace")),
    request_body = ExportRequest,
    responses(
        (status = 200, description = "Authorized check with its recorded observations", body = Check),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Check is unavailable in the session scope", body = ApiError),
        (status = 500, description = "Export could not be prepared", body = ApiError)
    )
)]
async fn export_check(
    State(state): State<AppState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportRequest>, JsonRejection>,
) -> Result<([(header::HeaderName, HeaderValue); 1], Json<Check>), ApiFailure> {
    let (tx, member, check) = scoped_export(&state, &id, &headers, payload).await?;
    finish_export(tx, &member, &id).await?;
    Ok((
        [(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=evidence.json"),
        )],
        Json(check),
    ))
}

#[utoipa::path(
    post,
    path = "/api/checks/{id}/bundle",
    params(("id" = String, Path, description = "Check identifier within the session workspace")),
    request_body = ExportRequest,
    responses(
        (status = 200, description = "Portable verification archive", body = Vec<u8>, content_type = "application/x-tar"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "A portable bundle is unavailable in the session scope", body = ApiError),
        (status = 500, description = "Bundle could not be prepared", body = ApiError)
    )
)]
async fn export_bundle(
    State(state): State<AppState>,
    RoutePath(id): RoutePath<String>,
    headers: HeaderMap,
    payload: Result<Json<ExportRequest>, JsonRejection>,
) -> Result<([(header::HeaderName, HeaderValue); 2], Vec<u8>), ApiFailure> {
    let (mut tx, member, check) = scoped_export(&state, &id, &headers, payload).await?;
    #[derive(sqlx::FromRow)]
    struct BundleInput {
        #[sqlx(flatten)]
        capture: github_store::CaptureLocation,
        window_from: Option<chrono::DateTime<chrono::Utc>>,
        window_until: Option<chrono::DateTime<chrono::Utc>>,
        window_complete: Option<bool>,
    }
    let input: BundleInput = sqlx::query_as(
        "SELECT capture.record, capture.artifact_digest,
                linked.window_from, linked.window_until, linked.window_complete
         FROM github_change_captures capture
         LEFT JOIN LATERAL (
             SELECT window_from, window_until, failure IS NULL AS window_complete
             FROM github_collection_runs
             WHERE workspace_id = capture.workspace_id AND capture.check_id = ANY(check_ids)
             ORDER BY id DESC LIMIT 1
         ) linked ON TRUE
         WHERE capture.workspace_id = $1 AND capture.check_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(access::unavailable)?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "not_found"))?;
    let window = match (input.window_from, input.window_until, input.window_complete) {
        (Some(from), Some(until), Some(complete)) => Some(portable_bundle::CollectionWindow {
            from,
            until,
            complete,
        }),
        _ => None,
    };
    let failure = || api_error(StatusCode::INTERNAL_SERVER_ERROR, "bundle_unavailable");
    let capture = input
        .capture
        .read(state.evidence_store.as_ref())
        .await
        .map_err(|_| failure())?;
    let archive = portable_bundle::build(&check, &member.workspace_id, &capture, window)
        .map_err(|_| failure())?;
    finish_export(tx, &member, &id).await?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-tar"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=evidence-bundle.tar"),
            ),
        ],
        archive,
    ))
}

async fn scoped_export(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
    payload: Result<Json<ExportRequest>, JsonRejection>,
) -> Result<(Transaction<'static, Postgres>, access::Member, Check), ApiFailure> {
    if state.access.public_demo {
        return Err(api_error(StatusCode::UNAUTHORIZED, "sign_in_required"));
    }
    state.access.require_origin(headers)?;
    let mut tx = state.pool.begin().await.map_err(access::unavailable)?;
    let member = access::member(&mut tx, &state.access, headers)
        .await?
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "sign_in_required"))?;
    access::require_current_sign_in(&mut tx, &state.access).await?;
    let Json(payload) =
        payload.map_err(|_| api_error(StatusCode::BAD_REQUEST, "invalid_request"))?;
    if payload.workspace_id != member.workspace_id {
        return Err(api_error(StatusCode::NOT_FOUND, "not_found"));
    }
    let check = checks::read(&mut tx, Some(&member), id)
        .await
        .map_err(access::unavailable)?
        .pop()
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "not_found"))?;
    Ok((tx, member, check))
}

async fn finish_export(
    mut tx: Transaction<'_, Postgres>,
    member: &access::Member,
    id: &str,
) -> Result<(), ApiFailure> {
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "evidence_exported",
        Some(id),
    )
    .await
    .map_err(access::unavailable)?;
    tx.commit().await.map_err(access::unavailable)
}

async fn api_not_found() -> ApiFailure {
    api_error(StatusCode::NOT_FOUND, "not_found")
}

fn api_error(status: StatusCode, error: &'static str) -> ApiFailure {
    (status, Json(ApiError { error }))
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
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode, header},
    };
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn routes_api_fallback_and_static_files_separately() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://dev@127.0.0.1/unused")
            .unwrap();
        let dist = tempfile::tempdir().unwrap();
        std::fs::write(dist.path().join("index.html"), "workspace").unwrap();
        let access = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
        let app = app(
            AppState {
                pool,
                evidence_store: None,
                access,
                oidc: None,
                github: None,
            },
            dist.path(),
        );

        for (path, status, content_type, body) in [
            ("/", StatusCode::OK, Some("text/html"), "workspace"),
            ("/controls", StatusCode::OK, Some("text/html"), "workspace"),
            (
                "/audit-engagements",
                StatusCode::OK,
                Some("text/html"),
                "workspace",
            ),
            ("/assets/missing.js", StatusCode::NOT_FOUND, None, ""),
            (
                "/api",
                StatusCode::NOT_FOUND,
                Some("application/json"),
                r#"{"error":"not_found"}"#,
            ),
            (
                "/api/missing",
                StatusCode::NOT_FOUND,
                Some("application/json"),
                r#"{"error":"not_found"}"#,
            ),
        ] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{path}");
            assert_eq!(
                response
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                content_type,
                "{path}"
            );
            if path.starts_with("/api") {
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            }
            assert_eq!(
                to_bytes(response.into_body(), 1024).await.unwrap(),
                body,
                "{path}"
            );
        }
    }
}
