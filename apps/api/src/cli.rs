//! Command-line dispatch for operator subcommands and server entry point.

mod connections;
mod database_copy;
mod key_service;
mod open_files;
mod schedulers;
mod server;

use std::{
    env,
    error::Error,
    fs::File,
    io::{self, Write},
};

use open_compliance_audit::trust_center::access_requests::watermark;
use open_compliance_connectors::saved_settings;
use open_compliance_controls::{
    control_register::policies::requests as signature_requests, evidence_prechecks,
    security_questionnaires::form as questionnaire_form,
};
use open_compliance_core::release;
use sqlx::{PgPool, migrate::MigrateError};

use crate::{
    access::{self, Role},
    config, connector_contract, control_register, deployment_check, first_setup, handoff_package,
    installation_cli, logging, members, openapi, platform_migration, portable_bundle,
    runtime_config::{
        database_options, database_pool, required_evidence_store, within_database_limit,
    },
    test_catalog, valid_id,
};

/// Runs the command the arguments name, or the server when they name none.
pub fn run() -> Result<(), Box<dyn Error>> {
    open_compliance_core::tls_provider();
    let arguments: Vec<String> = env::args().skip(1).collect();
    // A stamp runs before the async runtime starts, so its process is one thread that holds no
    // more than the program itself when it sets its limits.
    if arguments == [watermark::STAMP_COMMAND] {
        std::process::exit(watermark::stamp_command());
    }
    if arguments == [signature_requests::PDF_COMMAND] {
        std::process::exit(signature_requests::pdf_command());
    }
    if arguments == [evidence_prechecks::TEXT_COMMAND] {
        std::process::exit(evidence_prechecks::text_command());
    }
    if arguments == [questionnaire_form::FORM_COMMAND] {
        std::process::exit(questionnaire_form::form_command());
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async {
            if arguments != ["healthcheck"] {
                // Diagnostics report a failed unwrap through configure() as invalid,
                // preserving their structured output. All other commands fail closed.
                let initialized = key_service::initialize().await;
                if arguments
                    .first()
                    .is_none_or(|arg| arg != "check-deployment")
                {
                    initialized?;
                }
            }
            run_command(arguments).await
        })
}

async fn run_command(arguments: Vec<String>) -> Result<(), Box<dyn Error>> {
    if arguments == ["rotate-encryption-secret"] {
        deployment_check::rotation::run().await?;
        println!(
            "Rotation committed. Switch every server to the replacement secret before restarting."
        );
        return Ok(());
    }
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
        if let Some(warning) = report.encryption_secret_warning() {
            eprintln!("WARNING: {warning}");
        }
        println!("{}", serde_json::to_string(&report)?);
        if !report.ready() {
            std::process::exit(1);
        }
        return Ok(());
    }
    if let Some(exit_code) = installation_cli::maybe_run(&arguments).await {
        if exit_code != 0 {
            std::process::exit(exit_code);
        }
        return Ok(());
    }
    if let Some(exit_code) = crate::trust_site_cli::maybe_run(&arguments).await {
        if exit_code != 0 {
            std::process::exit(exit_code);
        }
        return Ok(());
    }
    if arguments == ["--print-openapi-v1"] {
        println!("{}", openapi::v1::json()?);
        return Ok(());
    }
    if arguments == ["--print-openapi"] {
        test_catalog::ensure_shipped_valid()?;
        println!("{}", openapi::format_contract_pretty(openapi::contract()?)?);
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
    if let Some(command) = arguments.first()
        && command == "fetch-drata-snapshot"
    {
        std::process::exit(platform_migration::drata_fetch::run_cli(&arguments[1..]).await);
    }
    if let [command, path, digest] = arguments.as_slice()
        && command == "verify-google-directory"
    {
        let result = open_compliance_google_workspace::portable::verify(File::open(path)?, digest)?;
        println!("{}", serde_json::to_string(&result)?);
        return Ok(());
    }
    if let [command, path, digest] = arguments.as_slice()
        && command == "verify-connector-check"
    {
        let result = connector_contract::portable::verify_judged(
            File::open(path)?,
            digest,
            test_catalog::replayable_rules(),
            &test_catalog::replay_judges(),
        )?;
        println!("{}", serde_json::to_string(&result)?);
        return Ok(());
    }
    if let [command, receipt, source] = arguments.as_slice()
        && command == "verify-prowler-evidence"
    {
        let result = control_register::prowler::offline::verify_json(
            File::open(receipt)?,
            File::open(source)?,
        )?;
        println!("{}", serde_json::to_string(&result)?);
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
    if command.is_some() {
        let deployment = crate::deployment::Settings::read();
        if deployment.mode == "invalid" {
            return Err(config::invalid("OPEN_COMPLIANCE_DEPLOYMENT_MODE").into());
        }
        if deployment.mode == "multi" && matches!(command, Some(AccessCommand::SetupLink)) {
            return Err(io::Error::other("setup-link is unavailable in multi mode").into());
        }
    }
    test_catalog::ensure_shipped_valid()?;
    let startup = if command.is_none() {
        Some(server::StartupConfig::load()?)
    } else {
        None
    };

    let log_format = logging::LogFormat::configure()?;
    logging::init(log_format);
    let options = database_options()?;
    let known: Vec<i64> = open_compliance_migrations::MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .collect();
    let pool_options = database_pool()?;
    // Before the pool connects: the copy needs no one connected to the database it copies.
    let copy = database_copy::before_migrations(&options, &known).await?;
    let unreachable =
        |_| io::Error::other("Could not connect to the configured PostgreSQL database");
    let pool = within_database_limit(pool_options, &options)
        .await
        .map_err(unreachable)?
        .connect_with(options)
        .await
        .map_err(unreachable)?;
    migrate(&pool, copy.as_ref()).await?;
    if let Some(copy) = copy {
        copy.finish().await;
    }

    if let Some(command) = command {
        return run_access_command(&pool, command).await;
    }

    open_files::allow_many();
    let mut startup = startup.expect("server startup configuration was validated before startup");
    let encryption_secret = open_compliance_core::server_secret::configure()?;
    if let Err(error) =
        deployment_check::sealing::seal_sign_in_secrets(&pool, encryption_secret.as_ref()).await
    {
        // Every value still opens as it is; the next start seals the rest.
        tracing::warn!(%error, "Could not check or seal the sign-in secrets");
    }
    loop {
        if startup.runtime_access.policy.multi_workspace {
            if let Some(key) = crate::deployment::saved_connector_setting(&pool).await? {
                return Err(config::invalid_setting(
                    key,
                    "is saved for the installation and cannot be used in multi mode",
                )
                .into());
            }
        } else {
            saved_settings::apply(&pool, encryption_secret.as_ref()).await?;
            crate::notifications::email_settings::apply_saved(
                &pool,
                encryption_secret.as_ref(),
                false,
            )
            .await?;
        }
        match server::serve(pool.clone(), startup).await? {
            server::Ended::Stopped => return Ok(()),
            server::Ended::Reload => startup = server::StartupConfig::load()?,
        }
    }
}

/// Applies this build's migrations and records that this release has served the database. A
/// database that a newer build has migrated is refused before anything is served or written: this
/// build cannot know what the newer tables mean.
async fn migrate(pool: &PgPool, copy: Option<&database_copy::Kept>) -> Result<(), Box<dyn Error>> {
    match open_compliance_migrations::MIGRATOR.run(pool).await {
        Err(MigrateError::VersionMissing(version)) => {
            let newest = newest_applied_migration(pool).await.unwrap_or(version);
            let newer = newer_release(pool, newest).await;
            let copy = database_copy::usable_by(pool, newest_known_migration()).await;
            eprintln!(
                "{}",
                newer_database_message(newest, newer.as_deref(), copy.as_deref())
            );
            std::process::exit(1);
        }
        Err(MigrateError::ExecuteMigration(error, version)) => {
            let newest = newest_applied_migration(pool).await;
            eprintln!(
                "{}",
                failed_migration_message(version, &error, newest, copy.map(|copy| copy.name()))
            );
            std::process::exit(1);
        }
        result => result?,
    }
    sqlx::query(
        "INSERT INTO release_history (release, newest_migration) VALUES ($1, $2)
         ON CONFLICT (release) DO UPDATE
         SET newest_migration = EXCLUDED.newest_migration, last_started_at = statement_timestamp()",
    )
    .bind(release::release())
    .bind(newest_known_migration())
    .execute(pool)
    .await
    .map_err(|_| io::Error::other("Could not record this release in the database"))?;
    test_catalog::direct::sync_rule_frameworks(pool)
        .await
        .map_err(|_| io::Error::other("Could not record which frameworks each test supports"))?;
    control_register::starter_controls::library::sync_connector_tests(pool)
        .await
        .map_err(|_| io::Error::other("Could not record which tests each starter control has"))?;
    Ok(())
}

fn newest_known_migration() -> i64 {
    open_compliance_migrations::MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .max()
        .unwrap_or(0)
}

/// The newest migration the database has, or `None` when it has none or cannot be read.
async fn newest_applied_migration(pool: &PgPool) -> Option<i64> {
    sqlx::query_scalar::<_, Option<i64>>("SELECT max(version) FROM _sqlx_migrations WHERE success")
        .fetch_one(pool)
        .await
        .ok()
        .flatten()
}

/// Says which migration failed, why, and how to go on or back. Of the database's error only the
/// message and code: its detail can quote a row.
fn failed_migration_message(
    version: i64,
    error: &sqlx::Error,
    newest: Option<i64>,
    copy: Option<&str>,
) -> String {
    let reason = error.as_database_error().map_or_else(
        || "the connection to the database failed".to_owned(),
        |database| match database.code() {
            Some(code) => format!("{} ({code})", database.message()),
            None => database.message().to_owned(),
        },
    );
    let stopped = newest.map_or_else(String::new, |newest| {
        format!(" The database stopped part way, at migration {newest}.")
    });
    let back = match copy {
        Some(copy) => format!(
            "use the copy of the database from before it, {copy} on the same server: see \"Undo an \
             update\" in docs/workspace-recovery.md"
        ),
        None => "restore the backup taken before it into a new install \
                 (docs/workspace-recovery.md)"
            .to_owned(),
    };
    format!(
        "Migration {version} failed: {reason}.{stopped} Once the cause is fixed, start again to \
         finish the update. To go back to the version before the update, {back}."
    )
}

/// The release that last served the database and knows migration `version`, if the database
/// records one. Only reads: a missing table (a database from before releases were recorded) or any
/// other error just leaves the release unnamed.
async fn newer_release(pool: &PgPool, version: i64) -> Option<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT release FROM release_history WHERE newest_migration >= $1
         ORDER BY last_started_at DESC LIMIT 1",
    )
    .bind(version)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
    .filter(|name| release::is_release_name(name))
}

fn newer_database_message(version: i64, newer: Option<&str>, copy: Option<&str>) -> String {
    let known = newest_known_migration();
    let this = release::release();
    let (updated_by, start) = match newer {
        Some(newer) => (format!("Open Compliance {newer}"), newer.to_owned()),
        None => (
            "a newer version of Open Compliance".to_owned(),
            "the newer version".to_owned(),
        ),
    };
    let undo = copy.map_or_else(String::new, |copy| {
        format!(
            "go back to the copy of the database from before the update, {copy} on the same \
             server (\"Undo an update\" in docs/workspace-recovery.md), or "
        )
    });
    format!(
        "This database was updated by {updated_by}: it has migration {version}, and this version \
         ({this}) knows migrations up to {known}. Start {start} again, or {undo}restore the backup \
         taken before the update into a new install (docs/workspace-recovery.md). Nothing was \
         changed."
    )
}

// Legacy access commands may bootstrap a workspace in single mode. On shared deployments
// require an already provisioned company and keep its row locked through the grant.
async fn require_provisioned(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<(), Box<dyn Error>> {
    if crate::deployment::Settings::read().mode == "multi"
        && sqlx::query_scalar::<_, bool>(
            "SELECT true FROM workspaces w JOIN workspace_lifecycle l ON l.workspace_id=w.id
             WHERE w.id = $1 AND l.suspended_at IS NULL
             AND EXISTS (SELECT 1 FROM workspace_members WHERE workspace_id = w.id)
             FOR KEY SHARE OF w FOR SHARE OF l",
        )
        .bind(workspace)
        .fetch_optional(connection)
        .await?
        .is_none()
    {
        return Err(io::Error::other("workspace has not been provisioned").into());
    }
    Ok(())
}

async fn run_access_command(
    pool: &PgPool,
    command: AccessCommand<'_>,
) -> Result<(), Box<dyn Error>> {
    match command {
        AccessCommand::Issue {
            workspace,
            member,
            role,
            check,
        } => {
            let mut tx = pool.begin().await?;
            require_provisioned(&mut tx, workspace).await?;
            let code = members::codes::issue_in(&mut tx, workspace, member, role, check).await?;
            tx.commit().await?;
            println!("{code}");
        }
        AccessCommand::SignInCode { named } => {
            let mut tx = pool.begin().await?;
            let administrators = members::codes::administrators(&mut tx).await?;
            let (workspace, member) = administrator_to_sign_in(&administrators, named)?;
            require_provisioned(&mut tx, workspace).await?;
            let code =
                members::codes::issue_in(&mut tx, workspace, member, Role::Operator, None).await?;
            tx.commit().await?;
            println!(
                "Sign in as {member} ({workspace}) with this code within 15 minutes. It works once:"
            );
            println!("{code}");
        }
        AccessCommand::Revoke { workspace, member } => {
            members::codes::revoke(pool, workspace, member).await?
        }
        AccessCommand::SetupLink => {
            let origin =
                config::environment("APP_ORIGIN").unwrap_or_else(|| "http://127.0.0.1:3000".into());
            let policy = access::AccessPolicy::new(&origin, false, false)?;
            match first_setup::new_link(pool, policy.origin()).await? {
                Some(link) => println!("{link}"),
                None => {
                    return Err(io::Error::other(
                        "an administrator exists; they invite others from Members",
                    )
                    .into());
                }
            }
        }
        AccessCommand::Link {
            workspace,
            member,
            subject,
            role,
            check,
        } => {
            let issuer = config::setting("OPEN_COMPLIANCE_OIDC_ISSUER").ok_or_else(|| {
                io::Error::other("configure the OIDC issuer before linking identities")
            })?;
            let mut tx = pool.begin().await?;
            require_provisioned(&mut tx, workspace).await?;
            access::grant(&mut tx, workspace, member, role, check).await?;
            members::store::link_identity(
                &mut tx, workspace, member, &issuer, subject, None, check,
            )
            .await
            .map_err(|_| io::Error::other("could not link the configured OIDC identity"))?;
            tx.commit().await?;
        }
    }
    Ok(())
}

/// The administrator a host-issued sign-in code is for: the one named, or the only one there is.
/// Anyone else is refused, so the command never makes a new member or changes a role.
fn administrator_to_sign_in<'a>(
    administrators: &'a [(String, String)],
    named: Option<(&str, &str)>,
) -> io::Result<(&'a str, &'a str)> {
    let found = match named {
        Some((workspace, member)) => administrators
            .iter()
            .find(|(w, m)| w == workspace && m == member),
        None if administrators.len() == 1 => administrators.first(),
        None => None,
    };
    if let Some((workspace, member)) = found {
        return Ok((workspace, member));
    }
    if administrators.is_empty() {
        return Err(io::Error::other(
            "this server has no administrator yet; run setup-link",
        ));
    }
    eprintln!("The administrators of this server:");
    for (workspace, member) in administrators {
        eprintln!("  sign-in-code {workspace} {member}");
    }
    Err(io::Error::other("run one of the commands above"))
}

pub(crate) enum AccessCommand<'a> {
    /// Prints a sign-in code for an existing administrator, when none can sign in.
    SignInCode {
        /// Workspace and member; the only administrator when absent.
        named: Option<(&'a str, &'a str)>,
    },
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
    /// Prints a new first-administrator setup link while no administrator exists.
    SetupLink,
    Link {
        workspace: &'a str,
        member: &'a str,
        subject: &'a str,
        role: Role,
        check: Option<&'a str>,
    },
}

pub(crate) fn access_command(arguments: &[String]) -> io::Result<Option<AccessCommand<'_>>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: open-compliance-api [--print-openapi | --print-openapi-v1 | check-deployment [--live] | healthcheck | verify-recovery | instance-identity | confirm-instance <production|drill> | verify-bundle <path> | verify-handoff <package> [--fingerprint <Ed25519> [--ml-dsa-fingerprint <ML-DSA-65>]] | fetch-drata-snapshot --output <file.tar.gz> [--region us|eu|apac | --base-url <url>] [--workspace-id <id>] [--token-file <path>] [--no-artifacts] | verify-google-directory <file> <sha256:digest> | verify-connector-check <file> <sha256:digest> | verify-prowler-evidence <receipt> <report> | archive-evidence | restore-evidence <sha256> | issue-access <workspace> <member> <operator|tester|participant> | issue-access <workspace> <member> reviewer [<check-id>] | revoke-access <workspace> <member> | setup-link | sign-in-code [<workspace> <member>] | link-oidc-identity <workspace> <member> <subject> <operator|tester|participant> | link-oidc-identity <workspace> <member> <subject> reviewer [<check-id>]]",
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
        [verb] if verb == "setup-link" => Ok(Some(AccessCommand::SetupLink)),
        [verb] if verb == "sign-in-code" => Ok(Some(AccessCommand::SignInCode { named: None })),
        [verb, workspace, member]
            if verb == "sign-in-code" && valid_id(workspace) && valid_id(member) =>
        {
            Ok(Some(AccessCommand::SignInCode {
                named: Some((workspace, member)),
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
