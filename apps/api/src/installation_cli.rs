//! CLI subcommands for inspecting and confirming installation identity after a database restore
//! or clone.
//!
//! - `open-compliance-api instance-identity` (strictly read-only): prints the current installation
//!   identity and collection pause state as JSON.
//! - `open-compliance-api confirm-instance <production|drill>`: confirms the installation as
//!   `production` (unpausing collection) or `drill` (keeping collection paused permanently for
//!   that copy) and prints the updated identity JSON.

use chrono::{DateTime, Utc};
use sqlx::Connection;

use crate::{
    access::AccessPolicy,
    config, database_options, database_pool,
    installation_identity::{
        self, ConfirmError, ConfirmableInstallationMode, InstallationIdentity, InstallationMode,
        format_sha256_digest, normalize_sha256_digest,
    },
};

const CLI_CONFIRM_ACTOR: &str = "cli";

/// Dispatches `instance-identity` and `confirm-instance <production|drill>` CLI subcommands.
/// Returns `Some(exit_code)` when handled, or `None` for any other arguments.
pub(crate) async fn maybe_run(arguments: &[String]) -> Option<i32> {
    let command = arguments.first()?.as_str();
    match command {
        "instance-identity" => {
            if arguments.len() != 1 {
                eprintln!("Usage: open-compliance-api instance-identity");
                return Some(2);
            }
            Some(run_read().await)
        }
        "confirm-instance" => {
            let Some(raw_mode) = arguments.get(1) else {
                eprintln!("Usage: open-compliance-api confirm-instance <production|drill>");
                return Some(2);
            };
            if arguments.len() != 2 {
                eprintln!("Usage: open-compliance-api confirm-instance <production|drill>");
                return Some(2);
            }
            let Some(mode) = ConfirmableInstallationMode::parse(raw_mode) else {
                eprintln!("Invalid installation mode (expected 'production' or 'drill')");
                return Some(2);
            };
            Some(run_confirm(mode).await)
        }
        _ => None,
    }
}

async fn run_read() -> i32 {
    match inspect_identity().await {
        Ok(identity) => match serde_json::to_string(&identity) {
            Ok(json) => {
                println!("{json}");
                0
            }
            Err(error) => {
                eprintln!("Could not serialize installation identity: {error}");
                1
            }
        },
        Err(message) => {
            eprintln!("{message}");
            1
        }
    }
}

async fn inspect_identity() -> Result<InstallationIdentity, String> {
    let options = database_options()
        .map_err(|_| "DATABASE_URL (or DATABASE_URL_FILE) is not validly configured".to_owned())?;
    let mut connection = sqlx::PgConnection::connect_with(&options)
        .await
        .map_err(|_| "Could not connect to the configured PostgreSQL database".to_owned())?;
    let mut tx = connection
        .begin_with("BEGIN READ ONLY")
        .await
        .map_err(|_| "Could not open a read-only database transaction".to_owned())?;

    let has_pending: bool = sqlx::query_scalar(
        "SELECT to_regclass('public._open_compliance_pending_restore') IS NOT NULL",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| "Could not inspect restored installation state".to_owned())?;

    if has_pending {
        let pending: Option<(Option<DateTime<Utc>>, Option<String>)> = sqlx::query_as(
            "SELECT backup_taken_at, source_backup_digest
             FROM public._open_compliance_pending_restore
             ORDER BY recorded_at DESC
             LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| "Could not read pending restore metadata".to_owned())?;
        let _ = tx.rollback().await;
        let (restored_from_backup_at, raw_digest) = pending.unwrap_or((None, None));
        let source_backup_digest = raw_digest
            .as_deref()
            .and_then(normalize_sha256_digest)
            .as_deref()
            .map(format_sha256_digest);
        return Ok(InstallationIdentity {
            mode: InstallationMode::Unconfirmed,
            collection_paused: true,
            restored_from_backup_at,
            source_backup_digest,
            restored_at: None,
            confirmed_at: None,
            confirmed_by: None,
        });
    }

    let has_table: bool =
        sqlx::query_scalar("SELECT to_regclass('public.installation_identity') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| "Could not inspect installation_identity table".to_owned())?;
    if !has_table {
        let _ = tx.rollback().await;
        return Err("Database has not been migrated to installation_identity yet".to_owned());
    }

    let identity = installation_identity::read(&mut tx)
        .await
        .map_err(|_| "Could not read installation identity".to_owned())?;
    let _ = tx.rollback().await;
    Ok(identity)
}

async fn run_confirm(mode: ConfirmableInstallationMode) -> i32 {
    match confirm_identity(mode).await {
        Ok(identity) => match serde_json::to_string(&identity) {
            Ok(json) => {
                println!("{json}");
                0
            }
            Err(error) => {
                eprintln!("Could not serialize installation identity: {error}");
                1
            }
        },
        Err(message) => {
            eprintln!("{message}");
            1
        }
    }
}

async fn confirm_identity(
    mode: ConfirmableInstallationMode,
) -> Result<InstallationIdentity, String> {
    let options = database_options()
        .map_err(|_| "DATABASE_URL (or DATABASE_URL_FILE) is not validly configured".to_owned())?;
    let pool = database_pool()
        .map_err(|error| error.to_string())?
        .connect_with(options)
        .await
        .map_err(|_| "Could not connect to the configured PostgreSQL database".to_owned())?;
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .map_err(|_| {
            "Could not apply database migrations before confirming installation".to_owned()
        })?;

    let configured_origin = config::setting("APP_ORIGIN").and_then(|raw| {
        AccessPolicy::new(&raw, false, false)
            .ok()
            .map(|policy| policy.origin().to_owned())
    });

    let mut tx = pool
        .begin()
        .await
        .map_err(|_| "Could not start database transaction".to_owned())?;

    installation_identity::lock_reconcile(&mut tx)
        .await
        .map_err(|_| "Could not serialize installation identity confirmation".to_owned())?;

    // `to_regclass` safely returns NULL when the staging table does not exist instead of raising 42P01:
    // https://www.postgresql.org/docs/current/functions-oid.html
    let has_pending: bool = sqlx::query_scalar(
        "SELECT to_regclass('public._open_compliance_pending_restore') IS NOT NULL",
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|_| "Could not inspect pending restore metadata".to_owned())?;

    if has_pending {
        let pending: Option<(Option<DateTime<Utc>>, Option<String>)> = sqlx::query_as(
            "SELECT backup_taken_at, source_backup_digest
             FROM public._open_compliance_pending_restore
             ORDER BY recorded_at DESC
             LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| "Could not read pending restore metadata".to_owned())?;
        sqlx::query("DROP TABLE IF EXISTS public._open_compliance_pending_restore")
            .execute(&mut *tx)
            .await
            .map_err(|_| "Could not clear pending restore metadata".to_owned())?;
        let (backup_taken_at, raw_digest) = pending.unwrap_or((None, None));
        installation_identity::mark_restored(
            &mut tx,
            backup_taken_at.unwrap_or_else(Utc::now),
            raw_digest.as_deref(),
        )
        .await
        .map_err(|_| "Could not record restore metadata".to_owned())?;
    }

    let identity = installation_identity::confirm(
        &mut tx,
        mode,
        CLI_CONFIRM_ACTOR,
        configured_origin.as_deref(),
    )
    .await
    .map_err(|error| match error {
        ConfirmError::DrillModePermanent => {
            installation_identity::DRILL_MODE_PERMANENT_MESSAGE.to_owned()
        }
        ConfirmError::Database(_) => "Could not confirm installation identity".to_owned(),
    })?;
    tx.commit()
        .await
        .map_err(|_| "Could not commit installation identity confirmation".to_owned())?;
    Ok(identity)
}
