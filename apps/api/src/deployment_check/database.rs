use std::time::Duration;

use serde::Serialize;
use sqlx::{ConnectOptions, Connection, PgConnection, PgPool, postgres::PgPoolOptions};

use crate::{database_options, oidc_store};

pub(super) const DATABASE_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// A lazy single-connection pool for the checks that read the database, when one is configured.
pub(super) fn check_pool() -> Option<PgPool> {
    database_options().ok().map(|options| {
        PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(DATABASE_CHECK_TIMEOUT)
            .connect_lazy_with(options.disable_statement_logging())
    })
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Database {
    Unavailable,
    Empty,
    Pending,
    Incompatible,
    Current,
}

pub(super) async fn inspect_database(
    check_preview_policy: bool,
    multi_workspace: bool,
) -> (Database, bool, Option<&'static str>) {
    let unavailable = (Database::Unavailable, false, None);
    let Some(mut connection) = connect().await else {
        return unavailable;
    };
    let Ok(mut tx) = connection
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
    else {
        return unavailable;
    };
    let inspected = async {
        let state = inspect_ledger(&mut tx).await?;
        let preview_blocked = check_preview_policy
            && matches!(state, Database::Current)
            && !oidc_store::read_implicit_preview_allowed(&mut tx).await?;
        let saved_setting = if multi_workspace && matches!(state, Database::Current) {
            crate::deployment::saved_connector_setting(&mut *tx).await?
        } else {
            None
        };
        Ok((state, preview_blocked, saved_setting))
    }
    .await;
    if tx.rollback().await.is_err() {
        return unavailable;
    }
    inspected.unwrap_or_else(|error| (ledger_error(error), false, None))
}

/// The role the bundled PostgreSQL of Docker Compose, the cloud templates and the Helm trial gives the app.
const BUNDLED_ROLE: &str = "portable";

/// More rights on the database server than the app needs. Creating databases is not one: the copy
/// before an update needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BroadRole {
    /// An install from before the bundled database kept its superuser apart.
    BundledSuperuser,
    Superuser,
    MayCreateRoles,
}

/// What the app's role may do beyond its own database, or nothing for an ordinary role.
pub(crate) async fn broad_role<'e>(
    executor: impl sqlx::PgExecutor<'e>,
) -> Result<Option<BroadRole>, sqlx::Error> {
    let (name, superuser, creates_roles): (String, bool, bool) = sqlx::query_as(
        "SELECT rolname::text, rolsuper, rolcreaterole FROM pg_catalog.pg_roles
         WHERE rolname = current_user",
    )
    .fetch_one(executor)
    .await?;
    Ok(match (superuser, creates_roles) {
        (true, _) if name == BUNDLED_ROLE => Some(BroadRole::BundledSuperuser),
        (true, _) => Some(BroadRole::Superuser),
        (false, true) => Some(BroadRole::MayCreateRoles),
        (false, false) => None,
    })
}

/// The role's rights, when the database answers and they are broader than the app needs.
pub(super) async fn inspect_role() -> Option<BroadRole> {
    broad_role(&mut connect().await?).await.ok().flatten()
}

pub(super) async fn connect() -> Option<PgConnection> {
    let options = database_options().ok()?.disable_statement_logging();
    PgConnection::connect_with(&options).await.ok()
}

pub(super) async fn inspect_ledger(connection: &mut PgConnection) -> Result<Database, sqlx::Error> {
    // SQLx uses the connection's search path for both the ledger and app tables.
    let (table, checks, observations, workspaces): (Option<bool>, bool, bool, bool) = sqlx::query_as(
        "SELECT
             (SELECT relkind IN ('r','p') FROM pg_catalog.pg_class WHERE oid=pg_catalog.to_regclass('_sqlx_migrations')),
             pg_catalog.to_regclass('checks') IS NOT NULL, pg_catalog.to_regclass('observations') IS NOT NULL,
             pg_catalog.to_regclass('workspaces') IS NOT NULL",
    )
    .fetch_one(&mut *connection)
    .await?;
    let empty = if checks || observations || workspaces {
        Database::Incompatible
    } else {
        Database::Empty
    };
    match table {
        None => return Ok(empty),
        Some(false) => return Ok(Database::Incompatible),
        Some(true) => {}
    }

    let expected: Vec<_> = open_compliance_migrations::MIGRATOR
        .iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
        .collect();
    let applied: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as(
        "SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version LIMIT $1",
    )
    .bind((expected.len() + 1) as i64)
    .fetch_all(connection)
    .await?;
    if applied.is_empty() {
        return Ok(empty);
    }
    if !checks
        || !observations
        || applied
            .last()
            .is_some_and(|(version, _, _)| *version >= 4 && !workspaces)
        || applied.len() > expected.len()
        || applied
            .iter()
            .zip(&expected)
            .any(|((version, success, checksum), migration)| {
                !success
                    || *version != migration.version
                    || checksum.as_slice() != migration.checksum.as_ref()
            })
    {
        return Ok(Database::Incompatible);
    }
    Ok(if applied.len() == expected.len() {
        Database::Current
    } else {
        Database::Pending
    })
}

pub(super) fn ledger_error(error: sqlx::Error) -> Database {
    match error {
        sqlx::Error::ColumnDecode { .. }
        | sqlx::Error::ColumnNotFound(_)
        | sqlx::Error::Decode(_) => Database::Incompatible,
        sqlx::Error::Database(error)
            if error
                .code()
                .is_some_and(|code| code.starts_with("42") && code != "42501") =>
        {
            Database::Incompatible
        }
        _ => Database::Unavailable,
    }
}
