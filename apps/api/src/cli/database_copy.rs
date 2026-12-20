//! A copy of the database on the same PostgreSQL server, taken just before an update applies new
//! migrations. Migrations only go forward, so the copy is how an update that failed, or that the
//! operator does not want, is undone: stop the app, rename the databases and start the previous
//! version (docs/workspace-recovery.md). It is not a backup: it lives on the same server and
//! holds no evidence files.
//!
//! The copy is named `<database>_before_<migration>`, after the newest migration the database had
//! applied, and its comment says whose copy it is and whether its update has finished. sqlx
//! commits each migration on its own, so an update that fails part way leaves a half-updated
//! database: the next start finds the unfinished copy and keeps it rather than copying the
//! half-updated database. Once the migrations have all applied, the copy is marked finished and
//! every other copy of this database is dropped, so the server keeps one. Only databases whose
//! comment names this database as their source are ever reused or dropped.

use std::{collections::HashSet, io};

use open_compliance_core::{config, release};
// Database names cannot be bound as parameters: every name below goes through `quote_identifier`
// and the comment through `quote_literal`, which is what `AssertSqlSafe` vouches for.
use sqlx::{AssertSqlSafe, Connection, PgConnection, postgres::PgConnectOptions};

/// Turns the copy off with `off`. It is on when unset.
pub(crate) const SETTING: &str = "OPEN_COMPLIANCE_COPY_BEFORE_MIGRATIONS";

/// Between the database's name and the migration in a copy's name.
const COPY_INFIX: &str = "_before_";

/// PostgreSQL's longest identifier in bytes (`NAMEDATALEN` - 1); a longer name would be cut.
const MAX_IDENTIFIER_BYTES: usize = 63;

/// Databases every PostgreSQL server has. `CREATE DATABASE … TEMPLATE` refuses while anyone,
/// this process included, is connected to the database it copies, so the copy is made from here.
const MAINTENANCE_DATABASES: [&str; 2] = ["postgres", "template1"];

/// Whether to copy, from [`SETTING`]'s value. Any other word is refused, so a mistyped "off"
/// stops the server instead of updating without the copy the operator expects, or the other way.
pub(crate) fn enabled(value: Option<&str>) -> io::Result<bool> {
    match value.map(|raw| raw.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "on" | "true" | "1") => Ok(true),
        Some("off" | "false" | "0") => Ok(false),
        Some(_) => Err(config::invalid_setting(SETTING, "must be on or off")),
    }
}

/// Ends the comment of a copy whose update has not finished yet.
const UNFINISHED: &str = " (update not finished)";

/// The copy this start made or found, to keep once the migrations have applied.
pub(crate) struct Kept {
    maintenance: PgConnectOptions,
    prefix: String,
    name: String,
    /// Starts the comment of every copy of this database: only those are reused or dropped.
    owner_tag: String,
    /// The comment once the update has finished.
    finished: String,
}

/// The start of the comment that marks a copy of `database`.
fn owner_tag(database: &str) -> String {
    format!("Open Compliance copy of {database}, at migration ")
}

/// Every copy of the source database, by name: `<prefix><digits>` and a comment that names it.
const OWN_COPIES: &str = "SELECT datname::text FROM pg_database
     WHERE left(datname, length($1)) = $1 AND substr(datname, length($1) + 1) ~ '^[0-9]+$'
       AND left(coalesce(shobj_description(oid, 'pg_database'), ''), length($2)) = $2";

/// What the app's own database says before anything is migrated.
struct Source {
    database: String,
    newest_applied: i64,
    pending: usize,
    may_copy: bool,
}

/// Copies the database when it has applied migrations before and this build has migrations it has
/// not: an update, never a new install. A role that may not copy the database (a managed service
/// that keeps its own snapshots) and a server whose maintenance databases cannot be reached are
/// told in the log, and the update goes on. Any other failure stops the start before anything is
/// migrated, and says how to go on.
pub(crate) async fn before_migrations(
    options: &PgConnectOptions,
    known: &[i64],
) -> io::Result<Option<Kept>> {
    if !enabled(config::environment(SETTING).as_deref())? {
        return Ok(None);
    }
    let Some(source) = read_source(options, known).await? else {
        return Ok(None);
    };
    if !source.may_copy {
        tracing::warn!(
            pending = source.pending,
            "Applying new migrations without a copy of the database: this database role may not \
             create a copy of it. Take a backup before updates (docs/workspace-recovery.md)"
        );
        return Ok(None);
    }
    let Some(mut maintenance) = connect_maintenance(options).await else {
        tracing::warn!(
            pending = source.pending,
            "Applying new migrations without a copy of the database: neither the postgres nor \
             the template1 database could be reached to make it"
        );
        return Ok(None);
    };
    let prefix = copy_prefix(&source.database);
    let owner_tag = owner_tag(&source.database);
    let unreadable = || io::Error::other("Could not read the databases on the PostgreSQL server");
    // A copy whose update did not finish holds the database as it was before that update began.
    let unfinished = sqlx::query_scalar::<_, String>(AssertSqlSafe(format!(
        "{OWN_COPIES} AND right(shobj_description(oid, 'pg_database'), length($3)) = $3
         ORDER BY substr(datname, length($1) + 1)::numeric LIMIT 1"
    )))
    .bind(&prefix)
    .bind(&owner_tag)
    .bind(UNFINISHED)
    .fetch_optional(&mut maintenance)
    .await
    .map_err(|_| unreadable())?;
    let (name, finished) = if let Some(name) = unfinished {
        tracing::info!(copy = %name, "Keeping the copy of the database an unfinished update made");
        let finished = sqlx::query_scalar::<_, String>(
            "SELECT left(shobj_description(oid, 'pg_database'),
                         length(shobj_description(oid, 'pg_database')) - length($2))
             FROM pg_database WHERE datname = $1",
        )
        .bind(&name)
        .bind(UNFINISHED)
        .fetch_one(&mut maintenance)
        .await
        .map_err(|_| unreadable())?;
        (name, finished)
    } else {
        let name = format!("{prefix}{}", source.newest_applied);
        let finished = format!(
            "{owner_tag}{}, before release {} updated it",
            source.newest_applied,
            release::release()
        );
        tracing::info!(
            copy = %name,
            pending = source.pending,
            "Copying the database before applying new migrations"
        );
        let create = format!(
            "CREATE DATABASE {} TEMPLATE {}",
            quote_identifier(&name),
            quote_identifier(&source.database)
        );
        if let Err(error) = sqlx::raw_sql(AssertSqlSafe(create))
            .execute(&mut maintenance)
            .await
        {
            let reason = error
                .as_database_error()
                .map(|database| database.message().to_owned())
                .unwrap_or_else(|| "the server did not answer".to_owned());
            return Err(io::Error::other(copy_failed_message(
                source.pending,
                &reason,
            )));
        }
        // Without its comment the copy would not be known as this database's, nor as unfinished.
        if comment_on(&mut maintenance, &name, &format!("{finished}{UNFINISHED}"))
            .await
            .is_err()
        {
            let _ = sqlx::raw_sql(AssertSqlSafe(format!(
                "DROP DATABASE {}",
                quote_identifier(&name)
            )))
            .execute(&mut maintenance)
            .await;
            return Err(io::Error::other(copy_failed_message(
                source.pending,
                "the copy could not be labelled",
            )));
        }
        (name, finished)
    };
    let _ = maintenance.close().await;
    Ok(Some(Kept {
        maintenance: options.clone(),
        prefix,
        name,
        owner_tag,
        finished,
    }))
}

impl Kept {
    /// Marks the copy finished once the migrations have applied, then drops every other copy of
    /// this database, so the server keeps one. While the mark fails nothing is dropped, and a copy
    /// that cannot be dropped stays: the log names both.
    pub(crate) async fn drop_older(self) {
        let Some(mut maintenance) = connect_maintenance(&self.maintenance).await else {
            return;
        };
        if comment_on(&mut maintenance, &self.name, &self.finished)
            .await
            .is_err()
        {
            tracing::warn!(
                copy = %self.name,
                "Could not mark the copy of the database as finished: drop it once this update \
                 is known to be good, or the next update keeps it as its own copy"
            );
            let _ = maintenance.close().await;
            return;
        }
        let older = sqlx::query_scalar::<_, String>(AssertSqlSafe(format!(
            "{OWN_COPIES} AND datname <> $3"
        )))
        .bind(&self.prefix)
        .bind(&self.owner_tag)
        .bind(&self.name)
        .fetch_all(&mut maintenance)
        .await
        .unwrap_or_default();
        for name in older {
            let drop = format!("DROP DATABASE {}", quote_identifier(&name));
            match sqlx::raw_sql(AssertSqlSafe(drop))
                .execute(&mut maintenance)
                .await
            {
                Ok(_) => tracing::info!(copy = %name, "Dropped an older copy of the database"),
                Err(_) => {
                    tracing::warn!(copy = %name, "Could not drop an older copy of the database")
                }
            }
        }
        tracing::info!(
            copy = %self.name,
            "The database as it was before this update is kept as a copy on the same server"
        );
        let _ = maintenance.close().await;
    }
}

async fn comment_on(
    maintenance: &mut PgConnection,
    database: &str,
    comment: &str,
) -> Result<(), sqlx::Error> {
    let statement = format!(
        "COMMENT ON DATABASE {} IS {}",
        quote_identifier(database),
        quote_literal(comment)
    );
    sqlx::raw_sql(AssertSqlSafe(statement))
        .execute(maintenance)
        .await
        .map(|_| ())
}

/// Reads the database's name, the migrations it has applied and whether this role may copy it,
/// then disconnects. `None` for a new install and for a database with nothing to apply.
async fn read_source(options: &PgConnectOptions, known: &[i64]) -> io::Result<Option<Source>> {
    let unreadable =
        || io::Error::other("Could not read which migrations the database has applied");
    let mut connection = PgConnection::connect_with(options)
        .await
        .map_err(|_| io::Error::other("Could not connect to the configured PostgreSQL database"))?;
    let tracked =
        sqlx::query_scalar::<_, bool>("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(&mut connection)
            .await
            .map_err(|_| unreadable())?;
    if !tracked {
        let _ = connection.close().await;
        return Ok(None);
    }
    let applied: HashSet<i64> =
        sqlx::query_scalar::<_, i64>("SELECT version FROM _sqlx_migrations WHERE success")
            .fetch_all(&mut connection)
            .await
            .map_err(|_| unreadable())?
            .into_iter()
            .collect();
    let pending = known
        .iter()
        .filter(|version| !applied.contains(version))
        .count();
    let Some(newest_applied) = applied.iter().copied().max() else {
        let _ = connection.close().await;
        return Ok(None);
    };
    if pending == 0 {
        let _ = connection.close().await;
        return Ok(None);
    }
    // Copying needs CREATEDB and, unless superuser, ownership of the database it copies.
    let (database, may_copy) = sqlx::query_as::<_, (String, bool)>(
        "SELECT d.datname::text, r.rolsuper OR (r.rolcreatedb AND d.datdba = r.oid)
         FROM pg_database d, pg_roles r
         WHERE d.datname = current_database() AND r.rolname = current_user",
    )
    .fetch_one(&mut connection)
    .await
    .map_err(|_| unreadable())?;
    let _ = connection.close().await;
    Ok(Some(Source {
        database,
        newest_applied,
        pending,
        may_copy,
    }))
}

async fn connect_maintenance(options: &PgConnectOptions) -> Option<PgConnection> {
    for database in MAINTENANCE_DATABASES {
        if let Ok(connection) =
            PgConnection::connect_with(&options.clone().database(database)).await
        {
            return Some(connection);
        }
    }
    None
}

/// `<database>_before_`, with the database's name shortened on a character boundary so the copy's
/// name, with any migration number, fits in an identifier.
fn copy_prefix(database: &str) -> String {
    /// Room for the migration number after the prefix: the digits of the largest `i64`.
    const MIGRATION_DIGITS: usize = 19;
    let room = MAX_IDENTIFIER_BYTES - COPY_INFIX.len() - MIGRATION_DIGITS;
    let mut end = database.len().min(room);
    while !database.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{COPY_INFIX}", &database[..end])
}

fn copy_failed_message(pending: usize, reason: &str) -> String {
    format!(
        "Could not copy the database before this update applies its migrations ({pending} new): \
         {reason}. Nothing was migrated. Stop every other connection to the database, or free \
         disk space on the PostgreSQL server, and start again. To update without the copy, take \
         a backup (docs/workspace-recovery.md) and set {SETTING}=off."
    )
}

fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn quote_literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}
