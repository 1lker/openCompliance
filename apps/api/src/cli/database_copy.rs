//! A copy of the database on the same PostgreSQL server, taken just before an update applies new
//! migrations. Migrations only go forward, so the copy is how an update that failed, or that the
//! operator does not want, is undone: stop the app, rename the databases and start the previous
//! version (docs/workspace-recovery.md). It is not a backup: it lives on the same server and
//! holds no evidence files.
//!
//! The copy is named `<database>_before_<migration>`, after the newest migration the database had
//! applied. Its comment names the database it came from and, until the update finishes, the
//! migration the update was going to. Only databases whose comment names this database are ever
//! reused or dropped.
//!
//! - sqlx commits each migration on its own, so an update that fails part way leaves a
//!   half-updated database. The next start finds the unfinished copy, sees that the database has
//!   moved past it but not reached the update's target, and keeps it.
//! - Any other copy is dropped before a new one is made, so the server holds the database and one
//!   copy, never two.
//! - The copy is made under a reserved name (`<database>_before_partial`), labelled, emptied of
//!   sign-in state as backups are, and only then renamed: a start that dies on the way leaves the
//!   reserved name, which the next start drops.
//! - One advisory lock, held until the migrations end, keeps two servers starting at once from
//!   copying a database the other is migrating.

use std::{collections::HashSet, io, time::Duration};

use open_compliance_core::{config, release};
// Database names cannot be bound as parameters: every name below goes through `quote_identifier`
// and every comment through `quote_literal`, which is what `AssertSqlSafe` vouches for.
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool, postgres::PgConnectOptions};

/// Turns the copy off with `off`. It is on when unset.
pub(crate) const SETTING: &str = "OPEN_COMPLIANCE_COPY_BEFORE_MIGRATIONS";

/// Between the database's name and the migration in a copy's name.
const COPY_INFIX: &str = "_before_";

/// The name a copy has while it is made, after the prefix: never a migration number.
const PARTIAL: &str = "partial";

/// PostgreSQL's longest identifier in bytes (`NAMEDATALEN` - 1); a longer name would be cut.
const MAX_IDENTIFIER_BYTES: usize = 63;

/// Databases every PostgreSQL server has. `CREATE DATABASE … TEMPLATE` refuses while anyone,
/// this process included, is connected to the database it copies, so the copy is made from here.
const MAINTENANCE_DATABASES: [&str; 2] = ["postgres", "template1"];

/// The advisory lock that one start holds from finding the copies until its migrations end.
const COPY_LOCK: i64 = 0x004f_435f_434f_5059;

/// How often a copy refused because someone else is connected to the database is tried again.
/// PostgreSQL itself waits five seconds before each refusal, so this waits about a minute.
const BUSY_ATTEMPTS: u32 = 6;
/// The pause between two of those attempts.
const BUSY_PAUSE: Duration = Duration::from_secs(5);

/// The first PostgreSQL release (15) whose `CREATE DATABASE` can copy files instead of writing
/// the whole database to the write-ahead log.
const FILE_COPY_SINCE: i32 = 150_000;

/// Sign-in state a backup leaves out (`scripts/workspace-recovery.sh`), emptied in the copy too:
/// after an undo, a session revoked since the update must not work again.
const SIGN_IN_TABLES: [&str; 11] = [
    "access_codes",
    "sign_in_challenges",
    "passkey_registrations",
    "passkey_sign_ins",
    "password_resets",
    "provider_sign_ins",
    "sessions",
    "embed_links",
    "oidc_login_attempts",
    "identity_invitations",
    "first_setup_token",
];

/// SQLSTATE `object_in_use`: someone is connected to the database being copied.
const OBJECT_IN_USE: &str = "55006";
/// SQLSTATE `disk_full`.
const DISK_FULL: &str = "53100";
/// SQLSTATE `duplicate_database`.
const DUPLICATE_DATABASE: &str = "42P04";

/// Whether to copy, from [`SETTING`]'s value. Any other word is refused, so a mistyped "off"
/// stops the server instead of updating without the copy the operator expects, or the other way.
pub(crate) fn enabled(value: Option<&str>) -> io::Result<bool> {
    match value.map(|raw| raw.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "on" | "true" | "1") => Ok(true),
        Some("off" | "false" | "0") => Ok(false),
        Some(_) => Err(config::invalid_setting(SETTING, "must be on or off")),
    }
}

/// The copy this start made or kept. It holds the maintenance connection, and with it the
/// advisory lock, until the migrations have ended.
pub(crate) struct Kept {
    maintenance: PgConnection,
    name: String,
    /// The copy's comment once its update has finished.
    finished: String,
}

/// What the app's own database says before anything is migrated.
struct Source {
    database: String,
    newest_applied: i64,
    pending: usize,
    may_copy: bool,
    server_version: i32,
    /// When a release last started on the database (`release_history`), in microseconds since
    /// 1970, or 0 when none is recorded. An unfinished copy remembers it, so that a copy is
    /// resumed only while no start has succeeded since the failed update.
    last_start: i64,
}

/// One of this database's copies, as its name and comment describe it.
struct OwnCopy {
    name: String,
    migration: i64,
    /// The migration its update was going to, while that update has not finished.
    unfinished_target: Option<i64>,
    /// `Source::last_start` when the unfinished copy was made.
    last_start: Option<i64>,
}

/// Copies the database when it has applied migrations before and this build has migrations it has
/// not: an update, never a new install. A role that may not copy the database and a server whose
/// maintenance databases cannot be reached are told in the log, and the update goes on. Any other
/// failure stops the start before anything is migrated, and says how to go on.
pub(crate) async fn before_migrations(
    options: &PgConnectOptions,
    known: &[i64],
) -> io::Result<Option<Kept>> {
    if !enabled(config::environment(SETTING).as_deref())? {
        return Ok(None);
    }
    if read_source(options, known).await?.is_none() {
        return Ok(None);
    }
    let Some(mut maintenance) = connect_maintenance(options).await else {
        tracing::warn!(
            "Applying new migrations without a copy of the database: neither the postgres nor \
             the template1 database could be reached to make it"
        );
        return Ok(None);
    };
    let unreadable = || io::Error::other("Could not read the databases on the PostgreSQL server");
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(COPY_LOCK)
        .execute(&mut maintenance)
        .await
        .map_err(|_| unreadable())?;
    // Read again under the lock: another server may have migrated the database meanwhile.
    let Some(source) = read_source(options, known).await? else {
        let _ = maintenance.close().await;
        return Ok(None);
    };
    if !source.may_copy {
        tracing::warn!(
            pending = source.pending,
            "Applying new migrations without a copy of the database: this database role may not \
             create a copy of it. Take a backup or a snapshot before updates \
             (docs/workspace-recovery.md)"
        );
        let _ = maintenance.close().await;
        return Ok(None);
    }
    let target = known.iter().copied().max().unwrap_or(source.newest_applied);
    let prefix = copy_prefix(&source.database);
    let tag = owner_tag(&source.database);
    let copies = own_copies(&mut maintenance, &prefix, &tag)
        .await
        .map_err(|_| unreadable())?;
    // An update that failed: the database is short of its target and no release has started on
    // it since, so nothing has served it since the copy was made (a restart loop resumes the copy
    // instead of copying again). A start that succeeded in between (pinning back to an older
    // release) means the copy no longer shows the database as it was before this update.
    let resumed = copies
        .iter()
        .filter(|copy| {
            copy.last_start == Some(source.last_start)
                && copy.unfinished_target.is_some_and(|until| {
                    copy.migration <= source.newest_applied && source.newest_applied < until
                })
        })
        .min_by_key(|copy| copy.migration)
        .map(|copy| copy.name.clone());
    for copy in copies
        .iter()
        .filter(|copy| Some(&copy.name) != resumed.as_ref())
    {
        drop_database(&mut maintenance, &copy.name).await;
    }
    if let Some(name) = resumed {
        tracing::info!(copy = %name, "Keeping the copy of the database an unfinished update made");
        let finished = finished_comment(&mut maintenance, &name)
            .await
            .map_err(|_| unreadable())?;
        return Ok(Some(Kept {
            maintenance,
            name,
            finished,
        }));
    }
    let name = format!("{prefix}{}", source.newest_applied);
    let finished = format!(
        "{tag}{}, before release {} updated it",
        source.newest_applied,
        release::release()
    );
    let unfinished = format!(
        "{finished}; update to migration {target} not finished; last start {}",
        source.last_start
    );
    match make_copy(
        &mut maintenance,
        options,
        &source,
        &prefix,
        &name,
        &unfinished,
    )
    .await
    {
        Ok(()) => Ok(Some(Kept {
            maintenance,
            name,
            finished,
        })),
        Err(problem) => {
            drop_database(&mut maintenance, &format!("{prefix}{PARTIAL}")).await;
            let _ = maintenance.close().await;
            Err(io::Error::other(problem.message(&name, source.pending)))
        }
    }
}

/// The newest copy of the pool's database that a build knowing migrations up to `known` can start on.
pub(crate) async fn usable_by(pool: &PgPool, known: i64) -> Option<String> {
    let mut connection = pool.acquire().await.ok()?;
    let database = sqlx::query_scalar::<_, String>("SELECT current_database()::text")
        .fetch_one(&mut *connection)
        .await
        .ok()?;
    own_copies(
        &mut connection,
        &copy_prefix(&database),
        &owner_tag(&database),
    )
    .await
    .ok()?
    .into_iter()
    .filter(|copy| copy.migration <= known)
    .max_by_key(|copy| copy.migration)
    .map(|copy| copy.name)
}

impl Kept {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Marks the copy finished once the migrations have applied, and lets the next start go.
    pub(crate) async fn finish(mut self) {
        if set_comment(&mut self.maintenance, &self.name, &self.finished)
            .await
            .is_err()
        {
            tracing::warn!(
                copy = %self.name,
                "Could not mark the copy of the database as finished: the next update replaces it \
                 once the database has reached this update's migrations"
            );
        } else {
            tracing::info!(
                copy = %self.name,
                "The database as it was before this update is kept as a copy on the same server"
            );
        }
        let _ = self.maintenance.close().await;
    }
}

/// Why a copy could not be made, for the message that stops the start.
enum CopyProblem {
    Busy,
    DiskFull,
    NameTaken,
    OldCopyInUse,
    Other(String),
}

impl CopyProblem {
    fn of(error: &sqlx::Error) -> Self {
        let Some(database) = error.as_database_error() else {
            return Self::Other("the server did not answer".to_owned());
        };
        match database.code().as_deref() {
            Some(OBJECT_IN_USE) => Self::Busy,
            Some(DISK_FULL) => Self::DiskFull,
            Some(DUPLICATE_DATABASE) => Self::NameTaken,
            _ => Self::Other(database.message().to_owned()),
        }
    }

    fn message(&self, name: &str, pending: usize) -> String {
        let reason = match self {
            Self::Busy => "another connection to the database stayed open for a minute (a psql \
                           session, a backup, a connection pooler or another server of this app). \
                           Close it and start again; with more than one server, turn the copy \
                           off"
            .to_owned(),
            Self::DiskFull => "the PostgreSQL server has no room for a copy of the database. \
                               Free disk space and start again"
                .to_owned(),
            Self::NameTaken => format!(
                "a database named {name} already exists, and it is not a copy this app made. \
                 Rename or drop it, and start again"
            ),
            Self::OldCopyInUse => format!(
                "an earlier copy named {name} could not be dropped, most likely because a \
                 connection to it is open. Close the connections to {name} and start again"
            ),
            Self::Other(reason) => format!("{reason}. Start again once that is fixed"),
        };
        format!(
            "Could not copy the database before this update applies its migrations ({pending} \
             new): {reason}. Nothing was migrated. To update without the copy, take a backup \
             (docs/workspace-recovery.md) and set {SETTING}=off."
        )
    }
}

/// Makes the copy under the reserved name, labels it, keeps it from other roles, empties its
/// sign-in state and gives it its name. Whatever is left under the reserved name on failure is
/// dropped by the caller.
async fn make_copy(
    maintenance: &mut PgConnection,
    options: &PgConnectOptions,
    source: &Source,
    prefix: &str,
    name: &str,
    unfinished: &str,
) -> Result<(), CopyProblem> {
    let partial = format!("{prefix}{PARTIAL}");
    drop_database(maintenance, &partial).await;
    let taken = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)",
    )
    .bind(name)
    .fetch_one(&mut *maintenance)
    .await
    .map_err(|error| CopyProblem::of(&error))?;
    if taken {
        let ours = sqlx::query_scalar::<_, bool>(
            "SELECT left(coalesce(shobj_description(oid, 'pg_database'), ''), length($2)) = $2
             FROM pg_database WHERE datname = $1",
        )
        .bind(name)
        .bind(owner_tag(&source.database))
        .fetch_one(&mut *maintenance)
        .await
        .unwrap_or(false);
        return Err(if ours {
            CopyProblem::OldCopyInUse
        } else {
            CopyProblem::NameTaken
        });
    }
    tracing::info!(
        copy = %name,
        pending = source.pending,
        "Copying the database before applying new migrations"
    );
    let strategy = if source.server_version >= FILE_COPY_SINCE {
        " STRATEGY = FILE_COPY"
    } else {
        ""
    };
    let create = format!(
        "CREATE DATABASE {} TEMPLATE {}{strategy}",
        quote_identifier(&partial),
        quote_identifier(&source.database)
    );
    let mut attempt = 1;
    loop {
        match sqlx::raw_sql(AssertSqlSafe(create.clone()))
            .execute(&mut *maintenance)
            .await
        {
            Ok(_) => break,
            Err(error) => match CopyProblem::of(&error) {
                CopyProblem::Busy if attempt < BUSY_ATTEMPTS => {
                    tracing::info!(
                        attempt,
                        "Another connection to the database is open; waiting to copy it"
                    );
                    attempt += 1;
                    tokio::time::sleep(BUSY_PAUSE).await;
                }
                problem => return Err(problem),
            },
        }
    }
    set_comment(maintenance, &partial, unfinished)
        .await
        .map_err(|error| CopyProblem::of(&error))?;
    let revoke = format!(
        "REVOKE CONNECT, TEMPORARY ON DATABASE {} FROM PUBLIC",
        quote_identifier(&partial)
    );
    sqlx::raw_sql(AssertSqlSafe(revoke))
        .execute(&mut *maintenance)
        .await
        .map_err(|error| CopyProblem::of(&error))?;
    empty_sign_in_state(options, &partial)
        .await
        .map_err(|error| CopyProblem::of(&error))?;
    let rename = format!(
        "ALTER DATABASE {} RENAME TO {}",
        quote_identifier(&partial),
        quote_identifier(name)
    );
    sqlx::raw_sql(AssertSqlSafe(rename))
        .execute(&mut *maintenance)
        .await
        .map_err(|error| CopyProblem::of(&error))?;
    Ok(())
}

/// Empties, in the copy, the sign-in tables its schema has.
async fn empty_sign_in_state(options: &PgConnectOptions, copy: &str) -> Result<(), sqlx::Error> {
    let mut connection = PgConnection::connect_with(&options.clone().database(copy)).await?;
    let mut transaction = connection.begin().await?;
    for table in SIGN_IN_TABLES {
        let present = sqlx::query_scalar::<_, bool>("SELECT to_regclass($1) IS NOT NULL")
            .bind(format!("public.{table}"))
            .fetch_one(&mut *transaction)
            .await?;
        if present {
            sqlx::raw_sql(AssertSqlSafe(format!(
                "DELETE FROM public.{}",
                quote_identifier(table)
            )))
            .execute(&mut *transaction)
            .await?;
        }
    }
    transaction.commit().await?;
    connection.close().await
}

/// Every copy of the source database: `<prefix><digits>` with a comment that names it.
async fn own_copies(
    maintenance: &mut PgConnection,
    prefix: &str,
    tag: &str,
) -> Result<Vec<OwnCopy>, sqlx::Error> {
    let rows = sqlx::query_as::<_, (String, i64, Option<i64>, Option<i64>)>(
        "SELECT datname::text, substr(datname, length($1) + 1)::bigint,
                substring(shobj_description(oid, 'pg_database')
                          FROM '; update to migration ([0-9]{1,18}) not finished; last start [0-9]{1,18}$')::bigint,
                substring(shobj_description(oid, 'pg_database')
                          FROM '; update to migration [0-9]{1,18} not finished; last start ([0-9]{1,18})$')::bigint
         FROM pg_database
         WHERE left(datname, length($1)) = $1 AND substr(datname, length($1) + 1) ~ '^[0-9]{1,18}$'
           AND left(coalesce(shobj_description(oid, 'pg_database'), ''), length($2)) = $2",
    )
    .bind(prefix)
    .bind(tag)
    .fetch_all(maintenance)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(name, migration, unfinished_target, last_start)| OwnCopy {
            name,
            migration,
            unfinished_target,
            last_start,
        })
        .collect())
}

/// A resumed copy's comment without its unfinished note.
async fn finished_comment(
    maintenance: &mut PgConnection,
    name: &str,
) -> Result<String, sqlx::Error> {
    sqlx::query_scalar::<_, String>(
        "SELECT regexp_replace(shobj_description(oid, 'pg_database'),
                               '; update to migration [0-9]+ not finished; last start [0-9]+$', '')
         FROM pg_database WHERE datname = $1",
    )
    .bind(name)
    .fetch_one(maintenance)
    .await
}

/// The start of the comment that marks a copy of `database`.
fn owner_tag(database: &str) -> String {
    format!("Open Compliance copy of {database} at migration ")
}

async fn drop_database(maintenance: &mut PgConnection, name: &str) {
    let drop = format!("DROP DATABASE IF EXISTS {}", quote_identifier(name));
    match sqlx::raw_sql(AssertSqlSafe(drop))
        .execute(maintenance)
        .await
    {
        Ok(_) => {}
        Err(_) => tracing::warn!(copy = %name, "Could not drop an older copy of the database"),
    }
}

async fn set_comment(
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
    // Copying needs CREATEDB and, unless superuser, the rights of the database's owner.
    let (database, may_copy, server_version) = sqlx::query_as::<_, (String, bool, i32)>(
        "SELECT d.datname::text,
                r.rolsuper OR (r.rolcreatedb AND pg_has_role(current_user, d.datdba, 'USAGE')),
                current_setting('server_version_num')::int
         FROM pg_database d, pg_roles r
         WHERE d.datname = current_database() AND r.rolname = current_user",
    )
    .fetch_one(&mut connection)
    .await
    .map_err(|_| unreadable())?;
    // A database from before migration 0258 has no history; any error reads as no start recorded.
    let last_start = sqlx::query_scalar::<_, i64>(
        "SELECT coalesce((extract(epoch FROM max(last_started_at)) * 1000000)::bigint, 0)
         FROM release_history",
    )
    .fetch_one(&mut connection)
    .await
    .unwrap_or(0);
    let _ = connection.close().await;
    Ok(Some(Source {
        database,
        newest_applied,
        pending,
        may_copy,
        server_version,
        last_start,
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

fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn quote_literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}
