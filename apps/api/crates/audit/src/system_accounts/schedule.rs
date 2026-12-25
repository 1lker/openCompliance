//! Reads the accounts of each connected system every day, through the same connections an access
//! review reads, and keeps what changed: an account that is new, one the system blocked, and one it
//! no longer lists. A system that cannot be read keeps its last list, and none of its accounts
//! counts as closed.

use std::time::Duration;

use axum::http::Extensions;
use chrono::{DateTime, Utc};
use open_compliance_connectors::{
    connector_contract::{Provider, schedule::POLL_INTERVAL},
    connector_inventory::accounts::{self, READERS},
};
use open_compliance_core::{canonical_json::sha256_hex, installation_identity};
use sqlx::PgConnection;

use super::{PERSON_ACCOUNT, history, reach::RoleReach};
use crate::{
    AppError, AppState,
    access::DEMO_WORKSPACE,
    access_reviews::live::{Connections, Snapshot, Source},
    errors::{database_input, database_unavailable},
};

/// How long after a complete read a system is read again.
const READ_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// How long after a failed read a system is tried again.
const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);

/// How often the history of a system that is not connected is looked through for what is too old.
const TIDY_EVERY: Duration = Duration::from_secs(60 * 60);

/// How long one server has a system to itself. Longer than an access review source may take.
const LEASE: Duration = Duration::from_secs(10 * 60);

/// Reads every system that is due, at each look. `extensions` holds the server's connector
/// configurations.
pub async fn run(state: AppState, registry: accounts::Registry, extensions: Extensions) {
    let connections = Connections::of(registry, &extensions);
    let mut tick = tokio::time::interval(POLL_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(error) = read_due(&state, &connections, None).await {
            tracing::warn!(
                ?error,
                "The accounts of connected systems could not be read on schedule"
            );
        }
    }
}

/// One pass of [`run`], in one workspace when it is given. One system that fails does not hold back
/// the others.
pub async fn read_due(
    state: &AppState,
    connections: &Connections,
    workspace: Option<&str>,
) -> Result<(), AppError> {
    let workspaces: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM workspaces WHERE id <> $1 AND ($2::text IS NULL OR id = $2) ORDER BY id",
    )
    .bind(DEMO_WORKSPACE)
    .bind(workspace)
    .fetch_all(&state.pool)
    .await
    .map_err(database_unavailable)?;
    for workspace in &workspaces {
        for &provider in READERS {
            if let Err(error) = read_one(state, connections, workspace, provider).await {
                tracing::warn!(
                    ?error,
                    source = provider.as_str(),
                    "The accounts of a connected system could not be kept"
                );
            }
        }
    }
    Ok(())
}

/// What a reader was opened for.
#[derive(PartialEq)]
pub(crate) struct Connection {
    /// The digest of what it reads, such as the organization, since it was last disconnected or
    /// its settings last came to name an account that may be another one.
    pub(crate) scope: String,
    /// The digest of the scope and of everything else an administrator can change, such as the secret.
    digest: String,
    /// The AWS accounts it reads: its own and those an administrator added.
    aws_accounts: Vec<String>,
}

pub(crate) async fn connection(
    db: &mut PgConnection,
    state: &AppState,
    connections: &Connections,
    workspace: &str,
    provider: Provider,
    reader: &accounts::Reader,
) -> Result<Connection, sqlx::Error> {
    let account = connections.account(state, provider);
    let mut aws_accounts: Vec<String> = if provider == Provider::Aws {
        sqlx::query_scalar(
            "SELECT account_id FROM aws_accounts
             WHERE workspace_id = $1 AND removed_at IS NULL ORDER BY account_id",
        )
        .bind(workspace)
        .fetch_all(&mut *db)
        .await?
    } else {
        Vec::new()
    };
    let generation: Option<i64> = sqlx::query_scalar(
        "SELECT connection_generation FROM connector_inventory
         WHERE (workspace_id, provider) = ($1, $2)",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .fetch_optional(db)
    .await?;
    let scope = serde_json::json!([reader.scope(), account, generation.unwrap_or_default()]);
    let whole = serde_json::json!([scope, reader.connection(), aws_accounts]);
    // The example names no account.
    if !account.is_empty() {
        aws_accounts.push(account);
    }
    Ok(Connection {
        scope: sha256_hex(scope.to_string().as_bytes()),
        digest: sha256_hex(whole.to_string().as_bytes()),
        aws_accounts,
    })
}

async fn read_one(
    state: &AppState,
    connections: &Connections,
    workspace: &str,
    provider: Provider,
) -> Result<(), AppError> {
    let mut tx = state.pool.begin().await.map_err(database_unavailable)?;
    if installation_identity::is_paused_held(&mut tx)
        .await
        .map_err(database_unavailable)?
    {
        return Ok(());
    }
    let reader = match connections
        .source(&mut tx, state, workspace, provider)
        .await
        .map_err(database_unavailable)?
    {
        Source::Connected(reader) => reader,
        Source::NotConnected => {
            // Most looks find nothing to remove, and leave the history alone.
            let has_work = sqlx::query(
                "UPDATE system_account_sources source
                 SET next_read_at = statement_timestamp() + make_interval(secs => $3)
                 WHERE (workspace_id, provider) = ($1, $2)
                   AND (next_read_at <= statement_timestamp() OR EXISTS (
                       SELECT 1 FROM system_accounts account
                       WHERE (account.workspace_id, account.provider)
                             = (source.workspace_id, source.provider)
                         AND (account.superseded_at IS NOT NULL
                              OR account.erased_person_id IS NOT NULL)))",
            )
            .bind(workspace)
            .bind(provider.as_str())
            .bind(TIDY_EVERY.as_secs_f64())
            .execute(&mut *tx)
            .await
            .map_err(database_unavailable)?
            .rows_affected()
                > 0;
            if has_work {
                remove_dropped(&mut tx, workspace, provider, None).await?;
            }
            return tx.commit().await.map_err(database_unavailable);
        }
        Source::Unreadable => {
            fail(&mut tx, workspace, provider, None).await?;
            return tx.commit().await.map_err(database_unavailable);
        }
    };
    let connection = connection(&mut tx, state, connections, workspace, provider, &reader)
        .await
        .map_err(database_unavailable)?;
    let collected_at = reader
        .recorded()
        .then_some(reader.source.collected_at)
        .flatten();
    // A list a connector's own run collected is taken over as soon as there is a newer one.
    let claimed: Option<bool> = sqlx::query_scalar(
        "INSERT INTO system_account_sources AS source
             (workspace_id, provider, attempted_connection, next_read_at)
         VALUES ($1, $2, $3, statement_timestamp() + make_interval(secs => $4))
         ON CONFLICT (workspace_id, provider) DO UPDATE
         SET attempted_connection = $3, attempted_at = statement_timestamp(),
             next_read_at = statement_timestamp() + make_interval(secs => $4)
         WHERE source.next_read_at <= statement_timestamp()
            OR source.attempted_connection <> $3
            OR (NOT source.failed AND source.read_at < $5)
         RETURNING true",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(&connection.digest)
    .bind(LEASE.as_secs_f64())
    .bind(collected_at)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_input)?;
    tx.commit().await.map_err(database_unavailable)?;
    if claimed.is_none() {
        return Ok(());
    }

    // The accounts are read with no transaction open.
    let keys = [provider.as_str().to_owned()];
    let (mut read, mut failed) = connections.fetch(state, workspace, &keys).await?;
    let mut tx = state.pool.begin().await.map_err(database_unavailable)?;
    match read.pop() {
        Some(snapshot) if failed.is_empty() => {
            snapshot.check(&mut tx, workspace, &mut failed).await?;
            // Someone may have reconnected or changed the accounts since the claim. The next look
            // reads the new connection then.
            let read_through = self::connection(
                &mut tx,
                state,
                connections,
                workspace,
                provider,
                &snapshot.reader,
            )
            .await
            .map_err(database_unavailable)?;
            if read_through != connection {
                return Ok(());
            }
            if failed.is_empty() {
                keep(&mut tx, workspace, provider, &connection, snapshot).await?;
            } else {
                fail(&mut tx, workspace, provider, Some(&connection.digest)).await?;
            }
        }
        _ => fail(&mut tx, workspace, provider, Some(&connection.digest)).await?,
    }
    tx.commit().await.map_err(database_unavailable)
}

/// Records that a system could not be read, unless its connection changed in the meantime.
async fn fail(
    db: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    connection: Option<&str>,
) -> Result<(), AppError> {
    sqlx::query(
        "UPDATE system_account_sources
         SET failed = true, next_read_at = statement_timestamp() + make_interval(secs => $4)
         WHERE (workspace_id, provider) = ($1, $2)
           AND attempted_connection = COALESCE($3, attempted_connection)",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(connection)
    .bind(RETRY_AFTER.as_secs_f64())
    .execute(db)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

/// Brings the kept list in line with a complete one. An account missing from it lost its access
/// between the two reads, but only when both read the same scope: otherwise the new list says nothing
/// about the accounts of the earlier one, and they are superseded. A list that names no account of
/// the earlier one could come from anywhere, so it closes nothing either, except from Google Cloud and
/// Azure, whose scope names the projects or subscriptions that were read. While somebody may hold a role
/// that the list does not show, a missing account stays as it is: no longer listed, but not closed. A
/// missing group of Azure goes: its members are listed one by one now, or it holds no role any more.
async fn keep(
    db: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    connection: &Connection,
    snapshot: Snapshot,
) -> Result<(), AppError> {
    let current: Option<(bool, bool)> = sqlx::query_as(
        "SELECT scope IS NOT DISTINCT FROM $5, COALESCE(read_at > $4, false)
         FROM system_account_sources
         WHERE (workspace_id, provider) = ($1, $2) AND attempted_connection = $3
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(&connection.digest)
    .bind(snapshot.fetched_at)
    .bind(&connection.scope)
    .fetch_optional(&mut *db)
    .await
    .map_err(database_unavailable)?;
    let Some((same_scope, false)) = current else {
        return Ok(());
    };
    let can_close =
        snapshot.reader.reads_above() && !snapshot.rows.iter().any(|row| row.members_unnamed);
    let linked = snapshot.linked(&mut *db, workspace).await?;
    let reach: Vec<&str> = snapshot
        .rows
        .iter()
        .map(|row| RoleReach::of(provider, &row.roles).as_str())
        .collect();
    sqlx::query(
        "INSERT INTO system_accounts AS kept
             (workspace_id, provider, account_key, account, user_name, display_name, email, roles, reach, mfa,
              last_activity, linked_members, first_listed_at, last_listed_at, blocked)
         SELECT DISTINCT ON (COALESCE(listed.subject, listed.account))
                $1, $2, COALESCE(listed.subject, listed.account), listed.account,
                listed.user_name, listed.display_name, listed.email, COALESCE(listed.roles, '{}'), listed.reach,
                listed.mfa, listed.last_activity,
                ARRAY(SELECT jsonb_array_elements_text($5::jsonb -> listed.account)),
                $3, $3, listed.blocked
         FROM ROWS FROM (
                  jsonb_to_recordset($4) AS (subject text, account text, user_name text, display_name text,
                      email text, roles text[], mfa boolean, last_activity timestamptz,
                      blocked boolean),
                  unnest($6::text[])
              ) AS listed(subject, account, user_name, display_name, email, roles, mfa, last_activity,
                          blocked, reach)
         ORDER BY COALESCE(listed.subject, listed.account), listed.account
         ON CONFLICT (workspace_id, provider, account_key) DO UPDATE
         SET account = excluded.account, user_name = excluded.user_name, display_name = excluded.display_name,
             email = excluded.email, roles = excluded.roles, reach = excluded.reach,
             mfa = excluded.mfa, last_activity = excluded.last_activity,
             linked_members = excluded.linked_members, last_listed_at = excluded.last_listed_at,
             blocked = excluded.blocked,
             blocked_at = CASE WHEN NOT excluded.blocked THEN NULL
                               WHEN kept.blocked THEN kept.blocked_at
                               ELSE excluded.last_listed_at END,
             closed_at = NULL, superseded_at = NULL",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(snapshot.fetched_at)
    .bind(sqlx::types::Json(&snapshot.rows))
    .bind(sqlx::types::Json(&linked))
    .bind(&reach)
    .execute(&mut *db)
    .await
    .map_err(database_input)?;
    sqlx::query(
        "UPDATE system_accounts SET superseded_at = $3
         WHERE (workspace_id, provider) = ($1, $2) AND closed_at IS NULL AND last_listed_at < $3
           AND (NOT $4
                OR ($2 = 'aws' AND position('/' IN account_key) > 0
                    AND split_part(account_key, '/', 1) <> ALL ($5))
                OR ($2 = 'azure' AND starts_with(account, 'group:'))
                OR ($2 NOT IN ('google_cloud', 'azure') AND NOT EXISTS (
                    SELECT 1 FROM system_accounts still
                    WHERE (still.workspace_id, still.provider) = ($1, $2)
                      AND still.last_listed_at = $3 AND still.first_listed_at < $3)))",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(snapshot.fetched_at)
    .bind(same_scope)
    .bind(&connection.aws_accounts)
    .execute(&mut *db)
    .await
    .map_err(database_unavailable)?;
    sqlx::query(
        "UPDATE system_accounts SET closed_at = $3
         WHERE (workspace_id, provider) = ($1, $2) AND closed_at IS NULL AND superseded_at IS NULL
           AND last_listed_at < $3 AND $4",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(snapshot.fetched_at)
    .bind(can_close)
    .execute(&mut *db)
    .await
    .map_err(database_unavailable)?;
    history::record(
        &mut *db,
        workspace,
        provider,
        &connection.scope,
        &connection.aws_accounts,
        snapshot.fetched_at,
    )
    .await?;
    remove_dropped(&mut *db, workspace, provider, Some(snapshot.fetched_at)).await?;
    sqlx::query(
        "UPDATE system_account_sources
         SET scope = $3, read_at = $4, failed = false,
             next_read_at = statement_timestamp() + make_interval(secs => $5)
         WHERE (workspace_id, provider) = ($1, $2)",
    )
    .bind(workspace)
    .bind(provider.as_str())
    .bind(&connection.scope)
    .bind(snapshot.fetched_at)
    .bind(READ_EVERY.as_secs_f64())
    .execute(db)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

/// Removes the superseded accounts, and those an erasure marked while their system still listed them
/// once it no longer does, as of `read_at`, or is no longer connected (`None`). Somebody who works here again, or to whom the
/// account was given since, keeps a marked one. An open legal hold keeps either until a look after
/// its release.
async fn remove_dropped(
    db: &mut PgConnection,
    workspace: &str,
    provider: Provider,
    read_at: Option<DateTime<Utc>>,
) -> Result<(), AppError> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE system_accounts account SET erased_person_id = NULL
         WHERE (account.workspace_id, account.provider) = ($1, $2)
           AND account.erased_person_id IS NOT NULL AND EXISTS (
               SELECT 1 FROM policy_directory_people person
               WHERE person.workspace_id = account.workspace_id AND person.active
                 AND (person.id = account.erased_person_id OR {PERSON_ACCOUNT}))"
    )))
    .bind(workspace)
    .bind(provider.as_str())
    .execute(&mut *db)
    .await
    .map_err(database_unavailable)?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DELETE FROM system_accounts account
         WHERE (account.workspace_id, account.provider) = ($1, $2)
           AND (account.superseded_at IS NOT NULL
                OR (account.erased_person_id IS NOT NULL
                    AND COALESCE(account.last_listed_at < $3, true)))
           AND NOT EXISTS (
               SELECT 1 FROM evidence_legal_holds hold
               WHERE hold.workspace_id = account.workspace_id
                 AND hold.evidence_class = 'people_records' AND hold.released_at IS NULL
                 AND (hold.record_id IS NULL OR EXISTS (
                     SELECT 1 FROM policy_directory_people person
                     WHERE person.workspace_id = account.workspace_id
                       AND hold.record_id IN ('person:' || person.id, 'member:' || person.member_id)
                       AND (person.id = account.erased_person_id OR {PERSON_ACCOUNT}))))"
    )))
    .bind(workspace)
    .bind(provider.as_str())
    .bind(read_at)
    .execute(&mut *db)
    .await
    .map_err(database_unavailable)?;
    history::tidy(db, workspace, provider).await
}
