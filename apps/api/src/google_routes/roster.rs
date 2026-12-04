//! The operator-confirmed administrator roster and what role-assignment discovery found.
//!
//! Discovery never changes the roster. Every administrator it finds outside the roster, and
//! every roster account it no longer finds, is a difference until an operator accepts or
//! excludes it with a reason; coverage is complete only when no difference is open.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use open_compliance_api::google_workspace::admins::{
    self, Administrator, Difference, DifferenceKind,
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use crate::people::{PersonRef, person_sql};

/// The roster with the latest complete discovery, read under the workspace's roster lock.
#[derive(Debug, Default)]
pub(crate) struct Snapshot {
    pub(crate) expected: BTreeSet<String>,
    pub(crate) excluded: BTreeSet<String>,
    /// Discovered after the first complete discovery.
    new_since_baseline: BTreeSet<String>,
    pub(crate) discovered: Option<Vec<Administrator>>,
    pub(crate) discovered_at: Option<DateTime<Utc>>,
    pub(crate) seeded_at: Option<DateTime<Utc>>,
}

impl Snapshot {
    pub(crate) fn expected(&self) -> Vec<String> {
        self.expected.iter().cloned().collect()
    }

    /// Differences against `discovered`, or against the latest complete discovery.
    pub(crate) fn differences(&self, discovered: Option<&[Administrator]>) -> Vec<Difference> {
        let Some(found) = discovered.or(self.discovered.as_deref()) else {
            return Vec::new();
        };
        admins::differences(&self.expected, &self.excluded, found, |id| {
            self.new_since_baseline.contains(id)
        })
    }
}

/// Takes the workspace's roster lock, creating its state row first. Collection and roster
/// decisions take it before they read the roster.
pub(crate) async fn lock(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO google_roster_state (workspace_id) VALUES ($1) ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .execute(&mut *connection)
    .await?;
    sqlx::query("SELECT 1 FROM google_roster_state WHERE workspace_id = $1 FOR UPDATE")
        .bind(workspace)
        .execute(connection)
        .await?;
    Ok(())
}

pub(crate) async fn read(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Snapshot, sqlx::Error> {
    let mut snapshot = Snapshot::default();
    for (user, decision) in sqlx::query_as::<_, (String, String)>(
        "SELECT user_id, decision FROM google_admin_roster WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await?
    {
        if decision == "expected" {
            snapshot.expected.insert(user);
        } else {
            snapshot.excluded.insert(user);
        }
    }
    let state = sqlx::query_as::<
        _,
        (
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            Json<Vec<Administrator>>,
        ),
    >(
        "SELECT seeded_at, discovered_at, administrators FROM google_roster_state
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_optional(&mut *connection)
    .await?;
    if let Some((seeded_at, discovered_at, Json(found))) = state {
        snapshot.seeded_at = seeded_at;
        snapshot.discovered_at = discovered_at;
        snapshot.discovered = discovered_at.map(|_| found);
    }
    snapshot.new_since_baseline = sqlx::query_scalar::<_, String>(
        "SELECT seen.user_id FROM google_admin_discoveries seen
         JOIN google_roster_state state ON state.workspace_id = seen.workspace_id
         WHERE seen.workspace_id = $1 AND seen.first_seen_at > state.baseline_at",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?
    .into_iter()
    .collect();
    Ok(snapshot)
}

/// Records a complete discovery. The first one is the baseline: an administrator first seen
/// after it is new. Call it under [`lock`].
pub(crate) async fn record_discovery(
    connection: &mut PgConnection,
    workspace: &str,
    found: &[Administrator],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE google_roster_state
         SET baseline_at = COALESCE(baseline_at, now()), discovered_at = now(), administrators = $2
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(Json(found))
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO google_admin_discoveries (workspace_id, user_id, first_seen_at)
         SELECT $1, ids.id, now() FROM unnest($2::text[]) AS ids(id)
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(
        found
            .iter()
            .map(|admin| admin.user_id.clone())
            .collect::<Vec<_>>(),
    )
    .execute(connection)
    .await?;
    Ok(())
}

/// Seeds the roster from the retired environment list on the first start after the upgrade and
/// records that it did. Later starts leave the roster alone.
pub(crate) async fn seed_legacy(
    pool: &PgPool,
    workspace: &str,
    user_ids: &[String],
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(workspace)
        .execute(&mut *tx)
        .await?;
    lock(&mut tx, workspace).await?;
    let seeded = sqlx::query_scalar::<_, bool>(
        "SELECT seeded_at IS NOT NULL FROM google_roster_state WHERE workspace_id = $1",
    )
    .bind(workspace)
    .fetch_one(&mut *tx)
    .await?;
    if !seeded {
        sqlx::query(
            "INSERT INTO google_admin_roster (workspace_id, user_id, decision)
             SELECT $1, ids.id, 'expected' FROM unnest($2::text[]) AS ids(id)
             ON CONFLICT DO NOTHING",
        )
        .bind(workspace)
        .bind(user_ids)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE google_roster_state SET seeded_at = statement_timestamp() WHERE workspace_id = $1",
        )
        .bind(workspace)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

/// What an operator decides about one difference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GoogleRosterDecision)]
pub(crate) enum Decision {
    /// Make the roster match Google: add a new or unexpected administrator, drop a removed one.
    Accept,
    /// Keep the account out of the checked population.
    Exclude,
}

/// Applies `decision` to the open difference `difference`. Call it under [`lock`].
pub(crate) async fn decide(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    difference: &Difference,
    decision: Decision,
    reason: &str,
) -> Result<(), sqlx::Error> {
    if difference.kind == DifferenceKind::Removed && decision == Decision::Accept {
        sqlx::query("DELETE FROM google_admin_roster WHERE workspace_id = $1 AND user_id = $2")
            .bind(workspace)
            .bind(&difference.user_id)
            .execute(connection)
            .await?;
        return Ok(());
    }
    let state = match decision {
        Decision::Accept => "expected",
        Decision::Exclude => "excluded",
    };
    sqlx::query(
        "INSERT INTO google_admin_roster
            (workspace_id, user_id, decision, reason, decided_by_member_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, user_id) DO UPDATE SET
            decision = EXCLUDED.decision, reason = EXCLUDED.reason,
            decided_by_member_id = EXCLUDED.decided_by_member_id,
            decided_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(&difference.user_id)
    .bind(state)
    .bind(reason)
    .bind(member)
    .execute(connection)
    .await?;
    Ok(())
}

/// One roster account as operators see it.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleRosterEntry)]
pub(crate) struct Entry {
    pub(crate) user_id: String,
    /// Whether the account is in the checked population or kept out of it.
    pub(crate) excluded: bool,
    pub(crate) decided_at: DateTime<Utc>,
    /// Null for an account the upgrade seeded from the retired environment list.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub(crate) decided_by: Option<PersonRef>,
    #[schema(required = true)]
    pub(crate) reason: Option<String>,
}

pub(crate) async fn entries(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Entry>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT r.user_id, r.decision = 'excluded' AS excluded, r.decided_at, ",
        person_sql!("r.workspace_id", "r.decided_by_member_id"),
        " AS decided_by, r.reason
         FROM google_admin_roster r WHERE r.workspace_id = $1
         ORDER BY r.decision, r.user_id"
    ))
    .bind(workspace)
    .fetch_all(connection)
    .await
}
