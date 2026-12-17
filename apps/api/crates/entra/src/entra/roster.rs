//! The operator-confirmed administrator roster and its exclusions.
//!
//! Discovery never adds to the roster. A member administrator outside it is a difference until an
//! operator adds the account to the roster or excludes it with a reason and an expiry; a roster
//! account that no longer holds a role is a difference until it is removed. Every decision is
//! kept immutably in `entra_roster_decisions` and named by its Activity event.

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::people::{PersonRef, person_sql};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool};
use utoipa::ToSchema;

use super::{Config, rules, valid_guid};
use crate::admin_roster::{self, ExclusionRecord, StateTable, TimedStore, ValidatedChange};

pub use crate::admin_roster::Decision;

/// The Activity event of a roster decision.
pub const CHANGED: &str = "entra_roster_changed";

/// The reason recorded when accounts are carried over once from `OPEN_COMPLIANCE_ENTRA_ACCOUNTS`.
pub const CARRIED_OVER_REASON: &str = "Carried over from the server setting";

/// An administrator the operator accepted outside the roster, until it expires.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = EntraRosterExclusion)]
pub struct RosterExclusion {
    pub object_id: String,
    pub reason: String,
    /// The last day, in UTC, the exclusion covers.
    pub expires_on: NaiveDate,
}

impl ExclusionRecord for RosterExclusion {
    fn account_id(&self) -> &str {
        &self.object_id
    }

    fn reason(&self) -> &str {
        &self.reason
    }

    fn expires_on(&self) -> NaiveDate {
        self.expires_on
    }

    fn from_parts(account_id: String, reason: String, expires_on: NaiveDate) -> Self {
        Self {
            object_id: account_id,
            reason,
            expires_on,
        }
    }
}

impl RosterExclusion {
    pub fn in_force(&self, at: DateTime<Utc>) -> bool {
        admin_roster::is_exclusion_in_force(self.expires_on, at)
    }
}

/// The roster and the exclusions as one run reads them.
pub type Decisions = admin_roster::Decisions<RosterExclusion>;

fn normalize_ids(ids: &[String]) -> Vec<String> {
    admin_roster::normalize_account_ids(ids, valid_guid, true)
}

/// Builds expected-only decisions from a list of account object IDs, normalizing valid GUIDs.
pub fn from_accounts(accounts: &[String]) -> Decisions {
    Decisions::from_expected(normalize_ids(accounts))
}

#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = EntraRosterDecision)]
enum EntraRosterDecisionSchema {
    Expected,
    Excluded,
}

/// One roster entry as the connection screen shows it.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = EntraRosterEntry)]
pub struct Entry {
    pub object_id: String,
    #[schema(required = true)]
    pub display_name: Option<String>,
    #[schema(required = true)]
    pub user_principal_name: Option<String>,
    #[schema(value_type = EntraRosterDecisionSchema)]
    pub decision: Decision,
    #[schema(required = true)]
    pub reason: Option<String>,
    #[schema(required = true)]
    pub expires_on: Option<NaiveDate>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub decided_by: Option<PersonRef>,
    pub decided_at: DateTime<Utc>,
}

/// Takes the workspace's roster lock, creating its state row first.
pub(crate) async fn lock(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    admin_roster::lock_workspace(connection, StateTable::Entra, workspace).await
}

/// Every roster entry of the workspace, ordered by Microsoft Entra object ID.
pub async fn entries(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Entry>, sqlx::Error> {
    sqlx::query_as::<_, Entry>(concat!(
        "SELECT r.object_id, account.display_name, account.user_principal_name, ",
        "r.decision, r.reason, r.expires_on, ",
        person_sql!("r.workspace_id", "r.decided_by_member_id"),
        " AS decided_by, r.decided_at
         FROM entra_admin_roster r
         LEFT JOIN entra_admin_accounts account
           ON (account.workspace_id, account.object_id) = (r.workspace_id, r.object_id)
         WHERE r.workspace_id = $1
         ORDER BY r.object_id"
    ))
    .bind(workspace)
    .fetch_all(connection)
    .await
}

/// Reads the workspace's current roster decisions for one evaluation run directly from
/// `entra_admin_roster` without joining account metadata or member profiles.
pub async fn read(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Decisions, sqlx::Error> {
    TimedStore::Entra.read(connection, workspace).await
}

/// Records one decision, replacing the account's current entry in `entra_admin_roster` and
/// keeping an immutable row in `entra_roster_decisions`; returns the kept decision's ID.
/// Call under [`lock`].
pub async fn decide(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    object_id: &str,
    decision: Decision,
    reason: Option<&str>,
    expires_on: Option<NaiveDate>,
) -> Result<i64, sqlx::Error> {
    TimedStore::Entra
        .decide(
            connection, workspace, member, object_id, decision, reason, expires_on,
        )
        .await
}

/// Removes the account's current entry and keeps the removal decision; returns `None` when the
/// account had no entry to remove. Call under [`lock`].
pub async fn remove(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    object_id: &str,
    reason: Option<&str>,
) -> Result<Option<i64>, sqlx::Error> {
    TimedStore::Entra
        .remove(connection, workspace, member, object_id, reason)
        .await
}

/// Applies a validated timed-roster change under [`lock`], returning `Some(decision_id)` when
/// persisted or `None` when removing an account that had no active entry.
pub(crate) async fn apply(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    object_id: &str,
    change: ValidatedChange<'_>,
) -> Result<Option<i64>, sqlx::Error> {
    TimedStore::Entra
        .apply(connection, workspace, member, object_id, change)
        .await
}

/// Logs a single startup warning if `OPEN_COMPLIANCE_ENTRA_ACCOUNTS` is still set and carries
/// valid accounts over once when the workspace has no Microsoft Entra ID roster yet. Never logs
/// raw setting values, account IDs, UPNs, secrets, or credential paths.
pub async fn apply_legacy_accounts_at_startup(
    pool: &PgPool,
    config: Option<&Config>,
    standalone_legacy_set: bool,
) -> Result<bool, sqlx::Error> {
    match config {
        Some(config) => {
            if !config.legacy_accounts_set() {
                return Ok(false);
            }
            tracing::warn!(
                workspace = %config.workspace,
                "OPEN_COMPLIANCE_ENTRA_ACCOUNTS is no longer read and can be removed; valid accounts are carried over once when a workspace has no Microsoft Entra ID roster. Manage the roster on the Microsoft Entra ID screen."
            );
            let Some(accounts) = config.legacy_accounts() else {
                return Ok(false);
            };
            carry_over_legacy(pool, &config.workspace, accounts).await
        }
        None => {
            if standalone_legacy_set {
                tracing::warn!(
                    "OPEN_COMPLIANCE_ENTRA_ACCOUNTS is no longer read and can be removed."
                );
            }
            Ok(false)
        }
    }
}

/// Carries accounts from the retired `OPEN_COMPLIANCE_ENTRA_ACCOUNTS` server setting into the
/// workspace's roster once when it has no roster or decision history yet. Later starts leave the
/// roster untouched even if operators later clear it.
pub async fn carry_over_legacy(
    pool: &PgPool,
    workspace: &str,
    account_ids: &[String],
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    if let Err(error) =
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(workspace)
            .execute(&mut *tx)
            .await
    {
        // A stale legacy account list must neither revive a company nor block startup.
        if error.as_database_error().and_then(|db| db.constraint()) == Some("platform_retired_id") {
            tx.rollback().await?;
            return Ok(false);
        }
        return Err(error);
    }
    sqlx::query(
        "INSERT INTO entra_roster_state (workspace_id)
         VALUES ($1)
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .execute(&mut *tx)
    .await?;
    let carried_over: bool = sqlx::query_scalar(
        "SELECT carried_over_at IS NOT NULL
         FROM entra_roster_state
         WHERE workspace_id = $1
         FOR UPDATE",
    )
    .bind(workspace)
    .fetch_one(&mut *tx)
    .await?;
    if carried_over {
        tx.commit().await?;
        return Ok(false);
    }
    let has_existing: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM entra_admin_roster WHERE workspace_id = $1)
             OR EXISTS (SELECT 1 FROM entra_roster_decisions WHERE workspace_id = $1)",
    )
    .bind(workspace)
    .fetch_one(&mut *tx)
    .await?;
    let ids = normalize_ids(account_ids);
    if !has_existing && !ids.is_empty() {
        for id in &ids {
            let decided_at: Option<DateTime<Utc>> = sqlx::query_scalar(
                "INSERT INTO entra_admin_roster
                     (workspace_id, object_id, decision, reason, expires_on, decided_by_member_id)
                 VALUES ($1, $2, 'expected', $3, NULL, NULL)
                 ON CONFLICT (workspace_id, object_id) DO NOTHING
                 RETURNING decided_at",
            )
            .bind(workspace)
            .bind(id)
            .bind(CARRIED_OVER_REASON)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(decided_at) = decided_at {
                sqlx::query(
                    "INSERT INTO entra_roster_decisions
                         (workspace_id, object_id, decision, reason, expires_on,
                          decided_by_member_id, decided_at)
                     VALUES ($1, $2, 'expected', $3, NULL, NULL, $4)",
                )
                .bind(workspace)
                .bind(id)
                .bind(CARRIED_OVER_REASON)
                .bind(decided_at)
                .execute(&mut *tx)
                .await?;
            }
        }
        sqlx::query(
            "UPDATE entra_roster_state
             SET carried_over_at = statement_timestamp()
             WHERE workspace_id = $1",
        )
        .bind(workspace)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(true);
    }
    if has_existing {
        sqlx::query(
            "UPDATE entra_roster_state
             SET carried_over_at = statement_timestamp()
             WHERE workspace_id = $1",
        )
        .bind(workspace)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(false)
}

fn normalized_accounts(
    evidence: &rules::Evidence,
) -> (Vec<String>, Vec<Option<String>>, Vec<Option<String>>) {
    let mut by_id: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
    let mut record = |raw_id: &str, name: Option<&str>, upn: Option<&str>| {
        let id = raw_id.trim().to_ascii_lowercase();
        if !valid_guid(&id) {
            return;
        }
        let name = name.map(str::trim).filter(|value| !value.is_empty());
        let upn = upn.map(str::trim).filter(|value| !value.is_empty());
        if name.is_none() && upn.is_none() {
            return;
        }
        let slot = by_id.entry(id).or_insert((None, None));
        if let Some(name) = name {
            slot.0 = Some(name.to_owned());
        }
        if let Some(upn) = upn {
            slot.1 = Some(upn.to_owned());
        }
    };
    for account in &evidence.accounts {
        record(
            &account.object_id,
            account.display_name.as_deref(),
            account.user_principal_name.as_deref(),
        );
    }
    for holder in &evidence.other_holders {
        record(
            &holder.object_id,
            holder.display_name.as_deref(),
            holder.user_principal_name.as_deref(),
        );
    }
    let mut ids = Vec::with_capacity(by_id.len());
    let mut names = Vec::with_capacity(by_id.len());
    let mut upns = Vec::with_capacity(by_id.len());
    for (id, (name, upn)) in by_id {
        ids.push(id);
        names.push(name);
        upns.push(upn);
    }
    (ids, names, upns)
}

/// Keeps the latest observed display name and user principal name for each account read in a run.
pub(crate) async fn record_accounts(
    connection: &mut PgConnection,
    workspace: &str,
    evidence: &rules::Evidence,
) -> Result<(), sqlx::Error> {
    let (ids, names, upns) = normalized_accounts(evidence);
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO entra_admin_accounts
             (workspace_id, object_id, display_name, user_principal_name)
         SELECT $1, read.id, read.display_name, read.upn
         FROM unnest($2::text[], $3::text[], $4::text[]) AS read(id, display_name, upn)
         ON CONFLICT (workspace_id, object_id) DO UPDATE SET
             display_name = COALESCE(EXCLUDED.display_name, entra_admin_accounts.display_name),
             user_principal_name = COALESCE(
                 EXCLUDED.user_principal_name,
                 entra_admin_accounts.user_principal_name
             ),
             read_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(ids)
    .bind(names)
    .bind(upns)
    .execute(connection)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {}
