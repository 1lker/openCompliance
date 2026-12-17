//! The operator-confirmed administrator roster and what role-assignment discovery found.
//!
//! Discovery never adds to the roster. Every administrator it finds outside the roster, and
//! every roster account it no longer finds, is a difference until an operator accepts or
//! excludes it with a reason; coverage is complete only when no difference is open. An exclusion
//! covers the roles the account held when it was decided, and every decision is kept.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use open_compliance_google_workspace::{
    AccountObservation,
    admins::{self, Administrator, Difference, DifferenceKind, Roles},
};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, PgPool, types::Json};
use utoipa::ToSchema;

use crate::{
    admin_roster::{self, StateTable},
    people::{PersonRef, person_sql},
};

/// The roster with the latest complete discovery, read under the workspace's roster lock.
#[derive(Debug, Default)]
pub(crate) struct Snapshot {
    pub(crate) expected: BTreeSet<String>,
    /// Excluded accounts and the roles each exclusion still covers.
    pub(crate) excluded: BTreeMap<String, Roles>,
    /// Accounts an operator removed from the roster; one found again is new.
    removed: BTreeSet<String>,
    /// Discovered after the first complete discovery.
    new_since_baseline: BTreeSet<String>,
    /// On an upgraded install, the accounts the first complete discovery found.
    found_at_upgrade: BTreeSet<String>,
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
            self.new_since_baseline.contains(id) || self.removed.contains(id)
        })
    }

    /// Why a new difference is new; `None` for a removed or unexpected one.
    pub(crate) fn cause(&self, difference: &Difference) -> Option<NewCause> {
        if difference.kind != DifferenceKind::New {
            return None;
        }
        let id = difference.user_id.as_str();
        Some(match self.excluded.get(id) {
            Some(roles) if *roles != Roles::default() => NewCause::RolesChanged,
            Some(_) => NewCause::Returned,
            None if self.removed.contains(id) => NewCause::Returned,
            None if self.found_at_upgrade.contains(id) => NewCause::FoundAtUpgrade,
            None => NewCause::BecameAdministrator,
        })
    }
}

/// Why an administrator is a new difference.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GoogleNewAdministratorCause)]
pub(crate) enum NewCause {
    /// Became an administrator after the roster was set up.
    BecameAdministrator,
    /// Excluded earlier, and now holds a role the exclusion did not cover.
    RolesChanged,
    /// Excluded or removed earlier, left the administrators discovery finds, and came back.
    Returned,
    /// Not in the retired list the upgrade started the roster from.
    FoundAtUpgrade,
}

/// Takes the workspace's roster lock, creating its state row first. Collection and roster
/// decisions take it before they read the roster.
pub(crate) async fn lock(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    admin_roster::lock_workspace(connection, StateTable::Google, workspace).await
}

pub(crate) async fn read(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Snapshot, sqlx::Error> {
    let mut snapshot = Snapshot::default();
    for (user, decision, super_admin, delegated, via_group) in
        sqlx::query_as::<_, (String, String, Option<bool>, Option<bool>, Option<bool>)>(
            "SELECT user_id, decision, excluded_super_admin, excluded_delegated, excluded_via_group
         FROM google_admin_roster WHERE workspace_id = $1",
        )
        .bind(workspace)
        .fetch_all(&mut *connection)
        .await?
    {
        match decision.as_str() {
            "expected" => {
                snapshot.expected.insert(user);
            }
            "excluded" => {
                let roles = Roles {
                    super_admin: super_admin.unwrap_or_default(),
                    delegated: delegated.unwrap_or_default(),
                    via_group: via_group.unwrap_or_default(),
                };
                snapshot.excluded.insert(user, roles);
            }
            _ => {
                snapshot.removed.insert(user);
            }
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
    .fetch_all(&mut *connection)
    .await?
    .into_iter()
    .collect();
    snapshot.found_at_upgrade = sqlx::query_scalar::<_, String>(
        "SELECT seen.user_id FROM google_admin_discoveries seen
         JOIN google_roster_state state ON state.workspace_id = seen.workspace_id
         WHERE seen.workspace_id = $1 AND state.seeded_at IS NOT NULL
           AND seen.first_seen_at = (SELECT min(first.first_seen_at)
                                     FROM google_admin_discoveries first
                                     WHERE first.workspace_id = $1)",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?
    .into_iter()
    .collect();
    Ok(snapshot)
}

/// Records a complete discovery. The baseline is the upgrade that seeded the roster or, with no
/// seed, the first complete discovery: an administrator first seen after it is new. Each
/// exclusion narrows to the roles discovery still finds, so an account that drops out or loses a
/// role and later regains it is a difference again. Call it under [`lock`].
pub(crate) async fn record_discovery(
    connection: &mut PgConnection,
    workspace: &str,
    found: &[Administrator],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE google_roster_state
         SET baseline_at = COALESCE(baseline_at, seeded_at, now()), discovered_at = now(),
             administrators = $2
         WHERE workspace_id = $1",
    )
    .bind(workspace)
    .bind(Json(found))
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        r#"UPDATE google_admin_roster r
           SET excluded_super_admin = r.excluded_super_admin AND COALESCE(f."superAdmin", false),
               excluded_delegated = r.excluded_delegated AND COALESCE(f.delegated, false),
               excluded_via_group = r.excluded_via_group AND COALESCE(f."viaGroup", false)
           FROM google_admin_roster x
           LEFT JOIN jsonb_to_recordset($2)
               AS f("userId" text, "superAdmin" boolean, delegated boolean, "viaGroup" boolean)
             ON f."userId" = x.user_id
           WHERE (r.workspace_id, r.user_id) = (x.workspace_id, x.user_id)
             AND r.workspace_id = $1 AND r.decision = 'excluded'"#,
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

/// Keeps the primary email and name each account read returned. Call it under [`lock`].
/// Deduplicates and sorts by `user_id` (`COLLATE "C"` / Rust `Ord`) before upserting so row locks
/// follow canonical `PR.2` order (`open_compliance_audit::evidence_retention::engine`).
pub(crate) async fn record_accounts(
    connection: &mut PgConnection,
    workspace: &str,
    accounts: &[AccountObservation],
) -> Result<(), sqlx::Error> {
    let mut sorted: std::collections::BTreeMap<String, (Option<String>, Option<String>)> =
        std::collections::BTreeMap::new();
    for account in accounts {
        sorted.insert(
            account.user_id.clone(),
            (
                account
                    .primary_email
                    .clone()
                    .filter(|email| !email.is_empty()),
                account
                    .name
                    .as_ref()
                    .and_then(|name| name.full_name.clone())
                    .filter(|name| !name.is_empty()),
            ),
        );
    }
    let mut ids = Vec::with_capacity(sorted.len());
    let mut emails = Vec::with_capacity(sorted.len());
    let mut names = Vec::with_capacity(sorted.len());
    for (id, (email, name)) in sorted {
        ids.push(id);
        emails.push(email);
        names.push(name);
    }
    sqlx::query(
        "INSERT INTO google_admin_accounts (workspace_id, user_id, primary_email, full_name)
         SELECT $1, read.id, read.email, read.name
         FROM unnest($2::text[], $3::text[], $4::text[]) AS read(id, email, name)
         ON CONFLICT (workspace_id, user_id) DO UPDATE SET
            primary_email = EXCLUDED.primary_email, full_name = EXCLUDED.full_name,
            read_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(ids)
    .bind(emails)
    .bind(names)
    .execute(connection)
    .await?;
    Ok(())
}

/// Seeds the roster from the retired environment list on the first start after the upgrade and
/// records that it did. Later starts leave the roster alone.
pub async fn seed_legacy(
    pool: &PgPool,
    workspace: &str,
    user_ids: &[String],
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    if let Err(error) =
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(workspace)
            .execute(&mut *tx)
            .await
    {
        if error.as_database_error().and_then(|db| db.constraint()) == Some("platform_retired_id") {
            return tx.rollback().await;
        }
        return Err(error);
    }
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

/// What an operator decides about one difference, or about an excluded account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GoogleRosterDecision)]
pub(crate) enum Decision {
    /// Make the roster match Google: add a new or unexpected administrator, remove a removed
    /// one, or return an excluded account to the checked population.
    Accept,
    /// Keep the account out of the checked population, for the roles it holds now.
    Exclude,
}

/// What a decision settled.
pub(crate) enum Subject<'a> {
    /// An open difference, with the roles discovery found; none for a removed administrator.
    Difference(&'a Difference, Option<Roles>),
    /// An excluded account without an open difference: accepting returns it to the roster.
    Excluded(&'a str),
}

/// Applies `decision` to `subject`, keeps the decision and returns its ID. `None` when the
/// subject does not take this decision. Call it under [`lock`].
pub(crate) async fn decide(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    subject: Subject<'_>,
    decision: Decision,
    reason: &str,
) -> Result<Option<i64>, sqlx::Error> {
    let (user_id, state, recorded, roles) = match (subject, decision) {
        (Subject::Difference(difference, found), Decision::Exclude) => (
            difference.user_id.as_str(),
            "excluded",
            "excluded",
            Some(found.unwrap_or_default()),
        ),
        (Subject::Difference(difference, _), Decision::Accept)
            if difference.kind == DifferenceKind::Removed =>
        {
            (difference.user_id.as_str(), "removed", "removed", None)
        }
        (Subject::Difference(difference, _), Decision::Accept) => {
            (difference.user_id.as_str(), "expected", "added", None)
        }
        (Subject::Excluded(user_id), Decision::Accept) => (user_id, "expected", "returned", None),
        (Subject::Excluded(_), Decision::Exclude) => return Ok(None),
    };
    sqlx::query(
        "INSERT INTO google_admin_roster
            (workspace_id, user_id, decision, reason, decided_by_member_id,
             excluded_super_admin, excluded_delegated, excluded_via_group)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (workspace_id, user_id) DO UPDATE SET
            decision = EXCLUDED.decision, reason = EXCLUDED.reason,
            decided_by_member_id = EXCLUDED.decided_by_member_id,
            decided_at = statement_timestamp(),
            excluded_super_admin = EXCLUDED.excluded_super_admin,
            excluded_delegated = EXCLUDED.excluded_delegated,
            excluded_via_group = EXCLUDED.excluded_via_group",
    )
    .bind(workspace)
    .bind(user_id)
    .bind(state)
    .bind(reason)
    .bind(member)
    .bind(roles.map(|roles| roles.super_admin))
    .bind(roles.map(|roles| roles.delegated))
    .bind(roles.map(|roles| roles.via_group))
    .execute(&mut *connection)
    .await?;
    sqlx::query_scalar(
        "INSERT INTO google_roster_decisions
            (workspace_id, user_id, decision, reason, decided_by_member_id)
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(workspace)
    .bind(user_id)
    .bind(recorded)
    .bind(reason)
    .bind(member)
    .fetch_one(connection)
    .await
    .map(Some)
}

/// Where a roster account stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = GoogleRosterEntryState)]
pub(crate) enum EntryState {
    /// In the checked population.
    Expected,
    /// Kept out of the checked population for the roles it held when it was excluded.
    Excluded,
    /// Removed from the roster after it lost its administrator roles.
    Removed,
}

/// One roster account as operators see it.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleRosterEntry)]
pub(crate) struct Entry {
    pub(crate) user_id: String,
    /// The primary email the latest account read returned.
    #[schema(required = true)]
    pub(crate) email: Option<String>,
    /// The name the latest account read returned.
    #[schema(required = true)]
    pub(crate) name: Option<String>,
    pub(crate) state: EntryState,
    /// The roles an exclusion still covers; null unless the account is excluded.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub(crate) excluded_roles: Option<Roles>,
    pub(crate) decided_at: DateTime<Utc>,
    /// Null for an account the upgrade seeded from the retired environment list.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    pub(crate) decided_by: Option<PersonRef>,
    #[schema(required = true)]
    pub(crate) reason: Option<String>,
    /// Every decision kept for this account, newest first.
    #[sqlx(skip)]
    pub(crate) decisions: Vec<DecisionRecord>,
}

/// What a kept roster decision did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = GoogleRosterDecisionRecord)]
pub(crate) enum Recorded {
    Added,
    Removed,
    Excluded,
    Returned,
}

/// One kept roster decision: what was decided, why, who decided and when.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleRosterDecisionEntry)]
pub(crate) struct DecisionRecord {
    #[serde(skip)]
    pub(crate) user_id: String,
    pub(crate) decision: Recorded,
    pub(crate) reason: String,
    #[sqlx(json)]
    pub(crate) decided_by: PersonRef,
    pub(crate) decided_at: DateTime<Utc>,
}

/// Every kept decision of the workspace by Google user ID, newest first.
pub(crate) async fn decisions(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<BTreeMap<String, Vec<DecisionRecord>>, sqlx::Error> {
    let mut by_account: BTreeMap<String, Vec<DecisionRecord>> = BTreeMap::new();
    for record in sqlx::query_as::<_, DecisionRecord>(concat!(
        "SELECT d.user_id, d.decision, d.reason, d.decided_at, ",
        person_sql!("d.workspace_id", "d.decided_by_member_id"),
        " AS decided_by
         FROM google_roster_decisions d
         WHERE d.workspace_id = $1
         ORDER BY d.id DESC"
    ))
    .bind(workspace)
    .fetch_all(connection)
    .await?
    {
        by_account
            .entry(record.user_id.clone())
            .or_default()
            .push(record);
    }
    Ok(by_account)
}

pub(crate) async fn entries(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Entry>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT r.user_id, account.primary_email AS email, account.full_name AS name,
                r.decision AS state, r.decided_at, ",
        person_sql!("r.workspace_id", "r.decided_by_member_id"),
        " AS decided_by, r.reason,
                CASE WHEN r.decision = 'excluded' THEN jsonb_build_object(
                    'superAdmin', r.excluded_super_admin, 'delegated', r.excluded_delegated,
                    'viaGroup', r.excluded_via_group) END AS excluded_roles
         FROM google_admin_roster r
         LEFT JOIN google_admin_accounts account
           ON (account.workspace_id, account.user_id) = (r.workspace_id, r.user_id)
         WHERE r.workspace_id = $1
         ORDER BY r.decision, r.user_id"
    ))
    .bind(workspace)
    .fetch_all(connection)
    .await
}

/// The primary email and name the latest account reads returned, by Google user ID.
pub(crate) async fn accounts(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<BTreeMap<String, (Option<String>, Option<String>)>, sqlx::Error> {
    Ok(
        sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
            "SELECT user_id, primary_email, full_name FROM google_admin_accounts
         WHERE workspace_id = $1",
        )
        .bind(workspace)
        .fetch_all(connection)
        .await?
        .into_iter()
        .map(|(id, email, name)| (id, (email, name)))
        .collect(),
    )
}
