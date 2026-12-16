//! Shared operator-confirmed administrator roster primitives used by identity connectors
//! (Okta, Google Workspace, and Microsoft Entra ID) and Workspace Activity export.
//!
//! Connectors with timed exclusions (Okta and Microsoft Entra ID) share roster decisions,
//! exclusion expiry checks, change validation, difference computation, and static SQL store
//! helpers here. Connectors with per-workspace roster locking (Google Workspace and Microsoft
//! Entra ID) share [`lock_workspace`], and all three connectors share [`validate_reason`] and
//! [`record_decision_event`].

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::{AppError, api_tokens, errors, limits::FOLLOW_UP_TEXT_LIMIT};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use crate::connector_contract::identity_evidence::{Difference, DifferenceKind};

/// Maximum four-digit year calendar date representable in RFC 3339 §5.6 (`date-fullyear = 4DIGIT`).
pub const RFC3339_MAX_DATE: NaiveDate = api_tokens::LAST_EXPIRY;

/// Current roster decision stored for an administrator account in a timed-exclusion roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum Decision {
    /// The account belongs in the roster: the check evaluates it.
    Expected,
    /// The account holds an admin role outside the roster, accepted until the expiry.
    Excluded,
}

/// Operator roster mutation for one administrator account in a timed-exclusion roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    /// Put the account in the roster.
    Expected,
    /// Accept the account outside the roster until the expiry, with a reason.
    Excluded,
    /// Take the account out of the roster or end its exclusion.
    Removed,
}

/// Whether a timed exclusion expiring on `expires_on` is still in force at `at` (inclusive of the
/// expiry day in UTC).
pub fn is_exclusion_in_force(expires_on: NaiveDate, at: DateTime<Utc>) -> bool {
    at.date_naive() <= expires_on
}

/// A timed exclusion record owned by a connector (for example Okta's `user_id` or Microsoft Entra
/// ID's `object_id`).
pub trait ExclusionRecord: Clone {
    fn account_id(&self) -> &str;
    fn reason(&self) -> &str;
    fn expires_on(&self) -> NaiveDate;
    fn from_parts(account_id: String, reason: String, expires_on: NaiveDate) -> Self;

    fn in_force(&self, at: DateTime<Utc>) -> bool {
        is_exclusion_in_force(self.expires_on(), at)
    }
}

/// The confirmed administrator roster and timed exclusions read for one evaluation run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decisions<E> {
    expected: Vec<String>,
    pub exclusions: Vec<E>,
}

impl<E> Default for Decisions<E> {
    fn default() -> Self {
        Self {
            expected: Vec::new(),
            exclusions: Vec::new(),
        }
    }
}

impl<E> Decisions<E> {
    /// Builds roster decisions preserving expected account IDs verbatim (important for
    /// case-sensitive IDs such as Okta user IDs).
    pub fn new(expected: &[&str], exclusions: Vec<E>) -> Self {
        Self {
            expected: expected.iter().map(|id| (*id).to_owned()).collect(),
            exclusions,
        }
    }

    pub fn from_expected(expected: Vec<String>) -> Self {
        Self {
            expected,
            exclusions: Vec::new(),
        }
    }

    pub fn from_parts(expected: Vec<String>, exclusions: Vec<E>) -> Self {
        Self {
            expected,
            exclusions,
        }
    }

    pub fn expected(&self) -> Vec<String> {
        self.expected.clone()
    }
}

impl<E: ExclusionRecord> Decisions<E> {
    /// Sorted, deduplicated account IDs of all exclusions (active or expired).
    pub fn excluded_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .exclusions
            .iter()
            .map(|exclusion| exclusion.account_id().to_owned())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Exclusions in force at `at` whose account ID is not already in the expected roster.
    pub fn active_exclusions(&self, at: DateTime<Utc>) -> BTreeMap<&str, &E> {
        let expected: BTreeSet<&str> = self.expected.iter().map(String::as_str).collect();
        self.exclusions
            .iter()
            .filter(|exclusion| {
                exclusion.in_force(at) && !expected.contains(exclusion.account_id())
            })
            .map(|exclusion| (exclusion.account_id(), exclusion))
            .collect()
    }
}

/// Normalizes raw account identifiers: trims surrounding whitespace, optionally lowercases ASCII
/// characters, filters by `valid`, and returns sorted, deduplicated IDs.
pub fn normalize_account_ids(
    ids: &[String],
    valid: impl Fn(&str) -> bool,
    lowercase: bool,
) -> Vec<String> {
    let mut normalized: Vec<String> = ids
        .iter()
        .map(|id| {
            let trimmed = id.trim();
            if lowercase {
                trimmed.to_ascii_lowercase()
            } else {
                trimmed.to_owned()
            }
        })
        .filter(|id| valid(id))
        .collect();
    normalized.sort_unstable();
    normalized.dedup();
    normalized
}

/// Validates an optional or required roster decision reason: trims surrounding whitespace, drops
/// blank strings to `None`, rejects missing reasons when `required` is true, and rejects reasons
/// exceeding [`FOLLOW_UP_TEXT_LIMIT`] characters.
pub fn validate_reason(raw: Option<&str>, required: bool) -> Result<Option<&str>, AppError> {
    let reason = raw.map(str::trim).filter(|value| !value.is_empty());
    if required && reason.is_none() {
        return Err(errors::invalid());
    }
    if reason.is_some_and(|value| value.chars().count() > FOLLOW_UP_TEXT_LIMIT) {
        return Err(errors::invalid());
    }
    Ok(reason)
}

/// A validated timed-roster change ready to persist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidatedChange<'a> {
    Expected {
        reason: Option<&'a str>,
    },
    Excluded {
        reason: &'a str,
        expires_on: NaiveDate,
    },
    Removed {
        reason: Option<&'a str>,
    },
}

/// Validates the shape of a timed-roster change without touching the database: validates reason
/// presence and length, forbids `expires_on` on `Expected`/`Removed`, requires `expires_on` on
/// `Excluded`, and enforces `expires_on <= max_expiry` when `max_expiry` is set.
pub fn validate_timed_change_shape<'a>(
    change: Change,
    reason: Option<&'a str>,
    expires_on: Option<NaiveDate>,
    max_expiry: Option<NaiveDate>,
) -> Result<ValidatedChange<'a>, AppError> {
    match change {
        Change::Expected => {
            let reason = validate_reason(reason, false)?;
            if expires_on.is_some() {
                return Err(errors::invalid());
            }
            Ok(ValidatedChange::Expected { reason })
        }
        Change::Excluded => {
            let reason = validate_reason(reason, true)?.ok_or_else(errors::invalid)?;
            let expires_on = expires_on.ok_or_else(errors::invalid)?;
            if max_expiry.is_some_and(|max| expires_on > max) {
                return Err(errors::invalid());
            }
            Ok(ValidatedChange::Excluded { reason, expires_on })
        }
        Change::Removed => {
            let reason = validate_reason(reason, false)?;
            if expires_on.is_some() {
                return Err(errors::invalid());
            }
            Ok(ValidatedChange::Removed { reason })
        }
    }
}

/// Current UTC calendar date according to PostgreSQL's `statement_timestamp()`.
pub async fn utc_today(connection: &mut PgConnection) -> Result<NaiveDate, sqlx::Error> {
    sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(connection)
        .await
}

/// Validates a timed-roster change, including checking against PostgreSQL's current UTC date that
/// an exclusion's `expires_on` is today or later. Call before taking any workspace roster lock.
pub async fn validate_timed_change<'a>(
    connection: &mut PgConnection,
    change: Change,
    reason: Option<&'a str>,
    expires_on: Option<NaiveDate>,
    max_expiry: Option<NaiveDate>,
) -> Result<ValidatedChange<'a>, AppError> {
    let validated = validate_timed_change_shape(change, reason, expires_on, max_expiry)?;
    if let ValidatedChange::Excluded { expires_on, .. } = validated {
        let today = utc_today(connection)
            .await
            .map_err(errors::database_unavailable)?;
        if expires_on < today {
            return Err(errors::invalid());
        }
    }
    Ok(validated)
}

/// Sorts differences canonically by `(user_id, kind == Removed)` and removes duplicates.
pub fn sort_and_dedup_differences(differences: &mut Vec<Difference>) {
    differences.sort_by(|a, b| {
        (
            a.user_id.as_str(),
            matches!(a.kind, DifferenceKind::Removed),
        )
            .cmp(&(
                b.user_id.as_str(),
                matches!(b.kind, DifferenceKind::Removed),
            ))
    });
    differences.dedup();
}

/// Computes canonical roster differences for connectors with timed exclusions:
/// - `Unexpected` for every discovered account not in `expected` and not in `active_excluded`;
/// - `Removed` (when `include_removed` is true) for every `expected` account not in `discovered`.
pub fn timed_differences<'a>(
    expected: impl IntoIterator<Item = &'a str>,
    active_excluded: &BTreeSet<&str>,
    discovered: impl IntoIterator<Item = &'a str>,
    include_removed: bool,
) -> Vec<Difference> {
    let expected: BTreeSet<&'a str> = expected.into_iter().collect();
    let discovered: BTreeSet<&'a str> = discovered.into_iter().collect();
    let mut differences: Vec<Difference> = discovered
        .iter()
        .copied()
        .filter(|id| !expected.contains(*id) && !active_excluded.contains(*id))
        .map(|id| Difference {
            user_id: id.to_owned(),
            kind: DifferenceKind::Unexpected,
        })
        .collect();
    if include_removed {
        differences.extend(
            expected
                .iter()
                .copied()
                .filter(|id| !discovered.contains(*id))
                .map(|id| Difference {
                    user_id: id.to_owned(),
                    kind: DifferenceKind::Removed,
                }),
        );
    }
    sort_and_dedup_differences(&mut differences);
    differences
}

/// Per-workspace roster state table that serializes roster writes and discovery/carry-over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateTable {
    Google,
    Entra,
}

/// Takes the workspace's roster lock, creating its state row first.
pub async fn lock_workspace(
    connection: &mut PgConnection,
    table: StateTable,
    workspace: &str,
) -> Result<(), sqlx::Error> {
    let (insert_sql, select_sql) = match table {
        StateTable::Google => (
            "INSERT INTO google_roster_state (workspace_id) VALUES ($1) ON CONFLICT DO NOTHING",
            "SELECT 1 FROM google_roster_state WHERE workspace_id = $1 FOR UPDATE",
        ),
        StateTable::Entra => (
            "INSERT INTO entra_roster_state (workspace_id) VALUES ($1) ON CONFLICT DO NOTHING",
            "SELECT 1 FROM entra_roster_state WHERE workspace_id = $1 FOR UPDATE",
        ),
    };
    sqlx::query(insert_sql)
        .bind(workspace)
        .execute(&mut *connection)
        .await?;
    sqlx::query(select_sql)
        .bind(workspace)
        .execute(connection)
        .await?;
    Ok(())
}

/// Static SQL table dispatch for connectors storing timed administrator-roster decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimedStore {
    Okta,
    Entra,
}

impl TimedStore {
    /// Reads the workspace's current roster and timed exclusions directly from its active roster
    /// table without joining account metadata or member profiles.
    pub async fn read<E: ExclusionRecord>(
        self,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Decisions<E>, sqlx::Error> {
        let sql = match self {
            Self::Okta => {
                "SELECT user_id, decision, reason, expires_on
                 FROM okta_admin_roster
                 WHERE workspace_id = $1
                 ORDER BY user_id"
            }
            Self::Entra => {
                "SELECT object_id, decision, reason, expires_on
                 FROM entra_admin_roster
                 WHERE workspace_id = $1
                 ORDER BY object_id"
            }
        };
        let rows: Vec<(String, Decision, Option<String>, Option<NaiveDate>)> = sqlx::query_as(sql)
            .bind(workspace)
            .fetch_all(connection)
            .await?;
        let mut expected = Vec::new();
        let mut exclusions = Vec::new();
        for (account_id, decision, reason, expires_on) in rows {
            match (decision, reason, expires_on) {
                (Decision::Expected, _, _) => expected.push(account_id),
                (Decision::Excluded, Some(reason), Some(expires_on)) => {
                    exclusions.push(E::from_parts(account_id, reason, expires_on));
                }
                (Decision::Excluded, _, _) => {}
            }
        }
        expected.sort_unstable();
        expected.dedup();
        Ok(Decisions::from_parts(expected, exclusions))
    }

    /// Upserts one decision into the active roster table and appends an immutable row to the
    /// decision-history table, returning the kept decision ID.
    #[allow(clippy::too_many_arguments)]
    pub async fn decide(
        self,
        connection: &mut PgConnection,
        workspace: &str,
        member: &str,
        account_id: &str,
        decision: Decision,
        reason: Option<&str>,
        expires_on: Option<NaiveDate>,
    ) -> Result<i64, sqlx::Error> {
        let reason = reason.map(str::trim).filter(|value| !value.is_empty());
        let (upsert_sql, history_sql) = match self {
            Self::Okta => (
                "INSERT INTO okta_admin_roster
                     (workspace_id, user_id, decision, reason, expires_on, decided_by_member_id)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (workspace_id, user_id) DO UPDATE SET
                     decision = EXCLUDED.decision,
                     reason = EXCLUDED.reason,
                     expires_on = EXCLUDED.expires_on,
                     decided_by_member_id = EXCLUDED.decided_by_member_id,
                     decided_at = statement_timestamp()
                 RETURNING decided_at",
                "INSERT INTO okta_roster_decisions
                     (workspace_id, user_id, decision, reason, expires_on, decided_by_member_id,
                      decided_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 RETURNING id",
            ),
            Self::Entra => (
                "INSERT INTO entra_admin_roster
                     (workspace_id, object_id, decision, reason, expires_on, decided_by_member_id)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (workspace_id, object_id) DO UPDATE SET
                     decision = EXCLUDED.decision,
                     reason = EXCLUDED.reason,
                     expires_on = EXCLUDED.expires_on,
                     decided_by_member_id = EXCLUDED.decided_by_member_id,
                     decided_at = statement_timestamp()
                 RETURNING decided_at",
                "INSERT INTO entra_roster_decisions
                     (workspace_id, object_id, decision, reason, expires_on, decided_by_member_id,
                      decided_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 RETURNING id",
            ),
        };
        let decided_at: DateTime<Utc> = sqlx::query_scalar(upsert_sql)
            .bind(workspace)
            .bind(account_id)
            .bind(decision)
            .bind(reason)
            .bind(expires_on)
            .bind(member)
            .fetch_one(&mut *connection)
            .await?;
        sqlx::query_scalar(history_sql)
            .bind(workspace)
            .bind(account_id)
            .bind(decision)
            .bind(reason)
            .bind(expires_on)
            .bind(member)
            .bind(decided_at)
            .fetch_one(connection)
            .await
    }

    /// Removes the account's active roster entry and appends a `'removed'` history row; returns
    /// `None` when the account had no active entry to remove.
    pub async fn remove(
        self,
        connection: &mut PgConnection,
        workspace: &str,
        member: &str,
        account_id: &str,
        reason: Option<&str>,
    ) -> Result<Option<i64>, sqlx::Error> {
        let reason = reason.map(str::trim).filter(|value| !value.is_empty());
        let (delete_sql, history_sql) = match self {
            Self::Okta => (
                "DELETE FROM okta_admin_roster WHERE workspace_id = $1 AND user_id = $2",
                "INSERT INTO okta_roster_decisions
                     (workspace_id, user_id, decision, reason, expires_on, decided_by_member_id)
                 VALUES ($1, $2, 'removed', $3, NULL, $4)
                 RETURNING id",
            ),
            Self::Entra => (
                "DELETE FROM entra_admin_roster WHERE workspace_id = $1 AND object_id = $2",
                "INSERT INTO entra_roster_decisions
                     (workspace_id, object_id, decision, reason, expires_on, decided_by_member_id)
                 VALUES ($1, $2, 'removed', $3, NULL, $4)
                 RETURNING id",
            ),
        };
        let removed = sqlx::query(delete_sql)
            .bind(workspace)
            .bind(account_id)
            .execute(&mut *connection)
            .await?
            .rows_affected()
            == 1;
        if !removed {
            return Ok(None);
        }
        sqlx::query_scalar(history_sql)
            .bind(workspace)
            .bind(account_id)
            .bind(reason)
            .bind(member)
            .fetch_one(connection)
            .await
            .map(Some)
    }

    /// Applies a validated timed-roster change, returning `Some(decision_id)` when persisted or
    /// `None` when removing an account that had no active entry.
    pub async fn apply(
        self,
        connection: &mut PgConnection,
        workspace: &str,
        member: &str,
        account_id: &str,
        change: ValidatedChange<'_>,
    ) -> Result<Option<i64>, sqlx::Error> {
        match change {
            ValidatedChange::Expected { reason } => self
                .decide(
                    connection,
                    workspace,
                    member,
                    account_id,
                    Decision::Expected,
                    reason,
                    None,
                )
                .await
                .map(Some),
            ValidatedChange::Excluded { reason, expires_on } => self
                .decide(
                    connection,
                    workspace,
                    member,
                    account_id,
                    Decision::Excluded,
                    Some(reason),
                    Some(expires_on),
                )
                .await
                .map(Some),
            ValidatedChange::Removed { reason } => {
                self.remove(connection, workspace, member, account_id, reason)
                    .await
            }
        }
    }
}

/// Records the Workspace Activity event pointing to a kept roster decision ID.
pub async fn record_decision_event(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    kind: &str,
    decision_id: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(workspace)
    .bind(member)
    .bind(kind)
    .bind(decision_id.to_string())
    .execute(connection)
    .await?;
    Ok(())
}

/// Human-readable Activity export label for a timed administrator-roster decision.
pub fn timed_decision_label(decision: &str) -> &str {
    match decision {
        "expected" => "Added to the roster",
        "excluded" => "Excluded from the check",
        "removed" => "Removed from the roster",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use open_compliance_core::ErrorCode;

    use super::*;

    fn date(year: i32, month: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(year, month, day).expect("valid date")
    }

    #[test]
    fn rfc3339_max_date_is_four_digit_year_upper_bound() {
        assert_eq!(RFC3339_MAX_DATE, date(9999, 12, 31));
    }

    #[test]
    fn validate_reason_checks_blank_required_and_char_limit() {
        assert_eq!(validate_reason(None, false).unwrap(), None);
        assert_eq!(validate_reason(Some("  \t\n "), false).unwrap(), None);
        assert_eq!(
            validate_reason(Some("  Break-glass account  "), true).unwrap(),
            Some("Break-glass account")
        );

        for invalid in [
            validate_reason(None, true),
            validate_reason(Some("   "), true),
        ] {
            let err = invalid.unwrap_err();
            assert_eq!(err.status(), StatusCode::BAD_REQUEST);
            assert_eq!(err.code(), ErrorCode::InvalidRequest);
        }

        // Exact limit in Unicode scalar values (multi-byte UTF-8) passes even with outer padding.
        let exact = format!("  {}  ", "é".repeat(FOLLOW_UP_TEXT_LIMIT));
        assert_eq!(
            validate_reason(Some(&exact), true)
                .unwrap()
                .map(|value| value.chars().count()),
            Some(FOLLOW_UP_TEXT_LIMIT)
        );

        let too_long = "é".repeat(FOLLOW_UP_TEXT_LIMIT + 1);
        let err = validate_reason(Some(&too_long), false).unwrap_err();
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
        assert_eq!(err.code(), ErrorCode::InvalidRequest);
    }
}
