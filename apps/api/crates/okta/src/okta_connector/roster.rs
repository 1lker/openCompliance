//! The operator-confirmed administrator roster and its exclusions.
//!
//! Discovery never adds to the roster. An administrator outside it is a difference until an
//! operator accepts the account into the roster or excludes it with a reason and an expiry; a
//! roster account that no longer holds a role is a difference until it is removed. Each decision
//! is an Activity event.

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::rules::Exclusion;
use crate::people::{PersonRef, person_sql};

/// The Activity event of a roster decision.
pub(crate) const CHANGED: &str = "okta_roster_changed";

/// The roster and the exclusions as one run reads them.
#[derive(Debug, Default)]
pub struct Decisions {
    expected: Vec<String>,
    pub exclusions: Vec<Exclusion>,
}

impl Decisions {
    pub fn expected(&self) -> Vec<String> {
        self.expected.clone()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new(expected: &[&str], exclusions: Vec<Exclusion>) -> Self {
        Self {
            expected: expected.iter().map(|id| (*id).to_owned()).collect(),
            exclusions,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[schema(as = OktaRosterDecision)]
pub enum Decision {
    /// The account belongs in the roster: the check evaluates it.
    Expected,
    /// The account holds an admin role outside the roster, accepted until the expiry.
    Excluded,
}

/// One roster entry as the connection screen shows it.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = OktaRosterEntry)]
pub struct Entry {
    pub user_id: String,
    pub decision: Decision,
    #[schema(required = true)]
    pub reason: Option<String>,
    #[schema(required = true)]
    pub expires_on: Option<NaiveDate>,
    #[sqlx(json)]
    pub decided_by: PersonRef,
    pub decided_at: DateTime<Utc>,
}

/// Every roster entry of the workspace, by Okta user ID.
pub async fn entries(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Entry>, sqlx::Error> {
    sqlx::query_as::<_, Entry>(concat!(
        "SELECT r.user_id, r.decision, r.reason, r.expires_on, ",
        person_sql!("r.workspace_id", "r.decided_by_member_id"),
        " AS decided_by, r.decided_at
         FROM okta_admin_roster r WHERE r.workspace_id = $1 ORDER BY r.user_id"
    ))
    .bind(workspace)
    .fetch_all(connection)
    .await
}

pub async fn read(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Decisions, sqlx::Error> {
    let mut decisions = Decisions::default();
    for entry in entries(connection, workspace).await? {
        match (entry.decision, entry.reason, entry.expires_on) {
            (Decision::Expected, _, _) => decisions.expected.push(entry.user_id),
            (Decision::Excluded, Some(reason), Some(expires_on)) => {
                decisions.exclusions.push(Exclusion {
                    user_id: entry.user_id,
                    reason,
                    expires_on,
                });
            }
            (Decision::Excluded, _, _) => {}
        }
    }
    Ok(decisions)
}

/// Records one decision, replacing the account's earlier one, under the workspace's roster
/// row lock.
pub async fn decide(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    user_id: &str,
    decision: Decision,
    reason: Option<&str>,
    expires_on: Option<NaiveDate>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO okta_admin_roster
             (workspace_id, user_id, decision, reason, expires_on, decided_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (workspace_id, user_id) DO UPDATE SET
             decision = EXCLUDED.decision, reason = EXCLUDED.reason,
             expires_on = EXCLUDED.expires_on,
             decided_by_member_id = EXCLUDED.decided_by_member_id,
             decided_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(user_id)
    .bind(decision)
    .bind(reason)
    .bind(expires_on)
    .bind(member)
    .execute(connection)
    .await?;
    Ok(())
}

/// Removes the account's entry; false when it had none.
pub async fn remove(
    connection: &mut PgConnection,
    workspace: &str,
    user_id: &str,
) -> Result<bool, sqlx::Error> {
    Ok(
        sqlx::query("DELETE FROM okta_admin_roster WHERE workspace_id = $1 AND user_id = $2")
            .bind(workspace)
            .bind(user_id)
            .execute(connection)
            .await?
            .rows_affected()
            == 1,
    )
}
