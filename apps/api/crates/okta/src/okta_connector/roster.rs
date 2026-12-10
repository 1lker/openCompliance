//! The operator-confirmed administrator roster and its exclusions.
//!
//! Discovery never adds to the roster. An administrator outside it is a difference until an
//! operator accepts the account into the roster or excludes it with a reason and an expiry; a
//! roster account that no longer holds a role is a difference until it is removed. Every decision
//! is kept in `okta_roster_decisions` and named by its Activity event.

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    collect::valid_okta_id,
    rules::{Account, Exclusion},
};
use crate::{
    admin_roster::{self, TimedStore},
    people::{PersonRef, person_sql},
};

pub use crate::admin_roster::Decision;

/// The Activity event of a roster decision.
pub(crate) const CHANGED: &str = "okta_roster_changed";

/// The roster and the exclusions as one run reads them.
pub type Decisions = admin_roster::Decisions<Exclusion>;

#[allow(dead_code)]
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = OktaRosterDecision)]
enum OktaRosterDecisionSchema {
    Expected,
    Excluded,
}

/// One roster entry as the connection screen shows it.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = OktaRosterEntry)]
pub struct Entry {
    pub user_id: String,
    #[schema(value_type = OktaRosterDecisionSchema)]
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
    TimedStore::Okta.read(connection, workspace).await
}

/// Records one decision, replacing the account's current entry in `okta_admin_roster` and
/// keeping an immutable row in `okta_roster_decisions`; returns the kept decision's ID.
pub async fn decide(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    user_id: &str,
    decision: Decision,
    reason: Option<&str>,
    expires_on: Option<NaiveDate>,
) -> Result<i64, sqlx::Error> {
    TimedStore::Okta
        .decide(
            connection, workspace, member, user_id, decision, reason, expires_on,
        )
        .await
}

/// Removes the account's current entry and keeps the removal decision; `None` when the account
/// had no entry to remove.
pub async fn remove(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    user_id: &str,
    reason: Option<&str>,
) -> Result<Option<i64>, sqlx::Error> {
    TimedStore::Okta
        .remove(connection, workspace, member, user_id, reason)
        .await
}

fn normalized_accounts(accounts: &[Account]) -> (Vec<String>, Vec<Option<String>>) {
    let mut by_id: BTreeMap<&str, Option<&str>> = BTreeMap::new();
    for account in accounts {
        if !valid_okta_id(&account.user_id) {
            continue;
        }
        let login = account
            .login
            .as_deref()
            .map(str::trim)
            .filter(|login| !login.is_empty());
        let slot = by_id.entry(account.user_id.as_str()).or_insert(None);
        if login.is_some() {
            *slot = login;
        }
    }
    by_id
        .into_iter()
        .map(|(id, login)| (id.to_owned(), login.map(str::to_owned)))
        .unzip()
}

/// Keeps the latest observed login for each administrator account read in a run.
pub(crate) async fn record_accounts(
    connection: &mut PgConnection,
    workspace: &str,
    accounts: &[Account],
) -> Result<(), sqlx::Error> {
    let (ids, logins) = normalized_accounts(accounts);
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO okta_admin_accounts (workspace_id, user_id, login)
         SELECT $1, read.id, read.login
         FROM unnest($2::text[], $3::text[]) AS read(id, login)
         ON CONFLICT (workspace_id, user_id) DO UPDATE SET
             login = COALESCE(EXCLUDED.login, okta_admin_accounts.login),
             read_at = statement_timestamp()",
    )
    .bind(workspace)
    .bind(ids)
    .bind(logins)
    .execute(connection)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(user_id: &str, login: Option<&str>) -> Account {
        Account {
            user_id: user_id.to_owned(),
            login: login.map(str::to_owned),
            status: "ACTIVE".to_owned(),
            factors: Vec::new(),
            authenticator_enrollments: None,
            group_ids: Vec::new(),
        }
    }

    #[test]
    fn normalized_accounts_trims_deduplicates_and_filters_invalid_ids() {
        let accounts = vec![
            account(
                "00ulena0novak0000005",
                Some("  lena.novak@northwind.example  "),
            ),
            account("00ulena0novak0000005", Some("   ")),
            account("00upriya0shah0000001", None),
            account("bad-id-with-hyphens", Some("ignored@northwind.example")),
        ];
        let (ids, logins) = normalized_accounts(&accounts);
        assert_eq!(ids, vec!["00ulena0novak0000005", "00upriya0shah0000001"]);
        assert_eq!(
            logins,
            vec![Some("lena.novak@northwind.example".to_owned()), None]
        );
    }
}
