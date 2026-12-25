//! The approved exceptions an audit engagement shows beside a policy: those in force on some day of its
//! window.

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{FROM, PolicyExceptionEnd};
use crate::{
    AppError, errors,
    people::{NamesPeople, PersonRef, person_json},
};

/// The days an engagement looks at, and what it may show of an exception.
#[derive(Clone, Copy)]
pub struct AuditedWindow {
    pub from: NaiveDate,
    /// The first day after the window.
    pub until: NaiveDate,
    /// When the engagement was closed: whatever happened later is left out.
    pub closed_at: Option<DateTime<Utc>>,
    /// Leaves out the exempt name and the reasons, because the engagement shares redacted copies only.
    pub withheld: bool,
}

/// An approved exception to a policy that was in force during an audit's window.
#[derive(Clone, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditedPolicyException {
    pub id: String,
    #[serde(skip)]
    policy_id: i64,
    /// The version in force when it was proposed.
    pub policy_revision: i32,
    /// Whether a person is exempt, and not a team, system or device.
    pub exempts_person: bool,
    /// Who or what is exempt; null when the engagement shares redacted copies only.
    #[schema(required = true)]
    pub exempt: Option<String>,
    /// Why; null when the engagement shares redacted copies only.
    #[schema(required = true)]
    pub reason: Option<String>,
    pub proposed_at: DateTime<Utc>,
    #[sqlx(json)]
    pub proposed_by: PersonRef,
    /// It is in force from this moment.
    pub approved_at: DateTime<Utc>,
    #[sqlx(json)]
    pub approved_by: PersonRef,
    /// The approver's reason; null when the engagement shares redacted copies only.
    #[schema(required = true)]
    pub approval_reason: Option<String>,
    /// The proposer or the exempt person approved it because no other approver was left.
    pub single_operator: bool,
    /// The last UTC day that was agreed.
    pub expires_on: NaiveDate,
    /// The last UTC day it is in force: the agreed one, or the earlier day it was ended or its policy retired.
    pub in_force_until: NaiveDate,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub end: Option<PolicyExceptionEnd>,
}

impl AuditedPolicyException {
    /// Whether the policy's retirement ended it: it stopped before the agreed day, and nobody ended it that day.
    pub fn ended_by_retirement(&self) -> bool {
        let ended_on = self.end.as_ref().map(|end| end.ended_at.date_naive());
        self.in_force_until != self.expires_on && ended_on != Some(self.in_force_until)
    }
}

impl NamesPeople for AuditedPolicyException {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.proposed_by, &mut self.approved_by];
        people.extend(self.end.as_mut().map(|end| &mut end.ended_by));
        people
    }
}

/// The exceptions to the policies `policy_ids` in force during `window`, by policy, oldest approval first.
/// A retired policy leaves nothing to be exempt from, so its exceptions are in force until the day it was retired.
pub async fn in_window(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_ids: &[i64],
    window: AuditedWindow,
) -> Result<BTreeMap<i64, Vec<AuditedPolicyException>>, AppError> {
    let mut found: BTreeMap<i64, Vec<AuditedPolicyException>> = BTreeMap::new();
    if policy_ids.is_empty() {
        return Ok(found);
    }
    let ended = "(exception.ended_at IS NOT NULL
                  AND ($5::timestamptz IS NULL OR exception.ended_at <= $5))";
    let in_force_until = format!(
        "LEAST(exception.expires_on,
               CASE WHEN {ended} THEN (exception.ended_at AT TIME ZONE 'UTC')::date END,
               (SELECT (policy.retired_at AT TIME ZONE 'UTC')::date FROM program_policies policy
                WHERE (policy.workspace_id, policy.id) = (exception.workspace_id, exception.policy_id)
                  AND ($5 IS NULL OR policy.retired_at <= $5)))"
    );
    let rows = sqlx::query_as::<_, AuditedPolicyException>(sqlx::AssertSqlSafe(format!(
        "SELECT exception.id::text AS id, exception.policy_id, exception.policy_revision,
                exception.person_id IS NOT NULL AS exempts_person,
                CASE WHEN NOT $6::boolean THEN COALESCE(person.display_name, exception.subject) END AS exempt,
                CASE WHEN NOT $6 THEN exception.reason END AS reason,
                exception.proposed_at, {proposed_by} AS proposed_by,
                decision.decided_at AS approved_at, {approved_by} AS approved_by,
                CASE WHEN NOT $6 THEN decision.reason END AS approval_reason,
                decision.single_operator, exception.expires_on, {in_force_until} AS in_force_until,
                CASE WHEN {ended} THEN jsonb_build_object(
                    'endedAt', exception.ended_at, 'endedBy', {ended_by}) END AS \"end\"
         {FROM} AND exception.policy_id = ANY($2) AND decision.decision = 'approved'
           AND ($5 IS NULL OR decision.decided_at <= $5)
           AND (decision.decided_at AT TIME ZONE 'UTC')::date < $4
           AND {in_force_until} >= $3
         ORDER BY exception.policy_id, decision.decided_at, exception.id",
        proposed_by = person_json("exception.workspace_id", "exception.proposed_by_member_id"),
        approved_by = person_json("decision.workspace_id", "decision.decided_by_member_id"),
        ended_by = person_json("exception.workspace_id", "exception.ended_by_member_id"),
    )))
    .bind(workspace_id)
    .bind(policy_ids)
    .bind(window.from)
    .bind(window.until)
    .bind(window.closed_at)
    .bind(window.withheld)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    for row in rows {
        found.entry(row.policy_id).or_default().push(row);
    }
    Ok(found)
}
