//! Policies selected for an engagement, pinned to the published revisions in force: on the as-of
//! date of a point-in-time engagement, or at any time during an operating period. A revision is
//! in force from its effective date until the next published revision takes effect or the policy
//! is retired, the rule the policy register applies to today's date. While the engagement is open
//! the pins follow what has been published so far; closing it fixes them.

use chrono::NaiveDate;
use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    AuditEngagement,
    period::{EvidenceWindow, Governing, GoverningDateKind},
    selection_unavailable,
};
use crate::{AppError, errors, validation::positive_id};

/// Published revisions of the policies `$2` in workspace `$1` in force on some day in `[$3, $4)`,
/// each with the first such day.
const IN_FORCE_SQL: &str = "
    SELECT p.policy_id, p.revision, greatest(p.effective_from, $3) AS first_day
    FROM program_policy_publications p
    JOIN program_policies policy ON (policy.workspace_id, policy.id) = (p.workspace_id, p.policy_id)
    CROSS JOIN LATERAL (
        SELECT least(
            (SELECT min(q.effective_from) FROM program_policy_publications q
             WHERE (q.workspace_id, q.policy_id) = (p.workspace_id, p.policy_id)
               AND (q.effective_from, q.revision) > (p.effective_from, p.revision)),
            (policy.retired_at AT TIME ZONE 'UTC')::date
        ) AS ends_on
    ) next
    WHERE p.workspace_id = $1 AND p.policy_id = ANY($2)
      AND p.effective_from < $4
      AND (next.ends_on IS NULL OR (next.ends_on > $3 AND next.ends_on > p.effective_from))
    ORDER BY p.policy_id, p.effective_from, p.revision";

/// The days a policy is judged on: the as-of date alone, or the whole period.
fn days(window: EvidenceWindow) -> Option<(NaiveDate, NaiveDate)> {
    let from = match window.from {
        Some(from) => from,
        None => window.until.pred_opt()?,
    };
    Some((from, window.until))
}

/// Revisions of the policies in force in the window: `(policy, revision, first day in force)`.
async fn in_force(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_ids: &[i64],
    window: EvidenceWindow,
) -> Result<Vec<(i64, i32, NaiveDate)>, AppError> {
    let Some((from, until)) = days(window) else {
        return Ok(Vec::new());
    };
    sqlx::query_as(IN_FORCE_SQL)
        .bind(workspace_id)
        .bind(policy_ids)
        .bind(from)
        .bind(until)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// The first day in the window a revision of the policy is in force. A policy with none in
/// force there is judged by its next effective date after the window, which falls outside it;
/// a policy never published, retired before the window or of another workspace has no date.
pub(super) async fn governing(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: &str,
    window: EvidenceWindow,
) -> Result<Option<Governing>, AppError> {
    let Ok(policy_id) = positive_id(policy_id) else {
        return Ok(None);
    };
    let found = in_force(connection, workspace_id, &[policy_id], window).await?;
    let date = match found.first() {
        Some((_, _, first_day)) => Some(*first_day),
        None => sqlx::query_scalar::<_, Option<NaiveDate>>(
            "SELECT min(effective_from) FROM program_policy_publications
             WHERE workspace_id = $1 AND policy_id = $2 AND effective_from >= $3",
        )
        .bind(workspace_id)
        .bind(policy_id)
        .bind(window.until)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?,
    };
    Ok(date.map(|date| Governing {
        date,
        kind: GoverningDateKind::InForce,
    }))
}

/// Selects the policy for the engagement. It must have a revision in force in the window now.
pub(super) async fn attach(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    policy_id: &str,
) -> Result<(), AppError> {
    let policy_id = positive_id(policy_id)?;
    if in_force(
        connection,
        &engagement.workspace_id,
        &[policy_id],
        engagement.window(),
    )
    .await?
    .is_empty()
    {
        return Err(selection_unavailable());
    }
    sqlx::query(
        "INSERT INTO audit_engagement_policies (workspace_id, engagement_id, policy_id)
         VALUES ($1, $2, $3)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(policy_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// The policies selected for the engagement.
pub(super) async fn selected_ids(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<i64>, AppError> {
    sqlx::query_scalar(
        "SELECT policy_id FROM audit_engagement_policies
         WHERE workspace_id = $1 AND engagement_id = $2 ORDER BY policy_id",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The revisions the engagement pins: fixed at its last close while it is closed, otherwise the
/// revisions in force in its window as published so far.
async fn pins(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<(i64, i32)>, AppError> {
    if engagement.completed_at.is_some() {
        return sqlx::query_as(
            "SELECT policy_id, revision FROM audit_engagement_policy_pins
             WHERE workspace_id = $1 AND engagement_id = $2 ORDER BY policy_id, revision",
        )
        .bind(&engagement.workspace_id)
        .bind(&engagement.id)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable);
    }
    let policy_ids = selected_ids(&mut *connection, engagement).await?;
    Ok(in_force(
        connection,
        &engagement.workspace_id,
        &policy_ids,
        engagement.window(),
    )
    .await?
    .into_iter()
    .map(|(policy_id, revision, _)| (policy_id, revision))
    .collect())
}

/// Fixes the pins of an engagement being closed to the revisions in force in its window now.
pub(super) async fn freeze(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<(), AppError> {
    sqlx::query(
        "DELETE FROM audit_engagement_policy_pins WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let policy_ids = selected_ids(&mut *connection, engagement).await?;
    let (policies, revisions): (Vec<i64>, Vec<i32>) = in_force(
        &mut *connection,
        &engagement.workspace_id,
        &policy_ids,
        engagement.window(),
    )
    .await?
    .into_iter()
    .map(|(policy_id, revision, _)| (policy_id, revision))
    .unzip();
    sqlx::query(
        "INSERT INTO audit_engagement_policy_pins (workspace_id, engagement_id, policy_id, revision)
         SELECT $1, $2, policy_id, revision FROM unnest($3::bigint[], $4::integer[]) AS pin(policy_id, revision)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(&policies)
    .bind(&revisions)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Policies counted against the shared selection limit: each policy once, whatever number of
/// revisions were in force.
pub(super) fn count(selected: &[SelectedPolicy]) -> usize {
    let mut policies: Vec<&str> = selected.iter().map(|row| row.policy_id.as_str()).collect();
    policies.dedup();
    policies.len()
}

/// A policy revision pinned to the engagement. The handoff also carries its text.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SelectedPolicy {
    policy_id: String,
    revision: i32,
    title: String,
    /// The day this revision came into force.
    effective_from: NaiveDate,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<String>,
}

/// Pinned revisions in policy and revision order, with their text when `with_content`.
pub(super) async fn selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    with_content: bool,
) -> Result<Vec<SelectedPolicy>, AppError> {
    let (policies, revisions): (Vec<i64>, Vec<i32>) = pins(&mut *connection, engagement)
        .await?
        .into_iter()
        .unzip();
    sqlx::query_as(
        "SELECT pin.policy_id::text AS policy_id, pin.revision, r.title, p.effective_from,
                CASE WHEN $4 THEN r.content END AS content
         FROM unnest($2::bigint[], $3::integer[]) AS pin(policy_id, revision)
         JOIN program_policy_publications p
           ON (p.workspace_id, p.policy_id, p.revision) = ($1, pin.policy_id, pin.revision)
         JOIN program_policy_revisions r
           ON (r.workspace_id, r.policy_id, r.revision) = ($1, pin.policy_id, pin.revision)
         ORDER BY pin.policy_id, pin.revision",
    )
    .bind(&engagement.workspace_id)
    .bind(&policies)
    .bind(&revisions)
    .bind(with_content)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}
