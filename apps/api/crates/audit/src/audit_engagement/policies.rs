//! Policies selected for an engagement: both legacy dynamic `policyIds` selections (pinned to
//! the published revisions in force during the window, fixed on close) and explicit
//! `policyVersionSelections` frozen immediately at selection with immutable digest, approval
//! record, effective/superseded dates, and approved text (IAN-110).

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as SqlJson};
use utoipa::ToSchema;

use super::{
    AuditEngagement, engagement_in_scope,
    period::{EvidenceWindow, Governing, GoverningDateKind},
    policy_event, selection_unavailable,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::policies::{
        acknowledgements::revision_digest,
        exceptions::audited::{self, AuditedPolicyException, AuditedWindow},
        pictures::{self, PolicyPicture},
        second_text::{SecondText, second_text_sql},
        timeline::{PolicyApprovalRecord, published_version_detail},
    },
    errors::{self, invalid, not_found},
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::positive_id,
};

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

const APPROVAL_SQL: &str = concat!(
    "jsonb_build_object(
        'decision', review.decision,
        'reason', review.reason,
        'reviewedAt', review.reviewed_at,
        'reviewedByMemberId', review.reviewed_by_member_id,
        'reviewedBy', ",
    person_sql!("p.workspace_id", "review.reviewed_by_member_id"),
    ",
        'singleOperator', review.single_operator,
        'publishedAt', p.published_at,
        'publishedByMemberId', p.published_by_member_id,
        'publishedBy', ",
    person_sql!("p.workspace_id", "p.published_by_member_id"),
    ",
        'approvalRecorded', COALESCE(p.approval_recorded, true)
    )"
);

/// An explicit published policy revision frozen immediately into the engagement at selection time.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyVersionSelection {
    pub policy_id: String,
    pub revision: i32,
}

impl PolicyVersionSelection {
    pub(super) fn valid(&self) -> bool {
        self.ids().is_ok()
    }

    pub(super) fn ids(&self) -> Result<(i64, i32), AppError> {
        let policy_id = positive_id(&self.policy_id)?;
        if self.revision <= 0 {
            return Err(invalid());
        }
        Ok((policy_id, self.revision))
    }
}

/// A policy revision pinned to the engagement. The handoff and detail inspect route also carry
/// its approved text.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelectedPolicy {
    pub policy_id: String,
    pub revision: i32,
    pub title: String,
    /// The day this revision came into force.
    pub effective_from: NaiveDate,
    #[schema(required = true)]
    pub superseded_on: Option<NaiveDate>,
    pub revision_digest: String,
    pub approval: PolicyApprovalRecord,
    /// True when frozen immediately at selection in `audit_engagement_policy_versions`.
    pub frozen: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// The same policy in a second language; absent for a policy with one text and wherever `content` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_text: Option<SecondText>,
    /// The language of the text that was marked as possibly out of date when the revision was
    /// approved; absent when neither was, and wherever `secondText` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outdated_language: Option<String>,
    /// How many approved exceptions to the policy were in force during the engagement's window.
    pub exception_count: usize,
    /// Those exceptions; absent wherever `content` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exceptions: Option<Vec<AuditedPolicyException>>,
}

impl NamesPeople for SelectedPolicy {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = self.approval.people();
        people.extend(
            self.exceptions
                .iter_mut()
                .flatten()
                .flat_map(NamesPeople::people),
        );
        people
    }
}

/// Full read-only policy revision pinned to an engagement, including approved body text.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelectedPolicyDetail {
    pub policy_id: String,
    pub revision: i32,
    pub title: String,
    pub content: String,
    /// The same policy in a second language; absent for a policy with one text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub second_text: Option<SecondText>,
    pub effective_from: NaiveDate,
    #[schema(required = true)]
    pub superseded_on: Option<NaiveDate>,
    pub revision_digest: String,
    pub approval: PolicyApprovalRecord,
    pub frozen: bool,
    /// The approved exceptions to the policy in force during the engagement's window.
    pub exceptions: Vec<AuditedPolicyException>,
    /// The pictures the text names, when one policy is read. A list and the audit package leave them out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pictures: Vec<PolicyPicture>,
}

impl NamesPeople for SelectedPolicyDetail {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = self.approval.people();
        people.extend(self.exceptions.iter_mut().flat_map(NamesPeople::people));
        people
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditEngagementPolicyResponse {
    pub access: Member,
    pub policy: SelectedPolicyDetail,
}

/// SQL: the mark on one text of the frozen version `held`. An approved revision can't be edited, so
/// the revision still holds the mark it was approved with.
macro_rules! outdated_language_sql {
    () => {
        "(SELECT approved.outdated_language FROM program_policy_revisions approved
          WHERE (approved.workspace_id, approved.policy_id, approved.revision)
              = (held.workspace_id, held.policy_id, held.revision))"
    };
}

#[derive(FromRow)]
struct FrozenPolicyRow {
    policy_id: i64,
    revision: i32,
    revision_digest: String,
    title: String,
    content: Option<String>,
    #[sqlx(json(nullable))]
    second_text: Option<SecondText>,
    /// Read only for a package.
    #[sqlx(default)]
    outdated_language: Option<String>,
    effective_from: NaiveDate,
    superseded_on: Option<NaiveDate>,
    #[sqlx(json)]
    approval: PolicyApprovalRecord,
}

#[derive(FromRow)]
struct PinnedPolicyRow {
    policy_id: i64,
    revision: i32,
    title: String,
    content: String,
    #[sqlx(json(nullable))]
    second_text: Option<SecondText>,
    outdated_language: Option<String>,
    effective_from: NaiveDate,
    superseded_on: Option<NaiveDate>,
    #[sqlx(json)]
    approval: PolicyApprovalRecord,
}

/// The days a policy is judged on: the as-of date alone, or the whole period.
pub(super) fn days(window: EvidenceWindow) -> Option<(NaiveDate, NaiveDate)> {
    let from = match window.from {
        Some(from) => from,
        None => window.until.pred_opt()?,
    };
    Some((from, window.until))
}

/// Revisions of the policies in force in the window: `(policy, revision, first day in force)`.
pub(super) async fn in_force(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_ids: &[i64],
    window: EvidenceWindow,
) -> Result<Vec<(i64, i32, NaiveDate)>, AppError> {
    if policy_ids.is_empty() {
        return Ok(Vec::new());
    }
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

/// Evaluates whether a specific published `(policy_id, revision)` was in force during `window`
/// using the same interval overlap rule as [`IN_FORCE_SQL`].
///
/// Returns `Ok(None)` for drafts, unapproved/unpublished revisions, zero-day superseded revisions,
/// or missing/cross-workspace policies; otherwise returns `Ok(Some((governing, in_period)))`.
pub(super) async fn assess_version(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: &str,
    revision: i32,
    window: EvidenceWindow,
) -> Result<Option<(Governing, bool)>, AppError> {
    let Ok(policy_id) = positive_id(policy_id) else {
        return Ok(None);
    };
    if revision <= 0 {
        return Ok(None);
    }
    let Some((from, until)) = days(window) else {
        return Ok(None);
    };
    let row = sqlx::query_as::<_, (NaiveDate, Option<NaiveDate>)>(
        "SELECT p.effective_from,
                least(
                    (SELECT min(q.effective_from) FROM program_policy_publications q
                     WHERE (q.workspace_id, q.policy_id) = (p.workspace_id, p.policy_id)
                       AND (q.effective_from, q.revision) > (p.effective_from, p.revision)),
                    (policy.retired_at AT TIME ZONE 'UTC')::date
                ) AS ends_on
         FROM program_policy_publications p
         JOIN program_policies policy
           ON (policy.workspace_id, policy.id) = (p.workspace_id, p.policy_id)
         WHERE p.workspace_id = $1 AND p.policy_id = $2 AND p.revision = $3",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .bind(revision)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;

    let Some((effective_from, ends_on)) = row else {
        return Ok(None);
    };
    if ends_on.is_some_and(|end| end <= effective_from) {
        return Ok(None);
    }
    let overlaps = effective_from < until && ends_on.is_none_or(|end| end > from);
    let date = if overlaps {
        effective_from.max(from)
    } else {
        effective_from
    };
    Ok(Some((
        Governing {
            date,
            kind: GoverningDateKind::InForce,
        },
        overlaps,
    )))
}

/// Selects the policy for the engagement (`policyIds`). It must have a revision in force in the
/// window now.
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

/// Freezes a specific published policy revision immediately into
/// `audit_engagement_policy_versions`. Refuses drafts, unapproved/unpublished revisions, and
/// revisions not in force during the engagement's window.
pub(super) async fn attach_version(
    connection: &mut PgConnection,
    actor: &Member,
    engagement: &AuditEngagement,
    selection: &PolicyVersionSelection,
) -> Result<(), AppError> {
    let (policy_id, revision) = selection.ids()?;
    let Some((from, until)) = days(engagement.window()) else {
        return Err(selection_unavailable());
    };
    let detail =
        published_version_detail(connection, &engagement.workspace_id, policy_id, revision)
            .await?
            .ok_or_else(selection_unavailable)?;
    if detail
        .superseded_on
        .is_some_and(|end| end <= detail.effective_from)
        || !(detail.effective_from < until && detail.superseded_on.is_none_or(|end| end > from))
    {
        return Err(selection_unavailable());
    }
    let second = detail.second_text.as_ref();
    sqlx::query(
        "INSERT INTO audit_engagement_policy_versions
             (workspace_id, engagement_id, policy_id, revision, revision_digest, title, content,
              effective_from, superseded_on, approval, selected_by_member_id,
              text_language, second_language, second_title, second_content, prevailing_language)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(detail.policy_id)
    .bind(detail.revision)
    .bind(&detail.revision_digest)
    .bind(&detail.title)
    .bind(&detail.content)
    .bind(detail.effective_from)
    .bind(detail.superseded_on)
    .bind(SqlJson(&detail.approval))
    .bind(&actor.member_id)
    .bind(second.map(|text| text.first_language.as_str()))
    .bind(second.map(|text| text.language.as_str()))
    .bind(second.map(|text| text.title.as_str()))
    .bind(second.map(|text| text.content.as_str()))
    .bind(second.map(|text| text.prevailing_language.as_str()))
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// The policies selected for the engagement via `policyIds`.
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

/// Explicit `(policy_id, revision)` pairs already frozen in `audit_engagement_policy_versions`.
pub(super) async fn held_versions(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<(i64, i32)>, AppError> {
    sqlx::query_as(
        "SELECT policy_id, revision FROM audit_engagement_policy_versions
         WHERE workspace_id = $1 AND engagement_id = $2 ORDER BY policy_id, revision",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The revisions the engagement pins via `policyIds`: fixed at its last close while it is closed,
/// otherwise the revisions in force in its window as published so far.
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

/// Policies counted against the shared selection limit: each explicitly frozen policy version
/// counts once, while dynamic `policyIds` pins count each policy once regardless of how many
/// revisions were in force.
pub(super) fn count(selected: &[SelectedPolicy]) -> usize {
    let frozen_count = selected.iter().filter(|row| row.frozen).count();
    let mut dynamic_policies: Vec<&str> = selected
        .iter()
        .filter(|row| !row.frozen)
        .map(|row| row.policy_id.as_str())
        .collect();
    dynamic_policies.sort_unstable();
    dynamic_policies.dedup();
    frozen_count + dynamic_policies.len()
}

/// `(policy, revision)` pairs with their approval, superseded dates as they stood at `as_of`, or
/// today without one.
async fn load_pinned_rows(
    connection: &mut PgConnection,
    workspace_id: &str,
    as_of: Option<DateTime<Utc>>,
    pairs: &[(i64, i32)],
    with_content: bool,
) -> Result<Vec<(i64, i32, SelectedPolicy)>, AppError> {
    if pairs.is_empty() {
        return Ok(Vec::new());
    }
    let (policies, revisions): (Vec<i64>, Vec<i32>) = pairs.iter().copied().unzip();
    let query = format!(
        "SELECT pin.policy_id, pin.revision, r.title, r.content, {second_text} AS second_text,
                r.outdated_language, p.effective_from,
                least(
                    (SELECT min(q.effective_from)
                     FROM program_policy_publications q
                     WHERE (q.workspace_id, q.policy_id) = (p.workspace_id, p.policy_id)
                       AND (q.effective_from, q.revision) > (p.effective_from, p.revision)
                       AND ($4::timestamptz IS NULL OR q.published_at <= $4)),
                    CASE WHEN $4::timestamptz IS NULL OR policy.retired_at <= $4
                         THEN (policy.retired_at AT TIME ZONE 'UTC')::date
                    END
                ) AS superseded_on,
                {APPROVAL_SQL} AS approval
         FROM unnest($2::bigint[], $3::integer[]) AS pin(policy_id, revision)
         JOIN program_policy_publications p
           ON (p.workspace_id, p.policy_id, p.revision) = ($1, pin.policy_id, pin.revision)
         JOIN program_policies policy
           ON (policy.workspace_id, policy.id) = ($1, pin.policy_id)
         JOIN program_policy_revisions r
           ON (r.workspace_id, r.policy_id, r.revision) = ($1, pin.policy_id, pin.revision)
         JOIN program_policy_reviews review
           ON (review.workspace_id, review.policy_id, review.revision)
            = ($1, pin.policy_id, pin.revision)
         ORDER BY pin.policy_id, pin.revision",
        second_text = second_text_sql!("r"),
    );
    let rows = sqlx::query_as::<_, PinnedPolicyRow>(sqlx::AssertSqlSafe(&query[..]))
        .bind(workspace_id)
        .bind(&policies)
        .bind(&revisions)
        .bind(as_of)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let digest = revision_digest(
            workspace_id,
            row.policy_id,
            row.revision,
            &row.title,
            &row.content,
            row.second_text.as_ref(),
        )?;
        out.push((
            row.policy_id,
            row.revision,
            SelectedPolicy {
                policy_id: row.policy_id.to_string(),
                revision: row.revision,
                title: row.title,
                effective_from: row.effective_from,
                superseded_on: row.superseded_on,
                revision_digest: digest,
                approval: row.approval,
                frozen: false,
                content: with_content.then_some(row.content),
                second_text: row.second_text.filter(|_| with_content),
                outdated_language: row.outdated_language.filter(|_| with_content),
                exception_count: 0,
                exceptions: None,
            },
        ));
    }
    Ok(out)
}

/// The approved text of every revision of `policy_ids` in force on some day of `window`, for a
/// download outside an engagement.
pub(crate) async fn in_force_texts(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_ids: &[i64],
    window: EvidenceWindow,
) -> Result<Vec<SelectedPolicy>, AppError> {
    let pairs: Vec<(i64, i32)> = in_force(connection, workspace_id, policy_ids, window)
        .await?
        .into_iter()
        .map(|(policy_id, revision, _)| (policy_id, revision))
        .collect();
    let rows = load_pinned_rows(&mut *connection, workspace_id, None, &pairs, true).await?;
    let (from, until) = days(window).ok_or_else(errors::invalid)?;
    let window = AuditedWindow {
        from,
        until,
        closed_at: None,
        withheld: false,
    };
    let exceptions = audited::in_window(connection, workspace_id, policy_ids, window).await?;
    Ok(rows
        .into_iter()
        .map(|(policy_id, _, mut policy)| {
            let of_policy = exceptions.get(&policy_id).cloned().unwrap_or_default();
            policy.exception_count = of_policy.len();
            policy.exceptions = Some(of_policy);
            policy
        })
        .collect())
}

/// Pinned revisions in `(policy_id, revision)` order, merging explicitly frozen
/// `audit_engagement_policy_versions` rows with dynamic/closed `audit_engagement_policies` pins
/// (preferring the frozen snapshot on duplicate `(policy_id, revision)`).
pub(super) async fn selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    with_content: bool,
) -> Result<Vec<SelectedPolicy>, AppError> {
    let frozen_rows = sqlx::query_as::<_, FrozenPolicyRow>(concat!(
        "SELECT policy_id, revision, revision_digest, title,
                CASE WHEN $3 THEN content END AS content,
                CASE WHEN $3 THEN ",
        second_text_sql!("held"),
        " END AS second_text,
                CASE WHEN $3 THEN ",
        outdated_language_sql!(),
        " END AS outdated_language,
                effective_from, superseded_on, approval
         FROM audit_engagement_policy_versions held
         WHERE workspace_id = $1 AND engagement_id = $2
         ORDER BY policy_id, revision"
    ))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(with_content)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut merged: BTreeMap<(i64, i32), SelectedPolicy> = BTreeMap::new();
    for row in frozen_rows {
        merged.insert(
            (row.policy_id, row.revision),
            SelectedPolicy {
                policy_id: row.policy_id.to_string(),
                revision: row.revision,
                title: row.title,
                effective_from: row.effective_from,
                superseded_on: row.superseded_on,
                revision_digest: row.revision_digest,
                approval: row.approval,
                frozen: true,
                content: row.content,
                second_text: row.second_text,
                outdated_language: row.outdated_language,
                exception_count: 0,
                exceptions: None,
            },
        );
    }

    let pin_pairs: Vec<(i64, i32)> = pins(&mut *connection, engagement)
        .await?
        .into_iter()
        .filter(|key| !merged.contains_key(key))
        .collect();
    for (policy_id, revision, entry) in load_pinned_rows(
        connection,
        &engagement.workspace_id,
        engagement.completed_at,
        &pin_pairs,
        with_content,
    )
    .await?
    {
        merged.entry((policy_id, revision)).or_insert(entry);
    }

    let mut policy_ids: Vec<i64> = merged.keys().map(|(policy_id, _)| *policy_id).collect();
    policy_ids.dedup();
    let exceptions = exceptions(connection, engagement, &policy_ids).await?;
    for ((policy_id, _), entry) in &mut merged {
        let of_policy = exceptions.get(policy_id);
        entry.exception_count = of_policy.map_or(0, Vec::len);
        entry.exceptions = with_content.then(|| of_policy.cloned().unwrap_or_default());
    }

    Ok(merged.into_values().collect())
}

/// The approved exceptions to the policies in force during the engagement's window, by policy. An engagement
/// that shares only redacted copies of any record type shows them without the exempt name and the reasons.
async fn exceptions(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    policy_ids: &[i64],
) -> Result<BTreeMap<i64, Vec<AuditedPolicyException>>, AppError> {
    let Some((from, until)) = days(engagement.window()) else {
        return Ok(BTreeMap::new());
    };
    let window = AuditedWindow {
        from,
        until,
        closed_at: engagement.completed_at,
        withheld: !engagement.restricted_export_classes.is_empty(),
    };
    audited::in_window(connection, &engagement.workspace_id, policy_ids, window).await
}

/// Loads one `(policy_id, revision)` if it is selected in `engagement` (either frozen in
/// `audit_engagement_policy_versions` or resolved via `audit_engagement_policies` pins), including
/// full approved text.
pub(super) async fn find_selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    policy_id: i64,
    revision: i32,
) -> Result<Option<SelectedPolicyDetail>, AppError> {
    let frozen = sqlx::query_as::<_, FrozenPolicyRow>(concat!(
        "SELECT policy_id, revision, revision_digest, title, content, ",
        second_text_sql!("held"),
        " AS second_text,
                effective_from, superseded_on, approval
         FROM audit_engagement_policy_versions held
         WHERE workspace_id = $1 AND engagement_id = $2 AND policy_id = $3 AND revision = $4"
    ))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(policy_id)
    .bind(revision)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    if let Some(row) = frozen {
        return Ok(Some(SelectedPolicyDetail {
            policy_id: row.policy_id.to_string(),
            revision: row.revision,
            title: row.title,
            content: row.content.unwrap_or_default(),
            second_text: row.second_text,
            effective_from: row.effective_from,
            superseded_on: row.superseded_on,
            revision_digest: row.revision_digest,
            approval: row.approval,
            frozen: true,
            exceptions: exceptions(connection, engagement, &[policy_id])
                .await?
                .remove(&policy_id)
                .unwrap_or_default(),
            pictures: Vec::new(),
        }));
    }

    let pinned = if engagement.completed_at.is_some() {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                 SELECT 1 FROM audit_engagement_policy_pins
                 WHERE workspace_id = $1 AND engagement_id = $2
                   AND policy_id = $3 AND revision = $4
             )",
        )
        .bind(&engagement.workspace_id)
        .bind(&engagement.id)
        .bind(policy_id)
        .bind(revision)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
    } else {
        let selected_policy = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                 SELECT 1 FROM audit_engagement_policies
                 WHERE workspace_id = $1 AND engagement_id = $2 AND policy_id = $3
             )",
        )
        .bind(&engagement.workspace_id)
        .bind(&engagement.id)
        .bind(policy_id)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
        selected_policy
            && in_force(
                &mut *connection,
                &engagement.workspace_id,
                &[policy_id],
                engagement.window(),
            )
            .await?
            .iter()
            .any(|(_, rev, _)| *rev == revision)
    };
    if !pinned {
        return Ok(None);
    }

    let mut rows = load_pinned_rows(
        &mut *connection,
        &engagement.workspace_id,
        engagement.completed_at,
        &[(policy_id, revision)],
        true,
    )
    .await?;
    let exceptions = exceptions(connection, engagement, &[policy_id])
        .await?
        .remove(&policy_id)
        .unwrap_or_default();
    Ok(rows.pop().map(|(_, _, entry)| SelectedPolicyDetail {
        policy_id: entry.policy_id,
        revision: entry.revision,
        title: entry.title,
        content: entry.content.unwrap_or_default(),
        second_text: entry.second_text,
        effective_from: entry.effective_from,
        superseded_on: entry.superseded_on,
        revision_digest: entry.revision_digest,
        approval: entry.approval,
        frozen: false,
        exceptions,
        pictures: Vec::new(),
    }))
}

#[utoipa::path(
    get,
    path = "/api/audit-engagements/{id}/policies/{policy_id}/revisions/{revision}",
    operation_id = "getAuditEngagementPolicy",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("policy_id" = String, Path, description = "Selected policy ID"),
        ("revision" = String, Path, description = "Selected policy revision number")
    ),
    responses(
        (status = 200, description = "Approved policy revision pinned to the engagement, with full body text, digest, and approval record", body = AuditEngagementPolicyResponse),
        (status = 400, description = "Invalid engagement ID, policy ID, or revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Policy revision is not selected for this engagement; reviewer attempts are recorded with no policy content", body = ApiError),
        (status = 404, description = "Engagement or policy revision unavailable in this scope", body = ApiError),
        (status = 500, description = "Policy revision could not be read", body = ApiError)
    )
)]
pub async fn get_engagement_policy(
    State(state): State<AppState>,
    Path((id, policy_id, revision)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Json<AuditEngagementPolicyResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    if !valid_id(&id) {
        return Err(invalid());
    }
    let policy_id = positive_id(&policy_id)?;
    let revision = i32::try_from(positive_id(&revision)?).map_err(|_| invalid())?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;

    let Some(mut detail) = find_selected(&mut tx, &engagement, policy_id, revision).await? else {
        if member.is_reviewer() {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                     SELECT 1 FROM program_policy_revisions
                     WHERE workspace_id = $1 AND policy_id = $2 AND revision = $3
                 )",
            )
            .bind(&member.workspace_id)
            .bind(policy_id)
            .bind(revision)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            policy_event(
                &mut tx,
                &member,
                "audit_policy_access_denied",
                &engagement.id,
                None,
                exists.then_some((policy_id, revision)),
            )
            .await?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            return Err(errors::forbidden(ErrorCode::PolicyAccessDenied));
        }
        return Err(not_found());
    };

    policy_event(
        &mut tx,
        &member,
        "audit_policy_read",
        &engagement.id,
        None,
        Some((policy_id, revision)),
    )
    .await?;
    let second = detail
        .second_text
        .as_ref()
        .map(|text| text.content.as_str());
    let texts = [detail.content.as_str()].into_iter().chain(second);
    detail.pictures = pictures::load(&mut tx, &member.workspace_id, texts)
        .await?
        .sent();
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut detail]);
    Ok(Json(AuditEngagementPolicyResponse {
        access: member,
        policy: detail,
    }))
}
