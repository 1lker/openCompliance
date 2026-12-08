//! Standalone policy timeline and point-in-time / operating-period version lookup (IAN-110).
//!
//! Computes `effective_from` and `superseded_on` using the same canonical interval rule as
//! `audit_engagement::policies` so operator timelines and audit engagement pins always agree.

use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::{IntoParams, ToSchema};

use super::{
    PolicyChange, PolicyLifecycleState, PolicyReviewDecision, acknowledgements::revision_digest,
    require_policy, validate_calendar_date,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    control_register::{invalid, not_found, positive_id},
    errors,
    people::{NamesPeople, PersonRef, person_sql},
};

/// Canonical SQL expression for the UTC date a published revision `publication` of `policy`
/// ceased to be in force (either superseded by a later effective publication or retired).
pub(crate) const SUPERSEDED_ON_SQL: &str = "CASE WHEN publication.revision IS NULL THEN NULL
             ELSE least(
                 (SELECT min(q.effective_from)
                  FROM program_policy_publications q
                  WHERE (q.workspace_id, q.policy_id) = (publication.workspace_id, publication.policy_id)
                    AND (q.effective_from, q.revision) > (publication.effective_from, publication.revision)),
                 (policy.retired_at AT TIME ZONE 'UTC')::date
             )
        END";

const TIMELINE_SELECT: &str = concat!(
    "SELECT draft.revision,
        draft.title,
        draft.content,
        lifecycle.state,
        CASE WHEN draft.change_class IS NULL THEN 'null'::jsonb
             ELSE jsonb_build_object('class', draft.change_class, 'reason', draft.change_reason)
        END AS change,
        publication.effective_from,
        CASE WHEN publication.revision IS NULL THEN NULL
             ELSE least(
                 (SELECT min(q.effective_from)
                  FROM program_policy_publications q
                  WHERE (q.workspace_id, q.policy_id) = (publication.workspace_id, publication.policy_id)
                    AND (q.effective_from, q.revision) > (publication.effective_from, publication.revision)),
                 (policy.retired_at AT TIME ZONE 'UTC')::date
             )
        END AS superseded_on,
        CASE WHEN review.revision IS NULL THEN 'null'::jsonb
             ELSE jsonb_build_object(
                 'decision', review.decision,
                 'reason', review.reason,
                 'reviewedAt', review.reviewed_at,
                 'reviewedByMemberId', review.reviewed_by_member_id,
                 'reviewedBy', ",
    person_sql!("draft.workspace_id", "review.reviewed_by_member_id"),
    ",
                 'singleOperator', review.single_operator,
                 'publishedAt', publication.published_at,
                 'publishedByMemberId', publication.published_by_member_id,
                 'publishedBy', ",
    person_sql!("draft.workspace_id", "publication.published_by_member_id"),
    ",
                 'approvalRecorded', COALESCE(publication.approval_recorded, true)
             )
        END AS approval
     FROM program_policy_revisions draft
     JOIN program_policies policy
       ON (policy.workspace_id, policy.id) = (draft.workspace_id, draft.policy_id)
     JOIN program_policy_revision_lifecycle lifecycle
       ON (lifecycle.workspace_id, lifecycle.policy_id, lifecycle.revision)
          = (draft.workspace_id, draft.policy_id, draft.revision)
     LEFT JOIN program_policy_reviews review
       ON (review.workspace_id, review.policy_id, review.revision)
          = (draft.workspace_id, draft.policy_id, draft.revision)
     LEFT JOIN program_policy_publications publication
       ON (publication.workspace_id, publication.policy_id, publication.revision)
          = (draft.workspace_id, draft.policy_id, draft.revision)
     WHERE draft.workspace_id = $1 AND draft.policy_id = $2"
);

/// Approval and publication metadata attached to a policy revision.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyApprovalRecord {
    pub decision: PolicyReviewDecision,
    pub reason: String,
    pub reviewed_at: DateTime<Utc>,
    pub reviewed_by_member_id: String,
    pub reviewed_by: PersonRef,
    pub single_operator: bool,
    #[schema(required = true)]
    pub published_at: Option<DateTime<Utc>>,
    #[schema(required = true)]
    pub published_by_member_id: Option<String>,
    #[schema(required = true)]
    pub published_by: Option<PersonRef>,
    pub approval_recorded: bool,
}

impl NamesPeople for PolicyApprovalRecord {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut refs = vec![&mut self.reviewed_by];
        if let Some(published_by) = self.published_by.as_mut() {
            refs.push(published_by);
        }
        refs
    }
}

/// One revision entry on a policy's timeline.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = PolicyTimelineVersion)]
pub struct VersionTimelineEntry {
    pub revision: i32,
    pub title: String,
    pub state: PolicyLifecycleState,
    #[schema(required = true)]
    pub change: Option<PolicyChange>,
    pub revision_digest: String,
    #[schema(required = true)]
    pub effective_from: Option<NaiveDate>,
    #[schema(required = true)]
    pub superseded_on: Option<NaiveDate>,
    pub in_force_for_query: bool,
    #[schema(required = true)]
    pub approval: Option<PolicyApprovalRecord>,
}

/// Canonical published revision details, reused by audit engagement freezing and inspection.
#[derive(Clone, Debug)]
pub struct PublishedVersionDetail {
    pub policy_id: i64,
    pub revision: i32,
    pub title: String,
    pub content: String,
    pub revision_digest: String,
    pub effective_from: NaiveDate,
    pub superseded_on: Option<NaiveDate>,
    pub approval: PolicyApprovalRecord,
}

/// Point-in-time or period filter mode for [`versions_for_policy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimelineQueryMode {
    All,
    AsOf(NaiveDate),
    Period { from: NaiveDate, to: NaiveDate },
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct PolicyTimelineQuery {
    /// Return which version was in force on this UTC date (`YYYY-MM-DD`). Mutually exclusive with `from`/`to`.
    pub as_of: Option<NaiveDate>,
    /// Start of inclusive UTC period (`YYYY-MM-DD`). Must be paired with `to`.
    pub from: Option<NaiveDate>,
    /// End of inclusive UTC period (`YYYY-MM-DD`). Must be paired with `from`.
    pub to: Option<NaiveDate>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyTimelineQueryEcho {
    #[schema(required = true)]
    pub as_of: Option<NaiveDate>,
    #[schema(required = true)]
    pub from: Option<NaiveDate>,
    #[schema(required = true)]
    pub to: Option<NaiveDate>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyTimelineResponse {
    pub access: Member,
    pub policy_id: String,
    pub query: PolicyTimelineQueryEcho,
    pub in_force_revisions: Vec<i32>,
    pub versions: Vec<VersionTimelineEntry>,
}

#[derive(FromRow)]
struct TimelineRow {
    revision: i32,
    title: String,
    content: String,
    state: PolicyLifecycleState,
    #[sqlx(json)]
    change: Option<PolicyChange>,
    effective_from: Option<NaiveDate>,
    superseded_on: Option<NaiveDate>,
    #[sqlx(json)]
    approval: Option<PolicyApprovalRecord>,
}

#[derive(FromRow)]
struct PublishedRevisionLifecycleRow {
    title: String,
    content: String,
    effective_from: Option<NaiveDate>,
    superseded_on: Option<NaiveDate>,
}

/// Canonical published revision lifecycle metadata shared by `timeline` and `roster`.
pub(crate) struct PublishedRevisionLifecycle {
    pub title: String,
    pub content: String,
    pub effective_from: NaiveDate,
    pub superseded_on: Option<NaiveDate>,
}

/// Whether a published revision was superseded or retired on or before its `effective_from` date
/// (a zero-day revision that was never in force on any UTC date).
pub fn is_zero_day_revision(effective_from: NaiveDate, superseded_on: Option<NaiveDate>) -> bool {
    superseded_on.is_some_and(|end| end <= effective_from)
}

/// Loads one published revision's canonical title, content, `effective_from`, and `superseded_on`
/// using the same lifecycle rule as [`TIMELINE_SELECT`].
///
/// Returns `404 not_found` if the policy or revision does not exist in `workspace_id`, and
/// `409 policy_revision_not_in_force` if the revision is unpublished (or if `require_in_force_day`
/// is true and it is a zero-day revision with `superseded_on <= effective_from`).
pub(crate) async fn load_published_revision_lifecycle(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    revision: i32,
    require_in_force_day: bool,
) -> Result<PublishedRevisionLifecycle, AppError> {
    let row = sqlx::query_as::<_, PublishedRevisionLifecycleRow>(&format!(
        "SELECT draft.title,
                draft.content,
                publication.effective_from,
                {SUPERSEDED_ON_SQL} AS superseded_on
         FROM program_policy_revisions draft
         JOIN program_policies policy
           ON (policy.workspace_id, policy.id) = (draft.workspace_id, draft.policy_id)
         LEFT JOIN program_policy_publications publication
           ON (publication.workspace_id, publication.policy_id, publication.revision)
              = (draft.workspace_id, draft.policy_id, draft.revision)
         WHERE draft.workspace_id = $1 AND draft.policy_id = $2 AND draft.revision = $3",
    ))
    .bind(workspace_id)
    .bind(policy_id)
    .bind(revision)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let effective_from = row
        .effective_from
        .ok_or_else(|| errors::conflict(ErrorCode::PolicyRevisionNotInForce))?;
    if require_in_force_day && is_zero_day_revision(effective_from, row.superseded_on) {
        return Err(errors::conflict(ErrorCode::PolicyRevisionNotInForce));
    }
    Ok(PublishedRevisionLifecycle {
        title: row.title,
        content: row.content,
        effective_from,
        superseded_on: row.superseded_on,
    })
}

/// Evaluates whether a revision with `(effective_from, superseded_on, state)` was in force for
/// `mode`. Drafts (`effective_from == None`) and zero-day superseded revisions never match.
pub fn in_force_for_mode(
    effective_from: Option<NaiveDate>,
    superseded_on: Option<NaiveDate>,
    state: PolicyLifecycleState,
    mode: TimelineQueryMode,
) -> bool {
    let Some(effective_from) = effective_from else {
        return false;
    };
    if is_zero_day_revision(effective_from, superseded_on) {
        return false;
    }
    match mode {
        TimelineQueryMode::All => state == PolicyLifecycleState::InForce,
        TimelineQueryMode::AsOf(day) => {
            effective_from <= day && superseded_on.is_none_or(|end| end > day)
        }
        TimelineQueryMode::Period { from, to } => {
            effective_from <= to && superseded_on.is_none_or(|end| end > from)
        }
    }
}

/// Lists every revision of `policy_id` in chronological order with `effective_from`,
/// `superseded_on`, deterministic `revision_digest`, and approval record.
pub async fn versions_for_policy(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    mode: TimelineQueryMode,
) -> Result<Vec<VersionTimelineEntry>, AppError> {
    let rows =
        sqlx::query_as::<_, TimelineRow>(&format!("{TIMELINE_SELECT} ORDER BY draft.revision ASC"))
            .bind(workspace_id)
            .bind(policy_id)
            .fetch_all(connection)
            .await
            .map_err(errors::database_unavailable)?;

    let mut versions = Vec::with_capacity(rows.len());
    for row in rows {
        let digest = revision_digest(
            workspace_id,
            policy_id,
            row.revision,
            &row.title,
            &row.content,
        )?;
        let in_force_for_query =
            in_force_for_mode(row.effective_from, row.superseded_on, row.state, mode);
        versions.push(VersionTimelineEntry {
            revision: row.revision,
            title: row.title,
            state: row.state,
            change: row.change,
            revision_digest: digest,
            effective_from: row.effective_from,
            superseded_on: row.superseded_on,
            in_force_for_query,
            approval: row.approval,
        });
    }
    Ok(versions)
}

/// Loads one published revision's canonical text, digest, effective/superseded dates, and
/// approval record. Returns `Ok(None)` if the policy or published revision does not exist in
/// `workspace_id`.
pub async fn published_version_detail(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    revision: i32,
) -> Result<Option<PublishedVersionDetail>, AppError> {
    let row = sqlx::query_as::<_, TimelineRow>(&format!(
        "{TIMELINE_SELECT} AND draft.revision = $3 AND publication.revision IS NOT NULL"
    ))
    .bind(workspace_id)
    .bind(policy_id)
    .bind(revision)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;

    let Some(row) = row else {
        return Ok(None);
    };
    let Some(effective_from) = row.effective_from else {
        return Ok(None);
    };
    let Some(approval) = row.approval else {
        return Ok(None);
    };
    let digest = revision_digest(
        workspace_id,
        policy_id,
        row.revision,
        &row.title,
        &row.content,
    )?;
    Ok(Some(PublishedVersionDetail {
        policy_id,
        revision: row.revision,
        title: row.title,
        content: row.content,
        revision_digest: digest,
        effective_from,
        superseded_on: row.superseded_on,
        approval,
    }))
}

#[utoipa::path(
    get,
    path = "/api/program/policies/{id}/timeline",
    operation_id = "getProgramPolicyTimeline",
    params(
        ("id" = String, Path, description = "Policy ID"),
        PolicyTimelineQuery
    ),
    responses(
        (status = 200, description = "Policy versions with approval, effective-from, superseded-on dates, and query match", body = PolicyTimelineResponse),
        (status = 400, description = "Invalid policy ID or date query", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Policy unavailable in this scope", body = ApiError),
        (status = 500, description = "Policy timeline could not be read", body = ApiError)
    )
)]
pub async fn get_timeline(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<PolicyTimelineQuery>, QueryRejection>,
) -> Result<Json<PolicyTimelineResponse>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let as_of = query.as_of.map(validate_calendar_date).transpose()?;
    let from = query.from.map(validate_calendar_date).transpose()?;
    let to = query.to.map(validate_calendar_date).transpose()?;
    let mode = match (as_of, from, to) {
        (None, None, None) => TimelineQueryMode::All,
        (Some(day), None, None) => TimelineQueryMode::AsOf(day),
        (None, Some(from), Some(to)) if from <= to => TimelineQueryMode::Period { from, to },
        _ => return Err(invalid()),
    };
    require_policy(&mut tx, &member, id, false).await?;
    let versions = versions_for_policy(&mut tx, &member.workspace_id, id, mode).await?;
    let in_force_revisions = versions
        .iter()
        .filter(|version| version.in_force_for_query)
        .map(|version| version.revision)
        .collect();
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(PolicyTimelineResponse {
        access: member,
        policy_id: id.to_string(),
        query: PolicyTimelineQueryEcho {
            as_of: query.as_of,
            from: query.from,
            to: query.to,
        },
        in_force_revisions,
        versions,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).unwrap()
    }

    #[test]
    fn point_in_time_and_period_queries_match_effective_and_superseded_bounds() {
        let jan1 = day(2026, 1, 1);
        let mar15 = day(2026, 3, 15);
        let apr1 = day(2026, 4, 1);
        let may1 = day(2026, 5, 1);
        let jun30 = day(2026, 6, 30);

        // Version 1 effective 1 Jan, superseded 1 Apr.
        assert!(in_force_for_mode(
            Some(jan1),
            Some(apr1),
            PolicyLifecycleState::Superseded,
            TimelineQueryMode::AsOf(mar15),
        ));
        assert!(!in_force_for_mode(
            Some(jan1),
            Some(apr1),
            PolicyLifecycleState::Superseded,
            TimelineQueryMode::AsOf(apr1),
        ));
        assert!(in_force_for_mode(
            Some(jan1),
            Some(apr1),
            PolicyLifecycleState::Superseded,
            TimelineQueryMode::Period {
                from: jan1,
                to: jun30,
            },
        ));
        assert!(!in_force_for_mode(
            Some(jan1),
            Some(apr1),
            PolicyLifecycleState::Superseded,
            TimelineQueryMode::Period {
                from: apr1,
                to: jun30,
            },
        ));

        // Version 2 effective 1 Apr, current.
        assert!(!in_force_for_mode(
            Some(apr1),
            None,
            PolicyLifecycleState::InForce,
            TimelineQueryMode::AsOf(mar15),
        ));
        assert!(in_force_for_mode(
            Some(apr1),
            None,
            PolicyLifecycleState::InForce,
            TimelineQueryMode::AsOf(apr1),
        ));
        assert!(in_force_for_mode(
            Some(apr1),
            None,
            PolicyLifecycleState::InForce,
            TimelineQueryMode::AsOf(may1),
        ));
        assert!(in_force_for_mode(
            Some(apr1),
            None,
            PolicyLifecycleState::InForce,
            TimelineQueryMode::Period {
                from: jan1,
                to: jun30,
            },
        ));

        // Zero-day superseded revision (effective_from == superseded_on) never matches.
        assert!(!in_force_for_mode(
            Some(apr1),
            Some(apr1),
            PolicyLifecycleState::Superseded,
            TimelineQueryMode::AsOf(apr1),
        ));
        assert!(!in_force_for_mode(
            Some(apr1),
            Some(apr1),
            PolicyLifecycleState::Superseded,
            TimelineQueryMode::Period {
                from: jan1,
                to: jun30,
            },
        ));

        // Draft never matches.
        assert!(!in_force_for_mode(
            None,
            None,
            PolicyLifecycleState::Draft,
            TimelineQueryMode::AsOf(may1),
        ));
    }
}
