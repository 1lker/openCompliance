//! Dated policy acknowledgement rosters frozen at selection time for an audit engagement
//! (IAN-110).
//!
//! Selecting a roster calls [`snapshot_as_of`] inside the engagement mutation transaction and
//! stores the immutable `rosterDigest`, `revisionDigest`, `counts`, and `rows` JSONB in
//! `audit_engagement_policy_rosters`. All subsequent reviewer inspections, CSV/JSON downloads,
//! and signed handoff exports read purely from that frozen snapshot.

use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue, header},
};
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as SqlJson};
use utoipa::{IntoParams, ToSchema};

use super::{
    AuditEngagement, engagement_in_scope,
    period::{EvidenceWindow, Governing, GoverningDateKind},
    policy_event, selection_unavailable,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::policies::roster::{
        PolicyExportFormat, PolicyExportResponse, RosterCounts, RosterRow, RosterSnapshot,
        render_csv, render_json, resolve_governing_round_in_tx, snapshot_as_of,
    },
    errors::{self, invalid, not_found},
    valid_id,
    validation::positive_id,
};

/// A dated acknowledgement roster for a published policy revision, frozen immediately at
/// selection time.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyRosterSelection {
    pub policy_id: String,
    pub revision: i32,
    pub as_of_on: NaiveDate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round_id: Option<String>,
}

impl PolicyRosterSelection {
    pub(super) fn valid(&self) -> bool {
        self.parsed().is_ok()
    }

    pub(super) fn key(&self) -> (&str, i32, NaiveDate, Option<&str>) {
        (
            self.policy_id.as_str(),
            self.revision,
            self.as_of_on,
            self.round_id.as_deref(),
        )
    }

    pub(super) fn parsed(&self) -> Result<(i64, i32, NaiveDate, Option<i64>), AppError> {
        let policy_id = positive_id(&self.policy_id)?;
        if self.revision <= 0 {
            return Err(invalid());
        }
        let round_id = self.round_id.as_deref().map(positive_id).transpose()?;
        Ok((policy_id, self.revision, self.as_of_on, round_id))
    }
}

/// Summary of one frozen dated acknowledgement roster attached to an audit engagement.
#[derive(Clone, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelectedPolicyRosterSummary {
    pub id: String,
    pub policy_id: String,
    pub policy_title: String,
    pub revision: i32,
    #[schema(required = true)]
    pub round_number: Option<i32>,
    pub as_of_on: NaiveDate,
    pub revision_digest: String,
    pub roster_digest: String,
    #[sqlx(json)]
    pub counts: RosterCounts,
    pub selected_at: DateTime<Utc>,
}

/// Complete frozen dated acknowledgement roster attached to an audit engagement.
#[derive(Clone, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelectedPolicyRosterDetail {
    pub id: String,
    pub policy_id: String,
    pub policy_title: String,
    pub revision: i32,
    #[schema(required = true)]
    pub round_id: Option<String>,
    #[schema(required = true)]
    pub round_number: Option<i32>,
    pub as_of_on: NaiveDate,
    pub revision_digest: String,
    pub roster_digest: String,
    pub counts: RosterCounts,
    pub rows: Vec<RosterRow>,
    pub selected_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditEngagementPolicyRosterResponse {
    pub access: Member,
    pub roster: SelectedPolicyRosterDetail,
}

#[derive(Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct AuditPolicyRosterExportQuery {
    /// Output format (`csv` or `json`).
    #[param(inline)]
    pub format: PolicyExportFormat,
}

#[derive(FromRow)]
pub(super) struct FrozenPolicyRoster {
    pub(super) id: i64,
    pub(super) policy_id: i64,
    pub(super) revision: i32,
    pub(super) round_id: Option<i64>,
    pub(super) round_number: Option<i32>,
    pub(super) as_of_on: NaiveDate,
    pub(super) policy_title: String,
    pub(super) revision_digest: String,
    pub(super) roster_digest: String,
    #[sqlx(json)]
    pub(super) counts: RosterCounts,
    #[sqlx(json)]
    pub(super) rows: Vec<RosterRow>,
    pub(super) selected_at: DateTime<Utc>,
    pub(super) effective_from: NaiveDate,
    pub(super) superseded_on: Option<NaiveDate>,
}

impl FrozenPolicyRoster {
    pub(super) fn to_snapshot(&self) -> RosterSnapshot {
        RosterSnapshot {
            policy_id: self.policy_id.to_string(),
            policy_title: self.policy_title.clone(),
            revision: self.revision,
            revision_digest: self.revision_digest.clone(),
            effective_from: self.effective_from,
            superseded_on: self.superseded_on,
            as_of_on: self.as_of_on,
            round_id: self.round_id.map(|id| id.to_string()),
            round_number: self.round_number,
            roster_digest: self.roster_digest.clone(),
            counts: self.counts,
            rows: self.rows.clone(),
        }
    }

    fn into_detail(self) -> SelectedPolicyRosterDetail {
        SelectedPolicyRosterDetail {
            id: self.id.to_string(),
            policy_id: self.policy_id.to_string(),
            policy_title: self.policy_title,
            revision: self.revision,
            round_id: self.round_id.map(|id| id.to_string()),
            round_number: self.round_number,
            as_of_on: self.as_of_on,
            revision_digest: self.revision_digest,
            roster_digest: self.roster_digest,
            counts: self.counts,
            rows: self.rows,
            selected_at: self.selected_at,
        }
    }
}

const FROZEN_ROSTER_SELECT: &str = "
    SELECT r.id, r.policy_id, r.revision, r.round_id, r.round_number, r.as_of_on,
           r.policy_title, r.revision_digest, r.roster_digest, r.counts, r.rows, r.selected_at,
           r.effective_from, r.superseded_on
    FROM audit_engagement_policy_rosters r";

/// Canonical identity of one frozen policy roster row `(policy_id, revision, as_of_on, round_id)`.
pub(super) type HeldRosterKey = (i64, i32, NaiveDate, Option<i64>);

/// Outcome of resolving a roster selection's effective governing distribution round.
pub(super) enum ResolvedRound {
    /// Revision is published and valid; carries the governing `round_id` (or `None` for legacy
    /// unrounded rosters).
    Valid(Option<i64>),
    /// Revision is missing/draft/zero-day or the explicit `round_id` is invalid/foreign/post-cutoff.
    Unavailable,
}

/// Resolves the effective governing `round_id` (which is `None` for legacy/unrounded rosters) for a
/// published, non-zero-day `(policy_id, revision)` as of `as_of_on`.
pub(super) async fn resolve_effective_round(
    connection: &mut PgConnection,
    workspace_id: &str,
    policy_id: i64,
    revision: i32,
    as_of_on: NaiveDate,
    round_id: Option<i64>,
) -> Result<ResolvedRound, AppError> {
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
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let Some((effective_from, ends_on)) = row else {
        return Ok(ResolvedRound::Unavailable);
    };
    if ends_on.is_some_and(|end| end <= effective_from) {
        return Ok(ResolvedRound::Unavailable);
    }
    let Some(cutoff) = as_of_on
        .succ_opt()
        .and_then(|next_day| next_day.and_hms_opt(0, 0, 0))
        .map(|midnight| Utc.from_utc_datetime(&midnight))
    else {
        return Ok(ResolvedRound::Unavailable);
    };
    match resolve_governing_round_in_tx(
        connection,
        workspace_id,
        policy_id,
        revision,
        effective_from,
        cutoff,
        round_id,
    )
    .await
    {
        Ok(found) => Ok(ResolvedRound::Valid(found.map(|round| round.id))),
        Err(error) if error.status().is_server_error() => Err(error),
        Err(_) => Ok(ResolvedRound::Unavailable),
    }
}

/// Parameters identifying one dated roster to evaluate against an engagement window.
pub(super) struct RosterTarget<'a> {
    pub(super) policy_id: &'a str,
    pub(super) revision: i32,
    pub(super) as_of_on: NaiveDate,
    pub(super) round_id: Option<&'a str>,
}

/// Evaluates whether a dated roster selection is valid for `window`.
///
/// Refuses drafts/unapproved/unpublished revisions, zero-day revisions, missing/post-cutoff
/// explicit rounds, future dates (`as_of_on > TODAY_UTC`), dates outside the revision's in-force
/// range, revisions not in force during `window`, and `as_of_on` outside the engagement window.
pub(super) async fn assess_roster(
    connection: &mut PgConnection,
    workspace_id: &str,
    target: RosterTarget<'_>,
    window: EvidenceWindow,
) -> Result<Option<(Governing, bool)>, AppError> {
    let Ok(policy_id) = positive_id(target.policy_id) else {
        return Ok(None);
    };
    let revision = target.revision;
    let as_of_on = target.as_of_on;
    if revision <= 0 {
        return Ok(None);
    }
    let round_id = match target.round_id {
        Some(raw) => match positive_id(raw) {
            Ok(id) => Some(id),
            Err(_) => return Ok(None),
        },
        None => None,
    };
    let Some((from, until)) = super::policies::days(window) else {
        return Ok(None);
    };

    let row = sqlx::query_as::<_, (NaiveDate, Option<NaiveDate>, NaiveDate)>(
        "SELECT p.effective_from,
                least(
                    (SELECT min(q.effective_from) FROM program_policy_publications q
                     WHERE (q.workspace_id, q.policy_id) = (p.workspace_id, p.policy_id)
                       AND (q.effective_from, q.revision) > (p.effective_from, p.revision)),
                    (policy.retired_at AT TIME ZONE 'UTC')::date
                ) AS ends_on,
                (statement_timestamp() AT TIME ZONE 'UTC')::date AS today_utc
         FROM program_policy_publications p
         JOIN program_policies policy
           ON (policy.workspace_id, policy.id) = (p.workspace_id, p.policy_id)
         WHERE p.workspace_id = $1 AND p.policy_id = $2 AND p.revision = $3",
    )
    .bind(workspace_id)
    .bind(policy_id)
    .bind(revision)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let Some((effective_from, ends_on, today_utc)) = row else {
        return Ok(None);
    };
    if ends_on.is_some_and(|end| end <= effective_from) {
        return Ok(None);
    }
    if as_of_on < effective_from {
        return Ok(Some((
            Governing {
                date: effective_from,
                kind: GoverningDateKind::InForce,
            },
            false,
        )));
    }
    if let Some(explicit_round_id) = round_id {
        let Some(cutoff) = as_of_on
            .succ_opt()
            .and_then(|next_day| next_day.and_hms_opt(0, 0, 0))
            .map(|midnight| Utc.from_utc_datetime(&midnight))
        else {
            return Ok(None);
        };
        match resolve_governing_round_in_tx(
            connection,
            workspace_id,
            policy_id,
            revision,
            effective_from,
            cutoff,
            Some(explicit_round_id),
        )
        .await
        {
            Ok(Some(_)) => {}
            Ok(None) => return Ok(None),
            Err(error) if error.status().is_server_error() => return Err(error),
            Err(_) => return Ok(None),
        }
    }

    let version_in_window = effective_from < until && ends_on.is_none_or(|end| end > from);
    let date_in_revision = as_of_on >= effective_from && ends_on.is_none_or(|end| as_of_on < end);
    let in_period =
        version_in_window && date_in_revision && window.contains(as_of_on) && as_of_on <= today_utc;
    Ok(Some((
        Governing {
            date: as_of_on,
            kind: GoverningDateKind::EvidenceDated,
        },
        in_period,
    )))
}

/// Computes the deterministic point-in-time roster via [`snapshot_as_of`] and freezes the
/// resulting snapshot immediately into `audit_engagement_policy_rosters`.
pub(super) async fn attach(
    connection: &mut PgConnection,
    actor: &Member,
    engagement: &AuditEngagement,
    selection: &PolicyRosterSelection,
) -> Result<(), AppError> {
    let (policy_id, revision, as_of_on, round_id) = selection.parsed()?;
    let Some((from, until)) = super::policies::days(engagement.window()) else {
        return Err(selection_unavailable());
    };
    let today_utc: NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
    if as_of_on > today_utc || !engagement.window().contains(as_of_on) {
        return Err(selection_unavailable());
    }
    let snapshot = match snapshot_as_of(
        &mut *connection,
        &engagement.workspace_id,
        policy_id,
        revision,
        as_of_on,
        round_id,
    )
    .await
    {
        Ok(snapshot) => snapshot,
        Err(error) if error.status().is_server_error() => return Err(error),
        Err(_) => return Err(selection_unavailable()),
    };
    let version_in_window =
        snapshot.effective_from < until && snapshot.superseded_on.is_none_or(|end| end > from);
    let date_in_revision = as_of_on >= snapshot.effective_from
        && snapshot.superseded_on.is_none_or(|end| as_of_on < end);
    if snapshot
        .superseded_on
        .is_some_and(|end| end <= snapshot.effective_from)
        || !version_in_window
        || !date_in_revision
    {
        return Err(selection_unavailable());
    }
    let stored_round_id = snapshot
        .round_id
        .as_deref()
        .map(positive_id)
        .transpose()
        .map_err(|_| selection_unavailable())?;
    sqlx::query(
        "INSERT INTO audit_engagement_policy_rosters
             (workspace_id, engagement_id, policy_id, revision, round_id, round_number, as_of_on,
              effective_from, superseded_on, policy_title, revision_digest, roster_digest, counts,
              rows, selected_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(policy_id)
    .bind(revision)
    .bind(stored_round_id)
    .bind(snapshot.round_number)
    .bind(snapshot.as_of_on)
    .bind(snapshot.effective_from)
    .bind(snapshot.superseded_on)
    .bind(&snapshot.policy_title)
    .bind(&snapshot.revision_digest)
    .bind(&snapshot.roster_digest)
    .bind(SqlJson(&snapshot.counts))
    .bind(SqlJson(&snapshot.rows))
    .bind(&actor.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Keys `(policy_id, revision, as_of_on, round_id)` already held in
/// `audit_engagement_policy_rosters`.
pub(super) async fn held_keys(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<HeldRosterKey>, AppError> {
    sqlx::query_as(
        "SELECT policy_id, revision, as_of_on, round_id
         FROM audit_engagement_policy_rosters
         WHERE workspace_id = $1 AND engagement_id = $2
         ORDER BY policy_id, revision, as_of_on, round_id NULLS FIRST",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Summaries of all frozen dated acknowledgement rosters attached to `engagement`.
pub(super) async fn summaries(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<SelectedPolicyRosterSummary>, AppError> {
    sqlx::query_as(
        "SELECT id::text AS id, policy_id::text AS policy_id, policy_title, revision,
                round_number, as_of_on, revision_digest, roster_digest, counts, selected_at
         FROM audit_engagement_policy_rosters
         WHERE workspace_id = $1 AND engagement_id = $2
         ORDER BY policy_id, revision, as_of_on, id",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Full frozen dated acknowledgement rosters for signed handoff package generation.
pub(super) async fn selected_for_export(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<FrozenPolicyRoster>, AppError> {
    sqlx::query_as(&format!(
        "{FROZEN_ROSTER_SELECT}
         WHERE r.workspace_id = $1 AND r.engagement_id = $2
         ORDER BY r.policy_id, r.revision, r.as_of_on, r.id"
    ))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Whether `roster_id` is selected in `engagement`.
pub(super) async fn exists(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    roster_id: i64,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_engagement_policy_rosters
             WHERE workspace_id = $1 AND engagement_id = $2 AND id = $3
         )",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(roster_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn load_frozen(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    roster_id: i64,
) -> Result<Option<FrozenPolicyRoster>, AppError> {
    sqlx::query_as(&format!(
        "{FROZEN_ROSTER_SELECT}
         WHERE r.workspace_id = $1 AND r.engagement_id = $2 AND r.id = $3"
    ))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(roster_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get,
    path = "/api/audit-engagements/{id}/policy-rosters/{roster_id}",
    operation_id = "getAuditEngagementPolicyRoster",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("roster_id" = String, Path, description = "Selected policy roster ID")
    ),
    responses(
        (status = 200, description = "Frozen dated policy acknowledgement roster attached to the engagement", body = AuditEngagementPolicyRosterResponse),
        (status = 400, description = "Invalid engagement ID or roster ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Policy roster is not selected for this engagement; reviewer attempts are recorded with no roster content", body = ApiError),
        (status = 404, description = "Engagement or policy roster unavailable in this scope", body = ApiError),
        (status = 500, description = "Policy roster could not be read", body = ApiError)
    )
)]
pub async fn get_engagement_policy_roster(
    State(state): State<AppState>,
    Path((id, roster_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<AuditEngagementPolicyRosterResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    if !valid_id(&id) {
        return Err(invalid());
    }
    let roster_id = positive_id(&roster_id)?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;

    let Some(frozen) = load_frozen(&mut tx, &engagement, roster_id).await? else {
        if member.is_reviewer() {
            policy_event(
                &mut tx,
                &member,
                "audit_policy_access_denied",
                &engagement.id,
                None,
                None,
            )
            .await?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            return Err(errors::forbidden(ErrorCode::PolicyAccessDenied));
        }
        return Err(not_found());
    };

    let roster_id_str = frozen.id.to_string();
    policy_event(
        &mut tx,
        &member,
        "audit_policy_roster_read",
        &engagement.id,
        Some(&roster_id_str),
        Some((frozen.policy_id, frozen.revision)),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AuditEngagementPolicyRosterResponse {
        access: member,
        roster: frozen.into_detail(),
    }))
}

#[utoipa::path(
    get,
    path = "/api/audit-engagements/{id}/policy-rosters/{roster_id}/export",
    operation_id = "exportAuditEngagementPolicyRoster",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("roster_id" = String, Path, description = "Selected policy roster ID"),
        AuditPolicyRosterExportQuery
    ),
    responses(
        (status = 200, description = "Deterministic CSV or JSON acknowledgement roster export built purely from the frozen snapshot", body = String),
        (status = 400, description = "Invalid engagement ID, roster ID, or format", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Policy roster is not selected for this engagement; reviewer attempts are recorded with no roster content", body = ApiError),
        (status = 404, description = "Engagement or policy roster unavailable in this scope", body = ApiError),
        (status = 500, description = "Policy roster export could not be generated", body = ApiError)
    )
)]
pub async fn export_engagement_policy_roster(
    State(state): State<AppState>,
    Path((id, roster_id)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<AuditPolicyRosterExportQuery>, QueryRejection>,
) -> Result<PolicyExportResponse, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    if !valid_id(&id) {
        return Err(invalid());
    }
    let roster_id = positive_id(&roster_id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;

    let Some(frozen) = load_frozen(&mut tx, &engagement, roster_id).await? else {
        if member.is_reviewer() {
            policy_event(
                &mut tx,
                &member,
                "audit_policy_access_denied",
                &engagement.id,
                None,
                None,
            )
            .await?;
            tx.commit().await.map_err(errors::database_unavailable)?;
            return Err(errors::forbidden(ErrorCode::PolicyAccessDenied));
        }
        return Err(not_found());
    };

    let roster_id_str = frozen.id.to_string();
    policy_event(
        &mut tx,
        &member,
        "audit_policy_roster_read",
        &engagement.id,
        Some(&roster_id_str),
        Some((frozen.policy_id, frozen.revision)),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let snapshot = frozen.to_snapshot();
    let (content_type, ext, bytes) = match query.format {
        PolicyExportFormat::Csv => ("text/csv; charset=utf-8", "csv", render_csv(&snapshot)?),
        PolicyExportFormat::Json => (
            "application/json; charset=utf-8",
            "json",
            render_json(&snapshot)?,
        ),
    };
    let filename = format!(
        "policy-{}-r{}-roster-{}.{ext}",
        snapshot.policy_id,
        snapshot.revision,
        snapshot.as_of_on.format("%Y-%m-%d")
    );
    let disposition = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
        .map_err(|_| invalid())?;
    Ok((
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (header::CONTENT_DISPOSITION, disposition),
        ],
        bytes,
    ))
}
