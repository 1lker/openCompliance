//! Control register records an operator pins into an audit engagement at the exact revision
//! current when added. Later revisions to the control never change what the engagement shows,
//! what the reviewer reads, or what the signed handoff package exports.

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::canonical_json::sha256_prefixed;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{AuditEngagement, AuditTarget, MAX_SELECTIONS, engagement_in_scope, event};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    errors::{self, invalid, not_found},
    people::{self, NamesPeople, PersonRef, person_json},
    validation::positive_id,
};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "control_applicability", rename_all = "snake_case")]
pub enum PinnedControlApplicability {
    Applicable,
    Excluded,
}

impl PinnedControlApplicability {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Applicable => "applicable",
            Self::Excluded => "excluded",
        }
    }
}

#[derive(FromRow)]
struct SelectedControlRow {
    control_id: String,
    revision: i32,
    title: String,
    objective: String,
    scope: String,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    applicability: PinnedControlApplicability,
    applicability_rationale: Option<String>,
    next_review_on: NaiveDate,
    revised_at: DateTime<Utc>,
    selected_at: DateTime<Utc>,
}

/// A control register record pinned into an audit engagement at an exact revision.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelectedControl {
    pub control_id: String,
    /// Exact control revision frozen when the control was pinned to this engagement.
    pub revision: i32,
    pub title: String,
    pub objective: String,
    pub scope: String,
    pub owner_member_id: String,
    pub owner: PersonRef,
    pub applicability: PinnedControlApplicability,
    #[schema(required = true)]
    pub applicability_rationale: Option<String>,
    pub next_review_on: NaiveDate,
    pub revised_at: DateTime<Utc>,
    pub selected_at: DateTime<Utc>,
    /// Deterministic `sha256:<hex>` digest of the canonical control revision record exported in
    /// `controls/{controlId}/v{revision}.json`.
    pub revision_digest: String,
}

impl NamesPeople for SelectedControl {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.owner]
    }
}

impl SelectedControl {
    /// Deterministic canonical JSON bytes for this pinned control revision, written verbatim to
    /// `controls/{control_id}/v{revision}.json` in the signed handoff package.
    pub(super) fn canonical_revision_bytes(&self) -> Vec<u8> {
        canonical_revision_bytes(
            &self.control_id,
            self.revision,
            &self.title,
            &self.objective,
            &self.scope,
            &self.owner_member_id,
            self.applicability,
            self.applicability_rationale.as_deref(),
            self.next_review_on,
            self.revised_at,
        )
    }

    fn from_row(row: SelectedControlRow) -> Self {
        let bytes = canonical_revision_bytes(
            &row.control_id,
            row.revision,
            &row.title,
            &row.objective,
            &row.scope,
            &row.owner_member_id,
            row.applicability,
            row.applicability_rationale.as_deref(),
            row.next_review_on,
            row.revised_at,
        );
        let revision_digest = sha256_prefixed(&bytes);
        Self {
            control_id: row.control_id,
            revision: row.revision,
            title: row.title,
            objective: row.objective,
            scope: row.scope,
            owner_member_id: row.owner_member_id,
            owner: row.owner,
            applicability: row.applicability,
            applicability_rationale: row.applicability_rationale,
            next_review_on: row.next_review_on,
            revised_at: row.revised_at,
            selected_at: row.selected_at,
            revision_digest,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn canonical_revision_bytes(
    control_id: &str,
    revision: i32,
    title: &str,
    objective: &str,
    scope: &str,
    owner_member_id: &str,
    applicability: PinnedControlApplicability,
    applicability_rationale: Option<&str>,
    next_review_on: NaiveDate,
    revised_at: DateTime<Utc>,
) -> Vec<u8> {
    let mut value = json!({
        "controlId": control_id,
        "revision": revision,
        "title": title,
        "objective": objective,
        "scope": scope,
        "ownerMemberId": owner_member_id,
        "applicability": applicability.as_str(),
        "applicabilityRationale": applicability_rationale,
        "nextReviewOn": next_review_on,
        "revisedAt": revised_at,
    });
    value.sort_all_objects();
    serde_json::to_vec(&value).expect("pinned control revision JSON serializes deterministically")
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditEngagementControl {
    access: Member,
    control: SelectedControl,
}

fn select_control_sql(where_clause: &str) -> String {
    let owner = person_json(
        "s.workspace_id",
        "COALESCE(rev.definition->>'ownerMemberId', c.owner_member_id)",
    );
    format!(
        "SELECT s.control_id::text AS control_id,
                s.control_revision AS revision,
                COALESCE(rev.definition->>'title', c.title) AS title,
                COALESCE(rev.definition->>'objective', c.objective) AS objective,
                COALESCE(rev.definition->>'scope', c.scope) AS scope,
                COALESCE(rev.definition->>'ownerMemberId', c.owner_member_id) AS owner_member_id,
                {owner} AS owner,
                COALESCE((rev.definition->>'applicability')::control_applicability, c.applicability) AS applicability,
                CASE WHEN rev.revision IS NOT NULL
                     THEN rev.definition->>'applicabilityRationale'
                     ELSE c.applicability_rationale
                END AS applicability_rationale,
                COALESCE((rev.definition->>'nextReviewOn')::date, c.next_review_on) AS next_review_on,
                COALESCE(rev.revised_at, c.created_at) AS revised_at,
                s.selected_at
         FROM audit_engagement_controls s
         JOIN program_controls c
           ON (c.workspace_id, c.id) = (s.workspace_id, s.control_id)
         LEFT JOIN program_control_revisions rev
           ON (rev.workspace_id, rev.control_id, rev.revision)
            = (s.workspace_id, s.control_id, s.control_revision)
         WHERE {where_clause}"
    )
}

/// Control IDs already pinned to the engagement.
pub(super) async fn held(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<i64>, AppError> {
    sqlx::query_scalar(
        "SELECT control_id FROM audit_engagement_controls
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Pins each control at its current revision. Returns `false` (inserting nothing when rolled back)
/// if any control ID does not belong to the engagement's workspace.
pub(super) async fn attach(
    connection: &mut PgConnection,
    member: &Member,
    engagement: &AuditEngagement,
    control_ids: &[i64],
) -> Result<bool, AppError> {
    if control_ids.is_empty() {
        return Ok(true);
    }
    let inserted = sqlx::query(
        "INSERT INTO audit_engagement_controls
             (workspace_id, engagement_id, control_id, control_revision, selected_by_member_id)
         SELECT c.workspace_id,
                $2,
                c.id,
                COALESCE((
                    SELECT max(r.revision)
                    FROM program_control_revisions r
                    WHERE (r.workspace_id, r.control_id) = (c.workspace_id, c.id)
                ), 1),
                $3
         FROM program_controls c
         WHERE c.workspace_id = $1 AND c.id = ANY($4)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(&member.member_id)
    .bind(control_ids)
    .execute(connection)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    Ok(inserted == control_ids.len() as u64)
}

/// All controls pinned to the engagement at their exact frozen revisions, ordered by control ID.
pub(super) async fn selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<SelectedControl>, AppError> {
    let query = format!(
        "{} ORDER BY s.control_id LIMIT $3",
        select_control_sql("s.workspace_id = $1 AND s.engagement_id = $2")
    );
    let rows: Vec<SelectedControlRow> = sqlx::query_as(&query)
        .bind(&engagement.workspace_id)
        .bind(&engagement.id)
        .bind((MAX_SELECTIONS + 1) as i64)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(rows.into_iter().map(SelectedControl::from_row).collect())
}

/// Verifies that `(control_id, revision)` is pinned to `engagement` for feedback targeting.
pub(super) async fn verify_selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    control_id: i64,
    revision: i32,
) -> Result<(), AppError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_engagement_controls
             WHERE workspace_id = $1 AND engagement_id = $2
               AND control_id = $3 AND control_revision = $4
         )",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(control_id)
    .bind(revision)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !exists {
        return Err(not_found());
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/api/audit-engagements/{id}/controls/{control_id}/revisions/{revision}",
    operation_id = "getAuditEngagementControl",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("control_id" = String, Path, description = "Pinned control ID"),
        ("revision" = String, Path, description = "Pinned control revision number")
    ),
    responses(
        (status = 200, description = "The control record at the exact revision pinned to this engagement", body = AuditEngagementControl),
        (status = 400, description = "Invalid control ID or revision", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Engagement or pinned control revision unavailable in this scope", body = ApiError),
        (status = 500, description = "The pinned control could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path((id, control_id, revision)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Json<AuditEngagementControl>, AppError> {
    let control_id = positive_id(&control_id)?;
    let revision = i32::try_from(positive_id(&revision)?).map_err(|_| invalid())?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let query = select_control_sql(
        "s.workspace_id = $1 AND s.engagement_id = $2 AND s.control_id = $3 AND s.control_revision = $4",
    );
    let row: SelectedControlRow = sqlx::query_as(&query)
        .bind(&member.workspace_id)
        .bind(&engagement.id)
        .bind(control_id)
        .bind(revision)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    let mut control = SelectedControl::from_row(row);
    event(
        &mut tx,
        &member,
        "audit_engagement_read",
        AuditTarget::Engagement(&engagement.id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut control]);
    Ok(Json(AuditEngagementControl {
        access: member,
        control,
    }))
}
