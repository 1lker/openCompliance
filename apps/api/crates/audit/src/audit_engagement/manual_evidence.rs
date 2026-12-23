use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    AuditEngagement, AuditTarget, MAX_ENGAGEMENT_RECORDS, engagement_in_scope, event,
    period::{Governing, GoverningDateKind},
    selection_unavailable,
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    control_register::manual_evidence::{ManualEvidence, evidence_fields},
    errors::{self, not_found},
    people,
    validation::parse_positive_id,
};

#[derive(Deserialize, Eq, FromRow, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ManualEvidenceSelection {
    pub(super) control_id: String,
    pub(super) manual_evidence_id: String,
}

impl ManualEvidenceSelection {
    pub(super) fn valid(&self) -> bool {
        self.ids().is_ok()
    }

    fn ids(&self) -> Result<(i64, i64), AppError> {
        Ok((
            parse_positive_id(&self.control_id).ok_or_else(not_found)?,
            parse_positive_id(&self.manual_evidence_id).ok_or_else(not_found)?,
        ))
    }
}

/// A pinned manual evidence record as the engagement lists it: by its title and the title of the
/// control it was recorded for, at the revision it was recorded for.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct PinnedManualEvidence {
    control_id: String,
    manual_evidence_id: String,
    title: String,
    control_title: String,
    control_revision: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct SelectedManualEvidence {
    pub(super) control_id: String,
    pub(super) evidence: ManualEvidence,
}

#[derive(Serialize, ToSchema)]
pub struct AuditManualEvidence {
    access: Member,
    evidence: ManualEvidence,
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/controls/{control_id}/manual-evidence/{manual_evidence_id}",
    operation_id = "readAuditManualEvidence",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("control_id" = String, Path, description = "Selected control ID"),
        ("manual_evidence_id" = String, Path, description = "Selected manual evidence ID")
    ),
    responses(
        (status = 200, description = "Exact selected custodian metadata", body = AuditManualEvidence),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Manual evidence unavailable in this scope", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path((id, control_id, manual_evidence_id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Json<AuditManualEvidence>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let selection = ManualEvidenceSelection {
        control_id,
        manual_evidence_id,
    };
    let mut evidence = selected(&mut tx, &engagement, &selection).await?;
    event(
        &mut tx,
        &member,
        "audit_manual_evidence_read",
        AuditTarget::ManualEvidence(&id, &selection.manual_evidence_id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut evidence]);
    Ok(Json(AuditManualEvidence {
        access: member,
        evidence,
    }))
}

pub(super) async fn selections(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<ManualEvidenceSelection>, AppError> {
    sqlx::query_as(
        "SELECT control_id::text AS control_id, manual_evidence_id::text AS manual_evidence_id
         FROM audit_engagement_manual_evidence
         WHERE workspace_id=$1 AND engagement_id=$2
         ORDER BY audit_engagement_manual_evidence.control_id, audit_engagement_manual_evidence.manual_evidence_id
         LIMIT $3",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind((MAX_ENGAGEMENT_RECORDS + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The engagement's pinned manual evidence in the order `selections` lists it, each by title.
pub(super) async fn pinned(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<PinnedManualEvidence>, AppError> {
    sqlx::query_as(
        "SELECT s.control_id::text AS control_id, s.manual_evidence_id::text AS manual_evidence_id,
                e.title, COALESCE(revision.definition->>'title', control.title) AS control_title,
                e.control_revision
         FROM audit_engagement_manual_evidence s
         JOIN control_manual_evidence e ON
           (e.workspace_id,e.control_id,e.id) = (s.workspace_id,s.control_id,s.manual_evidence_id)
         JOIN program_controls control ON (control.workspace_id,control.id) = (e.workspace_id,e.control_id)
         LEFT JOIN program_control_revisions revision ON
           (revision.workspace_id,revision.control_id,revision.revision)
           = (e.workspace_id,e.control_id,e.control_revision)
         WHERE s.workspace_id=$1 AND s.engagement_id=$2
         ORDER BY s.control_id, s.manual_evidence_id
         LIMIT $3",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind((MAX_ENGAGEMENT_RECORDS + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(super) async fn selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    selection: &ManualEvidenceSelection,
) -> Result<ManualEvidence, AppError> {
    let (control, id) = selection.ids()?;
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {}
         FROM audit_engagement_manual_evidence s
         JOIN control_manual_evidence e ON
           (e.workspace_id,e.control_id,e.id) = (s.workspace_id,s.control_id,s.manual_evidence_id)
         WHERE s.workspace_id=$1 AND s.engagement_id=$2 AND s.control_id=$3 AND s.manual_evidence_id=$4
           AND ($5::date IS NULL OR e.evidence_on >= $5) AND e.evidence_on < $6",
        evidence_fields("e")
    )))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(control)
    .bind(id)
    .bind(engagement.window().from)
    .bind(engagement.window().until)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

/// Governing date of a manual evidence record: the date the custodian recorded it for.
pub(super) async fn governing(
    connection: &mut PgConnection,
    workspace_id: &str,
    control_id: &str,
    manual_evidence_id: &str,
) -> Result<Option<Governing>, AppError> {
    let (Some(control), Some(id)) = (
        parse_positive_id(control_id),
        parse_positive_id(manual_evidence_id),
    ) else {
        return Ok(None);
    };
    Ok(sqlx::query_scalar::<_, NaiveDate>(
        "SELECT evidence_on FROM control_manual_evidence WHERE workspace_id=$1 AND control_id=$2 AND id=$3",
    )
    .bind(workspace_id)
    .bind(control)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .map(|date| Governing {
        date,
        kind: GoverningDateKind::EvidenceDated,
    }))
}

pub(super) async fn attach(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    selection: &ManualEvidenceSelection,
) -> Result<(), AppError> {
    let (control, id) = selection.ids()?;
    let evidence_on: NaiveDate = sqlx::query_scalar(
        "SELECT evidence_on FROM control_manual_evidence
         WHERE workspace_id=$1 AND control_id=$2 AND id=$3 FOR SHARE",
    )
    .bind(&engagement.workspace_id)
    .bind(control)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let governing = Governing {
        date: evidence_on,
        kind: GoverningDateKind::EvidenceDated,
    };
    if !governing.inside(engagement.window()) {
        return Err(selection_unavailable());
    }
    sqlx::query(
        "INSERT INTO audit_engagement_manual_evidence (workspace_id,engagement_id,control_id,manual_evidence_id)
         VALUES ($1,$2,$3,$4)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(control)
    .bind(id)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}
