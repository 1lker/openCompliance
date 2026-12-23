use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json};
use utoipa::ToSchema;

use super::{
    AuditEngagement, MAX_ENGAGEMENT_RECORDS,
    period::{Governing, GoverningDateKind},
    selection_unavailable,
};
use crate::{
    AppError,
    control_register::prowler::{FIELDS, ProwlerEvidence},
    errors::{self, not_found},
    people::{NamesPeople, PersonRef, person_sql},
    validation::positive_id,
};

#[derive(Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProwlerEvidenceSelection {
    pub(super) control_id: String,
    pub(super) control_revision: i32,
    pub(super) prowler_evidence_id: String,
}

impl ProwlerEvidenceSelection {
    pub(super) fn valid(&self) -> bool {
        self.control_revision > 0
            && positive_id(&self.control_id).is_ok()
            && positive_id(&self.prowler_evidence_id).is_ok()
    }
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(super) struct SelectedProwlerEvidence {
    control_id: String,
    #[sqlx(json)]
    evidence: ProwlerEvidence,
}

impl NamesPeople for SelectedProwlerEvidence {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.evidence.people()
    }
}

/// Governing date of a retained Prowler result: the UTC date it was observed.
pub(super) async fn governing(
    connection: &mut PgConnection,
    workspace_id: &str,
    control_id: &str,
    control_revision: i32,
    prowler_evidence_id: &str,
) -> Result<Option<Governing>, AppError> {
    let (Ok(control), Ok(id)) = (positive_id(control_id), positive_id(prowler_evidence_id)) else {
        return Ok(None);
    };
    Ok(sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
        "SELECT observed_at FROM control_prowler_evidence
         WHERE workspace_id=$1 AND control_id=$2 AND id=$3 AND control_revision=$4",
    )
    .bind(workspace_id)
    .bind(control)
    .bind(id)
    .bind(control_revision)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .map(|time| Governing {
        date: time.date_naive(),
        kind: GoverningDateKind::Observed,
    }))
}

pub(super) async fn attach(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    selection: &ProwlerEvidenceSelection,
) -> Result<(), AppError> {
    let control = positive_id(&selection.control_id)?;
    let id = positive_id(&selection.prowler_evidence_id)?;
    let evidence = sqlx::query_as::<_, ProwlerEvidence>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM control_prowler_evidence
         WHERE workspace_id=$1 AND control_id=$2 AND id=$3 AND control_revision=$4 FOR SHARE"
    )))
    .bind(&engagement.workspace_id)
    .bind(control)
    .bind(id)
    .bind(selection.control_revision)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let governing = Governing {
        date: evidence.observed_at.date_naive(),
        kind: GoverningDateKind::Observed,
    };
    if !governing.inside(engagement.window()) {
        return Err(selection_unavailable());
    }
    sqlx::query(
        "INSERT INTO audit_engagement_prowler_evidence
         (workspace_id,engagement_id,control_id,prowler_evidence_id,control_revision,evidence)
         VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(control)
    .bind(id)
    .bind(selection.control_revision)
    .bind(Json(evidence))
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// The selected results as they were pinned, which is what the handoff export carries.
pub(super) async fn selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<SelectedProwlerEvidence>, AppError> {
    sqlx::query_as(
        "SELECT control_id::text, evidence FROM audit_engagement_prowler_evidence s
         WHERE workspace_id=$1 AND engagement_id=$2
         ORDER BY s.control_id,s.prowler_evidence_id LIMIT $3",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind((MAX_ENGAGEMENT_RECORDS + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// [`selected`] with each result's submitter named, as the engagement screen shows them. The
/// pinned copy stays as it was: the name is read from the member's profile, not stored in it.
pub(super) async fn named(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<SelectedProwlerEvidence>, AppError> {
    sqlx::query_as(concat!(
        "SELECT s.control_id::text AS control_id,
                COALESCE(jsonb_set(s.evidence, '{submittedBy}', ",
        person_sql!("s.workspace_id", "s.evidence->>'submittedByMemberId'"),
        "), s.evidence) AS evidence
         FROM audit_engagement_prowler_evidence s
         WHERE s.workspace_id=$1 AND s.engagement_id=$2
         ORDER BY s.control_id,s.prowler_evidence_id LIMIT $3",
    ))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind((MAX_ENGAGEMENT_RECORDS + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Verifies that `(control_id, prowler_evidence_id, control_revision)` is pinned to `engagement`.
pub(super) async fn verify_selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    control_id: i64,
    prowler_evidence_id: i64,
    control_revision: i32,
) -> Result<(), AppError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_engagement_prowler_evidence
             WHERE workspace_id = $1 AND engagement_id = $2
               AND control_id = $3 AND prowler_evidence_id = $4 AND control_revision = $5
         )",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(control_id)
    .bind(prowler_evidence_id)
    .bind(control_revision)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !exists {
        return Err(not_found());
    }
    Ok(())
}
