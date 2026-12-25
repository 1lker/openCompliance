//! Risks an operator selects for an engagement, each at the revision current when it was added. The
//! audit team reads them with their independent acceptance (who proposed it, why, until when, and
//! who approved or rejected it) and the risk owner's residual-risk acceptance (who accepted it and
//! when), read-only. The external auditor never decides an acceptance.

use serde::Serialize;
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::AuditEngagement;
use crate::{
    AppError,
    control_register::program_risks::{
        DRAFT_SQL, RiskLevel, RiskTreatment,
        acceptances::{ACCEPTANCE_SQL, OWNER_ACCEPTANCE_SQL, RiskAcceptance, RiskOwnerAcceptance},
    },
    errors,
    people::{NamesPeople, PersonRef, person_json},
};

/// A selected risk at its pinned revision, with the newest independent acceptance of that revision
/// or an earlier one and the risk owner's residual-risk acceptance for that pinned revision.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SelectedRisk {
    id: String,
    title: String,
    risk_statement: String,
    /// The risk revision the engagement pins.
    revision: i32,
    owner_member_id: String,
    #[sqlx(json)]
    owner: PersonRef,
    #[schema(required = true)]
    likelihood: Option<RiskLevel>,
    #[schema(required = true)]
    impact: Option<RiskLevel>,
    #[schema(required = true)]
    #[sqlx(json)]
    treatment: Option<RiskTreatment>,
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    acceptance: Option<RiskAcceptance>,
    /// The risk owner's acceptance of this pinned revision's residual risk (ISO/IEC 27001:2022
    /// 6.1.3 f); null until accepted by the risk owner.
    #[schema(required = true)]
    #[sqlx(json(nullable))]
    owner_acceptance: Option<RiskOwnerAcceptance>,
}

impl NamesPeople for SelectedRisk {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.owner];
        if let Some(acceptance) = &mut self.acceptance {
            people.extend(acceptance.people());
        }
        if let Some(owner_acceptance) = &mut self.owner_acceptance {
            people.extend(owner_acceptance.people());
        }
        people
    }
}

/// The risk IDs the engagement already holds.
pub(super) async fn held(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<i64>, AppError> {
    sqlx::query_scalar(
        "SELECT risk_id FROM audit_engagement_risks WHERE workspace_id=$1 AND engagement_id=$2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Selects the risks at their current revisions. Returns false, selecting nothing, when any risk is
/// not in the workspace.
pub(super) async fn attach(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    risk_ids: &[i64],
) -> Result<bool, AppError> {
    if risk_ids.is_empty() {
        return Ok(true);
    }
    let inserted = sqlx::query(
        "INSERT INTO audit_engagement_risks (workspace_id,engagement_id,risk_id,risk_revision)
         SELECT risk.workspace_id,$2,risk.id,
                (SELECT max(snapshot.revision) FROM program_risk_snapshots snapshot
                 WHERE (snapshot.workspace_id,snapshot.risk_id)=(risk.workspace_id,risk.id))
         FROM program_risks risk WHERE risk.workspace_id=$1 AND risk.id=ANY($3)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(risk_ids)
    .execute(connection)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    Ok(inserted == risk_ids.len() as u64)
}

impl SelectedRisk {
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

/// The selected risks at their pinned revisions, by risk ID. One that was a draft at that revision has no rating and
/// no treatment: the library suggested them and nobody had confirmed them.
pub(super) async fn selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
) -> Result<Vec<SelectedRisk>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT risk.id::text AS id, snapshot.title, snapshot.risk_statement, snapshot.revision,
                snapshot.owner_member_id, {owner} AS owner,
                CASE WHEN NOT draft.held THEN snapshot.likelihood END AS likelihood,
                CASE WHEN NOT draft.held THEN snapshot.impact END AS impact,
                CASE WHEN draft.held OR snapshot.treatment_strategy IS NULL THEN 'null'::jsonb ELSE
                    jsonb_build_object('strategy', snapshot.treatment_strategy,
                                       'rationale', snapshot.treatment_rationale)
                END AS treatment,
                {ACCEPTANCE_SQL} AS acceptance,
                {OWNER_ACCEPTANCE_SQL} AS owner_acceptance
         FROM audit_engagement_risks selected
         JOIN program_risks risk ON (risk.workspace_id, risk.id) = (selected.workspace_id, selected.risk_id)
         JOIN program_risk_snapshots snapshot
           ON (snapshot.workspace_id, snapshot.risk_id, snapshot.revision)
            = (selected.workspace_id, selected.risk_id, selected.risk_revision)
         CROSS JOIN LATERAL (SELECT {DRAFT_SQL} AS held) draft
         WHERE selected.workspace_id=$1 AND selected.engagement_id=$2
         ORDER BY risk.id",
        owner = person_json("risk.workspace_id", "snapshot.owner_member_id"),
    )))
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Verifies that `(risk_id, revision)` is pinned to `engagement` for feedback targeting.
pub(super) async fn verify_selected(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    risk_id: i64,
    revision: i32,
) -> Result<(), AppError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_engagement_risks
             WHERE workspace_id = $1 AND engagement_id = $2
               AND risk_id = $3 AND risk_revision = $4
         )",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(risk_id)
    .bind(revision)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !exists {
        return Err(errors::not_found());
    }
    Ok(())
}
