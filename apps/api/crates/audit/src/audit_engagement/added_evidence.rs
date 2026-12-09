//! Policies and document versions the operator adds to an engagement after creating it. Each is
//! pinned exactly as a selection made at creation: a policy at the revisions in force in the
//! period, a document at the version and digest pinned to its control.

use std::collections::HashSet;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    AuditEngagement, AuditTarget, EngagementActor, MAX_SELECTIONS,
    document_versions::{self, DocumentVersionSelection},
    engagement_in_scope, event, governance_records,
    period::{self, PeriodRecord},
    pinned_records,
    policies::{self, PolicyVersionSelection},
    policy_rosters::{self, PolicyRosterSelection},
    risks, selection_unavailable, team,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    errors::{self, conflict, invalid},
    validation::positive_id,
};

/// Evidence to add to an engagement. Items it already holds are left as they are.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AddEngagementEvidence {
    #[serde(flatten)]
    actor: EngagementActor,
    /// Policies with a published revision in force in the engagement's period or on its as-of date.
    #[serde(default)]
    policy_ids: Vec<String>,
    /// Published policy revisions frozen immediately at selection.
    #[serde(default)]
    policy_version_selections: Vec<PolicyVersionSelection>,
    /// Dated policy acknowledgement rosters frozen immediately at selection.
    #[serde(default)]
    policy_roster_selections: Vec<PolicyRosterSelection>,
    /// Document versions pinned to controls, dated inside the engagement's period.
    #[serde(default)]
    document_version_selections: Vec<DocumentVersionSelection>,
    /// Risks of the register, each pinned at its current revision; the audit team reads them with
    /// their acceptance.
    #[serde(default)]
    risk_ids: Vec<String>,
    /// Internal audits pinned at their current revision.
    #[serde(default)]
    internal_audit_ids: Vec<String>,
    /// Management reviews pinned at their current revision.
    #[serde(default)]
    management_review_ids: Vec<String>,
    /// Nonconformities and corrective actions pinned at their current revision.
    #[serde(default)]
    nonconformity_ids: Vec<String>,
}

impl AddEngagementEvidence {
    fn normalize(&mut self) -> Result<(), AppError> {
        let mut policy_ids = self
            .policy_ids
            .iter()
            .map(|id| positive_id(id))
            .collect::<Result<Vec<_>, _>>()?;
        policy_ids.sort_unstable();
        let mut risk_ids = self
            .risk_ids
            .iter()
            .map(|id| positive_id(id))
            .collect::<Result<Vec<_>, _>>()?;
        risk_ids.sort_unstable();
        let internal_audit_ids = governance_records::normalize_ids(&mut self.internal_audit_ids)?;
        let management_review_ids =
            governance_records::normalize_ids(&mut self.management_review_ids)?;
        let nonconformity_ids = governance_records::normalize_ids(&mut self.nonconformity_ids)?;
        self.document_version_selections.sort();
        self.policy_version_selections.sort();
        self.policy_roster_selections.sort();
        let total = policy_ids.len()
            + self.policy_version_selections.len()
            + self.policy_roster_selections.len()
            + self.document_version_selections.len()
            + risk_ids.len()
            + internal_audit_ids.len()
            + management_review_ids.len()
            + nonconformity_ids.len();
        if total == 0
            || total > MAX_SELECTIONS
            || policy_ids.windows(2).any(|pair| pair[0] == pair[1])
            || risk_ids.windows(2).any(|pair| pair[0] == pair[1])
            || self
                .policy_version_selections
                .iter()
                .any(|selection| !selection.valid())
            || self
                .policy_version_selections
                .windows(2)
                .any(|pair| pair[0] == pair[1])
            || self
                .policy_roster_selections
                .iter()
                .any(|selection| !selection.valid())
            || self
                .policy_roster_selections
                .windows(2)
                .any(|pair| pair[0].key() == pair[1].key())
            || self
                .document_version_selections
                .iter()
                .any(|selection| !selection.valid())
            || self
                .document_version_selections
                .windows(2)
                .any(|pair| pair[0] == pair[1])
        {
            return Err(invalid());
        }
        self.policy_ids = policy_ids.iter().map(i64::to_string).collect();
        self.risk_ids = risk_ids.iter().map(i64::to_string).collect();
        Ok(())
    }
}

/// Whether the engagement already holds the document version this pin names.
async fn holds_document(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    selection: &DocumentVersionSelection,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_engagement_document_versions held
             JOIN control_document_pins pin
               ON (pin.workspace_id, pin.document_id, pin.document_version)
                = (held.workspace_id, held.document_id, held.document_version)
             WHERE held.workspace_id = $1 AND held.engagement_id = $2
               AND pin.control_id = $3 AND pin.id = $4)",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .bind(positive_id(&selection.control_id)?)
    .bind(positive_id(&selection.pin_id)?)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/evidence", operation_id = "addAuditEngagementEvidence",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = AddEngagementEvidence,
    responses(
        (status = 201, description = "The new items are pinned and the audit team can read them", body = AuditEngagement),
        (status = 200, description = "The engagement already held every item", body = AuditEngagement),
        (status = 400, description = "Invalid input: nothing to add, a repeated item or an invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, role or actor binding refused", body = ApiError),
        (status = 404, description = "The engagement is unavailable in this scope", body = ApiError),
        (status = 409, description = "An item is unavailable in this scope or falls outside the engagement's period (selection_unavailable, listed in refused), the engagement is completed or revoked, or it would hold more than 50 records", body = period::CreateConflict),
        (status = 500, description = "The evidence could not be added", body = ApiError)
    )
)]
pub async fn add(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AddEngagementEvidence>, JsonRejection>,
) -> Result<(StatusCode, Json<AuditEngagement>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.actor.validate(&member)?;
    input.normalize()?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    team::require_changeable(&engagement)?;
    let held = policies::selected_ids(&mut tx, &engagement).await?;
    let policy_ids: Vec<&String> = input
        .policy_ids
        .iter()
        .filter(|policy| !held.iter().any(|id| id.to_string() == **policy))
        .collect();
    let held_versions = policies::held_versions(&mut tx, &engagement).await?;
    let mut policy_versions = Vec::new();
    for selection in &input.policy_version_selections {
        let key = selection.ids()?;
        if !held_versions.contains(&key) {
            policy_versions.push(selection);
        }
    }
    let held_rosters = policy_rosters::held_keys(&mut tx, &engagement).await?;
    let mut seen_rosters = HashSet::with_capacity(input.policy_roster_selections.len());
    let mut policy_rosters_to_add = Vec::new();
    for selection in &input.policy_roster_selections {
        let (policy_id, revision, as_of_on, round_id) = selection.parsed()?;
        match policy_rosters::resolve_effective_round(
            &mut tx,
            &engagement.workspace_id,
            policy_id,
            revision,
            as_of_on,
            round_id,
        )
        .await?
        {
            policy_rosters::ResolvedRound::Valid(effective_round_id) => {
                let key = (policy_id, revision, as_of_on, effective_round_id);
                if !seen_rosters.insert(key) {
                    return Err(invalid());
                }
                if !held_rosters.contains(&key) {
                    policy_rosters_to_add.push(selection);
                }
            }
            policy_rosters::ResolvedRound::Unavailable => {
                // Leave unknown, foreign, mismatched, or post-cutoff selections in the refusal
                // pipeline so `period::refusals` rejects them with `409 selection_unavailable`.
                policy_rosters_to_add.push(selection);
            }
        }
    }
    let mut documents = Vec::new();
    for selection in &input.document_version_selections {
        if !holds_document(&mut tx, &engagement, selection).await? {
            documents.push(selection);
        }
    }
    let held_risks = risks::held(&mut tx, &engagement).await?;
    let risk_ids: Vec<i64> = input
        .risk_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|risk| !held_risks.contains(risk))
        .collect();
    let held_audits = governance_records::held_internal_audits(&mut tx, &engagement).await?;
    let internal_audit_ids: Vec<i64> = input
        .internal_audit_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|audit_id| !held_audits.contains(audit_id))
        .collect();
    let held_reviews = governance_records::held_management_reviews(&mut tx, &engagement).await?;
    let management_review_ids: Vec<i64> = input
        .management_review_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|review_id| !held_reviews.contains(review_id))
        .collect();
    let held_nonconformities =
        governance_records::held_nonconformities(&mut tx, &engagement).await?;
    let nonconformity_ids: Vec<i64> = input
        .nonconformity_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|nc_id| !held_nonconformities.contains(nc_id))
        .collect();
    if policy_ids.is_empty()
        && policy_versions.is_empty()
        && policy_rosters_to_add.is_empty()
        && documents.is_empty()
        && risk_ids.is_empty()
        && internal_audit_ids.is_empty()
        && management_review_ids.is_empty()
        && nonconformity_ids.is_empty()
    {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, Json(engagement)));
    }
    if pinned_records(&mut tx, &engagement).await?
        + policy_ids.len()
        + policy_versions.len()
        + policy_rosters_to_add.len()
        + documents.len()
        + risk_ids.len()
        + internal_audit_ids.len()
        + management_review_ids.len()
        + nonconformity_ids.len()
        > MAX_SELECTIONS
    {
        return Err(conflict(ErrorCode::AuditSelectionLimit));
    }
    let records = documents
        .iter()
        .map(|selection| PeriodRecord::from(*selection))
        .chain(policy_ids.iter().map(|policy_id| PeriodRecord::Policy {
            policy_id: (*policy_id).clone(),
        }))
        .chain(
            policy_versions
                .iter()
                .map(|selection| PeriodRecord::from(*selection)),
        )
        .chain(
            policy_rosters_to_add
                .iter()
                .map(|selection| PeriodRecord::from(*selection)),
        )
        .collect();
    // Acquire shared L2 lifecycle locks in canonical order (CR -> UD) before locking any checks or
    // document versions FOR SHARE so multi-class additions never deadlock with retention or DSR.
    crate::evidence_retention::engine::lock_lifecycle_shared(
        &mut tx,
        &member.workspace_id,
        crate::evidence_retention::EvidenceRetentionClass::ConnectorReceipts,
    )
    .await
    .map_err(errors::database_unavailable)?;
    crate::evidence_retention::engine::lock_lifecycle_shared(
        &mut tx,
        &member.workspace_id,
        crate::evidence_retention::EvidenceRetentionClass::UploadedDocuments,
    )
    .await
    .map_err(errors::database_unavailable)?;
    // Global canonical L4 pre-lock passes (CR.0 -> UD.0) per `evidence_retention::engine`,
    // strictly BEFORE `period::refusals`, so nonconformity checks and pinned/review document
    // versions are locked once in ascending primary-key order.
    let doc_pin_ids = documents
        .iter()
        .map(|selection| positive_id(&selection.pin_id))
        .collect::<Result<Vec<_>, _>>()?;
    if !nonconformity_ids.is_empty() {
        sqlx::query(
            "SELECT c.id
             FROM checks c
             WHERE c.workspace_id = $1
               AND c.id IN (
                   SELECT nc.check_id FROM nonconformities nc
                   WHERE nc.workspace_id = $1 AND nc.id = ANY($2::bigint[]) AND nc.check_id IS NOT NULL
               )
             ORDER BY c.id COLLATE \"C\" ASC
             FOR SHARE OF c",
        )
        .bind(&member.workspace_id)
        .bind(&nonconformity_ids)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    if !doc_pin_ids.is_empty() || !nonconformity_ids.is_empty() {
        sqlx::query(
            "SELECT v.document_id, v.version
             FROM evidence_document_versions v
             WHERE v.workspace_id = $1
               AND (v.document_id, v.version) IN (
                   SELECT p.document_id, p.document_version
                   FROM control_document_pins p
                   WHERE p.workspace_id = $1 AND p.id = ANY($2::bigint[])
                   UNION
                   SELECT ner.evidence_document_id, ner.evidence_document_version
                   FROM nonconformity_effectiveness_reviews ner
                   WHERE ner.workspace_id = $1 AND ner.nonconformity_id = ANY($3::bigint[])
                     AND ner.evidence_document_id IS NOT NULL
                     AND ner.evidence_document_version IS NOT NULL
               )
             ORDER BY v.document_id ASC, v.version ASC
             FOR SHARE OF v",
        )
        .bind(&member.workspace_id)
        .bind(&doc_pin_ids)
        .bind(&nonconformity_ids)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    period::refusals(&state, &mut tx, &member, records, engagement.window()).await?;
    for selection in documents {
        document_versions::attach(&mut tx, &engagement, selection).await?;
    }
    for policy_id in policy_ids {
        policies::attach(&mut tx, &engagement, policy_id).await?;
    }
    for selection in policy_versions {
        policies::attach_version(&mut tx, &member, &engagement, selection).await?;
    }
    for selection in policy_rosters_to_add {
        policy_rosters::attach(&mut tx, &member, &engagement, selection).await?;
    }
    if !risks::attach(&mut tx, &engagement, &risk_ids).await? {
        return Err(selection_unavailable());
    }
    if !governance_records::attach_internal_audits(&mut tx, &engagement, &internal_audit_ids)
        .await?
    {
        return Err(selection_unavailable());
    }
    if !governance_records::attach_management_reviews(&mut tx, &engagement, &management_review_ids)
        .await?
    {
        return Err(selection_unavailable());
    }
    if !governance_records::attach_nonconformities(&mut tx, &engagement, &nonconformity_ids).await?
    {
        return Err(selection_unavailable());
    }
    event(
        &mut tx,
        &member,
        "audit_engagement_evidence_added",
        AuditTarget::Engagement(&engagement.id),
    )
    .await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(engagement)))
}
