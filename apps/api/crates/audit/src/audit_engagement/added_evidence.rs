//! Evidence the operator adds to an engagement after creating it. Each item is pinned exactly
//! as a selection made at creation.

use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    AuditEngagement, AuditSelection, AuditTarget, EngagementActor, MAX_ENGAGEMENT_RECORDS,
    applicability_statement, controls,
    document_versions::{self, DocumentVersionSelection, EvidenceRequestUploadSelection},
    engagement_in_scope, event, governance_records,
    manual_evidence::{self, ManualEvidenceSelection},
    period::{self, PeriodRecord},
    pinned_records,
    policies::{self, PolicyVersionSelection},
    policy_rosters::{self, PolicyRosterSelection},
    prowler::{self, ProwlerEvidenceSelection},
    risks, selection_unavailable, team,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    control_register::manual_evidence::ACCEPTING_DECISIONS,
    errors::{self, conflict, invalid},
    validation::positive_id,
};

/// Evidence to add to an engagement. Items it already holds are left as they are.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AddEngagementEvidence {
    #[serde(flatten)]
    actor: EngagementActor,
    /// Selected check revisions and external reports, dated inside the engagement's period.
    #[serde(default)]
    selections: Vec<AuditSelection>,
    /// Manual metadata selections dated inside the engagement's period.
    #[serde(default)]
    manual_evidence_selections: Vec<ManualEvidenceSelection>,
    /// Retained Prowler results, selected by exact control revision and dated inside the
    /// engagement's period.
    #[serde(default)]
    prowler_evidence_selections: Vec<ProwlerEvidenceSelection>,
    /// Optional saved applicability statement, counted as one selection.
    #[serde(default)]
    applicability_statement_id: Option<String>,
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
    /// Document versions uploaded on evidence requests, dated inside the engagement's period.
    #[serde(default)]
    evidence_request_upload_selections: Vec<EvidenceRequestUploadSelection>,
    /// Control register records, each pinned at its current revision.
    #[serde(default)]
    control_ids: Vec<String>,
    /// Risks of the register, each pinned at its current revision; the audit team reads them with
    /// their acceptance.
    #[serde(default)]
    risk_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) governance_pins: Vec<governance_records::GovernancePin>,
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
        let control_ids = governance_records::normalize_ids(&mut self.control_ids)?;
        governance_records::normalize_pins(&mut self.governance_pins)?;
        let internal_audit_ids = governance_records::normalize_ids(&mut self.internal_audit_ids)?;
        let management_review_ids =
            governance_records::normalize_ids(&mut self.management_review_ids)?;
        let nonconformity_ids = governance_records::normalize_ids(&mut self.nonconformity_ids)?;
        if let Some(statement_id) = self.applicability_statement_id.as_deref() {
            self.applicability_statement_id = Some(positive_id(statement_id)?.to_string());
        }
        self.selections.sort();
        self.manual_evidence_selections.sort();
        self.prowler_evidence_selections.sort();
        self.document_version_selections.sort();
        self.evidence_request_upload_selections.sort();
        self.policy_version_selections.sort();
        self.policy_roster_selections.sort();
        let total = self.selections.len()
            + self.manual_evidence_selections.len()
            + self.prowler_evidence_selections.len()
            + usize::from(self.applicability_statement_id.is_some())
            + policy_ids.len()
            + self.policy_version_selections.len()
            + self.policy_roster_selections.len()
            + self.document_version_selections.len()
            + self.evidence_request_upload_selections.len()
            + control_ids.len()
            + risk_ids.len()
            + self.governance_pins.len()
            + internal_audit_ids.len()
            + management_review_ids.len()
            + nonconformity_ids.len();
        if total == 0
            || total > MAX_ENGAGEMENT_RECORDS
            || self.selections.iter().any(|selection| !selection.valid())
            || self.selections.windows(2).any(|pair| pair[0] == pair[1])
            || self
                .manual_evidence_selections
                .iter()
                .any(|selection| !selection.valid())
            || self
                .manual_evidence_selections
                .windows(2)
                .any(|pair| pair[0] == pair[1])
            || self
                .prowler_evidence_selections
                .iter()
                .any(|selection| !selection.valid())
            || self
                .prowler_evidence_selections
                .windows(2)
                .any(|pair| pair[0] == pair[1])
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
            || self
                .evidence_request_upload_selections
                .iter()
                .any(|selection| !selection.valid())
            || self
                .evidence_request_upload_selections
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

/// Whether the engagement already holds the document version uploaded on this accepted submission.
async fn holds_request_upload(
    connection: &mut PgConnection,
    engagement: &AuditEngagement,
    selection: &EvidenceRequestUploadSelection,
) -> Result<bool, AppError> {
    let (control_id, request_id, attempt) = selection.ids()?;
    let query = format!(
        "SELECT EXISTS (
             SELECT 1 FROM audit_engagement_document_versions held
             JOIN control_evidence_request_submissions s
               ON (s.workspace_id, s.document_id, s.document_version)
                = (held.workspace_id, held.document_id, held.document_version)
             JOIN control_evidence_request_reviews rev
               ON (rev.workspace_id, rev.control_id, rev.evidence_request_id, rev.attempt)
                = (s.workspace_id, s.control_id, s.evidence_request_id, s.attempt)
             WHERE held.workspace_id = $1 AND held.engagement_id = $2
               AND s.control_id = $3 AND s.evidence_request_id = $4 AND s.attempt = $5
               AND rev.decision IN ({ACCEPTING_DECISIONS}))"
    );
    sqlx::query_scalar(sqlx::AssertSqlSafe(&query[..]))
        .bind(&engagement.workspace_id)
        .bind(&engagement.id)
        .bind(control_id)
        .bind(request_id)
        .bind(attempt)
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
        (status = 404, description = "The engagement or selected applicability statement is unavailable in this scope", body = ApiError),
        (status = 409, description = "An item is unavailable in this scope or falls outside the engagement's period (selection_unavailable, listed in refused), an item was tombstoned under retention (evidence_tombstoned), the engagement is completed or revoked, or it would hold more than 300 records", body = period::CreateConflict),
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
    let held_checks: HashSet<(String, String)> = sqlx::query_as(
        "SELECT check_id, evidence_revision_digest FROM audit_engagement_checks
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .collect();
    let held_reports: HashSet<(String, String)> = sqlx::query_as(
        "SELECT finding_id, report_id FROM audit_engagement_reports
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .collect();
    let selections: Vec<&AuditSelection> = input
        .selections
        .iter()
        .filter(|selection| match selection {
            AuditSelection::Check {
                check_id,
                evidence_revision_digest,
            } => !held_checks.contains(&(check_id.clone(), evidence_revision_digest.clone())),
            AuditSelection::Report {
                finding_id,
                report_id,
            } => !held_reports.contains(&(finding_id.clone(), report_id.clone())),
        })
        .collect();
    let held_manual: HashSet<(String, String)> = manual_evidence::selections(&mut tx, &engagement)
        .await?
        .into_iter()
        .map(|selection| (selection.control_id, selection.manual_evidence_id))
        .collect();
    let manual_evidence: Vec<&ManualEvidenceSelection> = input
        .manual_evidence_selections
        .iter()
        .filter(|selection| {
            !held_manual.contains(&(
                selection.control_id.clone(),
                selection.manual_evidence_id.clone(),
            ))
        })
        .collect();
    let held_prowler: HashMap<(String, String), i32> = sqlx::query_as::<_, (String, String, i32)>(
        "SELECT control_id::text, prowler_evidence_id::text, control_revision
         FROM audit_engagement_prowler_evidence
         WHERE workspace_id = $1 AND engagement_id = $2",
    )
    .bind(&engagement.workspace_id)
    .bind(&engagement.id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|(control_id, prowler_evidence_id, control_revision)| {
        ((control_id, prowler_evidence_id), control_revision)
    })
    .collect();
    let mut prowler_evidence = Vec::new();
    for selection in &input.prowler_evidence_selections {
        match held_prowler.get(&(
            selection.control_id.clone(),
            selection.prowler_evidence_id.clone(),
        )) {
            Some(&held_revision) if held_revision == selection.control_revision => {}
            Some(_) => return Err(selection_unavailable()),
            None => prowler_evidence.push(selection),
        }
    }
    let requested_statement = input
        .applicability_statement_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let held_statement = applicability_statement::selection_id(&mut tx, &engagement).await?;
    let statement_to_add = match (requested_statement, held_statement) {
        (Some(req_id), Some(held_id)) if req_id == held_id => None,
        (Some(_), Some(_)) => return Err(selection_unavailable()),
        (Some(req_id), None) => Some(req_id),
        (None, _) => None,
    };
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
    let mut request_uploads = Vec::new();
    for selection in &input.evidence_request_upload_selections {
        if !holds_request_upload(&mut tx, &engagement, selection).await? {
            request_uploads.push(selection);
        }
    }
    let held_controls = controls::held(&mut tx, &engagement).await?;
    let control_ids: Vec<i64> = input
        .control_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|control_id| !held_controls.contains(control_id))
        .collect();
    let held_risks = risks::held(&mut tx, &engagement).await?;
    let risk_ids: Vec<i64> = input
        .risk_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|risk| !held_risks.contains(risk))
        .collect();
    if !input.governance_pins.is_empty() {
        let held: Vec<(String, i32)> = sqlx::query_as(
            "SELECT record_id::text, revision FROM audit_engagement_governance
             WHERE workspace_id = $1 AND engagement_id = $2",
        )
        .bind(&engagement.workspace_id)
        .bind(&engagement.id)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        for (id, revision) in held {
            if input
                .governance_pins
                .iter()
                .any(|pin| pin.id == id && pin.revision != revision)
            {
                return Err(conflict(ErrorCode::RevisionChanged));
            }
            input.governance_pins.retain(|pin| pin.id != id);
        }
    }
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
    if selections.is_empty()
        && manual_evidence.is_empty()
        && prowler_evidence.is_empty()
        && statement_to_add.is_none()
        && policy_ids.is_empty()
        && policy_versions.is_empty()
        && policy_rosters_to_add.is_empty()
        && documents.is_empty()
        && request_uploads.is_empty()
        && control_ids.is_empty()
        && risk_ids.is_empty()
        && input.governance_pins.is_empty()
        && internal_audit_ids.is_empty()
        && management_review_ids.is_empty()
        && nonconformity_ids.is_empty()
    {
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, Json(engagement)));
    }
    let new_total = selections.len()
        + manual_evidence.len()
        + prowler_evidence.len()
        + usize::from(statement_to_add.is_some())
        + policy_ids.len()
        + policy_versions.len()
        + policy_rosters_to_add.len()
        + documents.len()
        + request_uploads.len()
        + control_ids.len()
        + risk_ids.len()
        + input.governance_pins.len()
        + internal_audit_ids.len()
        + management_review_ids.len()
        + nonconformity_ids.len();
    if pinned_records(&mut tx, &engagement).await? + new_total > MAX_ENGAGEMENT_RECORDS {
        return Err(conflict(ErrorCode::AuditSelectionLimit));
    }
    let records = selections
        .iter()
        .map(|selection| PeriodRecord::from(*selection))
        .chain(
            manual_evidence
                .iter()
                .map(|selection| PeriodRecord::from(*selection)),
        )
        .chain(
            prowler_evidence
                .iter()
                .map(|selection| PeriodRecord::from(*selection)),
        )
        .chain(
            documents
                .iter()
                .map(|selection| PeriodRecord::from(*selection)),
        )
        .chain(
            request_uploads
                .iter()
                .map(|selection| PeriodRecord::from(*selection)),
        )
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
    // strictly BEFORE `period::refusals`, so direct checks, statement receipt links, nonconformity
    // checks, and pinned/review document versions are locked once in ascending primary-key order.
    let direct_check_ids: Vec<String> = selections
        .iter()
        .filter_map(|selection| match selection {
            AuditSelection::Check { check_id, .. } => Some(check_id.clone()),
            AuditSelection::Report { .. } => None,
        })
        .collect();
    let doc_pin_ids = documents
        .iter()
        .map(|selection| positive_id(&selection.pin_id))
        .collect::<Result<Vec<_>, _>>()?;
    let upload_request_ids = request_uploads
        .iter()
        .map(|selection| positive_id(&selection.evidence_request_id))
        .collect::<Result<Vec<_>, _>>()?;
    super::prelock_checks_for_share(
        &mut tx,
        &member.workspace_id,
        &direct_check_ids,
        statement_to_add,
        &nonconformity_ids,
        None,
    )
    .await?;
    if !doc_pin_ids.is_empty() || !upload_request_ids.is_empty() || !nonconformity_ids.is_empty() {
        sqlx::query(
            "SELECT v.document_id, v.version
             FROM evidence_document_versions v
             WHERE v.workspace_id = $1
               AND (v.document_id, v.version) IN (
                   SELECT p.document_id, p.document_version
                   FROM control_document_pins p
                   WHERE p.workspace_id = $1 AND p.id = ANY($2::bigint[])
                   UNION
                   SELECT s.document_id, s.document_version
                   FROM control_evidence_request_submissions s
                   WHERE s.workspace_id = $1 AND s.evidence_request_id = ANY($3::bigint[])
                     AND s.document_id IS NOT NULL AND s.document_version IS NOT NULL
                   UNION
                   SELECT ner.evidence_document_id, ner.evidence_document_version
                   FROM nonconformity_effectiveness_reviews ner
                   WHERE ner.workspace_id = $1 AND ner.nonconformity_id = ANY($4::bigint[])
                     AND ner.evidence_document_id IS NOT NULL
                     AND ner.evidence_document_version IS NOT NULL
               )
             ORDER BY v.document_id ASC, v.version ASC
             FOR SHARE OF v",
        )
        .bind(&member.workspace_id)
        .bind(&doc_pin_ids)
        .bind(&upload_request_ids)
        .bind(&nonconformity_ids)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    let pinned_checks =
        period::refusals(&state, &mut tx, &member, records, engagement.window()).await?;
    super::attach_checks(&mut tx, &engagement, &pinned_checks).await?;
    super::attach_reports(&mut tx, &engagement, &selections).await?;
    for selection in manual_evidence {
        manual_evidence::attach(&mut tx, &engagement, selection).await?;
    }
    for selection in prowler_evidence {
        prowler::attach(&mut tx, &engagement, selection).await?;
    }
    if let Some(statement_id) = statement_to_add {
        applicability_statement::attach(&mut tx, &member, &engagement, statement_id).await?;
    }
    for selection in documents {
        document_versions::attach(&mut tx, &engagement, selection).await?;
    }
    for selection in request_uploads {
        document_versions::attach_request_upload(&mut tx, &engagement, selection).await?;
    }
    if !controls::attach(&mut tx, &member, &engagement, &control_ids).await? {
        return Err(selection_unavailable());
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
    governance_records::attach_registers(&mut tx, &engagement, &input.governance_pins).await?;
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
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(engagement)))
}
