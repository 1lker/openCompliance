use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use sha2::{Digest, Sha256};

use super::{
    AuditEngagement, AuditSelection, AuditTarget, CreateAuditEngagement, MAX_SELECTIONS,
    applicability_statement, assurance, carry_over, controls, document_versions,
    engagement_in_scope, event, export_restrictions, github_window_sample, governance_records,
    iso27001_soa, manual_evidence,
    period::{self, PeriodRecord},
    policies, policy_rosters, prelock_checks_for_share, prowler, risk_snapshots, risks,
    selection_unavailable, team, validate,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    errors::{self, conflict, invalid},
    validation::positive_id,
    vendors,
};

#[utoipa::path(
    post, path = "/api/audit-engagements", operation_id = "createAuditEngagement",
    request_body = CreateAuditEngagement,
    responses(
        (status = 201, description = "Scoped auditor engagement created", body = AuditEngagement),
        (status = 200, description = "Existing engagement for an identical retry", body = AuditEngagement),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "The caller cannot create engagements here, or a reviewer, the earlier engagement, saved statement or collection window is unavailable in this workspace", body = ApiError),
        (status = 409, description = "Selected records outside the period or unavailable (listed in refused), a request of the earlier engagement cannot be asked again, or the request ID conflicts", body = period::CreateConflict),
        (status = 500, description = "Engagement could not be recorded, or selected evidence could not be read", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    maximum: Option<Extension<team::MaxAccessWindow>>,
    headers: HeaderMap,
    payload: Result<Json<CreateAuditEngagement>, JsonRejection>,
) -> Result<(StatusCode, Json<AuditEngagement>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.actor.validate(&member)?;
    let (period_from, period_until) = validate(&mut input)?;
    let attributes = assurance::attributes(
        input.framework_pack.as_ref(),
        &input.scope_entry_ids,
        input.auditor_firm.as_deref(),
    )?;
    // The digest compares requests as stored, so a retry that only reorders or pads them replays.
    input.scope_entry_ids = attributes
        .scope_entry_ids
        .iter()
        .map(i64::to_string)
        .collect();
    input.auditor_firm.clone_from(&attributes.auditor_firm);
    let statement_id = input
        .applicability_statement_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let iso27001_soa_version_id = input
        .iso27001_soa_version_id
        .as_deref()
        .map(positive_id)
        .transpose()?;
    let bytes = serde_json::to_vec(&input).map_err(|_| invalid())?;
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let restricted_sql = export_restrictions::to_sql_values(&input.restricted_export_classes);
    let created = sqlx::query_scalar::<_, String>(
        "INSERT INTO audit_engagements
             (workspace_id, title, period_from, period_until, reviewer_member_id, created_by_member_id,
              request_id, request_digest, access_starts_on, access_ends_on, assurance_type, as_of_on,
              restricted_export_classes)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&input.title)
    .bind(period_from)
    .bind(period_until)
    .bind(&input.reviewer_member_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(digest.as_slice())
    .bind(input.access_starts_on)
    .bind(input.access_ends_on)
    .bind(input.assurance_type.stored())
    .bind(input.as_of_on)
    .bind(&restricted_sql)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let Some(created) = created else {
        let previous_id = sqlx::query_scalar::<_, String>(
            "SELECT id FROM audit_engagements
             WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3 AND request_digest = $4",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .bind(digest.as_slice())
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
        let existing = engagement_in_scope(&mut tx, &member, &previous_id, false).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, Json(existing)));
    };
    // Only a new engagement is held to today's date: a retry returns the one already saved.
    team::check_window(
        &mut tx,
        &member.workspace_id,
        input.access_starts_on,
        input.access_ends_on,
        maximum.map(|Extension(window)| window),
    )
    .await?;
    let engagement = engagement_in_scope(&mut tx, &member, &created, true).await?;
    for reviewer in input
        .reviewer_member_id
        .iter()
        .chain(&input.other_reviewer_member_ids)
    {
        team::require_reviewer_member(&mut tx, &member.workspace_id, reviewer).await?;
    }
    assurance::store(&mut tx, &engagement, input.assurance_type, &attributes).await?;
    super::phases::plan_new(&mut tx, &engagement).await?;
    let records = input
        .selections
        .iter()
        .map(PeriodRecord::from)
        .chain(
            input
                .manual_evidence_selections
                .iter()
                .map(PeriodRecord::from),
        )
        .chain(
            input
                .prowler_evidence_selections
                .iter()
                .map(PeriodRecord::from),
        )
        .chain(
            input
                .document_version_selections
                .iter()
                .map(PeriodRecord::from),
        )
        .chain(
            input
                .evidence_request_upload_selections
                .iter()
                .map(PeriodRecord::from),
        )
        .chain(
            input
                .policy_ids
                .iter()
                .map(|policy_id| PeriodRecord::Policy {
                    policy_id: policy_id.clone(),
                }),
        )
        .chain(
            input
                .policy_version_selections
                .iter()
                .map(PeriodRecord::from),
        )
        .chain(
            input
                .policy_roster_selections
                .iter()
                .map(PeriodRecord::from),
        )
        .collect();
    // Acquire shared L2 lifecycle locks in canonical order (CR -> UD) before locking any checks or
    // document versions FOR SHARE so multi-class engagement creation never deadlocks with
    // retention runs or DSR erasure.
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
    let doc_pin_ids = input
        .document_version_selections
        .iter()
        .map(|selection| positive_id(&selection.pin_id))
        .collect::<Result<Vec<_>, _>>()?;
    let upload_request_ids = input
        .evidence_request_upload_selections
        .iter()
        .map(|selection| positive_id(&selection.evidence_request_id))
        .collect::<Result<Vec<_>, _>>()?;
    let vendor_ids = input
        .vendor_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    let nonconformity_ids = input
        .nonconformity_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;

    // Global canonical L4 pre-lock passes (CR.0 -> CR.1 -> UD.0) per `evidence_retention::engine`,
    // strictly BEFORE `period::refusals` (which invokes `pin_check` / `document_versions::governing`
    // in input order), so every check, capture, and document version attached across selections,
    // statements, GitHub samples, vendors, and nonconformities is locked once in ascending PK order.
    let mut direct_check_ids: Vec<String> = input
        .selections
        .iter()
        .filter_map(|selection| match selection {
            AuditSelection::Check { check_id, .. } => Some(check_id.clone()),
            AuditSelection::Report { .. } => None,
        })
        .collect();
    let mut github_run_id: Option<i64> = None;
    if let Some(sample) = input.github_window_sample.as_ref()
        && let Ok(value) = serde_json::to_value(sample)
    {
        if let Some(run_id_str) = value
            .get("collectionRunId")
            .and_then(serde_json::Value::as_str)
            && let Ok(parsed) = positive_id(run_id_str)
        {
            github_run_id = Some(parsed);
        }
        if let Some(samples) = value.get("samples").and_then(serde_json::Value::as_array) {
            for item in samples {
                if let Some(check_id) = item.get("checkId").and_then(serde_json::Value::as_str) {
                    direct_check_ids.push(check_id.to_owned());
                }
            }
        }
    }
    prelock_checks_for_share(
        &mut tx,
        &member.workspace_id,
        &direct_check_ids,
        statement_id,
        &nonconformity_ids,
        github_run_id,
    )
    .await?;
    if let Some(run_id) = github_run_id {
        sqlx::query(
            "SELECT g.check_id
             FROM github_change_captures g
             WHERE g.workspace_id = $1
               AND g.check_id IN (
                   SELECT unnest(gcr.check_ids) FROM github_collection_runs gcr
                   WHERE gcr.workspace_id = $1 AND gcr.id = $2 AND gcr.captured <= $3
               )
             ORDER BY g.check_id COLLATE \"C\" ASC
             FOR SHARE OF g",
        )
        .bind(&member.workspace_id)
        .bind(run_id)
        .bind(MAX_SELECTIONS as i64)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    if !doc_pin_ids.is_empty()
        || !upload_request_ids.is_empty()
        || !vendor_ids.is_empty()
        || !nonconformity_ids.is_empty()
    {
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
                   SELECT vr.report_document_id, vr.report_version
                   FROM vendor_reviews vr
                   WHERE vr.workspace_id = $1 AND vr.vendor_id = ANY($4::bigint[])
                     AND vr.report_document_id IS NOT NULL AND vr.report_version IS NOT NULL
                   UNION
                   SELECT vr.questionnaire_document_id, vr.questionnaire_version
                   FROM vendor_reviews vr
                   WHERE vr.workspace_id = $1 AND vr.vendor_id = ANY($4::bigint[])
                     AND vr.questionnaire_document_id IS NOT NULL
                     AND vr.questionnaire_version IS NOT NULL
                   UNION
                   SELECT vr.certificate_document_id, vr.certificate_version
                   FROM vendor_reviews vr
                   WHERE vr.workspace_id = $1 AND vr.vendor_id = ANY($4::bigint[])
                     AND vr.certificate_document_id IS NOT NULL
                     AND vr.certificate_version IS NOT NULL
                   UNION
                   SELECT ner.evidence_document_id, ner.evidence_document_version
                   FROM nonconformity_effectiveness_reviews ner
                   WHERE ner.workspace_id = $1 AND ner.nonconformity_id = ANY($5::bigint[])
                     AND ner.evidence_document_id IS NOT NULL
                     AND ner.evidence_document_version IS NOT NULL
               )
             ORDER BY v.document_id ASC, v.version ASC
             FOR SHARE OF v",
        )
        .bind(&member.workspace_id)
        .bind(&doc_pin_ids)
        .bind(&upload_request_ids)
        .bind(&vendor_ids)
        .bind(&nonconformity_ids)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    }
    let pinned_checks =
        period::refusals(&state, &mut tx, &member, records, engagement.window()).await?;
    let mut seen_rosters =
        std::collections::HashSet::with_capacity(input.policy_roster_selections.len());
    for selection in &input.policy_roster_selections {
        let (policy_id, revision, as_of_on, round_id) = selection.parsed()?;
        let policy_rosters::ResolvedRound::Valid(effective_round_id) =
            policy_rosters::resolve_effective_round(
                &mut tx,
                &engagement.workspace_id,
                policy_id,
                revision,
                as_of_on,
                round_id,
            )
            .await?
        else {
            return Err(selection_unavailable());
        };
        if !seen_rosters.insert((policy_id, revision, as_of_on, effective_round_id)) {
            return Err(invalid());
        }
    }
    super::attach_checks(&mut tx, &engagement, &pinned_checks).await?;
    super::attach_reports(
        &mut tx,
        &engagement,
        &input.selections.iter().collect::<Vec<_>>(),
    )
    .await?;
    for selection in &input.manual_evidence_selections {
        manual_evidence::attach(&mut tx, &engagement, selection).await?;
    }
    for selection in &input.prowler_evidence_selections {
        prowler::attach(&mut tx, &engagement, selection).await?;
    }
    for selection in &input.document_version_selections {
        document_versions::attach(&mut tx, &engagement, selection).await?;
    }
    for selection in &input.evidence_request_upload_selections {
        document_versions::attach_request_upload(&mut tx, &engagement, selection).await?;
    }
    let control_ids = input
        .control_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    if !controls::attach(&mut tx, &member, &engagement, &control_ids).await? {
        return Err(selection_unavailable());
    }
    let risk_ids = input
        .risk_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    if !risks::attach(&mut tx, &engagement, &risk_ids).await? {
        return Err(selection_unavailable());
    }
    for policy_id in &input.policy_ids {
        policies::attach(&mut tx, &engagement, policy_id).await?;
    }
    for selection in &input.policy_version_selections {
        policies::attach_version(&mut tx, &member, &engagement, selection).await?;
    }
    for selection in &input.policy_roster_selections {
        policy_rosters::attach(&mut tx, &member, &engagement, selection).await?;
    }
    if let Some(statement_id) = statement_id {
        applicability_statement::attach(&mut tx, &member, &engagement, statement_id).await?;
    }
    if !vendors::selection::attach(
        &mut tx,
        &member.workspace_id,
        &engagement.id,
        &input.vendor_ids,
    )
    .await?
    {
        return Err(selection_unavailable());
    }
    governance_records::attach_registers(&mut tx, &engagement, &input.governance_pins).await?;
    let internal_audit_ids = input
        .internal_audit_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    if !governance_records::attach_internal_audits(&mut tx, &engagement, &internal_audit_ids)
        .await?
    {
        return Err(selection_unavailable());
    }
    let management_review_ids = input
        .management_review_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    if !governance_records::attach_management_reviews(&mut tx, &engagement, &management_review_ids)
        .await?
    {
        return Err(selection_unavailable());
    }
    if !governance_records::attach_nonconformities(&mut tx, &engagement, &nonconformity_ids).await?
    {
        return Err(selection_unavailable());
    }
    // Pin GitHub window sample after all other CR/UD evidence attachments (and before ISO 27001
    // SoA / risk snapshot attachments) because `pin`, `iso27001_soa::attach`, and
    // `risk_snapshots::attach_many` insert `access_events` rows (acquiring L3(S, ActivityLog));
    // completing all L4(S, CR/UD) row locks before the first `access_events` insert keeps lock
    // acquisition strictly acyclic.
    if let Some(selection) = input.github_window_sample {
        github_window_sample::pin(&state, &mut tx, &member, &engagement, selection).await?;
    }
    if let Some(soa_version_id) = iso27001_soa_version_id {
        iso27001_soa::attach(&mut tx, &member, &engagement, soa_version_id).await?;
    }
    let risk_snapshot_ids = input
        .risk_snapshot_ids
        .iter()
        .map(|id| positive_id(id))
        .collect::<Result<Vec<_>, _>>()?;
    if !risk_snapshots::attach_many(&mut tx, &member, &engagement, &risk_snapshot_ids).await? {
        return Err(selection_unavailable());
    }
    event(
        &mut tx,
        &member,
        "audit_engagement_created",
        AuditTarget::Engagement(&engagement.id),
    )
    .await?;
    if let Some(reviewer) = &input.reviewer_member_id {
        team::add_reviewer(&mut tx, &member, &engagement, reviewer, true).await?;
    }
    for reviewer in &input.other_reviewer_member_ids {
        team::add_reviewer(&mut tx, &member, &engagement, reviewer, false).await?;
    }
    if let Some(carried) = &input.carried_requests {
        carry_over::ask_again(&mut tx, &member, &engagement, carried).await?;
    }
    let engagement = engagement_in_scope(&mut tx, &member, &engagement.id, false).await?;
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(engagement)))
}
