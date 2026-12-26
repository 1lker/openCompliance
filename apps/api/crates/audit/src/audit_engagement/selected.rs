use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
    response::Response,
};
use serde::Serialize;
use utoipa::ToSchema;

use super::{
    AuditEngagement, AuditTarget, EngagementActor, document_versions, engagement_in_scope, event,
    is_false, receipt_error, selected_check_meta, selected_report, selected_report_withdrawal,
    team,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    check_basis, check_review,
    check_review_store::{self as reviews, Receipt},
    checks::reviewer_guard::deny_audit_record_access,
    errors::{self, conflict, invalid},
    evidence_retention::redactions::{self, RedactionSummary},
    external_findings::{Report, report_files},
    people, remediation_tasks,
};

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditCheckEvidence {
    access: Member,
    #[serde(flatten)]
    receipt: Receipt,
    /// The exception recorded on this exact check revision: its proposer, owner, reason and
    /// expiry, and once decided its approver, the role they decided as and whether they approved
    /// it without an independent approver. Read-only here: management decides it, never the
    /// audit team. Null when the revision has none.
    #[schema(required = true)]
    exception: Option<check_review::exceptions::CheckException>,
    /// The approved exception that covered this failed connector run when it arrived, if one did.
    #[schema(required = true)]
    covered_by: Option<check_review::exceptions::coverage::CoveringException>,
    /// The members' decisions the check's result stands on, with their history.
    basis: check_basis::Basis,
    /// Connector remediation tasks following this check that an operator closed without proof while
    /// the connector was disconnected or the test passed with resources left out, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(required = false)]
    remediation_closures_without_proof: Vec<remediation_tasks::RemediationClosureWithoutProof>,
    /// True when the returned receipt payload is an immutable redacted derivative.
    #[serde(default, skip_serializing_if = "is_false")]
    redacted: bool,
    /// Summary of the redacted derivative linking its redacted digest to the original digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    redaction: Option<RedactionSummary>,
}

#[derive(Serialize, ToSchema)]
pub struct AuditReportEvidence {
    access: Member,
    report: Report,
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/revoke", operation_id = "revokeAuditEngagement",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = EngagementActor,
    responses(
        (status = 200, description = "Revocation recorded or already in effect", body = AuditEngagement),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError)
    )
)]
pub async fn revoke(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EngagementActor>, JsonRejection>,
) -> Result<Json<AuditEngagement>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(binding) = payload.map_err(|_| invalid())?;
    binding.validate(&member)?;
    team::hold_team(&mut tx, &member.workspace_id, &id).await?;
    let mut engagement = engagement_in_scope(&mut tx, &member, &id, true).await?;
    if engagement.revoked_at.is_none() {
        crate::evidence_retention::engine::lock_before_closing(&mut tx, &member.workspace_id)
            .await
            .map_err(errors::database_unavailable)?;
        sqlx::query(
            "UPDATE audit_engagements SET revoked_at = statement_timestamp(), revoked_by_member_id = $3
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(&id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        event(
            &mut tx,
            &member,
            "audit_engagement_revoked",
            AuditTarget::Engagement(&id),
        )
        .await?;
        team::end_closed_sessions(&mut tx, &member.workspace_id, &id).await?;
        engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    }
    super::phases::refresh(&mut tx, &engagement).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(engagement))
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/checks/{check_id}/revisions/{digest}", operation_id = "readAuditCheckRevision",
    params(
        ("id" = String, Path, description = "Audit engagement ID"),
        ("check_id" = String, Path, description = "Check ID"),
        ("digest" = String, Path, description = "Selected evidence revision digest"),
        ("variant" = Option<document_versions::DownloadVariant>, Query, description = "Optional variant (`original` or `redacted`); reviewers are refused unredacted originals on restricted engagements")
    ),
    responses(
        (status = 200, description = "Exact check evidence (or its immutable redacted derivative when restricted) selected for the engagement", body = AuditCheckEvidence),
        (status = 400, description = "Invalid variant query", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Check access was withdrawn or restricted to redacted derivatives only; refusal is logged in Activity", body = ApiError),
        (status = 404, description = "Check revision unavailable in this scope", body = ApiError),
        (status = 409, description = "Original check receipt was tombstoned under retention, or a redacted derivative is required", body = ApiError)
    )
)]
pub async fn read_check(
    State(state): State<AppState>,
    Path((id, check_id, digest)): Path<(String, String, String)>,
    headers: HeaderMap,
    query: Result<Query<document_versions::DownloadVariantQuery>, QueryRejection>,
) -> Result<Json<AuditCheckEvidence>, AppError> {
    let Query(query) = query.map_err(|_| invalid())?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let meta = selected_check_meta(&mut tx, &member, &engagement, &check_id, &digest).await?;
    if meta.withdrawn_at.is_some() {
        return Err(deny_audit_record_access(
            tx,
            &member,
            Some(&engagement.id),
            "check_receipt",
            &check_id,
            "withdrawn",
            ErrorCode::AuditRecordWithdrawn,
        )
        .await);
    }

    let restricted = engagement.restricts_checks() || meta.redaction_id.is_some();
    let (receipt, redacted, redaction) = if restricted {
        if query.variant == Some(document_versions::DownloadVariant::Original) {
            if member.is_reviewer() {
                return Err(deny_audit_record_access(
                    tx,
                    &member,
                    Some(&engagement.id),
                    "check_receipt",
                    &check_id,
                    "unredacted_export_restricted",
                    ErrorCode::UnredactedExportRestricted,
                )
                .await);
            }
            let receipt = reviews::receipt(&mut tx, &member, &check_id, &digest)
                .await
                .map_err(receipt_error)?;
            (receipt, false, None)
        } else if let Some(resolved) = redactions::resolve_check_redaction(
            &mut tx,
            &member.workspace_id,
            &check_id,
            &digest,
            meta.redaction_id,
        )
        .await?
        {
            let receipt = Receipt {
                evidence_revision_digest: resolved.summary.redacted_digest.clone(),
                evidence: resolved.payload,
                capture_digest: None,
            };
            (receipt, true, Some(resolved.summary))
        } else if member.is_reviewer() {
            return Err(deny_audit_record_access(
                tx,
                &member,
                Some(&engagement.id),
                "check_receipt",
                &check_id,
                "unredacted_export_restricted",
                ErrorCode::UnredactedExportRestricted,
            )
            .await);
        } else {
            // Confirm whether the original itself was tombstoned before reporting missing redaction.
            if let Err(reviews::Error::Tombstoned) =
                reviews::receipt(&mut tx, &member, &check_id, &digest).await
            {
                return Err(conflict(ErrorCode::EvidenceTombstoned));
            }
            return Err(conflict(ErrorCode::RedactedDerivativeRequired));
        }
    } else if query.variant == Some(document_versions::DownloadVariant::Redacted) {
        let Some(resolved) = redactions::resolve_check_redaction(
            &mut tx,
            &member.workspace_id,
            &check_id,
            &digest,
            meta.redaction_id,
        )
        .await?
        else {
            return Err(conflict(ErrorCode::RedactedDerivativeRequired));
        };
        let receipt = Receipt {
            evidence_revision_digest: resolved.summary.redacted_digest.clone(),
            evidence: resolved.payload,
            capture_digest: None,
        };
        (receipt, true, Some(resolved.summary))
    } else {
        let receipt = reviews::receipt(&mut tx, &member, &check_id, &digest)
            .await
            .map_err(receipt_error)?;
        (receipt, false, None)
    };

    let mut exception =
        check_review::exceptions::on_revision(&mut tx, &member.workspace_id, &check_id, &digest)
            .await
            .map_err(errors::database_unavailable)?;
    if redacted {
        exception = exception.map(check_review::exceptions::CheckException::without_resource_names);
    }
    let mut covered_by = check_review::exceptions::coverage::covering_selected(
        &mut tx,
        &member.workspace_id,
        &check_id,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let mut basis = check_basis::of_check(&mut tx, &member, &check_id).await?;
    if redacted {
        basis = basis.without_resource_names();
    }
    let mut remediation_closures_without_proof =
        remediation_tasks::store::closures_without_proof(&mut tx, &member.workspace_id, &check_id)
            .await
            .map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut exception);
    people::as_seen_by(member.role, &mut covered_by);
    people::as_seen_by(member.role, &mut remediation_closures_without_proof);
    event(
        &mut tx,
        &member,
        "audit_check_read",
        AuditTarget::Check(&id, &check_id, &digest),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(AuditCheckEvidence {
        access: member,
        receipt,
        exception,
        covered_by,
        basis,
        remediation_closures_without_proof,
        redacted,
        redaction,
    }))
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}", operation_id = "readAuditExternalReport",
    params(("id" = String, Path, description = "Audit engagement ID"), ("finding_id" = String, Path, description = "External finding ID"), ("report_id" = String, Path, description = "Selected report ID")),
    responses(
        (status = 200, description = "Exact external report selected for the engagement", body = AuditReportEvidence),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Report access was withdrawn; refusal is logged in Activity", body = ApiError),
        (status = 404, description = "Report unavailable in this scope", body = ApiError)
    )
)]
pub async fn read_report(
    State(state): State<AppState>,
    Path((id, finding_id, report_id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Json<AuditReportEvidence>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let withdrawn =
        selected_report_withdrawal(&mut tx, &member, &engagement, &finding_id, &report_id).await?;
    if withdrawn.withdrawn_at.is_some() {
        let target_ref = format!("{finding_id}:{report_id}");
        return Err(deny_audit_record_access(
            tx,
            &member,
            Some(&engagement.id),
            "external_report",
            &target_ref,
            "withdrawn",
            ErrorCode::AuditRecordWithdrawn,
        )
        .await);
    }
    let mut report =
        selected_report(&mut tx, &member, &engagement, &finding_id, &report_id).await?;
    event(
        &mut tx,
        &member,
        "audit_report_read",
        AuditTarget::Report(&id, &finding_id, &report_id),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, [&mut report]);
    Ok(Json(AuditReportEvidence {
        access: member,
        report,
    }))
}

#[utoipa::path(
    get, path = "/api/audit-engagements/{id}/findings/{finding_id}/reports/{report_id}/file", operation_id = "downloadAuditExternalReportFile",
    params(("id" = String, Path, description = "Audit engagement ID"), ("finding_id" = String, Path, description = "External finding ID"), ("report_id" = String, Path, description = "Selected report ID")),
    responses(
        (status = 200, description = "The selected report's stored file as an attachment, never rendered inline", content_type = "application/octet-stream", body = Vec<u8>),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Report access was withdrawn; refusal is logged in Activity", body = ApiError),
        (status = 404, description = "Report or its stored file unavailable in this scope", body = ApiError),
        (status = 500, description = "Stored bytes are missing or no longer match their hash", body = ApiError),
        (status = 503, description = "Private document storage is not configured", body = ApiError)
    )
)]
pub async fn read_report_file(
    State(state): State<AppState>,
    Path((id, finding_id, report_id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let withdrawn =
        selected_report_withdrawal(&mut tx, &member, &engagement, &finding_id, &report_id).await?;
    if withdrawn.withdrawn_at.is_some() {
        let target_ref = format!("{finding_id}:{report_id}");
        return Err(deny_audit_record_access(
            tx,
            &member,
            Some(&engagement.id),
            "external_report",
            &target_ref,
            "withdrawn",
            ErrorCode::AuditRecordWithdrawn,
        )
        .await);
    }
    selected_report(&mut tx, &member, &engagement, &finding_id, &report_id).await?;
    let file = report_files::stored(
        &state,
        &mut tx,
        &member,
        Some(&engagement.id),
        &finding_id,
        &report_id,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(file)
}
