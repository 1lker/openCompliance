use std::{
    io::{self, Write},
    ops::Range,
};

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::{StreamExt, stream};
use serde::Serialize;
use utoipa::ToSchema;

use super::{
    AccessMode, AuditEngagement, AuditSelection, AuditTarget, EngagementActor, MAX_SELECTIONS,
    actor, applicability_statement, document_versions, engagement_in_scope, event, feedback,
    github_window_sample, invalid, manual_evidence, prowler, selected_check, selected_report,
    selections,
};
use crate::{
    ApiError, ApiFailure, AppState, access, api_error, check_review_store::Receipt,
    control_register::applicability_statements::export::ApplicabilityStatementExport,
    evidence_documents, evidence_store::EvidenceStore, external_findings::Report,
};

const MAX_RECEIPT_TEXT_BYTES: i64 = 12 * 1024 * 1024;
const MAX_DOWNLOAD_BYTES: usize = 8 * 1024 * 1024;
const MAX_FEEDBACK_EVENTS: i64 = 1_000;

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct Handoff {
    format_version: u8,
    engagement: AuditEngagement,
    checks: Vec<SelectedCheck>,
    reports: Vec<Report>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    manual_evidence: Vec<manual_evidence::SelectedManualEvidence>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    prowler_evidence: Vec<prowler::SelectedProwlerEvidence>,
    feedback: Vec<feedback::AuditFeedbackEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    applicability_statement: Option<ApplicabilityStatementExport>,
    /// Frozen links on the selected statement whose exact receipt this engagement also selects.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    #[schema(max_items = 1000)]
    statement_receipt_links: Vec<applicability_statement::StatementReceiptLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    github_window_sample: Option<github_window_sample::GitHubWindowSample>,
    /// GitHub repository coverage when the handoff was exported: N of M selected repositories
    /// complete, each repository, and those not covered.
    #[serde(skip_serializing_if = "Option::is_none")]
    github_repositories: Option<crate::github_repositories::Report>,
    /// Selected document versions. Verify each offline: SHA-256 of the decoded content equals its digest.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    document_versions: Vec<HandoffDocumentVersion>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct HandoffDocumentVersion {
    #[serde(flatten)]
    selection: document_versions::SelectedDocumentVersion,
    /// The exact bytes, base64-encoded. Absent once access to the version was withdrawn.
    #[serde(skip_serializing_if = "Option::is_none")]
    content_base64: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct SelectedCheck {
    check_id: String,
    #[serde(flatten)]
    receipt: Receipt,
}

#[utoipa::path(
    post, path = "/api/audit-engagements/{id}/export", operation_id = "exportAuditHandoff",
    params(("id" = String, Path, description = "Audit engagement ID")),
    request_body = EngagementActor,
    responses(
        (status = 200, description = "Download containing the exact selected evidence, reports and complete engagement feedback", body = Handoff),
        (status = 400, description = "Invalid actor binding", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Engagement unavailable in this scope", body = ApiError),
        (status = 422, description = "Handoff exceeds 12 MiB of uncompressed PostgreSQL receipt text, 8 MiB of serialized JSON besides the selected document contents, or 1,000 feedback events", body = ApiError),
        (status = 500, description = "Handoff or selected evidence unavailable", body = ApiError)
    )
)]
pub(crate) async fn export(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<EngagementActor>, JsonRejection>,
) -> Result<Response, ApiFailure> {
    let (mut tx, member) = actor(&state, &headers, AccessMode::Participate).await?;
    let Json(binding) = payload.map_err(|_| invalid())?;
    binding.validate(&member)?;
    // Feedback writes and engagement revocation take an exclusive lock on
    // this row. Keep the shared lock through serialization and the audit event.
    let engagement = engagement_in_scope(&mut tx, &member, &id, false).await?;
    let mut selected = selections(
        &mut tx,
        &member.workspace_id,
        &id,
        Some(MAX_SELECTIONS as i64 + 1),
    )
    .await?;
    let manual_selections = manual_evidence::selections(&mut tx, &engagement).await?;
    let prowler_evidence = prowler::selected(&mut tx, &engagement).await?;
    let statement_id = applicability_statement::selection_id(&mut tx, &engagement).await?;
    let github_window_sample = github_window_sample::read(&mut tx, &engagement).await?;
    let document_selections = document_versions::selections(&mut tx, &engagement).await?;
    if selected.len()
        + manual_selections.len()
        + prowler_evidence.len()
        + usize::from(statement_id.is_some())
        + usize::from(github_window_sample.is_some())
        + document_selections.len()
        > MAX_SELECTIONS
    {
        return Err(too_large());
    }
    selected.sort_unstable();
    // PostgreSQL adds whitespace to JSON text. Bound receipt loading here and
    // measure the compact download separately during serialization.
    let receipt_text_bytes = sqlx::query_scalar::<_, i64>(
        "SELECT COALESCE(sum(octet_length(receipt.evidence::text)), 0)
         FROM audit_engagement_checks selection
         JOIN review_evidence_receipts receipt
           USING (workspace_id, check_id, evidence_revision_digest)
         WHERE selection.workspace_id = $1 AND selection.engagement_id = $2",
    )
    .bind(&member.workspace_id)
    .bind(&id)
    .fetch_one(&mut *tx)
    .await
    .map_err(access::unavailable)?;
    if receipt_text_bytes > MAX_RECEIPT_TEXT_BYTES {
        return Err(too_large());
    }
    let feedback =
        feedback::handoff_history(&mut tx, &member.workspace_id, &id, MAX_FEEDBACK_EVENTS + 1)
            .await?;
    if feedback.len() > MAX_FEEDBACK_EVENTS as usize {
        return Err(too_large());
    }

    let mut checks = Vec::new();
    let mut reports = Vec::new();
    for selection in selected {
        match selection {
            AuditSelection::Check {
                check_id,
                evidence_revision_digest,
            } => {
                let mut receipt = selected_check(
                    &mut tx,
                    &member,
                    &engagement,
                    &check_id,
                    &evidence_revision_digest,
                )
                .await?;
                receipt.evidence.sort_all_objects();
                checks.push(SelectedCheck { check_id, receipt });
            }
            AuditSelection::Report {
                finding_id,
                report_id,
            } => reports.push(
                selected_report(&mut tx, &member, &engagement, &finding_id, &report_id).await?,
            ),
        }
    }
    let mut manual_evidence = Vec::with_capacity(manual_selections.len());
    for selection in manual_selections {
        let evidence = manual_evidence::selected(&mut tx, &engagement, &selection).await?;
        manual_evidence.push(manual_evidence::SelectedManualEvidence {
            control_id: selection.control_id,
            evidence,
        });
    }
    let applicability_statement = applicability_statement::snapshot(&mut tx, &member, statement_id)
        .await
        .map_err(|error| {
            if error.0 == StatusCode::UNPROCESSABLE_ENTITY {
                too_large()
            } else {
                error
            }
        })?;
    let statement_receipt_links = if statement_id.is_some() && !checks.is_empty() {
        applicability_statement::selected_receipt_links(&mut tx, &engagement).await?
    } else {
        Vec::new()
    };
    let github_repositories = match state
        .github
        .as_deref()
        .filter(|connection| connection.workspace() == member.workspace_id)
    {
        Some(connection) => Some(
            crate::github_repositories::report(
                &mut tx,
                &member.workspace_id,
                connection.installation_id(),
            )
            .await
            .map_err(access::unavailable)?
            .for_handoff(),
        ),
        None => None,
    };
    let handoff = Handoff {
        format_version: 1,
        engagement: AuditEngagement {
            created_by: None,
            revoked_by: None,
            ..engagement
        },
        checks,
        reports,
        manual_evidence,
        prowler_evidence,
        feedback,
        applicability_statement,
        statement_receipt_links,
        github_window_sample,
        github_repositories,
        document_versions: Vec::new(),
    };
    // Everything but the selected documents' bytes shares the serialized JSON limit. Each
    // version's bytes are bounded by the upload limit and the count by MAX_SELECTIONS, so the
    // response streams them one at a time instead of holding the whole package.
    let mut text = BoundedBytes(Vec::new());
    let envelope = write_json(&mut text, &handoff)?;
    let mut entries = Vec::with_capacity(document_selections.len());
    let mut shipped = Vec::new();
    for selection in document_selections {
        let content = if selection.withdrawn() {
            None
        } else {
            let size = selection.size_bytes().ok_or_else(unavailable)?;
            shipped.push((
                selection.document_id()?,
                selection.version(),
                selection.stored_digest().to_owned(),
            ));
            Some((selection.stored_digest().to_owned(), size))
        };
        let metadata = write_json(
            &mut text,
            &HandoffDocumentVersion {
                selection,
                content_base64: None,
            },
        )?;
        entries.push(Entry { metadata, content });
    }
    let store = if shipped.is_empty() {
        None
    } else {
        let store = evidence_documents::storage(&state)?.clone();
        let digests = shipped
            .iter()
            .map(|(_, _, digest)| digest.clone())
            .collect();
        store.verify_references(digests).await.map_err(|_| {
            tracing::error!("Selected evidence document bytes are missing");
            unavailable()
        })?;
        Some(store)
    };
    for (document, version, _) in &shipped {
        evidence_documents::record_engagement_download(&mut tx, &member, &id, *document, *version)
            .await?;
    }
    event(
        &mut tx,
        &member,
        "audit_handoff_exported",
        AuditTarget::Engagement(&id),
    )
    .await?;
    tx.commit().await.map_err(access::unavailable)?;
    let (parts, length) = package(Bytes::from(text.0), envelope, entries);
    let body = stream::iter(parts).then(move |part| read_part(store.clone(), part));
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=open-compliance-audit-handoff.json"),
            ),
            (header::CONTENT_LENGTH, HeaderValue::from(length)),
        ],
        Body::from_stream(body),
    )
        .into_response())
}

/// A selected version's serialized metadata and, unless access was withdrawn, its stored digest
/// and size.
struct Entry {
    metadata: Range<usize>,
    content: Option<(String, usize)>,
}

/// One piece of the handoff body, in order.
enum Part {
    Text(Bytes),
    /// A selected version's bytes, written as base64 inside its `contentBase64` string.
    Content {
        digest: String,
        size: usize,
    },
}

fn write_json(text: &mut BoundedBytes, value: &impl Serialize) -> Result<Range<usize>, ApiFailure> {
    let start = text.0.len();
    serde_json::to_writer(&mut *text, value).map_err(|error| {
        if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            too_large()
        } else {
            unavailable()
        }
    })?;
    Ok(start..text.0.len())
}

/// Splices the selected versions into the serialized handoff, producing the same JSON as
/// serializing `documentVersions` with every `contentBase64` filled in. Both the envelope and
/// each version's metadata are JSON objects with at least one member.
fn package(text: Bytes, envelope: Range<usize>, entries: Vec<Entry>) -> (Vec<Part>, u64) {
    let open = |range: &Range<usize>| text.slice(range.start..range.end - 1);
    let mut parts = Vec::with_capacity(4 * entries.len() + 3);
    if entries.is_empty() {
        parts.push(Part::Text(text.slice(envelope)));
    } else {
        parts.push(Part::Text(open(&envelope)));
        parts.push(Part::Text(Bytes::from_static(b",\"documentVersions\":[")));
        for (index, Entry { metadata, content }) in entries.into_iter().enumerate() {
            if index > 0 {
                parts.push(Part::Text(Bytes::from_static(b",")));
            }
            let Some((digest, size)) = content else {
                parts.push(Part::Text(text.slice(metadata)));
                continue;
            };
            parts.push(Part::Text(open(&metadata)));
            parts.push(Part::Text(Bytes::from_static(b",\"contentBase64\":\"")));
            parts.push(Part::Content { digest, size });
            parts.push(Part::Text(Bytes::from_static(b"\"}")));
        }
        parts.push(Part::Text(Bytes::from_static(b"]}")));
    }
    let length = parts
        .iter()
        .map(|part| match part {
            Part::Text(bytes) => bytes.len(),
            Part::Content { size, .. } => size.div_ceil(3) * 4,
        })
        .sum::<usize>();
    (parts, length as u64)
}

/// Reads one selected version from the store; the store refuses bytes that no longer match the
/// digest. A failure ends the body early, short of its declared length.
async fn read_part(store: Option<EvidenceStore>, part: Part) -> io::Result<Bytes> {
    let (digest, size) = match part {
        Part::Text(bytes) => return Ok(bytes),
        Part::Content { digest, size } => (digest, size),
    };
    let store = store.ok_or_else(|| io::Error::other("document storage unavailable"))?;
    let bytes = store
        .read(&digest)
        .await
        .and_then(|bytes| {
            if bytes.len() == size {
                Ok(bytes)
            } else {
                Err(io::Error::other("selected document size changed"))
            }
        })
        .inspect_err(|_| {
            tracing::error!("Selected evidence document bytes are missing or changed")
        })?;
    Ok(Bytes::from(STANDARD.encode(bytes)))
}

fn unavailable() -> ApiFailure {
    api_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "audit_handoff_unavailable",
    )
}

struct BoundedBytes(Vec<u8>);

impl Write for BoundedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_DOWNLOAD_BYTES - self.0.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn too_large() -> ApiFailure {
    api_error(StatusCode::UNPROCESSABLE_ENTITY, "audit_handoff_too_large")
}

#[cfg(test)]
#[test]
fn handoff_writer_refuses_bytes_over_the_combined_limit() {
    let mut bytes = BoundedBytes(vec![0; MAX_DOWNLOAD_BYTES - 1]);
    bytes.write_all(b"a").unwrap();
    assert_eq!(
        bytes.write_all(b"b").unwrap_err().kind(),
        io::ErrorKind::FileTooLarge
    );
    assert_eq!(bytes.0.len(), MAX_DOWNLOAD_BYTES);
}
