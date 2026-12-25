//! A form submission is a private document with a single version pinned to
//! every selected control. Answers follow document access and retention rules.
use axum::{
    Extension, Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::Serialize;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    control_register::{
        document_pins::insert_pin,
        retirement::require_not_retired,
        revisions::{current_revision, require_control, require_own_control},
    },
    errors::{conflict, database_unavailable, invalid},
    evidence_documents::{
        self as documents, Classification, NewDocumentFields, OwnerCheck, Received, Staged,
        settings::DocumentLimits,
    },
    evidence_store::sha256,
    validation::positive_id,
};

mod model;
pub use model::SubmitEvidenceForm;

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceFormReceipt {
    access: Member,
    document_id: String,
    version: i32,
}

#[utoipa::path(
    post, path = "/api/evidence-forms", operation_id = "submitEvidenceForm",
    request_body = SubmitEvidenceForm,
    responses(
        (status = 200, description = "Original submission for the same request", body = EvidenceFormReceipt),
        (status = 201, description = "Private form pinned to all selected controls", body = EvidenceFormReceipt),
        (status = 400, description = "Invalid answers, reason, date or control selection", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role, ownership or session binding refused", body = ApiError),
        (status = 404, description = "Control unavailable in this workspace", body = ApiError),
        (status = 409, description = "Changed or retired control, or conflicting request ID", body = ApiError),
        (status = 413, description = "Form exceeds the document size limit", body = ApiError),
        (status = 415, description = "Plain text documents are disabled", body = ApiError),
        (status = 422, description = "Evidence date is after upload", body = ApiError),
        (status = 500, description = "Form could not be stored", body = ApiError),
        (status = 503, description = "Private storage unavailable", body = ApiError)
    )
)]
pub async fn submit(
    State(state): State<AppState>,
    limits: Option<Extension<DocumentLimits>>,
    headers: HeaderMap,
    payload: Result<Json<SubmitEvidenceForm>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceFormReceipt>), AppError> {
    let (mut tx, member) = documents::documents_operator(&state, &headers, None).await?;
    let Json(mut input) = payload.map_err(|error| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            AppError::payload_too_large(ErrorCode::DocumentTooLarge)
        } else {
            invalid()
        }
    })?;
    documents::bind_request(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let (kind, na) = input.evidence.validate()?;
    let (key, label) = kind.labels();
    let targets = input.evidence.targets()?;
    let mut control_titles = Vec::with_capacity(targets.len());
    for &(id, revision) in &targets {
        require_control(&mut tx, &member, id, true).await?;
        require_own_control(&mut tx, &member, id).await?;
        // A revision keeps its title, so a retry reads the same one.
        let control_title: String = sqlx::query_scalar(
            "SELECT COALESCE((SELECT revised.definition->>'title' FROM program_control_revisions revised
                              WHERE revised.workspace_id=control.workspace_id AND revised.control_id=control.id
                                AND revised.revision=$3), control.title)
             FROM program_controls control WHERE control.workspace_id=$1 AND control.id=$2",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(revision)
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        control_titles.push(control_title);
    }

    let store = documents::storage(&state)?;
    let title = format!(
        "{label}{} · {}",
        if na { " (not applicable)" } else { "" },
        input.evidence.evidence_on.format("%d %b %Y")
    );
    let bytes = input
        .evidence
        .document(&title, &control_titles)
        .into_bytes();
    let file = documents::verify_import_file(
        &documents::configured(limits),
        &format!("{key}.txt"),
        &bytes,
    )
    .map_err(|error| match error {
        documents::ImportFileError::TooLarge => {
            AppError::payload_too_large(ErrorCode::DocumentTooLarge)
        }
        documents::ImportFileError::UnsupportedType => AppError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorCode::DocumentTypeNotAllowed,
        ),
        _ => invalid(),
    })?;
    let received = Received {
        digest: file.digest.clone(),
        content_type: file.content_type,
        file_name: file.file_name,
        bytes: bytes.into(),
    };
    let fields = NewDocumentFields {
        title: &title,
        classification: Classification::Restricted,
        owner_member_id: &member.member_id,
        request_id: &input.request_id,
        evidence_request: None,
        api_token_id: None,
    };
    let mut wrote = false;
    let result = async {
        let staged = documents::stage_document(
            &state, &mut tx, &member, fields, received, OwnerCheck::FromRecord, &mut wrote,
        )
        .await?;
        match staged {
            Staged::Replayed(upload) => {
                // An ordinary upload with matching bytes must never stand in for a form.
                let exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM evidence_forms WHERE workspace_id=$1 AND document_id=$2)"
                )
                .bind(&member.workspace_id)
                .bind(positive_id(&upload.document.id)?)
                .fetch_one(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                if !exists {
                    return Err(conflict(ErrorCode::RequestIdReused));
                }
                Ok((StatusCode::OK, upload.document.id))
            }
            Staged::Created(upload) => {
                let document = positive_id(&upload.document.id)?;
                sqlx::query(
                    "INSERT INTO evidence_forms (workspace_id, document_id, form_kind, not_applicable)
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(&member.workspace_id)
                .bind(document)
                .bind(key)
                .bind(na)
                .execute(&mut *tx)
                .await
                .map_err(database_unavailable)?;
                for (id, revision) in targets {
                    require_not_retired(&mut tx, &member, id).await?;
                    if current_revision(&mut tx, &member, id).await? != revision {
                        return Err(conflict(ErrorCode::RevisionChanged));
                    }
                    let pin_key = sha256(format!("form:{document}:{id}").as_bytes());
                    insert_pin(
                        &mut tx, &member, (id, revision), (document, 1),
                        input.evidence.evidence_on, &pin_key, None,
                    )
                    .await?;
                }
                Ok((StatusCode::CREATED, upload.document.id))
            }
        }
    }
    .await;

    let committed = match result {
        Ok(saved) => tx
            .commit()
            .await
            .map(|_| saved)
            .map_err(database_unavailable),
        Err(error) => {
            let _ = tx.rollback().await;
            Err(error)
        }
    };
    if committed.is_err() && wrote {
        documents::discard_unreferenced(&state.pool, store, &file.digest).await;
    }
    let (status, document_id) = committed?;
    Ok((
        status,
        Json(EvidenceFormReceipt {
            access: member,
            document_id,
            version: 1,
        }),
    ))
}
