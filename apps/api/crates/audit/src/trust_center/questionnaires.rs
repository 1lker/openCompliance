//! Anonymous submissions can create open questions only. No file, answer or record ID is returned
//! to the visitor. An Excel file or a PDF form that can be filled in is kept with the questionnaire for the
//! workspace, which gives it back with the answers.
use super::*;
use crate::{
    malware_scan,
    validation::{single_line_text, valid_email},
};
use axum::extract::{FromRequest, Request};
use base64::Engine;
use evidence_documents::settings::DocumentLimits;
use open_compliance_controls::security_questionnaires::{form, original, parse};

const MAX_BYTES: usize = 1024 * 1024;
pub const BODY_LIMIT: usize = MAX_BYTES.div_ceil(3) * 4 + super::BODY_LIMIT;

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubmitQuestionnaire {
    request_id: String,
    name: String,
    email: String,
    file_name: String,
    /// Base64 of a CSV, XLSX or DOCX file or a PDF with form fields, up to 1 MiB before encoding.
    file: String,
}

async fn intake(state: &AppState, slug: &str) -> Result<Transaction<'static, Postgres>, AppError> {
    let mut tx = super::public_intake(state, slug).await?;
    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT questionnaire_uploads_enabled FROM trust_center_settings WHERE workspace_id = $1",
    )
    .bind(slug)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if enabled != Some(true) {
        return Err(not_found());
    }
    Ok(tx)
}

// A few simultaneous compressed workbooks can otherwise monopolize the blocking pool.
static PARSERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
/// PDF forms of visitors that may be read at a time, so that members keep the rest of the PDF slots.
static FORMS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

fn mailbox(value: &str) -> Option<String> {
    // The return draft has exactly one plain mailbox and no user-supplied header syntax.
    valid_email(value).filter(|address| {
        address
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_+@".contains(&b))
            && address.split_once('@').is_some_and(|(local, domain)| {
                !local.starts_with('.')
                    && !local.ends_with('.')
                    && !local.contains("..")
                    && domain.contains('.')
                    && domain.split('.').all(|label| {
                        !label.is_empty()
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
            })
    })
}

#[utoipa::path(
    post, path = "/api/public/trust-center/{slug}/questionnaires",
    operation_id = "submitTrustCenterQuestionnaire",
    params(("slug" = String, Path, description = "Trust Center workspace slug")),
    request_body = SubmitQuestionnaire,
    responses(
        (status = 202, description = "Questionnaire received"),
        (status = 400, description = "Invalid contact or questionnaire", body = ApiError),
        (status = 404, description = "Questionnaire uploads unavailable", body = ApiError),
        (status = 413, description = "File too large", body = ApiError),
        (status = 422, description = "The malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ApiError),
        (status = 429, description = "Too many requests arrived at this workspace in the last hour, or came from this address in the last hour or day", body = ApiError),
        (status = 503, description = "The malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    visitor: super::Visitor,
    request: Request,
) -> Result<StatusCode, AppError> {
    // Decide before polling the body. Never hold a transaction across a slow upload.
    state.access.require_private_mode()?;
    if !valid_id(&slug) || slug == access::DEMO_WORKSPACE {
        return Err(not_found());
    }
    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT public_visible AND questionnaire_uploads_enabled FROM trust_center_settings WHERE workspace_id = $1"
    ).bind(&slug).fetch_optional(&state.pool).await.map_err(errors::database_unavailable)?;
    if enabled != Some(true) {
        return Err(not_found());
    }
    // Retain the route's DefaultBodyLimit and JSON content-type enforcement.
    let Json(input) = Json::<SubmitQuestionnaire>::from_request(request, &state)
        .await
        .map_err(super::json_rejection)?;
    let name = single_line_text(&input.name, TITLE_MAX).ok_or_else(invalid)?;
    let email = mailbox(&input.email).ok_or_else(invalid)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    // Count malformed files too. Release settings locks and the connection before parsing.
    let mut tx = intake(&state, &slug).await?;
    super::limit_intake(&mut tx, &slug, IntakeForm::Questionnaire, &visitor).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let permit = PARSERS
        .try_acquire()
        .map_err(|_| AppError::too_many_requests(ErrorCode::RateLimited))?;
    let limits = DocumentLimits::default().for_questionnaire(MAX_BYTES);
    let (permit, title, file_name, bytes, is_csv) = tokio::task::spawn_blocking(move || {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(input.file)
            .map_err(|_| invalid())?;
        if bytes.len() > limits.max_bytes() {
            return Err(AppError::payload_too_large(ErrorCode::PayloadTooLarge));
        }
        let file = evidence_documents::verify_import_file(&limits, &input.file_name, &bytes)
            .map_err(|_| invalid())?;
        let title = single_line_text(&file.file_name, TITLE_MAX).ok_or_else(invalid)?;
        let is_csv = file.content_type == "text/csv";
        Ok((permit, title, file.file_name, bytes, is_csv))
    })
    .await
    .map_err(|_| invalid())??;
    malware_scan::check_visitor(&bytes).await?;
    let uploaded = if form::is_pdf(&bytes) && !is_csv {
        // The turn is kept until the form is read, also when the visitor is gone.
        let turn = FORMS
            .try_acquire()
            .map_err(|_| AppError::too_many_requests(ErrorCode::RateLimited))?;
        let form = tokio::spawn(async move {
            let _permits = (permit, turn);
            form::read(bytes.clone()).await.map(|form| (form, bytes))
        });
        let (form, bytes) = form.await.map_err(|_| invalid())?.map_err(|_| invalid())?;
        if form.questions.len() > parse::VISITOR_QUESTIONS_MAX {
            return Err(invalid());
        }
        original::Uploaded::from_form(bytes, file_name, form).map_err(|_| invalid())?
    } else {
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let questions = parse::visitor(bytes.clone(), is_csv).ok_or_else(invalid)?;
            Ok::<_, AppError>(original::Uploaded::read(bytes, file_name, true, questions))
        })
        .await
        .map_err(|_| invalid())??
    };
    let digest = uploaded.digest.clone();

    // Recheck publication and opt-in. Serialize the backlog check and writes per workspace.
    let mut tx = intake(&state, &slug).await?;
    sqlx::query("SELECT 1 FROM trust_center_intake_limits WHERE workspace_id = $1 AND kind = 'questionnaire' FOR UPDATE")
        .bind(&slug)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    // Only the same submission is a retry. The same ID with other content is a questionnaire of its
    // own, so every sender gets one answer and nothing sent is lost.
    let submission = serde_json::to_vec(&(&input.request_id, &title, &name, &email, &digest))
        .map_err(|_| invalid())?;
    let request_id = open_compliance_core::canonical_json::sha256_hex(&submission);
    let retry: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM security_questionnaires
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3)",
    )
    .bind(&slug)
    .bind(privacy::TRUST_CENTER_ACTOR)
    .bind(&request_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if retry {
        return Ok(StatusCode::ACCEPTED);
    }
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM security_questionnaires
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND completed_at IS NULL",
    )
    .bind(&slug)
    .bind(privacy::TRUST_CENTER_ACTOR)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if pending >= access_requests::MAX_PENDING_REQUESTS {
        return Err(AppError::too_many_requests(ErrorCode::RateLimited));
    }
    // Only after every check, so that a blocked sender gets the answers anyone gets.
    if super::is_blocked(&mut tx, &slug, &email).await? {
        return Ok(StatusCode::ACCEPTED);
    }
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO security_questionnaires
            (workspace_id, request_id, title, requester, requester_email, file_digest, created_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id",
    )
    .bind(&slug)
    .bind(&request_id)
    .bind(title)
    .bind(name)
    .bind(email)
    .bind(&digest)
    .bind(privacy::TRUST_CENTER_ACTOR)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let stored = finish(&mut tx, &state, &slug, id, uploaded).await;
    let stored = match stored {
        Ok(()) => tx.commit().await.map_err(errors::database_unavailable),
        Err(failure) => {
            let _ = tx.rollback().await;
            Err(failure)
        }
    };
    if let Err(failure) = stored {
        original::discard(&state, digest).await;
        return Err(failure);
    }
    Ok(StatusCode::ACCEPTED)
}

/// Stores the questions and the visitor's file, and tells the program managers.
async fn finish(
    tx: &mut Transaction<'static, Postgres>,
    state: &AppState,
    slug: &str,
    id: i64,
    uploaded: original::Uploaded,
) -> Result<(), AppError> {
    original::store(tx, state, slug, id, uploaded).await?;
    // Keep unverified names, addresses and filenames out of the inbox.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO in_app_notifications
               (workspace_id, recipient_member_id, category, event_kind, dedupe_key, title,
                target_kind, target_id, target_title, link_path)
             SELECT $1, m.member_id, 'assignments', 'assignment', 'trust-questionnaire:' || $2,
                    'Trust Center questionnaire', 'questionnaire', $2, 'Trust Center questionnaire',
                    '/audits/questionnaires?questionnaire=' || $2
             FROM workspace_members m WHERE m.workspace_id = $1 AND {}",
        route_guard::MANAGE_PROGRAM.member_sql("m")
    )))
    .bind(slug)
    .bind(id.to_string())
    .execute(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}
