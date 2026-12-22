//! An AI draft for one open question of a questionnaire, kept as a suggestion until a person
//! approves it. The browser asks for one question at a time, so a long questionnaire shows its
//! progress, can be stopped, and keeps every draft made so far.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::Deserialize;
use utoipa::ToSchema;

use super::{SecurityQuestionnaireSuggestions, bound_to_session, lock_open, read_detail};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access, ai_drafting,
    control_register::policies::CONTENT_MAX, errors, validation,
};

/// Drafts an answer to one question with no answer.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DraftSecurityAnswer {
    pub workspace_id: String,
    pub member_id: String,
    /// The question's revision the draft was asked for.
    pub revision: i32,
}

#[utoipa::path(
    post,
    path = "/api/security-questionnaires/{id}/questions/{position}/draft",
    operation_id = "draftSecurityQuestionAnswer",
    params(
        ("id" = String, Path, description = "Security questionnaire ID"),
        ("position" = String, Path, description = "The question's place in the file, from 1")
    ),
    request_body = DraftSecurityAnswer,
    responses(
        (status = 200, description = "The questionnaire as it stands now; filled is 1 when the question holds a draft to review and 0 when no library answer or in-force policy matches it", body = SecurityQuestionnaireSuggestions),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Questionnaire or question unavailable in this scope", body = ApiError),
        (status = 409, description = "AI drafting is off or its settings changed (drafting_not_configured, draft_unavailable), the questionnaire is completed (questionnaire_completed), or the question changed or already has an answer (stale_revision)", body = ApiError),
        (status = 500, description = "Draft could not be stored", body = ApiError),
        (status = 503, description = "Model unavailable (draft_unavailable)", body = ApiError)
    )
)]
pub async fn draft(
    State(state): State<AppState>,
    Path((id, position)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<DraftSecurityAnswer>, JsonRejection>,
) -> Result<Json<SecurityQuestionnaireSuggestions>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    let position = validation::positive_id(&position)
        .ok()
        .and_then(|value| i32::try_from(value).ok())
        .ok_or_else(errors::invalid)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    lock_open(&mut tx, &member, id).await?;
    let (question, state_now, revision): (String, String, i32) = sqlx::query_as(
        "SELECT question, state, revision FROM security_questionnaire_questions
         WHERE workspace_id = $1 AND questionnaire_id = $2 AND position = $3",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(position)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    if state_now != "open" || revision != input.revision {
        return Err(errors::conflict(ErrorCode::StaleRevision));
    }
    // The attempt is recorded, and the questionnaire released, before the model is called.
    ai_drafting::log_answer_request(&mut tx, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let drafted = ai_drafting::answer(&state, &headers, &member, question).await?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let mut filled = 0;
    if let Some((text, sources)) = drafted {
        let text = validation::multiline_text(&text, CONTENT_MAX, ErrorCode::DraftUnavailable)
            .map_err(|_| AppError::service_unavailable(ErrorCode::DraftUnavailable))?;
        lock_open(&mut tx, &member, id).await?;
        let stored = sqlx::query(
            "UPDATE security_questionnaire_questions
             SET answer = $5, state = 'suggested', source = 'draft', draft_sources = $6,
                 revision = revision + 1
             WHERE workspace_id = $1 AND questionnaire_id = $2 AND position = $3
               AND revision = $4 AND state = 'open'",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(position)
        .bind(revision)
        .bind(text)
        .bind(sqlx::types::Json(sources))
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?
        .rows_affected();
        if stored == 0 {
            return Err(errors::conflict(ErrorCode::StaleRevision));
        }
        filled = 1;
    }
    let detail = read_detail(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(SecurityQuestionnaireSuggestions {
        access: detail.access,
        questionnaire: detail.questionnaire,
        questions: detail.questions,
        filled,
    }))
}
