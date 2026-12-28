//! Puts a wrong import into the answer library right: its customer and date can be corrected, and
//! the whole import can be undone.
//!
//! Undoing takes the answers the import added out of the library and gives back those it replaced.
//! An answer someone edited since is that person's and stays. A questionnaire keeps every answer it
//! took, because it may have been sent; the preview says how many questions of open questionnaires
//! hold one, or a draft that used one, so a person can look at them.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{bound_to_session, library_import::valid_day};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors,
    limits::TITLE_MAX,
    validation,
};

/// An import into the answer library and what undoing it would do now.
#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QuestionnaireAnswerImport {
    id: String,
    given_to: String,
    answered_on: NaiveDate,
    given_in_file: String,
    /// Raised by every correction, which is saved against the revision it was read at.
    revision: i32,
    /// Answers the import added that would leave the library.
    removed: i64,
    /// Answers that would get back the text the import replaced.
    restored: i64,
    /// Answers that would stay, because someone edited them since.
    kept: i64,
    /// Questions of open questionnaires that hold an answer taken from this import, or a draft that
    /// used one. They keep it.
    in_use: i64,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QuestionnaireAnswerImportResponse {
    pub access: Member,
    pub import: QuestionnaireAnswerImport,
}

/// Corrects who the answers of an import were given to and when.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CorrectQuestionnaireAnswerImport {
    pub workspace_id: String,
    pub member_id: String,
    revision: i32,
    given_to: String,
    answered_on: NaiveDate,
}

/// Undoes an import.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UndoQuestionnaireAnswerImport {
    pub workspace_id: String,
    pub member_id: String,
}

/// An `entry` that still says what the import `$2` wrote.
macro_rules! untouched_sql {
    () => {
        "entry.workspace_id = $1 AND entry.import_id = $2 AND entry.archived_at IS NULL
         AND entry.revision = entry.import_revision"
    };
}

/// Whether an import, this one or an earlier one, put the `entry` into the library.
macro_rules! added_sql {
    () => {
        "entry.request_id LIKE 'import:%'"
    };
}

async fn read_import(
    connection: &mut PgConnection,
    workspace: &str,
    id: i64,
) -> Result<QuestionnaireAnswerImport, AppError> {
    sqlx::query_as(concat!(
        "WITH entries AS (
             SELECT entry.revision = entry.import_revision AS is_untouched,
                    original.answer_id IS NOT NULL AS is_replaced, ",
        added_sql!(),
        " AS is_added
             FROM questionnaire_answers entry
             LEFT JOIN questionnaire_answer_replacements original
               ON (original.workspace_id, original.import_id, original.answer_id)
                  = (entry.workspace_id, entry.import_id, entry.id)
             WHERE entry.workspace_id = $1 AND entry.import_id = $2 AND entry.archived_at IS NULL
         )
         SELECT import.id::text AS id, import.given_to, import.answered_on,
                import.file_name AS given_in_file, import.revision,
                (SELECT count(*) FROM entries
                 WHERE is_untouched AND NOT is_replaced AND is_added) AS removed,
                (SELECT count(*) FROM entries WHERE is_untouched AND is_replaced) AS restored,
                (SELECT count(*) FROM entries
                 WHERE NOT (is_untouched AND (is_replaced OR is_added))) AS kept,
                (SELECT count(*) FROM security_questionnaire_questions question
                 JOIN security_questionnaires questionnaire
                   ON (questionnaire.workspace_id, questionnaire.id)
                      = (question.workspace_id, question.questionnaire_id)
                 WHERE question.workspace_id = $1 AND questionnaire.completed_at IS NULL
                   AND (question.source_origin->>'importId' = $2::text
                        OR question.draft_sources @> jsonb_build_array(jsonb_build_object(
                            'origin', jsonb_build_object('importId', $2::text))))) AS in_use
         FROM questionnaire_answer_imports import
         WHERE import.workspace_id = $1 AND import.id = $2"
    ))
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)
}

#[utoipa::path(
    get,
    path = "/api/questionnaire-answers/imports/{id}",
    operation_id = "readQuestionnaireAnswerImport",
    params(("id" = String, Path, description = "Import ID, from an answer's origin")),
    responses(
        (status = 200, description = "The import and what undoing it would do now", body = QuestionnaireAnswerImportResponse),
        (status = 400, description = "Invalid ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Import unavailable in this scope", body = ApiError),
        (status = 500, description = "The import could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<QuestionnaireAnswerImportResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let import = read_import(&mut tx, &member.workspace_id, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(QuestionnaireAnswerImportResponse {
        access: member,
        import,
    }))
}

#[utoipa::path(
    put,
    path = "/api/questionnaire-answers/imports/{id}",
    operation_id = "correctQuestionnaireAnswerImport",
    params(("id" = String, Path, description = "Import ID, from an answer's origin")),
    request_body = CorrectQuestionnaireAnswerImport,
    responses(
        (status = 200, description = "Corrected on every answer of the import and on the questions of open questionnaires that took one; completed questionnaires stay as they are", body = QuestionnaireAnswerImportResponse),
        (status = 400, description = "Invalid customer or date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Import unavailable in this scope", body = ApiError),
        (status = 409, description = "The import was corrected since it was read (stale_revision)", body = ApiError),
        (status = 500, description = "The correction could not be stored", body = ApiError)
    )
)]
pub async fn correct(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CorrectQuestionnaireAnswerImport>, JsonRejection>,
) -> Result<Json<QuestionnaireAnswerImportResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let given_to =
        validation::single_line_text(&input.given_to, TITLE_MAX).ok_or_else(errors::invalid)?;
    if !valid_day(input.answered_on) {
        return Err(errors::invalid());
    }
    let current: i32 = sqlx::query_scalar(
        "SELECT revision FROM questionnaire_answer_imports
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    if current != input.revision {
        return Err(errors::conflict(ErrorCode::StaleRevision));
    }
    sqlx::query(
        "UPDATE questionnaire_answer_imports
         SET given_to = $3, answered_on = $4, revision = revision + 1, updated_by_member_id = $5,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&given_to)
    .bind(input.answered_on)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    // Not a change of the answer, so the question's revision stays and an open form can be saved.
    sqlx::query(
        "UPDATE security_questionnaire_questions question
         SET source_origin = question.source_origin
             || jsonb_build_object('givenTo', $3::text, 'answeredOn', $4::date)
         FROM security_questionnaires questionnaire
         WHERE question.workspace_id = $1 AND question.source_origin->>'importId' = $2::text
           AND (questionnaire.workspace_id, questionnaire.id)
               = (question.workspace_id, question.questionnaire_id)
           AND questionnaire.completed_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&given_to)
    .bind(input.answered_on)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let import = read_import(&mut tx, &member.workspace_id, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(QuestionnaireAnswerImportResponse {
        access: member,
        import,
    }))
}

#[utoipa::path(
    post,
    path = "/api/questionnaire-answers/imports/{id}/undo",
    operation_id = "undoQuestionnaireAnswerImport",
    params(("id" = String, Path, description = "Import ID, from an answer's origin")),
    request_body = UndoQuestionnaireAnswerImport,
    responses(
        (status = 200, description = "The answers the import added are archived and those it replaced are back, except for answers edited since; questionnaires keep the answers they took. A second call changes nothing", body = QuestionnaireAnswerImportResponse),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Import unavailable in this scope", body = ApiError),
        (status = 500, description = "The import could not be undone", body = ApiError)
    )
)]
pub async fn undo(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UndoQuestionnaireAnswerImport>, JsonRejection>,
) -> Result<Json<QuestionnaireAnswerImportResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    // Takes turns with imports, which may be about to replace the same answers.
    access::lock_workspace(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    // Answers not found outside the workspace.
    read_import(&mut tx, &member.workspace_id, id).await?;
    for change in [
        // The text the import replaced, with the origin it had.
        concat!(
            "UPDATE questionnaire_answers entry
             SET answer = original.answer, revision = entry.revision + 1,
                 import_id = original.previous_import_id,
                 import_revision = CASE
                     WHEN original.previous_import_id IS NULL THEN NULL
                     WHEN original.was_edited THEN original.previous_import_revision
                     ELSE entry.revision + 1 END,
                 updated_by_member_id = $3, updated_at = statement_timestamp()
             FROM questionnaire_answer_replacements original
             WHERE (original.workspace_id, original.import_id, original.answer_id)
                   = (entry.workspace_id, entry.import_id, entry.id) AND ",
            untouched_sql!()
        ),
        // What it added.
        concat!(
            "UPDATE questionnaire_answers entry
             SET archived_at = statement_timestamp(), revision = entry.revision + 1,
                 updated_by_member_id = $3, updated_at = statement_timestamp()
             WHERE ",
            untouched_sql!(),
            " AND ",
            added_sql!()
        ),
        "UPDATE questionnaire_answer_imports
         SET undone_by_member_id = $3, undone_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2 AND undone_at IS NULL",
    ] {
        sqlx::query(change)
            .bind(&member.workspace_id)
            .bind(id)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
    }
    // Where a later import replaced an answer of this one, undoing that one must not bring this
    // one's answer back, but what stood there before it, or nothing.
    for change in [
        "UPDATE questionnaire_answer_replacements later
         SET answer = original.answer, previous_import_id = original.previous_import_id,
             previous_import_revision = original.previous_import_revision,
             was_edited = original.was_edited
         FROM questionnaire_answer_replacements original
         WHERE later.workspace_id = $1 AND later.previous_import_id = $2 AND NOT later.was_edited
           AND (original.workspace_id, original.import_id, original.answer_id)
               = (later.workspace_id, later.previous_import_id, later.answer_id)",
        "DELETE FROM questionnaire_answer_replacements later
         WHERE later.workspace_id = $1 AND later.previous_import_id = $2 AND NOT later.was_edited",
    ] {
        sqlx::query(change)
            .bind(&member.workspace_id)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
    }
    let import = read_import(&mut tx, &member.workspace_id, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(QuestionnaireAnswerImportResponse {
        access: member,
        import,
    }))
}
