//! The answer library: reviewed answers to questions customers ask again and again, which
//! suggestions draw on and which a person can pick for any question. An entry is edited against
//! the revision it was read at and archived rather than deleted, so an answer that came from it
//! still names it.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::bound_to_session;
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{PAGE_SIZE, policies::CONTENT_MAX},
    errors,
    limits::{TEXT_MAX, TITLE_MAX},
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id, validation,
};

/// One entry of the answer library.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QuestionnaireAnswer {
    pub id: String,
    pub question: String,
    pub answer: String,
    /// Raised by every edit; an edit is saved against the revision it was read at.
    pub revision: i32,
    #[sqlx(json)]
    pub updated_by: PersonRef,
    pub updated_at: DateTime<Utc>,
    /// The questionnaire the answer was first given in, when it was imported from one.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub origin: Option<AnswerOrigin>,
}

/// The earlier questionnaire a library answer came from.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AnswerOrigin {
    /// The import, which can be corrected or undone. Null where a question took the answer before
    /// this was kept.
    #[serde(default)]
    #[schema(required = true)]
    pub import_id: Option<String>,
    /// The customer or prospect it was given to.
    pub given_to: String,
    /// The day it was given.
    pub answered_on: NaiveDate,
    /// The name of the file it was read from, which often names the customer.
    pub given_in_file: String,
    /// Whether someone edited the entry since the import.
    pub is_edited: bool,
}

/// The [`AnswerOrigin`] of the library entry with this alias; null for one that was not imported.
macro_rules! origin_sql {
    ($entry:literal) => {
        concat!(
            "(SELECT jsonb_build_object('importId', origin.id::text,
                                        'givenTo', origin.given_to,
                                        'answeredOn', origin.answered_on,
                                        'givenInFile', origin.file_name,
                                        'isEdited', ",
            $entry,
            ".revision > ",
            $entry,
            ".import_revision)
              FROM questionnaire_answer_imports origin
              WHERE origin.workspace_id = ",
            $entry,
            ".workspace_id AND origin.id = ",
            $entry,
            ".import_id)"
        )
    };
}
pub(crate) use origin_sql;

impl NamesPeople for QuestionnaireAnswer {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.updated_by]
    }
}

/// A page of library entries, newest first.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QuestionnaireAnswerPage {
    pub access: Member,
    pub answers: Vec<QuestionnaireAnswer>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

/// One library entry.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QuestionnaireAnswerResponse {
    pub access: Member,
    pub answer: QuestionnaireAnswer,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct QuestionnaireAnswerQuery {
    /// Use nextBefore from the preceding page.
    before: Option<String>,
    /// Words to look for in the question and the answer, as in a web search.
    q: Option<String>,
}

/// Adds an entry to the answer library.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateQuestionnaireAnswer {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub question: String,
    pub answer: String,
}

/// Changes an entry's question and answer.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviseQuestionnaireAnswer {
    pub workspace_id: String,
    pub member_id: String,
    /// The entry's revision the change was written against.
    pub revision: i32,
    pub question: String,
    pub answer: String,
}

/// Archives an entry: suggestions no longer use it, and answers taken from it still name it.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArchiveQuestionnaireAnswer {
    pub workspace_id: String,
    pub member_id: String,
    pub revision: i32,
}

const ANSWER_SELECT: &str = concat!(
    "SELECT entry.id::text AS id,
            entry.question,
            entry.answer,
            entry.revision, ",
    person_sql!("entry.workspace_id", "entry.updated_by_member_id"),
    " AS updated_by,
            entry.updated_at, ",
    origin_sql!("entry"),
    " AS origin
     FROM questionnaire_answers entry
     WHERE entry.workspace_id = $1 AND entry.archived_at IS NULL"
);

fn texts(question: &str, answer: &str) -> Result<(String, String), AppError> {
    Ok((
        validation::multiline_text(question, TEXT_MAX, ErrorCode::InvalidRequest)?,
        validation::multiline_text(answer, CONTENT_MAX, ErrorCode::InvalidRequest)?,
    ))
}

async fn read_answer(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<QuestionnaireAnswer, AppError> {
    let mut answer = sqlx::query_as::<_, QuestionnaireAnswer>(sqlx::AssertSqlSafe(format!(
        "{ANSWER_SELECT} AND entry.id = $2"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    people::as_seen_by(member.role, [&mut answer]);
    Ok(answer)
}

/// The entries with these IDs that are not archived, in no order.
pub(super) async fn read_answers(
    connection: &mut PgConnection,
    member: &Member,
    ids: &[i64],
) -> Result<Vec<QuestionnaireAnswer>, AppError> {
    let mut answers = sqlx::query_as::<_, QuestionnaireAnswer>(sqlx::AssertSqlSafe(format!(
        "{ANSWER_SELECT} AND entry.id = ANY($2)"
    )))
    .bind(&member.workspace_id)
    .bind(ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut answers);
    Ok(answers)
}

/// Holds an entry until the transaction ends and checks the revision the change was written
/// against.
async fn lock_current(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    revision: i32,
) -> Result<(), AppError> {
    let current: i32 = sqlx::query_scalar(
        "SELECT revision FROM questionnaire_answers
         WHERE workspace_id = $1 AND id = $2 AND archived_at IS NULL
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    if current != revision {
        return Err(errors::conflict(ErrorCode::StaleRevision));
    }
    Ok(())
}

#[utoipa::path(
    get,
    path = "/api/questionnaire-answers",
    operation_id = "listQuestionnaireAnswers",
    params(QuestionnaireAnswerQuery),
    responses(
        (status = 200, description = "Up to 30 entries of the answer library, newest first, that match the search when one is given", body = QuestionnaireAnswerPage),
        (status = 400, description = "Invalid page cursor or search", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "The answer library could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<QuestionnaireAnswerQuery>, QueryRejection>,
) -> Result<Json<QuestionnaireAnswerPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let before = query
        .before
        .as_deref()
        .map(validation::positive_id)
        .transpose()?;
    let search = match query.q.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(words) => {
            Some(validation::single_line_text(words, TITLE_MAX).ok_or_else(errors::invalid)?)
        }
    };
    let mut answers = sqlx::query_as::<_, QuestionnaireAnswer>(sqlx::AssertSqlSafe(format!(
        "{ANSWER_SELECT}
           AND ($2::bigint IS NULL OR entry.id < $2)
           AND ($3::text IS NULL OR entry.search @@ websearch_to_tsquery('english', $3))
         ORDER BY entry.id DESC
         LIMIT $4"
    )))
    .bind(&member.workspace_id)
    .bind(before)
    .bind(&search)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if answers.len() > PAGE_SIZE {
        answers.truncate(PAGE_SIZE);
        answers.last().map(|item| item.id.clone())
    } else {
        None
    };
    people::as_seen_by(member.role, &mut answers);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(QuestionnaireAnswerPage {
        access: member,
        answers,
        next_before,
    }))
}

#[utoipa::path(
    post,
    path = "/api/questionnaire-answers",
    operation_id = "createQuestionnaireAnswer",
    request_body = CreateQuestionnaireAnswer,
    responses(
        (status = 200, description = "The entry this requestId already added", body = QuestionnaireAnswerResponse),
        (status = 201, description = "Entry added to the answer library", body = QuestionnaireAnswerResponse),
        (status = 400, description = "Invalid question or answer", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "requestId was already used for a different entry", body = ApiError),
        (status = 500, description = "Entry could not be stored", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateQuestionnaireAnswer>, JsonRejection>,
) -> Result<(StatusCode, Json<QuestionnaireAnswerResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    if !valid_id(&input.request_id) {
        return Err(errors::invalid());
    }
    let (question, answer) = texts(&input.question, &input.answer)?;
    let earlier = sqlx::query_as::<_, (i64, String, String)>(
        "SELECT id, question, answer FROM questionnaire_answers
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((id, earlier_question, earlier_answer)) = earlier {
        if (earlier_question, earlier_answer) != (question, answer) {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        let answer = read_answer(&mut tx, &member, id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(QuestionnaireAnswerResponse {
                access: member,
                answer,
            }),
        ));
    }
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO questionnaire_answers (
             workspace_id, request_id, question, answer, created_by_member_id, updated_by_member_id
         )
         VALUES ($1, $2, $3, $4, $5, $5)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&input.request_id)
    .bind(&question)
    .bind(&answer)
    .bind(&member.member_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let answer = read_answer(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(QuestionnaireAnswerResponse {
            access: member,
            answer,
        }),
    ))
}

#[utoipa::path(
    put,
    path = "/api/questionnaire-answers/{id}",
    operation_id = "reviseQuestionnaireAnswer",
    params(("id" = String, Path, description = "Answer library entry ID")),
    request_body = ReviseQuestionnaireAnswer,
    responses(
        (status = 200, description = "Entry changed", body = QuestionnaireAnswerResponse),
        (status = 400, description = "Invalid question or answer", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Entry unavailable in this scope or archived", body = ApiError),
        (status = 409, description = "The entry changed since it was read (stale_revision)", body = ApiError),
        (status = 500, description = "Entry could not be stored", body = ApiError)
    )
)]
pub async fn revise(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReviseQuestionnaireAnswer>, JsonRejection>,
) -> Result<Json<QuestionnaireAnswerResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let (question, answer) = texts(&input.question, &input.answer)?;
    lock_current(&mut tx, &member, id, input.revision).await?;
    sqlx::query(
        "UPDATE questionnaire_answers
         SET question = $3, answer = $4, revision = revision + 1,
             updated_by_member_id = $5, updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&question)
    .bind(&answer)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let answer = read_answer(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(QuestionnaireAnswerResponse {
        access: member,
        answer,
    }))
}

#[utoipa::path(
    post,
    path = "/api/questionnaire-answers/{id}/archive",
    operation_id = "archiveQuestionnaireAnswer",
    params(("id" = String, Path, description = "Answer library entry ID")),
    request_body = ArchiveQuestionnaireAnswer,
    responses(
        (status = 204, description = "Entry archived"),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Entry unavailable in this scope or already archived", body = ApiError),
        (status = 409, description = "The entry changed since it was read (stale_revision)", body = ApiError),
        (status = 500, description = "Entry could not be archived", body = ApiError)
    )
)]
pub async fn archive(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ArchiveQuestionnaireAnswer>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    lock_current(&mut tx, &member, id, input.revision).await?;
    sqlx::query(
        "UPDATE questionnaire_answers
         SET archived_at = statement_timestamp(), revision = revision + 1,
             updated_by_member_id = $3, updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}
