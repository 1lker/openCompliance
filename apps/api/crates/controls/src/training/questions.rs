//! Questions at the end of a training.
//!
//! A training can ask a few questions, each with one right answer. Every changed set is a new
//! version that is kept, and a completion names the version the person answered. Someone who takes
//! the training gets the questions without the right answers. They may answer as often as they
//! need, and the training is complete once every answer is right.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as SqlJson};
use utoipa::ToSchema;

use super::{
    MyTraining, NewCompletion, bound_to_session, insert_completion, lock_training, own_person,
    read_mine,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors, validation,
};

/// The most questions one training asks. The `training_question_versions` table holds the same bound.
const MAX_QUESTIONS: usize = 10;
/// The fewest and the most options one question offers.
const OPTIONS: std::ops::RangeInclusive<usize> = 2..=5;
/// Longest question, in characters.
const QUESTION_MAX: usize = 300;
/// Longest option, in characters.
const OPTION_MAX: usize = 160;

/// A question with its right answer, as program management writes and reads it.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrainingQuestion {
    /// Up to 300 characters.
    pub question: String,
    /// 2 to 5 different options, up to 160 characters each.
    pub options: Vec<String>,
    /// The position of the right option, from 0.
    pub answer: u32,
}

/// A question as the person who takes the training gets it, without the right answer.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyTrainingQuestion {
    pub question: String,
    pub options: Vec<String>,
}

impl From<TrainingQuestion> for MyTrainingQuestion {
    fn from(question: TrainingQuestion) -> Self {
        Self {
            question: question.question,
            options: question.options,
        }
    }
}

/// One version of a training's questions. A version never changes.
#[derive(Clone, Debug, Serialize, ToSchema, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct TrainingQuestionVersion {
    pub version: i32,
    #[sqlx(json)]
    pub questions: Vec<TrainingQuestion>,
    pub created_at: DateTime<Utc>,
}

/// The signed-in member's answers to every question of their training.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnswerMyTraining {
    pub workspace_id: String,
    pub member_id: String,
    /// `questionVersion` of the training as it was read.
    pub question_version: i32,
    /// The position of the chosen option of each question, from 0, in the questions' order.
    pub answers: Vec<u32>,
}

/// Which answers were wrong, and where the member now stands.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MyTrainingAnswered {
    /// The positions of the questions answered wrong, from 0; empty when every answer was right
    /// and the completion is recorded.
    pub wrong: Vec<u32>,
    pub training: MyTraining,
}

/// The questions trimmed, or `training_questions_invalid`.
pub(super) fn validate(questions: &[TrainingQuestion]) -> Result<Vec<TrainingQuestion>, AppError> {
    let refused = || errors::invalid_code(ErrorCode::TrainingQuestionsInvalid);
    if questions.len() > MAX_QUESTIONS {
        return Err(refused());
    }
    questions
        .iter()
        .map(|asked| {
            let options = asked
                .options
                .iter()
                .map(|option| validation::single_line_text(option, OPTION_MAX))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(refused)?;
            let repeated = options
                .iter()
                .enumerate()
                .any(|(at, option)| options[..at].contains(option));
            if !OPTIONS.contains(&options.len())
                || repeated
                || asked.answer as usize >= options.len()
            {
                return Err(refused());
            }
            Ok(TrainingQuestion {
                question: validation::single_line_text(&asked.question, QUESTION_MAX)
                    .ok_or_else(refused)?,
                options,
                answer: asked.answer,
            })
        })
        .collect()
}

/// Every version of the training's questions, newest first.
pub(super) async fn versions(
    connection: &mut PgConnection,
    workspace_id: &str,
    training: i64,
) -> Result<Vec<TrainingQuestionVersion>, AppError> {
    sqlx::query_as(
        "SELECT version, questions, created_at FROM training_question_versions
         WHERE workspace_id = $1 AND training_id = $2
         ORDER BY version DESC",
    )
    .bind(workspace_id)
    .bind(training)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The version people answer now with its questions, or none when the training asks nothing.
pub(super) async fn current(
    connection: &mut PgConnection,
    workspace_id: &str,
    training: i64,
) -> Result<Option<(i32, Vec<TrainingQuestion>)>, AppError> {
    let found = sqlx::query_as::<_, (i32, SqlJson<Vec<TrainingQuestion>>)>(
        "SELECT asked.version, asked.questions
         FROM trainings training
         JOIN training_question_versions asked
           ON (asked.workspace_id, asked.training_id, asked.version)
              = (training.workspace_id, training.id, training.question_version)
         WHERE training.workspace_id = $1 AND training.id = $2",
    )
    .bind(workspace_id)
    .bind(training)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(found.map(|(version, questions)| (version, questions.0)))
}

/// Makes `questions` what the training asks: the same questions keep their version, others become
/// the next one, and none stops asking. The caller holds the training's row.
pub(super) async fn replace(
    connection: &mut PgConnection,
    member: &Member,
    training: i64,
    questions: Vec<TrainingQuestion>,
) -> Result<(), AppError> {
    let asked = current(connection, &member.workspace_id, training).await?;
    if asked.map(|(_, asked)| asked).unwrap_or_default() == questions {
        return Ok(());
    }
    let version = if questions.is_empty() {
        None
    } else {
        Some(
            sqlx::query_scalar::<_, i32>(
                "INSERT INTO training_question_versions
                     (workspace_id, training_id, version, questions, created_by_member_id)
                 SELECT $1, $2, COALESCE(max(version), 0) + 1, $3, $4
                 FROM training_question_versions
                 WHERE workspace_id = $1 AND training_id = $2
                 RETURNING version",
            )
            .bind(&member.workspace_id)
            .bind(training)
            .bind(SqlJson(&questions))
            .bind(&member.member_id)
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_input)?,
        )
    };
    sqlx::query("UPDATE trainings SET question_version = $3 WHERE workspace_id = $1 AND id = $2")
        .bind(&member.workspace_id)
        .bind(training)
        .bind(version)
        .execute(connection)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(())
}

#[utoipa::path(
    post,
    path = "/api/trainings/{id}/answers",
    operation_id = "answerMyTraining",
    params(("id" = String, Path, description = "Training ID")),
    request_body = AnswerMyTraining,
    responses(
        (status = 200, description = "Which answers were wrong. With none wrong, the signed-in member's completion is recorded for today with the version of the questions; otherwise nothing is recorded and they may answer again", body = MyTrainingAnswered),
        (status = 400, description = "Invalid request, or not one answer for each question", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace member or matching session required", body = ApiError),
        (status = 404, description = "No such training is assigned to the signed-in member", body = ApiError),
        (status = 409, description = "The training now asks other questions, or none (training_questions_changed)", body = ApiError),
        (status = 500, description = "Answers could not be checked", body = ApiError)
    )
)]
pub async fn answer_mine(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AnswerMyTraining>, JsonRejection>,
) -> Result<Json<MyTrainingAnswered>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let person = own_person(&mut tx, &member)
        .await?
        .ok_or_else(errors::not_found)?;
    lock_training(&mut tx, &member, id).await?;
    let training = read_mine(&mut tx, &member, person, id).await?;
    let questions = match current(&mut tx, &member.workspace_id, id).await? {
        Some((version, questions)) if version == input.question_version => questions,
        _ => return Err(errors::conflict(ErrorCode::TrainingQuestionsChanged)),
    };
    if input.answers.len() != questions.len() {
        return Err(errors::invalid());
    }
    let wrong = (0u32..)
        .zip(questions.iter().zip(&input.answers))
        .filter(|(_, (question, answer))| question.answer != **answer)
        .map(|(position, _)| position)
        .collect::<Vec<_>>();
    if !wrong.is_empty() {
        return Ok(Json(MyTrainingAnswered { wrong, training }));
    }
    insert_completion(
        &mut tx,
        &member,
        id,
        person,
        NewCompletion {
            completed_on: Utc::now().date_naive(),
            reference: None,
            document: None,
            self_attested: true,
            question_version: Some(input.question_version),
        },
    )
    .await?;
    let training = read_mine(&mut tx, &member, person, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(MyTrainingAnswered { wrong, training }))
}
