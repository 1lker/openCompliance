//! Inbound security questionnaires: a file a customer sent, split into its questions, answered
//! from the answer library and the workspace's published policies, reviewed by a person, and
//! exported once every answer is approved.
//!
//! Program management uploads a questionnaire, asks for suggestions, edits and approves each
//! answer, and completes it. A suggestion fills only a question with no answer: from a reviewed
//! source (`suggest`), or, where the workspace turned AI drafting on, from a model that was given
//! the matching records (`draft`). A suggestion is never exported: the export carries
//! approved answers only, and a questionnaire is completed only when every answer is approved.
//! An Excel or Word file or a PDF form is kept (`original`) and given back with the approved answers
//! in its own places (`workbook`, `document`, `form`).
//! From then on the API refuses every change and the database refuses every write to it.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
    response::Response,
};
use base64::Engine;
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;
use workbook::AnswerPlace;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    ai_drafting::DraftingSource,
    control_register::{PAGE_SIZE, policies::CONTENT_MAX},
    errors,
    evidence_documents::validate_file_name,
    evidence_store::{cleanup_unreferenced_blobs, queue_removals},
    file_turns,
    limits::TITLE_MAX,
    malware_scan,
    pdf_process::Unstampable,
    people::{self, NamesPeople, PersonRef, person_sql},
    valid_id, validation,
};
use open_compliance_core::register_csv_export::{CsvDownloadQuery, CsvSeparator, RegisterCsv};

pub mod draft;
pub mod form;
mod language;
pub mod library;
pub mod library_import;
pub mod library_undo;
pub mod original;
pub mod suggest;
pub(crate) mod topics;

pub use open_compliance_parsers::security_questionnaires::{document, parse, workbook};

/// Whether a questionnaire is still being answered or was completed and sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum SecurityQuestionnaireStatus {
    Open,
    Completed,
}

/// Where one question's answer stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum SecurityQuestionState {
    /// No answer yet.
    Open,
    /// Filled from the answer library, a policy or an AI draft, not reviewed by a person.
    Suggested,
    /// Written or edited by a person, not approved.
    Drafted,
    /// Reviewed and ready to send.
    Approved,
}

/// Where an answer came from, when it did not start with a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum AnswerSourceKind {
    Library,
    Policy,
    /// Written by the workspace's own AI model from the records in draftSources.
    Draft,
}

/// One questionnaire with its progress.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecurityQuestionnaire {
    pub id: String,
    pub title: String,
    /// The customer or prospect who sent it.
    pub requester: String,
    #[schema(required = true)]
    pub requester_email: Option<String>,
    #[schema(required = true)]
    pub due_on: Option<NaiveDate>,
    #[sqlx(json)]
    pub created_by: PersonRef,
    pub created_at: DateTime<Utc>,
    pub status: SecurityQuestionnaireStatus,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub completed_by: Option<PersonRef>,
    #[schema(required = true)]
    pub completed_at: Option<DateTime<Utc>>,
    pub question_count: i64,
    pub approved_count: i64,
    /// Suggested answers still waiting for a person.
    pub suggested_count: i64,
    /// Still open after its due date (UTC).
    pub overdue: bool,
    /// The name of the customer's own file, when it is kept to be given back with the answers.
    #[schema(required = true)]
    pub original_name: Option<String>,
    /// Why the customer's own file cannot be given back with the answers. Null when it can, and for
    /// a questionnaire uploaded before files were kept.
    #[schema(required = true)]
    pub original_problem: Option<QuestionnaireFileProblem>,
}

/// Why a questionnaire's own file is not kept to be given back with the answers. The answers are
/// still exported as CSV.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ToSchema, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub enum QuestionnaireFileProblem {
    /// Neither an Excel workbook, a Word document nor a PDF form.
    NotExcel,
    /// It holds macros, active content or links to other files, or is not a sound workbook.
    Unsafe,
    /// No cell or field for an answer was found or chosen.
    NoAnswerCells,
    /// The installation stores no files.
    NoStorage,
}

impl NamesPeople for SecurityQuestionnaire {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.created_by];
        people.extend(self.completed_by.iter_mut());
        people
    }
}

/// One question of a questionnaire with its answer.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecurityQuestion {
    /// The question's place in the file, from 1.
    pub position: i32,
    #[schema(required = true)]
    pub section: Option<String>,
    pub question: String,
    #[schema(required = true)]
    pub answer: Option<String>,
    /// The choices the customer's file offers for this question; empty when it takes any text.
    pub choices: Vec<String>,
    /// The choice that goes into the file beside the answer.
    #[schema(required = true)]
    pub choice: Option<String>,
    /// Where the answer goes in the customer's file. Null when the file has no place for it.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub answer_place: Option<AnswerPlace>,
    pub state: SecurityQuestionState,
    #[schema(required = true)]
    pub source: Option<AnswerSourceKind>,
    /// The library entry the answer came from.
    #[schema(required = true)]
    pub source_answer_id: Option<String>,
    /// The policy the answer came from, with the in-force revision it was taken from.
    #[schema(required = true)]
    pub source_policy_id: Option<String>,
    #[schema(required = true)]
    pub source_policy_revision: Option<i32>,
    /// The library entry's question, or the policy revision's title.
    #[schema(required = true)]
    pub source_title: Option<String>,
    /// The earlier questionnaire the library entry came from when the answer was taken from it, if
    /// it was imported from one.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub source_origin: Option<library::AnswerOrigin>,
    /// Why the source was suggested: the topics (IDs of the server's topic list) the question and
    /// its source share. Empty when they matched on their words, or a person chose the answer.
    pub matched_topics: Vec<String>,
    /// The records an AI draft was written from.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub draft_sources: Option<Vec<DraftingSource>>,
    /// The language of the answer (an ISO 639-1 code) when it is not the question's language.
    /// Null when they are the same or the texts are too short to tell.
    #[sqlx(skip)]
    #[schema(required = true)]
    pub answer_language: Option<String>,
    /// Raised by every change; an answer is saved against the revision it was read at.
    pub revision: i32,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub updated_by: Option<PersonRef>,
    #[schema(required = true)]
    pub updated_at: Option<DateTime<Utc>>,
}

impl NamesPeople for SecurityQuestion {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.updated_by.iter_mut().collect()
    }
}

/// A page of questionnaires, newest first.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecurityQuestionnairePage {
    pub access: Member,
    pub questionnaires: Vec<SecurityQuestionnaire>,
    #[schema(required = true)]
    pub next_before: Option<String>,
}

/// One questionnaire with its questions in file order.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecurityQuestionnaireDetail {
    pub access: Member,
    pub questionnaire: SecurityQuestionnaire,
    pub questions: Vec<SecurityQuestion>,
}

/// The questionnaire after suggestions, with how many questions they filled.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecurityQuestionnaireSuggestions {
    pub access: Member,
    pub questionnaire: SecurityQuestionnaire,
    pub questions: Vec<SecurityQuestion>,
    /// Questions this call filled.
    pub filled: i64,
}

#[derive(Deserialize, utoipa::IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct SecurityQuestionnaireQuery {
    /// Use nextBefore from the preceding page.
    before: Option<String>,
    /// Only questionnaires in this status.
    status: Option<SecurityQuestionnaireStatus>,
}

/// Uploads a questionnaire file and splits it into its questions.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSecurityQuestionnaire {
    pub workspace_id: String,
    pub member_id: String,
    pub request_id: String,
    pub title: String,
    /// The customer or prospect who sent it.
    pub requester: String,
    #[serde(default)]
    #[schema(required = false)]
    pub due_on: Option<NaiveDate>,
    /// The file as the customer sent it, base64-encoded: an Excel workbook (.xlsx), a Word document
    /// (.docx), a PDF with form fields or CSV text.
    pub file: String,
    /// The file is the text of a PDF without form fields, written as Markdown by the browser that
    /// read its pages. Its answers are exported as CSV.
    #[serde(default)]
    #[schema(required = false)]
    pub pdf_text: bool,
    /// The file's name, which it keeps when it is given back with the answers. Absent names it
    /// after the title.
    #[serde(default)]
    #[schema(required = false)]
    pub file_name: Option<String>,
    /// The sheets to read and where their questions are, as a preview found them or the person
    /// changed them. Absent reads every sheet with a question header (or, when none has one,
    /// every plain list of questions). A PDF has none.
    #[serde(default)]
    #[schema(required = false)]
    pub sheets: Option<Vec<QuestionnaireSheetChoice>>,
}

/// A sheet to read and where its questions are.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuestionnaireSheetChoice {
    /// The sheet's name as the preview gave it; empty for CSV text.
    pub name: String,
    /// The header row's number (from 1); the rows below it are read. Absent reads every row.
    #[serde(default)]
    #[schema(required = false)]
    pub header_row: Option<u32>,
    /// The question column, from 0.
    pub question_column: u32,
    /// The section column, from 0.
    #[serde(default)]
    #[schema(required = false)]
    pub section_column: Option<u32>,
    /// The column the answers go into when the file is given back, from 0.
    #[serde(default)]
    #[schema(required = false)]
    pub answer_column: Option<u32>,
    /// The column for a comment beside a chosen answer, from 0. Needs answerColumn.
    #[serde(default)]
    #[schema(required = false)]
    pub comment_column: Option<u32>,
    /// What the person joined and split in the questions found. Only for the text of a PDF.
    #[serde(default)]
    #[schema(required = false)]
    pub changes: Option<QuestionnaireQuestionChanges>,
}

/// What a person changed in the list of questions found in a sheet: places only, never text.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuestionnaireQuestionChanges {
    /// How many questions the preview listed for the sheet.
    pub found: usize,
    /// The questions, from 0, that are joined with the one above them.
    pub joined: Vec<usize>,
    /// Where a question is split, so that another one starts there.
    pub splits: Vec<QuestionnaireQuestionSplit>,
}

/// A place between two words of a question.
#[derive(Clone, Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QuestionnaireQuestionSplit {
    /// The question, from 0, in the list of the preview.
    pub question: usize,
    /// The character, from 0, the second question starts with.
    pub at: usize,
}

impl From<QuestionnaireSheetChoice> for parse::SheetChoice {
    fn from(choice: QuestionnaireSheetChoice) -> Self {
        Self {
            name: choice.name,
            layout: parse::Layout {
                header_row: choice.header_row,
                question_column: Some(choice.question_column),
                section_column: choice.section_column,
                answer_column: choice.answer_column,
                comment_column: choice.comment_column,
            },
            changes: choice.changes.map(|changes| parse::QuestionChanges {
                found: changes.found,
                joined: changes.joined.into_iter().collect(),
                splits: changes
                    .splits
                    .into_iter()
                    .map(|split| (split.question, split.at))
                    .collect(),
            }),
        }
    }
}

/// Reads a questionnaire file and shows its sheets before anything is stored.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewSecurityQuestionnaire {
    pub workspace_id: String,
    pub member_id: String,
    /// The file, base64-encoded: an Excel workbook (.xlsx), a Word document (.docx), a PDF with
    /// form fields or CSV text.
    pub file: String,
    /// The file is the text of a PDF without form fields, written as Markdown by the browser that
    /// read its pages. Its answers are exported as CSV.
    #[serde(default)]
    #[schema(required = false)]
    pub pdf_text: bool,
    /// The questionnaire was answered before and is read for its answers. A PDF and its
    /// text are refused then.
    #[serde(default)]
    #[schema(required = false)]
    pub answered: bool,
}

/// Why a sheet gives no questions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum QuestionnaireSheetProblem {
    /// The sheet's cells could not be read.
    Unreadable,
    /// No question column was found, or it holds no questions.
    NoQuestions,
    /// A question or section is longer than a questionnaire keeps.
    TextTooLong,
}

/// A column of a sheet: its header and the first value below it.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QuestionnaireColumnPreview {
    /// The column, from 0.
    pub column: u32,
    #[schema(required = true)]
    pub header: Option<String>,
    #[schema(required = true)]
    pub sample: Option<String>,
}

/// One sheet of a questionnaire file, as an upload would read it.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QuestionnaireSheetPreview {
    /// The sheet's name; in a Word document the line above a table. Empty for CSV text, and for
    /// the questions a document asks outside its tables.
    pub name: String,
    /// The number of a table in a Word document or a PDF, when no line above names it.
    #[schema(required = true)]
    pub table_number: Option<u32>,
    /// The header row's number (from 1), found or suggested. Null reads every row.
    #[schema(required = true)]
    pub header_row: Option<u32>,
    /// The question column, when one was found.
    #[schema(required = true)]
    pub question_column: Option<u32>,
    #[schema(required = true)]
    pub section_column: Option<u32>,
    /// The column the answers go into, when one was found.
    #[schema(required = true)]
    pub answer_column: Option<u32>,
    /// The column for a comment beside a chosen answer, when one was found.
    #[schema(required = true)]
    pub comment_column: Option<u32>,
    /// Whether the workbook hides the sheet.
    pub hidden: bool,
    pub columns: Vec<QuestionnaireColumnPreview>,
    /// How many questions the found columns read.
    pub question_count: usize,
    /// Those questions, for the text of a PDF only: a person compares them with its pages.
    pub questions: Vec<String>,
    /// How many of them have no cell for their answer in the file, when it can be given back.
    pub without_cell: usize,
    /// How many of them have an answer beside them, in a file read for its answers.
    pub answer_count: usize,
    /// Why the sheet reads no questions.
    #[schema(required = true)]
    pub problem: Option<QuestionnaireSheetProblem>,
    /// Whether an upload with no sheets chosen reads this sheet.
    pub read_by_default: bool,
}

/// What the form fields of a PDF ask.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QuestionnaireFormPreview {
    pub question_count: usize,
    /// How many of them have no field an answer can go into, when the file can be given back.
    pub without_field: usize,
    /// Fields that do not say what they ask, so they are not read as questions.
    pub unnamed_fields: usize,
}

/// The sheets of a questionnaire file, or its form.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecurityQuestionnairePreview {
    pub access: Member,
    /// Empty for a PDF.
    pub sheets: Vec<QuestionnaireSheetPreview>,
    /// The form of a PDF; null for any other file.
    #[schema(required = true)]
    pub form: Option<QuestionnaireFormPreview>,
    /// Why the file cannot be given back with the answers, whichever columns are chosen.
    #[schema(required = true)]
    pub file_problem: Option<QuestionnaireFileProblem>,
}

/// Saves one answer: new text, a library entry's text, or no answer.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnswerSecurityQuestion {
    pub workspace_id: String,
    pub member_id: String,
    /// The question's revision the answer was written against.
    pub revision: i32,
    /// The answer text. Empty or absent clears the answer; ignored when libraryAnswerId is set.
    #[serde(default)]
    #[schema(required = false)]
    pub answer: Option<String>,
    /// One of the question's choices, which goes into the customer's file beside the answer. A
    /// choice with no answer text is the whole answer. A question with choices is approved only
    /// with one.
    #[serde(default)]
    #[schema(required = false)]
    pub choice: Option<String>,
    /// Use this library entry's answer.
    #[serde(default)]
    #[schema(required = false)]
    pub library_answer_id: Option<String>,
    /// Replace a suggestion with independent text and remove its stored attribution.
    #[serde(default)]
    #[schema(required = false)]
    pub clear_source: bool,
    /// Approve the answer as ready to send.
    pub approved: bool,
}

/// Fills every question with no answer from the library and in-force policies.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SuggestSecurityAnswers {
    pub workspace_id: String,
    pub member_id: String,
}

/// Completes a questionnaire whose every answer is approved.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompleteSecurityQuestionnaire {
    pub workspace_id: String,
    pub member_id: String,
}

const QUESTIONNAIRE_SELECT: &str = concat!(
    "SELECT questionnaire.id::text AS id,
            questionnaire.title,
            questionnaire.requester,
            questionnaire.requester_email,
            questionnaire.due_on, ",
    person_sql!(
        "questionnaire.workspace_id",
        "questionnaire.created_by_member_id"
    ),
    " AS created_by,
            questionnaire.created_at,
            CASE WHEN questionnaire.completed_at IS NULL THEN 'open' ELSE 'completed' END AS status, ",
    person_sql!(
        "questionnaire.workspace_id",
        "questionnaire.completed_by_member_id"
    ),
    " AS completed_by,
            questionnaire.completed_at,
            counts.questions AS question_count,
            counts.approved AS approved_count,
            counts.suggested AS suggested_count,
            (questionnaire.completed_at IS NULL AND questionnaire.due_on IS NOT NULL
             AND questionnaire.due_on < (statement_timestamp() AT TIME ZONE 'UTC')::date) AS overdue,
            questionnaire.original_name,
            questionnaire.original_problem
     FROM security_questionnaires questionnaire
     CROSS JOIN LATERAL (
         SELECT count(*) AS questions,
                count(*) FILTER (WHERE question.state = 'approved') AS approved,
                count(*) FILTER (WHERE question.state = 'suggested') AS suggested
         FROM security_questionnaire_questions question
         WHERE (question.workspace_id, question.questionnaire_id)
               = (questionnaire.workspace_id, questionnaire.id)
     ) counts
     WHERE questionnaire.workspace_id = $1"
);

const QUESTION_SELECT: &str = concat!(
    "SELECT question.position,
            question.section,
            question.question,
            question.answer,
            question.choices,
            question.choice,
            question.answer_place,
            question.state,
            question.source,
            question.source_answer_id::text AS source_answer_id,
            question.source_policy_id::text AS source_policy_id,
            question.source_policy_revision,
            CASE question.source
                WHEN 'library' THEN library.question
                WHEN 'policy' THEN policy_revision.title
            END AS source_title,
            question.source_origin,
            question.matched_topics,
            question.draft_sources,
            question.revision, ",
    person_sql!("question.workspace_id", "question.updated_by_member_id"),
    " AS updated_by,
            question.updated_at
     FROM security_questionnaire_questions question
     LEFT JOIN questionnaire_answers library
       ON (library.workspace_id, library.id) = (question.workspace_id, question.source_answer_id)
     LEFT JOIN program_policy_revisions policy_revision
       ON (policy_revision.workspace_id, policy_revision.policy_id, policy_revision.revision)
          = (question.workspace_id, question.source_policy_id, question.source_policy_revision)
     WHERE question.workspace_id = $1 AND question.questionnaire_id = $2"
);

pub(crate) fn bound_to_session(
    workspace_id: &str,
    member_id: &str,
    member: &Member,
) -> Result<(), AppError> {
    if workspace_id != member.workspace_id {
        return Err(errors::not_found());
    }
    if member_id != member.member_id {
        return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
    }
    Ok(())
}

async fn read_questionnaire(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<SecurityQuestionnaire, AppError> {
    let mut questionnaire = sqlx::query_as::<_, SecurityQuestionnaire>(sqlx::AssertSqlSafe(
        format!("{QUESTIONNAIRE_SELECT} AND questionnaire.id = $2"),
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    people::as_seen_by(member.role, [&mut questionnaire]);
    Ok(questionnaire)
}

async fn read_questions(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<Vec<SecurityQuestion>, AppError> {
    let mut questions = sqlx::query_as::<_, SecurityQuestion>(sqlx::AssertSqlSafe(format!(
        "{QUESTION_SELECT} ORDER BY question.position"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut questions);
    Ok(questions)
}

async fn read_detail(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<SecurityQuestionnaireDetail, AppError> {
    let questionnaire = read_questionnaire(connection, member, id).await?;
    let mut questions = read_questions(connection, member, id).await?;
    language::mark_other_languages(&mut questions);
    Ok(SecurityQuestionnaireDetail {
        access: member.clone(),
        questionnaire,
        questions,
    })
}

/// Holds the questionnaire row until the transaction ends, so answers, suggestions and completion
/// run one after another. Answers not found outside the workspace and refuses a completed one.
async fn lock_open(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(), AppError> {
    let completed: bool = sqlx::query_scalar(
        "SELECT completed_at IS NOT NULL FROM security_questionnaires
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    if completed {
        return Err(errors::conflict(ErrorCode::QuestionnaireCompleted));
    }
    Ok(())
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VisitorAction {
    Decline,
    EraseContact,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VisitorQuestionnaireAction {
    workspace_id: String,
    member_id: String,
    action: VisitorAction,
}

#[derive(Serialize, ToSchema)]
pub struct VisitorQuestionnaireResult {
    access: Member,
    questionnaire: Option<SecurityQuestionnaire>,
}

#[utoipa::path(
    post, path = "/api/security-questionnaires/{id}/visitor-action",
    operation_id = "manageVisitorQuestionnaire",
    params(("id" = String, Path, description = "Visitor questionnaire ID")),
    request_body = VisitorQuestionnaireAction,
    responses(
        (status = 200, description = "Declined, or completed record with contact removed", body = VisitorQuestionnaireResult),
        (status = 400, description = "Invalid action", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management and matching session required", body = ApiError),
        (status = 404, description = "Visitor submission not found", body = ApiError),
        (status = 409, description = "Questionnaire state changed", body = ApiError)
    )
)]
pub async fn visitor_action(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<VisitorQuestionnaireAction>, JsonRejection>,
) -> Result<Json<VisitorQuestionnaireResult>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let id = validation::positive_id(&id)?;
    // Serialize with editing and completion. A stale decline must never erase a completed record.
    let (completed, original): (bool, Option<String>) = sqlx::query_as(
        "SELECT completed_at IS NOT NULL, original_digest FROM security_questionnaires
         WHERE workspace_id = $1 AND id = $2 AND created_by_member_id = 'system:trust-center'
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    let questionnaire = match input.action {
        VisitorAction::Decline => {
            if completed {
                return Err(errors::conflict(ErrorCode::QuestionnaireCompleted));
            }
            sqlx::query(
                "DELETE FROM in_app_notifications WHERE workspace_id = $1 AND dedupe_key = $2",
            )
            .bind(&member.workspace_id)
            .bind(format!("trust-questionnaire:{id}"))
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            sqlx::query("DELETE FROM security_questionnaire_questions WHERE workspace_id = $1 AND questionnaire_id = $2")
                .bind(&member.workspace_id)
                .bind(id)
                .execute(&mut *tx).await.map_err(errors::database_unavailable)?;
            sqlx::query("DELETE FROM security_questionnaires WHERE workspace_id = $1 AND id = $2")
                .bind(&member.workspace_id)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
            None
        }
        VisitorAction::EraseContact => {
            if !completed {
                return Err(errors::conflict(ErrorCode::QuestionnaireNotReady));
            }
            sqlx::query(
                "UPDATE security_questionnaires
                 SET requester = '—', requester_email = NULL,
                     original_digest = NULL, original_name = NULL
                         WHERE workspace_id = $1 AND id = $2 AND requester_email IS NOT NULL",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            Some(read_questionnaire(&mut tx, &member, id).await?)
        }
    };
    // Both actions end the reason to keep what the visitor sent, their file included.
    let files: Vec<String> = original.into_iter().collect();
    queue_removals(&mut tx, &files)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    cleanup_unreferenced_blobs(&state.pool, state.evidence_store.as_ref(), &files).await;
    Ok(Json(VisitorQuestionnaireResult {
        access: member,
        questionnaire,
    }))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[utoipa::path(
    get,
    path = "/api/security-questionnaires",
    operation_id = "listSecurityQuestionnaires",
    params(SecurityQuestionnaireQuery),
    responses(
        (status = 200, description = "Up to 30 security questionnaires, newest first, with their progress", body = SecurityQuestionnairePage),
        (status = 400, description = "Invalid page cursor or status", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 500, description = "Security questionnaires could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<SecurityQuestionnaireQuery>, QueryRejection>,
) -> Result<Json<SecurityQuestionnairePage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let before = query
        .before
        .as_deref()
        .map(validation::positive_id)
        .transpose()?;
    let mut questionnaires =
        sqlx::query_as::<_, SecurityQuestionnaire>(sqlx::AssertSqlSafe(format!(
            "{QUESTIONNAIRE_SELECT}
               AND ($2::bigint IS NULL OR questionnaire.id < $2)
               AND ($3::text IS NULL OR (questionnaire.completed_at IS NULL) = ($3 = 'open'))
             ORDER BY questionnaire.id DESC
             LIMIT $4"
        )))
        .bind(&member.workspace_id)
        .bind(before)
        .bind(query.status)
        .bind((PAGE_SIZE + 1) as i64)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    let next_before = if questionnaires.len() > PAGE_SIZE {
        questionnaires.truncate(PAGE_SIZE);
        questionnaires.last().map(|item| item.id.clone())
    } else {
        None
    };
    people::as_seen_by(member.role, &mut questionnaires);
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(SecurityQuestionnairePage {
        access: member,
        questionnaires,
        next_before,
    }))
}

#[utoipa::path(
    get,
    path = "/api/security-questionnaires/{id}",
    operation_id = "readSecurityQuestionnaire",
    params(("id" = String, Path, description = "Security questionnaire ID")),
    responses(
        (status = 200, description = "The questionnaire with its questions in file order", body = SecurityQuestionnaireDetail),
        (status = 400, description = "Invalid questionnaire ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Security questionnaire unavailable in this scope", body = ApiError),
        (status = 500, description = "Security questionnaire could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<SecurityQuestionnaireDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let detail = read_detail(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

/// What a kept file is called when its own name can't be used.
const UNNAMED_FILE: &str = "questionnaire";

struct ValidCreate {
    request_id: String,
    title: String,
    requester: String,
    due_on: Option<NaiveDate>,
    file: original::Uploaded,
}

impl CreateSecurityQuestionnaire {
    async fn validate(self, state: &AppState, member: &Member) -> Result<ValidCreate, AppError> {
        bound_to_session(&self.workspace_id, &self.member_id, member)?;
        if !valid_id(&self.request_id) {
            return Err(errors::invalid());
        }
        let title =
            validation::single_line_text(&self.title, TITLE_MAX).ok_or_else(errors::invalid)?;
        let requester =
            validation::single_line_text(&self.requester, TITLE_MAX).ok_or_else(errors::invalid)?;
        let name = match &self.file_name {
            // A name no file may be given back under does not stop the upload.
            Some(name) => validate_file_name(name).unwrap_or_else(|_| UNNAMED_FILE.to_owned()),
            None => title.clone(),
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(self.file.trim())
            .map_err(|_| errors::invalid_code(ErrorCode::QuestionnaireFileUnreadable))?;
        malware_scan::check(&state.pool, member, &name, &bytes).await?;
        let sheets: Option<Vec<parse::SheetChoice>> = self
            .sheets
            .map(|sheets| sheets.into_iter().map(Into::into).collect());
        if self.pdf_text && workbook::is_archive(&bytes) {
            return Err(errors::invalid_code(ErrorCode::QuestionnaireFileUnreadable));
        }
        let file = if form::is_pdf(&bytes) {
            if sheets.is_some() {
                return Err(errors::invalid());
            }
            let form = read_form(bytes.clone()).await?;
            original::Uploaded::from_form(bytes, name, form)
        } else {
            // A large workbook takes a while to read: off the async workers.
            let turn = file_turns::workbook().await?;
            tokio::task::spawn_blocking(move || {
                let _turn = turn;
                let questions = match sheets {
                    sheets if self.pdf_text => {
                        parse::parse_pdf_text(bytes.clone(), sheets.as_deref())
                    }
                    None => parse::parse(bytes.clone()),
                    Some(sheets) => parse::parse_chosen(bytes.clone(), &sheets),
                }?;
                Ok(original::Uploaded::read(bytes, name, false, questions))
            })
            .await
            .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?
        }
        .map_err(parse_error)?;
        Ok(ValidCreate {
            request_id: self.request_id,
            title,
            requester,
            due_on: self.due_on,
            file,
        })
    }
}

/// The form of a PDF, or why it could not be read.
async fn read_form(bytes: Vec<u8>) -> Result<form::Form, AppError> {
    let form = form::read(bytes).await.map_err(|reason| match reason {
        Unstampable::InsufficientMemory => AppError::service_unavailable(reason.code()),
        _ => errors::invalid_code(reason.code()),
    })?;
    if form.questions.is_empty() {
        return Err(errors::invalid_code(ErrorCode::QuestionnairePdfHasNoFields));
    }
    Ok(form)
}

fn parse_error(failure: parse::ParseFailure) -> AppError {
    match failure {
        parse::ParseFailure::Unreadable => {
            errors::invalid_code(ErrorCode::QuestionnaireFileUnreadable)
        }
        parse::ParseFailure::NoQuestions => {
            errors::invalid_code(ErrorCode::QuestionnaireHasNoQuestions)
        }
        parse::ParseFailure::TextTooLong => {
            errors::invalid_code(ErrorCode::QuestionnaireTextTooLong)
        }
        parse::ParseFailure::UnknownChoice => errors::invalid(),
        parse::ParseFailure::TooLarge => AppError::payload_too_large(ErrorCode::ImportTooLarge),
    }
}

#[utoipa::path(
    post,
    path = "/api/security-questionnaires/preview",
    operation_id = "previewSecurityQuestionnaire",
    request_body = PreviewSecurityQuestionnaire,
    responses(
        (status = 200, description = "Every sheet of the file or the form of a PDF, where its questions were found and how many there are; nothing is stored", body = SecurityQuestionnairePreview),
        (status = 400, description = "Invalid fields, or a file that is not an Excel workbook, a Word document, a PDF or CSV (questionnaire_file_unreadable), or a PDF without form fields that say what they ask (questionnaire_pdf_has_no_fields)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 413, description = "The file is larger than an import may be (import_too_large)", body = ApiError),
        (status = 500, description = "The file could not be read", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<PreviewSecurityQuestionnaire>, JsonRejection>,
) -> Result<Json<SecurityQuestionnairePreview>, AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(input.file.trim())
        .map_err(|_| errors::invalid_code(ErrorCode::QuestionnaireFileUnreadable))?;
    if input.pdf_text && (input.answered || workbook::is_archive(&bytes)) {
        return Err(errors::invalid_code(ErrorCode::QuestionnaireFileUnreadable));
    }
    let keeps_files = state.evidence_store.is_some();
    if form::is_pdf(&bytes) {
        if input.answered {
            return Err(errors::invalid_code(ErrorCode::QuestionnaireFileUnreadable));
        }
        let form = read_form(bytes).await?;
        form::questions(&form).map_err(parse_error)?;
        return Ok(Json(SecurityQuestionnairePreview {
            access: member,
            sheets: Vec::new(),
            file_problem: original::form_problem(&form, keeps_files),
            form: Some(QuestionnaireFormPreview {
                question_count: form.questions.len(),
                without_field: form
                    .questions
                    .iter()
                    .filter(|question| question.asked.place.is_none())
                    .count(),
                unnamed_fields: form.unnamed,
            }),
        }));
    }
    // A large workbook takes a while to read: off the async workers, like the other file imports.
    let turn = file_turns::workbook().await?;
    let is_pdf_text = input.pdf_text;
    let (sheets, file_problem, is_document) = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        let is_document = input.pdf_text || document::is_document(&bytes);
        if input.answered {
            // Nothing is written into this file, so no cell is looked for.
            let sheets = parse::preview_answered(bytes)?;
            let sheets = sheets.into_iter().map(|sheet| (sheet, 0)).collect();
            return Ok((sheets, None, is_document));
        }
        let problem = original::problem(&bytes, false, keeps_files);
        let mut sheets = if input.pdf_text {
            parse::preview_pdf_text(bytes.clone())
        } else {
            parse::preview(bytes.clone())
        }?;
        let mut asked = if problem.is_none() {
            let found: Vec<_> = sheets
                .iter_mut()
                .flat_map(|sheet| std::mem::take(&mut sheet.found))
                .collect();
            original::locate(bytes.clone(), false, &found)
        } else {
            Vec::new()
        };
        // An upload keeps no cell of a file whose sheets cannot all be filled in.
        let is_read = sheets.iter().flat_map(|sheet| {
            std::iter::repeat_n(sheet.read_by_default, sheet.questions.unwrap_or(0))
        });
        let read: Vec<_> = asked
            .iter()
            .zip(is_read)
            .filter(|(_, is_read)| *is_read)
            .map(|(asked, _)| asked.clone())
            .collect();
        if problem.is_none() && !original::can_fill(bytes, &read) {
            asked.fill(workbook::Asked::default());
        }
        let mut asked = asked.into_iter();
        let sheets: Vec<_> = sheets
            .into_iter()
            .map(|sheet| {
                let without_cell = asked
                    .by_ref()
                    .take(sheet.questions.unwrap_or(0))
                    .filter(|asked| asked.place.is_none())
                    .count();
                (sheet, without_cell)
            })
            .collect();
        Ok((sheets, problem, is_document))
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?
    .map_err(parse_error)?;
    Ok(Json(SecurityQuestionnairePreview {
        access: member,
        file_problem,
        form: None,
        sheets: sheets
            .into_iter()
            .map(|(sheet, without_cell)| {
                let (question_count, problem) = match sheet.questions {
                    Ok(count) => (count, None),
                    Err(parse::ParseFailure::Unreadable) => {
                        (0, Some(QuestionnaireSheetProblem::Unreadable))
                    }
                    Err(parse::ParseFailure::TextTooLong) => {
                        (0, Some(QuestionnaireSheetProblem::TextTooLong))
                    }
                    Err(_) => (0, Some(QuestionnaireSheetProblem::NoQuestions)),
                };
                let questions = sheet.found.iter().filter(|_| is_pdf_text);
                QuestionnaireSheetPreview {
                    questions: questions.map(|asked| asked.question.clone()).collect(),
                    answer_count: sheet
                        .found
                        .iter()
                        .filter_map(|asked| asked.written.as_ref())
                        .filter(|written| written.answer.is_ok())
                        .count(),
                    table_number: document::table_number(&sheet.name).filter(|_| is_document),
                    name: sheet.name,
                    header_row: sheet.layout.header_row,
                    question_column: sheet.layout.question_column,
                    section_column: sheet.layout.section_column,
                    answer_column: sheet.layout.answer_column,
                    comment_column: sheet.layout.comment_column,
                    hidden: sheet.hidden,
                    columns: sheet
                        .columns
                        .into_iter()
                        .map(|column| QuestionnaireColumnPreview {
                            column: column.column,
                            header: column.header,
                            sample: column.sample,
                        })
                        .collect(),
                    question_count,
                    without_cell,
                    problem,
                    read_by_default: sheet.read_by_default,
                }
            })
            .collect(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/security-questionnaires",
    operation_id = "createSecurityQuestionnaire",
    request_body = CreateSecurityQuestionnaire,
    responses(
        (status = 200, description = "The questionnaire this requestId already created", body = SecurityQuestionnaireDetail),
        (status = 201, description = "Questionnaire created with its questions in file order", body = SecurityQuestionnaireDetail),
        (status = 400, description = "Invalid fields or sheets, a file that is not an Excel workbook, a Word document, a PDF or CSV (questionnaire_file_unreadable), a PDF without form fields that say what they ask (questionnaire_pdf_has_no_fields), a file with no question column or questions (questionnaire_has_no_questions), or a question or section that is too long (questionnaire_text_too_long)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "requestId was already used for a different questionnaire", body = ApiError),
        (status = 413, description = "The file is larger than an import may be (import_too_large)", body = ApiError),
        (status = 422, description = "The malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ApiError),
        (status = 500, description = "Security questionnaire could not be stored", body = ApiError),
        (status = 503, description = "The malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateSecurityQuestionnaire>, JsonRejection>,
) -> Result<(StatusCode, Json<SecurityQuestionnaireDetail>), AppError> {
    // The file is read before the write transaction opens: a large one takes a while.
    let member = access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let valid = input.validate(&state, &member).await?;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;

    let earlier = sqlx::query_as::<_, (i64, String, String, Option<NaiveDate>, String)>(
        "SELECT id, title, requester, due_on, file_digest
         FROM security_questionnaires
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&valid.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((id, title, requester, due_on, digest)) = earlier {
        if (title, requester, due_on, digest)
            != (
                valid.title,
                valid.requester,
                valid.due_on,
                valid.file.digest,
            )
        {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        let detail = read_detail(&mut tx, &member, id).await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, Json(detail)));
    }

    let id: i64 = sqlx::query_scalar(
        "INSERT INTO security_questionnaires (
             workspace_id, request_id, title, requester, due_on, file_digest, created_by_member_id
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&valid.request_id)
    .bind(&valid.title)
    .bind(&valid.requester)
    .bind(valid.due_on)
    .bind(&valid.file.digest)
    .bind(&member.member_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let digest = valid.file.digest.clone();
    let stored = async {
        original::store(&mut tx, &state, &member.workspace_id, id, valid.file).await?;
        read_detail(&mut tx, &member, id).await
    }
    .await;
    let detail = match stored {
        Ok(detail) => tx
            .commit()
            .await
            .map_err(errors::database_unavailable)
            .map(|()| detail),
        Err(failure) => {
            let _ = tx.rollback().await;
            Err(failure)
        }
    };
    if detail.is_err() {
        original::discard(&state, digest).await;
    }
    Ok((StatusCode::CREATED, Json(detail?)))
}

#[derive(FromRow)]
struct LockedQuestion {
    source: Option<AnswerSourceKind>,
    revision: i32,
    choices: Vec<String>,
    /// The most characters the customer's file takes.
    max_length: Option<i64>,
}

#[utoipa::path(
    put,
    path = "/api/security-questionnaires/{id}/questions/{position}",
    operation_id = "answerSecurityQuestion",
    params(
        ("id" = String, Path, description = "Security questionnaire ID"),
        ("position" = String, Path, description = "The question's place in the file, from 1")
    ),
    request_body = AnswerSecurityQuestion,
    responses(
        (status = 200, description = "Answer saved; the questionnaire as it stands now", body = SecurityQuestionnaireDetail),
        (status = 400, description = "Invalid answer or choice, or approving no answer, one longer than the customer's file takes, or a question with choices without one", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Questionnaire, question or library entry unavailable in this scope", body = ApiError),
        (status = 409, description = "The questionnaire is completed (questionnaire_completed), or the question changed since it was read (stale_revision)", body = ApiError),
        (status = 500, description = "Answer could not be stored", body = ApiError)
    )
)]
pub async fn answer(
    State(state): State<AppState>,
    Path((id, position)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<AnswerSecurityQuestion>, JsonRejection>,
) -> Result<Json<SecurityQuestionnaireDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    let position = validation::positive_id(&position)
        .ok()
        .and_then(|value| i32::try_from(value).ok())
        .ok_or_else(errors::invalid)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let library_answer_id = input
        .library_answer_id
        .as_deref()
        .map(validation::positive_id)
        .transpose()?;
    if input.clear_source && library_answer_id.is_some() {
        return Err(errors::invalid());
    }
    let typed = match input.answer.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(text) => Some(validation::multiline_text(
            text,
            CONTENT_MAX,
            ErrorCode::InvalidRequest,
        )?),
    };

    lock_open(&mut tx, &member, id).await?;
    let question = sqlx::query_as::<_, LockedQuestion>(
        "SELECT source, revision, choices, (answer_place->>'maxLength')::bigint AS max_length
         FROM security_questionnaire_questions
         WHERE workspace_id = $1 AND questionnaire_id = $2 AND position = $3
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(position)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    if question.revision != input.revision {
        return Err(errors::conflict(ErrorCode::StaleRevision));
    }

    // The answer to save and where it came from. Editing a suggestion keeps its source, so the
    // reviewer can still see what the answer was based on; clearing the answer clears both.
    let (answer, source, source_answer_id, origin) = match library_answer_id {
        Some(entry) => {
            // Its origin is read with it: an import may replace the entry at any time.
            let (text, origin): (String, Option<serde_json::Value>) = sqlx::query_as(concat!(
                "SELECT entry.answer, ",
                library::origin_sql!("entry"),
                " FROM questionnaire_answers entry
                 WHERE entry.workspace_id = $1 AND entry.id = $2 AND entry.archived_at IS NULL"
            ))
            .bind(&member.workspace_id)
            .bind(entry)
            .fetch_optional(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(errors::not_found)?;
            (
                Some(text),
                Some(AnswerSourceKind::Library),
                Some(entry),
                origin,
            )
        }
        None => match typed {
            None => (None, None, None, None),
            Some(text) if input.clear_source => (Some(text), None, None, None),
            Some(text) => (Some(text), question.source, None, None),
        },
    };
    let choice = match input.choice {
        Some(choice) if !question.choices.contains(&choice) => return Err(errors::invalid()),
        choice => choice,
    };
    // A choice says everything the file asked for; its own text is then the answer.
    let answer = answer.or_else(|| choice.clone());
    let is_too_long = question.max_length.is_some_and(|most| {
        let length = answer.as_ref().map_or(0, |answer| answer.chars().count());
        i64::try_from(length).is_ok_and(|length| length > most)
    });
    if input.approved && is_too_long {
        return Err(errors::invalid());
    }
    if input.approved && (answer.is_none() || (!question.choices.is_empty() && choice.is_none())) {
        return Err(errors::invalid());
    }
    let state = match (&answer, input.approved) {
        (None, _) => SecurityQuestionState::Open,
        (Some(_), true) => SecurityQuestionState::Approved,
        (Some(_), false) => SecurityQuestionState::Drafted,
    };
    sqlx::query(
        "UPDATE security_questionnaire_questions
         SET answer = $4,
             state = $5,
             source = $6,
             source_origin = CASE
                 WHEN $6::text IS DISTINCT FROM 'library' THEN NULL
                 WHEN $7::bigint IS NOT NULL THEN $10::jsonb
                 ELSE source_origin END,
             source_answer_id = CASE
                 WHEN $6::text IS NULL THEN NULL
                 WHEN $7::bigint IS NOT NULL THEN $7
                 ELSE source_answer_id END,
             source_policy_id = CASE WHEN $6::text IS DISTINCT FROM 'policy' THEN NULL ELSE source_policy_id END,
             source_policy_revision = CASE WHEN $6::text IS DISTINCT FROM 'policy' THEN NULL ELSE source_policy_revision END,
             matched_topics = CASE WHEN $6::text IS NULL OR $7::bigint IS NOT NULL THEN '{}' ELSE matched_topics END,
             draft_sources = CASE WHEN $6::text IS DISTINCT FROM 'draft' THEN NULL ELSE draft_sources END,
             choice = $9,
             revision = revision + 1,
             updated_by_member_id = $8,
             updated_at = statement_timestamp()
         WHERE workspace_id = $1 AND questionnaire_id = $2 AND position = $3",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(position)
    .bind(&answer)
    .bind(state)
    .bind(source)
    .bind(source_answer_id)
    .bind(&member.member_id)
    .bind(&choice)
    .bind(&origin)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let detail = read_detail(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    post,
    path = "/api/security-questionnaires/{id}/complete",
    operation_id = "completeSecurityQuestionnaire",
    params(("id" = String, Path, description = "Security questionnaire ID")),
    request_body = CompleteSecurityQuestionnaire,
    responses(
        (status = 200, description = "Questionnaire completed and locked", body = SecurityQuestionnaireDetail),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Security questionnaire unavailable in this scope", body = ApiError),
        (status = 409, description = "Already completed (questionnaire_completed), or an answer is not approved (questionnaire_not_ready)", body = ApiError),
        (status = 500, description = "Completion could not be stored", body = ApiError)
    )
)]
pub async fn complete(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CompleteSecurityQuestionnaire>, JsonRejection>,
) -> Result<Json<SecurityQuestionnaireDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    lock_open(&mut tx, &member, id).await?;
    let outstanding: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM security_questionnaire_questions
                        WHERE workspace_id = $1 AND questionnaire_id = $2 AND state <> 'approved')",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if outstanding {
        return Err(errors::conflict(ErrorCode::QuestionnaireNotReady));
    }
    sqlx::query(
        "UPDATE security_questionnaires
         SET completed_by_member_id = $3, completed_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let detail = read_detail(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    get,
    path = "/api/security-questionnaires/{id}/export",
    operation_id = "exportSecurityQuestionnaire",
    params(("id" = String, Path, description = "Security questionnaire ID"), CsvDownloadQuery),
    responses(
        (status = 200, description = "Every question in file order with its section and its approved answer, as CSV; a question whose answer is not approved has an empty answer", body = String, content_type = "text/csv"),
        (status = 400, description = "Invalid questionnaire ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Security questionnaire unavailable in this scope", body = ApiError),
        (status = 500, description = "Security questionnaire could not be read", body = ApiError)
    )
)]
pub async fn export(
    State(state): State<AppState>,
    Path(id): Path<String>,
    query: Result<Query<CsvDownloadQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    let questionnaire = read_questionnaire(&mut tx, &member, id).await?;
    let questions = read_questions(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let bytes = render_csv(&questions, query.separator);
    let name = format!("questionnaire-{}.csv", questionnaire.id);
    Ok(open_compliance_core::attachment::response(
        "text/csv; charset=utf-8",
        &name,
        bytes,
    ))
}

/// Whether an answer already says the choice first, as "Yes, every day" does and "Nothing" does
/// not for "No".
fn opens_with(answer: &str, choice: &str) -> bool {
    answer.strip_prefix(choice).is_some_and(|rest| {
        // "1,000 users" and "1.5 hours" do not say "1".
        let ends = rest.starts_with([',', '.', ';', ':', '!', '\n', '。', '、', '，']);
        rest.is_empty()
            || (ends
                && !rest
                    .chars()
                    .nth(1)
                    .is_some_and(|next| next.is_ascii_digit()))
    })
}

fn render_csv(questions: &[SecurityQuestion], separator: CsvSeparator) -> Vec<u8> {
    let mut file = RegisterCsv::new(separator, &["Section", "Question", "Answer"]);
    for question in questions {
        let answer = match (question.state, question.answer.as_deref()) {
            (SecurityQuestionState::Approved, Some(answer)) => match question.choice.as_deref() {
                // The choice for the customer's dropdown is part of the answer.
                Some(choice) if !opens_with(answer, choice) => {
                    format!("{choice}\n{answer}")
                }
                _ => answer.to_owned(),
            },
            _ => String::new(),
        };
        file.row(&[
            question.section.as_deref().unwrap_or_default(),
            question.question.as_str(),
            answer.as_str(),
        ]);
    }
    file.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn question(state: SecurityQuestionState, answer: Option<&str>) -> SecurityQuestion {
        SecurityQuestion {
            position: 1,
            section: Some("Access".to_owned()),
            question: "=Do you enforce MFA?".to_owned(),
            answer: answer.map(str::to_owned),
            choices: Vec::new(),
            choice: None,
            answer_place: None,
            state,
            source: None,
            source_answer_id: None,
            source_policy_id: None,
            source_policy_revision: None,
            source_title: None,
            source_origin: None,
            matched_topics: Vec::new(),
            draft_sources: None,
            answer_language: None,
            revision: 1,
            updated_by: None,
            updated_at: None,
        }
    }

    #[test]
    fn the_export_carries_approved_answers_only_and_neutralises_formulas() {
        let bytes = render_csv(
            &[
                question(
                    SecurityQuestionState::Approved,
                    Some("Yes, for every account."),
                ),
                question(SecurityQuestionState::Suggested, Some("Not reviewed")),
                question(SecurityQuestionState::Drafted, Some("Draft")),
            ],
            CsvSeparator::Semicolon,
        );
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(
            text,
            "\u{feff}Section;Question;Answer\r\n\
             Access;'=Do you enforce MFA?;\"Yes, for every account.\"\r\n\
             Access;'=Do you enforce MFA?;\r\n\
             Access;'=Do you enforce MFA?;\r\n"
        );
        form::tests::only_the_answered_field_changes_and_a_script_is_never_given_back();
    }
}
