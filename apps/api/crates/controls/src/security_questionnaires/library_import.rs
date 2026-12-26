//! Fills the answer library from questionnaires the company answered before.
//!
//! The file is read for its questions and what stands in the place of their answers (`parse`).
//! Nothing is stored until a person has looked through the preview and named the answers to
//! accept. An answer whose question the library or the file already has is never merged silently:
//! the same answer is shown as already there, and another one stays out unless the person accepts
//! it in place of the library's. A similar question, an answer someone archived and a row that may
//! be no question are marked for the person to judge. Each accepted answer keeps who it was given
//! to and when, so an old answer can be told from a new one. The file itself is not kept.

use std::collections::{BTreeSet, HashMap};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use base64::Engine;
use chrono::{NaiveDate, Utc};
use open_compliance_core::canonical_json::sha256_hex;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{
    QuestionnaireSheetChoice, UNNAMED_FILE, bound_to_session, form,
    library::{QuestionnaireAnswer, read_answers},
    parse::{self, LeftOut},
    parse_error,
    topics::{self, Topics},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors,
    evidence_documents::validate_file_name,
    file_turns,
    limits::TITLE_MAX,
    valid_id, validation,
};

/// The most answers read from one file. The longest standard questionnaires ask under 2,000.
const ANSWERS_MAX: usize = 2_000;
/// The most questions without an answer that are listed for one file.
const LEFT_OUT_MAX: usize = 2_000;
/// The first year an answer may be from.
const FIRST_YEAR: i32 = 2000;

/// An answered questionnaire and where its answers stand.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnsweredQuestionnaireFile {
    pub workspace_id: String,
    pub member_id: String,
    /// The file, base64-encoded: an Excel workbook (.xlsx), a Word document (.docx) or CSV text.
    file: String,
    file_name: String,
    /// The sheets to read, each with its answer column.
    sheets: Vec<QuestionnaireSheetChoice>,
}

/// Adds the accepted answers of a previewed file to the library.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportQuestionnaireAnswers {
    pub questionnaire: AnsweredQuestionnaireFile,
    /// Makes a retry import the answers once.
    request_id: String,
    /// The customer or prospect the answers were given to.
    given_to: String,
    /// The day they were given.
    answered_on: NaiveDate,
    /// The `digest` of the preview the person looked through.
    preview_digest: String,
    /// The positions of the answers to add. One whose question the library answers differently
    /// takes the place of the library's answer.
    accepted: BTreeSet<u32>,
}

/// How the library stands to a question that was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LibraryMatchKind {
    /// It has the question with the same answer. Such an answer is not added again.
    SameAnswer,
    /// It has the question with another answer.
    OtherAnswer,
    /// It has a question about the same topics in other words.
    Similar,
    /// Someone archived this answer to this question.
    Archived,
}

/// The library's entry for a question that was read.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LibraryMatch {
    kind: LibraryMatchKind,
    /// The entry; null for an archived one.
    #[schema(required = true)]
    entry: Option<QuestionnaireAnswer>,
}

/// A question of the file with the answer that stands beside it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReadQuestionnaireAnswer {
    /// Its place among the answers that were read, from 1.
    position: u32,
    /// The sheet or table; empty for CSV text and for the questions in a document's text.
    sheet: String,
    #[schema(required = true)]
    row: Option<u32>,
    #[schema(required = true)]
    section: Option<String>,
    question: String,
    answer: String,
    /// The row may be no question with its answer, or has boxes to tick in place of an answer.
    is_unsure: bool,
    /// The answer is a number that its cell may show in another way, such as with a unit.
    is_number_unsure: bool,
    #[schema(required = true)]
    library: Option<LibraryMatch>,
    /// The earlier position with the same question and answer. Such an answer is not added again.
    #[schema(required = true)]
    repeats: Option<u32>,
    /// The positions that answer the same question differently. Only one of them can be added.
    other_answers: Vec<u32>,
}

/// Why a question of the file gives no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum LeftOutReason {
    /// Nothing, or only a prompt such as "Select an option", stands in its answer's place.
    NoAnswer,
    /// The question or the answer is longer than the library keeps.
    TooLong,
    /// It stands in a part the customer filled in.
    Theirs,
}

impl From<LeftOut> for LeftOutReason {
    fn from(reason: LeftOut) -> Self {
        match reason {
            LeftOut::NoAnswer => Self::NoAnswer,
            LeftOut::TooLong => Self::TooLong,
            LeftOut::Theirs => Self::Theirs,
        }
    }
}

/// A question of the file that gives no answer.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LeftOutQuestion {
    sheet: String,
    #[schema(required = true)]
    row: Option<u32>,
    question: String,
    reason: LeftOutReason,
}

/// What a file would add to the library as it is now. Nothing is stored.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct QuestionnaireAnswersPreview {
    pub access: Member,
    /// Names this preview when it is imported: another file or a library that changed since gives
    /// another digest.
    digest: String,
    answers: Vec<ReadQuestionnaireAnswer>,
    left_out: Vec<LeftOutQuestion>,
}

/// What an import changed; the same for a retry.
#[derive(Serialize, ToSchema)]
pub struct QuestionnaireAnswersImported {
    pub access: Member,
    /// Entries added to the library.
    added: i32,
    /// Entries whose answer was replaced.
    replaced: i32,
}

/// A question that was read with its answer, as it is compared with others.
#[derive(Clone)]
struct ReadAnswer {
    sheet: String,
    row: Option<u32>,
    section: Option<String>,
    question: String,
    answer: String,
    is_unsure: bool,
    is_number_unsure: bool,
}

struct ReadFile {
    digest: String,
    name: String,
    answers: Vec<ReadAnswer>,
    left_out: Vec<LeftOutQuestion>,
}

/// Control characters other than line ends and tabs are not stored; Word and Excel leave some.
fn without_controls(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() && !matches!(character, '\n' | '\r' | '\t') {
                ' '
            } else {
                character
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// The question without the number the questionnaire gave it ("4.", "2.1)", "Q3:"), which means
/// nothing in the library. A number that belongs to the question ("2 factor sign-in") stays.
fn without_number(question: &str) -> &str {
    let start = question.trim_start_matches(['Q', 'q', '(']);
    let digits = start.trim_start_matches(|character: char| character.is_ascii_digit());
    if digits.len() == start.len() {
        return question;
    }
    let rest = start.trim_start_matches(|character: char| {
        character.is_ascii_digit() || matches!(character, '.' | ')' | ':')
    });
    let number = &start[..start.len() - rest.len()];
    let is_number = number.contains(['.', ')', ':']) && rest.starts_with(char::is_whitespace);
    let rest = rest.trim_start();
    if is_number && !rest.is_empty() {
        rest
    } else {
        question
    }
}

impl AnsweredQuestionnaireFile {
    async fn read(self) -> Result<ReadFile, AppError> {
        let unreadable = || errors::invalid_code(ErrorCode::QuestionnaireFileUnreadable);
        let name = validate_file_name(&self.file_name).unwrap_or_else(|_| UNNAMED_FILE.to_owned());
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(self.file.trim())
            .map_err(|_| unreadable())?;
        if form::is_pdf(&bytes) {
            return Err(unreadable());
        }
        let digest = sha256_hex(&bytes);
        let sheets: Vec<parse::SheetChoice> = self.sheets.into_iter().map(Into::into).collect();
        // A large workbook takes a while to read: off the async workers.
        let turn = file_turns::workbook().await?;
        let questions = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            parse::parse_answered(bytes, &sheets)
        })
        .await
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?
        .map_err(parse_error)?;
        let mut file = ReadFile {
            digest,
            name,
            answers: Vec::new(),
            left_out: Vec::new(),
        };
        for asked in questions {
            let Some(written) = asked.written else {
                continue;
            };
            let question = without_number(&without_controls(&asked.question)).to_owned();
            if question.is_empty() {
                continue;
            }
            match written.answer {
                Ok(answer) => file.answers.push(ReadAnswer {
                    sheet: written.sheet,
                    row: written.row,
                    section: asked.section,
                    question,
                    answer: without_controls(&answer),
                    is_unsure: written.is_unsure,
                    is_number_unsure: written.is_number_unsure,
                }),
                Err(reason) => file.left_out.push(LeftOutQuestion {
                    sheet: written.sheet,
                    row: written.row,
                    question,
                    reason: reason.into(),
                }),
            }
        }
        if file.answers.len() > ANSWERS_MAX || file.left_out.len() > LEFT_OUT_MAX {
            return Err(AppError::payload_too_large(ErrorCode::TooManyAnswers));
        }
        Ok(file)
    }
}

/// An entry of the library as it is compared with what was read.
#[derive(sqlx::FromRow)]
struct Known {
    id: i64,
    revision: i32,
    question: String,
    answer: String,
    is_archived: bool,
}

/// Leaves out what an undone import had added: it is as good as never added. An answer that a
/// person had written or edited before archiving it is theirs, and stays known as archived.
macro_rules! counts_sql {
    () => {
        "NOT (archived_at IS NOT NULL AND entry.request_id LIKE 'import:%'
             AND entry.revision = entry.import_revision + 1 AND EXISTS (
             SELECT 1 FROM questionnaire_answer_imports import
             WHERE (import.workspace_id, import.id) = (entry.workspace_id, entry.import_id)
               AND import.undone_at IS NOT NULL))"
    };
}

/// Every entry, the latest change first.
async fn known(connection: &mut PgConnection, workspace: &str) -> Result<Vec<Known>, AppError> {
    sqlx::query_as(concat!(
        "SELECT id, revision, question, answer, archived_at IS NOT NULL AS is_archived
         FROM questionnaire_answers entry
         WHERE workspace_id = $1
           AND ",
        counts_sql!(),
        "
         ORDER BY updated_at DESC, id DESC"
    ))
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The entries `known` reads, each with its revision, which any change to it raises: the same list
/// is the same library.
async fn state_of(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<(i64, i32)>, AppError> {
    sqlx::query_as(concat!(
        "SELECT id, revision FROM questionnaire_answers entry
         WHERE workspace_id = $1
           AND ",
        counts_sql!(),
        "
         ORDER BY id"
    ))
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// A question without its case, accents, punctuation and spacing: two with the same words in the
/// same order are one question.
fn same_question(question: &str) -> String {
    let plain = topics::plain(question);
    if plain.is_empty() {
        question.to_owned()
    } else {
        plain
    }
}

/// An answer without its case, spacing and last full stop. Everything else in it may matter.
fn same_answer(answer: &str) -> String {
    let words: Vec<&str> = answer.split_whitespace().collect();
    words.join(" ").trim_end_matches(['.', '。']).to_lowercase()
}

/// How one answer that was read stands to the library and to the rest of its file.
#[derive(Default, Serialize)]
struct Compared {
    /// The kind of match, and the entry with the revision it was compared at.
    library: Option<(LibraryMatchKind, i64, i32)>,
    repeats: Option<u32>,
    other_answers: Vec<u32>,
}

impl Compared {
    /// Whether it can be added at all: the library or the file has it already otherwise.
    fn is_new(&self) -> bool {
        self.repeats.is_none()
            && !matches!(self.library, Some((LibraryMatchKind::SameAnswer, _, _)))
    }
}

/// The place of an answer in the preview, from 1.
fn position(index: usize) -> u32 {
    u32::try_from(index + 1).unwrap_or(u32::MAX)
}

fn compare(read: &[ReadAnswer], library: &[Known]) -> Vec<Compared> {
    struct Entry<'a> {
        known: &'a Known,
        answer: String,
        topics: Topics,
        asked: Topics,
    }
    let mut by_question: HashMap<String, Vec<usize>> = HashMap::new();
    let entries: Vec<Entry<'_>> = library
        .iter()
        .enumerate()
        .map(|(index, known)| {
            by_question
                .entry(same_question(&known.question))
                .or_default()
                .push(index);
            Entry {
                known,
                answer: same_answer(&known.answer),
                topics: topics::of(&known.question),
                asked: topics::asked(&known.question),
            }
        })
        .collect();
    let keys: Vec<(String, String)> = read
        .iter()
        .map(|item| (same_question(&item.question), same_answer(&item.answer)))
        .collect();
    let mut in_file: HashMap<&str, Vec<usize>> = HashMap::new();
    for (index, (question, _)) in keys.iter().enumerate() {
        in_file.entry(question).or_default().push(index);
    }
    let similar = |question: &str| {
        let (about, asked) = (topics::of(question), topics::asked(question));
        let mut best: Option<(f64, &Entry<'_>)> = None;
        for entry in entries.iter().filter(|entry| !entry.known.is_archived) {
            if entry.asked == asked && topics::same_question(&about, &entry.topics) {
                let likeness = topics::likeness(&about, &entry.topics);
                if best.is_none_or(|(most, _)| likeness > most) {
                    best = Some((likeness, entry));
                }
            }
        }
        best.map(|(_, entry)| (LibraryMatchKind::Similar, entry))
    };
    read.iter()
        .zip(&keys)
        .enumerate()
        .map(|(index, (item, (question, answer)))| {
            let same: Vec<&Entry<'_>> = by_question
                .get(question)
                .into_iter()
                .flatten()
                .map(|at| &entries[*at])
                .collect();
            let current = || same.iter().filter(|entry| !entry.known.is_archived);
            let library = current()
                .find(|entry| entry.answer == *answer)
                .map(|entry| (LibraryMatchKind::SameAnswer, *entry))
                .or_else(|| {
                    current()
                        .next()
                        .map(|entry| (LibraryMatchKind::OtherAnswer, *entry))
                })
                .or_else(|| {
                    same.iter()
                        .find(|entry| entry.answer == *answer)
                        .map(|entry| (LibraryMatchKind::Archived, *entry))
                })
                .or_else(|| similar(&item.question))
                .map(|(kind, entry)| (kind, entry.known.id, entry.known.revision));
            let mut compared = Compared {
                library,
                ..Compared::default()
            };
            let mut answers = BTreeSet::new();
            for other in &in_file[question.as_str()] {
                let said = keys[*other].1.as_str();
                if said == answer {
                    if *other < index && compared.repeats.is_none() {
                        compared.repeats = Some(position(*other));
                    }
                } else if answers.insert(said) {
                    compared.other_answers.push(position(*other));
                }
            }
            compared
        })
        .collect()
}

/// Compares off the async workers: a long file against a long library takes a while.
async fn compared(
    file: ReadFile,
    library: Vec<Known>,
) -> Result<(ReadFile, Vec<Compared>, String), AppError> {
    tokio::task::spawn_blocking(move || {
        let compared = compare(&file.answers, &library);
        let content: Vec<_> = file
            .answers
            .iter()
            .zip(&compared)
            .map(|(item, compared)| {
                let is_unsure = (item.is_unsure, item.is_number_unsure);
                (&item.question, &item.answer, is_unsure, compared)
            })
            .collect();
        let digest = serde_json::to_vec(&content).map(|content| sha256_hex(&content));
        digest.map(|digest| (file, compared, digest))
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?
    .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))
}

#[utoipa::path(
    post,
    path = "/api/questionnaire-answers/import/preview",
    operation_id = "previewQuestionnaireAnswersImport",
    request_body = AnsweredQuestionnaireFile,
    responses(
        (status = 200, description = "Every question of the chosen sheets with the answer beside it, how the library stands to each, and the questions that give no answer; nothing is stored", body = QuestionnaireAnswersPreview),
        (status = 400, description = "Invalid fields or sheets, a file that is not an Excel workbook, a Word document or CSV (questionnaire_file_unreadable), or one with no questions (questionnaire_has_no_questions)", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 413, description = "The file is larger than an import may be (import_too_large), or the chosen sheets hold more than 2,000 answers or 2,000 questions without one (too_many_answers)", body = ApiError),
        (status = 500, description = "The file could not be compared with the library", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<AnsweredQuestionnaireFile>, JsonRejection>,
) -> Result<Json<QuestionnaireAnswersPreview>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let file = input.read().await?;
    // Nothing is locked while a long file is compared with a long library.
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let library = known(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let (file, compared, digest) = compared(file, library).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let ids: Vec<i64> = compared
        .iter()
        .filter_map(|compared| compared.library)
        .filter(|(kind, _, _)| *kind != LibraryMatchKind::Archived)
        .map(|(_, id, _)| id)
        .collect();
    let entries: HashMap<String, QuestionnaireAnswer> = read_answers(&mut tx, &member, &ids)
        .await?
        .into_iter()
        .map(|entry| (entry.id.clone(), entry))
        .collect();
    tx.commit().await.map_err(errors::database_unavailable)?;
    let answers = file
        .answers
        .into_iter()
        .zip(compared)
        .enumerate()
        .map(|(index, (item, compared))| ReadQuestionnaireAnswer {
            position: position(index),
            sheet: item.sheet,
            row: item.row,
            section: item.section,
            question: item.question,
            answer: item.answer,
            is_unsure: item.is_unsure,
            is_number_unsure: item.is_number_unsure,
            library: compared.library.map(|(kind, id, _)| LibraryMatch {
                kind,
                entry: entries.get(&id.to_string()).cloned(),
            }),
            repeats: compared.repeats,
            other_answers: compared.other_answers,
        })
        .collect();
    Ok(Json(QuestionnaireAnswersPreview {
        access: member,
        digest,
        answers,
        left_out: file.left_out,
    }))
}

/// The day the answers were given: not after today, with a day's room for time zones ahead of UTC.
pub(super) fn valid_day(day: NaiveDate) -> bool {
    let today = Utc::now().date_naive();
    day <= today.succ_opt().unwrap_or(today)
        && NaiveDate::from_ymd_opt(FIRST_YEAR, 1, 1).is_some_and(|first| day >= first)
}

/// The accepted answers in two parts: those to add with their positions, and those that take the
/// place of an entry with the entry and the revision that was shown. Refuses one that is there
/// already and two answers to one question.
#[allow(clippy::type_complexity)]
fn chosen<'a>(
    accepted: &BTreeSet<u32>,
    answers: &'a [ReadAnswer],
    compared: &[Compared],
) -> Result<(Vec<(u32, &'a ReadAnswer)>, Vec<(i64, i32, &'a ReadAnswer)>), AppError> {
    let (mut added, mut replaced) = (Vec::new(), Vec::new());
    for at in accepted {
        let index = usize::try_from(*at)
            .ok()
            .and_then(|at| at.checked_sub(1))
            .filter(|index| *index < answers.len())
            .ok_or_else(errors::invalid)?;
        let (item, compared) = (&answers[index], &compared[index]);
        if !compared.is_new()
            || compared
                .other_answers
                .iter()
                .any(|other| accepted.contains(other))
        {
            return Err(errors::invalid());
        }
        match compared.library {
            Some((LibraryMatchKind::OtherAnswer, id, revision)) => {
                replaced.push((id, revision, item));
            }
            _ => added.push((*at, item)),
        }
    }
    Ok((added, replaced))
}

fn count(items: usize) -> i32 {
    i32::try_from(items).unwrap_or(i32::MAX)
}

#[utoipa::path(
    post,
    path = "/api/questionnaire-answers/import",
    operation_id = "importQuestionnaireAnswers",
    request_body = ImportQuestionnaireAnswers,
    responses(
        (status = 200, description = "What this requestId already imported", body = QuestionnaireAnswersImported),
        (status = 201, description = "The accepted answers are in the library with who they were given to and when", body = QuestionnaireAnswersImported),
        (status = 400, description = "Invalid fields, a file that cannot be read, or accepted answers that the library has already or that answer one question twice", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management or matching session required", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "The library changed since the preview (import_preview_changed), or requestId was already used for a different import", body = ApiError),
        (status = 413, description = "The file is larger than an import may be (import_too_large), or the chosen sheets hold more than 2,000 answers or 2,000 questions without one (too_many_answers)", body = ApiError),
        (status = 500, description = "The answers could not be stored", body = ApiError)
    )
)]
pub async fn import(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ImportQuestionnaireAnswers>, JsonRejection>,
) -> Result<(StatusCode, Json<QuestionnaireAnswersImported>), AppError> {
    // The file is read before the write transaction opens: a large one takes a while.
    let member = access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let questionnaire = input.questionnaire;
    bound_to_session(
        &questionnaire.workspace_id,
        &questionnaire.member_id,
        &member,
    )?;
    if !valid_id(&input.request_id) || input.accepted.is_empty() || !valid_day(input.answered_on) {
        return Err(errors::invalid());
    }
    let given_to =
        validation::single_line_text(&input.given_to, TITLE_MAX).ok_or_else(errors::invalid)?;
    let file = questionnaire.read().await?;
    let content = serde_json::to_vec(&(
        &file.digest,
        &given_to,
        input.answered_on,
        &input.preview_digest,
        &input.accepted,
    ))
    .map_err(|_| errors::invalid())?;
    let content_digest = sha256_hex(&content);
    // Compared before anything is locked: a long file against a long library takes a while.
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(errors::database_unavailable)?;
    let library = known(&mut connection, &member.workspace_id).await?;
    drop(connection);
    let mut compared_with: Vec<(i64, i32)> = library
        .iter()
        .map(|entry| (entry.id, entry.revision))
        .collect();
    compared_with.sort_unstable();
    let (file, compared, digest) = compared(file, library).await?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    // Two imports of the same questions take turns, so the second one sees what the first added.
    access::lock_workspace(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    let earlier: Option<(String, i32, i32)> = sqlx::query_as(
        "SELECT content_digest, added, replaced FROM questionnaire_answer_imports
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((digest, added, replaced)) = earlier {
        if digest != content_digest {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(QuestionnaireAnswersImported {
                access: member,
                added,
                replaced,
            }),
        ));
    }

    if digest != input.preview_digest
        || state_of(&mut tx, &member.workspace_id).await? != compared_with
    {
        return Err(errors::conflict(ErrorCode::ImportPreviewChanged));
    }
    let (added, replaced) = chosen(&input.accepted, &file.answers, &compared)?;
    let import: i64 = sqlx::query_scalar(
        "INSERT INTO questionnaire_answer_imports (
             workspace_id, request_id, given_to, answered_on, file_name, content_digest, added,
             replaced, created_by_member_id
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&input.request_id)
    .bind(&given_to)
    .bind(input.answered_on)
    .bind(&file.name)
    .bind(&content_digest)
    .bind(count(added.len()))
    .bind(count(replaced.len()))
    .bind(&member.member_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    // The newest entry stands first in the library, so the last answer of the file is added first.
    let (keys, questions, answers) = added.iter().rev().fold(
        (Vec::new(), Vec::new(), Vec::new()),
        |(mut keys, mut questions, mut answers), (at, item)| {
            // The colon keeps it apart from the request IDs a client can send.
            keys.push(format!("import:{import}:{at}"));
            questions.push(item.question.as_str());
            answers.push(item.answer.as_str());
            (keys, questions, answers)
        },
    );
    sqlx::query(
        "INSERT INTO questionnaire_answers (
             workspace_id, request_id, question, answer, import_id, import_revision,
             created_by_member_id, updated_by_member_id
         )
         SELECT $1, item.key, item.question, item.answer, $2, 1, $3, $3
         FROM unnest($4::text[], $5::text[], $6::text[])
              WITH ORDINALITY AS item(key, question, answer, place)
         ORDER BY item.place",
    )
    .bind(&member.workspace_id)
    .bind(import)
    .bind(&member.member_id)
    .bind(&keys)
    .bind(&questions)
    .bind(&answers)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let ids: Vec<i64> = replaced.iter().map(|(id, _, _)| *id).collect();
    let revisions: Vec<i32> = replaced.iter().map(|(_, revision, _)| *revision).collect();
    let answers: Vec<&str> = replaced
        .iter()
        .map(|(_, _, item)| item.answer.as_str())
        .collect();
    // What is replaced is kept, so that the import can be undone.
    sqlx::query(
        "INSERT INTO questionnaire_answer_replacements (
             workspace_id, import_id, answer_id, answer, previous_import_id,
             previous_import_revision, was_edited
         )
         SELECT workspace_id, $2, id, answer, import_id, import_revision,
                coalesce(revision > import_revision, false)
         FROM questionnaire_answers
         WHERE workspace_id = $1 AND id = ANY($3)
         ORDER BY id
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(import)
    .bind(&ids)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let changed = sqlx::query(
        "UPDATE questionnaire_answers entry
         SET answer = item.answer, revision = entry.revision + 1, import_id = $2,
             import_revision = entry.revision + 1, updated_by_member_id = $3,
             updated_at = statement_timestamp()
         FROM unnest($4::bigint[], $5::integer[], $6::text[]) AS item(id, revision, answer)
         WHERE entry.workspace_id = $1 AND entry.id = item.id
           AND entry.revision = item.revision AND entry.archived_at IS NULL",
    )
    .bind(&member.workspace_id)
    .bind(import)
    .bind(&member.member_id)
    .bind(&ids)
    .bind(&revisions)
    .bind(&answers)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .rows_affected();
    // Someone edited or archived one of them while this ran.
    if usize::try_from(changed).ok() != Some(replaced.len()) {
        return Err(errors::conflict(ErrorCode::ImportPreviewChanged));
    }
    let imported = QuestionnaireAnswersImported {
        added: count(added.len()),
        replaced: count(replaced.len()),
        access: member,
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((StatusCode::CREATED, Json(imported)))
}
