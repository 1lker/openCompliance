//! The customer's own file: kept when it can be filled in safely, and given back with the approved
//! answers in its cells, places or fields.

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use open_compliance_parsers::evidence_documents::file_type::{DOCX, PDF, XLSX, name_matches};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;

use super::{
    QuestionnaireFileProblem, SecurityQuestionState, document, form, hex, parse,
    read_questionnaire, read_questions, workbook,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access, errors,
    evidence_documents::lock_evidence_object_shared,
    evidence_store::{MAX_OBJECT_BYTES, cleanup_unreferenced_blobs},
    file_turns, validation,
};

/// The longest name stored, as for evidence documents.
const NAME_MAX: usize = crate::evidence_documents::FILE_NAME_LIMIT;

/// An uploaded questionnaire file with its questions and the cells their answers go into.
pub struct Uploaded {
    pub digest: String,
    bytes: Vec<u8>,
    name: String,
    questions: Vec<parse::ParsedQuestion>,
    asked: Vec<workbook::Asked>,
    problem: Option<QuestionnaireFileProblem>,
}

/// What the file asks for each question, in their order.
pub(super) fn locate(
    bytes: Vec<u8>,
    visitor: bool,
    questions: &[parse::ParsedQuestion],
) -> Vec<workbook::Asked> {
    if document::is_document(&bytes) {
        document::locate(bytes, visitor, questions)
    } else {
        workbook::locate(bytes, visitor, questions)
    }
}

/// Whether an answer in every place found leaves a file that reads back as it should.
pub(super) fn can_fill(bytes: Vec<u8>, asked: &[workbook::Asked]) -> bool {
    if document::is_document(&bytes) {
        document::can_fill(bytes, asked)
    } else {
        workbook::can_fill(bytes, asked)
    }
}

/// Why no answer could be written into this file, whichever columns are chosen.
pub(super) fn problem(
    bytes: &[u8],
    visitor: bool,
    keeps_files: bool,
) -> Option<QuestionnaireFileProblem> {
    if !workbook::is_archive(bytes) {
        Some(QuestionnaireFileProblem::NotExcel)
    } else if bytes.len() > MAX_OBJECT_BYTES
        || !(workbook::returnable(bytes, visitor) || document::returnable(bytes, visitor))
    {
        Some(QuestionnaireFileProblem::Unsafe)
    } else if !keeps_files {
        Some(QuestionnaireFileProblem::NoStorage)
    } else {
        None
    }
}

impl Uploaded {
    /// Finds the answer cells of `questions`, read from `bytes`. Takes a while for a large file.
    pub fn read(
        bytes: Vec<u8>,
        name: String,
        visitor: bool,
        questions: Vec<parse::ParsedQuestion>,
    ) -> Self {
        let digest = hex(&Sha256::digest(&bytes));
        let mut problem = problem(&bytes, visitor, true);
        let is_document = document::is_document(&bytes);
        let mut asked = if problem.is_none() {
            locate(bytes.clone(), visitor, &questions)
        } else {
            Vec::new()
        };
        if problem.is_none()
            && (asked.iter().all(|asked| asked.place.is_none()) || !can_fill(bytes.clone(), &asked))
        {
            problem = Some(QuestionnaireFileProblem::NoAnswerCells);
        }
        asked.resize_with(questions.len(), workbook::Asked::default);
        let name = if is_document {
            named(name, DOCX, ".docx")
        } else {
            named(name, XLSX, ".xlsx")
        };
        Self {
            digest,
            bytes,
            name,
            questions,
            asked,
            problem,
        }
    }

    /// The questions of a PDF's form and the fields their answers go into.
    pub fn from_form(
        bytes: Vec<u8>,
        name: String,
        form: form::Form,
    ) -> Result<Self, parse::ParseFailure> {
        let problem = form_problem(&form, true);
        let texts = form::questions(&form)?;
        let (questions, asked) = texts
            .into_iter()
            .zip(form.questions)
            .map(|(question, found)| {
                let question = parse::ParsedQuestion {
                    section: None,
                    question,
                    spot: None,
                    written: None,
                };
                (question, found.asked)
            })
            .unzip();
        Ok(Self {
            digest: hex(&Sha256::digest(&bytes)),
            bytes,
            name: named(name, PDF, ".pdf"),
            questions,
            asked,
            problem,
        })
    }
}

/// Why no answer could be written into the form.
pub(super) fn form_problem(
    form: &form::Form,
    keeps_files: bool,
) -> Option<QuestionnaireFileProblem> {
    if !form.is_returnable {
        Some(QuestionnaireFileProblem::Unsafe)
    } else if form
        .questions
        .iter()
        .all(|question| question.asked.place.is_none())
    {
        Some(QuestionnaireFileProblem::NoAnswerCells)
    } else if !keeps_files {
        Some(QuestionnaireFileProblem::NoStorage)
    } else {
        None
    }
}

/// The name a kept file is given back under: with the extension of what it is.
fn named(name: String, media_type: &str, extension: &str) -> String {
    if name_matches(media_type, &name) {
        name
    } else {
        let kept: String = name.chars().take(NAME_MAX - extension.len()).collect();
        format!("{kept}{extension}")
    }
}

/// Stores the questions of a questionnaire just inserted, and its file when the answers can go
/// back into it. The caller calls `discard` when its transaction does not commit.
pub async fn store(
    connection: &mut PgConnection,
    state: &AppState,
    workspace: &str,
    id: i64,
    file: Uploaded,
) -> Result<(), AppError> {
    let Uploaded {
        digest,
        bytes,
        name,
        questions,
        mut asked,
        problem,
    } = file;
    let store = state.evidence_store.as_ref();
    let problem = problem.or_else(|| {
        store
            .is_none()
            .then_some(QuestionnaireFileProblem::NoStorage)
    });
    let kept = match store {
        Some(store) if problem.is_none() => {
            lock_evidence_object_shared(connection, &digest).await?;
            let stored = store.write(bytes).await.map_err(|_| {
                tracing::error!("A questionnaire's file could not be stored");
                AppError::internal(ErrorCode::DocumentUnavailable)
            })?;
            if stored != digest {
                return Err(AppError::internal(ErrorCode::DocumentUnavailable));
            }
            true
        }
        _ => {
            // Without the file there is no cell to name and no choice to make.
            asked.fill(workbook::Asked::default());
            false
        }
    };
    sqlx::query(
        "UPDATE security_questionnaires
         SET original_digest = $3, original_name = $4, original_problem = $5
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .bind(kept.then_some(digest))
    .bind(kept.then_some(name))
    .bind(problem)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    let (sections, texts): (Vec<Option<String>>, Vec<String>) = questions
        .into_iter()
        .map(|question| (question.section, question.question))
        .unzip();
    let (places, choices): (Vec<Option<serde_json::Value>>, Vec<serde_json::Value>) = asked
        .into_iter()
        .map(|asked| {
            (
                asked.place.map(|place| serde_json::json!(place)),
                serde_json::json!(asked.choices),
            )
        })
        .unzip();
    sqlx::query(
        "INSERT INTO security_questionnaire_questions
             (workspace_id, questionnaire_id, position, section, question, answer_place, choices)
         SELECT $1, $2, parsed.position, parsed.section, parsed.question, parsed.place,
                ARRAY(SELECT jsonb_array_elements_text(parsed.choices))
         FROM unnest($3::text[], $4::text[], $5::jsonb[], $6::jsonb[])
              WITH ORDINALITY AS parsed(section, question, place, choices, position)",
    )
    .bind(workspace)
    .bind(id)
    .bind(&sections)
    .bind(&texts)
    .bind(&places)
    .bind(&choices)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Removes the file of a questionnaire that was not saved, unless another record names it.
pub async fn discard(state: &AppState, digest: String) {
    cleanup_unreferenced_blobs(&state.pool, state.evidence_store.as_ref(), &[digest]).await;
}

#[utoipa::path(
    get,
    path = "/api/security-questionnaires/{id}/answered-file",
    operation_id = "downloadAnsweredSecurityQuestionnaire",
    params(("id" = String, Path, description = "Security questionnaire ID")),
    responses(
        (status = 200, description = "The customer's own Excel or Word file or PDF form with every approved answer in its place; the place of an answer that is not approved is left as the customer sent it", body = Vec<u8>, content_type = "application/octet-stream"),
        (status = 400, description = "Invalid questionnaire ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management required", body = ApiError),
        (status = 404, description = "Security questionnaire unavailable in this scope, or its own file is not kept (originalName is null)", body = ApiError),
        (status = 500, description = "Security questionnaire could not be read", body = ApiError),
        (status = 503, description = "The file could not be read or filled in; export the answers as CSV (export_unavailable)", body = ApiError)
    )
)]
pub async fn download(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = validation::positive_id(&id)?;
    let questionnaire = read_questionnaire(&mut tx, &member, id).await?;
    let digest: Option<String> = sqlx::query_scalar(
        "SELECT original_digest FROM security_questionnaires WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let (Some(digest), Some(name)) = (digest, questionnaire.original_name) else {
        return Err(errors::not_found());
    };
    let questions = read_questions(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;

    let unavailable = || {
        tracing::error!("A questionnaire's own file could not be given back");
        AppError::service_unavailable(ErrorCode::ExportUnavailable)
    };
    let store = state.evidence_store.as_ref().ok_or_else(unavailable)?;
    let bytes = store.read(&digest).await.map_err(|_| unavailable())?;
    let answers: Vec<_> = questions
        .into_iter()
        .filter(|question| question.state == SecurityQuestionState::Approved)
        .filter_map(|question| {
            Some(workbook::Filling {
                place: question.answer_place?,
                choice: question.choice,
                answer: question.answer?,
            })
        })
        .collect();
    let (media_type, filled) = if form::is_pdf(&bytes) {
        (PDF, form::fill(bytes, answers).await)
    } else {
        let (media_type, fill): (_, fn(_, _) -> _) = if document::is_document(&bytes) {
            (DOCX, document::fill)
        } else {
            (XLSX, workbook::fill)
        };
        let turn = file_turns::workbook().await?;
        let filled = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            fill(bytes, answers)
        });
        (media_type, filled.await.ok().flatten())
    };
    Ok(open_compliance_core::attachment::response(
        media_type,
        &name,
        filled.ok_or_else(unavailable)?,
    ))
}
