//! Policy revisions as PDF files: one approved revision with its owner, approval record and dates,
//! every revision in force in one file, and the revision assigned to a participant. The server
//! lays them out and writes them itself, with the fonts it ships, so no network is needed. A
//! workspace with a logo gets it in the top margin of each document's first page.

pub(crate) mod direction;
mod faces;
pub(crate) mod line_break;
pub(crate) mod markdown;
mod render;

use axum::{
    extract::{Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_core::{
    file_turns,
    workspace_logo::{self, StoredLogo},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::{IntoParams, ToSchema};

pub use direction::isolated;
pub use faces::{
    EmbeddedFont, EmbeddedLine, Outlines, RenderError, embedded_line, missing_characters, shown,
};
pub(crate) use faces::{FACES, Fonts, Subsets};
pub(crate) use markdown::Style;
pub(crate) use render::{
    BoxLine, MARGIN, Op, PAGE_HEIGHT, PAGE_WIDTH, PlainTable, box_lines, flow, letterhead, write,
};
pub(super) use render::{Document, render};

use super::{
    PolicyReviewDecision, PolicyRevision, PolicySummary, SUMMARY_SELECT,
    comparison::state_label,
    pictures::{self, FILE_PICTURES_BYTES_MAX, Pictures},
    require_policy, revision, revision_number,
    second_text::whole,
    summary,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access, control_register::positive_id, errors,
    people::PersonRef,
};

const PDF: &str = "application/pdf";

/// A PDF as written, and the characters of its text that no bundled face carries, each once: they
/// print as U+FFFD.
pub struct Rendered {
    pub(crate) bytes: Vec<u8>,
    pub(crate) missing: Vec<char>,
}

impl Rendered {
    /// The file, when it shows every character or the person takes it as it is.
    pub fn accepted(self, allow_missing_characters: bool) -> Result<Vec<u8>, AppError> {
        if self.missing.is_empty() || allow_missing_characters {
            Ok(self.bytes)
        } else {
            Err(missing_refusal(&self.missing))
        }
    }

    /// The file, for a record that is signed or kept: it must show every character.
    pub fn complete(self) -> Result<Vec<u8>, AppError> {
        self.accepted(false)
    }

    /// The file, for a record that states itself what it cannot show.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

/// Why a PDF was not written: characters of its text that it cannot show.
#[derive(Serialize, ToSchema)]
pub struct MissingCharacters {
    #[schema(value_type = ErrorCode)]
    error: &'static str,
    /// Each character once, in the order they appear; a long list ends early.
    characters: Vec<String>,
}

/// How many missing characters a refusal names.
const NAMED_CHARACTERS_MAX: usize = 20;

fn missing_refusal(missing: &[char]) -> AppError {
    let code = ErrorCode::PdfCharactersMissing;
    AppError::with_payload(
        StatusCode::UNPROCESSABLE_ENTITY,
        code,
        MissingCharacters {
            error: code.as_str(),
            characters: missing
                .iter()
                .take(NAMED_CHARACTERS_MAX)
                .map(char::to_string)
                .collect(),
        },
    )
}

/// Refuses `text` that will be printed in a signed or kept PDF when the PDF cannot show all of it.
pub fn require_printable(text: &str) -> Result<(), AppError> {
    let missing =
        missing_characters(text).map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing_refusal(&missing))
    }
}

/// How a PDF download treats characters the file cannot show.
#[derive(Default, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct PdfQuery {
    /// Take the file with a mark in the place of each character it cannot show. Without it such a
    /// file is refused with those characters named.
    pub(super) allow_missing_characters: bool,
}

pub(super) fn date(day: NaiveDate) -> String {
    day.format("%-d %B %Y").to_string()
}

pub(super) fn timestamp(at: DateTime<Utc>) -> String {
    at.format("%-d %B %Y, %H:%M UTC").to_string()
}

fn approved(saved: &PolicyRevision) -> bool {
    saved
        .review
        .as_ref()
        .is_some_and(|review| review.decision == PolicyReviewDecision::Approved)
}

/// The revision as printed: its owner, author, approval record and dates before its text, which
/// shows its `pictures`.
pub(super) fn revision_document(
    owner: &PersonRef,
    saved: &PolicyRevision,
    pictures: Pictures,
) -> Document {
    let mut facts = vec![
        ("Revision", saved.revision.to_string()),
        ("State", state_label(saved.state).to_owned()),
        ("Owner", owner.name_or_id().to_owned()),
        ("Author", saved.created_by.name_or_id().to_owned()),
    ];
    if let Some(review) = saved
        .review
        .as_ref()
        .filter(|review| review.decision == PolicyReviewDecision::Approved)
    {
        facts.push((
            "Approved by",
            format!(
                "{}, {}",
                isolated(review.reviewed_by.name_or_id()),
                timestamp(review.reviewed_at)
            ),
        ));
        if review.single_operator {
            facts.push((
                "Independent approver",
                "None: the author approved this revision".to_owned(),
            ));
        }
        facts.push(("Approval reason", review.reason.clone()));
    }
    if let Some(publication) = &saved.publication {
        facts.push(("Effective from", date(publication.effective_from)));
        if let Some(next) = publication.next_review_on {
            facts.push(("Next review", date(next)));
        }
        if let Some(previous) = publication.supersedes_revision {
            facts.push(("Supersedes", format!("Revision {previous}")));
        }
        if !publication.approval_recorded {
            facts.push((
                "Approval record",
                "Not recorded: published before approval records were kept".to_owned(),
            ));
        }
    }
    let (title, content) = whole(&saved.title, &saved.content, saved.second_text.as_ref());
    Document {
        footer: format!("{}, revision {}", isolated(&title), saved.revision),
        title,
        facts,
        content,
        pictures,
        link_addresses: true,
    }
}

/// The pictures of a revision's texts.
pub(super) async fn revision_pictures(
    connection: &mut PgConnection,
    workspace: &str,
    saved: &PolicyRevision,
) -> Result<Pictures, AppError> {
    let second = saved.second_text.as_ref().map(|text| text.content.as_str());
    pictures::load(
        connection,
        workspace,
        [saved.content.as_str()].into_iter().chain(second),
    )
    .await
}

/// Writes the documents as one PDF away from the request threads and sends it as an attachment. The
/// writing holds `turn` until it ends.
pub(super) async fn respond(
    title: String,
    documents: Vec<Document>,
    file_name: &str,
    logo: Option<StoredLogo>,
    query: &PdfQuery,
    turn: impl Send + 'static,
) -> Result<Response, AppError> {
    let bytes = written_in_turn(title, documents, logo, query, turn).await?;
    Ok(attachment(file_name, bytes))
}

/// The PDF's bytes. The writing itself holds `turn` until it ends, also when the reader has left by
/// then.
async fn written_in_turn(
    title: String,
    documents: Vec<Document>,
    logo: Option<StoredLogo>,
    query: &PdfQuery,
    turn: impl Send + 'static,
) -> Result<Vec<u8>, AppError> {
    // The logo is decoded here too: the caller's transaction has ended.
    tokio::task::spawn_blocking(move || {
        let _turn = turn;
        let logo = logo.and_then(StoredLogo::decode);
        render::render(&title, &documents, logo.as_ref())
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?
    .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?
    .accepted(query.allow_missing_characters)
}

/// `bytes` as a PDF attachment.
pub fn attachment(file_name: &str, bytes: impl Into<axum::body::Body>) -> Response {
    open_compliance_core::attachment::response(PDF, file_name, bytes)
}

/// A report of another feature, laid out as a policy is: its title, facts and Markdown text.
pub struct Report {
    pub title: String,
    pub facts: Vec<(&'static str, String)>,
    pub content: String,
    /// The line each page carries at the foot, before its number.
    pub footer: String,
}

/// The bytes of `report` as a PDF, written away from the request threads. A character no bundled
/// face carries prints as U+FFFD. The writing holds `turn` until it ends.
pub async fn report_bytes(report: Report, turn: impl Send + 'static) -> Result<Vec<u8>, AppError> {
    let Report {
        title,
        facts,
        content,
        footer,
    } = report;
    tokio::task::spawn_blocking(move || {
        let _turn = turn;
        let document = Document {
            title: title.clone(),
            facts,
            content,
            pictures: Pictures::default(),
            footer,
            link_addresses: true,
        };
        render::render(&title, &[document], None)
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?
    .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))
    .map(Rendered::into_bytes)
}

/// Sends `report` as a PDF attachment named `file_name`, with the workspace's logo when it has one.
/// A report with characters the PDF cannot show is refused unless `allow_missing_characters`. The
/// writing holds `turn` until it ends.
pub async fn report_response(
    report: Report,
    file_name: &str,
    logo: Option<StoredLogo>,
    allow_missing_characters: bool,
    turn: impl Send + 'static,
) -> Result<Response, AppError> {
    let Report {
        title,
        facts,
        content,
        footer,
    } = report;
    let document = Document {
        title: title.clone(),
        facts,
        content,
        pictures: Pictures::default(),
        footer,
        link_addresses: true,
    };
    let query = PdfQuery {
        allow_missing_characters,
    };
    respond(title, vec![document], file_name, logo, &query, turn).await
}

/// The bytes of `report` as a PDF for a reader outside the workspace: the `pictures` its text names
/// are in it, links print their text only, and a character the PDF cannot show prints as a
/// mark. The writing holds `turn` until it ends.
pub async fn public_report_bytes(
    report: Report,
    pictures: Pictures,
    logo: Option<StoredLogo>,
    turn: impl Send + 'static,
) -> Result<Vec<u8>, AppError> {
    let Report {
        title,
        facts,
        content,
        footer,
    } = report;
    let document = Document {
        title: title.clone(),
        facts,
        content,
        pictures,
        footer,
        link_addresses: false,
    };
    let query = PdfQuery {
        allow_missing_characters: true,
    };
    written_in_turn(title, vec![document], logo, &query, turn).await
}

#[utoipa::path(
    get, path="/api/program/policies/{id}/revisions/{revision}/pdf", operation_id="downloadProgramPolicyRevisionPdf",
    params(("id"=String,Path,description="Policy ID"),("revision"=String,Path,description="Approved revision"),PdfQuery),
    responses(
        (status=200,description="PDF of the policy text after its owner, approval record and dates",content_type="application/pdf",body=Vec<u8>),
        (status=400,description="Invalid policy ID or revision",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=404,description="Policy or revision unavailable in this scope",body=ApiError),
        (status=409,description="Revision not approved",body=ApiError),
        (status=422,description="The PDF cannot show some characters of the text",body=MissingCharacters),
        (status=500,description="Revision could not be read or written as PDF",body=ApiError),
        (status=503,description="Other documents are being written (`server_busy`); try again shortly",body=ApiError)
    )
)]
pub async fn revision_pdf(
    State(state): State<AppState>,
    Path((id, number)): Path<(String, String)>,
    query: Result<Query<PdfQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let turn = file_turns::document(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| super::invalid())?;
    let id = positive_id(&id)?;
    let number = revision_number(&number)?;
    require_policy(&mut tx, &member, id, false).await?;
    let saved = revision(&mut tx, &member, id, number).await?;
    let policy = summary(&mut tx, &member, id).await?;
    let pictures = revision_pictures(&mut tx, &member.workspace_id, &saved).await?;
    let logo = workspace_logo::load(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if !approved(&saved) {
        return Err(errors::conflict(ErrorCode::RevisionNotApproved));
    }
    let document = revision_document(&policy.owner, &saved, pictures);
    respond(
        saved.title,
        vec![document],
        &format!("policy-{id}-revision-{number}.pdf"),
        logo,
        &query,
        turn,
    )
    .await
}

#[utoipa::path(
    get, path="/api/program/policies/in-force/pdf", operation_id="downloadPoliciesInForcePdf",params(PdfQuery),
    responses(
        (status=200,description="One PDF with the revision in force of every policy that is not retired, each from a new page, in title order",content_type="application/pdf",body=Vec<u8>),
        (status=401,description="Sign-in required",body=ApiError),
        (status=409,description="No policy has a revision in force, or another download of the member is being prepared (`download_in_progress`)",body=ApiError),
        (status=422,description="The PDF cannot show some characters of the texts, or the policies hold more than 32 MiB of pictures (`export_too_large`, without `characters`)",body=MissingCharacters),
        (status=500,description="Policies could not be read or written as PDF",body=ApiError),
        (status=503,description="Other downloads are being put together (`server_busy`); try again shortly",body=ApiError)
    )
)]
pub async fn in_force_pdf(
    State(state): State<AppState>,
    query: Result<Query<PdfQuery>, QueryRejection>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let turn = file_turns::large_download(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| super::invalid())?;
    let policies: Vec<PolicySummary> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SUMMARY_SELECT} AND policy.retired_at IS NULL AND schedule.in_force_revision IS NOT NULL ORDER BY policy.id"
    )))
    .bind(&member.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let mut documents = Vec::with_capacity(policies.len());
    let mut picture_bytes = 0;
    for policy in &policies {
        let Some(number) = policy.in_force_revision else {
            continue;
        };
        let id = policy
            .id
            .parse::<i64>()
            .map_err(|_| AppError::internal(ErrorCode::ExportUnavailable))?;
        let saved = revision(&mut tx, &member, id, number).await?;
        let pictures = revision_pictures(&mut tx, &member.workspace_id, &saved).await?;
        picture_bytes += pictures.size();
        if picture_bytes > FILE_PICTURES_BYTES_MAX {
            return Err(errors::unprocessable(ErrorCode::ExportTooLarge));
        }
        documents.push((
            saved.title.to_lowercase(),
            id,
            revision_document(&policy.owner, &saved, pictures),
        ));
    }
    let logo = workspace_logo::load(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    if documents.is_empty() {
        return Err(errors::conflict(ErrorCode::PolicyRevisionNotInForce));
    }
    documents.sort_by(|left, right| (&left.0, left.1).cmp(&(&right.0, right.1)));
    let today = Utc::now().date_naive();
    let documents = documents
        .into_iter()
        .map(|(_, _, document)| document)
        .collect();
    let bytes = written_in_turn(
        "Policies in force".to_owned(),
        documents,
        logo,
        &query,
        turn,
    )
    .await?;
    Ok(attachment(&format!("policies-in-force-{today}.pdf"), bytes))
}
