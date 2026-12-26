//! Importing existing policies: a Markdown or Word file becomes a new policy draft with the file's
//! text as Markdown, titled by its first heading or else by its file name. The pictures of a Word file
//! are kept with it.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use base64::Engine;
use open_compliance_parsers::control_register::policies::docx;
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use docx::Taken;

use super::{
    CONTENT_MAX, PolicyRevision, TITLE_MAX, allowed_content_char, bind_actor, create_draft,
    normalize, pictures,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access::Member, control_register::invalid, errors,
    file_turns, malware_scan,
};

/// The leading bytes of every ZIP archive, and so of every Word document.
const ZIP_SIGNATURE: &[u8] = b"PK\x03\x04";

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportPolicy {
    workspace_id: String,
    member_id: String,
    request_id: String,
    /// The file's name. Its extension says how it is read: `.md` or `.markdown` as UTF-8
    /// Markdown, `.docx` as a Word document.
    file_name: String,
    /// The file's bytes, base64-encoded (standard alphabet, padded).
    file_content: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportedPolicyResponse {
    access: Member,
    revision: PolicyRevision,
    /// How many pictures of a Word file its draft does not hold: one in a table, outside the file,
    /// of a kind that is not kept, too large, cut out or turned in a way that is not drawn, or one
    /// whose name no longer fits beside the text within the length of a policy.
    pictures_left_out: usize,
}

enum Format {
    Markdown,
    Word,
}

fn format(file_name: &str) -> Option<Format> {
    let (_, extension) = file_name.rsplit_once('.')?;
    match extension.to_ascii_lowercase().as_str() {
        "md" | "markdown" => Some(Format::Markdown),
        "docx" => Some(Format::Word),
        _ => None,
    }
}

fn type_not_allowed() -> AppError {
    AppError::new(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ErrorCode::DocumentTypeNotAllowed,
    )
}

/// The plain text of the document's first heading, if it has one with text.
fn first_heading(markdown: &str) -> Option<String> {
    let mut heading: Option<String> = None;
    for event in Parser::new_ext(markdown, Options::ENABLE_TABLES) {
        match event {
            Event::Start(Tag::Heading { .. }) => heading = Some(String::new()),
            Event::End(TagEnd::Heading(_)) => {
                let text = heading
                    .take()
                    .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "))
                    .unwrap_or_default();
                if !text.is_empty() {
                    return Some(text);
                }
            }
            Event::Text(text) | Event::Code(text) => {
                if let Some(heading) = heading.as_mut() {
                    heading.push_str(&text);
                }
            }
            Event::SoftBreak | Event::HardBreak => {
                if let Some(heading) = heading.as_mut() {
                    heading.push(' ');
                }
            }
            _ => {}
        }
    }
    None
}

/// The file name without folders or extension.
fn file_stem(file_name: &str) -> &str {
    let name = file_name.rsplit(['/', '\\']).next().unwrap_or(file_name);
    name.rsplit_once('.').map_or(name, |(stem, _)| stem)
}

/// The policy title: the first heading, else the file name, shortened to the longest title.
fn title(markdown: &str, file_name: &str) -> String {
    let title = first_heading(markdown).unwrap_or_else(|| {
        file_stem(file_name)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    });
    title
        .chars()
        .filter(|character| !character.is_control())
        .take(TITLE_MAX)
        .collect()
}

/// The file's text as policy Markdown: line endings made `\n` and characters a policy may not
/// hold left out.
fn content(format: &Format, bytes: &[u8]) -> Result<Taken, AppError> {
    let taken = match format {
        Format::Markdown => {
            let text = std::str::from_utf8(bytes).map_err(|_| type_not_allowed())?;
            Taken {
                markdown: text.strip_prefix('\u{feff}').unwrap_or(text).to_owned(),
                ..Taken::default()
            }
        }
        Format::Word => {
            if !bytes.starts_with(ZIP_SIGNATURE) {
                return Err(type_not_allowed());
            }
            docx::read(bytes).map_err(|error| match error {
                docx::DocxError::Invalid => AppError::unprocessable(ErrorCode::ArchiveInvalid),
                docx::DocxError::TooLarge => {
                    AppError::payload_too_large(ErrorCode::DocumentTooLarge)
                }
            })?
        }
    };
    let markdown = taken
        .markdown
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .chars()
        .filter(|character| allowed_content_char(*character))
        .collect();
    Ok(Taken { markdown, ..taken })
}

/// The draft a file becomes: its title, and its text as policy Markdown with its pictures.
fn draft(file_name: &str, bytes: &[u8]) -> Result<(String, Taken), AppError> {
    let file_name = file_name.trim();
    if file_name.is_empty() || file_name.chars().any(char::is_control) {
        return Err(invalid());
    }
    let format = format(file_name).ok_or_else(type_not_allowed)?;
    let mut taken = content(&format, bytes)?;
    let content = &taken.markdown;
    if content.trim().is_empty() {
        return Err(errors::invalid_code(ErrorCode::DocumentEmpty));
    }
    if content.chars().count() > CONTENT_MAX {
        return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
    }
    let title;
    (title, taken.markdown) = normalize(&self::title(content, file_name), content)?;
    Ok((title, taken))
}

#[utoipa::path(
    post, path="/api/program/policies/import", operation_id="importProgramPolicy",request_body=ImportPolicy,
    responses(
        (status=200,description="Original draft for an exact retry",body=ImportedPolicyResponse),
        (status=201,description="New policy draft with the file's text as Markdown, titled by its first heading or file name",body=ImportedPolicyResponse),
        (status=400,description="Invalid binding, file name or base64, or a file with no text (document_empty)",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=409,description="Request ID already used for a different file",body=ApiError),
        (status=413,description="The text is longer than a policy may be, or a part of the Word file unpacks past its limit (document_too_large)",body=ApiError),
        (status=415,description="Not a .md, .markdown or .docx file, Markdown that is not UTF-8, or a .docx that is not a ZIP archive (document_type_not_allowed)",body=ApiError),
        (status=422,description="A Word file that cannot be read (archive_invalid), or the malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable)",body=ApiError),
        (status=500,description="Policy could not be saved",body=ApiError),
        (status=503,description="Another Word file is being read (server_busy); try again shortly. Or the malware scanner did not answer (malware_scanner_unavailable)",body=ApiError)
    )
)]
pub async fn import(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ImportPolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<ImportedPolicyResponse>), AppError> {
    // The file is read on a blocking thread before the transaction that writes the draft opens,
    // so a slow file holds neither an async worker nor a database connection.
    let member = crate::access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let ImportPolicy {
        request_id,
        file_name,
        file_content,
        ..
    } = input;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(file_content.as_bytes())
        .map_err(|_| invalid())?;
    // The draft keeps the pictures of a Word file.
    malware_scan::check(&state.pool, &member, &file_name, &bytes).await?;
    let turn = match format(&file_name) {
        Some(Format::Word) => Some(file_turns::word_policy().await?),
        _ => None,
    };
    let (title, taken) = tokio::task::spawn_blocking(move || {
        let _turn = turn;
        draft(&file_name, &bytes)
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::DocumentUnavailable))??;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    crate::access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let (status, revision) = create_draft(
        &mut tx,
        &member,
        &request_id,
        (&title, &taken.markdown, None),
        None,
        None,
    )
    .await?;
    pictures::save(&mut tx, &member.workspace_id, &taken.pictures).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(ImportedPolicyResponse {
            access: member,
            revision,
            pictures_left_out: taken.pictures_left_out,
        }),
    ))
}
