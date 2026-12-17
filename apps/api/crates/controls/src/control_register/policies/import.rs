//! Importing existing policies: a Markdown or Word file becomes a new policy draft with the file's
//! text as Markdown, titled by its first heading or else by its file name.

mod docx;

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use base64::Engine;
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use serde::Deserialize;
use utoipa::ToSchema;

use super::{
    CONTENT_MAX, PolicyRevisionResponse, TITLE_MAX, allowed_content_char, bind_actor, create_draft,
    normalize,
};
use crate::{ApiError, AppError, AppState, ErrorCode, control_register::invalid, errors};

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
fn content(format: &Format, bytes: &[u8]) -> Result<String, AppError> {
    let markdown = match format {
        Format::Markdown => {
            let text = std::str::from_utf8(bytes).map_err(|_| type_not_allowed())?;
            text.strip_prefix('\u{feff}').unwrap_or(text).to_owned()
        }
        Format::Word => {
            if !bytes.starts_with(ZIP_SIGNATURE) {
                return Err(type_not_allowed());
            }
            docx::markdown(bytes).map_err(|error| match error {
                docx::DocxError::Invalid => AppError::unprocessable(ErrorCode::ArchiveInvalid),
                docx::DocxError::TooLarge => {
                    AppError::payload_too_large(ErrorCode::DocumentTooLarge)
                }
            })?
        }
    };
    Ok(markdown
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .chars()
        .filter(|character| allowed_content_char(*character))
        .collect())
}

/// The draft a file becomes: its title and its text as policy Markdown.
fn draft(file_name: &str, file_content: &str) -> Result<(String, String), AppError> {
    let file_name = file_name.trim();
    if file_name.is_empty() || file_name.chars().any(char::is_control) {
        return Err(invalid());
    }
    let format = format(file_name).ok_or_else(type_not_allowed)?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(file_content.as_bytes())
        .map_err(|_| invalid())?;
    let content = content(&format, &bytes)?;
    if content.trim().is_empty() {
        return Err(errors::invalid_code(ErrorCode::DocumentEmpty));
    }
    if content.chars().count() > CONTENT_MAX {
        return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
    }
    normalize(&title(&content, file_name), &content)
}

#[utoipa::path(
    post, path="/api/program/policies/import", operation_id="importProgramPolicy",request_body=ImportPolicy,
    responses(
        (status=200,description="Original draft for an exact retry",body=PolicyRevisionResponse),
        (status=201,description="New policy draft with the file's text as Markdown, titled by its first heading or file name",body=PolicyRevisionResponse),
        (status=400,description="Invalid binding, file name or base64, or a file with no text (document_empty)",body=ApiError),
        (status=401,description="Sign-in required",body=ApiError),
        (status=403,description="Origin or actor binding refused",body=ApiError),
        (status=409,description="Request ID already used for a different file",body=ApiError),
        (status=413,description="The text is longer than a policy may be, or a part of the Word file unpacks past the request limit (document_too_large)",body=ApiError),
        (status=415,description="Not a .md, .markdown or .docx file, Markdown that is not UTF-8, or a .docx that is not a ZIP archive (document_type_not_allowed)",body=ApiError),
        (status=422,description="A Word file that cannot be read (archive_invalid)",body=ApiError),
        (status=500,description="Policy could not be saved",body=ApiError)
    )
)]
pub async fn import(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ImportPolicy>, JsonRejection>,
) -> Result<(StatusCode, Json<PolicyRevisionResponse>), AppError> {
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
    let (title, content) = tokio::task::spawn_blocking(move || draft(&file_name, &file_content))
        .await
        .map_err(|_| AppError::internal(ErrorCode::DocumentUnavailable))??;
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    crate::access::require_same_member(&mut tx, &state, &headers, &member).await?;
    let (status, revision) =
        create_draft(&mut tx, &member, &request_id, &title, &content, None, None).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(PolicyRevisionResponse {
            access: member,
            revision,
        }),
    ))
}

/// Test helper: a Word document of plain paragraphs; a paragraph with a heading level is a
/// heading of that level.
#[cfg(any(test, feature = "test-support"))]
pub fn word_document(paragraphs: &[(Option<u8>, &str)]) -> Vec<u8> {
    use std::io::Write;

    let body: String = paragraphs
        .iter()
        .map(|(level, text)| {
            let outline = level.map_or_else(String::new, |level| {
                format!("<w:pPr><w:outlineLvl w:val=\"{}\"/></w:pPr>", level - 1)
            });
            format!("<w:p>{outline}<w:r><w:t xml:space=\"preserve\">{text}</w:t></w:r></w:p>")
        })
        .collect();
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    writer.start_file("word/document.xml", options).unwrap();
    write!(
        writer,
        "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>{body}</w:body></w:document>"
    )
    .unwrap();
    writer.finish().unwrap().into_inner()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_title_is_the_first_heading_else_the_file_name() {
        assert_eq!(
            title(
                "Intro line\n\n## Access *control*  policy\n\n# Later\n",
                "x.md"
            ),
            "Access control policy"
        );
        assert_eq!(
            title("No heading here.\n", "C:\\Policies\\Bilgi güvenliği.docx"),
            "Bilgi güvenliği"
        );
        assert_eq!(title("Text", "folder/plain name.md"), "plain name");
        let long = "a".repeat(TITLE_MAX + 20);
        assert_eq!(
            title(&format!("# {long}\n"), "x.md").chars().count(),
            TITLE_MAX
        );
    }

    #[test]
    fn markdown_files_keep_their_text_and_lose_only_characters_a_policy_cannot_hold() {
        let text = content(
            &Format::Markdown,
            "\u{feff}# T\r\n\r\nLine\u{0007} one\ttab\r\n".as_bytes(),
        )
        .expect("content");
        assert_eq!(text, "# T\n\nLine one\ttab\n");
        assert!(content(&Format::Markdown, &[0xff, 0xfe, 0x00]).is_err());
    }

    #[test]
    fn only_markdown_and_word_files_are_read() {
        assert!(matches!(format("Policy.MD"), Some(Format::Markdown)));
        assert!(matches!(format("policy.markdown"), Some(Format::Markdown)));
        assert!(matches!(format("policy.docx"), Some(Format::Word)));
        assert!(format("policy.pdf").is_none());
        assert!(format("policy.doc").is_none());
        assert!(format("policy").is_none());
        let refused = content(&Format::Word, b"# not a zip").unwrap_err();
        assert_eq!(refused.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let word = content(
            &Format::Word,
            &word_document(&[(Some(2), "Erişim kontrolü"), (None, "Zugriff für Prüfer.")]),
        )
        .expect("word");
        assert_eq!(word, "## Erişim kontrolü\n\nZugriff für Prüfer.");
        let broken = content(&Format::Word, b"PK\x03\x04 truncated").unwrap_err();
        assert_eq!(broken.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
}
