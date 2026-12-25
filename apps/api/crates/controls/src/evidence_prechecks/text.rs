//! The text of an uploaded file, in the order a reader meets it, with the place each part stands.
//! A file is untrusted, so it is parsed only in a child process with no environment and with the
//! memory and time limits of [`pdf_process`].

use lopdf::{Document, LoadOptions};
use quick_xml::{Reader, events::Event};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use utoipa::ToSchema;

use open_compliance_core::evidence_store::MAX_OBJECT_BYTES;
use open_compliance_parsers::evidence_documents::file_type::{DOCX, PPTX, XLSX};

use super::judge::shown;
use crate::{
    framework_packs::publisher::{
        archive::Archive,
        xlsx::{Workbook, relation_targets},
        xml,
    },
    pdf_guard,
    pdf_process::{self, Unstampable},
};

/// The argument that runs the API's program as one read of a file's text.
pub const TEXT_COMMAND: &str = "read-evidence-text";
/// Most characters of a file the model is sent, about 10,000 words. It bounds what one check costs.
pub(super) const TEXT_CHARS: usize = 40_000;
/// Most pages of a PDF read for their text.
const PDF_PAGES: u32 = 200;
/// Most bytes one page's content may inflate to.
const PDF_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// The longest name Excel gives a sheet.
const SHEET_NAME_CHARS: usize = 31;

/// Where a part of the text stands in its file.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[schema(as = PrecheckPlace)]
pub enum Place {
    /// A page of a PDF.
    Page { number: u32 },
    /// A slide of a presentation.
    Slide { number: u32 },
    /// A row of a spreadsheet.
    Row { sheet: String, number: u32 },
    /// A paragraph with text in a Word document, counted from its start.
    Paragraph { number: u32 },
    /// The header or footer of a Word document.
    Margin,
    /// A line of a text or CSV file.
    Line { number: u32 },
}

#[derive(Debug, Deserialize, Serialize)]
pub(super) struct Part {
    pub(super) place: Place,
    pub(super) text: String,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub(super) struct FileText {
    pub(super) parts: Vec<Part>,
    /// Whether some of the file was left out: past the limit, or a page without readable text.
    pub(super) is_partial: bool,
}

impl FileText {
    /// Adds a part, cut to what still fits. False once nothing more fits.
    fn push(&mut self, place: Place, text: &str, room: &mut usize) -> bool {
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        if text.is_empty() {
            return true;
        }
        let length = text.chars().count();
        if *room == 0 {
            self.is_partial = true;
            return false;
        }
        let kept: String = text.chars().take(*room).collect();
        self.is_partial |= length > *room;
        *room = room.saturating_sub(length);
        self.parts.push(Part { place, text: kept });
        true
    }
}

/// One file is read at a time, whatever the number of models that are asked, so that reading takes no
/// slot that a person's download waits for.
static READING: Semaphore = Semaphore::const_new(1);

/// Why a file has no text to read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NoText {
    /// A picture, or a file whose pages are pictures.
    Picture,
    /// The file is encrypted, damaged or past the limits.
    Unreadable,
    /// The server could not finish reading it now, which says nothing about the file.
    NotNow,
}

/// The text of a stored file, read in a child process.
pub(super) async fn read(content_type: &str, bytes: Vec<u8>) -> Result<FileText, NoText> {
    if content_type.starts_with("image/") {
        return Err(NoText::Picture);
    }
    if content_type == "application/pdf" {
        pdf_guard::check_header(&bytes, MAX_OBJECT_BYTES).map_err(|_| NoText::Unreadable)?;
    }
    let _turn = READING.acquire().await.map_err(|_| NoText::NotNow)?;
    let reply = pdf_process::run(TEXT_COMMAND, content_type, &bytes)
        .await
        .map_err(|reason| match reason {
            Unstampable::InsufficientMemory | Unstampable::Stopped => NoText::NotNow,
            _ => NoText::Unreadable,
        })?;
    let text: FileText = serde_json::from_slice(&reply).map_err(|_| NoText::Unreadable)?;
    if text.parts.is_empty() {
        return Err(NoText::Picture);
    }
    Ok(text)
}

/// CLI entry only. The shared command installs its limits before it reads any input.
pub fn text_command() -> i32 {
    pdf_process::run_command(process)
}

fn process(bytes: &[u8], content_type: &str) -> Result<Vec<u8>, Unstampable> {
    let text = extract(bytes, content_type).ok_or(Unstampable::Unreadable)?;
    serde_json::to_vec(&text).map_err(|_| Unstampable::Unreadable)
}

pub(super) fn extract(bytes: &[u8], content_type: &str) -> Option<FileText> {
    match content_type {
        "application/pdf" => pdf(bytes),
        "text/plain" | "text/csv" => Some(lines(&String::from_utf8_lossy(bytes))),
        DOCX => docx(bytes),
        PPTX => pptx(bytes),
        XLSX => xlsx(bytes),
        _ => None,
    }
}

fn lines(content: &str) -> FileText {
    let mut text = FileText::default();
    let mut room = TEXT_CHARS;
    for (number, line) in (1..).zip(content.trim_start_matches('\u{feff}').lines()) {
        if !text.push(Place::Line { number }, line, &mut room) {
            break;
        }
    }
    text
}

fn pdf(bytes: &[u8]) -> Option<FileText> {
    let options = LoadOptions::with_max_decompressed_size(MAX_OBJECT_BYTES);
    let document = Document::load_mem_with_options(bytes, options).ok()?;
    if document.is_encrypted() || document.was_encrypted() {
        return None;
    }
    let mut text = FileText::default();
    let mut room = TEXT_CHARS;
    for number in document.get_pages().into_keys() {
        if number > PDF_PAGES {
            text.is_partial = true;
            break;
        }
        let page = document
            .extract_text_with_limit(&[number], PDF_PAGE_BYTES)
            .unwrap_or_default();
        // A scanned page, or one whose letters have no known meaning, is said to be unread.
        if !page.chars().any(char::is_alphanumeric) {
            text.is_partial = true;
            continue;
        }
        if !text.push(Place::Page { number }, &page, &mut room) {
            break;
        }
    }
    Some(text)
}

/// The text of each paragraph (`p`) of a Word or PowerPoint part.
fn paragraphs(content: &str) -> Option<Vec<String>> {
    let mut reader = Reader::from_str(content);
    let mut found = Vec::new();
    let mut current = String::new();
    let mut in_text = false;
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) if element.local_name().as_ref() == "t" => in_text = true,
            Event::Start(element) | Event::Empty(element)
                if matches!(element.local_name().as_ref(), "tab" | "br" | "cr") =>
            {
                current.push(' ');
            }
            Event::End(element) => match element.local_name().as_ref() {
                "t" => in_text = false,
                "p" => found.push(std::mem::take(&mut current)),
                _ => {}
            },
            Event::Text(content) if in_text => current.push_str(&content.xml10_content()),
            Event::CData(content) if in_text => current.push_str(&content),
            Event::GeneralRef(entity) if in_text => current.extend(xml::reference(&entity)),
            Event::Eof => return Some(found),
            _ => {}
        }
    }
}

fn docx(bytes: &[u8]) -> Option<FileText> {
    let mut archive = Archive::open(bytes.to_vec())?;
    let mut text = FileText::default();
    let mut room = TEXT_CHARS;
    // The date and the version of a policy often stand in its margins only.
    let margins: Vec<String> = archive
        .names()
        .into_iter()
        .filter(|name| name.starts_with("word/header") || name.starts_with("word/footer"))
        .collect();
    for name in margins {
        let content = archive.text(&name).and_then(|part| paragraphs(&part))?;
        text.push(Place::Margin, &content.join(" "), &mut room);
    }
    let body = paragraphs(&archive.text("word/document.xml")?)?;
    let written = body.iter().filter(|line| !line.trim().is_empty());
    for (number, line) in (1..).zip(written) {
        if !text.push(Place::Paragraph { number }, line, &mut room) {
            break;
        }
    }
    Some(text)
}

/// The paths of the slides, in the order they are shown.
fn slide_paths(archive: &mut Archive) -> Option<Vec<String>> {
    let targets = relation_targets(&archive.text("ppt/_rels/presentation.xml.rels")?)?;
    let presentation = archive.text("ppt/presentation.xml")?;
    let mut reader = Reader::from_str(&presentation);
    let mut paths = Vec::new();
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) | Event::Empty(element)
                if element.local_name().as_ref() == "sldId" =>
            {
                // The element has an `id` of its own beside the relationship's `r:id`.
                let relation = element
                    .attributes()
                    .flatten()
                    .find(|attribute| attribute.key.as_ref().ends_with(":id"))
                    .map(|attribute| attribute.value.to_string());
                if let Some(target) = relation.and_then(|id| targets.get(&id)) {
                    paths.push(match target.strip_prefix('/') {
                        Some(absolute) => absolute.to_owned(),
                        None => format!("ppt/{target}"),
                    });
                }
            }
            Event::Eof => return Some(paths),
            _ => {}
        }
    }
}

fn pptx(bytes: &[u8]) -> Option<FileText> {
    let mut archive = Archive::open(bytes.to_vec())?;
    let mut text = FileText::default();
    let mut room = TEXT_CHARS;
    for (number, path) in (1..).zip(slide_paths(&mut archive)?) {
        let slide = paragraphs(&archive.text(&path)?)?.join(" ");
        if slide.trim().is_empty() {
            text.is_partial = true;
        } else if !text.push(Place::Slide { number }, &slide, &mut room) {
            break;
        }
    }
    Some(text)
}

fn xlsx(bytes: &[u8]) -> Option<FileText> {
    let mut workbook = Workbook::open(bytes.to_vec())?;
    workbook.show_numbers();
    let sheets: Vec<String> = workbook.sheet_names().map(str::to_owned).collect();
    let mut text = FileText::default();
    let mut room = TEXT_CHARS;
    for sheet in sheets {
        let Some(cells) = workbook.cells(sheet.trim()) else {
            text.is_partial = true;
            continue;
        };
        let name: String = shown(&sheet).chars().take(SHEET_NAME_CHARS).collect();
        for (number, row) in cells {
            let row = row.into_values().collect::<Vec<_>>().join(" | ");
            let place = Place::Row {
                sheet: name.clone(),
                number,
            };
            if !text.push(place, &row, &mut room) {
                return Some(text);
            }
        }
    }
    text.is_partial |= workbook.is_cut();
    Some(text)
}
