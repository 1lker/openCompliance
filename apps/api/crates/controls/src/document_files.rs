//! Downloadable documents, as PDF and as DOCX, built from one outline of headings, labelled fields
//! and paragraphs. Exports build a [`Document`] and never write either format themselves, so this
//! module is the one place to move to a shared document writer.
//!
//! The PDF is written by the policy PDF writer, which embeds the subset of its bundled faces a
//! file uses, so every character they carry (Latin, Cyrillic, Greek, Vietnamese, Chinese, Japanese
//! and Korean) prints as written; the common arrows and check marks they lack print as plain text.
//! Any other character prints as U+FFFD and is reported with the file. The DOCX keeps every
//! character.

pub mod docx;
pub mod pdf;
pub mod words;

use chrono::{DateTime, NaiveDate, Utc};

use crate::{control_register::policies::pdf::markdown, people::PersonRef};

/// The content type of a DOCX file.
pub const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

/// One document: its title, then blocks in reading order.
pub struct Document {
    pub title: String,
    pub blocks: Vec<Block>,
    /// What the PDF names at the foot of every page, before the page number.
    pub footer: Option<String>,
    /// The language the document is written in: `words::ENGLISH`, or one `words::language` gave.
    pub language: &'static str,
}

/// How wide a column of a [`Block::Table`] is.
#[derive(Clone, Copy)]
pub enum ColumnWidth {
    /// As wide as its longest word.
    Word,
    /// This share of the width the other columns leave.
    Share(u8),
}

/// One column of a [`Block::Table`].
pub struct Column {
    pub header: String,
    pub width: ColumnWidth,
}

pub enum Block {
    /// A section heading.
    Heading(String),
    /// A heading inside a section, such as one record's title.
    Subheading(String),
    /// A labelled value: the label, then the value as body text.
    Field { label: String, value: String },
    /// Body text. Its line breaks are kept.
    Paragraph(String),
    /// Text a person wrote as Markdown, read as the screens show it: headings, lists, emphasis,
    /// tables and line breaks.
    Markdown(String),
    /// A table of plain text whose column widths do not follow the length of its texts, so one long
    /// text leaves room for the other columns. Line breaks in a cell are kept.
    Table {
        columns: Vec<Column>,
        rows: Vec<Vec<String>>,
    },
    /// Supporting text, smaller and lighter than body text.
    Note(String),
}

/// The blocks of a [`Block::Markdown`] text.
fn markdown_blocks(text: &str) -> Vec<markdown::Block> {
    let text: String = text
        .replace("\r\n", "\n")
        .chars()
        .filter(|c| printable(*c))
        .collect();
    markdown::blocks(&text)
}

/// Characters XML 1.0 and a PDF text line can hold: control characters other than tab and line
/// breaks are left out.
fn printable(c: char) -> bool {
    !c.is_control() || matches!(c, '\t' | '\n' | '\r')
}

/// A date as documents print it.
#[must_use]
pub fn day(date: NaiveDate) -> String {
    date.format("%-d %b %Y").to_string()
}

/// A moment as documents print it, in UTC.
#[must_use]
pub fn instant(at: DateTime<Utc>) -> String {
    at.format("%-d %b %Y, %H:%M UTC").to_string()
}

/// A person's display name, with a note when they left the workspace.
#[must_use]
pub fn person_name(person: &PersonRef) -> String {
    words::words(words::ENGLISH).person(person)
}
