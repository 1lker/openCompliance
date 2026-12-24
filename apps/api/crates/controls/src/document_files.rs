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

use chrono::{DateTime, NaiveDate, Utc};

use crate::{
    control_register::policies::pdf::{isolated, markdown},
    people::PersonRef,
};

/// The content type of a DOCX file.
pub const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

/// One document: its title, then blocks in reading order.
pub struct Document {
    pub title: String,
    pub blocks: Vec<Block>,
    /// What the PDF names at the foot of every page, before the page number.
    pub footer: Option<String>,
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
    let name = if person.display_name.trim().is_empty() {
        "Name not set"
    } else {
        &person.display_name
    };
    if person.active == Some(false) {
        format!("{} (left the workspace)", isolated(name))
    } else {
        name.to_owned()
    }
}
