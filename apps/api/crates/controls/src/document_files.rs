//! Downloadable documents, as PDF and as DOCX, built from one outline of headings, labelled fields
//! and paragraphs. Exports build a [`Document`] and never write either format themselves, so this
//! module is the one place to move to a shared document writer.
//!
//! The PDF uses the standard Helvetica fonts, which every PDF reader has, so nothing is embedded.
//! Their encoding covers Western European text: a letter outside it is written as its base letter
//! where it has one, otherwise as `?`. The DOCX keeps every character.

pub mod docx;
pub mod pdf;

/// One document: its title, then blocks in reading order.
pub struct Document {
    pub title: String,
    pub blocks: Vec<Block>,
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
    /// Supporting text, smaller and lighter than body text.
    Note(String),
}

/// Characters XML 1.0 and a PDF text line can hold: control characters other than tab and line
/// breaks are left out.
fn printable(c: char) -> bool {
    !c.is_control() || matches!(c, '\t' | '\n' | '\r')
}
