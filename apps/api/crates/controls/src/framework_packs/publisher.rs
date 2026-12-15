//! Packs read from a publisher's own, unmodified file when an operator imports it: the BSI C5
//! machine-readable archive and the VDA ISA workbook. Both are licensed CC BY-ND 4.0, which lets
//! an operator use them in their own workspace but does not let this project ship them, so the
//! repository holds only these readers and the content stays in the workspace that imported it.

mod archive;
mod bsi_c5;
#[cfg(any(test, feature = "test-support"))]
pub mod fixtures;
mod vda_isa;
pub(crate) mod xlsx;
mod yaml;

use serde::Deserialize;
use utoipa::ToSchema;

use super::format::{self, PackFile, PackProblem, ProblemCode, TITLE_MAX, ValidPack};
use crate::limits::TEXT_MAX;

/// Whose file an import reads.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Publisher {
    /// BSI C5, from the BSI's machine-readable ZIP archive of YAML files.
    BsiC5,
    /// VDA ISA, from the ENX/VDA Excel workbook.
    VdaIsa,
}

/// Reads `bytes` as `publisher`'s file. A problem names, in `field`, the part of the file that
/// could not be read.
pub(crate) fn parse(publisher: Publisher, bytes: Vec<u8>) -> Result<ValidPack, Vec<PackProblem>> {
    let file = match publisher {
        Publisher::BsiC5 => bsi_c5::read(bytes),
        Publisher::VdaIsa => vda_isa::read(bytes),
    }
    .map_err(|part| vec![unreadable(part)])?;
    format::validate(file, None)
}

fn unreadable(part: &str) -> PackProblem {
    PackProblem::new(ProblemCode::UnreadablePublisherFile, None, None).in_field(part)
}

/// `text` on one line: runs of whitespace, line breaks included, become one space, and invisible
/// format characters (zero-width spaces and joiners, word joiners, byte-order marks, soft
/// hyphens) are dropped.
fn one_line(text: &str) -> String {
    let visible: String = text
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{200b}'..='\u{200d}' | '\u{2060}' | '\u{feff}' | '\u{ad}'
            )
        })
        .collect();
    visible.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `text` on one line, cut to fit `maximum` characters with `marker` appended when it is cut.
/// A cut falls at the last sentence end, or failing that the last space, before the limit.
fn fit(text: &str, maximum: usize, marker: &str) -> String {
    let text = one_line(text);
    if text.chars().count() <= maximum {
        return text;
    }
    let room = maximum - marker.chars().count();
    let head: String = text.chars().take(room).collect();
    let cut = head
        .rfind(". ")
        .map(|index| index + 1)
        .filter(|index| *index > room / 2)
        .or_else(|| head.rfind(' '))
        .unwrap_or(head.len());
    format!("{}{marker}", head[..cut].trim_end())
}

fn title(text: &str) -> String {
    fit(text, TITLE_MAX, "…")
}

fn description(text: &str) -> Option<String> {
    let text = fit(text, TEXT_MAX, " […]");
    (!text.is_empty()).then_some(text)
}

fn note(text: &str) -> String {
    fit(text, TEXT_MAX, " […]")
}

/// A pack file with the fields every publisher pack shares.
fn pack(
    framework: &str,
    name: &str,
    edition: String,
    source_edition: String,
    source_note: String,
    licence_note: String,
    requirements: Vec<format::RequirementEntry>,
) -> PackFile {
    PackFile {
        format_version: format::LATEST_FORMAT_VERSION,
        framework: framework.to_owned(),
        name: name.to_owned(),
        edition,
        source_edition: Some(source_edition),
        source_note: note(&source_note),
        licence_note: note(&licence_note),
        legacy_framework: None,
        required_policies: None,
        requirements,
    }
}

fn requirement(
    identifier: String,
    title_text: &str,
    parent: Option<String>,
    description_text: &str,
    section: bool,
) -> format::RequirementEntry {
    format::RequirementEntry {
        identifier,
        title: title(title_text),
        parent,
        description: description(description_text),
        section: section.then_some(true),
        details: format::RequirementDetails::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_text_is_cut_at_a_sentence_or_word_and_marked() {
        assert_eq!(one_line(" a\n\n b\tc "), "a b c");
        assert_eq!(fit("short", 10, "…"), "short");
        assert_eq!(fit("One two. Three four five", 16, " […]"), "One two. […]");
        assert_eq!(fit("alpha beta gamma delta", 15, "…"), "alpha beta…");
        let cut = title(&"word ".repeat(100));
        assert!(cut.chars().count() <= TITLE_MAX && cut.ends_with('…'));
    }
}
