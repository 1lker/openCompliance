//! An approved ISO/IEC 27001:2022 Statement of Applicability as a document people read: PDF or Word,
//! in the reader's language. It says only what the approved version holds. The titles, reasons and
//! linked controls stand as they were approved, in whatever language they were written.

use std::{collections::HashMap, sync::LazyLock};

use open_compliance_core::account_mail::fill;
use serde::Deserialize;

use super::{Iso27001SoaEntry, Iso27001SoaExport, routes::DEFAULT_SOA_TITLE};
use crate::{
    control_register::applicability_statements::ImplementationStatus,
    document_files::{
        Block, Column, ColumnWidth, Document,
        words::{self, ENGLISH, instant_in},
    },
};

/// Stands where the version holds nothing.
const NOTHING: &str = "\u{2014}";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SoaWords {
    /// The title of a version nobody gave a title of its own.
    title: String,
    organization: String,
    version: String,
    approved: String,
    no_independent_approver: String,
    approval_note: String,
    control: String,
    applies: String,
    yes: String,
    no: String,
    reason: String,
    status: String,
    linked_controls: String,
    applicable: String,
    excluded: String,
    implemented: String,
    in_progress: String,
    not_implemented: String,
    not_set: String,
    organizational: String,
    people: String,
    physical: String,
    technological: String,
    opinion: String,
    fingerprint: String,
    footer: String,
}

static WORDS: LazyLock<HashMap<String, SoaWords>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("document-words.json"))
        .expect("Statement of Applicability words")
});

/// The document of the approved `statement` of `organization`, in `language` when the app has it and
/// in English otherwise.
pub(super) fn document(
    statement: &Iso27001SoaExport,
    organization: Option<&str>,
    language: &str,
) -> Document {
    let language = words::language(language);
    let words = WORDS.get(language).unwrap_or(&WORDS[ENGLISH]);
    let version = &statement.version;
    let number = version.version_number.to_string();
    let mut blocks = Vec::new();
    if let Some(organization) = organization {
        blocks.push(field(&words.organization, organization.to_owned()));
    }
    blocks.push(field(&words.version, number.clone()));
    if let (Some(at), Some(by)) = (version.approved_at, &version.approved_by) {
        let mut approval = format!(
            "{}, {}",
            words::words(language).person(by),
            instant_in(language, at)
        );
        if version.single_operator {
            approval = format!("{approval}\n{}", words.no_independent_approver);
        }
        blocks.push(field(&words.approved, approval));
    }
    if let Some(note) = &version.approval_note {
        blocks.push(field(&words.approval_note, note.clone()));
    }
    blocks.push(Block::Note(words.opinion.clone()));
    blocks.push(totals(statement, words));
    for (domain, heading) in [
        ("A.5", &words.organizational),
        ("A.6", &words.people),
        ("A.7", &words.physical),
        ("A.8", &words.technological),
    ] {
        let rows: Vec<Vec<String>> = statement
            .entries
            .iter()
            .filter(|entry| entry.domain == domain)
            .map(|entry| row(entry, words))
            .collect();
        blocks.push(Block::Heading(heading.clone()));
        blocks.push(Block::Table {
            columns: vec![
                column(&words.control, ColumnWidth::Share(10)),
                column(&words.applies, ColumnWidth::Word),
                column(&words.reason, ColumnWidth::Share(11)),
                column(&words.status, ColumnWidth::Word),
                column(&words.linked_controls, ColumnWidth::Share(9)),
            ],
            rows,
        });
    }
    if let Some(digest) = &version.content_digest {
        blocks.push(Block::Note(fill(&words.fingerprint, &[("digest", digest)])));
    }
    Document {
        title: if version.title == DEFAULT_SOA_TITLE {
            words.title.clone()
        } else {
            version.title.clone()
        },
        blocks,
        footer: Some(fill(&words.footer, &[("version", &number)])),
        language,
    }
}

fn field(label: &str, value: String) -> Block {
    Block::Field {
        label: label.to_owned(),
        value,
    }
}

fn column(header: &str, width: ColumnWidth) -> Column {
    Column {
        header: header.to_owned(),
        width,
    }
}

/// How many controls apply, how many do not, and how far those that apply are.
fn totals(statement: &Iso27001SoaExport, words: &SoaWords) -> Block {
    let version = &statement.version;
    let not_set = version.applicable_count
        - version.implemented_count
        - version.in_progress_count
        - version.not_implemented_count;
    let mut counts = vec![
        (&words.applicable, version.applicable_count),
        (&words.excluded, version.excluded_count),
        (&words.implemented, version.implemented_count),
        (&words.in_progress, version.in_progress_count),
        (&words.not_implemented, version.not_implemented_count),
    ];
    if not_set > 0 {
        counts.push((&words.not_set, not_set));
    }
    Block::Table {
        rows: vec![counts.iter().map(|(_, count)| count.to_string()).collect()],
        columns: counts
            .iter()
            .map(|(label, _)| column(label, ColumnWidth::Share(1)))
            .collect(),
    }
}

fn row(entry: &Iso27001SoaEntry, words: &SoaWords) -> Vec<String> {
    let status = match entry.implementation_status {
        Some(ImplementationStatus::Implemented) => &words.implemented,
        Some(ImplementationStatus::InProgress) => &words.in_progress,
        Some(ImplementationStatus::NotImplemented) => &words.not_implemented,
        None if entry.applicable => &words.not_set,
        None => NOTHING,
    };
    vec![
        format!("{} {}", entry.annex_a_code, entry.annex_a_title),
        if entry.applicable {
            words.yes.clone()
        } else {
            words.no.clone()
        },
        entry
            .justification
            .as_deref()
            .map(str::trim)
            .filter(|reason| !reason.is_empty())
            .unwrap_or(NOTHING)
            .to_owned(),
        status.to_owned(),
        linked_controls(entry),
    ]
}

fn linked_controls(entry: &Iso27001SoaEntry) -> String {
    match entry.linked_controls.as_slice() {
        [] => NOTHING.to_owned(),
        [control] => control.control_title.clone(),
        controls => controls
            .iter()
            .map(|control| format!("\u{2022} {}", control.control_title))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}
