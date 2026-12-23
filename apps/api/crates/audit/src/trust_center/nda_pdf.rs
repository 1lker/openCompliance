//! The PDF record of an accepted set of confidentiality terms: who accepted which version of the
//! terms, when, on which grant, then the terms themselves. It is written once, when the terms are
//! accepted, and kept on the grant, so the organisation and the visitor hold the same document.
//!
//! The file is written as the other documents are (`document_files`), in the bundled faces. The
//! same input always gives the same bytes.

use std::io;

use chrono::{DateTime, SecondsFormat, Utc};
use open_compliance_controls::{
    control_register::policies::pdf::missing_characters,
    document_files::{self, Block, Document},
};
use open_compliance_core::canonical_json::sha256_hex;

/// Largest record a grant keeps, in bytes; the `nda_pdf` column of migration 0333 checks the same.
pub(crate) const RECORD_MAX_BYTES: usize = 256 * 1024;

/// What the record says in the place of a value it cannot show, which nobody can still change.
const CANNOT_SHOW: &str = "Written in characters this file cannot show";

/// What the record states.
pub(crate) struct NdaRecord<'a> {
    pub(crate) trust_center_title: &'a str,
    pub(crate) request_id: &'a str,
    pub(crate) requester_name: &'a str,
    pub(crate) requester_email: &'a str,
    pub(crate) organisation: &'a str,
    pub(crate) accepted_name: &'a str,
    pub(crate) accepted_at: DateTime<Utc>,
    pub(crate) nda_version: i32,
    pub(crate) nda_text: &'a str,
}

/// The file name the record downloads under.
pub(crate) fn file_name(request_id: &str) -> String {
    format!("confidentiality-terms-{request_id}.pdf")
}

/// Renders the record.
pub(crate) fn render(record: &NdaRecord<'_>) -> io::Result<Vec<u8>> {
    document_files::pdf::render(&document(record)?, None).map(|file| file.into_bytes())
}

fn is_shown(text: &str) -> io::Result<bool> {
    missing_characters(text)
        .map(|missing| missing.is_empty())
        .map_err(|_| io::Error::other("the bundled fonts could not be read"))
}

fn document(record: &NdaRecord<'_>) -> io::Result<Document> {
    let accepted_at = record
        .accepted_at
        .to_rfc3339_opts(SecondsFormat::Secs, true)
        .replace('T', " ")
        .replace('Z', " UTC");
    let mut blocks = Vec::new();
    for (label, value) in [
        ("Trust Center", record.trust_center_title),
        ("Accepted by", record.accepted_name),
        ("Requested by", record.requester_name),
        ("Email", record.requester_email),
        ("Organisation", record.organisation),
        ("Accepted at", &accepted_at),
        ("Terms version", &record.nda_version.to_string()),
        ("Terms SHA-256", &sha256_hex(record.nda_text.as_bytes())),
        ("Access request", record.request_id),
    ] {
        let shown = if is_shown(value)? { value } else { CANNOT_SHOW };
        blocks.push(Block::Field {
            label: label.to_owned(),
            value: shown.to_owned(),
        });
    }
    blocks.push(Block::Heading("Terms".to_owned()));
    if !is_shown(record.nda_text)? {
        blocks.push(Block::Note(
            "This file cannot show some characters of the terms and prints a mark in their place. \
             The SHA-256 above is of the terms as they were shown when they were accepted."
                .to_owned(),
        ));
    }
    blocks.push(Block::Paragraph(record.nda_text.to_owned()));
    Ok(Document {
        title: "Confidentiality terms accepted".to_owned(),
        blocks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn the_record_states_who_accepted_which_terms_in_any_script_it_can_show() {
        let terms = "Section (a) applies.\n本契約の条項を遵守します。";
        let bytes = render(&NdaRecord {
            trust_center_title: "Northwind Trust Center",
            request_id: "0123456789abcdef0123456789abcdef",
            requester_name: "Şule Öğüt",
            requester_email: "sule@example.com",
            organisation: "நிறுவனம்",
            accepted_name: "山田 花子 สมชาย",
            accepted_at: Utc.with_ymd_and_hms(2026, 12, 16, 9, 30, 0).unwrap(),
            nda_version: 3,
            nda_text: terms,
        })
        .unwrap();
        let text = lopdf::Document::load_mem(&bytes)
            .unwrap()
            .extract_text(&[1])
            .unwrap();
        for stated in [
            "Şule Öğüt",
            "山田 花子 สมชาย",
            CANNOT_SHOW,
            "2026-12-16 09:30:00 UTC",
            &sha256_hex(terms.as_bytes()),
            "Section (a) applies.",
            "本契約の条項を遵守します。",
        ] {
            assert!(text.contains(stated), "{stated} in {text}");
        }
    }
}
