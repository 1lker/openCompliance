//! Decides from a file's name and contents whether it really is an allowed type, so a
//! client label alone never decides what is stored and later saved on a reviewer's machine.

mod office;

/// A media type the server can recognise from the file name and contents.
struct Format {
    media_type: &'static str,
    extensions: &'static [&'static str],
    matches: fn(&[u8]) -> bool,
    /// Whether an operator may allow it for evidence documents.
    evidence: bool,
}

pub const PDF: &str = "application/pdf";
pub const PPTX: &str = "application/vnd.openxmlformats-officedocument.presentationml.presentation";
pub const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
pub const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
pub const MP4: &str = "video/mp4";

const FORMATS: [Format; 9] = [
    Format {
        media_type: PDF,
        extensions: &["pdf"],
        matches: |bytes| bytes.starts_with(b"%PDF-"),
        evidence: true,
    },
    Format {
        media_type: "image/png",
        extensions: &["png"],
        matches: |bytes| bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        evidence: true,
    },
    Format {
        media_type: "image/jpeg",
        extensions: &["jpg", "jpeg"],
        matches: |bytes| bytes.starts_with(b"\xff\xd8\xff"),
        evidence: true,
    },
    Format {
        media_type: "text/plain",
        extensions: &["txt"],
        matches: plain_text,
        evidence: true,
    },
    Format {
        media_type: "text/csv",
        extensions: &["csv"],
        matches: plain_text,
        evidence: true,
    },
    Format {
        media_type: PPTX,
        extensions: &["pptx"],
        matches: |bytes| {
            office::valid(
                bytes,
                "ppt/presentation.xml",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
            )
        },
        evidence: true,
    },
    Format {
        media_type: DOCX,
        extensions: &["docx"],
        matches: |bytes| {
            office::valid(
                bytes,
                "word/document.xml",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
            )
        },
        evidence: true,
    },
    Format {
        media_type: XLSX,
        extensions: &["xlsx"],
        matches: |bytes| {
            office::valid(
                bytes,
                "xl/workbook.xml",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
            )
        },
        evidence: true,
    },
    Format {
        media_type: MP4,
        extensions: &["mp4"],
        matches: |bytes| bytes.len() >= 12 && &bytes[4..8] == b"ftyp",
        evidence: false,
    },
];

/// Leading HTML/SVG tag names that require a tag-terminating delimiter (ASCII whitespace, `>`,
/// `/`, or end of input) immediately after the tag name: every tag-terminated HTML pattern in the
/// WHATWG MIME Sniffing standard (§7.1, `sniff-scriptable`), plus `<svg`, which can carry script.
const TAG_TERMINATED_MARKUP_SIGNATURES: [&[u8]; 17] = [
    b"<!doctype html",
    b"<html",
    b"<head",
    b"<script",
    b"<iframe",
    b"<h1",
    b"<div",
    b"<font",
    b"<table",
    b"<a",
    b"<style",
    b"<title",
    b"<b",
    b"<body",
    b"<br",
    b"<p",
    b"<svg",
];

/// Leading markup prefixes that count as HTML or XML regardless of the byte immediately following
/// them: HTML comments (`<!--`) and XML prologs/processing instructions (`<?xml`, WHATWG §7.1).
const UNTERMINATED_MARKUP_PREFIXES: [&[u8]; 2] = [b"<!--", b"<?xml"];

/// The media types whose names and bytes the server can verify, and that evidence documents may
/// allow.
pub(crate) fn verifiable_types() -> impl Iterator<Item = &'static str> {
    FORMATS
        .iter()
        .filter(|format| format.evidence)
        .map(|format| format.media_type)
}

/// True when the file name carries an extension of the media type as its last extension.
pub fn name_matches(media_type: &str, file_name: &str) -> bool {
    let Some((_, extension)) = file_name.rsplit_once('.') else {
        return false;
    };
    let extension = extension.to_ascii_lowercase();
    format(media_type).is_some_and(|format| format.extensions.contains(&extension.as_str()))
}

/// True when the contents match the media type.
pub fn content_matches(media_type: &str, bytes: &[u8]) -> bool {
    format(media_type).is_some_and(|format| (format.matches)(bytes))
}

/// Control characters and Unicode bidirectional controls, which can make a name such as
/// `invoice<U+202E>fdp.exe` display as `invoiceexe.pdf`.
pub(crate) fn unsafe_name_character(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

fn format(media_type: &str) -> Option<&'static Format> {
    FORMATS
        .iter()
        .find(|format| format.media_type == media_type)
}

/// UTF-8 text without NUL bytes that does not open with HTML, XML or SVG markup.
fn plain_text(bytes: &[u8]) -> bool {
    if bytes.contains(&0) || std::str::from_utf8(bytes).is_err() {
        return false;
    }
    let start = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let start = start.trim_ascii_start();
    if UNTERMINATED_MARKUP_PREFIXES.iter().any(|prefix| {
        start.len() >= prefix.len() && start[..prefix.len()].eq_ignore_ascii_case(prefix)
    }) {
        return false;
    }
    !TAG_TERMINATED_MARKUP_SIGNATURES.iter().any(|signature| {
        start.len() >= signature.len()
            && start[..signature.len()].eq_ignore_ascii_case(signature)
            && start
                .get(signature.len())
                .is_none_or(|next| next.is_ascii_whitespace() || b">/".contains(next))
    })
}
