//! Decides from a file's name and leading bytes whether it really is an allowed type, so a
//! client label alone never decides what is stored and later saved on a reviewer's machine.

/// A media type the server can recognise from the file name and the leading bytes.
struct Format {
    media_type: &'static str,
    extensions: &'static [&'static str],
    matches: fn(&[u8]) -> bool,
    /// Whether an operator may allow it for evidence documents. Slides, Word documents and
    /// videos are accepted only as training material.
    evidence: bool,
}

pub(crate) const PPTX: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.presentation";
pub(crate) const DOCX: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
pub(crate) const MP4: &str = "video/mp4";

const FORMATS: [Format; 8] = [
    Format {
        media_type: "application/pdf",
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
        matches: |bytes| office_package(bytes, b"ppt/"),
        evidence: false,
    },
    Format {
        media_type: DOCX,
        extensions: &["docx"],
        matches: |bytes| office_package(bytes, b"word/"),
        evidence: false,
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
pub(crate) fn name_matches(media_type: &str, file_name: &str) -> bool {
    let Some((_, extension)) = file_name.rsplit_once('.') else {
        return false;
    };
    let extension = extension.to_ascii_lowercase();
    format(media_type).is_some_and(|format| format.extensions.contains(&extension.as_str()))
}

/// True when the leading bytes carry the signature of the media type.
pub(crate) fn content_matches(media_type: &str, bytes: &[u8]) -> bool {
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

/// An Office Open XML package (a ZIP archive with `[Content_Types].xml`) that holds a part under
/// `folder`, such as `ppt/` for slides or `word/` for a document. ZIP local headers carry each
/// part name in plain bytes.
fn office_package(bytes: &[u8], folder: &[u8]) -> bool {
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
    bytes.starts_with(b"PK\x03\x04") && contains(b"[Content_Types].xml") && contains(folder)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_and_names_decide_the_type() {
        assert!(content_matches("application/pdf", b"%PDF-1.7 body"));
        assert!(content_matches("image/png", b"\x89PNG\r\n\x1a\nIHDR"));
        assert!(content_matches("image/jpeg", b"\xff\xd8\xff\xe0JFIF"));
        assert!(content_matches(
            "text/csv",
            "name,owner\nAccess review,Priya Shah\n".as_bytes()
        ));
        assert!(content_matches(
            "text/plain",
            "\u{feff}Café notes <b>".as_bytes()
        ));
        for (media_type, bytes) in [
            ("application/pdf", &b"MZ\x90\x00 executable"[..]),
            ("image/png", b"%PDF-1.7"),
            ("image/jpeg", b"\x89PNG\r\n\x1a\n"),
            ("text/plain", b"text with a \0 byte"),
            ("text/csv", b"\xff\xfe not utf-8"),
            ("text/plain", b"<!DOCTYPE html><script>alert(1)</script>"),
            ("text/plain", b"\xef\xbb\xbf  \n<HTML>"),
            ("text/plain", b"<script\n>alert(1)</script>"),
            ("text/plain", b"<svg onload=alert(1)>"),
            ("text/plain", b"<?xml version=\"1.0\"?>"),
            (
                "text/plain",
                b"<?xml-stylesheet type=\"text/xsl\" href=\"evil.xsl\"?>",
            ),
            ("text/plain", b"<?xml?>"),
            ("text/plain", b"<!--x--><script>alert(1)</script>"),
            ("text/csv", b"<!--x--><script>alert(1)</script>"),
            (
                "text/plain",
                b"\xef\xbb\xbf  \n<!--x--><script>alert(1)</script>",
            ),
            ("text/plain", b"<!--"),
            ("text/plain", b"<p>"),
            ("application/x-msdownload", b"MZ"),
        ] {
            assert!(!content_matches(media_type, bytes), "{media_type}");
        }
        assert!(content_matches(
            "text/plain",
            b"Notes about <!-- comments in prose"
        ));
        assert!(content_matches(
            "text/plain",
            b"<apple> is not an anchor tag"
        ));
        assert!(name_matches("application/pdf", "access review.PDF"));
        assert!(name_matches("image/jpeg", "badge.jpeg"));
        for (media_type, name) in [
            ("application/pdf", "invoice.pdf.exe"),
            ("application/pdf", "invoice"),
            ("text/plain", "report.html"),
            ("text/csv", "data.csv.js"),
            ("image/svg+xml", "logo.svg"),
        ] {
            assert!(!name_matches(media_type, name), "{name}");
        }
    }

    #[test]
    fn training_formats_are_recognised_and_never_offered_for_evidence() {
        let slides = b"PK\x03\x04....[Content_Types].xml....ppt/presentation.xml";
        let document = b"PK\x03\x04....[Content_Types].xml....word/document.xml";
        assert!(content_matches(PPTX, slides));
        assert!(content_matches(DOCX, document));
        assert!(!content_matches(PPTX, document));
        assert!(!content_matches(DOCX, slides));
        assert!(!content_matches(
            PPTX,
            b"PK\x03\x04ppt/ without content types"
        ));
        assert!(content_matches(MP4, b"\x00\x00\x00\x18ftypmp42\x00\x00"));
        assert!(!content_matches(MP4, b"%PDF-1.7 body"));
        assert!(name_matches(PPTX, "Awareness 2027.PPTX"));
        assert!(name_matches(MP4, "phishing.mp4"));
        assert!(!name_matches(MP4, "phishing.mp4.exe"));
        for media_type in [PPTX, DOCX, MP4] {
            assert!(verifiable_types().all(|allowed| allowed != media_type));
        }
    }

    #[test]
    fn control_and_bidirectional_characters_are_unsafe_in_names() {
        for character in [
            '\u{0}', '\u{7}', '\u{7f}', '\u{202E}', '\u{2066}', '\u{2069}', '\u{200F}',
        ] {
            assert!(unsafe_name_character(character), "{character:?}");
        }
        for character in ['a', ' ', 'é', '\u{4E2D}'] {
            assert!(!unsafe_name_character(character), "{character:?}");
        }
    }
}
