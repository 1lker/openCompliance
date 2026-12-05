//! Decides from a file's name and leading bytes whether it really is an allowed type, so a
//! client label alone never decides what is stored and later saved on a reviewer's machine.

/// A media type the server can recognise from the file name and the leading bytes.
struct Format {
    media_type: &'static str,
    extensions: &'static [&'static str],
    matches: fn(&[u8]) -> bool,
}

const FORMATS: [Format; 5] = [
    Format {
        media_type: "application/pdf",
        extensions: &["pdf"],
        matches: |bytes| bytes.starts_with(b"%PDF-"),
    },
    Format {
        media_type: "image/png",
        extensions: &["png"],
        matches: |bytes| bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
    },
    Format {
        media_type: "image/jpeg",
        extensions: &["jpg", "jpeg"],
        matches: |bytes| bytes.starts_with(b"\xff\xd8\xff"),
    },
    Format {
        media_type: "text/plain",
        extensions: &["txt"],
        matches: plain_text,
    },
    Format {
        media_type: "text/csv",
        extensions: &["csv"],
        matches: plain_text,
    },
];

/// Leading markup that a browser treats as HTML, XML or SVG: the HTML and XML signatures of
/// the WHATWG MIME Sniffing standard, plus SVG, which can carry script.
const MARKUP_SIGNATURES: [&[u8]; 19] = [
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
    b"<!--",
    b"<?xml",
    b"<svg",
];

/// The media types whose names and bytes the server can verify.
pub(crate) fn verifiable_types() -> impl Iterator<Item = &'static str> {
    FORMATS.iter().map(|format| format.media_type)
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

/// UTF-8 text without NUL bytes that does not open with HTML, XML or SVG markup.
fn plain_text(bytes: &[u8]) -> bool {
    if bytes.contains(&0) || std::str::from_utf8(bytes).is_err() {
        return false;
    }
    let start = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let start = start.trim_ascii_start();
    !MARKUP_SIGNATURES.iter().any(|signature| {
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
            ("text/plain", b"<p>"),
            ("application/x-msdownload", b"MZ"),
        ] {
            assert!(!content_matches(media_type, bytes), "{media_type}");
        }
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
