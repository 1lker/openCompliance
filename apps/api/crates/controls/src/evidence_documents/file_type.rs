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

pub(crate) const PPTX: &str =
    "application/vnd.openxmlformats-officedocument.presentationml.presentation";
pub(crate) const DOCX: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
pub(crate) const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
pub(crate) const MP4: &str = "video/mp4";

const FORMATS: [Format; 9] = [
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
pub(crate) fn name_matches(media_type: &str, file_name: &str) -> bool {
    let Some((_, extension)) = file_name.rsplit_once('.') else {
        return false;
    };
    let extension = extension.to_ascii_lowercase();
    format(media_type).is_some_and(|format| format.extensions.contains(&extension.as_str()))
}

/// True when the contents match the media type.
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
    use std::io::{Cursor, Write};

    use super::*;

    fn package(parts: &[(&str, &[u8])], compress: bool) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default().compression_method(if compress {
            zip::CompressionMethod::Deflated
        } else {
            zip::CompressionMethod::Stored
        });
        for (name, bytes) in parts {
            zip.start_file(*name, options).unwrap();
            zip.write_all(bytes).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn signatures_and_names_decide_the_type() {
        use crate::pdf_guard::{LoadError, check_static};
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R /Outlines 4 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
            "<< /Type /Outlines /First 5 0 R /Last 6 0 R /Count 2 >>",
            "<< /Title (First) /Parent 4 0 R /Next 6 0 R /Dest [3 0 R /Fit] >>",
            "<< /Title (Second) /Parent 4 0 R /Prev 5 0 R /Dest [3 0 R /Fit] >>",
        ];
        let mut body = String::from("%PDF-1.4\n% trailer << /Prev 0\n");
        let mut table = String::from("xref\n0 7\n0000000000 65535 f \n");
        for (index, object) in objects.iter().enumerate() {
            table.push_str(&format!("{:010} 00000 n \n", body.len()));
            body.push_str(&format!("{} 0 obj\n{object}\nendobj\n", index + 1));
        }
        let document = |entry: &str, offset: usize| {
            format!(
                "{body}{table}trailer\n<< /Root 1 0 R /Size 7 {entry} >>\nstartxref\n{offset}\n%%EOF\n"
            )
        };
        let bookmarked = document("", body.len());
        check_static(bookmarked.as_bytes(), bookmarked.len()).unwrap();
        // The last table is valid in both cases. Only the earlier trailer differs.
        let revision = |base: &str| {
            format!(
                "{base}% trailer << /Prev 0\nxref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 7 /Prev {} >>\nstartxref\n{}\n%%EOF\n",
                body.len(),
                base.len() + "% trailer << /Prev 0\n".len()
            )
        };
        let updated = revision(&bookmarked);
        check_static(updated.as_bytes(), updated.len()).unwrap();
        let invalid_previous = revision(&document("/Prev 0", body.len()));
        assert!(check_static(invalid_previous.as_bytes(), invalid_previous.len()).is_err());
        for (entry, offset) in [
            ("/Prev 0", body.len()),
            ("/Pr#65v 0", body.len()),
            ("/XRefStm 0", body.len()),
            ("/XRef#53tm 0", body.len()),
            ("", 0),
            ("/Encr#79pt 1 0 R", body.len()),
        ] {
            let pdf = document(entry, offset);
            assert!(matches!(
                check_static(pdf.as_bytes(), pdf.len()),
                Err(LoadError::Encrypted | LoadError::Unsupported)
            ));
        }

        let exported = crate::document_files::docx::render(
            &crate::document_files::Document {
                title: "Evidence".into(),
                blocks: vec![],
            },
            None,
        )
        .unwrap();
        assert!(content_matches(DOCX, &exported));
        for (media, ext, main, main_type) in [
            (
                DOCX,
                "docx",
                "word/document.xml",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
            ),
            (
                PPTX,
                "pptx",
                "ppt/presentation.xml",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
            ),
            (
                XLSX,
                "xlsx",
                "xl/workbook.xml",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
            ),
        ] {
            let types = format!(
                r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/{main}" ContentType="{main_type}"/></Types>"#
            );
            let good = package(
                &[
                    ("[Content_Types].xml", types.as_bytes()),
                    (main, b"<root/>"),
                ],
                true,
            );
            assert!(name_matches(media, &format!("file.{ext}")));
            assert!(content_matches(media, &good), "{ext}");
            let relation = |kind: &str, target: &str, mode: &str| {
                format!(
                    r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{kind}" Target="{target}" {mode}/></Relationships>"#
                )
            };
            let hyperlink =
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink";
            let package_with_rel = |xml: &str| {
                package(
                    &[
                        ("[Content_Types].xml", types.as_bytes()),
                        (main, b"<root/>"),
                        ("word/_rels/document.xml.rels", xml.as_bytes()),
                    ],
                    true,
                )
            };
            assert!(content_matches(
                media,
                &package_with_rel(&relation(
                    hyperlink,
                    "https://example.invalid/?a=1&amp;b=2",
                    "TargetMode=\"External\""
                ))
            ));
            assert!(content_matches(
                media,
                &package_with_rel(&relation(
                    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles",
                    "styles.xml",
                    ""
                ))
            ));
            let template = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate";
            let path_missing = "http://schemas.microsoft.com/office/2006/relationships/xlExternalLinkPath/xlPathMissing";
            for (kind, target) in [
                (template, r"file:///C:\Templates\Report.dotx"),
                (path_missing, "Prototype%20Protection"),
            ] {
                let xml = relation(kind, target, "TargetMode=\"External\"");
                assert!(content_matches(media, &package_with_rel(&xml)), "{target}");
            }
            // Packages written by .NET type the main part through its extension.
            let by_extension = types.replace(
                &format!("<Override PartName=\"/{main}\""),
                "<Default Extension=\"xml\"",
            );
            let overridden = by_extension.replace(
                "</Types>",
                &format!("<Override PartName=\"/{main}\" ContentType=\"text/xml\"/></Types>"),
            );
            let declared_twice = by_extension.replace(
                "</Types>",
                &format!("<Default Extension=\"XML\" ContentType=\"{main_type}\"/></Types>"),
            );
            for (xml, accepted) in [
                (&by_extension, true),
                (&overridden, false),
                (&declared_twice, false),
            ] {
                let file = package(
                    &[("[Content_Types].xml", xml.as_bytes()), (main, b"<root/>")],
                    true,
                );
                assert_eq!(content_matches(media, &file), accepted);
            }
            for xml in [
                relation(
                    template,
                    "file://server/share/a.dotm",
                    "TargetMode=\"External\"",
                ),
                relation(
                    template,
                    "file:////server/share/a.dotm",
                    "TargetMode=\"External\"",
                ),
                relation(template, "file:///C:a.dotm", "TargetMode=\"External\""),
                relation(
                    path_missing,
                    "https://example.invalid/a.xlsx",
                    "TargetMode=\"External\"",
                ),
                relation(
                    path_missing,
                    r"\\server\share\a.xlsx",
                    "TargetMode=\"External\"",
                ),
                relation(
                    path_missing,
                    "%5C%5Cserver%5Cshare%5Ca.xlsx",
                    "TargetMode=\"External\"",
                ),
                relation(path_missing, "%252F%252Fserver", "TargetMode=\"External\""),
                relation(
                    "http://schemas.microsoft.com/office/2006/relationships/vbaProject",
                    "other.bin",
                    "",
                ),
                relation(
                    template,
                    "https://example.invalid/a.dotm",
                    "TargetMode=\"External\"",
                ),
                relation(
                    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject",
                    "mhtml:https://example.invalid/x",
                    "TargetMode=\"External\"",
                ),
                relation(hyperlink, "https://example.invalid/x", ""),
                relation(
                    hyperlink,
                    "https://example.invalid/x",
                    "TargetMode=\"external\"",
                ),
                "<Relationships>broken".to_owned(),
            ] {
                assert!(!content_matches(media, &package_with_rel(&xml)));
            }
            let active_type = types.replace("</Types>", "<Default Extension=\"bin\" ContentType=\"application/vnd.ms-office.activeX\"/></Types>");
            assert!(!content_matches(
                media,
                &package(
                    &[
                        ("[Content_Types].xml", active_type.as_bytes()),
                        (main, b"<root/>")
                    ],
                    false
                )
            ));
            assert!(!content_matches(
                media,
                &package(
                    &[
                        ("[Content_Types].xml", types.as_bytes()),
                        (main, b"<root/>"),
                        ("word/activeX/activeX1.xml", b"control")
                    ],
                    false
                )
            ));
            let mut trailing = good.clone();
            trailing.extend_from_slice(b"<html>");
            assert!(!content_matches(media, &trailing));
            let mut prepended = b"PK\x03\x04dummy header<html>".to_vec();
            prepended.extend_from_slice(&good);
            assert!(!content_matches(media, &prepended));
            let mut exact_duplicate = package(
                &[
                    ("[Content_Types].xml", types.as_bytes()),
                    ("[Content_Tyqes].xml", types.as_bytes()),
                    (main, b"<root/>"),
                ],
                false,
            );
            for i in (0..exact_duplicate.len() - 4).rev() {
                if &exact_duplicate[i..i + 4] == b"Tyqe" {
                    exact_duplicate[i + 2] = b'p';
                }
            }
            assert!(!content_matches(media, &exact_duplicate));
            let mut overlap = zip::ZipWriter::new(Cursor::new(Vec::new()));
            let opts = zip::write::SimpleFileOptions::default();
            overlap.start_file("[Content_Types].xml", opts).unwrap();
            overlap.write_all(types.as_bytes()).unwrap();
            overlap.start_file(main, opts).unwrap();
            overlap.write_all(b"<root/>").unwrap();
            overlap.shallow_copy_file(main, "copy.xml").unwrap();
            assert!(!content_matches(
                media,
                &overlap.finish().unwrap().into_inner()
            ));
            if media == XLSX {
                let limits = super::super::settings::DocumentLimits::default()
                    .for_questionnaire(1024 * 1024);
                assert!(
                    super::super::verify_import_file(&limits, "questionnaire.xlsx", &good).is_ok()
                );
                assert!(
                    super::super::verify_import_file(
                        &limits,
                        "questionnaire.xlsx",
                        b"PK\x03\x04[Content_Types].xml xl/"
                    )
                    .is_err()
                );
            }
            assert!(!content_matches(
                media,
                b"PK\x03\x04 [Content_Types].xml word/ ppt/ xl/"
            ));
            assert!(!content_matches(media, &good[..good.len() - 8]));
            assert!(!content_matches(
                media,
                &package(&[("[Content_Types].xml", types.as_bytes())], false)
            ));
            let macro_file = package(
                &[
                    ("[Content_Types].xml", types.as_bytes()),
                    (main, b"<root/>"),
                    ("nested/VbaProject.bin", b"macro"),
                ],
                true,
            );
            assert!(!content_matches(media, &macro_file));
            let macro_type =
                types.replace(main_type, "application/vnd.ms-office.macroEnabled.main+xml");
            assert!(!content_matches(
                media,
                &package(
                    &[
                        ("[Content_Types].xml", macro_type.as_bytes()),
                        (main, b"<root/>")
                    ],
                    false
                )
            ));
            let spoofed = types.replace(main_type, "application/octet-stream");
            assert!(!content_matches(
                media,
                &package(
                    &[
                        ("[Content_Types].xml", spoofed.as_bytes()),
                        (main, b"<root/>")
                    ],
                    false
                )
            ));
            let wrong_namespace = types.replace("<Override ", "<Override xmlns=\"urn:other\" ");
            assert!(!content_matches(
                media,
                &package(
                    &[
                        ("[Content_Types].xml", wrong_namespace.as_bytes()),
                        (main, b"<root/>")
                    ],
                    false
                )
            ));
            let hidden_macro = types.replace("</Types>", "<Default Extension=\"bin\" ContentType=\"application/vnd.ms-office.vbaProject\"/></Types>");
            assert!(!content_matches(
                media,
                &package(
                    &[
                        ("[Content_Types].xml", hidden_macro.as_bytes()),
                        (main, b"<root/>")
                    ],
                    false
                )
            ));
            let macro_sheet = types.replace("</Types>", "<Override PartName=\"/xl/macrosheets/sheet1.xml\" ContentType=\"application/vnd.ms-excel.macrosheet+xml\"/></Types>");
            assert!(!content_matches(
                media,
                &package(
                    &[
                        ("[Content_Types].xml", macro_sheet.as_bytes()),
                        (main, b"<root/>")
                    ],
                    false
                )
            ));
            let duplicate = package(
                &[
                    ("[Content_Types].xml", types.as_bytes()),
                    (main, b"<root/>"),
                    ("../evil", b"x"),
                ],
                false,
            );
            assert!(!content_matches(media, &duplicate));
            let alternate_case = main.to_ascii_uppercase();
            let duplicate = package(
                &[
                    ("[Content_Types].xml", types.as_bytes()),
                    (main, b"<root/>"),
                    (&alternate_case, b"<root/>"),
                ],
                false,
            );
            assert!(!content_matches(media, &duplicate));
            let expanded = vec![b'0'; 1024 * 1024];
            assert!(!content_matches(
                media,
                &package(
                    &[
                        ("[Content_Types].xml", types.as_bytes()),
                        (main, b"<root/>"),
                        ("bomb", &expanded)
                    ],
                    true
                )
            ));
            for macro_ext in ["docm", "pptm", "xlsm"] {
                assert!(!name_matches(media, &format!("file.{macro_ext}")));
            }
        }
        let mut many = Vec::new();
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let types = r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
        for (name, contents) in [
            ("[Content_Types].xml", types.as_bytes()),
            ("word/document.xml", &b"<root/>"[..]),
        ] {
            writer
                .start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            writer.write_all(contents).unwrap();
        }
        for index in 0..1999 {
            writer
                .start_file(
                    format!("part-{index}"),
                    zip::write::SimpleFileOptions::default(),
                )
                .unwrap();
            writer.write_all(b"x").unwrap();
        }
        many.extend(writer.finish().unwrap().into_inner());
        assert!(!content_matches(DOCX, &many));
        // Large but moderately compressible entries exercise the expanded-byte limits without
        // the ratio guard being the reason for refusal.
        let mut random = 0x62_73_98_1du32;
        let pattern: Vec<u8> = (0..8192)
            .map(|_| {
                random ^= random << 13;
                random ^= random >> 17;
                random ^= random << 5;
                random as u8
            })
            .collect();
        let block: Vec<u8> = pattern
            .iter()
            .copied()
            .cycle()
            .take(33 * 1024 * 1024)
            .collect();
        let large = |count: usize, length: usize| {
            let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
            let options = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, contents) in [
                ("[Content_Types].xml", types.as_bytes()),
                ("word/document.xml", &b"<root/>"[..]),
            ] {
                writer.start_file(name, options).unwrap();
                writer.write_all(contents).unwrap();
            }
            for i in 0..count {
                writer
                    .start_file(format!("word/media/part-{i}"), options)
                    .unwrap();
                writer.write_all(&block[..length]).unwrap();
            }
            writer.finish().unwrap().into_inner()
        };
        assert!(content_matches(DOCX, &large(3, 25 * 1024 * 1024)));
        assert!(!content_matches(DOCX, &large(4, 25 * 1024 * 1024)));
        assert!(!content_matches(DOCX, &large(1, 33 * 1024 * 1024)));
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
}
