//! The PDF record of an accepted set of confidentiality terms: who accepted which version of the
//! terms, when, on which grant, then the terms themselves. It is written once, when the terms are
//! accepted, and kept on the grant, so the organisation and the visitor hold the same document.
//!
//! The file is plain PDF 1.4 with the two standard Helvetica fonts, which every reader has, so the
//! server needs no font files and no PDF library. The same input always gives the same bytes.

use chrono::{DateTime, SecondsFormat, Utc};
use sha2::{Digest, Sha256};

/// Largest record a grant keeps, in bytes; the `nda_pdf` column of migration 0323 checks the same.
pub(crate) const RECORD_MAX_BYTES: usize = 256 * 1024;

/// A4 in points.
const PAGE_WIDTH: f32 = 595.0;
const PAGE_HEIGHT: f32 = 842.0;
const MARGIN: f32 = 56.0;
const BODY_SIZE: f32 = 10.0;
const TITLE_SIZE: f32 = 16.0;
const LINE_HEIGHT: f32 = 14.0;
const FOOTER_SIZE: f32 = 8.0;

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

#[derive(Clone, Copy)]
enum Font {
    Regular,
    Bold,
}

struct Line {
    font: Font,
    size: f32,
    text: String,
    /// Extra space above the line, in points.
    gap: f32,
}

/// Renders the record.
pub(crate) fn render(record: &NdaRecord<'_>) -> Vec<u8> {
    let digest = Sha256::digest(record.nda_text.as_bytes());
    let digest_hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let width = PAGE_WIDTH - 2.0 * MARGIN;

    let mut lines = vec![Line {
        font: Font::Bold,
        size: TITLE_SIZE,
        text: "Confidentiality terms accepted".to_owned(),
        gap: 0.0,
    }];
    let facts = [
        ("Trust Center", record.trust_center_title.to_owned()),
        ("Accepted by", record.accepted_name.to_owned()),
        (
            "Requested by",
            format!("{} <{}>", record.requester_name, record.requester_email),
        ),
        ("Organisation", record.organisation.to_owned()),
        (
            "Accepted at",
            record
                .accepted_at
                .to_rfc3339_opts(SecondsFormat::Secs, true)
                .replace('T', " ")
                .replace('Z', " UTC"),
        ),
        ("Terms version", record.nda_version.to_string()),
        ("Terms SHA-256", digest_hex),
        ("Access request", record.request_id.to_owned()),
    ];
    for (index, (label, value)) in facts.iter().enumerate() {
        for (line_index, text) in wrap(&format!("{label}: {value}"), BODY_SIZE, width)
            .into_iter()
            .enumerate()
        {
            lines.push(Line {
                font: Font::Regular,
                size: BODY_SIZE,
                text,
                gap: if index == 0 && line_index == 0 {
                    12.0
                } else {
                    0.0
                },
            });
        }
    }
    lines.push(Line {
        font: Font::Bold,
        size: BODY_SIZE + 2.0,
        text: "Terms".to_owned(),
        gap: 14.0,
    });
    for paragraph in record.nda_text.split('\n') {
        let paragraph = paragraph.trim_end_matches('\r');
        if paragraph.trim().is_empty() {
            lines.push(Line {
                font: Font::Regular,
                size: BODY_SIZE,
                text: String::new(),
                gap: 0.0,
            });
            continue;
        }
        for text in wrap(paragraph, BODY_SIZE, width) {
            lines.push(Line {
                font: Font::Regular,
                size: BODY_SIZE,
                text,
                gap: 0.0,
            });
        }
    }

    let pages = paginate(lines);
    let footer = format!(
        "{} - confidentiality terms accepted on access request {}",
        record.trust_center_title, record.request_id
    );
    assemble(&pages, &footer)
}

fn paginate(lines: Vec<Line>) -> Vec<Vec<(Line, f32)>> {
    let top = PAGE_HEIGHT - MARGIN;
    let bottom = MARGIN + 2.0 * LINE_HEIGHT;
    let mut pages = Vec::new();
    let mut page = Vec::new();
    let mut y = top;
    for line in lines {
        let step = line.gap + LINE_HEIGHT.max(line.size + 4.0);
        if y - step < bottom && !page.is_empty() {
            pages.push(std::mem::take(&mut page));
            y = top;
        }
        y -= if page.is_empty() { line.size } else { step };
        page.push((line, y));
    }
    if !page.is_empty() || pages.is_empty() {
        pages.push(page);
    }
    pages
}

fn assemble(pages: &[Vec<(Line, f32)>], footer: &str) -> Vec<u8> {
    // Objects: 1 catalog, 2 page tree, 3 regular font, 4 bold font, then a page and its content
    // stream for each page.
    let page_count = pages.len();
    let mut objects: Vec<Vec<u8>> = Vec::with_capacity(4 + 2 * page_count);
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    let kids: Vec<String> = (0..page_count)
        .map(|index| format!("{} 0 R", 5 + 2 * index))
        .collect();
    objects.push(
        format!(
            "<< /Type /Pages /Kids [{}] /Count {page_count} >>",
            kids.join(" ")
        )
        .into_bytes(),
    );
    objects.push(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    objects.push(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
            .to_vec(),
    );
    for (index, page) in pages.iter().enumerate() {
        let content_id = 6 + 2 * index;
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] \
                 /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>"
            )
            .into_bytes(),
        );
        let mut stream = Vec::new();
        for (line, y) in page {
            if line.text.is_empty() {
                continue;
            }
            let font = match line.font {
                Font::Regular => "F1",
                Font::Bold => "F2",
            };
            stream.extend_from_slice(
                format!("BT /{font} {} Tf {MARGIN} {y:.1} Td (", line.size).as_bytes(),
            );
            stream.extend_from_slice(&pdf_string(&line.text));
            stream.extend_from_slice(b") Tj ET\n");
        }
        let footer_line = format!("{footer} - page {} of {page_count}", index + 1);
        let footer_text = wrap(&footer_line, FOOTER_SIZE, PAGE_WIDTH - 2.0 * MARGIN)
            .into_iter()
            .next()
            .unwrap_or_default();
        stream.extend_from_slice(
            format!("BT /F1 {FOOTER_SIZE} Tf {MARGIN} {:.1} Td (", MARGIN - 20.0).as_bytes(),
        );
        stream.extend_from_slice(&pdf_string(&footer_text));
        stream.extend_from_slice(b") Tj ET\n");
        let mut object = format!("<< /Length {} >>\nstream\n", stream.len()).into_bytes();
        object.extend_from_slice(&stream);
        object.extend_from_slice(b"endstream");
        objects.push(object);
    }

    let mut out = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (index, object) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        out.extend_from_slice(object);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
    );
    for offset in offsets {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// The WinAnsi byte for `c`: Latin-1 as it is, a few common punctuation marks, the Turkish
/// letters the encoding lacks folded to their base letter, anything else a question mark.
fn win_ansi(c: char) -> u8 {
    match c {
        ' '..='~' => c as u8,
        '\u{a0}'..='\u{ff}' => c as u32 as u8,
        '\t' => b' ',
        '\u{20ac}' => 0x80,
        '\u{2018}' => 0x91,
        '\u{2019}' => 0x92,
        '\u{201c}' => 0x93,
        '\u{201d}' => 0x94,
        '\u{2022}' => 0x95,
        '\u{2013}' => 0x96,
        '\u{2014}' => 0x97,
        '\u{2026}' => 0x85,
        '\u{15f}' => b's',
        '\u{15e}' => b'S',
        '\u{11f}' => b'g',
        '\u{11e}' => b'G',
        '\u{131}' => b'i',
        '\u{130}' => b'I',
        _ => b'?',
    }
}

/// Helvetica advance widths (thousandths of the font size) for ASCII 32 to 126.
const HELVETICA: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

/// Width of `c` in points at `size`; bold text is measured a little wide so it never overflows.
fn char_width(c: char, size: f32) -> f32 {
    let byte = win_ansi(c);
    let units = match byte {
        32..=126 => HELVETICA[usize::from(byte - 32)],
        0xc0..=0xdf => 722,
        _ => 611,
    };
    f32::from(units) * size * 1.06 / 1000.0
}

/// Breaks `text` into lines no wider than `width` points, at spaces where it can and inside a
/// word only when the word alone is too wide.
fn wrap(text: &str, size: f32, width: f32) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut line_width = 0.0;
    let space = char_width(' ', size);
    for word in text.split(' ') {
        let word_width: f32 = word.chars().map(|c| char_width(c, size)).sum();
        let needed = if line.is_empty() {
            word_width
        } else {
            line_width + space + word_width
        };
        if needed <= width {
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
            line_width = needed;
            continue;
        }
        if !line.is_empty() {
            lines.push(std::mem::take(&mut line));
            line_width = 0.0;
        }
        for c in word.chars() {
            let w = char_width(c, size);
            if line_width + w > width && !line.is_empty() {
                lines.push(std::mem::take(&mut line));
                line_width = 0.0;
            }
            line.push(c);
            line_width += w;
        }
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

/// The bytes of a PDF literal string: WinAnsi, with the delimiters escaped and every byte
/// outside printable ASCII written in octal, so the content stream stays ASCII.
fn pdf_string(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        match win_ansi(c) {
            b'(' => out.extend_from_slice(b"\\("),
            b')' => out.extend_from_slice(b"\\)"),
            b'\\' => out.extend_from_slice(b"\\\\"),
            byte @ 32..=126 => out.push(byte),
            byte => out.extend_from_slice(format!("\\{byte:03o}").as_bytes()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn record(text: &str) -> Vec<u8> {
        render(&NdaRecord {
            trust_center_title: "Northwind Trust Center",
            request_id: "0123456789abcdef0123456789abcdef",
            requester_name: "Ada Lovelace",
            requester_email: "ada@example.com",
            organisation: "Analytical (Engines) Ltd",
            accepted_name: "Ada Lovelace",
            accepted_at: Utc.with_ymd_and_hms(2026, 12, 16, 9, 30, 0).unwrap(),
            nda_version: 3,
            nda_text: text,
        })
    }

    fn page_count(pdf: &[u8]) -> usize {
        String::from_utf8_lossy(pdf).matches("/Type /Page ").count()
    }

    #[test]
    fn the_record_is_a_well_formed_pdf_whose_cross_reference_points_at_each_object() {
        let pdf = record("Keep what you read confidential.\n\nDo not share it.");
        assert!(pdf.starts_with(b"%PDF-1.4\n"));
        assert!(pdf.ends_with(b"%%EOF\n"));
        let text = String::from_utf8_lossy(&pdf);
        let startxref: usize = text
            .rsplit("startxref\n")
            .next()
            .and_then(|tail| tail.lines().next())
            .and_then(|value| value.parse().ok())
            .unwrap();
        assert!(pdf[startxref..].starts_with(b"xref\n"));
        let entries: Vec<usize> = std::str::from_utf8(&pdf[startxref..])
            .unwrap()
            .lines()
            .skip(3)
            .take_while(|line| line.ends_with(" n "))
            .map(|line| line[..10].parse().unwrap())
            .collect();
        assert_eq!(entries.len(), 6);
        for (index, offset) in entries.iter().enumerate() {
            assert!(pdf[*offset..].starts_with(format!("{} 0 obj\n", index + 1).as_bytes()));
        }
        assert_eq!(page_count(&pdf), 1);
    }

    #[test]
    fn the_record_states_who_accepted_which_terms_with_delimiters_escaped() {
        let pdf = record("Section (a) applies.");
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.contains("(Accepted by: Ada Lovelace) Tj"));
        assert!(text.contains("(Organisation: Analytical \\(Engines\\) Ltd) Tj"));
        assert!(text.contains("(Terms version: 3) Tj"));
        assert!(text.contains("(Accepted at: 2026-12-16 09:30:00 UTC) Tj"));
        let digest: String = Sha256::digest("Section (a) applies.".as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert!(text.contains(&format!("(Terms SHA-256: {digest}) Tj")));
        assert!(text.contains("(Section \\(a\\) applies.) Tj"));
    }

    #[test]
    fn the_longest_terms_and_names_fit_the_stored_record() {
        use crate::limits::{EMAIL_MAX, TITLE_MAX};
        let long = "ü".repeat(TITLE_MAX);
        let email = format!(
            "{}@example.com",
            "a".repeat(EMAIL_MAX - "@example.com".len())
        );
        let max = crate::trust_center::NDA_TEXT_MAX;
        for text in [
            "ü".repeat(max),
            "\n".repeat(max),
            "ü\n".repeat(max / 2),
            "(".repeat(max),
            "ü ".repeat(max / 2),
        ] {
            let pdf = render(&NdaRecord {
                trust_center_title: &long,
                request_id: "0123456789abcdef0123456789abcdef",
                requester_name: &long,
                requester_email: &email,
                organisation: &long,
                accepted_name: &long,
                accepted_at: Utc.with_ymd_and_hms(2026, 12, 16, 9, 30, 0).unwrap(),
                nda_version: i32::MAX,
                nda_text: &text,
            });
            assert!(
                pdf.len() <= RECORD_MAX_BYTES,
                "{} bytes for {:?}",
                pdf.len(),
                text.chars().take(4).collect::<String>()
            );
        }
    }

    #[test]
    fn the_same_acceptance_always_renders_the_same_bytes() {
        assert_eq!(record("Same terms."), record("Same terms."));
    }

    #[test]
    fn long_terms_run_onto_more_pages_and_no_line_is_wider_than_the_page() {
        let paragraph = "The recipient keeps every document confidential and uses it only to assess the provider. ".repeat(12);
        let terms = vec![paragraph; 12].join("\n");
        let pdf = record(&terms);
        assert!(page_count(&pdf) > 1);
        for line in wrap(&terms, BODY_SIZE, PAGE_WIDTH - 2.0 * MARGIN) {
            let width: f32 = line.chars().map(|c| char_width(c, BODY_SIZE)).sum();
            assert!(width <= PAGE_WIDTH - 2.0 * MARGIN);
        }
        let word = "x".repeat(400);
        assert!(wrap(&word, BODY_SIZE, PAGE_WIDTH - 2.0 * MARGIN).len() > 1);
    }

    #[test]
    fn letters_outside_the_encoding_stay_readable() {
        assert_eq!(pdf_string("Şükrü Işık"), b"S\\374kr\\374 Isik".to_vec());
        assert_eq!(
            pdf_string("Zoë – “ok”"),
            b"Zo\\353 \\226 \\223ok\\224".to_vec()
        );
        assert_eq!(pdf_string("日本"), b"??".to_vec());
    }
}
