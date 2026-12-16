//! The line a grant download stamps on every page of a PDF: who the file was shared with, when,
//! and through which Trust Center, so a copy that travels further still names its grant.
//!
//! The stored file is untrusted input. A file lopdf cannot read, and an encrypted one, whose
//! protection a rewrite would drop, is served as stored, as is every file that is not a PDF.

use std::{collections::HashSet, sync::Arc};

use chrono::{DateTime, Utc};
use lopdf::{
    Dictionary, Document, Encoding, Object, ObjectId, Stream,
    content::{Content, Operation},
    dictionary,
};

use super::MAX_WATERMARK_BYTES;

const PDF_MEDIA_TYPE: &str = "application/pdf";
const PDF_MAGIC: &[u8] = b"%PDF-";
/// Size of the line, in points.
const FONT_SIZE: f32 = 8.0;
/// Distance of the line from the bottom and left edges of the page as displayed, in points.
const MARGIN: f32 = 36.0;
/// Fill of the line, from 0 (black) to 1 (white), so that it stays light.
const GRAY: f32 = 0.5;
/// The line's font resource on a page is this name and the first free number.
const FONT_NAME: &str = "Watermark";

/// Why a PDF was served as stored.
#[derive(Debug, PartialEq, Eq)]
enum Unstamped {
    TooLarge,
    Encrypted,
    Unreadable,
}

impl Unstamped {
    fn reason(&self) -> &'static str {
        match self {
            Self::TooLarge => "larger than the watermark limit",
            Self::Encrypted => "encrypted",
            Self::Unreadable => "unreadable",
        }
    }
}

/// The line stamped on a PDF that `email` downloads through `title` at `at`.
pub(super) fn line(email: &str, title: &str, at: DateTime<Utc>) -> String {
    format!(
        "Shared with {email} on {} via {title}",
        at.format("%-d %B %Y")
    )
}

/// The bytes a grant download serves: a PDF with `line` on every page, any other file as stored.
/// The watermark never fails the download: a PDF it cannot stamp is served as stored, with a
/// warning that names only the reason.
pub(super) async fn served(content_type: &str, bytes: Vec<u8>, line: String) -> Vec<u8> {
    if !content_type.eq_ignore_ascii_case(PDF_MEDIA_TYPE) || !bytes.starts_with(PDF_MAGIC) {
        return bytes;
    }
    let original = Arc::new(bytes);
    let input = Arc::clone(&original);
    // Reading and writing a PDF is CPU work, so it stays off the async workers.
    let reason = match tokio::task::spawn_blocking(move || stamp(&input, &line)).await {
        Ok(Ok(stamped)) => return stamped,
        Ok(Err(unstamped)) => unstamped.reason(),
        Err(_) => "the PDF library failed",
    };
    tracing::warn!(
        reason,
        "A granted Trust Center PDF was served without its watermark"
    );
    Arc::unwrap_or_clone(original)
}

fn stamp(pdf: &[u8], line: &str) -> Result<Vec<u8>, Unstamped> {
    if pdf.len() > MAX_WATERMARK_BYTES {
        return Err(Unstamped::TooLarge);
    }
    // Loading bounds every stream it inflates (`lopdf::DEFAULT_MAX_DECOMPRESSED_SIZE`).
    let mut document = Document::load_mem(pdf).map_err(|_| Unstamped::Unreadable)?;
    // lopdf opens a file encrypted for an empty password and would write it back unprotected.
    if document.is_encrypted() || document.was_encrypted() {
        return Err(Unstamped::Encrypted);
    }
    let pages: Vec<ObjectId> = document.get_pages().into_values().collect();
    if pages.is_empty() {
        return Err(Unstamped::Unreadable);
    }
    stamp_pages(&mut document, &pages, line).map_err(|_| Unstamped::Unreadable)?;
    let mut stamped = Vec::with_capacity(pdf.len());
    document
        .save_to(&mut stamped)
        .map_err(|_| Unstamped::Unreadable)?;
    Ok(stamped)
}

/// Draws the line after each page's own content, which is wrapped in a save and a restore of
/// the graphics state so that nothing it leaves behind can move or hide the line.
fn stamp_pages(document: &mut Document, pages: &[ObjectId], line: &str) -> lopdf::Result<()> {
    let font = document.try_add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    })?;
    let save = document.try_add_object(Stream::new(Dictionary::new(), b"q".to_vec()))?;
    let text = win_ansi(line);
    for &page in pages {
        let font_name = add_font(document, page, font)?;
        let operations = vec![
            Operation::new("Q", vec![]),
            Operation::new("q", vec![]),
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(font_name), FONT_SIZE.into()]),
            Operation::new("g", vec![GRAY.into()]),
            Operation::new(
                "Tm",
                Vec::from(placement(document, page)?.map(Object::from)),
            ),
            Operation::new("Tj", vec![Object::string_literal(text.clone())]),
            Operation::new("ET", vec![]),
            Operation::new("Q", vec![]),
        ];
        let shown = Content { operations }.encode()?;
        let shown = document.try_add_object(Stream::new(Dictionary::new(), shown))?;
        let mut contents = vec![Object::Reference(save)];
        contents.extend(
            document
                .get_page_contents(page)
                .into_iter()
                .map(Object::Reference),
        );
        contents.push(Object::Reference(shown));
        document.get_dictionary_mut(page)?.set("Contents", contents);
    }
    Ok(())
}

/// Adds the line's font to the page's own resources and returns its name there. A page that
/// inherits its resources gets a copy of them first, so it keeps every font and image it had.
fn add_font(document: &mut Document, page: ObjectId, font: ObjectId) -> lopdf::Result<Vec<u8>> {
    let (own, referenced) = document.get_page_resources(page)?;
    let mut resources = match (own, referenced.first()) {
        (Some(resources), _) => resources.clone(),
        (None, Some(&id)) => document.get_dictionary(id)?.clone(),
        (None, None) => Dictionary::new(),
    };
    let mut fonts = match resources.get(b"Font") {
        Ok(fonts) => document.dereference(fonts)?.1.as_dict()?.clone(),
        Err(_) => Dictionary::new(),
    };
    // One more name than the page has fonts, so one of them is free.
    let name = (0..=fonts.len())
        .map(|number| format!("{FONT_NAME}{number}").into_bytes())
        .find(|name| !fonts.has(name))
        .ok_or_else(|| lopdf::Error::DictKey("Font".to_owned()))?;
    fonts.set(name.clone(), font);
    resources.set("Font", fonts);
    document
        .get_dictionary_mut(page)?
        .set("Resources", resources);
    Ok(name)
}

/// The text matrix that runs the line along the foot of the page as displayed, after the
/// page's rotation (ISO 32000-1, 7.7.3.3), inside its visible box.
fn placement(document: &Document, page: ObjectId) -> lopdf::Result<[f32; 6]> {
    let [left, bottom, right, top] = visible_box(document, page)?;
    let rotation = match inherited(document, page, b"Rotate") {
        Some(rotate) => (document.dereference(rotate)?.1.as_float()? as i64).rem_euclid(360),
        None => 0,
    };
    Ok(match rotation {
        90 => [0.0, 1.0, -1.0, 0.0, right - MARGIN, bottom + MARGIN],
        180 => [-1.0, 0.0, 0.0, -1.0, right - MARGIN, top - MARGIN],
        270 => [0.0, -1.0, 1.0, 0.0, left + MARGIN, top - MARGIN],
        _ => [1.0, 0.0, 0.0, 1.0, left + MARGIN, bottom + MARGIN],
    })
}

/// The page's crop box, or its media box when it has none, as left, bottom, right and top.
fn visible_box(document: &Document, page: ObjectId) -> lopdf::Result<[f32; 4]> {
    let missing = || lopdf::Error::DictKey("MediaBox".to_owned());
    let found = inherited(document, page, b"CropBox")
        .or_else(|| inherited(document, page, b"MediaBox"))
        .ok_or_else(missing)?;
    let corners = document
        .dereference(found)?
        .1
        .as_array()?
        .iter()
        .map(|corner| {
            document
                .dereference(corner)
                .and_then(|(_, corner)| corner.as_float())
        })
        .collect::<lopdf::Result<Vec<f32>>>()?;
    let [x0, y0, x1, y1] = corners[..] else {
        return Err(missing());
    };
    Ok([x0.min(x1), y0.min(y1), x0.max(x1), y0.max(y1)])
}

/// An entry of the page or, when the page lacks it, of the nearest page tree node that has it
/// (ISO 32000-1, 7.7.3.4).
fn inherited<'a>(document: &'a Document, page: ObjectId, key: &[u8]) -> Option<&'a Object> {
    let mut seen = HashSet::new();
    let mut node = document.get_dictionary(page).ok()?;
    loop {
        if let Ok(value) = node.get(key) {
            return Some(value);
        }
        let parent = node.get(b"Parent").and_then(Object::as_reference).ok()?;
        if !seen.insert(parent) {
            return None;
        }
        node = document.get_dictionary(parent).ok()?;
    }
}

/// The line in the font's encoding (WinAnsiEncoding); a character the font lacks becomes "?".
fn win_ansi(line: &str) -> Vec<u8> {
    let encoding = Encoding::SimpleEncoding(b"WinAnsiEncoding");
    let mut bytes = Vec::with_capacity(line.len());
    for character in line.chars() {
        let written = bytes.len();
        encoding.write_to_bytes(character.encode_utf8(&mut [0; 4]), &mut bytes);
        if bytes.len() == written {
            bytes.push(b'?');
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "Shared with ana@example.com on 16 December 2026 via Example Trust Center";

    /// A synthetic PDF of `pages` pages that take their media box and fonts from the page tree,
    /// as many writers emit them. The second page is turned a quarter.
    fn pdf(pages: usize) -> Vec<u8> {
        let mut document = Document::with_version("1.7");
        let tree = document.new_object_id();
        let font = document.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
        });
        let kids: Vec<Object> = (0..pages)
            .map(|number| {
                let content = format!("BT /F1 12 Tf 72 720 Td (Page {number}) Tj ET");
                let contents =
                    document.add_object(Stream::new(Dictionary::new(), content.into_bytes()));
                let mut page = dictionary! {
                    "Type" => "Page",
                    "Parent" => tree,
                    "Contents" => contents,
                };
                if number == 1 {
                    page.set("Rotate", 90);
                }
                Object::Reference(document.add_object(page))
            })
            .collect();
        document.objects.insert(
            tree,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => kids,
                "Count" => pages as i64,
                "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
                "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
            }),
        );
        let catalog = document.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => tree,
        });
        document.trailer.set("Root", catalog);
        document.trailer.set(
            "ID",
            vec![
                Object::string_literal(b"0123456789abcdef"),
                Object::string_literal(b"fedcba9876543210"),
            ],
        );
        let mut bytes = Vec::new();
        document.save_to(&mut bytes).unwrap();
        bytes
    }

    /// The operands of every operation of the page's content with this operator.
    fn operands(document: &Document, page: ObjectId, operator: &str) -> Vec<Vec<Object>> {
        Content::decode(&document.get_page_content(page))
            .unwrap()
            .operations
            .into_iter()
            .filter(|operation| operation.operator == operator)
            .map(|operation| operation.operands)
            .collect()
    }

    #[test]
    fn every_page_shows_the_line_and_keeps_its_own_content() {
        let stamped = stamp(&pdf(3), LINE).unwrap();
        let document = Document::load_mem(&stamped).unwrap();
        let pages = document.get_pages();
        assert_eq!(pages.len(), 3);
        for (&number, &page) in &pages {
            let text = document.extract_text(&[number]).unwrap();
            assert!(text.contains(LINE), "page {number} reads {text:?}");
            assert!(text.contains(&format!("Page {}", number - 1)));
            assert!(
                document
                    .get_page_fonts(page)
                    .unwrap()
                    .contains_key(b"F1".as_slice())
            );
        }
    }

    #[test]
    fn the_line_is_one_string_in_each_content_stream_whatever_it_holds() {
        let line =
            "Shared with a)b\\c@example.com on 16 December 2026 via Example) Tj (Trust Center";
        let document = Document::load_mem(&stamp(&pdf(2), line).unwrap()).unwrap();
        for page in document.get_pages().into_values() {
            let shown = operands(&document, page, "Tj");
            assert!(shown.contains(&vec![Object::string_literal(line)]));
        }
    }

    #[test]
    fn the_line_runs_along_the_foot_of_a_turned_page() {
        let document = Document::load_mem(&stamp(&pdf(2), LINE).unwrap()).unwrap();
        let turned = document.get_pages()[&2];
        let matrix = operands(&document, turned, "Tm").pop().unwrap();
        let matrix: Vec<f32> = matrix
            .iter()
            .map(|value| value.as_float().unwrap())
            .collect();
        assert_eq!(matrix[..4], [0.0, 1.0, -1.0, 0.0]);
        assert!(matrix[4] > 595.0 / 2.0 && matrix[4] < 595.0);
        assert!(matrix[5] > 0.0 && matrix[5] < 842.0 / 2.0);
    }

    #[tokio::test]
    async fn other_files_are_served_as_stored() {
        let csv = b"title,owner\nBackup policy,Ana\n".to_vec();
        let pdf = pdf(1);
        for (content_type, bytes) in [
            ("text/csv", &csv),
            ("application/pdf", &csv),
            ("application/octet-stream", &pdf),
        ] {
            let sent = served(content_type, bytes.clone(), LINE.to_owned()).await;
            assert_eq!(&sent, bytes, "{content_type}");
        }
    }

    #[tokio::test]
    async fn a_pdf_that_cannot_be_read_is_served_as_stored() {
        let broken = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R".to_vec();
        assert_eq!(stamp(&broken, LINE), Err(Unstamped::Unreadable));
        let mut cut = pdf(2);
        cut.truncate(cut.len() / 3);
        for bytes in [broken, cut] {
            let sent = served("application/pdf", bytes.clone(), LINE.to_owned()).await;
            assert_eq!(sent, bytes);
        }
    }

    /// A synthetic one-page PDF encrypted for these passwords.
    fn encrypted(user_password: &str) -> Vec<u8> {
        let mut document = Document::load_mem(&pdf(1)).unwrap();
        let state = lopdf::EncryptionState::try_from(lopdf::EncryptionVersion::V2 {
            document: &document,
            owner_password: "owner",
            user_password,
            key_length: 128,
            permissions: lopdf::Permissions::all(),
        })
        .unwrap();
        document.encrypt(&state).unwrap();
        let mut bytes = Vec::new();
        document.save_to(&mut bytes).unwrap();
        bytes
    }

    #[tokio::test]
    async fn an_encrypted_pdf_is_served_as_stored() {
        // lopdf opens this one without a password, and a rewrite would drop its protection.
        let opens = encrypted("");
        assert_eq!(stamp(&opens, LINE), Err(Unstamped::Encrypted));
        for bytes in [opens, encrypted("user")] {
            let sent = served("application/pdf", bytes.clone(), LINE.to_owned()).await;
            assert_eq!(sent, bytes);
        }
    }

    #[test]
    fn a_pdf_over_the_limit_is_not_read() {
        let mut large = b"%PDF-1.7\n".to_vec();
        large.resize(MAX_WATERMARK_BYTES + 1, b' ');
        assert_eq!(stamp(&large, LINE), Err(Unstamped::TooLarge));
    }

    #[test]
    fn characters_the_font_lacks_become_question_marks() {
        assert_eq!(win_ansi("Örnek A.Ş."), b"\xD6rnek A.?.".to_vec());
    }
}
