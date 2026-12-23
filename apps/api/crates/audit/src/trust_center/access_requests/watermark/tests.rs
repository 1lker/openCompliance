use std::io::Write as _;

use flate2::{Compression, write::ZlibEncoder};
use lopdf::dictionary;

use super::*;

const LINE: &str = "Shared with ana@example.com on 16 December 2026 via Example Trust Center";

/// A synthetic PDF of `pages` pages that take their media box and fonts from the page tree, as
/// many writers emit them. The second page is turned a quarter. A modern one keeps its objects
/// in object streams and its cross-reference table in a stream.
fn pdf(pages: usize, modern: bool) -> Vec<u8> {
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
    if modern {
        document.save_modern(&mut bytes).unwrap();
    } else {
        document.reference_table.cross_reference_type = lopdf::xref::XrefType::CrossReferenceTable;
        document.save_to(&mut bytes).unwrap();
    }
    bytes
}

/// A PDF written out by hand: object `n + 1` is `objects[n]`, and object 1 is the catalog.
fn written(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut pdf = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (index, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend(format!("{} 0 obj\n", index + 1).as_bytes());
        pdf.extend(body);
        pdf.extend(b"\nendobj\n");
    }
    let xref = pdf.len();
    let size = objects.len() + 1;
    pdf.extend(format!("xref\n0 {size}\n0000000000 65535 f \n").as_bytes());
    for offset in offsets {
        pdf.extend(format!("{offset:010} 00000 n \n").as_bytes());
    }
    pdf.extend(
        format!("trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes(),
    );
    pdf
}

fn stream(dictionary: &str, content: &[u8]) -> Vec<u8> {
    [
        format!("<< {dictionary} /Length {} >>\nstream\n", content.len()).as_bytes(),
        content,
        b"\nendstream",
    ]
    .concat()
}

/// The objects of a one-page PDF whose page tree lists `kids`, its page holding `extra`: the
/// catalog, the tree, the page, its content and its font.
fn one_page(kids: &str, extra: &str, content: &[u8]) -> Vec<Vec<u8>> {
    vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        format!("<< /Type /Pages /Kids [{kids}] /Count 1 /MediaBox [0 0 595 842] >>").into_bytes(),
        format!(
            "<< /Type /Page /Parent 2 0 R /Contents 4 0 R \
             /Resources << /Font << /F1 5 0 R >> >> {extra} >>"
        )
        .into_bytes(),
        stream("", content),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ]
}

const PAGE_TEXT: &[u8] = b"BT /F1 12 Tf 72 720 Td (Probe) Tj ET";

/// An object stream whose index is `index` and whose members follow it, compressed.
fn object_stream(index: &str, members: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(index.as_bytes()).unwrap();
    encoder.write_all(members).unwrap();
    let packed = encoder.finish().unwrap();
    let entries = index.split_whitespace().count() / 2;
    stream(
        &format!(
            "/Type /ObjStm /N {entries} /First {} /Filter /FlateDecode",
            index.len()
        ),
        &packed,
    )
}

/// The text each page of a PDF shows, from its first page.
fn page_texts(pdf: &[u8]) -> Vec<String> {
    let document = Document::load_mem(pdf).unwrap();
    document
        .get_pages()
        .keys()
        .map(|&number| document.extract_text(&[number]).unwrap())
        .collect()
}

/// The operands of every operation with this operator in the content the page shows.
fn operands(document: &Document, page: ObjectId, operator: &str) -> Vec<Vec<Object>> {
    Content::decode(&document.get_page_content(page))
        .unwrap()
        .operations
        .into_iter()
        .filter(|operation| operation.operator == operator)
        .map(|operation| operation.operands)
        .collect()
}

/// The tests that build large files run one at a time, so the one that reads the memory budget
/// around the slot count does not see another one's memory come and go.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn alone() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn every_page_shows_the_line_and_keeps_its_own_content() {
    for modern in [false, true] {
        let stored = pdf(3, modern);
        let texts = page_texts(&stamp_bounded(&stored, LINE).unwrap());
        assert_eq!(texts.len(), 3);
        for (number, text) in texts.iter().enumerate() {
            assert!(text.contains(LINE), "page {number} reads {text:?}");
            assert!(text.contains(&format!("Page {number}")), "{text:?}");
        }
    }
}

#[test]
fn the_stored_file_starts_the_copy_byte_for_byte() {
    for modern in [false, true] {
        let stored = pdf(2, modern);
        let stamped = stamp_bounded(&stored, LINE).unwrap();
        assert!(stamped.len() > stored.len());
        assert!(stamped.starts_with(&stored));
    }
}

#[test]
fn every_letter_of_the_line_prints_as_itself() {
    let line = "Shared with şule@örnek.example on 16 December 2026 via Örnek A.Ş. Güvenlik İçin";
    let texts = page_texts(&stamp_bounded(&pdf(1, false), line).unwrap());
    assert!(texts[0].contains(line), "{:?}", texts[0]);
}

#[test]
fn the_line_runs_along_the_foot_of_a_turned_page() {
    let document = Document::load_mem(&stamp_bounded(&pdf(2, false), LINE).unwrap()).unwrap();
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

#[test]
fn a_line_too_wide_for_the_page_is_set_smaller_to_fit_it() {
    let email = format!(
        "{}@example.com",
        "a".repeat(EMAIL_MAX - "@example.com".len())
    );
    let longest = line(&email, &"W".repeat(TITLE_MAX), Utc::now());
    let document = Document::load_mem(&stamp_bounded(&pdf(2, false), &longest).unwrap()).unwrap();
    let width = embedded_line(&longest).unwrap().width;
    for (number, page) in document.get_pages() {
        let size = operands(&document, page, "Tf").pop().unwrap()[1]
            .as_float()
            .unwrap();
        let across = if number == 2 { 842.0 } else { 595.0 };
        assert!(size < FONT_SIZE, "page {number} at {size}");
        assert!(
            size * width <= across - 2.0 * MARGIN + 0.01,
            "page {number}"
        );
    }
    let short = Document::load_mem(&stamp_bounded(&pdf(1, false), LINE).unwrap()).unwrap();
    let page = short.get_pages()[&1];
    let size = operands(&short, page, "Tf").pop().unwrap()[1]
        .as_float()
        .unwrap();
    assert_eq!(size, FONT_SIZE);
}

#[tokio::test]
async fn other_files_are_served_as_stored() {
    let csv = b"title,owner\nBackup policy,Ana\n".to_vec();
    let pdf = pdf(1, false);
    for (content_type, bytes) in [("text/csv", &csv), ("application/octet-stream", &pdf)] {
        let sent = reserve(content_type)
            .await
            .served(bytes.clone(), LINE.to_owned())
            .await;
        assert_eq!(sent.as_ref(), Ok(bytes), "{content_type}");
    }
}

#[tokio::test]
async fn a_pdf_that_cannot_be_read_is_refused() {
    let broken = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R".to_vec();
    let mut cut = pdf(2, false);
    cut.truncate(cut.len() / 3);
    let not_a_pdf = b"title,owner\nBackup policy,Ana\n".to_vec();
    for bytes in [broken, cut, not_a_pdf] {
        let sent = reserve("application/pdf")
            .await
            .served(bytes.clone(), LINE.to_owned())
            .await;
        assert_eq!(sent, Err(Unstampable::Unreadable));
        assert_eq!(
            reserve("application/pdf").await.check(bytes).await,
            Err(Unstampable::Unreadable)
        );
    }
}

/// A synthetic one-page PDF encrypted for these passwords.
fn encrypted(user_password: &str) -> Vec<u8> {
    let mut document = Document::load_mem(&pdf(1, false)).unwrap();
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
async fn an_encrypted_pdf_is_refused() {
    // The first opens without a password, as a PDF protected by permissions only does.
    for bytes in [encrypted(""), encrypted("user")] {
        assert_eq!(stamp_bounded(&bytes, LINE), Err(Unstampable::Encrypted));
        let sent = reserve("application/pdf")
            .await
            .served(bytes.clone(), LINE.to_owned())
            .await;
        assert_eq!(sent, Err(Unstampable::Encrypted));
        assert_eq!(
            reserve("application/pdf").await.check(bytes).await,
            Err(Unstampable::Encrypted)
        );
    }
}

#[test]
fn a_pdf_over_the_limit_is_not_read() {
    let mut large = b"%PDF-1.7\n".to_vec();
    large.resize(MAX_WATERMARK_BYTES + 1, b' ');
    assert_eq!(stamp_bounded(&large, LINE), Err(Unstampable::TooLarge));
}

#[test]
fn a_copy_past_the_limit_is_refused() {
    let padded = |padding: usize| {
        let mut content = PAGE_TEXT.to_vec();
        content.extend(b"\n%");
        content.resize(content.len() + padding, b'x');
        written(&one_page("3 0 R", "", &content))
    };
    let unpadded = padded(0).len();
    // The stored file fits the limit; the line's font alone takes it past.
    let stored = padded(MAX_WATERMARK_BYTES - unpadded - 64);
    assert!(stored.len() <= MAX_WATERMARK_BYTES);
    assert_eq!(stamp_bounded(&stored, LINE), Err(Unstampable::TooLarge));
}

#[test]
fn a_page_the_tree_lists_many_times_is_stamped_once_and_so_is_every_page_after_it() {
    let _alone = alone();
    // Each listing once took the whole stamp again, with a font list that grew each time, and
    // lopdf's own walk stops after as many kids as the file has objects, before the last page.
    let mut kids = vec!["3 0 R"; 100_000];
    kids.push("6 0 R");
    let mut objects = one_page(&kids.join(" "), "", PAGE_TEXT);
    objects.push(
        b"<< /Type /Page /Parent 2 0 R /Contents 7 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
            .to_vec(),
    );
    objects.push(stream("", PAGE_TEXT));
    let document = Document::load_mem(&stamp_bounded(&written(&objects), LINE).unwrap()).unwrap();
    for page in [(3, 0), (6, 0)] {
        assert_eq!(document.get_page_contents(page).len(), 3, "{page:?}");
        assert_eq!(operands(&document, page, "Tm").len(), 1, "{page:?}");
        let fonts = document.get_page_fonts(page).unwrap();
        assert_eq!(fonts.len(), 2, "{:?}", fonts.keys().collect::<Vec<_>>());
    }
}

#[test]
fn a_page_that_inherits_its_resources_by_reference_keeps_them() {
    let stored = written(&[
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 595 842] /Resources 6 0 R >>"
            .to_vec(),
        b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>".to_vec(),
        stream("", PAGE_TEXT),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        b"<< /Font << /F1 5 0 R >> >>".to_vec(),
    ]);
    let stamped = stamp_bounded(&stored, LINE).unwrap();
    let text = &page_texts(&stamped)[0];
    assert!(text.contains("Probe") && text.contains(LINE), "{text:?}");
}

#[test]
fn an_object_stream_whose_members_overlap_is_refused_before_it_is_read() {
    let _alone = alone();
    // 64 members all start at one array of a million numbers: read as lopdf reads them, that
    // is 64 million objects from a file of under 3 KB.
    let index: String = (0..64)
        .map(|number| format!("{} 0 ", 100 + number))
        .collect();
    let members = [b"[".as_slice(), &b"0 ".repeat(1_000_000), b"]"].concat();
    let mut objects = one_page("3 0 R", "", PAGE_TEXT);
    objects.push(object_stream(&format!("{index}\n"), &members));
    let stored = written(&objects);
    assert!(stored.len() < 8192);
    assert_eq!(stamp_bounded(&stored, LINE), Err(Unstampable::Unreadable));

    // Members nested in one another overlap too.
    let nested = b"[[[0 0 0]]]";
    let mut objects = one_page("3 0 R", "", PAGE_TEXT);
    objects.push(object_stream("100 0 101 1 102 2\n", nested));
    assert_eq!(
        stamp_bounded(&written(&objects), LINE),
        Err(Unstampable::Unreadable)
    );
}

#[test]
fn object_streams_that_inflate_past_the_limit_together_are_refused() {
    let _alone = alone();
    // Each stream inflates to just over half the limit, which lopdf allows one stream alone.
    let member = [b"(".as_slice(), &b"x".repeat(MAX_WATERMARK_BYTES / 2), b")"].concat();
    let mut objects = one_page("3 0 R", "", PAGE_TEXT);
    objects.push(object_stream("100 0\n", &member));
    let one = written(&objects);
    assert!(stamp_bounded(&one, LINE).is_ok());
    objects.push(object_stream("101 0\n", &member));
    assert_eq!(
        stamp_bounded(&written(&objects), LINE),
        Err(Unstampable::TooLarge)
    );
}

#[test]
fn a_deeply_nested_page_is_stamped() {
    let depth = 98;
    let deep = format!("/Probe {}0{}", "[".repeat(depth), "]".repeat(depth));
    let stored = written(&one_page("3 0 R", &deep, PAGE_TEXT));
    let texts = page_texts(&stamp_bounded(&stored, LINE).unwrap());
    assert!(texts[0].contains(LINE), "{texts:?}");
}

#[test]
fn a_page_that_is_missing_refuses_the_whole_file() {
    let stored = written(&one_page("3 0 R 9 0 R", "", PAGE_TEXT));
    assert_eq!(stamp_bounded(&stored, LINE), Err(Unstampable::Unreadable));
}

#[test]
fn a_page_deep_in_the_tree_is_stamped() {
    // A chain of nodes, each holding the next node and then a page: lopdf's own walk keeps every
    // page still to come on a stack it stops filling 256 nodes down, and every page inherits its
    // media box from the top.
    let depth = 5_000;
    let mut objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [4 0 R] /Count 1 /MediaBox [0 0 595 842] >>".to_vec(),
        stream("", PAGE_TEXT),
    ];
    // Node n is object 2n + 2 and its page object 2n + 3, from n = 1.
    for level in 1..=depth {
        let (node, page) = (2 * level + 2, 2 * level + 3);
        let parent = if level == 1 { 2 } else { node - 2 };
        let kids = if level == depth {
            format!("{page} 0 R")
        } else {
            format!("{} 0 R {page} 0 R", node + 2)
        };
        objects.push(
            format!("<< /Type /Pages /Parent {parent} 0 R /Kids [{kids}] /Count 1 >>").into_bytes(),
        );
        objects.push(format!("<< /Type /Page /Parent {node} 0 R /Contents 3 0 R >>").into_bytes());
    }
    let document = Document::load_mem(&stamp_bounded(&written(&objects), LINE).unwrap()).unwrap();
    let deepest = ((2 * depth + 3) as u32, 0);
    assert_eq!(document.get_page_contents(deepest).len(), 3);
    assert_eq!(operands(&document, deepest, "Tm").len(), 1);
}

#[test]
fn pages_that_inherit_their_resources_share_one_copy() {
    let _alone = alone();
    // The resources every page inherits hold a long array; a copy in each page would take the
    // stamped file far past the limit.
    let pages = 1_000;
    let long = format!("[{}]", "0 ".repeat(100_000));
    let kids: Vec<String> = (0..pages).map(|page| format!("{} 0 R", page + 5)).collect();
    let mut objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        format!(
            "<< /Type /Pages /Kids [{}] /Count {pages} /MediaBox [0 0 595 842] \
             /Resources << /Font << /F1 4 0 R >> /Probe {long} >> >>",
            kids.join(" ")
        )
        .into_bytes(),
        stream("", PAGE_TEXT),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ];
    objects.extend((0..pages).map(|_| b"<< /Type /Page /Parent 2 0 R /Contents 3 0 R >>".to_vec()));
    let texts = page_texts(&stamp_bounded(&written(&objects), LINE).unwrap());
    assert_eq!(texts.len(), pages);
    assert!(
        texts
            .iter()
            .all(|text| text.contains("Probe") && text.contains(LINE))
    );
}

#[test]
fn pages_that_share_a_long_list_of_contents_are_refused_before_it_is_copied() {
    let _alone = alone();
    // Each page's new contents repeats the list, so the copy would hold it once a page.
    let pages = 1_000;
    let kids: Vec<String> = (0..pages).map(|page| format!("{} 0 R", page + 6)).collect();
    let mut objects = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        format!(
            "<< /Type /Pages /Kids [{}] /Count {pages} /MediaBox [0 0 595 842] \
             /Resources << /Font << /F1 5 0 R >> >> >>",
            kids.join(" ")
        )
        .into_bytes(),
        stream("", PAGE_TEXT),
        format!("[{}]", "3 0 R ".repeat(100_000)).into_bytes(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ];
    objects.extend((0..pages).map(|_| b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>".to_vec()));
    let stored = written(&objects);
    assert!(stored.len() <= MAX_WATERMARK_BYTES);
    assert_eq!(stamp_bounded(&stored, LINE), Err(Unstampable::TooLarge));
}

#[test]
fn the_check_dates_its_line_on_the_day_whose_line_is_longest() {
    use chrono::{Datelike as _, Days, TimeZone as _};
    for year in [2026, 2027, 2028] {
        let longest = line("", "", longest_date(year)).len();
        let mut day = Utc.with_ymd_and_hms(year, 1, 1, 0, 0, 0).unwrap();
        while day.year() == year {
            assert!(line("", "", day).len() <= longest, "{day}");
            day = day.checked_add_days(Days::new(1)).unwrap();
        }
    }
}

/// Stamps run at once only as many as the memory budget holds, and one at least.
#[cfg(target_os = "linux")]
#[test]
fn no_more_stamps_run_at_once_than_the_memory_budget_holds() {
    let _alone = alone();
    let per_stamp = u64::try_from(process::STAMP_MEMORY).unwrap();
    // The slots read the budget between the two reads here.
    let before = process::memory_budget().unwrap();
    let slots = stamp_slots();
    let after = process::memory_budget().unwrap();
    let fewest = process::slots(processors(), before.min(after), per_stamp);
    let most = process::slots(processors(), before.max(after), per_stamp);
    assert!(
        (fewest..=most).contains(&slots),
        "{slots}, {before}, {after}"
    );
    assert!((1..=processors()).contains(&*STAMP_SLOTS));
}
