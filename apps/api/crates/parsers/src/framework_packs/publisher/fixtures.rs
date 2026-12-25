//! Synthetic publisher files for tests: C5, ISA and ISO EPUB layouts with invented example content.

use std::io::Write;

/// A ZIP archive holding `files`, for tests.
pub fn zip(files: &[(&str, &str)]) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, content) in files {
        writer.start_file(*name, options).unwrap();
        writer.write_all(content.as_bytes()).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

/// A customer's questionnaire: one `question` whose answer cell, B2, is a dropdown of Yes and No.
pub fn questionnaire_book(question: &str) -> Vec<u8> {
    let shared = format!(
        r#"<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="3" uniqueCount="3"><si><t>Question</t></si><si><t>Answer</t></si><si><t>{question}</t></si></sst>"#
    );
    zip(&[
        (
            "[Content_Types].xml",
            r#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/></Types>"#,
        ),
        (
            "_rels/.rels",
            r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>"#,
        ),
        (
            "xl/workbook.xml",
            r#"<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Review" sheetId="1" r:id="rId1"/></sheets><calcPr calcId="191029"/></workbook>"#,
        ),
        (
            "xl/_rels/workbook.xml.rels",
            r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>"#,
        ),
        ("xl/sharedStrings.xml", &shared),
        (
            "xl/worksheets/sheet1.xml",
            r#"<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1" spans="1:2"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c></row><row r="2" spans="1:2"><c r="A2" t="s"><v>2</v></c></row></sheetData><dataValidations count="1"><dataValidation type="list" allowBlank="1" sqref="B2"><formula1>"Yes,No"</formula1></dataValidation></dataValidations></worksheet>"#,
        ),
    ])
}

/// The text of one part of an archive, for tests.
pub fn part(archive: &[u8], name: &str) -> String {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(archive)).unwrap();
    std::io::read_to_string(archive.by_name(name).unwrap()).unwrap()
}

/// A synthetic archive with the publisher's layout. None of its text is from C5.
pub fn c5_archive() -> Vec<u8> {
    zip(&[
        (
            "C5_2026_Machine-Readable_en/version_and_license.yml",
            "version: '1.0.2'\ndocument_history:\n  - version: 1.0.0\n    date: 07.04.2026\nsource: 'Example Publisher\n\nExample Street 1'\nlicense:\n  name: Example Licence 4.0\n  uri: https://example.test/licence\n",
        ),
        (
            "C5_2026_Machine-Readable_en/GC.yml",
            "- id: GC-01\n  name: Example condition\n  condition: Not read.\n  hint: Not read.\n",
        ),
        (
            "C5_2026_Machine-Readable_en/OIS.yml",
            "- identifier: '01'\r\n  name: Example management criterion\r\n  basic:\r\n    - &ID_Criterion_OIS_01B\r\n      identifier: 01B\r\n      criterion: 'The provider runs an\r\nexample process.'\r\n  additional_sharpen:\n    - identifier: 01AS\n      sharpened_basic_criterion: *ID_Criterion_OIS_01B\n      criterion: The process runs every week.\n  additional_complement: null\n  information: null\n  corresponding: null\n- identifier: '02'\n  name: Second example criterion\n  basic:\n    - identifier: 01B\n      criterion: |\n        The provider keeps\n        an example record.\n  additional_sharpen: null\n  additional_complement:\n    - identifier: 01AC\n      criterion: 'The record is reviewed for:\r\n\r\n1. its owner\r\n\r\n2. its date\r\n'\r\n  information: null\n  corresponding: null\n",
        ),
        (
            "C5_2026_Machine-Readable_en/SP.yml",
            "- identifier: '01'\n  name: Example policy criterion\n  basic:\n    - identifier: 01B\n      criterion: Policies exist.\n  additional_sharpen: null\n  additional_complement: null\n",
        ),
    ])
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A workbook with one sheet per entry; each sheet is rows of (column letter, text).
/// Text goes to the shared strings table, as Excel writes it.
/// A sheet's rows: row number, then (column letter, text) cells.
pub type Rows<'a> = Vec<(u32, Vec<(&'a str, &'a str)>)>;

pub fn workbook(sheets: &[(&str, Rows<'_>)]) -> Vec<u8> {
    let mut shared: Vec<String> = Vec::new();
    let mut parts: Vec<(String, String)> = Vec::new();
    let mut entries = String::new();
    let mut relations = String::new();
    for (index, (name, rows)) in sheets.iter().enumerate() {
        let number = index + 1;
        entries.push_str(&format!(
            r#"<sheet name="{}" sheetId="{number}" r:id="rId{number}"/>"#,
            escape(name)
        ));
        relations.push_str(&format!(
            r#"<Relationship Id="rId{number}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{number}.xml"/>"#
        ));
        let mut xml = String::from(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>"#,
        );
        for (row, cells) in rows {
            xml.push_str(&format!(r#"<row r="{row}">"#));
            for (column, text) in cells {
                let position = shared
                    .iter()
                    .position(|item| item == text)
                    .unwrap_or_else(|| {
                        shared.push((*text).to_owned());
                        shared.len() - 1
                    });
                xml.push_str(&format!(
                    r#"<c r="{column}{row}" t="s"><v>{position}</v></c>"#
                ));
            }
            xml.push_str("</row>");
        }
        xml.push_str("</sheetData></worksheet>");
        parts.push((format!("xl/worksheets/sheet{number}.xml"), xml));
    }
    let workbook = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>{entries}</sheets></workbook>"#
    );
    let relations = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">{relations}</Relationships>"#
    );
    let strings: String = shared
        .iter()
        .map(|text| format!(r#"<si><t xml:space="preserve">{}</t></si>"#, escape(text)))
        .collect();
    let strings = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{0}" uniqueCount="{0}">{strings}</sst>"#,
        shared.len()
    );
    let mut files: Vec<(&str, &str)> = vec![
        ("xl/workbook.xml", &workbook),
        ("xl/_rels/workbook.xml.rels", &relations),
        ("xl/sharedStrings.xml", &strings),
    ];
    for (path, xml) in &parts {
        files.push((path, xml));
    }
    zip(&files)
}

#[cfg(test)]
pub(super) fn iso_chapters() -> String {
    let mut chapter = String::new();
    for id in super::iso_42001::CLAUSES {
        let title = match *id {
            "4" => "Context of the organization",
            "5" => "Leadership",
            "6" => "Planning",
            "7" => "Support",
            "8" => "Operation",
            "9" => "Performance evaluation",
            "10" => "Improvement",
            _ => "Sample heading",
        };
        chapter.push_str(&format!("<h2><span>{id}</span><span>{title}</span></h2><p>Example <em>{id}</em> &amp; notes.</p>"));
    }
    chapter
}

#[cfg(test)]
pub(super) fn iso_book(edition: &str, chapters: &str) -> Vec<u8> {
    iso_book_with_mimetype(edition, chapters, "application/epub+zip")
}

#[cfg(test)]
pub(super) fn iso_book_with_mimetype(edition: &str, chapters: &str, mimetype: &str) -> Vec<u8> {
    let split = chapters
        .find("<h2><span>8</span>")
        .unwrap_or(chapters.len());
    let (first, second) = chapters.split_at(split);
    zip(&[
        ("mimetype", mimetype),
        (
            "META-INF/container.xml",
            r#"<container><rootfiles><rootfile full-path="OPS/book.opf"/></rootfiles></container>"#,
        ),
        (
            "OPS/book.opf",
            &format!(
                r#"<package xmlns:dc="http://purl.org/dc/elements/1.1/"><metadata><dc:title>{edition}</dc:title></metadata>
        <manifest><item id="b" href="b.xhtml" media-type="application/xhtml+xml"/><item id="a" href="a.xhtml" media-type="application/xhtml+xml"/></manifest>
        <spine><itemref idref="a"/><itemref idref="b"/></spine></package>"#
            ),
        ),
        (
            "OPS/b.xhtml",
            &format!("<html><body>{second}<h1>Annex A</h1><p>Out of scope.</p></body></html>"),
        ),
        (
            "OPS/a.xhtml",
            &format!("<html><body><h1>Introduction</h1><p>Preface.</p>{first}</body></html>"),
        ),
    ])
}
