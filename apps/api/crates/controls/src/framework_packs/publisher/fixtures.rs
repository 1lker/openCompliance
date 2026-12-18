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

/// A synthetic workbook with the CIS Controls layout. None of its text is from CIS.
pub fn cis_workbook() -> Vec<u8> {
    let header = vec![
        ("A", "CIS Control"),
        ("B", "CIS Safeguard"),
        ("C", "Asset Class"),
        ("D", "Security Function"),
        ("E", "Title"),
        ("F", "Description"),
        ("G", "IG1"),
        ("H", "IG2"),
        ("I", "IG3"),
    ];
    workbook(&[
        (
            "License for Use",
            vec![(
                1,
                vec![(
                    "A",
                    "This example workbook stands in for the publisher's licence notice.",
                )],
            )],
        ),
        (
            "Controls V8.1",
            vec![
                (1, header),
                (
                    2,
                    vec![
                        ("A", "1"),
                        ("E", "Example control"),
                        ("F", "Example overview."),
                    ],
                ),
                (
                    3,
                    vec![
                        ("A", "1"),
                        ("B", "1.1"),
                        ("C", "Devices"),
                        ("D", "Identify"),
                        ("E", "Keep an example list"),
                        ("F", "The example list is kept."),
                        ("G", "x"),
                        ("H", "x"),
                        ("I", "x"),
                    ],
                ),
                (
                    4,
                    vec![
                        ("A", "1"),
                        ("B", "1.9"),
                        ("E", "Ninth example"),
                        ("F", "The ninth example."),
                        ("G", "No"),
                    ],
                ),
                (
                    6,
                    vec![
                        ("A", "1"),
                        ("B", "1.1"),
                        ("E", "Tenth example read from a number cell"),
                        ("F", "Read as 1.10."),
                        ("I", "x"),
                    ],
                ),
                (
                    7,
                    vec![
                        ("A", "2"),
                        ("B", "2,3"),
                        ("E", "A safeguard without its control row"),
                        ("F", "Kept under a plain heading."),
                    ],
                ),
            ],
        ),
    ])
}

/// A synthetic workbook with the publisher's layout. None of its text is from the ISA.
pub fn isa_workbook() -> Vec<u8> {
    workbook(&[
        (
            "Cover",
            vec![(3, vec![("B", "Version: 2027.1 | 2026-09-30")])],
        ),
        (
            "Information Security",
            vec![
                (2, vec![("C", "Number"), ("H", "Question")]),
                (3, vec![("C", "1"), ("H", "\u{200b}Example chapter")]),
                (4, vec![("C", "1.1"), ("H", "Example sub-chapter")]),
                (
                    5,
                    vec![
                        ("C", "1.1.1"),
                        ("D", "3"),
                        ("H", "To what extent is the example handled?"),
                        ("I", "The example is handled."),
                        ("J", "+ First must\n+ Second must"),
                        ("K", "+ A should"),
                        ("L", "+ A high need"),
                        ("M", "None"),
                        ("O", "Reference not read"),
                    ],
                ),
                (6, vec![("C", "1.1.2"), ("H", "Superseded")]),
                (7, vec![("C", "2"), ("H", "Second chapter")]),
                (
                    8,
                    vec![
                        ("C", "2.1.1"),
                        ("H", "Is a control without a sub-chapter kept?"),
                        ("I", "It is kept."),
                        ("J", "+ Keep it"),
                        ("K", "None"),
                    ],
                ),
            ],
        ),
        (
            "Prototype Protection",
            vec![(
                3,
                vec![
                    ("C", "8.1.1"),
                    ("H", "Is the prototype example covered?"),
                    ("I", "Prototype objective."),
                    ("J", "+ Prototype must"),
                ],
            )],
        ),
        (
            "Data Protection",
            vec![
                (4, vec![("C", "9"), ("H", "Example data chapter")]),
                (5, vec![("C", "9.1"), ("H", "Example data sub-chapter")]),
                (
                    6,
                    vec![
                        ("C", "9.1.1"),
                        ("H", "Is the data example covered?"),
                        ("I", "Data objective."),
                        ("J", "+ Data must"),
                        ("K", "Not read here"),
                    ],
                ),
            ],
        ),
        (
            "License",
            vec![
                (1, vec![("B", "© 2026 Example Association")]),
                (2, vec![("B", "The data tab is owned by Example e.V.")]),
                (
                    5,
                    vec![(
                        "B",
                        "This work has been licensed under Creative Commons Attribution - No Derivative Works 4.0 International.",
                    )],
                ),
            ],
        ),
    ])
}

/// Synthetic English EPUB with the public clause numbering and invented body text.
pub fn iso_42001_epub() -> Vec<u8> {
    iso_book("ISO/IEC 42001:2023", &iso_chapters())
}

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

pub(super) fn iso_book(edition: &str, chapters: &str) -> Vec<u8> {
    iso_book_with_mimetype(edition, chapters, "application/epub+zip")
}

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
