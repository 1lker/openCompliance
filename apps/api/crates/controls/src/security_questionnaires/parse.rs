//! Splits an uploaded questionnaire file into its questions, in file order.
//!
//! A file is an Excel workbook or CSV text. Its question column is the column whose header names a
//! question ("Question", "Questions", "Security question"...); a column whose header names a
//! section, category or domain gives each question its section, and a section written once above
//! several questions carries down to them. A file with no such header is read as a plain list
//! only when every filled row has one cell. In a workbook the first sheet that holds questions is
//! read. Nothing in the file is run or followed: formulas read as their stored values.

use std::collections::BTreeMap;

use crate::framework_packs::publisher::xlsx::{COLUMNS_MAX, ROWS_MAX, Workbook};
use crate::limits::{TEXT_MAX, TITLE_MAX};

/// One question as the file lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedQuestion {
    pub section: Option<String>,
    pub question: String,
}

/// Why a file gave no questions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseFailure {
    /// Neither an Excel workbook nor CSV text.
    Unreadable,
    /// Readable, but no question column and no plain list of questions.
    NoQuestions,
    /// A question or section is longer than the questionnaire keeps.
    TextTooLong,
}

/// A row's filled cells by 0-based column.
type Row = BTreeMap<u32, String>;

/// The questions in `bytes`, an Excel workbook (a ZIP archive) or UTF-8 CSV text.
pub fn parse(bytes: Vec<u8>) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    parse_file(bytes, false)
}

const VISITOR_QUESTIONS_MAX: usize = 500;

/// Bound both the source and the expanded data before creating public records.
pub fn visitor(bytes: Vec<u8>, csv: bool) -> Option<Vec<ParsedQuestion>> {
    if csv == bytes.starts_with(b"PK\x03\x04")
        || (csv && bytes.trim_ascii_start().starts_with(b"%PDF-"))
    {
        return None;
    }
    let found = parse_file(bytes, true).ok()?;
    (found.len() <= VISITOR_QUESTIONS_MAX
        && found.iter().all(|q| {
            !q.question.contains('\0') && !q.section.as_deref().unwrap_or_default().contains('\0')
        }))
    .then_some(found)
}

fn parse_file(bytes: Vec<u8>, visitor: bool) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    if bytes.starts_with(b"PK\x03\x04") {
        let mut workbook = if visitor {
            Workbook::visitor(bytes)
        } else {
            Workbook::open(bytes)
        }
        .ok_or(ParseFailure::Unreadable)?;
        let names: Vec<String> = workbook.sheet_names().map(str::to_owned).collect();
        let mut failure = ParseFailure::NoQuestions;
        for name in names {
            let Some(cells) = workbook.cells(&name) else {
                if visitor {
                    return Err(ParseFailure::Unreadable);
                }
                continue;
            };
            let rows: Vec<Row> = cells.into_values().collect();
            match questions(&rows) {
                Ok(found) => return Ok(found),
                Err(ParseFailure::NoQuestions) => {}
                Err(other) => failure = other,
            }
        }
        return Err(failure);
    }
    let text = String::from_utf8(bytes).map_err(|_| ParseFailure::Unreadable)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    if text.contains('\0') {
        return Err(ParseFailure::Unreadable);
    }
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(text.as_bytes());
    let mut rows = Vec::new();
    // A CSV file is read as far as a workbook sheet is: its first `ROWS_MAX` rows.
    for record in reader
        .records()
        .take(ROWS_MAX as usize + usize::from(visitor))
    {
        let record = record.map_err(|_| ParseFailure::Unreadable)?;
        if visitor && (record.len() > COLUMNS_MAX as usize || rows.len() >= ROWS_MAX as usize) {
            return Err(ParseFailure::Unreadable);
        }
        let row: Row = record
            .iter()
            .enumerate()
            .filter(|(_, cell)| !cell.trim().is_empty())
            .filter_map(|(column, cell)| Some((u32::try_from(column).ok()?, cell.to_owned())))
            .collect();
        rows.push(row);
    }
    questions(&rows)
}

fn header_names(cell: &str, words: &[&str]) -> bool {
    let cell = cell.trim().to_lowercase();
    words.iter().any(|word| cell.contains(word))
}

/// The question column and the section column of the header row, and the index of that row.
fn header(rows: &[Row]) -> Option<(usize, u32, Option<u32>)> {
    rows.iter().enumerate().find_map(|(index, row)| {
        let question = row
            .iter()
            .find(|(_, cell)| header_names(cell, &["question"]))
            .map(|(column, _)| *column)?;
        let section = row
            .iter()
            .find(|(column, cell)| {
                **column != question && header_names(cell, &["section", "category", "domain"])
            })
            .map(|(column, _)| *column);
        Some((index, question, section))
    })
}

fn text(value: &str, maximum: usize) -> Result<Option<String>, ParseFailure> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.chars().count() > maximum {
        return Err(ParseFailure::TextTooLong);
    }
    Ok(Some(value.to_owned()))
}

fn questions(rows: &[Row]) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    let mut found = Vec::new();
    match header(rows) {
        Some((index, question_column, section_column)) => {
            let mut section = None;
            for row in &rows[index + 1..] {
                if let Some(column) = section_column
                    && let Some(named) =
                        text(row.get(&column).map_or("", String::as_str), TITLE_MAX)?
                {
                    section = Some(named);
                }
                if let Some(question) = text(
                    row.get(&question_column).map_or("", String::as_str),
                    TEXT_MAX,
                )? {
                    found.push(ParsedQuestion {
                        section: section.clone(),
                        question,
                    });
                }
            }
        }
        None => {
            for row in rows {
                if row.len() > 1 {
                    return Err(ParseFailure::NoQuestions);
                }
                if let Some(cell) = row.values().next()
                    && let Some(question) = text(cell, TEXT_MAX)?
                {
                    found.push(ParsedQuestion {
                        section: None,
                        question,
                    });
                }
            }
        }
    }
    if found.is_empty() {
        return Err(ParseFailure::NoQuestions);
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_binary_file_is_unreadable_and_an_overlong_question_is_refused() {
        assert_eq!(parse(vec![0xff, 0xfe, 0x00]), Err(ParseFailure::Unreadable));
        assert_eq!(
            parse(b"PK\x03\x04not a workbook".to_vec()),
            Err(ParseFailure::Unreadable)
        );
        let long = format!("Question\n{}\n", "a".repeat(TEXT_MAX + 1));
        assert_eq!(parse(long.into_bytes()), Err(ParseFailure::TextTooLong));
        use crate::framework_packs::publisher::fixtures::zip;
        let book = |extra: &str, shared: &str, sheet: &str| {
            zip(&[
                (
                    "[Content_Types].xml",
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
                ),
                (
                    "xl/workbook.xml",
                    r#"<workbook><sheet name="Review" id="one"/></workbook>"#,
                ),
                (
                    "xl/_rels/workbook.xml.rels",
                    r#"<Relationships><Relationship Id="one" Target="worksheets/sheet1.xml"/></Relationships>"#,
                ),
                ("xl/sharedStrings.xml", shared),
                ("xl/worksheets/sheet1.xml", sheet),
                (extra, "ignored"),
            ])
        };
        let sheet = r#"<worksheet><c r="A1"><v>Encrypted?</v></c></worksheet>"#;
        let printer = "xl/printerSettings/printerSettings1.bin";
        assert_eq!(
            visitor(book(printer, "", sheet), false).unwrap()[0].question,
            "Encrypted?"
        );
        let shared = format!("<sst><si><t>{}</t></si></sst>", "a".repeat(1024));
        let cells = (1..=4096)
            .map(|row| format!(r#"<c r="B{row}" t="s"><v>0</v></c>"#))
            .collect::<Vec<_>>()
            .join("");
        let repeated = format!(
            r#"<worksheet><c r="A1"><v>Question</v></c><c r="A2"><v>Encrypted?</v></c>{cells}</worksheet>"#
        );
        for invalid in [
            book("xl/VbaProject.BIN", "", sheet),
            book(
                printer,
                "",
                &format!("{sheet}{}", " ".repeat(8 * 1024 * 1024)),
            ),
            book(printer, &shared, &repeated),
        ] {
            assert!(visitor(invalid, false).is_none());
        }
    }
}
