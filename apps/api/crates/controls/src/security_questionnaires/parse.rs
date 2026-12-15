//! Splits an uploaded questionnaire file into its questions, in file order.
//!
//! A file is an Excel workbook or CSV text. Its question column is the column whose header names a
//! question ("Question", "Questions", "Security question"...); a column whose header names a
//! section, category or domain gives each question its section, and a section written once above
//! several questions carries down to them. A file with no such header is read as a plain list
//! only when every filled row has one cell. In a workbook the first sheet that holds questions is
//! read. Nothing in the file is run or followed: formulas read as their stored values.

use std::collections::BTreeMap;

use crate::framework_packs::publisher::xlsx::{ROWS_MAX, Workbook};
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
    if bytes.starts_with(b"PK\x03\x04") {
        let mut workbook = Workbook::open(bytes).ok_or(ParseFailure::Unreadable)?;
        let names: Vec<String> = workbook.sheet_names().map(str::to_owned).collect();
        let mut failure = ParseFailure::NoQuestions;
        for name in names {
            let Some(cells) = workbook.cells(&name) else {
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
    for record in reader.records().take(ROWS_MAX as usize) {
        let record = record.map_err(|_| ParseFailure::Unreadable)?;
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
    use crate::framework_packs::publisher::fixtures::workbook;

    fn question(section: Option<&str>, question: &str) -> ParsedQuestion {
        ParsedQuestion {
            section: section.map(str::to_owned),
            question: question.to_owned(),
        }
    }

    #[test]
    fn a_csv_with_a_question_header_gives_its_questions_with_sections_carried_down() {
        let file = "Customer security review,,\n\
                    ID,Category,Question,Response\n\
                    1,Encryption,Do you encrypt data at rest?,\n\
                    2,,\"Do you encrypt data\nin transit?\",\n\
                    ,,,\n\
                    3,Access,Do you enforce MFA?,Yes\n";
        assert_eq!(
            parse(file.as_bytes().to_vec()),
            Ok(vec![
                question(Some("Encryption"), "Do you encrypt data at rest?"),
                question(Some("Encryption"), "Do you encrypt data\nin transit?"),
                question(Some("Access"), "Do you enforce MFA?"),
            ])
        );
    }

    #[test]
    fn a_one_column_list_without_a_header_is_read_line_by_line() {
        let file = "\u{feff}Do you run background checks?\n\nIs there an incident response plan?\n";
        assert_eq!(
            parse(file.as_bytes().to_vec()),
            Ok(vec![
                question(None, "Do you run background checks?"),
                question(None, "Is there an incident response plan?"),
            ])
        );
    }

    #[test]
    fn a_table_without_a_question_column_has_no_questions() {
        assert_eq!(
            parse(b"Name,Owner\nLaptop,Ana\n".to_vec()),
            Err(ParseFailure::NoQuestions)
        );
        assert_eq!(
            parse(b"Question\n\n".to_vec()),
            Err(ParseFailure::NoQuestions)
        );
    }

    #[test]
    fn a_binary_file_is_unreadable_and_an_overlong_question_is_refused() {
        assert_eq!(parse(vec![0xff, 0xfe, 0x00]), Err(ParseFailure::Unreadable));
        assert_eq!(
            parse(b"PK\x03\x04not a workbook".to_vec()),
            Err(ParseFailure::Unreadable)
        );
        let long = format!("Question\n{}\n", "a".repeat(TEXT_MAX + 1));
        assert_eq!(parse(long.into_bytes()), Err(ParseFailure::TextTooLong));
    }

    #[test]
    fn a_workbook_is_read_from_its_first_sheet_with_questions() {
        let file = workbook(&[
            (
                "Instructions",
                vec![
                    (1, vec![("A", "Answer every row.")]),
                    (2, vec![("A", "Thanks"), ("B", "x")]),
                ],
            ),
            (
                "Security",
                vec![
                    (2, vec![("A", "Domain"), ("B", "Security question")]),
                    (3, vec![("A", "Network"), ("B", "Do you use a firewall?")]),
                    (4, vec![("B", "Do you segment production?")]),
                ],
            ),
        ]);
        assert_eq!(
            parse(file),
            Ok(vec![
                question(Some("Network"), "Do you use a firewall?"),
                question(Some("Network"), "Do you segment production?"),
            ])
        );
    }
}
