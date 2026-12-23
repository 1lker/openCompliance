//! Splits an uploaded questionnaire file into its questions, in file order.
//!
//! A file is an Excel workbook or CSV text; CSV text is one sheet with no name. In a sheet the
//! question column is the column whose header names a question in any language the app or the
//! public Trust Center is shown in (`header-words.json`: "Question", "Soru", "Frage", "質問"...),
//! and a column whose header names a section, category or domain gives each question its section;
//! a section written once above several questions carries down to them. A sheet with no such
//! header is a plain list when every filled row has one cell, in the same column.
//!
//! Unless the person chose the sheets after a preview, every sheet with a question header is read,
//! in workbook order; plain lists are read only when no sheet has a question header, so a cover
//! sheet of instructions is not taken for questions. When questions come from more than one sheet,
//! a question with no section takes its sheet's name. A column whose header names an answer is where
//! the answers go when the file is given back (`workbook`). Nothing in the file is run or followed:
//! formulas read as their stored values.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use serde::Deserialize;

use crate::framework_packs::publisher::xlsx::{COLUMNS_MAX, ROWS_MAX, Workbook};
use crate::limits::{TEXT_MAX, TITLE_MAX};

/// One question as the file lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedQuestion {
    pub section: Option<String>,
    pub question: String,
    /// Where the file asks for the answer, when it has an answer column.
    pub spot: Option<Spot>,
}

/// The cells of one question's row that are the customer's to have filled in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spot {
    pub sheet: String,
    /// The row, from 1.
    pub row: u32,
    /// The question's own column, from 0.
    pub question_column: u32,
    pub answer_column: u32,
    /// The column for a comment beside a chosen answer.
    pub comment_column: Option<u32>,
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
    /// The chosen sheets name a sheet the file does not have, twice, or an impossible column.
    UnknownChoice,
}

/// Where a sheet's questions are.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    /// The number of the header row (1-based); the rows below it are read. `None` reads every row.
    pub header_row: Option<u32>,
    /// The question column (0-based), when one was found.
    pub question_column: Option<u32>,
    /// The section column (0-based), when one was found.
    pub section_column: Option<u32>,
    /// The column the answers go into (0-based), when one was found.
    pub answer_column: Option<u32>,
    /// The column for a comment beside a chosen answer (0-based), when one was found.
    pub comment_column: Option<u32>,
}

/// A sheet the person chose to read, and where its questions are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SheetChoice {
    pub name: String,
    pub layout: Layout,
}

/// A column as the preview shows it: its header and the first value below it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnPreview {
    pub column: u32,
    pub header: Option<String>,
    pub sample: Option<String>,
}

/// One sheet as the preview shows it, before anything is stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SheetPreview {
    pub name: String,
    /// False for a sheet the file lists but whose cells could not be read.
    pub readable: bool,
    /// Where the questions were found; a sheet with columns but no question header suggests its
    /// first row with two filled cells as the header and leaves the question column for the person.
    pub layout: Layout,
    pub columns: Vec<ColumnPreview>,
    /// How many questions the layout reads, or why it reads none.
    pub questions: Result<usize, ParseFailure>,
    /// Whether an upload with no chosen sheets reads this sheet.
    pub read_by_default: bool,
}

/// A row's filled cells by 0-based column.
type Row = BTreeMap<u32, String>;

/// The longest header or sample text a preview carries.
const PREVIEW_TEXT_MAX: usize = 120;

#[derive(Deserialize)]
struct HeaderWords {
    question: BTreeMap<String, Vec<String>>,
    section: BTreeMap<String, Vec<String>>,
    answer: BTreeMap<String, Vec<String>>,
    comment: BTreeMap<String, Vec<String>>,
}

/// The words of every language that name each column, folded.
struct Words {
    question: Vec<String>,
    section: Vec<String>,
    answer: Vec<String>,
    comment: Vec<String>,
}

static WORDS: LazyLock<Words> = LazyLock::new(|| {
    let words: HeaderWords = serde_json::from_str(include_str!("header-words.json"))
        .expect("header-words.json is valid");
    let fold_all = |map: BTreeMap<String, Vec<String>>| {
        map.into_values()
            .flatten()
            .map(|word| fold(&word))
            .collect::<Vec<_>>()
    };
    Words {
        question: fold_all(words.question),
        section: fold_all(words.section),
        answer: fold_all(words.answer),
        comment: fold_all(words.comment),
    }
});

/// Lower case, with the Turkish capital İ read as i.
fn fold(text: &str) -> String {
    text.trim().to_lowercase().replace("i\u{307}", "i")
}

/// The most words a header cell has, and has alone in its row; a longer cell is a sentence, such
/// as an instruction.
const HEADER_WORDS_MAX: usize = 4;
const LONE_HEADER_WORDS_MAX: usize = 2;
/// The most characters a header cell in a script without case (Chinese, Japanese, Korean) has,
/// and has alone in its row.
const CASELESS_HEADER_CHARS_MAX: usize = 8;
const LONE_CASELESS_HEADER_CHARS_MAX: usize = 4;

/// Whether a header cell names one of `words`: as a whole word in a script with case, anywhere in
/// the cell in a script without case. A cell that ends like a sentence or is longer than a header
/// names nothing.
fn header_names(cell: &str, words: &[String], alone: bool) -> bool {
    let cell = fold(cell);
    if cell.ends_with(['.', '?', '!', '。', '？', '！']) || cell.chars().count() > TITLE_MAX {
        return false;
    }
    let tokens: BTreeSet<&str> = cell
        .split(|character: char| !character.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect();
    if tokens.len()
        > if alone {
            LONE_HEADER_WORDS_MAX
        } else {
            HEADER_WORDS_MAX
        }
    {
        return false;
    }
    words.iter().any(|word| {
        if word.chars().any(char::is_lowercase) {
            tokens.contains(word.as_str())
        } else {
            let most = if alone {
                LONE_CASELESS_HEADER_CHARS_MAX
            } else {
                CASELESS_HEADER_CHARS_MAX
            };
            cell.chars()
                .filter(|character| character.is_alphanumeric())
                .count()
                <= most
                && cell.contains(word.as_str())
        }
    })
}

/// A header without the hint in brackets after it: "Answer (Yes/No/N/A)" is "Answer".
fn without_brackets(cell: &str) -> &str {
    let name = cell.split(['(', '（', '[']).next().unwrap_or_default();
    if name.trim().is_empty() { cell } else { name }
}

/// The questions in `bytes`, an Excel workbook (a ZIP archive) or UTF-8 CSV text.
pub fn parse(bytes: Vec<u8>) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    parse_file(bytes, false)
}

/// The questions of the sheets the person chose, in workbook order.
pub fn parse_chosen(
    bytes: Vec<u8>,
    choices: &[SheetChoice],
) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    let mut names = BTreeSet::new();
    for choice in choices {
        let layout = choice.layout;
        let column_ok = |column: u32| column < COLUMNS_MAX;
        let columns = [
            layout.question_column,
            layout.section_column,
            layout.answer_column,
            layout.comment_column,
        ];
        let mut taken = BTreeSet::new();
        if !names.insert(choice.name.as_str())
            || layout.question_column.is_none()
            || !columns
                .into_iter()
                .flatten()
                .all(|column| column_ok(column) && taken.insert(column))
            || (layout.comment_column.is_some() && layout.answer_column.is_none())
            || layout
                .header_row
                .is_some_and(|row| row == 0 || row > ROWS_MAX)
        {
            return Err(ParseFailure::UnknownChoice);
        }
    }
    if choices.is_empty() {
        return Err(ParseFailure::UnknownChoice);
    }
    let mut read = Vec::new();
    each_sheet(bytes, false, |name, rows| {
        let Some(choice) = choices.iter().find(|choice| choice.name == name) else {
            return Ok(());
        };
        let rows = rows.ok_or(ParseFailure::UnknownChoice)?;
        read.push((name.to_owned(), questions(name, rows, choice.layout)?));
        Ok(())
    })?;
    if read.len() != choices.len() {
        return Err(ParseFailure::UnknownChoice);
    }
    combine(read)
}

/// Every sheet of `bytes` with where its questions are, how many there are, and whether an upload
/// with no chosen sheets reads it.
pub fn preview(bytes: Vec<u8>) -> Result<Vec<SheetPreview>, ParseFailure> {
    let mut previews = Vec::new();
    let mut layouts = Vec::new();
    each_sheet(bytes, false, |name, rows| {
        let Some(rows) = rows else {
            layouts.push(None);
            previews.push(SheetPreview {
                name: name.to_owned(),
                readable: false,
                layout: Layout::default(),
                columns: Vec::new(),
                questions: Err(ParseFailure::Unreadable),
                read_by_default: false,
            });
            return Ok(());
        };
        let layout = layout(rows);
        let questions = if layout.question_column.is_some() {
            questions(name, rows, layout).and_then(|found| {
                if found.is_empty() {
                    Err(ParseFailure::NoQuestions)
                } else {
                    Ok(found.len())
                }
            })
        } else {
            Err(ParseFailure::NoQuestions)
        };
        layouts.push(Some(layout));
        previews.push(SheetPreview {
            name: name.to_owned(),
            readable: true,
            layout,
            columns: columns(rows, layout.header_row),
            questions,
            read_by_default: false,
        });
        Ok(())
    })?;
    for (preview, read) in previews.iter_mut().zip(read_by_default(&layouts)) {
        preview.read_by_default = read;
    }
    Ok(previews)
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

/// Reads every sheet's questions as the sheet is read, so only one sheet's cells are held at a
/// time. A visitor's file is refused as soon as the sheets it would be read from hold more questions
/// than it may send: the sheets with a question header, or when none has one, the plain lists.
fn parse_file(bytes: Vec<u8>, visitor: bool) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    let mut sheets = Vec::new();
    let (mut headed, mut any_headed, mut listed, mut lists_over) = (0, false, 0, false);
    each_sheet(bytes, visitor, |name, rows| {
        let Some(rows) = rows else {
            sheets.push((name.to_owned(), None, Ok(Vec::new())));
            return Ok(());
        };
        let layout = layout(rows);
        let has_header = layout.header_row.is_some() && layout.question_column.is_some();
        let mut found = questions(name, rows, layout);
        let count = found.as_ref().map_or(0, Vec::len);
        if has_header {
            headed += count;
            if visitor && headed > VISITOR_QUESTIONS_MAX {
                return Err(ParseFailure::Unreadable);
            }
            any_headed = true;
            // Plain lists are not read once a sheet has a question header.
            for (_, held_layout, held) in &mut sheets {
                if held_layout.is_some_and(|held: Layout| held.header_row.is_none()) {
                    *held = Ok(Vec::new());
                }
            }
        } else if any_headed || lists_over {
            found = Ok(Vec::new());
        } else {
            listed += count;
            if visitor && listed > VISITOR_QUESTIONS_MAX {
                lists_over = true;
                found = Ok(Vec::new());
                for (_, _, held) in &mut sheets {
                    *held = Ok(Vec::new());
                }
            }
        }
        sheets.push((name.to_owned(), Some(layout), found));
        Ok(())
    })?;
    if lists_over && !any_headed {
        return Err(ParseFailure::Unreadable);
    }
    let layouts: Vec<Option<Layout>> = sheets.iter().map(|(_, layout, _)| *layout).collect();
    let mut read = Vec::new();
    for ((name, _, found), chosen) in sheets.into_iter().zip(read_by_default(&layouts)) {
        if chosen {
            read.push((name, found?));
        }
    }
    combine(read)
}

/// Hands each sheet of a workbook to `read` in workbook order, its rows with their row numbers or
/// `None` when its cells could not be read, then drops them; CSV text is one sheet with no name.
/// A visitor's workbook with a sheet that cannot be read is refused.
fn each_sheet(
    bytes: Vec<u8>,
    visitor: bool,
    mut read: impl FnMut(&str, Option<&[(u32, Row)]>) -> Result<(), ParseFailure>,
) -> Result<(), ParseFailure> {
    if bytes.starts_with(b"PK\x03\x04") {
        let mut workbook = if visitor {
            Workbook::visitor(bytes)
        } else {
            Workbook::open(bytes)
        }
        .ok_or(ParseFailure::Unreadable)?;
        let names: Vec<String> = workbook.sheet_names().map(str::to_owned).collect();
        for name in names {
            let rows: Option<Vec<(u32, Row)>> = workbook
                .cells(&name)
                .map(|cells| cells.into_iter().collect());
            if visitor && rows.is_none() {
                return Err(ParseFailure::Unreadable);
            }
            read(&name, rows.as_deref())?;
        }
        return Ok(());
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
    for (number, record) in (1..).zip(
        reader
            .records()
            .take(ROWS_MAX as usize + usize::from(visitor)),
    ) {
        let record = record.map_err(|_| ParseFailure::Unreadable)?;
        if visitor && (record.len() > COLUMNS_MAX as usize || rows.len() >= ROWS_MAX as usize) {
            return Err(ParseFailure::Unreadable);
        }
        let row: Row = record
            .iter()
            .enumerate()
            .filter(|(_, cell)| !cell.trim().is_empty())
            .filter_map(|(column, cell)| Some((u32::try_from(column).ok()?, cell.to_owned())))
            .filter(|(column, _)| *column < COLUMNS_MAX)
            .collect();
        rows.push((number, row));
    }
    read("", Some(&rows))
}

/// Where a sheet's questions are: under a question header, or in a plain list. A sheet with
/// neither suggests its first row with two filled cells as the header.
fn layout(rows: &[(u32, Row)]) -> Layout {
    let words = &*WORDS;
    for (number, row) in rows {
        // Of several question columns ("Question ID", "Question"), the one with the most text.
        let text_below = |column: u32| -> usize {
            rows.iter()
                .filter(|(below, _)| below > number)
                .filter_map(|(_, row)| row.get(&column))
                .map(|cell| cell.trim().chars().count())
                .sum()
        };
        let Some(question) = row
            .iter()
            .filter(|(_, cell)| header_names(cell, &words.question, row.len() == 1))
            .map(|(column, _)| (text_below(*column), std::cmp::Reverse(*column)))
            .max()
            .map(|(_, std::cmp::Reverse(column))| column)
        else {
            continue;
        };
        let section = row
            .iter()
            .find(|(column, cell)| {
                **column != question && header_names(cell, &words.section, false)
            })
            .map(|(column, _)| *column);
        // The customer's own text in a question's row is never taken for a place to write, unless
        // the header says nothing but "Answer": "Response type" and "Details" may hold guidance.
        // The person can still choose such a column. The plainer name goes first; when such a
        // column has text and there is another, neither is taken. A hint in brackets is no part of
        // a name.
        let has_text = |column: u32| {
            rows.iter()
                .filter(|(below, row)| below > number && row.contains_key(&question))
                .any(|(_, row)| row.contains_key(&column))
        };
        let to_fill = |names: &[String], over_text: bool, taken: &[Option<u32>]| {
            let (plain, longer): (Vec<_>, Vec<_>) = row
                .iter()
                .filter(|(column, _)| !taken.contains(&Some(**column)))
                .map(|(column, cell)| (*column, without_brackets(cell)))
                .filter(|(_, name)| header_names(name, names, false))
                .partition(|(_, name)| names.contains(&fold(name)));
            let empty = |columns: &[(u32, &str)]| {
                columns
                    .iter()
                    .map(|(column, _)| *column)
                    .find(|column| !has_text(*column))
            };
            match plain.as_slice() {
                [] => empty(&longer),
                [(column, _)] if has_text(*column) => {
                    (over_text && empty(&longer).is_none()).then_some(*column)
                }
                [(first, _), ..] => plain
                    .iter()
                    .all(|(column, _)| !has_text(*column))
                    .then_some(*first),
            }
        };
        let answer = to_fill(&words.answer, true, &[Some(question), section]);
        let comment =
            answer.and_then(|_| to_fill(&words.comment, false, &[Some(question), section, answer]));
        return Layout {
            header_row: Some(*number),
            question_column: Some(question),
            section_column: section,
            answer_column: answer,
            comment_column: comment,
        };
    }
    let filled = || rows.iter().filter(|(_, row)| !row.is_empty());
    let mut columns = filled().flat_map(|(_, row)| row.keys().copied());
    if let Some(first) = columns.next()
        && filled().all(|(_, row)| row.len() == 1)
        && columns.all(|column| column == first)
    {
        return Layout {
            header_row: None,
            question_column: Some(first),
            ..Layout::default()
        };
    }
    Layout {
        header_row: filled()
            .find(|(_, row)| row.len() > 1)
            .map(|(number, _)| *number),
        ..Layout::default()
    }
}

/// Which sheets an upload with no chosen sheets reads: those with a question header, or when no
/// sheet has one, the plain lists.
fn read_by_default(layouts: &[Option<Layout>]) -> Vec<bool> {
    let headed = |layout: &Option<Layout>| {
        layout.is_some_and(|layout| layout.header_row.is_some() && layout.question_column.is_some())
    };
    let any_headed = layouts.iter().any(headed);
    layouts
        .iter()
        .map(|layout| {
            if any_headed {
                headed(layout)
            } else {
                layout.is_some_and(|layout| layout.question_column.is_some())
            }
        })
        .collect()
}

/// The columns a preview shows: every column with a filled cell, with its header and first value.
fn columns(rows: &[(u32, Row)], header_row: Option<u32>) -> Vec<ColumnPreview> {
    let clip = |value: &str| {
        let value = value.trim();
        (!value.is_empty()).then(|| value.chars().take(PREVIEW_TEXT_MAX).collect::<String>())
    };
    let header = header_row.and_then(|wanted| {
        rows.iter()
            .find(|(number, _)| *number == wanted)
            .map(|(_, row)| row)
    });
    let mut columns: BTreeMap<u32, ColumnPreview> = BTreeMap::new();
    for (number, row) in rows {
        let below = header_row.is_none_or(|wanted| *number > wanted);
        for (column, cell) in row {
            if *number == header_row.unwrap_or(0) || below {
                let entry = columns.entry(*column).or_insert_with(|| ColumnPreview {
                    column: *column,
                    header: header
                        .and_then(|row| row.get(column))
                        .and_then(|cell| clip(cell)),
                    sample: None,
                });
                if below && entry.sample.is_none() {
                    entry.sample = clip(cell);
                }
            }
        }
    }
    columns.into_values().collect()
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

/// The questions below the header row, in its question column.
fn questions(
    sheet: &str,
    rows: &[(u32, Row)],
    layout: Layout,
) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    let Some(question_column) = layout.question_column else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    let mut section = None;
    for (number, row) in rows
        .iter()
        .filter(|(number, _)| layout.header_row.is_none_or(|header| *number > header))
    {
        if let Some(column) = layout.section_column
            && let Some(named) = text(row.get(&column).map_or("", String::as_str), TITLE_MAX)?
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
                spot: layout.answer_column.map(|answer_column| Spot {
                    sheet: sheet.to_owned(),
                    row: *number,
                    question_column,
                    answer_column,
                    comment_column: layout.comment_column,
                }),
            });
        }
    }
    Ok(found)
}

/// The questions of the sheets read, in order; with more than one sheet, a question with no
/// section takes its sheet's name.
fn combine(read: Vec<(String, Vec<ParsedQuestion>)>) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    let read: Vec<_> = read
        .into_iter()
        .filter(|(_, found)| !found.is_empty())
        .collect();
    if read.is_empty() {
        return Err(ParseFailure::NoQuestions);
    }
    let named = read.len() > 1;
    let mut all = Vec::new();
    for (name, found) in read {
        let fallback = if named { text(&name, TITLE_MAX)? } else { None };
        all.extend(found.into_iter().map(|mut question| {
            if question.section.is_none() {
                question.section.clone_from(&fallback);
            }
            question
        }));
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_sheet_is_read_in_any_app_language_and_a_bad_file_is_refused() {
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

        // Header words of every app language, a whole word in Latin script: "Sorumlu" is not
        // "Soru", and of "Soru No" and "Soru" the column with the questions' text wins.
        let turkish = "Bölüm,Soru No,Soru,Sorumlu\nErişim,1,MFA kullanılıyor mu?,Ana\n,2,Parolalar değişiyor mu?,Can\n";
        let access = Some("Erişim".to_owned());
        assert_eq!(
            parse(turkish.into()).unwrap(),
            [
                ParsedQuestion {
                    section: access.clone(),
                    question: "MFA kullanılıyor mu?".into(),
                    spot: None,
                },
                ParsedQuestion {
                    section: access,
                    question: "Parolalar değişiyor mu?".into(),
                    spot: None,
                },
            ]
        );
        let japanese = "分野,質問内容\nアクセス,多要素認証を使っていますか？\n";
        assert_eq!(
            parse(japanese.into()).unwrap()[0].section.as_deref(),
            Some("アクセス")
        );
        let korean = "질문 내용\n접근 통제를 하십니까?\n";
        assert_eq!(
            parse(korean.into()).unwrap()[0].question,
            "접근 통제를 하십니까?"
        );
        // An instruction line is not a header in a script without spaces either.
        let chinese = "请回答以下所有问题,\n类别,问题\n访问,是否使用多因素认证？\n";
        assert_eq!(
            parse(chinese.into()).unwrap()[0].question,
            "是否使用多因素认证？"
        );

        // Every sheet with a question header is read; a sheet without a section column names
        // the section, and a cover sheet of single cells is skipped unless chosen.
        let sheets = |sheets: &[(&str, &str)]| {
            let listed = (1..=sheets.len())
                .zip(sheets)
                .map(|(index, (name, _))| format!(r#"<sheet name="{name}" id="s{index}"/>"#))
                .collect::<String>();
            let relations = (1..=sheets.len())
                .map(|index| {
                    format!(r#"<Relationship Id="s{index}" Target="worksheets/sheet{index}.xml"/>"#)
                })
                .collect::<String>();
            let parts: Vec<(String, String)> = (1..=sheets.len())
                .zip(sheets)
                .map(|(index, (_, cells))| {
                    (
                        format!("xl/worksheets/sheet{index}.xml"),
                        format!("<worksheet>{cells}</worksheet>"),
                    )
                })
                .collect();
            let mut files = vec![
                (
                    "[Content_Types].xml".to_owned(),
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
                        .to_owned(),
                ),
                (
                    "xl/workbook.xml".to_owned(),
                    format!("<workbook>{listed}</workbook>"),
                ),
                (
                    "xl/_rels/workbook.xml.rels".to_owned(),
                    format!("<Relationships>{relations}</Relationships>"),
                ),
            ];
            files.extend(parts);
            zip(&files
                .iter()
                .map(|(name, text)| (name.as_str(), text.as_str()))
                .collect::<Vec<_>>())
        };
        let cell = |at: &str, value: &str| format!(r#"<c r="{at}"><v>{value}</v></c>"#);
        let notes = cell("A1", "Bitte beantworten Sie alle Fragen") + &cell("A2", "Danke.");
        let access = cell("A1", "Frage") + &cell("B1", "Antwort") + &cell("A2", "MFA aktiv?");
        let operations = cell("A2", "Kategorie")
            + &cell("B2", "Fragen")
            + &cell("A3", "Backup")
            + &cell("B3", "Gesichert?")
            + &cell("B4", "Getestet?");
        let book = sheets(&[
            ("Hinweise", &notes),
            ("Zugriff", &access),
            ("Betrieb", &operations),
        ]);
        let found = parse(book.clone()).unwrap();
        let sections: Vec<_> = found
            .iter()
            .map(|q| (q.section.as_deref(), q.question.as_str()))
            .collect();
        assert_eq!(
            sections,
            [
                (Some("Zugriff"), "MFA aktiv?"),
                (Some("Backup"), "Gesichert?"),
                (Some("Backup"), "Getestet?")
            ]
        );
        let previews = preview(book.clone()).unwrap();
        let summary: Vec<_> = previews
            .iter()
            .map(|sheet| {
                (
                    sheet.name.as_str(),
                    sheet.layout,
                    sheet.questions,
                    sheet.read_by_default,
                )
            })
            .collect();
        let layout = |header_row, question_column, section_column| Layout {
            header_row,
            question_column,
            section_column,
            ..Layout::default()
        };
        assert_eq!(
            summary,
            [
                ("Hinweise", layout(None, Some(0), None), Ok(2), false),
                (
                    "Zugriff",
                    Layout {
                        answer_column: Some(1),
                        ..layout(Some(1), Some(0), None)
                    },
                    Ok(1),
                    true
                ),
                ("Betrieb", layout(Some(2), Some(1), Some(0)), Ok(2), true),
            ]
        );
        assert_eq!(
            previews[1].columns[1],
            ColumnPreview {
                column: 1,
                header: Some("Antwort".into()),
                sample: None
            }
        );
        // The customer's guidance is no place for a comment, and the plainer header gets the answer.
        let guided = "Question,Details,Response date,Response\nBackups?,Say how often,,\n";
        let guided = preview(guided.into()).unwrap()[0].layout;
        assert_eq!(
            (guided.answer_column, guided.comment_column),
            (Some(3), None)
        );
        let unclear = "Question,Response,Response date\nBackups?,Select,\n";
        let unclear = preview(unclear.into()).unwrap()[0].layout;
        assert_eq!(unclear.answer_column, None);
        let choose = |name: &str, layout| SheetChoice {
            name: name.into(),
            layout,
        };
        assert_eq!(
            parse_chosen(
                book.clone(),
                &[choose("Hinweise", layout(None, Some(0), None))]
            )
            .unwrap()[1]
                .question,
            "Danke."
        );
        for wrong in [
            vec![choose("Fehlt", layout(None, Some(0), None))],
            vec![choose("Zugriff", layout(Some(1), None, None))],
            vec![choose("Zugriff", layout(Some(1), Some(0), None)); 2],
            Vec::new(),
        ] {
            assert_eq!(
                parse_chosen(book.clone(), &wrong),
                Err(ParseFailure::UnknownChoice)
            );
        }
    }
}
