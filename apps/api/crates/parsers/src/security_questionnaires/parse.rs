//! Splits an uploaded questionnaire file into its questions, in file order.
//!
//! A file is an Excel workbook, a Word document or CSV text; CSV text is one sheet with no name,
//! and each table of a document is a sheet (`document`). In a sheet the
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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;

use open_compliance_core::csv_export::unguarded;
use serde::Deserialize;

use super::document;
use crate::control_register::policies::CONTENT_MAX;
use crate::framework_packs::publisher::xlsx::{COLUMNS_MAX, Formats, ROWS_MAX, Workbook};
use crate::limits::{TEXT_MAX, TITLE_MAX};

/// One question as the file lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedQuestion {
    pub section: Option<String>,
    pub question: String,
    /// Where the file asks for the answer, when it has an answer column.
    pub spot: Option<Spot>,
    /// What stands in the answer's place already, when the file is read for that.
    pub written: Option<Written>,
}

/// What an answered questionnaire says beside one question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    /// The sheet or table; empty for CSV text and for the questions in a document's text.
    pub sheet: String,
    /// The row, from 1. A question in a document's text has none.
    pub row: Option<u32>,
    pub answer: Result<String, LeftOut>,
    /// Whether the row may be no question with its answer: it may head another table, or the
    /// answer has boxes to tick.
    pub is_unsure: bool,
    /// Whether the answer is a number that its cell may show in another way, such as with a unit.
    pub is_number_unsure: bool,
}

/// Why a question of an answered questionnaire gives no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeftOut {
    /// Nothing, or only a prompt such as "Select an option", stands in its answer's place.
    NoAnswer,
    /// The question or the answer is longer than the library keeps.
    TooLong,
    /// The customer filled it in.
    Theirs,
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
    /// The nearest text above the answer cell that no answer replaces: the header of its column.
    pub answer_name: Option<String>,
    /// The column for a comment beside a chosen answer.
    pub comment_column: Option<u32>,
    pub comment_name: Option<String>,
    /// Whether the answer cell holds text already.
    pub is_filled: bool,
}

impl Written {
    /// What the answer and comment cells of a row say. A choice and the text beside it are one
    /// answer, on lines of their own.
    fn beside(
        sheet: &str,
        number: u32,
        row: &Row,
        columns: &Layout,
        about: About<'_>,
        is_theirs: bool,
    ) -> Self {
        let mut lines: Vec<&str> = Vec::new();
        let mut is_number_unsure = false;
        for (column, cell) in [columns.answer_column, columns.comment_column]
            .into_iter()
            .filter_map(|column| Some((column?, row.get(&column?)?)))
        {
            is_number_unsure |= about
                .doubtful
                .is_some_and(|doubtful| doubtful.contains(&(number, column)));
            let cell = cell.trim_matches(|character: char| {
                character.is_whitespace() || character == '\u{feff}'
            });
            // A dash alone says that nothing was filled in.
            let says_something =
                cell.chars().any(char::is_alphanumeric) || document::has_form(cell);
            if says_something && !is_prompt(cell) && !is_error_value(cell) && !lines.contains(&cell)
            {
                lines.push(cell);
            }
        }
        let answer = lines.join("\n");
        Self {
            sheet: sheet.to_owned(),
            row: Some(number),
            is_unsure: document::has_form(&answer),
            is_number_unsure,
            answer: if answer.is_empty() {
                Err(LeftOut::NoAnswer)
            } else if is_theirs {
                Err(LeftOut::Theirs)
            } else if answer.chars().count() > CONTENT_MAX {
                Err(LeftOut::TooLong)
            } else {
                Ok(answer)
            },
        }
    }

    fn checked(mut self, is_long: bool, is_unsure: bool, is_text: bool) -> Self {
        if is_long && self.answer.is_ok() {
            self.answer = Err(LeftOut::TooLong);
        }
        self.is_unsure |= is_unsure;
        if is_text {
            self.row = None;
        }
        self
    }
}

/// Whether a cell holds what a spreadsheet shows for a formula that failed: `#REF!`, or `#N/A` in
/// the languages that have another word for it.
fn is_error_value(cell: &str) -> bool {
    let Some(name) = cell.strip_prefix('#') else {
        return false;
    };
    matches!(name, "N/A" | "N/D" | "N/B" | "NB" | "NV" | "YOK")
        || (name.ends_with(['!', '?'])
            && name.chars().all(|character| {
                character.is_uppercase()
                    || character.is_ascii_digit()
                    || matches!(character, '/' | '.' | '_' | '!' | '?' | '¡' | '¿')
            }))
}

/// The most words a prompt in an answer's place has.
const PROMPT_WORDS_MAX: usize = 6;

/// Whether a text only asks for a choice, such as "Select an option" or "- Please choose -".
fn is_prompt(cell: &str) -> bool {
    let cell = fold(cell);
    let cell = cell.trim_matches(|character: char| !character.is_alphanumeric());
    cell.split_whitespace().count() <= PROMPT_WORDS_MAX
        && WORDS.prompts.iter().any(|prompt| {
            if prompt.chars().any(char::is_lowercase) {
                cell.strip_prefix(prompt.as_str())
                    .is_some_and(|rest| !rest.starts_with(char::is_alphanumeric))
            } else {
                cell.chars().count() <= CASELESS_PROMPT_CHARS_MAX && cell.contains(prompt.as_str())
            }
        })
}

/// The most characters a prompt in a script without case has.
const CASELESS_PROMPT_CHARS_MAX: usize = 16;

/// Why a file gave no questions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseFailure {
    /// Neither an Excel workbook, a Word document nor CSV text.
    Unreadable,
    /// Readable, but no question column and no plain list of questions.
    NoQuestions,
    /// A question or section is longer than the questionnaire keeps.
    TextTooLong,
    /// The chosen sheets name a sheet the file does not have, twice, or an impossible column.
    UnknownChoice,
    /// The cells hold more text than is read.
    TooLarge,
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

impl Layout {
    /// Whether these are surely questions: under a question header.
    fn asks(&self) -> bool {
        self.question_column.is_some() && self.header_row.is_some()
    }
}

/// A sheet the person chose to read, and where its questions are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SheetChoice {
    pub name: String,
    pub layout: Layout,
    /// What the person joined and split, for the text of a PDF only.
    pub changes: Option<QuestionChanges>,
}

/// Which of the questions found in a sheet the person joined, and where they split one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuestionChanges {
    /// How many questions the person saw, so that no change meets another list.
    pub found: usize,
    /// The questions, from 0, that go on with the one above them.
    pub joined: BTreeSet<usize>,
    /// The question, from 0, and the sign in it, from 0, where another question starts.
    pub splits: BTreeSet<(usize, usize)>,
}

/// The most questions the text of a PDF may hold: far more than any questionnaire asks.
const PDF_QUESTIONS_MAX: usize = 10_000;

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
    /// Whether the workbook hides the sheet.
    pub hidden: bool,
    /// Where the questions were found; a sheet with columns but no question header suggests its
    /// first row with two filled cells as the header and leaves the question column for the person.
    pub layout: Layout,
    pub columns: Vec<ColumnPreview>,
    /// How many questions the layout reads, or why it reads none.
    pub questions: Result<usize, ParseFailure>,
    /// Those questions.
    pub found: Vec<ParsedQuestion>,
    /// Whether an upload with no chosen sheets reads this sheet.
    pub read_by_default: bool,
}

/// A row's filled cells by 0-based column.
pub type Row = BTreeMap<u32, String>;

/// The longest header or sample text a preview carries.
const PREVIEW_TEXT_MAX: usize = 120;

#[derive(Deserialize)]
struct HeaderWords {
    question: BTreeMap<String, Vec<String>>,
    section: BTreeMap<String, Vec<String>>,
    answer: BTreeMap<String, Vec<String>>,
    comment: BTreeMap<String, Vec<String>>,
    other: BTreeMap<String, Vec<String>>,
    theirs: BTreeMap<String, Vec<String>>,
    ours: BTreeMap<String, Vec<String>>,
    lower: BTreeMap<String, Vec<String>>,
    closed: BTreeMap<String, Vec<String>>,
    titles: BTreeMap<String, Vec<String>>,
    prompts: BTreeMap<String, Vec<String>>,
}

/// The words of every language that name each column, folded.
struct Words {
    question: Vec<String>,
    section: Vec<String>,
    answer: Vec<String>,
    comment: Vec<String>,
    /// Words that say a column named after an answer or a comment holds something else.
    other: Vec<String>,
    /// Words that say such a column is filled in by the customer, or was before.
    theirs: Vec<String>,
    /// Words that may stand beside the word for an answer or a comment in the name of a column
    /// that is ours to fill. The longest come first.
    ours: Vec<String>,
    /// Words that name a column of another table below the questions.
    lower: Vec<String>,
    /// Phrases that say a block or a sheet is not ours to fill.
    closed: Vec<String>,
    /// More of them, for a line of its own in a document.
    titles: Vec<String>,
    /// How a text starts that asks for a choice in the answer's place.
    prompts: Vec<String>,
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
    let mut ours = fold_all(words.ours);
    ours.sort_by_key(|word| std::cmp::Reverse(word.len()));
    Words {
        question: fold_all(words.question),
        section: fold_all(words.section),
        answer: fold_all(words.answer),
        comment: fold_all(words.comment),
        other: fold_all(words.other),
        theirs: fold_all(words.theirs),
        ours,
        lower: fold_all(words.lower),
        closed: fold_all(words.closed),
        titles: fold_all(words.titles),
        prompts: fold_all(words.prompts),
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
    // Most cells of a sheet are longer than a header; a character takes four bytes at most.
    if cell.trim().len() > 4 * TITLE_MAX {
        return false;
    }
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

/// Whether a header without its hints says nothing but one of `words` and whose it is: "Answer" and
/// "Vendor response", but not "Response rating" or "Incident response".
fn is_ours(name: &str, words: &[String]) -> bool {
    let is_cased = |word: &&String| word.chars().any(char::is_lowercase);
    header_names(name, words, false)
        && fold(name)
            .split(|character: char| !character.is_alphanumeric())
            .all(|token| {
                let known = || words.iter().chain(&WORDS.ours);
                if known().filter(is_cased).any(|word| word == token) {
                    return true;
                }
                // Words of a script without case stand together.
                let mut rest = token.to_owned();
                for word in known().filter(|word| !is_cased(word)) {
                    rest = rest.replace(word.as_str(), "");
                }
                rest.is_empty()
            })
}

/// Whether a cell or a line says nothing but that an answer goes beside or below it.
pub fn names_answer(cell: &str) -> bool {
    is_ours(without_brackets(cell), &WORDS.answer)
}

/// Whether a cell says that the question itself stands beside it.
pub fn heads_question(cell: &str) -> bool {
    is_plain_question(without_brackets(cell))
}

/// A header without the hints in brackets at its end: "Answer (Yes/No/N/A)" is "Answer", and
/// "Question (1): Describe your backups (how often)" does not become "Question".
fn without_brackets(cell: &str) -> &str {
    // Starts with the name itself, so what stands before a bracket is never blank.
    let mut name = cell.trim_start();
    loop {
        let shown =
            name.trim_end_matches(|character: char| character.is_whitespace() || character == ':');
        let mut depth = 0_usize;
        // The bracket that opens the last hint, which may hold brackets of its own.
        let open = shown
            .char_indices()
            .rev()
            .map_while(|(at, character)| {
                match character {
                    ')' | '）' | ']' => depth += 1,
                    '(' | '（' | '[' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                (depth > 0 || matches!(character, '(' | '（' | '[')).then_some((at, depth))
            })
            .find(|(_, depth)| *depth == 0)
            .map(|(at, _)| at);
        match open {
            Some(open) if open > 0 => name = &shown[..open],
            _ => return name,
        }
    }
}

/// The fewest words of a hint that stands after a dash instead of in brackets.
const HINT_WORDS_MIN: usize = 4;

/// A header without its hints, also one after a dash or on a line of its own: "Answer - please be
/// as detailed as you can".
fn without_hint(cell: &str) -> &str {
    let name = without_brackets(cell);
    [" - ", " – ", " — ", "\n"]
        .iter()
        .filter_map(|mark| name.split_once(mark))
        .filter(|(_, hint)| hint.split_whitespace().count() >= HINT_WORDS_MIN)
        .map(|(name, _)| name)
        .min_by_key(|name| name.len())
        .unwrap_or(name)
}

/// The questions in `bytes`, an Excel workbook (a ZIP archive) or UTF-8 CSV text.
pub fn parse(bytes: Vec<u8>) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    parse_file(File::Sent(bytes), false)
}

/// The questions in the text of a PDF without form fields, in the parts the person chose or else
/// in all that surely have some.
pub fn parse_pdf_text(
    markdown: Vec<u8>,
    choices: Option<&[SheetChoice]>,
) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    let file = File::PdfText(markdown);
    let questions = match choices {
        None => parse_file(file, false),
        Some(choices) => read_chosen(file, choices, Purpose::Fill),
    }?;
    if questions.len() > PDF_QUESTIONS_MAX {
        return Err(ParseFailure::TooLarge);
    }
    Ok(questions)
}

/// The questions of the sheets the person chose, in workbook order.
pub fn parse_chosen(
    bytes: Vec<u8>,
    choices: &[SheetChoice],
) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    read_chosen(File::Sent(bytes), choices, Purpose::Fill)
}

/// The questions of the chosen sheets of an answered questionnaire, each with what is `written`
/// beside it. Every sheet needs an answer column.
pub fn parse_answered(
    bytes: Vec<u8>,
    choices: &[SheetChoice],
) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    if choices
        .iter()
        .any(|choice| choice.layout.answer_column.is_none())
    {
        return Err(ParseFailure::UnknownChoice);
    }
    read_chosen(File::Sent(bytes), choices, Purpose::Read)
}

fn read_chosen(
    file: File,
    choices: &[SheetChoice],
    purpose: Purpose,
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
    let is_pdf_text = matches!(file, File::PdfText(_));
    if !is_pdf_text && choices.iter().any(|choice| choice.changes.is_some()) {
        return Err(ParseFailure::UnknownChoice);
    }
    let mut read = Vec::new();
    each_sheet(file, purpose, |name, rows, about| {
        let Some(choice) = choices.iter().find(|choice| choice.name == name) else {
            return Ok(());
        };
        let rows = rows.ok_or(ParseFailure::UnknownChoice)?;
        let found = questions(name, rows, choice.layout, layout(rows, about), about)?;
        let found = match &choice.changes {
            Some(changes) => rearranged(&found, changes)?,
            None => found,
        };
        read.push((name.to_owned(), found));
        Ok(())
    })?;
    if read.len() != choices.len() {
        return Err(ParseFailure::UnknownChoice);
    }
    combine(read)
}

/// The questions as the person joined and split them. The person sends places only, so the text is
/// what was found: one space goes in where two questions are joined, and the space around a split
/// goes away. Each stands in the section of the question it starts in.
fn rearranged(
    found: &[ParsedQuestion],
    changes: &QuestionChanges,
) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    let QuestionChanges { joined, splits, .. } = changes;
    if found.len() != changes.found
        || joined.contains(&0)
        || joined.last().is_some_and(|last| *last >= found.len())
        || splits.last().is_some_and(|(last, _)| *last >= found.len())
        || found.len() + splits.len() > PDF_QUESTIONS_MAX
    {
        return Err(ParseFailure::UnknownChoice);
    }
    let mut questions: Vec<ParsedQuestion> = Vec::with_capacity(found.len() + splits.len());
    let mut add = |part: &str, section: &Option<String>| {
        let question = text(part, TEXT_MAX)?.ok_or(ParseFailure::UnknownChoice)?;
        questions.push(ParsedQuestion {
            section: section.clone(),
            question,
            spot: None,
            written: None,
        });
        Ok(())
    };
    // The question that may still go on, with the section it starts in.
    let mut open: Option<(String, &Option<String>)> = None;
    for (index, asked) in found.iter().enumerate() {
        let mut wanted = splits
            .range((index, 0)..=(index, usize::MAX))
            .map(|(_, at)| *at)
            .peekable();
        let mut from = 0;
        let mut before = None;
        let mut parts = Vec::new();
        for (at, (byte, sign)) in asked.question.char_indices().enumerate() {
            if wanted.next_if_eq(&at).is_some() {
                let is_between_words = before.is_some_and(|before| {
                    is_space(before) || is_unspaced(before) || is_unspaced(sign)
                });
                if !is_between_words {
                    return Err(ParseFailure::UnknownChoice);
                }
                parts.push(&asked.question[from..byte]);
                from = byte;
            }
            before = Some(sign);
        }
        if wanted.next().is_some() {
            return Err(ParseFailure::UnknownChoice);
        }
        parts.push(&asked.question[from..]);
        for (place, part) in parts.into_iter().enumerate() {
            match &mut open {
                Some((above, _)) if place == 0 && joined.contains(&index) => {
                    let is_close = above.ends_with(is_unspaced) && part.starts_with(is_unspaced);
                    if !is_close {
                        above.push(' ');
                    }
                    above.push_str(part);
                }
                _ => {
                    if let Some((above, section)) = open.take() {
                        add(&above, section)?;
                    }
                    open = Some((part.to_owned(), &asked.section));
                }
            }
        }
    }
    if let Some((above, section)) = open {
        add(&above, section)?;
    }
    Ok(questions)
}

/// Whether a sign shows as nothing between two words. A byte order mark does too.
fn is_space(sign: char) -> bool {
    sign.is_whitespace() || sign == '\u{feff}'
}

/// Whether a sign belongs to Chinese or Japanese writing, which puts no spaces between words. The
/// browser shows a joined question by the same rule (`questionEdits.ts`).
fn is_unspaced(sign: char) -> bool {
    matches!(sign, '\u{2e80}'..='\u{312f}' | '\u{3190}'..='\u{a4cf}' | '\u{f900}'..='\u{faff}'
        | '\u{ff00}'..='\u{ff9f}' | '\u{20000}'..='\u{3ffff}')
}

/// Every sheet of `bytes` with where its questions are, how many there are, and whether an upload
/// with no chosen sheets reads it.
pub fn preview(bytes: Vec<u8>) -> Result<Vec<SheetPreview>, ParseFailure> {
    preview_for(File::Sent(bytes), Purpose::Fill)
}

/// The same for the text of a PDF without form fields.
pub fn preview_pdf_text(markdown: Vec<u8>) -> Result<Vec<SheetPreview>, ParseFailure> {
    let sheets = preview_for(File::PdfText(markdown), Purpose::Fill)?;
    if sheets.iter().map(|sheet| sheet.found.len()).sum::<usize>() > PDF_QUESTIONS_MAX {
        return Err(ParseFailure::TooLarge);
    }
    Ok(sheets)
}

/// The same for an answered questionnaire, whose questions say what is `written` beside them.
pub fn preview_answered(bytes: Vec<u8>) -> Result<Vec<SheetPreview>, ParseFailure> {
    preview_for(File::Sent(bytes), Purpose::Read)
}

fn preview_for(file: File, purpose: Purpose) -> Result<Vec<SheetPreview>, ParseFailure> {
    let mut previews = Vec::new();
    let mut layouts = Vec::new();
    each_sheet(file, purpose, |name, rows, about| {
        let Some(rows) = rows else {
            layouts.push(None);
            previews.push(SheetPreview {
                name: name.to_owned(),
                readable: false,
                hidden: about.hidden,
                layout: Layout::default(),
                columns: Vec::new(),
                questions: Err(ParseFailure::Unreadable),
                found: Vec::new(),
                read_by_default: false,
            });
            return Ok(());
        };
        let layout = layout(rows, about);
        let read = questions(name, rows, layout, layout, about).and_then(|found| {
            if found.is_empty() {
                Err(ParseFailure::NoQuestions)
            } else {
                Ok(found)
            }
        });
        layouts.push(Some((layout, finds_questions(&layout, rows, about))));
        previews.push(SheetPreview {
            name: name.to_owned(),
            readable: true,
            hidden: about.hidden,
            layout,
            columns: columns(rows, layout.header_row),
            questions: read.as_ref().map(Vec::len).map_err(|failure| *failure),
            found: read.unwrap_or_default(),
            read_by_default: false,
        });
        Ok(())
    })?;
    for (preview, read) in previews.iter_mut().zip(read_by_default(&layouts)) {
        preview.read_by_default = read;
    }
    let mut read: Vec<_> = previews
        .iter_mut()
        .filter(|preview| preview.read_by_default && !preview.name.is_empty())
        .map(|preview| &mut preview.found)
        .collect();
    leave_answered(&mut read);
    Ok(previews)
}

/// The most questions a visitor's file may ask.
pub const VISITOR_QUESTIONS_MAX: usize = 500;

/// Bound both the source and the expanded data before creating public records.
pub fn visitor(bytes: Vec<u8>, csv: bool) -> Option<Vec<ParsedQuestion>> {
    if csv == bytes.starts_with(b"PK\x03\x04")
        || (csv && bytes.trim_ascii_start().starts_with(b"%PDF-"))
    {
        return None;
    }
    let found = parse_file(File::Sent(bytes), true).ok()?;
    (found.len() <= VISITOR_QUESTIONS_MAX
        && found.iter().all(|q| {
            !q.question.contains('\0') && !q.section.as_deref().unwrap_or_default().contains('\0')
        }))
    .then_some(found)
}

/// Reads every sheet's questions as the sheet is read, so only one sheet's cells are held at a
/// time. A visitor's file is refused as soon as the sheets it would be read from hold more questions
/// than it may send: the sheets with a question header, or when none has one, the plain lists.
fn parse_file(file: File, visitor: bool) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    let mut sheets = Vec::new();
    let (mut headed, mut any_headed, mut listed, mut lists_over) = (0, false, 0, false);
    let purpose = if visitor {
        Purpose::Visit
    } else {
        Purpose::Fill
    };
    each_sheet(file, purpose, |name, rows, about| {
        let Some(rows) = rows else {
            sheets.push((name.to_owned(), None, Ok(Vec::new())));
            return Ok(());
        };
        let layout = layout(rows, about);
        let mut found = questions(name, rows, layout, layout, about);
        let count = found.as_ref().map_or(0, Vec::len);
        let is_sure = finds_questions(&layout, rows, about);
        if is_sure {
            headed += count;
            if visitor && headed > VISITOR_QUESTIONS_MAX {
                return Err(ParseFailure::Unreadable);
            }
            any_headed = true;
            // Plain lists are not read once a sheet has a question header.
            for (_, held_layout, held) in &mut sheets {
                if held_layout.is_some_and(|(_, is_sure): (Layout, bool)| !is_sure) {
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
        sheets.push((name.to_owned(), Some((layout, is_sure)), found));
        Ok(())
    })?;
    if lists_over && !any_headed {
        return Err(ParseFailure::Unreadable);
    }
    let layouts: Vec<Option<(Layout, bool)>> =
        sheets.iter().map(|(_, layout, _)| *layout).collect();
    let mut read = Vec::new();
    for ((name, _, found), chosen) in sheets.into_iter().zip(read_by_default(&layouts)) {
        if chosen {
            read.push((name, found?));
        }
    }
    combine(read)
}

/// A questionnaire's file as it reaches the server.
enum File {
    /// As the customer sent it.
    Sent(Vec<u8>),
    /// The text of a PDF without form fields, as Markdown.
    PdfText(Vec<u8>),
}

/// What a file is read for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Purpose {
    /// To answer its questions and give it back.
    #[default]
    Fill,
    /// The same for a file a visitor of the Trust Center sent, read with narrower limits.
    Visit,
    /// For the answers it holds.
    Read,
}

/// What a file says about a sheet besides its cells.
#[derive(Clone, Copy, Default)]
struct About<'a> {
    purpose: Purpose,
    /// The workbook hides it.
    hidden: bool,
    /// How its cells are formatted, when that can be told.
    formats: Option<&'a Formats>,
    /// The row and column of the numbers that may not read as their cells show them.
    doubtful: Option<&'a HashSet<(u32, u32)>>,
    /// A plain list has a place for the answers beside it, as a table of questions and empty cells
    /// in a document does.
    beside: bool,
    /// It is a table or the text of a document.
    in_document: bool,
    /// It is the questions in a document's text, each with the text below it.
    is_text: bool,
    /// The first row below a title that leaves the rest to the customer.
    closed_from: Option<u32>,
}

/// Whether the questions found in a sheet are surely some: a plain list in a document counts when
/// one of them ends in a question mark, so that "Approved by" beside an empty cell does not.
fn finds_questions(layout: &Layout, rows: &[(u32, Row)], about: About<'_>) -> bool {
    let is_question = |row: &Row| row.values().any(|cell| asks(cell));
    layout.asks()
        || (about.in_document
            && layout.question_column.is_some()
            && rows.iter().any(|(_, row)| is_question(row)))
}

/// Hands each sheet of a workbook to `read` in workbook order, its rows with their row numbers or
/// `None` when its cells could not be read, then drops them; CSV text is one sheet with no name.
/// A visitor's workbook with a sheet that cannot be read is refused.
fn each_sheet(
    file: File,
    purpose: Purpose,
    mut read: impl FnMut(&str, Option<&[(u32, Row)]>, About<'_>) -> Result<(), ParseFailure>,
) -> Result<(), ParseFailure> {
    let visitor = purpose == Purpose::Visit;
    let is_pdf_text = matches!(file, File::PdfText(_));
    let bytes = match file {
        File::Sent(bytes) | File::PdfText(bytes) => bytes,
    };
    if is_pdf_text || document::is_document(&bytes) {
        let source = if is_pdf_text {
            String::from_utf8(bytes)
                .ok()
                .map(|text| document::Source::of_pdf_text(&text))
        } else {
            document::Source::read(bytes, visitor)
        };
        return source
            .and_then(|source| {
                document::each_sheet(&source, purpose == Purpose::Read, |part| {
                    let about = About {
                        purpose,
                        is_text: part.is_text,
                        beside: part.beside,
                        in_document: true,
                        closed_from: part.closed_from,
                        ..About::default()
                    };
                    read(part.name, Some(part.rows), about)
                })
            })
            .unwrap_or(Err(ParseFailure::Unreadable));
    }
    if bytes.starts_with(b"PK\x03\x04") {
        let mut workbook = if visitor {
            Workbook::visitor(bytes)
        } else {
            Workbook::open(bytes)
        }
        .ok_or(ParseFailure::Unreadable)?;
        if purpose == Purpose::Read {
            workbook.show_numbers();
        }
        let names: Vec<String> = workbook.sheet_names().map(str::to_owned).collect();
        for name in names {
            let (rows, formats): (Option<Vec<(u32, Row)>>, _) =
                match workbook.formatted_cells(&name) {
                    Some((cells, formats)) => (Some(cells.into_iter().collect()), formats),
                    None => (None, None),
                };
            if workbook.is_too_large() {
                return Err(ParseFailure::TooLarge);
            }
            if visitor && rows.is_none() {
                return Err(ParseFailure::Unreadable);
            }
            let about = About {
                purpose,
                hidden: workbook.is_hidden(&name),
                formats: formats.as_ref(),
                doubtful: Some(workbook.doubtful()),
                ..About::default()
            };
            read(&name, rows.as_deref(), about)?;
        }
        return Ok(());
    }
    let text = String::from_utf8(bytes).map_err(|_| ParseFailure::Unreadable)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    if text.contains('\0') {
        return Err(ParseFailure::Unreadable);
    }
    let mut reader = csv_reader(text, csv_separator(text));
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
        rows.push((number, csv_row(&record)));
    }
    read(
        "",
        Some(&rows),
        About {
            purpose,
            ..About::default()
        },
    )
}

fn csv_reader(text: &str, separator: u8) -> csv::Reader<&[u8]> {
    csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .delimiter(separator)
        .from_reader(text.as_bytes())
}

/// What can stand between a questionnaire's cells; the first of them when they fit alike.
const CSV_SEPARATORS: [u8; 3] = [b',', b';', b'\t'];

/// How many rows have to be divided alike to tell the separator of a file without a header.
const SEPARATOR_ROWS: usize = 50;

/// The filled cells of one CSV record.
fn csv_row(record: &csv::StringRecord) -> Row {
    record
        .iter()
        .enumerate()
        .filter(|(_, cell)| !cell.trim().is_empty())
        .filter_map(|(column, cell)| {
            Some((u32::try_from(column).ok()?, unguarded(cell).into_owned()))
        })
        .filter(|(column, _)| *column < COLUMNS_MAX)
        .collect()
}

/// The separator under which a row heads questions and answers, and of several the one that divides
/// the most rows. Without such a row, the one that gives every row as many cells. Excel in Turkish or
/// German writes semicolons. A list of questions with a semicolon in one of them is not divided by it.
fn csv_separator(text: &str) -> u8 {
    let records = |separator: u8| {
        csv_reader(text, separator)
            .into_records()
            .take(ROWS_MAX as usize)
            .flatten()
    };
    // How many rows it divides, when one of them is a header.
    let headed = |separator: u8| {
        let (mut divided, mut is_headed) = (0_usize, false);
        for record in records(separator).filter(|record| record.len() > 1) {
            divided += 1;
            is_headed = is_headed || heads_questions(&csv_row(&record));
        }
        is_headed.then_some(divided)
    };
    let is_even = |separator: &u8| {
        let mut lengths = records(*separator)
            .take(SEPARATOR_ROWS)
            .map(|record| record.len());
        let first = lengths.next().unwrap_or(0);
        first > 1 && lengths.all(|length| length == first)
    };
    let [comma, ..] = CSV_SEPARATORS;
    CSV_SEPARATORS
        .into_iter()
        // The last of equal ones wins below, and that is to be the first separator.
        .rev()
        .filter_map(|separator| Some((headed(separator)?, separator)))
        .max_by_key(|(divided, _)| *divided)
        .map(|(_, separator)| separator)
        .or_else(|| CSV_SEPARATORS.into_iter().find(is_even))
        .unwrap_or(comma)
}

/// Where a sheet's questions are: under a question header, or in a plain list, whose answers go
/// `beside` it when there is a place for them. A sheet with neither suggests its first row with
/// two filled cells as the header, or in an answered file the row above its first question.
fn layout(rows: &[(u32, Row)], about: About<'_>) -> Layout {
    let words = &*WORDS;
    let is_answered = about.purpose == Purpose::Read;
    if is_answered && about.is_text {
        return Layout {
            question_column: Some(document::WRITTEN_QUESTION),
            answer_column: Some(document::WRITTEN_ANSWER),
            ..Layout::default()
        };
    }
    // "Number of questions" and a table of the types of question may stand above the questions.
    let surely = |row: &Row| {
        let (_, answers, _) = named_columns(row);
        !answers.is_empty() && row.values().any(|cell| is_plain_question(cell))
    };
    let first_sure = rows.iter().position(|(_, row)| surely(row));
    let upper = first_sure.map(|sure| (sure, Upper::around(rows, sure)));
    for (index, (number, row)) in rows.iter().enumerate() {
        // Before anything that reads the rows below, so that a long sheet is read once.
        if upper.as_ref().is_some_and(|(sure, upper)| {
            index < *sure && !heads_questions(row) && !upper.has_questions(index, row)
        }) {
            continue;
        }
        // Of several question columns ("Question ID", "Question"), the one with the most text.
        let text_below = |column: u32| -> usize {
            rows.iter()
                .filter(|(below, _)| below > number)
                .filter_map(|(_, row)| row.get(&column))
                .map(|cell| cell.trim().chars().count())
                .sum()
        };
        // A title such as "Security questions" stands right above the header.
        let is_title = row.len() == 1
            && rows[index + 1..]
                .iter()
                .find(|(_, row)| !row.is_empty())
                .is_some_and(|(_, next)| {
                    next.len() > 1
                        && next
                            .values()
                            .any(|cell| words.question.contains(&fold(without_brackets(cell))))
                });
        if is_title {
            continue;
        }
        // Beside an answer, a long hint in brackets is no part of the name.
        let (named, answers, _) = named_columns(row);
        let Some(question) = row
            .iter()
            .filter(|(column, cell)| {
                header_names(cell, &words.question, row.len() == 1)
                    || is_plain_question(cell)
                    || !answers.is_empty() && named.contains(column)
            })
            .map(|(column, _)| (text_below(*column), std::cmp::Reverse(*column)))
            .max()
            .map(|(_, std::cmp::Reverse(column))| column)
        else {
            continue;
        };
        let end = next_header(&rows[index + 1..], row, question)
            .map_or(rows.len(), |next| index + 1 + next);
        let (section, answer, comment) = columns_of(
            row,
            question,
            &rows[index + 1..end],
            Groups::above(rows, index, question),
            is_answered,
        );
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
            answer_column: about.beside.then_some(first + 1),
            ..Layout::default()
        };
    }
    if is_answered && let Some(layout) = answered_layout(rows) {
        return layout;
    }
    Layout {
        header_row: filled()
            .find(|(_, row)| row.len() > 1)
            .map(|(number, _)| *number),
        ..Layout::default()
    }
}

/// Where the questions and answers of a sheet with no question header are: at least half of the
/// texts in a column ask something, and the answers stand in the next column with text beside them.
fn answered_layout(rows: &[(u32, Row)]) -> Option<Layout> {
    let mut filled: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
    for (column, cell) in rows.iter().flat_map(|(_, row)| row) {
        let (texts, asked) = filled.entry(*column).or_default();
        *texts += 1;
        *asked += usize::from(asks(cell));
    }
    let (question, _) = filled
        .into_iter()
        .filter(|(_, (texts, asked))| *asked > 0 && 2 * asked >= *texts)
        .max_by_key(|(column, (_, asked))| (*asked, std::cmp::Reverse(*column)))?;
    let asks_there = |row: &Row| row.get(&question).is_some_and(|cell| asks(cell));
    let answer = rows
        .iter()
        .filter(|(_, row)| asks_there(row))
        .filter_map(|(_, row)| row.range(question + 1..).next())
        .map(|(column, _)| *column)
        .min()?;
    let first = rows.iter().position(|(_, row)| asks_there(row))?;
    let header_row = first
        .checked_sub(1)
        .and_then(|above| rows.get(above))
        .filter(|(_, row)| row.contains_key(&question) && row.contains_key(&answer))
        .map(|(number, _)| *number);
    Some(Layout {
        header_row,
        question_column: Some(question),
        answer_column: Some(answer),
        ..Layout::default()
    })
}

/// Whether a header cell is the plain word for a question, with or without a hint.
fn is_plain_question(cell: &str) -> bool {
    cell.len() <= 4 * TEXT_MAX && WORDS.question.contains(&fold(without_brackets(cell)))
}

/// Whether a row with the word for a question heads questions, and is no line about them such as
/// "Number of questions, 8" or "Question type, Answer".
fn heads_questions(row: &Row) -> bool {
    let (questions, answers, _) = named_columns(row);
    !questions.is_empty() && !answers.is_empty()
}

/// What stands above the first sure header, and how many questions stand below it.
struct Upper {
    /// The rows above it with text in each column, numbers left out.
    filled: HashMap<u32, Vec<usize>>,
    /// Those that ask something.
    asked: HashMap<u32, Vec<usize>>,
    /// The rows with text below each of the sure header's question columns.
    below: HashMap<u32, usize>,
}

impl Upper {
    /// Reads the rows around the sure header at `sure`.
    fn around(rows: &[(u32, Row)], sure: usize) -> Self {
        let mut filled: HashMap<u32, Vec<usize>> = HashMap::new();
        let mut asked: HashMap<u32, Vec<usize>> = HashMap::new();
        for (index, (_, row)) in rows[..sure].iter().enumerate() {
            for (column, cell) in row.iter().filter(|(_, cell)| !is_reference(cell)) {
                filled.entry(*column).or_default().push(index);
                if asks(cell) {
                    asked.entry(*column).or_default().push(index);
                }
            }
        }
        let (_, header) = &rows[sure];
        let below = header
            .iter()
            .filter(|(_, cell)| is_plain_question(cell))
            .map(|(column, _)| {
                let rows = rows[sure + 1..].iter();
                let count = rows.filter(|(_, row)| row.contains_key(column)).count();
                (*column, count)
            })
            .collect();
        Self {
            filled,
            asked,
            below,
        }
    }

    /// Whether the row at `index` names no answer but heads questions all the same, such as
    /// "Question, Yes/No": they must not be left out. Only one column of a sheet is read. Where the
    /// sure header has its questions in another one, the column with more of them counts.
    fn has_questions(&self, index: usize, row: &Row) -> bool {
        // "Questions, 8" counts them.
        if row.values().any(|cell| is_figure(cell)) {
            return false;
        }
        let count = |rows: &HashMap<u32, Vec<usize>>, column: &u32| {
            rows.get(column).map_or(0, |rows| {
                rows.len() - rows.partition_point(|row| *row <= index)
            })
        };
        named_columns(row).0.iter().any(|column| {
            // The plain word heads short names and statements too. A longer name may be a title,
            // such as "Security questions" above instructions.
            let is_plain = is_plain_question(&row[column]);
            if self.below.contains_key(column) {
                (is_plain || row.len() > 1) && count(&self.filled, column) > 0
                    || count(&self.asked, column) > 0
            } else {
                let count = count(if is_plain { &self.filled } else { &self.asked }, column);
                self.below.values().all(|below| *below < count)
            }
        })
    }
}

/// The names that stand over several columns above a header, such as "Supplier" and "Bank".
struct Groups<'a>(Option<&'a Row>, u32);

impl<'a> Groups<'a> {
    /// Those above the header at `index`.
    fn above(rows: &'a [(u32, Row)], index: usize, question: u32) -> Self {
        let row = index
            .checked_sub(1)
            .and_then(|above| rows.get(above))
            // One empty row may stand between, below which a question is none of its names.
            .filter(|(number, row)| {
                number + 1 == rows[index].0
                    || number + 2 == rows[index].0 && !row.contains_key(&question)
            })
            .map(|(_, row)| row)
            // A question, or a line such as "Company:, Acme".
            .filter(|row| {
                !row.get(&question)
                    .is_some_and(|cell| !is_short(cell) || asks(cell))
                    && !row
                        .values()
                        .any(|cell| cell.trim_end().ends_with([':', '：']))
            });
        Self(row, question)
    }

    /// Whether the name over `column` leaves it open that the column is ours to fill.
    fn allow(&self, column: u32) -> bool {
        let Some(row) = self.0 else {
            return true;
        };
        let names: Vec<(&u32, &String)> = row.range(self.1 + 1..).collect();
        let is_ours = |name: &str| {
            !is_not_ours(name)
                && fold(name)
                    .split(|character: char| !character.is_alphanumeric())
                    .any(|token| WORDS.ours.iter().any(|word| word == token))
        };
        let Some((_, over)) = names.iter().rev().find(|(at, _)| **at <= column) else {
            return true;
        };
        match names.len() {
            1 => !is_not_ours(over),
            _ => is_ours(over) && names.iter().filter(|(_, name)| is_ours(name)).count() == 1,
        }
    }
}

/// The section, answer and comment columns of a header `row` whose question column is known, with
/// the rows it stands above. In a file read for its answers a comment column holds text.
fn columns_of(
    row: &Row,
    question: u32,
    below: &[(u32, Row)],
    groups: Groups<'_>,
    is_answered: bool,
) -> (Option<u32>, Option<u32>, Option<u32>) {
    let words = &*WORDS;
    let section = row
        .iter()
        .find(|(column, cell)| **column != question && header_names(cell, &words.section, false))
        .map(|(column, _)| *column);
    // Only a column that is surely the place to write is taken; the person can still choose
    // another. Any name with more in it than whose answer it is does not count ("Response type",
    // "Previous response"), and of several that fit none is taken. Neither is a column for
    // comments with text beside a question, which may be guidance. A hint in brackets is no part
    // of a name, but may say that the column is not ours, and so may a name over several columns.
    let has_text = |column: u32| {
        below
            .iter()
            .filter(|(_, row)| row.contains_key(&question))
            .any(|(_, row)| row.contains_key(&column))
    };
    // Over a second header row, "Response" may stand for two columns, "Previous" and "Current".
    let second = below
        .first()
        .filter(|(_, row)| row.get(&question).is_none_or(|cell| is_short(cell)));
    let is_split = |column: u32| {
        second.is_some_and(|(_, second)| {
            second.contains_key(&column)
                && second.contains_key(&(column + 1))
                && !row.contains_key(&(column + 1))
        })
    };
    let to_fill = |names: &[String], over_text: bool, columns: &[u32]| {
        let fit: Vec<u32> = columns
            .iter()
            .filter_map(|column| Some((*column, without_hint(row.get(column)?))))
            .filter(|(column, name)| {
                is_ours(name, names)
                    && !is_not_ours(&row[column])
                    && !is_split(*column)
                    && groups.allow(*column)
            })
            .map(|(column, _)| column)
            .collect();
        match fit.as_slice() {
            [column] if over_text || !has_text(*column) => Some(*column),
            _ => None,
        }
    };
    let Some(mut near) = beside(row, question) else {
        return (section, None, None);
    };
    near.retain(|column| Some(*column) != section);
    let answer = to_fill(&words.answer, true, &near).or_else(|| {
        // "Response / Comments" is one column for both.
        let both: Vec<String> = words.answer.iter().chain(&words.comment).cloned().collect();
        let near: Vec<u32> = near
            .iter()
            .copied()
            .filter(|column| header_names(without_hint(&row[column]), &words.answer, false))
            .collect();
        (near.len() == 1).then(|| to_fill(&both, true, &near))?
    });
    near.retain(|column| Some(*column) != answer);
    let comment = answer.and_then(|_| to_fill(&words.comment, is_answered, &near));
    (section, answer, comment)
}

/// The other columns of a header row that belong to its question column, the nearest to its right
/// first and then those to its left. A sheet may hold several questions and answers side by side,
/// and an answer never goes to another question's column: `None` when it is unclear whose is whose.
fn beside(row: &Row, question: u32) -> Option<Vec<u32>> {
    let (questions, answers, _) = named_columns(row);
    let questions: Vec<u32> = questions.into_iter().filter(|at| *at != question).collect();
    let answers: Vec<u32> = answers.into_iter().filter(|at| *at != question).collect();
    // The next question column starts what belongs to that question.
    let end = questions
        .iter()
        .copied()
        .find(|column| *column > question)
        .unwrap_or(u32::MAX);
    let is_first = !questions.iter().any(|column| *column < question);
    let answer_before = answers.iter().any(|column| *column < question);
    if is_first && answer_before && end != u32::MAX {
        // Answer, question, answer, question: the answers may stand before their questions.
        return None;
    }
    let has_answer = answers
        .iter()
        .any(|column| (question..end).contains(column));
    // Left of this question, an answer may be that of a question further left.
    let has_left = is_first || !answer_before;
    let right = row.range(question + 1..end).map(|(column, _)| *column);
    let left = row
        .range(..question)
        .rev()
        .map(|(column, _)| *column)
        .filter(|column| has_left && !questions.contains(column))
        .filter(|column| !has_answer || !answers.contains(column));
    Some(right.chain(left).collect())
}

/// The columns of a row that a header would give to questions, answers and comments. "Answer to the
/// question" is an answer, and "Question ID" is no question.
fn named_columns(row: &Row) -> (Vec<u32>, Vec<u32>, Vec<u32>) {
    let words = &*WORDS;
    let (mut questions, mut answers, mut comments) = (Vec::new(), Vec::new(), Vec::new());
    for (column, cell) in row {
        let name = without_brackets(cell);
        let is_named = |names: &[String]| header_names(name, names, false);
        if is_named(&words.answer) {
            answers.push(*column);
        } else if is_named(&words.comment) {
            comments.push(*column);
        } else if is_named(&words.question)
            && (words.question.contains(&fold(name)) || !is_named(&words.other))
        {
            questions.push(*column);
        }
    }
    (questions, answers, comments)
}

/// Whether the question cell of a lower row says that the row is a header again: it repeats
/// `title`, the question header above it, or is the plain word. Such a row is not read, so a cell
/// with more than that, also in brackets, stays a question.
fn repeats(row: &Row, title: Option<&str>, question: u32) -> bool {
    row.get(&question)
        .map(|cell| fold(cell))
        .is_some_and(|cell| Some(cell.as_str()) == title || WORDS.question.contains(&cell))
}

/// The first of `rows` that is a header again: it repeats the question header of `header`, or
/// names a question beside an answer or a comment. "Question 1" beside "Yes/No + comments" does
/// not, so one of the names has to be plain.
fn next_header(rows: &[(u32, Row)], header: &Row, question: u32) -> Option<usize> {
    let words = &*WORDS;
    let title = header.get(&question).map(|cell| fold(cell));
    rows.iter().enumerate().position(|(index, (_, row))| {
        if title.is_some() && row.get(&question).map(|cell| fold(cell)) == title {
            return true;
        }
        let (questions, answers, comments) = named_columns(row);
        let is_plain = |column: &u32, names: &[String]| {
            row.get(column)
                .is_some_and(|cell| names.contains(&fold(without_brackets(cell))))
        };
        let answered = answers.len() + comments.len() > 0;
        // A column that says "Question" in one row after another names their type.
        let is_kind = |column: &u32| {
            [index.checked_sub(1), Some(index + 1)]
                .into_iter()
                .flatten()
                .filter_map(|near| rows.get(near))
                // A header that stands twice in a row is no type.
                .filter(|(_, near)| near != row)
                .filter_map(|(_, near)| near.get(column))
                .any(|near| Some(fold(near)) == row.get(column).map(|cell| fold(cell)))
        };
        let any_answer = answers.iter().any(|at| is_plain(at, &words.answer))
            || comments.iter().any(|at| is_plain(at, &words.comment));
        // "Question (How often?)" may be a question, so the answer beside it has to be plain.
        let asks = |column: &u32| {
            row.get(column)
                .is_some_and(|cell| cell.contains(['?', '？']))
        };
        let any_question = questions
            .iter()
            .any(|at| is_plain(at, &words.question) && !is_kind(at) && (any_answer || !asks(at)));
        let has_digit = row
            .get(&question)
            .is_some_and(|cell| cell.chars().any(char::is_numeric));
        (any_question && answered) || (questions.contains(&question) && any_answer && !has_digit)
    })
}

/// Whether a header, its hints included, says that the customer fills in the column.
fn is_theirs(cell: &str) -> bool {
    let cell = fold(cell);
    WORDS.theirs.iter().any(|word| {
        if word.chars().any(char::is_lowercase) {
            cell.split(|character: char| !character.is_alphanumeric())
                .any(|token| token == word)
        } else {
            cell.contains(word.as_str())
        }
    })
}

/// Whether a title, a header or the name of a sheet says that the customer fills in what stands
/// below: "For internal use only", but not "For vendor use only".
fn is_closed(title: &str) -> bool {
    has_phrase(title, &WORDS.closed)
}

/// The same for a line of its own in a document.
pub fn is_closing_line(line: &str) -> bool {
    is_closed(line) || has_phrase(line, &WORDS.titles)
}

/// Whether a title has one of `phrases` with no word beside it that says it is ours.
fn has_phrase(title: &str, phrases: &[String]) -> bool {
    if title.len() > 4 * TITLE_MAX {
        return false;
    }
    let title = fold(title);
    phrases.iter().any(|phrase| {
        title
            .split_once(phrase.as_str())
            .is_some_and(|(before, after)| {
                // Whose it is stands right beside the phrase. "The" and "de" say nothing.
                let words = |text: &str| -> Vec<String> {
                    text.split(|character: char| !character.is_alphanumeric())
                        .filter(|word| word.chars().count() >= OWNER_LETTERS_MIN)
                        .map(str::to_owned)
                        .collect()
                };
                let (before, after) = (words(before), words(after));
                ![before.last(), after.first()]
                    .into_iter()
                    .flatten()
                    .any(|word| WORDS.ours.contains(word))
            })
    })
}

/// The fewest letters of a word that says whose something is, such as "your".
const OWNER_LETTERS_MIN: usize = 4;

/// Whether a header, its hints included, says that the column is not ours to fill.
fn is_not_ours(cell: &str) -> bool {
    is_theirs(cell) || is_closed(cell)
}

/// Whether a form field's label only names an answer or a comment, such as "Answer 3", and so
/// asks nothing.
pub fn is_answer_label(label: &str) -> bool {
    let name = label.replace(char::is_numeric, "");
    is_ours(&name, &WORDS.answer) || is_ours(&name, &WORDS.comment)
}

/// Whether a form field's label says that the customer fills it in. A word such as "internal" in a
/// whole question says nothing about that.
pub fn is_theirs_label(label: &str) -> bool {
    !asks(label) && (is_closed(label) || (is_short(label) && is_theirs(label)))
}

/// The most words an abbreviation at the head of a column has, such as "No." or "Ref. no.".
const ABBREVIATION_WORDS_MAX: usize = 2;

/// Whether a cell is short like a header, and no sentence. A hint in brackets does not count.
fn is_short(cell: &str) -> bool {
    let name = without_brackets(cell).trim();
    let name = name
        .strip_suffix('.')
        .filter(|name| name.split_whitespace().count() <= ABBREVIATION_WORDS_MAX)
        .unwrap_or(name);
    if name.len() > 4 * TITLE_MAX || name.ends_with(['.', '?', '!', '。', '？', '！']) {
        return false;
    }
    let letters = || name.chars().filter(|character| character.is_alphanumeric());
    if letters().any(|character| character.is_lowercase() || character.is_uppercase()) {
        name.split(|character: char| !character.is_alphanumeric())
            .filter(|token| !token.is_empty())
            .count()
            <= HEADER_WORDS_MAX
    } else {
        letters().count() <= CASELESS_HEADER_CHARS_MAX
    }
}

/// The letters in a row that make a word of them.
const WORD_LETTERS_MIN: usize = 3;

/// Whether a cell is a number such as "1" or "A.12", and not a name such as "Evidence 1".
fn is_number(cell: &str) -> bool {
    cell.chars().any(char::is_numeric)
        && !cell
            .split(|character: char| !character.is_alphabetic())
            .any(|word| word.chars().count() >= WORD_LETTERS_MIN)
}

/// How far above a cell the last one in its column is looked for: a topic is often written once
/// for a group of questions.
const NEAR_ROWS_MAX: usize = 50;

/// The most characters a topic has; a longer text is guidance.
const TOPIC_CHARS_MAX: usize = 60;

/// What a lower row that is no known header does to the answer column in use.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Doubt {
    None,
    /// It names the same column again: only the row itself takes no answer.
    Row,
    /// It may give the columns below it another meaning, such as "Requirement, Guidance,
    /// Response": nothing is filled from there on.
    Below,
}

/// The fewest letters of a word that another one may end in: "Ablaufdatum" is a "Datum".
const COMPOUND_LETTERS_MIN: usize = 5;

/// Whether a word of `name` is written together with one of `words` at its end, as German and
/// Dutch do.
fn ends_in(name: &str, words: &[String]) -> bool {
    let name = fold(name);
    name.split(|character: char| !character.is_alphanumeric())
        .any(|token| {
            words.iter().any(|word| {
                word.chars().count() >= COMPOUND_LETTERS_MIN && token.ends_with(word.as_str())
            })
        })
}

/// Whether a cell holds a sentence, which no header is.
fn is_sentence(cell: &str) -> bool {
    cell.trim_end().ends_with(['.', '!', '。', '！']) && !is_short(cell)
}

/// Whether a cell asks something, with or without a hint such as "(Yes/No)" after it.
pub fn asks(cell: &str) -> bool {
    [cell, without_brackets(cell)]
        .iter()
        .any(|cell| cell.trim_end().ends_with(['?', '？']))
}

/// How many questions have to share one text in their answer cells before a text that stands alone
/// after a gap is taken for an answer too.
const SHARED_ANSWERS_MIN: usize = 3;

/// The fewest rows that share a look before it is one of the answer cells' own, as in a sheet whose
/// rows change colour.
const SHARED_LOOK_MIN: usize = 3;
/// The fewest rows the looks are learned from, across empty rows if need be.
const BLOCK_ROWS_MIN: usize = 6;
/// The same as `SHARED_LOOK_MIN` for the question cells.
const QUESTION_LOOK_MIN: usize = 2;

/// The looks of the cells in one column, by how many of `rows` have each: the most common one, and
/// any that `least` rows and a third of all share.
fn shared_looks(looks: impl Iterator<Item = Option<u32>>, least: usize) -> Vec<u32> {
    let mut counts: HashMap<Option<u32>, usize> = HashMap::new();
    let mut all = 0;
    for look in looks {
        all += 1;
        *counts.entry(look).or_default() += 1;
    }
    let most = counts.values().max().copied().unwrap_or(0);
    let is_only_most = counts.values().filter(|count| **count == most).count() == 1;
    counts
        .into_iter()
        .filter(|(_, count)| *count == most && is_only_most || *count >= least && *count * 3 >= all)
        .filter_map(|(look, _)| look)
        .collect()
}

/// What stands above a row of the answer cells.
#[derive(Clone, Copy, Default)]
struct Above {
    /// Rows with a question, titles left out where they look like the header.
    questions: usize,
    /// How many of them have text in the answer cell.
    filled: usize,
    /// Rows whose question cell looks as the questions do.
    sure: usize,
}

/// What the answer cells below one header have in common. It tells one that already holds text,
/// such as "Select an option", from the name of a column in another table further down.
struct AnswerCells<'a> {
    formats: Option<&'a Formats>,
    question: u32,
    answer: u32,
    /// The index of the first row below the header.
    first: usize,
    header_row: Option<u32>,
    /// The cells of the header above, folded. One too long for a name is left out.
    names: HashMap<u32, String>,
    /// The looks of the answer cells, when the header above has another one. They are learned from
    /// the rows up to an empty one, as another table may stand below it.
    looks: Vec<u32>,
    question_looks: Vec<u32>,
    /// Whether most question cells look different from the header above them. A row that looks like
    /// it is then a title or another header.
    has_own_questions: bool,
    /// How many different questions each text stands beside.
    texts: HashMap<String, usize>,
    questions: usize,
    filled: usize,
    /// For each row from `first` on.
    above: Vec<Above>,
    /// The index of the first question with text in each column.
    starts: HashMap<u32, usize>,
    /// The column that numbers the questions.
    numbers: Option<u32>,
    /// Whether most questions are whole ones, not names such as "MFA".
    is_written_out: bool,
    /// The index of the first row below a gap or below a row without a question.
    first_break: usize,
}

impl<'a> AnswerCells<'a> {
    /// Reads the rows from `first` to `end`.
    fn read(
        rows: &[(u32, Row)],
        (first, end): (usize, usize),
        header: (Option<u32>, Option<&Row>),
        columns: &Layout,
        formats: Option<&'a Formats>,
    ) -> Option<Self> {
        let (question, answer) = (columns.question_column?, columns.answer_column?);
        let (header_row, header) = header;
        let look = |row: u32, column: u32| formats.and_then(|formats| formats.look(row, column));
        let above = |column: u32| header_row.and_then(|row| look(row, column));
        let title_look = above(question);
        let is_like_header = |row: u32| title_look.is_some() && look(row, question) == title_look;
        let (mut like_header, mut asked) = (0, 0);
        for (row, _) in rows[first..end]
            .iter()
            .filter(|(_, row)| row.contains_key(&question))
        {
            asked += 1;
            like_header += usize::from(is_like_header(*row));
        }
        let has_own_questions = title_look.is_some() && 2 * like_header <= asked;
        let is_question = |(number, row): &(u32, Row)| {
            row.contains_key(&question) && !(has_own_questions && is_like_header(*number))
        };
        let mut block: Vec<u32> = Vec::new();
        for row in rows[first..end].iter() {
            if block.last().is_some_and(|last| last + 1 < row.0) && block.len() >= BLOCK_ROWS_MIN {
                break;
            }
            if is_question(row) || !block.is_empty() {
                block.push(row.0);
            }
        }
        let block_end = block.last().copied().unwrap_or(0);
        let in_block = || {
            rows[first..end]
                .iter()
                .take_while(|(number, _)| *number <= block_end)
                .filter(|row| is_question(row))
                .map(|(number, _)| *number)
        };
        let answer_above = above(answer);
        let mut looks = shared_looks(in_block().map(|row| look(row, answer)), SHARED_LOOK_MIN);
        looks.retain(|look| answer_above.is_some_and(|above| above != *look));
        let question_looks =
            shared_looks(in_block().map(|row| look(row, question)), QUESTION_LOOK_MIN);
        let mut texts = HashMap::new();
        let mut known = HashSet::new();
        let mut so_far = Above::default();
        let mut above = Vec::with_capacity(end - first);
        let mut starts = HashMap::new();
        for (index, item) in rows.iter().enumerate().take(end).skip(first) {
            above.push(so_far);
            if !is_question(item) {
                continue;
            }
            let (number, row) = item;
            so_far.questions += 1;
            for column in row.keys() {
                starts.entry(*column).or_insert(index);
            }
            so_far.sure += usize::from(
                look(*number, question).is_none_or(|look| question_looks.contains(&look)),
            );
            if let Some(cell) = row.get(&answer) {
                so_far.filled += 1;
                if known.insert((row[&question].trim(), cell.trim())) {
                    *texts.entry(fold(cell)).or_default() += 1;
                }
            }
        }
        let (numbers, is_written_out) = numbering(&rows[first..end], question, answer);
        Some(Self {
            numbers,
            is_written_out,
            first_break: rows[first..end]
                .windows(2)
                .position(|pair| pair[0].0 + 1 < pair[1].0 || !pair[0].1.contains_key(&question))
                .map_or(end, |at| first + at + 1),
            formats,
            question,
            answer,
            first,
            header_row,
            names: header
                .into_iter()
                .flatten()
                .filter(|(_, cell)| cell.len() <= 4 * TITLE_MAX)
                .map(|(column, cell)| (*column, fold(cell)))
                .collect(),
            looks,
            question_looks,
            has_own_questions,
            texts,
            questions: so_far.questions,
            filled: so_far.filled,
            above,
            starts,
        })
    }

    /// Whether the header above has the text of `cell` in the same column.
    fn is_name(&self, column: u32, cell: &str) -> bool {
        cell.len() <= 4 * TITLE_MAX
            && self
                .names
                .get(&column)
                .is_some_and(|name| *name == fold(cell))
    }

    /// Whether the row has a number or a code where the questions have theirs.
    fn is_numbered(&self, row: &Row) -> bool {
        self.numbers
            .and_then(|column| row.get(&column))
            .is_some_and(|cell| is_reference(cell))
    }

    /// Whether the row at `index` stands apart from the questions, as a title, an example, a list
    /// of terms or a block the customer fills in does: the questions are numbered and it is not, it
    /// is a name where they are written out, or it looks like a title.
    fn is_apart(&self, rows: &[(u32, Row)], index: usize) -> bool {
        let row = &rows[index].1;
        let Some(asked) = row.get(&self.question) else {
            return false;
        };
        let next = rows
            .get(index + 1)
            .filter(|(_, next)| next.contains_key(&self.question));
        if let Some(numbers) = self.numbers {
            // "1, Access control" above "1.1" is a title.
            let is_parent = |cell: &str| {
                next.and_then(|(_, next)| next.get(&numbers))
                    .and_then(|next| next.trim().strip_prefix(cell.trim().trim_end_matches('.')))
                    .is_some_and(|rest| {
                        rest.starts_with(['.', '-']) && rest.contains(char::is_numeric)
                    })
            };
            return match row.get(&numbers) {
                Some(cell) => !is_reference(cell) || !asks(asked) && is_parent(cell),
                None => !asks(asked),
            };
        }
        if asks(asked) {
            return false;
        }
        // A title stands alone and has a look of its own above questions that look alike.
        let is_title = row.keys().all(|column| *column <= self.question)
            && !row.contains_key(&self.answer)
            && (is_short(asked) || self.is_like_header(rows[index].0) && !is_sentence(asked))
            && self
                .question_look(rows[index].0)
                .zip(next.and_then(|(next, _)| self.question_look(*next)))
                .is_some_and(|(look, next)| {
                    !self.question_looks.contains(&look) && self.question_looks.contains(&next)
                });
        is_title
            || self.is_written_out
                && (is_short(asked) || row.contains_key(&self.answer) && index >= self.first_break)
    }

    fn times(&self, cell: &str) -> usize {
        self.texts.get(&fold(cell)).copied().unwrap_or(0)
    }

    /// Whether most of the answer cells hold this text, as they do with "Select an option".
    fn is_prompt(&self, cell: &str) -> bool {
        let times = self.times(cell);
        times > 1 && 2 * times > self.questions
    }

    fn question_look(&self, row: u32) -> Option<u32> {
        self.formats?.look(row, self.question)
    }

    /// Whether the row of a sheet has the question cell of a header or a title.
    fn is_like_header(&self, row: u32) -> bool {
        self.has_own_questions
            && self
                .header_row
                .is_some_and(|header| self.question_look(row) == self.question_look(header))
    }

    /// Whether the row at `index` may be the header of another table, whose columns mean something
    /// else.
    fn may_be_header(&self, rows: &[(u32, Row)], index: usize) -> bool {
        let (number, row) = &rows[index];
        let asked = row.get(&self.question);
        let is_question = asked.is_some_and(|asked| asks(asked));
        let is_after_gap = |at: usize| {
            at.checked_sub(1)
                .is_none_or(|before| rows[before].0 + 1 < rows[at].0)
        };
        // The row before, when it has one cell as a title has.
        let title = (index > self.first)
            .then(|| &rows[index - 1])
            .filter(|(_, above)| above.len() < 2);
        let is_own_title = title
            .is_some_and(|(before, _)| self.question_look(*before) != self.question_look(*number));
        let others = neighbours(rows, index, self.question);
        // Another column has the name it has in the header above.
        let is_repeated = asked.is_some()
            && row.iter().any(|(column, cell)| {
                ![self.question, self.answer].contains(column)
                    && self.is_name(*column, cell)
                    && !is_shared(row, &others, *column)
            });
        if is_repeated {
            return true;
        }
        if self.is_numbered(row) && index > self.first && !is_after_gap(index) {
            return false;
        }
        let Some(cell) = row.get(&self.answer) else {
            // The other table may have fewer columns. A title has one name, with a number or a code
            // beside it at most.
            let names: Vec<u32> = row
                .iter()
                .filter(|(column, cell)| {
                    !is_number(cell) && (**column >= self.question || !is_code(cell))
                })
                .map(|(column, _)| *column)
                .collect();
            if names.len() < 2 {
                return false;
            }
            // A word such as "ID" where the questions have their numbers, beside names only.
            let is_number_named = row.len() > 2
                && self
                    .numbers
                    .and_then(|column| row.get(&column))
                    .is_some_and(|cell| !cell.contains(char::is_numeric))
                && row.values().all(|cell| is_short(cell) && !is_number(cell));
            if self.is_like_header(*number) || is_number_named {
                return true;
            }
            if is_question || self.above[index - self.first].sure == 0 {
                return false;
            }
            // Columns that no question above has text in.
            let new = names
                .iter()
                .filter(|column| **column != self.question)
                .filter(|column| self.starts.get(column).is_none_or(|start| *start >= index))
                .count();
            let is_new_look = self
                .question_look(*number)
                .is_some_and(|look| !self.question_looks.contains(&look));
            return new > 1
                || new > 0 && (is_new_look || is_after_gap(index) || is_own_title)
                || is_new_look && (is_after_gap(index) || title.is_some());
        };
        // Right below a header, a row without a question says how to answer: "Yes/No/NA".
        if asked.is_none() && index == self.first {
            return false;
        }
        if self.is_like_header(*number) {
            return true;
        }
        if is_question || self.is_prompt(cell) || is_shared(row, &others, self.answer) {
            return false;
        }
        let Some(formats) = self.formats.filter(|_| !self.looks.is_empty()) else {
            return !is_sentence(cell);
        };
        if !formats
            .look(*number, self.answer)
            .is_some_and(|look| self.looks.contains(&look))
        {
            return true;
        }
        // It looks like the other answer cells, but so may a table whose header nobody formatted.
        // That one stands below the questions, after an empty row or a title, or has the only text
        // in the column.
        let above = self.above[index - self.first];
        if above.sure == 0 || is_sentence(cell) || asked.is_some_and(|asked| is_sentence(asked)) {
            return false;
        }
        let is_first =
            is_after_gap(index) || title.is_some() && (is_own_title || is_after_gap(index - 1));
        // Below a title that looks like one, where most questions above have an answer already,
        // this is one more.
        let is_answered = is_own_title
            && !is_after_gap(index)
            && above.filled > 1
            && 2 * above.filled >= above.questions;
        is_first && !is_answered && self.times(cell) < SHARED_ANSWERS_MIN || self.filled == 1
    }
}

/// The fewest questions that are numbered before one without a number stands out.
const NUMBERED_MIN: usize = 3;

/// The column that numbers the questions in `rows`, and whether they are written out. Both have to
/// hold for half of the rows up to the last one they hold for: what the customer fills in may stand
/// right below the questions.
fn numbering(rows: &[(u32, Row)], question: u32, answer: u32) -> (Option<u32>, bool) {
    // How many rows, and how many there were up to the last of them.
    let mut written = (0, 0);
    let mut numbered: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
    let mut all = 0;
    let mut last = None;
    for (number, row) in rows {
        let Some(asked) = row.get(&question) else {
            continue;
        };
        // What stands below the first gap may be something else.
        if all >= NUMBERED_MIN && last.is_some_and(|last| last + 1 < *number) {
            break;
        }
        last = Some(*number);
        all += 1;
        if asks(asked) || !is_short(asked) {
            written = (written.0 + 1, all);
        }
        for (column, _) in row
            .iter()
            .filter(|(column, cell)| ![question, answer].contains(column) && is_reference(cell))
        {
            let count = numbered.entry(*column).or_default();
            *count = (count.0 + 1, all);
        }
    }
    let numbers = numbered
        .into_iter()
        .find(|(_, (count, all))| *count >= NUMBERED_MIN && 2 * count >= *all)
        .map(|(column, _)| column);
    (numbers, written.0 > 1 && 2 * written.0 > written.1)
}

/// Whether a cell holds the number of a question, such as "7", "A.12", "Q3" or "IAM-01".
fn is_reference(cell: &str) -> bool {
    let cell = cell.trim();
    cell.contains(char::is_numeric) && !cell.contains(char::is_whitespace)
}

/// The most letters of a code such as "IAM" or "A&A" before the name of a section.
const CODE_LETTERS_MAX: usize = 4;

/// Whether a cell holds a number or a code rather than a name, such as "IAM" or "Section 1".
fn is_code(cell: &str) -> bool {
    let cell = cell.trim();
    let is_counted = cell.split_once(' ').is_some_and(|(_, count)| {
        count.chars().count() == 1 || count.starts_with(char::is_numeric) && is_number(count)
    });
    is_number(cell)
        || is_counted
        || cell.is_ascii()
            && cell.len() <= CODE_LETTERS_MAX
            && !cell.contains(|character: char| character.is_ascii_lowercase())
}

/// Whether a cell holds nothing but a number, such as "5", "4.5" or "80%".
fn is_figure(cell: &str) -> bool {
    cell.contains(char::is_numeric)
        && cell
            .trim()
            .chars()
            .all(|character| character.is_numeric() || matches!(character, '.' | ',' | '%' | '-'))
}

/// The next row and the one before, where they have another question. A header that stands twice in
/// a row has the same question cell.
fn neighbours(rows: &[(u32, Row)], index: usize, question: u32) -> Vec<&Row> {
    let Some(asked) = rows[index].1.get(&question).map(|cell| fold(cell)) else {
        return Vec::new();
    };
    [index.checked_sub(1), Some(index + 1)]
        .into_iter()
        .flatten()
        .filter_map(|near| rows.get(near))
        .map(|(_, near)| near)
        .filter(|near| near.get(&question).is_some_and(|near| fold(near) != asked))
        .collect()
}

/// Whether one of the `neighbours` has the same text as `row` in `column`.
fn is_shared(row: &Row, neighbours: &[&Row], column: u32) -> bool {
    row.get(&column).is_some_and(|cell| {
        neighbours
            .iter()
            .filter_map(|near| near.get(&column))
            .any(|near| fold(near) == fold(cell))
    })
}

/// Whether the row at `index`, below `header`, may be a header that is not known as one.
fn doubt(
    rows: &[(u32, Row)],
    index: usize,
    header: Option<&Row>,
    columns: &Layout,
    cells: &AnswerCells<'_>,
) -> Doubt {
    match doubt_by_name(rows, index, header, columns, cells) {
        Doubt::None if cells.may_be_header(rows, index) => Doubt::Below,
        Doubt::None if cells.is_apart(rows, index) => Doubt::Row,
        doubt => doubt,
    }
}

/// Whether the words in the row at `index` say that it is a header.
fn doubt_by_name(
    rows: &[(u32, Row)],
    index: usize,
    header: Option<&Row>,
    columns: &Layout,
    cells: &AnswerCells<'_>,
) -> Doubt {
    let words = &*WORDS;
    let row = &rows[index].1;
    let (question, answer) = (cells.question, cells.answer);
    let others = neighbours(rows, index, question);
    // The same text beside other questions says what kind of answer is wanted.
    let is_kind = |column: u32| {
        is_shared(row, &others, column)
            || column == answer && row.get(&answer).is_some_and(|cell| cells.is_prompt(cell))
    };
    // What the header above says already is no news.
    let is_same = |column: u32| {
        row.get(&column)
            .is_some_and(|cell| cells.is_name(column, cell))
    };
    let names_question = row
        .get(&question)
        .is_some_and(|cell| words.lower.contains(&fold(without_brackets(cell))));
    // A topic or a type, such as "Incident response", stands where the rows above have short names
    // too, and beside an answer cell that is empty or like its neighbours. A header has a name there.
    let is_topic = |column: u32| {
        if names_question || row.contains_key(&answer) && !is_kind(answer) {
            return false;
        }
        let Some(header) = header.filter(|header| header.contains_key(&column)) else {
            return false;
        };
        let mut any_question = false;
        for (_, above) in rows[..index].iter().rev().take(NEAR_ROWS_MAX) {
            if std::ptr::eq(above, header) {
                return !any_question;
            }
            if let Some(cell) = above.get(&column) {
                let cell = cell.trim();
                return !cell.ends_with(['.', '。']) && cell.chars().count() <= TOPIC_CHARS_MAX;
            }
            any_question |= above.contains_key(&question);
        }
        false
    };
    // Whether the header above names a type or a state.
    let is_described = |column: u32| {
        header
            .and_then(|header| header.get(&column))
            .is_some_and(|name| header_names(name, &words.other, false))
    };
    // Beside a whole question, the word for an answer is a topic or a type.
    let asks = row.get(&question).is_some_and(|cell| asks(cell));
    // "In scope?" may head a column; in the question column it is a question.
    let all_short = row.len() > 1
        && row.iter().all(|(column, cell)| {
            let is_question = *column == question;
            is_short(cell)
                || !is_question && is_short(cell.trim_end().trim_end_matches(['?', '？']))
        });
    let named: Vec<u32> = row
        .iter()
        .filter(|(column, cell)| {
            let column = **column;
            let name = without_brackets(cell);
            let is_answer = header_names(name, &words.answer, false);
            let is_comment =
                Some(column) != columns.comment_column && is_ours(name, &words.comment);
            let is_named = if column == question {
                row.len() > 1 && is_ours(name, &words.answer)
            } else if column == answer {
                is_ours(name, &words.answer)
                    || is_answer && (all_short || is_theirs(cell) && !asks)
                    || is_comment && all_short
            } else if Some(column) == columns.section_column {
                is_ours(name, &words.answer)
            } else {
                is_ours(name, &words.answer)
                    || is_comment && !(is_described(column) && (asks || is_topic(column)))
                    || is_answer && !asks && !is_topic(column)
            };
            is_named && !is_kind(column) && !is_same(column)
        })
        .map(|(column, _)| *column)
        .collect();
    let cell = row.get(&answer).map(|cell| fold(without_brackets(cell)));
    let is_one_of = |names: &[String]| {
        cell.as_ref().is_some_and(|cell| names.contains(cell)) && !is_kind(answer)
    };
    // The answers go on in the same column, but the comments may not.
    let row_only = match columns.comment_column {
        Some(column) if row.contains_key(&column) && !is_same(column) => Doubt::Below,
        _ => Doubt::Row,
    };
    if !named.is_empty() {
        // "Expected response" in the same column is another one than "Response".
        let is_plain = named == [answer] && is_one_of(&words.answer) && !is_not_ours(&row[&answer]);
        return if is_plain { row_only } else { Doubt::Below };
    }
    // The comment column has its name again.
    if !is_same(answer)
        && columns
            .comment_column
            .is_some_and(|column| is_same(column) && !is_kind(column))
    {
        return Doubt::Below;
    }
    // "Requirement, Evidence" heads another table, and so does "Evidence required" or "Expiry date"
    // beside a text that is no question.
    let names_answer = row.get(&answer).is_some_and(|cell| {
        let name = without_brackets(cell);
        [&words.lower, &words.other, &words.theirs]
            .iter()
            .any(|names| header_names(name, names, false))
            || is_short(name) && ends_in(name, &words.other)
    });
    if row.contains_key(&answer)
        && !is_same(answer)
        && (names_question || !asks && names_answer && !is_kind(answer))
    {
        return Doubt::Below;
    }
    // A header with no word for an answer: "Requirement, Guidance", or a row of several names such
    // as "Requirement, Expected evidence, Comments". "Vendor name, Acme" is an answer.
    let is_all_names = row.len() > 2
        && all_short
        && !row
            .keys()
            .any(|column| *column != answer && is_kind(*column))
        // A number left of the question counts the questions, and one beside it is a score.
        && !row.values().any(|cell| is_figure(cell))
        && !row.range(..question).any(|(_, cell)| is_number(cell));
    let is_other = !is_same(answer)
        && row.get(&question).is_some_and(|cell| is_short(cell))
        && (row.contains_key(&answer) && is_all_names && !is_kind(answer)
            || [&words.section, &words.comment, &words.other, &words.theirs]
                .iter()
                .any(|names| is_one_of(names)));
    if is_other {
        Doubt::Below
    } else if is_same(answer) {
        row_only
    } else {
        Doubt::None
    }
}

/// Which sheets an upload with no chosen sheets reads: those that ask questions, or when no
/// sheet does, the plain lists.
fn read_by_default(layouts: &[Option<(Layout, bool)>]) -> Vec<bool> {
    let headed = |layout: &Option<(Layout, bool)>| layout.is_some_and(|(_, is_sure)| is_sure);
    let any_headed = layouts.iter().any(headed);
    layouts
        .iter()
        .map(|layout| {
            if any_headed {
                headed(layout)
            } else {
                layout.is_some_and(|(layout, _)| layout.question_column.is_some())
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

pub fn text(value: &str, maximum: usize) -> Result<Option<String>, ParseFailure> {
    // A byte order mark shows as nothing, so alone it is no text.
    let value = value.trim_matches(is_space);
    if value.is_empty() {
        return Ok(None);
    }
    if value.chars().count() > maximum {
        return Err(ParseFailure::TextTooLong);
    }
    Ok(Some(value.to_owned()))
}

/// The questions below the header row, in its question column. `suggested` is the
/// layout found without a person: a column that differs from it was chosen by hand.
fn questions(
    sheet: &str,
    rows: &[(u32, Row)],
    layout: Layout,
    suggested: Layout,
    about: About<'_>,
) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    let Some(question_column) = layout.question_column else {
        return Ok(Vec::new());
    };
    let first = layout.header_row.map_or(0, |header| {
        rows.partition_point(|(number, _)| *number <= header)
    });
    let mut header = layout
        .header_row
        .and_then(|wanted| rows[..first].iter().find(|(number, _)| *number == wanted))
        .map(|(_, row)| row)
        .filter(|row| row.len() > 1);
    // In a table of a document with no header, "Decision" below questions is a sign-off.
    let others_ask = about.in_document
        && layout.header_row.is_none()
        && rows
            .iter()
            .any(|(_, row)| row.get(&question_column).is_some_and(|cell| asks(cell)));
    let is_answered = about.purpose == Purpose::Read;
    // One text too long to keep leaves out its own row of an answered file, not the sheet.
    let kept = |cell: Option<&String>, maximum: usize| {
        let cell = cell.map_or("", String::as_str);
        match text(cell, maximum) {
            Err(ParseFailure::TextTooLong) if is_answered => {
                Ok((Some(cell.trim().chars().take(maximum).collect()), true))
            }
            read => read.map(|read| (read, false)),
        }
    };
    let mut found = Vec::new();
    let mut section = None;
    let mut columns = layout;
    // Which columns in use were chosen by hand.
    let mut answer_by_hand = layout.answer_column != suggested.answer_column;
    let mut comment_by_hand = layout.comment_column != suggested.comment_column;
    let mut section_by_hand = layout.section_column != suggested.section_column;
    // A person who chose no column for the answers or the comments gets none in the whole sheet.
    let no_answer = layout.answer_column.is_none() && answer_by_hand;
    let no_comment = layout.comment_column.is_none() && comment_by_hand;
    // Below a title such as "For internal use only" nothing is filled, also under a new header.
    let mut is_ours = !is_closed(sheet);
    let mut from = first;
    let mut header_row = layout.header_row;
    loop {
        let none = Row::new();
        let end = next_header(&rows[from..], header.unwrap_or(&none), question_column)
            .filter(|_| layout.header_row.is_some())
            .map_or(rows.len(), |next| from + next);
        let name = |row: Option<&Row>, column: Option<u32>| {
            let name = row?.get(&column?)?.split_whitespace();
            let name = name.collect::<Vec<_>>().join(" ");
            let name: String = name.chars().take(PREVIEW_TEXT_MAX).collect();
            (!name.is_empty()).then_some(name)
        };
        let mut answer_name = name(header, columns.answer_column);
        let mut comment_name = name(header, columns.comment_column);
        let cells = AnswerCells::read(
            rows,
            (from, end),
            (header_row, header),
            &columns,
            about.formats,
        );
        let mut is_certain = true;
        let mut is_named = true;
        for (index, (number, row)) in rows.iter().enumerate().take(end).skip(from) {
            let doubt = cells.as_ref().map_or(Doubt::None, |cells| {
                doubt(rows, index, header, &columns, cells)
            });
            is_certain &= doubt != Doubt::Below;
            // A number or a version may stand beside such a title, but no answer.
            let is_title = !columns
                .answer_column
                .is_some_and(|column| row.contains_key(&column))
                && (row.len() == 1 || doubt != Doubt::None || !row.contains_key(&question_column));
            is_ours &= !(is_title && row.values().any(|cell| is_closed(cell) && !asks(cell)));
            if let Some(column) = columns.section_column
                && let (Some(named), _) = kept(row.get(&column), TITLE_MAX)?
            {
                section = Some(named);
            }
            let (question, is_long) = kept(row.get(&question_column), TEXT_MAX)?;
            if let Some(question) = question
                // "Answer:" beside the cell for the question in the row above.
                .filter(|question| {
                    !(about.in_document && layout.header_row.is_none() && names_answer(question))
                })
            {
                let spot = columns
                    .answer_column
                    .filter(|_| is_ours && is_certain && doubt == Doubt::None)
                    .filter(|_| about.closed_from.is_none_or(|from| *number < from))
                    .filter(|_| !others_ask || asks(&question) || is_sentence(&question))
                    // "Auditor signature" beside an empty cell, with no header above.
                    .filter(|_| {
                        !about.in_document
                            || layout.header_row.is_some()
                            || !is_short(&question)
                            || !is_theirs(&question)
                    })
                    .map(|answer_column| Spot {
                        sheet: sheet.to_owned(),
                        row: *number,
                        question_column,
                        answer_column,
                        answer_name: answer_name.clone(),
                        comment_column: columns.comment_column,
                        comment_name: comment_name.clone(),
                        is_filled: row.contains_key(&answer_column),
                    });
                let is_filled = spot.is_some();
                let written = is_answered.then(|| {
                    let named = cells.as_ref().map_or(Doubt::None, |cells| {
                        doubt_by_name(rows, index, header, &columns, cells)
                    });
                    is_named &= named != Doubt::Below;
                    let is_theirs =
                        !is_ours || about.closed_from.is_some_and(|from| *number >= from);
                    Written::beside(sheet, *number, row, &columns, about, is_theirs).checked(
                        is_long,
                        // A question in a document's text ends like one, unless only its number
                        // tells it.
                        !asks(&question) && (named != Doubt::None || !is_named || about.is_text),
                        about.is_text,
                    )
                });
                found.push(ParsedQuestion {
                    section: section.clone(),
                    question,
                    spot,
                    written,
                });
                if is_filled {
                    continue;
                }
            }
            // What stands here is what a person sees above the cells further down.
            answer_name = name(Some(row), columns.answer_column).or(answer_name);
            comment_name = name(Some(row), columns.comment_column).or(comment_name);
        }
        let Some((number, again)) = rows.get(end) else {
            return Ok(found);
        };
        let title = header
            .and_then(|row| row.get(&question_column))
            .map(|cell| fold(cell));
        let is_header = repeats(again, title.as_deref(), question_column);
        if !is_header
            && let (Some(question), is_long) = kept(again.get(&question_column), TEXT_MAX)?
        {
            // Not surely a header: no question is left out, and nothing is written in its row.
            found.push(ParsedQuestion {
                section: section.clone(),
                question,
                spot: None,
                written: is_answered.then(|| {
                    Written::beside(sheet, *number, again, &columns, about, !is_ours)
                        .checked(is_long, true, false)
                }),
            });
        }
        // A header lower in the sheet names its own columns. The ones a person chose stay while
        // the header repeats them, and below a title. The questions stay in their column: where
        // the header has them in another one, no answer is written.
        let same = |column: Option<u32>| {
            header.is_none_or(|before| {
                column.is_none_or(|column| {
                    before.get(&column).map(|cell| fold(cell))
                        == again.get(&column).map(|cell| fold(cell))
                })
            })
        };
        let (questions, _, _) = named_columns(again);
        let is_question = title.is_some()
            && title == again.get(&question_column).map(|cell| fold(cell))
            || questions.contains(&question_column)
                && (is_header || !questions.iter().any(|at| repeats(again, None, *at)));
        let until = next_header(&rows[end + 1..], again, question_column)
            .map_or(rows.len(), |next| end + 1 + next);
        let (named, answer, comment) = if is_question {
            columns_of(
                again,
                question_column,
                &rows[end + 1..until],
                Groups::above(rows, end, question_column),
                is_answered,
            )
        } else {
            (None, None, None)
        };
        let repeated = same(Some(question_column));
        // The other table may have its questions in the column a person chose.
        let is_free = |column: Option<u32>| {
            !column
                .and_then(|column| again.get(&column))
                .is_some_and(|cell| is_plain_question(cell))
        };
        answer_by_hand &= repeated && same(columns.answer_column) && is_free(columns.answer_column);
        comment_by_hand &=
            repeated && same(columns.comment_column) && is_free(columns.comment_column);
        section_by_hand &= repeated && same(columns.section_column);
        if !answer_by_hand {
            columns.answer_column = answer.filter(|_| !no_answer);
        }
        if !comment_by_hand {
            columns.comment_column = comment.filter(|_| !no_comment);
        }
        let section_column = if section_by_hand {
            columns.section_column
        } else {
            named
        };
        // A column chosen by hand may be one found for something else.
        if section_column.is_some() && columns.answer_column == section_column {
            columns.answer_column = None;
        }
        if columns.answer_column.is_none()
            || [columns.answer_column, section_column].contains(&columns.comment_column)
        {
            columns.comment_column = None;
        }
        if section_column != columns.section_column {
            section = None;
        }
        columns.section_column = section_column;
        header = Some(again);
        header_row = Some(*number);
        from = end + 1;
    }
}

/// Takes the cells from the sheets that are answered throughout when another one has none answered:
/// the customer's own list of answers, an example, or last year's. The written questions of a
/// document, which have no cells, are left out.
fn leave_answered(sheets: &mut [&mut Vec<ParsedQuestion>]) {
    let has = |found: &[ParsedQuestion], filled: bool| {
        let mut spots = found
            .iter()
            .filter_map(|asked| asked.spot.as_ref())
            .peekable();
        spots.peek().is_some() && spots.all(|spot| spot.is_filled == filled)
    };
    if sheets.iter().any(|found| has(found, false)) {
        for found in sheets.iter_mut().filter(|found| has(found, true)) {
            for asked in found.iter_mut() {
                asked.spot = None;
            }
        }
    }
}

/// The questions of the sheets read, in order; with more than one sheet, a question with no
/// section takes its sheet's name.
fn combine(
    mut read: Vec<(String, Vec<ParsedQuestion>)>,
) -> Result<Vec<ParsedQuestion>, ParseFailure> {
    leave_answered(
        &mut read
            .iter_mut()
            .filter(|(name, _)| !name.is_empty())
            .map(|(_, found)| found)
            .collect::<Vec<_>>(),
    );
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
        // A table with no line above it has only a number, which is no section.
        let fallback = if named && document::table_number(&name).is_none() {
            text(&name, TITLE_MAX)?
        } else {
            None
        };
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
        // Each question's answer goes beside it, never into another question's column or over the
        // customer's text below a header that changes the columns.
        let places = |csv: &str| -> Vec<(u32, u32, Option<u32>)> {
            parse(csv.as_bytes().to_vec())
                .unwrap()
                .into_iter()
                .map(|found| {
                    let spot = found.spot;
                    let (row, question) =
                        spot.as_ref().map_or((0, 0), |s| (s.row, s.question_column));
                    (row, question, spot.map(|spot| spot.answer_column))
                })
                .collect()
        };
        assert_eq!(
            places("Question,Answer,Follow-up question,Answer\nA?,,Which one is it?,\n"),
            [(2, 2, Some(3))]
        );
        // Excel in Turkish or German writes semicolons, below a title and beside commas in the text.
        assert_eq!(
            places("Security, part 1\nQuestion;Answer\nA, B or C?;\nD, or E?;\n"),
            [(3, 0, Some(1)), (4, 0, Some(1))]
        );
        assert_eq!(
            places("Question\tAnswer\nA; B, or C?\t\n"),
            [(2, 0, Some(1))]
        );
        assert_eq!(
            places("Is it A?\nIs it B; or C?\n"),
            places("Is it A?\nIs it B or C?\n")
        );
        assert_eq!(
            parse(b"Question\nDo you encrypt data at rest; which algorithm do you use?\n".to_vec())
                .unwrap()[0]
                .question,
            "Do you encrypt data at rest; which algorithm do you use?"
        );
        // A note above that reads as a header at commas does not decide.
        assert_eq!(
            places("Question, Answer;Notes\nQuestion;Answer\nIs it A?;\nIs it B?;\n"),
            [(3, 0, Some(1)), (4, 0, Some(1))]
        );
        assert_eq!(
            parse(b"Question,Answer\n'=A?,\n".to_vec()).unwrap()[0].question,
            "=A?"
        );
        assert_eq!(
            places("Answer,Question,Answer,Question\n,A?,,Which one is it?\n"),
            [(0, 0, None)]
        );
        assert_eq!(
            places("Question,Answer\nA?,\nQuestion,Guidance,Answer\nB?,Say how,\n"),
            [(2, 0, Some(1)), (4, 0, Some(2))]
        );
        assert_eq!(
            places("Ref,Question,Response type,Answer\nQuestion 1,A?,Yes/No + comments,\n"),
            [(2, 1, Some(3))]
        );
        assert_eq!(
            places("Question,Vendor response\nA?,\nQuestion,Vendor response\nB?,Say how\n"),
            [(2, 0, Some(1)), (4, 0, Some(1))]
        );
        assert_eq!(
            places("Question,Status,Follow-up question,Answer\nIs it encrypted?,,Which?,\n"),
            [(0, 0, None)]
        );
        assert_eq!(
            places("Security questions\nQuestion,Answer\nA?,\nRef,Question,Answer\n1,B?,\n"),
            [(3, 0, Some(1)), (0, 0, None), (0, 0, None)]
        );
        assert_eq!(
            places("Type,Question,Answer\nQuestion,Describe the response,\nQuestion,B?,\n"),
            [(2, 1, Some(2)), (3, 1, Some(2))]
        );
        assert_eq!(
            places("Question,Type,Answer\nQuestion (1) [How often?],Yes/No + notes,\n"),
            [(2, 0, Some(2))]
        );
        assert_eq!(
            places(
                "Question,Ref,Notes,Answer\nA?,,,\nQuestion (1-50),Answer,Follow-up question,Answer\nB?,,Which?,\n"
            ),
            [(2, 0, Some(3)), (0, 0, None), (4, 0, Some(1))]
        );
        // Of columns that may both be meant none is filled, and nothing is below a row that may
        // name other columns.
        assert_eq!(
            places("Question,Previous response,Your response,Internal notes\nA?,,,\n"),
            [(2, 0, Some(2))]
        );
        assert_eq!(
            places("Question,First response,Second response\nA?,,\n"),
            [(0, 0, None)]
        );
        assert_eq!(
            places(
                "Question,Answer\nA?,\nRequirement,Guidance,Response\nEncrypt backups,,\nB?,,\n"
            ),
            [(2, 0, Some(1)), (0, 0, None), (0, 0, None), (0, 0, None)]
        );
        assert_eq!(
            places("Question,Response\nIs it on?,Yes\nRequirement,Expected response\nLogs,\n"),
            [(2, 0, Some(1)), (0, 0, None), (0, 0, None)]
        );
        assert_eq!(
            places("Question,Response,\n,Previous,Current\nA?,,\n"),
            [(0, 0, None)]
        );
        assert_eq!(
            places(
                "Question,Response,Comments\nA?,,\nRequirement,Evidence required,Comments\nLogs,,\n"
            ),
            [(2, 0, Some(1)), (0, 0, None), (0, 0, None)]
        );
        for unclear in [
            "Question,Supplier statement,Response rating\nA?,,\n",
            "Question,Status,Incident response\nA?,,\n",
        ] {
            assert_eq!(places(unclear), [(0, 0, None)]);
        }
        assert_eq!(
            places(
                "Question,Answer,Comments\nA?,,\nRequirement,What we expect to see,Vendor response\nEncrypt backups,Backups must be encrypted at rest.,\n"
            ),
            [(2, 0, Some(1)), (0, 0, None), (0, 0, None)]
        );
        // A topic or a type that has the word in it stops nothing.
        assert_eq!(
            places(
                "Control,Question,Type,Answer\nLogs,A?,Text answer,\nIncident response,B?,Yes/No answer,\n"
            ),
            [(2, 1, Some(3)), (3, 1, Some(3))]
        );
        assert_eq!(
            places(
                "Area,Question,Answer\nLogs,Logs kept,\n,Logs reviewed,\nIncident response,Plan documented,\nIncident response plan,Is it tested?,See attached\n"
            ),
            [
                (2, 1, Some(2)),
                (3, 1, Some(2)),
                (4, 1, Some(2)),
                (5, 1, Some(2))
            ]
        );
        // Nor is a header that comes again over every group one text for all.
        let again = "Question,Answer\nA?,\nAccess,Evidence required\nLogs,\nNetwork,Evidence required\nFirewall,\n";
        assert!(
            places(again)[1..]
                .iter()
                .all(|(_, _, answer)| answer.is_none())
        );
        for lower in [
            "What the supplier must have in place,Evidence required,Comments",
            "What the supplier must have in place,Guidance,Current response",
            "Requirement,Details,",
            "Requirement,Evidence,",
            "Requirement,,Comments",
            "Certification,Expiry date,",
            "What the supplier must provide,Due date,Owner",
            "What the supplier must have in place,Evidence required,Due date",
        ] {
            assert_eq!(
                places(&format!("Question,Answer,Status\nA?,,\n{lower}\nLogs,,\n")),
                [(2, 0, Some(1)), (0, 0, None), (0, 0, None)]
            );
        }
        assert_eq!(places("設問,貴社回答欄,回答者\nA?,,\n"), [(2, 0, Some(1))]);
        // Text in the answer column is the head of another table, unless the cell looks like the
        // answer cells, the text stands beside other questions, or it is surely no name.
        let answered = |csv: &str| -> Vec<bool> {
            places(csv)
                .iter()
                .map(|(_, _, column)| column.is_some())
                .collect()
        };
        let processors =
            "No.,Question,Answer,Comments\n1,A?,,\nNo.,Subprocessor,Country,Purpose\n1,AWS,,\n";
        assert_eq!(answered(processors), [true, false, false]);
        let certificates = "Frage,Antwort\nA?,\nZertifikat,Ablaufdatum\nISO 27001,\n";
        assert_eq!(answered(certificates), [true, false, false]);
        let twice = "Question,Answer\nA?,\nSupplier,Country\nSupplier,Country\nAWS,\n";
        assert_eq!(answered(twice), [true, false, false, false]);
        let prompts = "Statement,Answer\nNetwork,\nFirewall in place,Select an option\nAccess,\nMFA is on,Select an option\nAccess is reviewed,Select an option\nLogs are kept,Select an option\n"
            .replace("Statement", "Question");
        assert_eq!(answered(&prompts), [true; 6]);
        assert_eq!(
            answered("Question,Answer\nA? (Yes/No),Yes\nB,\n"),
            [true; 2]
        );
        // What stands apart from the questions gets no answer: titles, terms, an example, and what
        // the customer fills in.
        let apart = "No.,Question,Answer\nExample,A?,Yes\n1,Access,\n1.1,B?,\n1.2,C?,\n2,D,\n,Reviewed by,\n,MFA,Two factors are needed.\n";
        assert_eq!(
            answered(apart),
            [false, false, true, true, true, false, false]
        );
        let ours = "Question,Answer\nA?,\nFor internal use only\nB?,\nQuestion,Answer\nC?,\n";
        assert_eq!(answered(ours), [true, false, false, false]);
        assert_eq!(answered("Question,Answer (do not fill in)\nA?,\n"), [false]);
        let groups = ",,Supplier,,Bank,\nNo.,Question,Score,Evidence,Answer,Status\n1,A?,,,,\n";
        assert_eq!(answered(groups), [false]);
        let kinds = "Question type,Answer\nYes/No,Pick one\n\nNo.,Question,Answer\n1,A?,\n";
        assert_eq!(places(kinds), [(4, 1, Some(2))]);
        // Questions above the first header with a column for the answer are read too.
        let upper = "No.,Question,Yes/No\n1,A?,\n2,Logs kept,\nMore questions\nNo.,Question,Answer\n3,B?,\n";
        assert_eq!(answered(upper), [false, false, true]);
        let named = "No.,Security question,Yes/No\n1,Backups tested,\nNo.,Question,Answer\n2,B?,\n";
        assert_eq!(answered(named), [false, true]);
        let title = "Security questions\nAny doubts?\nNo.,Question,Answer\n1,A?,\n2,B?,\n";
        assert_eq!(answered(title), [true, true]);
        let fewer = "No.,Question,Type,Answer\n1,A?,Text,\n2,B?,Text,\n3,C?,Text,\nID,Control name,Status\n4,Logs kept,,\n";
        assert_eq!(answered(fewer), [true, true, true, false, false]);
        // The same in a workbook, where the header and the title rows are bold.
        use crate::framework_packs::publisher::fixtures::zip;
        let formatted = |csv: &str, bold: &[usize]| -> Vec<bool> {
            let rows: String = (1..)
                .zip(csv.lines())
                .map(|(row, line)| {
                    let style = usize::from(bold.contains(&row));
                    let cells: String = ('A'..)
                        .zip(line.split(','))
                        .map(|(at, text)| {
                            let text = quick_xml::escape::escape(text);
                            format!(r#"<c r="{at}{row}" s="{style}" t="str"><v>{text}</v></c>"#)
                        })
                        .collect();
                    format!(r#"<row r="{row}">{cells}</row>"#)
                })
                .collect();
            let book = zip(&[
                (
                    "xl/workbook.xml",
                    r#"<workbook><sheet name="Review" id="one"/></workbook>"#,
                ),
                (
                    "xl/_rels/workbook.xml.rels",
                    r#"<Relationships><Relationship Id="one" Target="worksheets/sheet1.xml"/></Relationships>"#,
                ),
                (
                    "xl/styles.xml",
                    "<styleSheet><fonts><font/><font><b/></font></fonts><fills><fill/></fills><cellXfs><xf fontId=\"0\" fillId=\"0\"/><xf fontId=\"1\" fillId=\"0\"/></cellXfs></styleSheet>",
                ),
                (
                    "xl/worksheets/sheet1.xml",
                    &format!("<worksheet>{rows}</worksheet>"),
                ),
            ]);
            parse(book)
                .unwrap()
                .iter()
                .map(|found| found.spot.is_some())
                .collect()
        };
        assert_eq!(formatted(processors, &[1, 3]), [true, false, false]);
        assert_eq!(formatted(certificates, &[1, 3]), [true, false, false]);
        assert_eq!(formatted(certificates, &[1]), [true, false, false]);
        assert_eq!(formatted(twice, &[1, 3, 4]), [true, false, false, false]);
        assert_eq!(
            formatted(&prompts, &[1, 2, 4]),
            [false, true, false, true, true, true]
        );
        let earlier = "Question,Answer\nMFA is on,Yes\nLogs are kept,In part\nBackups run,\n";
        assert_eq!(formatted(earlier, &[1]), [true; 3]);
        assert_eq!(answered(earlier), [false; 3]);
        let score = "Question,Answer,Score\nMFA is on,Yes,5\nLogs are kept,In part,3\n";
        assert_eq!(formatted(score, &[1]), [true; 2]);
        let sections = "Question,Answer\nMFA is on,Yes\nLogs are kept,In part\nAccess,\nReviews happen,Yearly\n";
        assert_eq!(formatted(sections, &[1, 4]), [true, true, false, true]);
        let titled = "Question,Answer\nAccess,\nStaff sign in with one account,Central\nLogs are kept,90 days\n";
        assert_eq!(formatted(titled, &[1, 2]), [false, true, true]);
        let codes = "Question,Details,Status,Answer\nA?,,,\nB?,,,\nSystem,RTO,RPO,\nCRM,4h,1h,\n";
        assert_eq!(formatted(codes, &[1, 4]), [true, true, false, false]);
        let topics =
            "Question,Topic,Answer\nMFA is on,Access,\nLogs are kept,Logs,\nBackups run,Backups,\n";
        assert_eq!(formatted(topics, &[3]), [true; 3]);
        assert_eq!(formatted(codes, &[1]), [true, true, false, false]);
        let long =
            "Question,Answer\nA?,\nB?,\n,\nSubprocessor,Country where the data is stored\nAWS,\n";
        assert_eq!(formatted(long, &[1]), [true, true, false, false]);
        let numbered =
            "No.,Question,Answer\nSection 1,Access control,\n1.1,A?,\nSection 2,Logs,\n2.1,B?,\n";
        assert_eq!(formatted(numbered, &[1, 2, 4]), [false, true, false, true]);
        let hint = "Question,Answer\n,Yes/No/NA\nLogs are kept,\n";
        assert_eq!(formatted(hint, &[1, 2]), [true]);
        let narrow =
            "No.,Question,Details,Answer\n1,A?,,\n2,B?,,\nNo.,Subprocessor,Country,\n1,AWS,,\n";
        for bold in [&[1][..], &[1, 4]] {
            assert_eq!(formatted(narrow, bold), [true, true, false, false]);
        }
        let untitled = "Question,Answer\nA?,\nB?,\nSubprocessors,\nSubprocessor,Country\nAWS,\n";
        assert_eq!(formatted(untitled, &[1])[3..], [false; 2]);
        let not = "Question,Answer,Partially compliant,Not compliant\nA?,,,\n";
        assert_eq!(preview(not.into()).unwrap()[0].layout.comment_column, None);
        // An answered workbook says what a person sees in it: a date, a percentage, no formula that
        // failed. An answered CSV file may be divided by semicolons.
        let said = |bytes: Vec<u8>| -> Vec<Option<String>> {
            let sheets = preview_answered(bytes).unwrap();
            let found = sheets[0].found.iter();
            found
                .map(|asked| asked.written.clone().unwrap().answer.ok())
                .collect()
        };
        let cells: String = (2..)
            .zip([
                r#"s="1"><v>45363</v>"#,
                r#"s="2"><v>0.999</v>"#,
                r#"t="e"><v>#N/A</v>"#,
                r#"s="0"><v>45363</v>"#,
                r#"s="3"><v>0.16666666666666666</v>"#,
                r#"s="4"><v>1</v>"#,
                r#"s="5"><v>7</v>"#,
                r#"s="6"><v>12.5</v>"#,
                r#"s="7"><v>30</v>"#,
                r#"s="8"><v>0</v>"#,
            ])
            .map(|(row, cell)| {
                format!(
                    r#"<row r="{row}"><c r="A{row}" t="str"><v>Is it {row}?</v></c><c r="B{row}" {cell}</c></row>"#
                )
            })
            .collect();
        let codes = [
            "0.0%",
            "h:mm",
            "[h]:mm",
            r"0\y",
            "0.0_%",
            "0&quot; days&quot;",
            "0;-0;&quot;None&quot;",
        ];
        let styles = format!(
            r#"<styleSheet><numFmts>{}</numFmts><cellXfs><xf numFmtId="0"/><xf numFmtId="14"/>{}</cellXfs></styleSheet>"#,
            (170..)
                .zip(codes)
                .map(|(id, code)| format!(r#"<numFmt numFmtId="{id}" formatCode="{code}"/>"#))
                .collect::<String>(),
            (170..)
                .zip(codes)
                .map(|(id, _)| format!(r#"<xf numFmtId="{id}"/>"#))
                .collect::<String>(),
        );
        let answered_book = zip(&[
            (
                "xl/workbook.xml",
                r#"<workbook><sheet name="Review" id="one"/></workbook>"#,
            ),
            (
                "xl/_rels/workbook.xml.rels",
                r#"<Relationships><Relationship Id="one" Target="worksheets/sheet1.xml"/></Relationships>"#,
            ),
            ("xl/styles.xml", &styles),
            (
                "xl/worksheets/sheet1.xml",
                &format!(
                    r#"<worksheet><row r="1"><c r="A1" t="str"><v>Question</v></c><c r="B1" t="str"><v>Answer</v></c></row>{cells}</worksheet>"#
                ),
            ),
        ]);
        let some = |text: &str| Some(text.to_owned());
        assert_eq!(
            said(answered_book.clone()),
            [
                some("2024-03-12"),
                some("99.9%"),
                None,
                some("45363"),
                some("4:00"),
                some("24:00"),
                some("7"),
                some("12.5"),
                some("30"),
                some("0"),
            ]
        );
        // A format that adds something to the number is not known for sure.
        let unsure: Vec<bool> = preview_answered(answered_book).unwrap()[0]
            .found
            .iter()
            .map(|asked| asked.written.as_ref().unwrap().is_number_unsure)
            .collect();
        assert_eq!(
            unsure,
            [
                false, false, false, false, false, false, true, false, true, true
            ]
        );
        assert_eq!(
            said("Soru;Yanıt\nYedekleniyor mu?;Evet, her gün\nTest edildi mi?;#YOK\nKim?;#¿NOMBRE?\n".into()),
            [some("Evet, her gün"), None, None]
        );
        assert_eq!(places("Question,Answer\nA; or B?,\n"), [(2, 0, Some(1))]);
        // A title above the header is no header.
        assert_eq!(
            places("Security questions\nNo.,Question,Answer\n1,A?,\n"),
            [(3, 1, Some(2))]
        );
        assert_eq!(
            places("Question,Response due,Not applicable\nA?,,\n\u{feff},,\n"),
            [(0, 0, None)]
        );
        let long = format!("Question\n{}\n", "a".repeat(TEXT_MAX + 1));
        assert_eq!(parse(long.into_bytes()), Err(ParseFailure::TextTooLong));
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
        // A member's workbook has room for far more text than a real one holds, over all sheets.
        let full = |copies: usize| {
            let cells = (2..copies + 2)
                .map(|row| format!(r#"<c r="B{row}" t="s"><v>0</v></c>"#))
                .collect::<String>();
            parse(zip(&[
                (
                    "xl/workbook.xml",
                    r#"<workbook><sheet name="One" id="one"/><sheet name="Two" id="one"/></workbook>"#,
                ),
                (
                    "xl/_rels/workbook.xml.rels",
                    r#"<Relationships><Relationship Id="one" Target="worksheets/sheet1.xml"/></Relationships>"#,
                ),
                (
                    "xl/sharedStrings.xml",
                    &format!("<sst><si><t>{}</t></si></sst>", "a".repeat(1024 * 1024)),
                ),
                (
                    "xl/worksheets/sheet1.xml",
                    &format!(
                        r#"<worksheet><c r="A1"><v>Question</v></c><c r="A2"><v>Encrypted?</v></c>{cells}</worksheet>"#
                    ),
                ),
            ]))
        };
        assert_eq!(full(16).unwrap()[0].question, "Encrypted?");
        assert_eq!(full(40), Err(ParseFailure::TooLarge));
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
                    written: None,
                },
                ParsedQuestion {
                    section: access,
                    question: "Parolalar değişiyor mu?".into(),
                    spot: None,
                    written: None,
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
        let unclear = "Question,Response,Your response\nBackups?,Select,\n";
        let unclear = preview(unclear.into()).unwrap()[0].layout;
        assert_eq!(unclear.answer_column, None);
        let choose = |name: &str, layout| SheetChoice {
            name: name.into(),
            layout,
            changes: None,
        };
        // Choosing the section by hand does not open the customer's text to an answer.
        let again =
            "Area,Question,Vendor response\nx,A?,\nArea,Question,Response guidance\ny,B?,Text\n";
        let mut by_hand = preview(again.into()).unwrap()[0].layout;
        by_hand.section_column = Some(0);
        let by_hand = parse_chosen(again.into(), &[choose("", by_hand)]).unwrap();
        assert_eq!(by_hand[1].section.as_deref(), Some("y"));
        assert!(by_hand[0].spot.is_some() && by_hand[1].spot.is_none());
        assert_eq!(
            parse_chosen(
                book.clone(),
                &[choose("Hinweise", layout(None, Some(0), None))]
            )
            .unwrap()[1]
                .question,
            "Danke."
        );
        // The text of a PDF: a table that goes on over a page and has a title in it, one whose
        // empty answers left no cells, and numbered questions of which one has no question mark.
        let pdf = "# Review\n\n| No | Question | Answer |\n| --- | --- | --- |\n| Access |\n| 1 | MFA \\| SSO? |  |\n\n| 2 | Describe leavers |  |\n| --- | --- | --- |\n\n## Backups\n\n### Question\n\n### Answer\n\nHow often?\n\nList the tools\n\n# General\n\n1. Who leads?\n2. Describe the team\n\n## For internal use only\n\nThank you.";
        let asked: Vec<_> = parse_pdf_text(pdf.into(), None)
            .unwrap()
            .into_iter()
            .map(|asked| asked.question)
            .collect();
        assert_eq!(
            asked,
            [
                "MFA | SSO?",
                "Describe leavers",
                "How often?",
                "List the tools",
                "1. Who leads?",
                "2. Describe the team",
            ]
        );
        // The person splits the first question and joins its end with the next one: the text stays.
        let listed = "| Area | Question |\n| --- | --- |\n| Access | MFA? Who |\n| Access | approves? |\n| Backups | 復元は？頻度 |\n| Backups | は？ |";
        let changed = |found, joined: &[usize], splits: &[(usize, usize)]| {
            let sheet = preview_pdf_text(listed.into()).unwrap().remove(0);
            let mut choice = choose(&sheet.name, sheet.layout);
            choice.layout.section_column = Some(0);
            choice.changes = Some(QuestionChanges {
                found,
                joined: joined.iter().copied().collect(),
                splits: splits.iter().copied().collect(),
            });
            parse_pdf_text(listed.into(), Some(&[choice]))
        };
        let kept: Vec<_> = changed(4, &[1, 3], &[(0, 5), (2, 4)])
            .unwrap()
            .into_iter()
            .map(|asked| (asked.section.unwrap_or_default(), asked.question))
            .collect();
        assert_eq!(
            kept,
            [
                ("Access", "MFA?"),
                ("Access", "Who approves?"),
                ("Backups", "復元は？"),
                ("Backups", "頻度は？"),
            ]
            .map(|(section, question)| (section.to_owned(), question.to_owned()))
        );
        for (found, joined, splits) in [
            // Another list, no question above the first one or past the last, and a split inside a
            // word, before the first sign or past the end.
            (3, &[][..], &[][..]),
            (4, &[0], &[]),
            (4, &[4], &[]),
            (4, &[], &[(0, 2)]),
            (4, &[], &[(0, 0)]),
            (4, &[], &[(0, 8)]),
            (4, &[], &[(4, 1)]),
        ] {
            assert_eq!(
                changed(found, joined, splits),
                Err(ParseFailure::UnknownChoice)
            );
        }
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
        super::super::workbook::tests::only_the_answer_cells_change_and_no_answer_becomes_a_formula(
        );
        super::super::document::tests::only_the_answer_places_change_and_a_tick_box_takes_no_answer(
        );
    }
}
