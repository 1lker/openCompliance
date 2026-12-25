//! Reads a register's CSV file (risks, vendors, assets) into rows that keep their line in the
//! file, so a problem can name where it is. Which columns exist and what a cell may hold belong
//! to each register; this module only knows the file.

use std::iter::Peekable;
use std::str::Chars;

use chrono::{Datelike, NaiveDate};
use open_compliance_core::csv_export::unguarded;

/// The most records one file may hold. Each new row is written in one transaction, so a file is
/// kept to what a person can still review; a longer list is split.
pub const MAX_ROWS: usize = 1_000;

/// The separators a file may use. Spreadsheets write a semicolon where the comma is the decimal
/// mark, as in Turkish and German.
const DELIMITERS: [char; 3] = [',', ';', '\t'];

/// The dates that read one way everywhere: year first, and the dotted form with the day first, into
/// which spreadsheets turn the first in many countries. A date with slashes could be either order.
const DATE_FORMATS: [&str; 2] = ["%Y-%m-%d", "%d.%m.%Y"];

/// The day a cell names in one of [`DATE_FORMATS`], with its year in full.
pub fn day(value: &str) -> Option<NaiveDate> {
    DATE_FORMATS
        .iter()
        .find_map(|format| NaiveDate::parse_from_str(value, format).ok())
        .filter(|day| (1000..=9999).contains(&day.year()))
}

/// A column a register reads.
#[derive(Debug)]
pub struct Column {
    /// The header the template uses.
    pub key: &'static str,
    /// Other headers read as the same column, normalized like `key`.
    pub aliases: &'static [&'static str],
    /// Whether a file without this column is refused.
    pub required: bool,
}

/// Why a file has no rows to read.
#[derive(Debug, PartialEq, Eq)]
pub enum FileProblem {
    Empty,
    /// A quoted cell that starts on this line never ends.
    UnclosedQuote {
        line: u32,
    },
    /// Text follows a closing quote on this line.
    MalformedQuote {
        line: u32,
    },
    MissingColumns(Vec<&'static str>),
    /// Two headers name the same column.
    RepeatedColumn(String),
    TooManyRows,
}

/// One record of the file.
#[derive(Debug)]
pub struct Row {
    /// The line its first cell starts on, counted from 1 as a text editor does.
    pub line: u32,
    /// Trimmed cells in the order of the register's columns; `None` when blank or absent.
    cells: Vec<Option<String>>,
    /// Whether a cell stands beyond the last header.
    pub has_extra_cells: bool,
}

#[derive(Debug)]
pub struct Table {
    columns: &'static [Column],
    /// Each column's header as the file writes it.
    headers: Vec<Option<String>>,
    /// Headers no column reads.
    pub unused_headers: Vec<String>,
    pub rows: Vec<Row>,
}

impl Table {
    fn index(&self, key: &str) -> Option<usize> {
        self.columns.iter().position(|column| column.key == key)
    }

    pub fn cell<'a>(&self, row: &'a Row, key: &str) -> Option<&'a str> {
        row.cells.get(self.index(key)?)?.as_deref()
    }

    /// The column's header as the file writes it, or the template's when the file has none.
    pub fn header(&self, key: &str) -> String {
        self.index(key)
            .and_then(|index| self.headers.get(index)?.clone())
            .unwrap_or_else(|| key.to_owned())
    }
}

/// Lowercases `raw` and joins its words with one underscore: `Risk statement` is `risk_statement`.
pub fn normalize(raw: &str) -> String {
    raw.split(|character: char| !character.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join("_")
        .to_lowercase()
}

/// Reads `content`, whose first record is the header.
///
/// # Errors
///
/// The one thing wrong with the file as a whole; what is wrong with a row is for the register to
/// say.
pub fn read(content: &str, columns: &'static [Column]) -> Result<Table, FileProblem> {
    read_up_to(content, columns, MAX_ROWS)
}

/// Reads `content` as [`read`] does, with up to `max_rows` records.
///
/// # Errors
///
/// As [`read`].
pub fn read_up_to(
    content: &str,
    columns: &'static [Column],
    max_rows: usize,
) -> Result<Table, FileProblem> {
    let content = content.trim_start_matches('\u{feff}');
    let mut records = Scanner::new(content, delimiter(content));
    let (_, header) = records.next().transpose()?.ok_or(FileProblem::Empty)?;

    let mut headers: Vec<Option<String>> = columns.iter().map(|_| None).collect();
    let mut unused_headers = Vec::new();
    // For each place in the file, the column it fills.
    let mut places = Vec::with_capacity(header.len());
    for raw in &header {
        let name = normalize(raw);
        let column = columns
            .iter()
            .position(|column| column.key == name || column.aliases.contains(&name.as_str()));
        if let Some(index) = column {
            if headers[index].replace(raw.clone()).is_some() {
                return Err(FileProblem::RepeatedColumn(raw.clone()));
            }
        } else if !raw.is_empty() {
            unused_headers.push(raw.clone());
        }
        places.push(column);
    }
    let missing: Vec<_> = columns
        .iter()
        .zip(&headers)
        .filter(|(column, header)| column.required && header.is_none())
        .map(|(column, _)| column.key)
        .collect();
    if !missing.is_empty() {
        return Err(FileProblem::MissingColumns(missing));
    }

    let mut rows = Vec::new();
    for record in records {
        let (line, record) = record?;
        if rows.len() == max_rows {
            return Err(FileProblem::TooManyRows);
        }
        let mut cells: Vec<Option<String>> = columns.iter().map(|_| None).collect();
        let mut has_extra_cells = false;
        for (place, value) in record.into_iter().enumerate() {
            if value.is_empty() {
                continue;
            }
            match places.get(place) {
                Some(Some(column)) => cells[*column] = Some(unguarded(&value).into_owned()),
                Some(None) => {}
                None => has_extra_cells = true,
            }
        }
        rows.push(Row {
            line,
            cells,
            has_extra_cells,
        });
    }
    if rows.is_empty() {
        return Err(FileProblem::Empty);
    }
    Ok(Table {
        columns,
        headers,
        unused_headers,
        rows,
    })
}

/// The separator the header line uses most, outside quotes; a comma when it uses none.
pub fn delimiter(content: &str) -> char {
    let header = content
        .split(['\n', '\r'])
        .find(|line| !line.trim().is_empty())
        .unwrap_or_default();
    let mut counts = [0_usize; DELIMITERS.len()];
    let mut quoted = false;
    for character in header.chars() {
        if character == '"' {
            quoted = !quoted;
        } else if !quoted && let Some(index) = DELIMITERS.iter().position(|d| *d == character) {
            counts[index] += 1;
        }
    }
    let mut best = 0;
    for (index, count) in counts.iter().enumerate() {
        if *count > counts[best] {
            best = index;
        }
    }
    DELIMITERS[best]
}

/// Yields each record that holds any text, with the line it starts on and its cells trimmed.
struct Scanner<'a> {
    rest: Peekable<Chars<'a>>,
    delimiter: char,
    line: u32,
}

impl<'a> Scanner<'a> {
    fn new(content: &'a str, delimiter: char) -> Self {
        Self {
            rest: content.chars().peekable(),
            delimiter,
            line: 1,
        }
    }

    /// The next character, with every line ending read as `\n` and counted.
    fn advance(&mut self) -> Option<char> {
        let character = self.rest.next()?;
        if character == '\r' {
            self.rest.next_if_eq(&'\n');
        }
        if matches!(character, '\r' | '\n') {
            self.line += 1;
            return Some('\n');
        }
        Some(character)
    }

    /// The cell at the current place and whether it ends its record.
    fn cell(&mut self) -> Result<(String, bool), FileProblem> {
        let mut value = String::new();
        loop {
            match self.advance() {
                None | Some('\n') => return Ok((value.trim().to_owned(), true)),
                Some(character) if character == self.delimiter => {
                    return Ok((value.trim().to_owned(), false));
                }
                Some('"') if value.trim().is_empty() => {
                    let line = self.line;
                    let value = self.quoted(line)?;
                    // Only spaces may stand between the closing quote and the next separator.
                    loop {
                        match self.advance() {
                            None | Some('\n') => return Ok((value.trim().to_owned(), true)),
                            Some(character) if character == self.delimiter => {
                                return Ok((value.trim().to_owned(), false));
                            }
                            Some(' ' | '\t') => {}
                            Some(_) => return Err(FileProblem::MalformedQuote { line: self.line }),
                        }
                    }
                }
                Some(character) => value.push(character),
            }
        }
    }

    /// The text up to the closing quote, where `""` stands for one quote.
    fn quoted(&mut self, line: u32) -> Result<String, FileProblem> {
        let mut value = String::new();
        loop {
            match self.advance() {
                None => return Err(FileProblem::UnclosedQuote { line }),
                Some('"') if self.rest.next_if_eq(&'"').is_none() => return Ok(value),
                Some(character) => value.push(character),
            }
        }
    }
}

impl Iterator for Scanner<'_> {
    type Item = Result<(u32, Vec<String>), FileProblem>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.rest.peek().is_some() {
            let line = self.line;
            let mut cells = Vec::new();
            loop {
                match self.cell() {
                    Err(problem) => return Some(Err(problem)),
                    Ok((value, ends)) => {
                        cells.push(value);
                        if ends {
                            break;
                        }
                    }
                }
            }
            if cells.iter().any(|cell| !cell.is_empty()) {
                return Some(Ok((line, cells)));
            }
        }
        None
    }
}
