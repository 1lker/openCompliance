//! The one writer of CSV rows for files a person downloads and opens in a spreadsheet.

use std::{
    borrow::Cow,
    io::{self, Write},
};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Line ending of RFC 4180, for new exports.
pub const CRLF: &str = "\r\n";

/// Line ending the exports that never used [`CRLF`] keep, so that unchanged records still give the
/// same bytes.
pub const LF: &str = "\n";

/// What stands between the cells. Excel splits a file only at the separator of the computer's
/// region: a semicolon where the comma is the decimal mark, as in Turkish and German. A file that
/// is kept as evidence or packed for an audit always has commas.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CsvSeparator {
    #[default]
    Comma,
    /// Numbers are then written with a decimal comma.
    Semicolon,
}

impl CsvSeparator {
    fn mark(self) -> &'static str {
        match self {
            Self::Comma => ",",
            Self::Semicolon => ";",
        }
    }
}

/// Writes one CSV row. Every cell reaches a spreadsheet as text or as a plain number, never as a
/// formula, so a caller passes values as they are.
pub fn write_row<I>(
    out: &mut impl Write,
    cells: I,
    separator: CsvSeparator,
    line_end: &str,
) -> io::Result<()>
where
    I: IntoIterator<Item: AsRef<str>>,
{
    for (index, cell) in cells.into_iter().enumerate() {
        if index > 0 {
            out.write_all(separator.mark().as_bytes())?;
        }
        let cell = safe_parts(cell.as_ref());
        // Both separators are quoted in either file. Where a program splits at the other one all
        // the same, `safe_parts` has made each part safe.
        if cell.contains([',', ';', '"', '\t', '\n', '\r']) {
            write!(out, "\"{}\"", cell.replace('"', "\"\""))?;
        } else {
            out.write_all(cell.as_bytes())?;
        }
    }
    out.write_all(line_end.as_bytes())
}

/// Where a program that expects another separator ends a cell, also between quotes when the line
/// does not begin with one.
const CELL_ENDS: [char; 5] = [',', ';', '\t', '\r', '\n'];

/// What a cell of a downloaded file held before [`write_row`] guarded it, so that an import of the
/// file finds the record under its own name.
pub fn unguarded(cell: &str) -> Cow<'_, str> {
    let cell = cell
        .strip_prefix('\'')
        .filter(|value| matches!(safe_cell(value), Cow::Owned(_)))
        .unwrap_or(cell);
    map_inner_parts(cell, |part, is_last| {
        part.strip_prefix('\'')
            .filter(|value| is_inner_formula(value, is_last))
            .map(Cow::Borrowed)
    })
}

/// The cell with a `'` before each part a spreadsheet could read as a formula, also when it splits
/// the file at another separator than the file uses: `note;=1+1` is then two cells.
fn safe_parts(value: &str) -> Cow<'_, str> {
    let inner = map_inner_parts(value, |part, is_last| {
        is_inner_formula(part, is_last).then(|| Cow::Owned(format!("'{part}")))
    });
    match safe_cell(&inner) {
        Cow::Owned(guarded) => Cow::Owned(guarded),
        Cow::Borrowed(_) => inner,
    }
}

/// Replaces the parts of `cell` after its first cell end for which `change` gives another text.
/// `change` also learns whether the cell ends with the part.
fn map_inner_parts<'a>(
    cell: &'a str,
    change: impl Fn(&'a str, bool) -> Option<Cow<'a, str>>,
) -> Cow<'a, str> {
    let mut out: Option<String> = None;
    let mut start = 0;
    for part in cell.split_inclusive(CELL_ENDS) {
        // The end that closes a part stays outside it.
        let text = part.strip_suffix(CELL_ENDS).unwrap_or(part);
        if start > 0
            && let Some(changed) = change(text, text.len() == cell.len() - start)
        {
            let out = out.get_or_insert_with(|| cell[..start].to_owned());
            out.push_str(&changed);
            out.push_str(&part[text.len()..]);
        } else if let Some(out) = &mut out {
            out.push_str(part);
        }
        start += part.len();
    }
    out.map_or(Cow::Borrowed(cell), Cow::Owned)
}

/// Whether a part inside a cell reads as a formula once it begins a cell of its own. A quote before
/// the sign does not count: splitting the cell elsewhere can take it away. A negative number is
/// safe only at the end of the cell: a program that splits at semicolons reads `-1,1+1` in one.
fn is_inner_formula(part: &str, is_last: bool) -> bool {
    let bare = part
        .trim_start_matches('\'')
        .trim_start_matches(|c: char| c == '"' || c.is_whitespace());
    matches!(safe_cell(bare), Cow::Owned(_)) || (!is_last && bare.starts_with('-'))
}

/// The cell with a leading `'` when a spreadsheet could read it as a formula. A `'` the person typed
/// before such a sign gets another one, so that [`unguarded`] takes off only ours.
fn safe_cell(cell: &str) -> Cow<'_, str> {
    let value = cell.trim_start_matches('\'');
    let is_negative_number = value
        .strip_prefix('-')
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    let is_formula = value.starts_with(['\t', '\r', '\n'])
        || value.trim_start().starts_with(['=', '+', '-', '@']);
    if is_formula && !is_negative_number {
        Cow::Owned(format!("'{cell}"))
    } else {
        Cow::Borrowed(cell)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cell_is_never_a_formula_and_keeps_its_text() {
        let mut out = Vec::new();
        write_row(
            &mut out,
            [
                "=1+1", "+1", "-1+1", "@SUM(1)", " =1", "\t=1", "\n=1", "=a,\"b\"", "-5", "a-b", "",
            ],
            CsvSeparator::Comma,
            CRLF,
        )
        .unwrap();
        for (cell, value) in [
            ("'=1+1", "=1+1"),
            ("'-1+1", "-1+1"),
            ("'-5", "'-5"),
            ("'a", "'a"),
        ] {
            assert_eq!(unguarded(cell), value);
        }
        // A part that another separator would make a cell of its own is guarded too.
        for (value, cell) in [
            ("note;=1+1;end", "note;'=1+1;end"),
            ("a, @b\t-c", "a,' @b\t'-c"),
            ("x;\"=1+1\"", "x;'\"=1+1\""),
            ("=1,+2", "'=1,'+2"),
            ("list:\n=1", "list:\n'=1"),
            ("\t=1", "'\t'=1"),
            ("x;-1,1+1", "x;'-1,1+1"),
            ("7,5; -5, a-b", "7,5;' -5, a-b"),
            ("7,5; a-b, -5", "7,5; a-b, -5"),
            // What the person typed before a sign comes back too.
            ("'=1+1", "''=1+1"),
            ("''+90 555", "'''+90 555"),
            ("a;'=1;' \"=2", "a;''=1;'' \"=2"),
            ("'-5", "'-5"),
            ("it's, 'a'", "it's, 'a'"),
        ] {
            assert_eq!(safe_parts(value), cell);
            assert_eq!(unguarded(cell), value);
        }
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "'=1+1,'+1,'-1+1,'@SUM(1),' =1,\"'\t'=1\",\"'\n'=1\",\"'=a,\"\"b\"\"\",-5,a-b,\r\n"
        );
    }
}
