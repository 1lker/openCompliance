//! The one writer of CSV rows for files a person downloads and opens in a spreadsheet.

use std::{
    borrow::Cow,
    io::{self, Write},
};

/// Line ending of RFC 4180, for new exports.
pub const CRLF: &str = "\r\n";

/// Line ending the exports that never used [`CRLF`] keep, so that unchanged records still give the
/// same bytes.
pub const LF: &str = "\n";

/// Writes one CSV row. Every cell reaches a spreadsheet as text or as a plain number, never as a
/// formula, so a caller passes values as they are.
pub fn write_row<I>(out: &mut impl Write, cells: I, line_end: &str) -> io::Result<()>
where
    I: IntoIterator<Item: AsRef<str>>,
{
    for (index, cell) in cells.into_iter().enumerate() {
        if index > 0 {
            out.write_all(b",")?;
        }
        let cell = safe_cell(cell.as_ref());
        if cell.contains([',', '"', '\n', '\r']) {
            write!(out, "\"{}\"", cell.replace('"', "\"\""))?;
        } else {
            out.write_all(cell.as_bytes())?;
        }
    }
    out.write_all(line_end.as_bytes())
}

/// What a cell of a downloaded file held before [`write_row`] or [`RegisterCsv`] guarded it, so
/// that an import of the file finds the record under its own name.
pub fn unguarded(cell: &str) -> &str {
    cell.strip_prefix('\'')
        .filter(|value| matches!(safe_cell(value), Cow::Owned(_)))
        .unwrap_or(cell)
}

/// The cell with a leading `'` when a spreadsheet could read it as a formula.
pub(crate) fn safe_cell(value: &str) -> Cow<'_, str> {
    let is_negative_number = value
        .strip_prefix('-')
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    let is_formula = value.starts_with(['\t', '\r', '\n'])
        || value.trim_start().starts_with(['=', '+', '-', '@']);
    if is_formula && !is_negative_number {
        Cow::Owned(format!("'{value}"))
    } else {
        Cow::Borrowed(value)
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
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "'=1+1,'+1,'-1+1,'@SUM(1),' =1,'\t=1,\"'\n=1\",\"'=a,\"\"b\"\"\",-5,a-b,\r\n"
        );
    }
}
