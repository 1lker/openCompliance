//! The account list of an uploaded CSV: which columns are read, and what is wrong with a file that is
//! refused, by row, so whoever chose it can correct it. Nothing of a refused file is kept.

use axum::http::StatusCode;
use open_compliance_core::csv_export::unguarded;
use serde::Serialize;
use std::collections::BTreeMap;
use utoipa::ToSchema;

use super::PastedAccount;
use crate::{
    AppError, ErrorCode,
    limits::{EMAIL_MAX, TEXT_MAX, TITLE_MAX},
};

/// What a spreadsheet puts between two columns; which one depends on its language.
const SEPARATORS: [char; 3] = [',', ';', '\t'];

/// Ends the text that is read. A cell that holds it was opened by a quotation mark and never closed, so
/// it swallowed the rows below it.
const END: &str = "\0";

/// The column names read for each field, the first one present before the others. They are compared
/// as [`column_name`] writes them. Every other column is left out.
const ACCOUNT_COLUMNS: [&str; 9] = [
    "account",
    "email",
    "emailaddress",
    "primaryemail",
    "workemail",
    "username",
    "userprincipalname",
    "login",
    "userid",
];
const NAME_COLUMNS: [&str; 3] = ["displayname", "name", "fullname"];
const ROLE_COLUMNS: [&str; 2] = ["role", "roles"];

/// Why an uploaded account list was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccountFileProblem {
    /// The file holds a character that was lost, so it was not saved as UTF-8.
    NotUtf8,
    /// No column of the first row is read as the account.
    NoAccountColumn,
    /// Two columns have the same name, given in `column`.
    RepeatedColumn,
    /// The file has a first row and nothing under it.
    NoAccounts,
    /// A quotation mark opens a cell in `row` and no other closes it.
    UnclosedQuote,
    /// `row` has more or fewer columns than the first row.
    ColumnCount,
    /// `row` names no account.
    AccountMissing,
    /// `field` of `row` is longer than `limit` characters.
    TooLong,
    /// `field` of `row` holds a line break or another control character.
    NotOneLine,
    /// `row` lists the `account` that `firstRow` already lists.
    RepeatedAccount,
}

/// The field a problem is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccountFileField {
    Account,
    Name,
    Role,
}

/// Why a review was not started. A refused account list also says what is wrong and in which row of
/// the file, counted as a spreadsheet counts it, with the column names in row 1.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AccessReviewStartRefused {
    #[schema(value_type = ErrorCode)]
    error: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    problem: Option<AccountFileProblem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    row: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_row: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<AccountFileField>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    column: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<String>,
}

impl AccessReviewStartRefused {
    const fn new(problem: AccountFileProblem) -> Self {
        Self {
            error: ErrorCode::InvalidCsv.as_str(),
            problem: Some(problem),
            row: None,
            first_row: None,
            field: None,
            limit: None,
            column: None,
            account: None,
        }
    }

    const fn at(problem: AccountFileProblem, row: u64) -> Self {
        let mut refused = Self::new(problem);
        refused.row = Some(row);
        refused
    }
}

impl From<AccessReviewStartRefused> for AppError {
    fn from(refused: AccessReviewStartRefused) -> Self {
        Self::with_payload(StatusCode::BAD_REQUEST, ErrorCode::InvalidCsv, refused)
    }
}

/// A column's name without case, spaces, punctuation and a note in brackets, so "Email Address
/// [Required]" and "e-mail address" are one name.
fn column_name(header: &str) -> String {
    header
        .split(['[', '('])
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|character| character.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Where the field stands in the first row, or the header two columns share. A header with a note in
/// brackets, "Email (secondary)", stands back for the one without.
fn column(headers: &csv::StringRecord, names: &[&str]) -> Result<Option<usize>, String> {
    for name in names {
        let found: Vec<_> = headers
            .iter()
            .enumerate()
            .filter(|(_, header)| column_name(header) == *name)
            .collect();
        let plain: Vec<_> = found
            .iter()
            .filter(|(_, header)| !header.contains(['[', '(']))
            .collect();
        match (found.as_slice(), plain.as_slice()) {
            ([], _) => {}
            ([(index, _)], _) | (_, [(index, _)]) => return Ok(Some(*index)),
            ([(_, header), ..], _) => return Err(header.trim().to_owned()),
        }
    }
    Ok(None)
}

/// The line breaks inside the cells of one row, which a spreadsheet does not count as rows.
fn breaks(record: &csv::StringRecord) -> u64 {
    record
        .iter()
        .map(|cell| cell.matches('\n').count() as u64)
        .sum()
}

fn is_unclosed(record: &csv::StringRecord) -> bool {
    record.iter().any(|cell| cell.ends_with(END))
}

/// One field of a row, or nothing when it is empty.
fn field(
    value: Option<&str>,
    row: u64,
    field: AccountFileField,
    limit: usize,
) -> Result<Option<String>, AccessReviewStartRefused> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    // A file this app wrote guards what a spreadsheet could read as a formula.
    let value = unguarded(value);
    let problem = if value.chars().any(char::is_control) {
        AccountFileProblem::NotOneLine
    } else if value.chars().count() > limit {
        AccountFileProblem::TooLong
    } else {
        return Ok(Some(value.into_owned()));
    };
    let mut refused = AccessReviewStartRefused::at(problem, row);
    refused.field = Some(field);
    refused.limit = (problem == AccountFileProblem::TooLong).then_some(limit);
    Err(refused)
}

/// The accounts of an uploaded CSV in the order of its rows, or the first thing wrong with it.
pub fn read(text: &str) -> Result<Vec<PastedAccount>, AccessReviewStartRefused> {
    use AccountFileProblem as Problem;

    // One line ending for all, so the reader counts lines as a spreadsheet does.
    let mut text = text
        .trim_start_matches('\u{feff}')
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    // A text saved as UTF-16 is full of NUL characters.
    if text.contains(['\u{fffd}', '\0']) {
        return Err(AccessReviewStartRefused::new(Problem::NotUtf8));
    }
    text.push('\n');
    text.push_str(END);
    let repeated = |column| {
        let mut refused = AccessReviewStartRefused::new(Problem::RepeatedColumn);
        refused.column = Some(column);
        refused
    };
    // The separator that splits the first row into the most columns, the first of them when equal. One
    // that leaves another separator in the account's header did not split the row.
    let mut found: Option<(csv::Reader<&[u8]>, csv::StringRecord)> = None;
    let mut unclosed = false;
    for separator in SEPARATORS {
        let mut rows = csv::ReaderBuilder::new()
            .delimiter(separator as u8)
            .flexible(true)
            .from_reader(text.as_bytes());
        let Ok(headers) = rows.headers().cloned() else {
            continue;
        };
        unclosed |= is_unclosed(&headers) && !headers.iter().eq([END]);
        let names_account = match column(&headers, &ACCOUNT_COLUMNS) {
            Ok(index) => index
                .and_then(|index| headers.get(index))
                .is_some_and(|header| !header.contains(SEPARATORS)),
            Err(header) => !header.contains(SEPARATORS),
        };
        if names_account
            && found
                .as_ref()
                .is_none_or(|(_, most)| headers.len() > most.len())
        {
            found = Some((rows, headers));
        }
    }
    let unclosed_first_row = || AccessReviewStartRefused::at(Problem::UnclosedQuote, 1);
    let Some((mut rows, headers)) = found else {
        return Err(if unclosed {
            unclosed_first_row()
        } else {
            AccessReviewStartRefused::new(Problem::NoAccountColumn)
        });
    };
    if is_unclosed(&headers) {
        return Err(unclosed_first_row());
    }
    let Some(account_column) = column(&headers, &ACCOUNT_COLUMNS).map_err(repeated)? else {
        return Err(AccessReviewStartRefused::new(Problem::NoAccountColumn));
    };
    let name_column = column(&headers, &NAME_COLUMNS).map_err(repeated)?;
    let role_column = column(&headers, &ROLE_COLUMNS).map_err(repeated)?;

    let mut accounts = Vec::new();
    let mut first_rows = BTreeMap::new();
    let mut record = csv::StringRecord::new();
    let mut inside_cells = breaks(&headers);
    while rows
        .read_record(&mut record)
        .map_err(|_| AccessReviewStartRefused::new(Problem::NotUtf8))?
    {
        if record.iter().eq([END]) {
            break;
        }
        // The reader stands on the line after the row, or still on it when the row reached the end.
        inside_cells += breaks(&record);
        let line = rows.position().line().saturating_sub(inside_cells);
        if is_unclosed(&record) {
            return Err(AccessReviewStartRefused::at(Problem::UnclosedQuote, line));
        }
        let row = line.saturating_sub(1);
        // A spreadsheet can end its file with rows that hold only separators.
        if record.iter().all(|cell| cell.trim().is_empty()) {
            continue;
        }
        if record.len() != headers.len() {
            return Err(AccessReviewStartRefused::at(Problem::ColumnCount, row));
        }
        let account = field(
            record.get(account_column),
            row,
            AccountFileField::Account,
            TEXT_MAX,
        )?
        .ok_or_else(|| AccessReviewStartRefused::at(Problem::AccountMissing, row))?;
        if let Some(first) = first_rows.insert(account.to_lowercase(), row) {
            let mut refused = AccessReviewStartRefused::at(Problem::RepeatedAccount, row);
            refused.first_row = Some(first);
            refused.account = Some(account);
            return Err(refused);
        }
        let optional = |column: Option<usize>, name, limit| {
            field(
                column.and_then(|column| record.get(column)),
                row,
                name,
                limit,
            )
        };
        accounts.push(PastedAccount {
            account,
            // A member's contact email may stand in for their name, so a name fits one.
            display_name: optional(name_column, AccountFileField::Name, EMAIL_MAX)?,
            role: optional(role_column, AccountFileField::Role, TITLE_MAX)?,
        });
    }
    if accounts.is_empty() {
        return Err(AccessReviewStartRefused::new(Problem::NoAccounts));
    }
    Ok(accounts)
}
