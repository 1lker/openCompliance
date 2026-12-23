//! The account list of an uploaded CSV: which columns are read, and what is wrong with a file that is
//! refused, by row, so whoever chose it can correct it. Nothing of a refused file is kept.

use axum::http::StatusCode;
use serde::Serialize;
use std::collections::BTreeMap;
use utoipa::ToSchema;

use super::PastedAccount;
use crate::{
    AppError, ErrorCode,
    limits::{EMAIL_MAX, TEXT_MAX, TITLE_MAX},
};

/// What a spreadsheet puts between two columns; which one depends on its language.
const SEPARATORS: [u8; 3] = [b',', b';', b'\t'];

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

/// Where the field stands in the first row, or the header two columns share.
fn column(headers: &csv::StringRecord, names: &[&str]) -> Result<Option<usize>, String> {
    for name in names {
        let mut found = headers
            .iter()
            .enumerate()
            .filter(|(_, header)| column_name(header) == *name);
        if let Some((index, header)) = found.next() {
            return match found.next() {
                Some(_) => Err(header.to_owned()),
                None => Ok(Some(index)),
            };
        }
    }
    Ok(None)
}

fn reader(text: &str, separator: u8) -> csv::Reader<&[u8]> {
    csv::ReaderBuilder::new()
        .delimiter(separator)
        .trim(csv::Trim::All)
        .from_reader(text.as_bytes())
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
    let problem = if value.chars().any(char::is_control) {
        AccountFileProblem::NotOneLine
    } else if value.chars().count() > limit {
        AccountFileProblem::TooLong
    } else {
        return Ok(Some(value.to_owned()));
    };
    let mut refused = AccessReviewStartRefused::at(problem, row);
    refused.field = Some(field);
    refused.limit = (problem == AccountFileProblem::TooLong).then_some(limit);
    Err(refused)
}

/// The accounts of an uploaded CSV in the order of its rows, or the first thing wrong with it.
pub fn read(text: &str) -> Result<Vec<PastedAccount>, AccessReviewStartRefused> {
    use AccountFileProblem as Problem;

    // One line ending for all, and one at the end, so the reader counts rows as a spreadsheet does.
    let mut text = text
        .trim_start_matches('\u{feff}')
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    text.push('\n');
    if text.contains('\u{fffd}') {
        return Err(AccessReviewStartRefused::new(Problem::NotUtf8));
    }
    let repeated = |column| {
        let mut refused = AccessReviewStartRefused::new(Problem::RepeatedColumn);
        refused.column = Some(column);
        refused
    };
    let mut found = None;
    for separator in SEPARATORS {
        let mut rows = reader(&text, separator);
        let Ok(headers) = rows.headers().cloned() else {
            continue;
        };
        if let Some(account) = column(&headers, &ACCOUNT_COLUMNS).map_err(repeated)? {
            found = Some((rows, headers, account));
            break;
        }
    }
    let Some((mut rows, headers, account_column)) = found else {
        return Err(AccessReviewStartRefused::new(Problem::NoAccountColumn));
    };
    let name_column = column(&headers, &NAME_COLUMNS).map_err(repeated)?;
    let role_column = column(&headers, &ROLE_COLUMNS).map_err(repeated)?;

    let mut accounts = Vec::new();
    let mut first_rows = BTreeMap::new();
    let mut record = csv::StringRecord::new();
    loop {
        let read = rows.read_record(&mut record);
        // The reader stands on the line after the record. The record's own line breaks come off, and
        // empty lines before it, which the reader skips, are already behind.
        let breaks = record.iter().flat_map(str::chars).filter(|c| *c == '\n');
        let row = rows
            .position()
            .line()
            .saturating_sub(1 + breaks.count() as u64);
        match read {
            Ok(true) => {}
            Ok(false) => break,
            Err(_) => return Err(AccessReviewStartRefused::at(Problem::ColumnCount, row)),
        }
        // A spreadsheet can end its file with rows that hold only separators.
        if record.iter().all(str::is_empty) {
            continue;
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
