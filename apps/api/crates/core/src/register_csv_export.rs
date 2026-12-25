//! The one way a register's list becomes a CSV file: the list's own filters and order, every page
//! of it, in the shape the reader's spreadsheet program opens as columns. The rows come from the
//! function the list itself reads with, so a file never holds more than the member sees there.

use axum::{
    extract::{Query, RawQuery},
    http::Uri,
    response::Response,
};
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use url::form_urlencoded;
use utoipa::ToSchema;

use crate::{
    AppError, ErrorCode,
    attachment::{self, CSV_BOM},
    csv_export::safe_parts,
    errors::{invalid, unprocessable},
};

/// What a list request names a page with. A file holds every page, so an export refuses them.
const PAGING: [&str; 4] = ["before", "offset", "page", "pageSize"];

/// Between the values of a cell that holds a list, as the imports read it.
const LIST_JOINT: &str = "; ";

/// What stands between the cells. Excel splits a file only at the separator of the computer's
/// region: a semicolon where the comma is the decimal mark, as in Turkish and German.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CsvSeparator {
    #[default]
    Comma,
    /// Numbers are then written with a decimal comma.
    Semicolon,
}

/// The query of an export: the list's own filters, and what only the export reads.
pub struct ExportQuery(Vec<(String, String)>);

impl ExportQuery {
    /// # Errors
    ///
    /// Refuses a query that names a page.
    pub fn read(RawQuery(query): RawQuery) -> Result<Self, AppError> {
        let query: Vec<(String, String)> =
            form_urlencoded::parse(query.unwrap_or_default().as_bytes())
                .into_owned()
                .collect();
        if query
            .iter()
            .any(|(name, _)| PAGING.contains(&name.as_str()))
        {
            return Err(invalid());
        }
        Ok(Self(query))
    }

    /// Takes out a parameter the list does not know.
    ///
    /// # Errors
    ///
    /// Refuses a value `T` does not name.
    pub fn take<T: DeserializeOwned>(&mut self, name: &str) -> Result<Option<T>, AppError> {
        let Some(place) = self.0.iter().position(|(key, _)| key == name) else {
            return Ok(None);
        };
        let (_, value) = self.0.remove(place);
        serde_json::from_value(value.into())
            .map(Some)
            .map_err(|_| invalid())
    }

    /// The rest, read as the list reads its own query.
    ///
    /// # Errors
    ///
    /// Refuses what the list refuses.
    pub fn filters<T: DeserializeOwned>(self) -> Result<T, AppError> {
        let query = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(self.0)
            .finish();
        let uri: Uri = format!("/?{query}").parse().map_err(|_| invalid())?;
        Query::try_from_uri(&uri)
            .map(|Query(filters)| filters)
            .map_err(|_| invalid())
    }
}

/// Refuses a list that goes on after [`EXPORT_ROWS_MAX`](crate::limits::EXPORT_ROWS_MAX) records, instead of cutting the file.
///
/// # Errors
///
/// `422 export_too_large`.
pub fn refuse_more(has_more: bool) -> Result<(), AppError> {
    if has_more {
        return Err(unprocessable(ErrorCode::ExportTooLarge));
    }
    Ok(())
}

/// A CSV file as it is written, row by row.
pub struct RegisterCsv {
    out: String,
    separator: CsvSeparator,
}

impl RegisterCsv {
    pub fn new(separator: CsvSeparator, header: &[&str]) -> Self {
        let mut file = Self {
            out: CSV_BOM.to_owned(),
            separator,
        };
        file.row(header);
        file
    }

    /// Writes one row. Every cell reaches a spreadsheet as text or as a plain number, never as a
    /// formula, so a caller passes values as they are.
    pub fn row(&mut self, cells: &[impl AsRef<str>]) {
        for (index, cell) in cells.iter().enumerate() {
            if index > 0 {
                self.out.push(match self.separator {
                    CsvSeparator::Comma => ',',
                    CsvSeparator::Semicolon => ';',
                });
            }
            let cell = safe_parts(cell.as_ref());
            // Both separators are quoted in either file. Where a program splits at the other one
            // all the same, `safe_parts` has made each part safe.
            if cell.contains([',', ';', '"', '\t', '\n', '\r']) {
                self.out.push('"');
                self.out.push_str(&cell.replace('"', "\"\""));
                self.out.push('"');
            } else {
                self.out.push_str(&cell);
            }
        }
        self.out.push_str("\r\n");
    }

    /// A number with the decimal mark that goes with the separator. Excel in Turkish would read
    /// 9.8 as 9 August.
    pub fn decimal(&self, value: Option<f64>) -> String {
        let value = value.map(|value| value.to_string()).unwrap_or_default();
        match self.separator {
            CsvSeparator::Comma => value,
            CsvSeparator::Semicolon => value.replace('.', ","),
        }
    }

    /// The file's text, for a file that goes into an archive.
    pub fn into_text(self) -> String {
        self.out
    }

    /// The file as a download named after the register and today's date.
    pub fn download(self, register: &str) -> Response {
        attachment::response(
            "text/csv; charset=utf-8",
            &format!("{register}-{}.csv", Utc::now().date_naive()),
            self.out,
        )
    }
}

/// A value of an enum by the name the API and the imports give it; blank without one.
pub fn word(value: impl Serialize) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(word)) => word,
        _ => String::new(),
    }
}

pub fn day(value: Option<NaiveDate>) -> String {
    value.map(|day| day.to_string()).unwrap_or_default()
}

/// A moment in UTC, to the second.
pub fn moment(value: Option<DateTime<Utc>>) -> String {
    value
        .map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true))
        .unwrap_or_default()
}

pub fn list<S: AsRef<str>>(values: impl IntoIterator<Item = S>) -> String {
    let mut cell = String::new();
    for value in values {
        if !cell.is_empty() {
            cell.push_str(LIST_JOINT);
        }
        cell.push_str(value.as_ref());
    }
    cell
}
