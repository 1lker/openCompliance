use axum::extract::{Query, rejection::QueryRejection};
use serde::Deserialize;

use crate::{AppError, errors};

/// Query string of a list route that pages by the last record ID it returned.
#[derive(Deserialize)]
pub struct AfterQuery {
    after: Option<String>,
}

/// Reads the `after` cursor of an ID-ordered list route. The cursor is the opaque
/// `nextAfter` value of the preceding page, so any other shape is a bad request
/// rather than a database failure.
pub fn after_cursor(
    query: Result<Query<AfterQuery>, QueryRejection>,
) -> Result<Option<String>, AppError> {
    let Query(query) = query.map_err(|_| errors::invalid())?;
    match query.after {
        Some(after) if after.contains('\0') => Err(errors::invalid()),
        after => Ok(after),
    }
}

#[cfg(test)]
mod tests;
