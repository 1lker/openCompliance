use axum::{
    extract::{Query, rejection::QueryRejection},
    http::StatusCode,
};
use serde::Deserialize;

use crate::{ApiFailure, api_error};

/// Query string of a list route that pages by the last record ID it returned.
#[derive(Deserialize)]
pub(crate) struct AfterQuery {
    after: Option<String>,
}

/// Reads the `after` cursor of an ID-ordered list route. The cursor is the opaque
/// `nextAfter` value of the preceding page, so any other shape is a bad request
/// rather than a database failure.
pub(crate) fn after_cursor(
    query: Result<Query<AfterQuery>, QueryRejection>,
) -> Result<Option<String>, ApiFailure> {
    let Query(query) = query.map_err(|_| invalid_cursor())?;
    match query.after {
        Some(after) if after.contains('\0') => Err(invalid_cursor()),
        after => Ok(after),
    }
}

fn invalid_cursor() -> ApiFailure {
    api_error(StatusCode::BAD_REQUEST, "invalid_request")
}

#[cfg(test)]
mod tests;
