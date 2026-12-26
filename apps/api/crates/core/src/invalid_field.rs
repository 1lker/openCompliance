//! Names the field of a refused JSON body, so that a caller of the API knows what to correct.
//!
//! The answer stays `400` with its code and gains `field` and `problem`. It names a field and never
//! repeats a value, because a value may be private. A refusal that concerns no single field, such as
//! text that is not JSON, is answered without them; JSON that breaks at a field's value may name it.

use axum::{
    extract::rejection::{BytesRejection, JsonRejection, QueryRejection},
    http::StatusCode,
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, Error as _},
};
use serde_json::{Value, json};
use utoipa::ToSchema;

use crate::errors::{AppError, ErrorCode};

/// The longest field path an answer names.
const FIELD_MAX: usize = 100;

/// What is wrong with a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FieldProblem {
    /// The field was left out and is required, always or because of another field that was sent.
    Missing,
    /// The request takes no field of this name.
    Unknown,
    /// The value has the wrong type or breaks a rule of the field.
    Invalid,
}

/// A refused request body.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct InvalidFieldError {
    error: ErrorCode,
    /// The field to correct, such as `treatment.strategy`. Left out when the refusal concerns no
    /// single field.
    #[schema(nullable = false)]
    field: Option<String>,
    /// Sent with `field`.
    #[schema(nullable = false)]
    problem: Option<FieldProblem>,
}

fn refusal(found: Option<(String, FieldProblem)>) -> AppError {
    let refused = AppError::invalid();
    match found {
        Some((field, problem)) => {
            let code = ErrorCode::InvalidRequest;
            AppError::with_payload(
                refused.status(),
                code,
                json!({"error": code.as_str(), "field": field, "problem": problem}),
            )
        }
        None => refused,
    }
}

/// The field a deserializer refused, from where it stood and what it said.
fn refused_field(path: &str, message: &str) -> Option<(String, FieldProblem)> {
    // Inside a flattened struct serde loses the place and reports `.` or `?`.
    let path = Some(path).filter(|path| !path.contains('?') && *path != ".");
    let named = [
        ("missing field `", FieldProblem::Missing),
        ("unknown field `", FieldProblem::Unknown),
        (NAMED, FieldProblem::Invalid),
    ]
    .into_iter()
    .find_map(|(start, problem)| {
        let name = message.strip_prefix(start)?.split('`').next()?;
        Some((name, problem))
    });
    let (field, problem) = match (path, named) {
        (Some(path), Some((name, problem)))
            if !(path == name || path.ends_with(&format!(".{name}"))) =>
        {
            (format!("{path}.{name}"), problem)
        }
        (Some(path), Some((_, problem))) => (path.to_owned(), problem),
        (None, Some((name, problem))) => (name.to_owned(), problem),
        (Some(path), None) => (path.to_owned(), FieldProblem::Invalid),
        (None, None) => return None,
    };
    // An unknown field is the caller's own text: only what looks like a name is repeated.
    (field.len() <= FIELD_MAX
        && field.split('.').all(|name| !name.is_empty())
        && field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'[' | b']')))
    .then_some((field, problem))
}

/// Reads `body` as `T`, or answers `400 invalid_request` with the field that does not fit.
pub fn read_fields<T: DeserializeOwned>(body: &Value) -> Result<T, AppError> {
    serde_path_to_error::deserialize(body).map_err(|error| {
        refusal(refused_field(
            &error.path().to_string(),
            &error.inner().to_string(),
        ))
    })
}

/// `400 invalid_request` for a body axum refused, with the field that does not fit.
pub fn refused_body(rejection: JsonRejection) -> AppError {
    let found = deserializer_error::<serde_json::Error>(&rejection)
        .filter(|error| {
            // A number where a fixed word belongs is reported as a syntax error, not as data.
            error.inner().is_data() || error.inner().to_string().starts_with(EXPECTED_VALUE)
        })
        .and_then(|error| refused_field(&error.path().to_string(), &error.inner().to_string()));
    refusal(found)
}

/// How `serde_json` starts its message for a value no enum can be read from.
const EXPECTED_VALUE: &str = "expected value";

/// [`refused_body`], but a body over the route's limit answers `413 payload_too_large`.
pub fn refused_token_body(rejection: JsonRejection) -> AppError {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        AppError::payload_too_large(ErrorCode::PayloadTooLarge)
    } else {
        refused_body(rejection)
    }
}

/// `413 payload_too_large` for a body over the route's limit, or `400 invalid_request` for one that
/// did not arrive whole.
pub fn refused_bytes(rejection: BytesRejection) -> AppError {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        AppError::payload_too_large(ErrorCode::PayloadTooLarge)
    } else {
        AppError::invalid()
    }
}

/// `400 invalid_request` for a query string axum refused, with the parameter that does not fit.
pub fn refused_query(rejection: QueryRejection) -> AppError {
    let found = deserializer_error::<serde::de::value::Error>(&rejection)
        .and_then(|error| refused_field(&error.path().to_string(), &error.inner().to_string()));
    refusal(found)
}

/// The deserializer's own error behind a rejection.
fn deserializer_error<'a, E: std::error::Error + 'static>(
    rejection: &'a (dyn std::error::Error + 'static),
) -> Option<&'a serde_path_to_error::Error<E>> {
    std::iter::successors(Some(rejection), |error| error.source())
        .find_map(|error| error.downcast_ref())
}

/// Says which field a check refused.
pub trait InField {
    /// Names `field` in a plain `400 invalid_request`. Every other error stays as it is: its code
    /// already says more.
    #[must_use]
    fn in_field(self, field: &str) -> Self;
}

impl InField for AppError {
    fn in_field(self, field: &str) -> Self {
        if self.is_plain_invalid() {
            refusal(Some((field.to_owned(), FieldProblem::Invalid)))
        } else {
            self
        }
    }
}

impl<T> InField for Result<T, AppError> {
    fn in_field(self, field: &str) -> Self {
        self.map_err(|error| error.in_field(field))
    }
}

/// `400 invalid_request` that names `field`.
pub fn invalid_field(field: &str) -> AppError {
    AppError::invalid().in_field(field)
}

/// `400 invalid_request` that says `field` was left out, though what else was sent requires it.
pub fn missing_field(field: &str) -> AppError {
    refusal(Some((field.to_owned(), FieldProblem::Missing)))
}

/// How [`read_named`] starts its message, which [`refused_field`] reads.
const NAMED: &str = "invalid field `";

/// Reads one field and names it, with the place inside it, when it does not fit. Used through
/// [`named_fields!`].
#[doc(hidden)]
pub fn read_named<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    deserializer: D,
    field: &str,
) -> Result<T, D::Error> {
    serde_path_to_error::deserialize(deserializer).map_err(|error| {
        let inside = error.path().to_string();
        let inside = match inside.as_str() {
            "." => String::new(),
            unknown if unknown.contains('?') => String::new(),
            index if index.starts_with('[') => index.to_owned(),
            name => format!(".{name}"),
        };
        D::Error::custom(format_args!("{NAMED}{field}{inside}`"))
    })
}

/// Deserializers for the fields of a struct that others flatten, where serde would lose the name:
/// `named_fields! { applicability: Applicability = "applicability" }`.
#[macro_export]
macro_rules! named_fields {
    ($($function:ident: $type:ty = $field:literal),+ $(,)?) => {$(
        fn $function<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<$type, D::Error> {
            $crate::invalid_field::read_named(deserializer, $field)
        }
    )+};
}
