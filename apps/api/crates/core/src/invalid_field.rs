//! Names the field of a refused JSON body, so that a caller of the API knows what to correct.
//!
//! The answer stays `400` with its code and gains `field` and `problem`. It names a field and never
//! repeats a value, because a value may be private. A refusal that concerns no single field, such as
//! text that is not JSON, is answered without them.

use axum::extract::rejection::JsonRejection;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use utoipa::ToSchema;

use crate::errors::{AppError, ErrorCode};

/// The longest field path an answer names.
const FIELD_MAX: usize = 100;

/// What is wrong with a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FieldProblem {
    /// The field is required and was left out.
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

fn refusal(code: ErrorCode, found: Option<(String, FieldProblem)>) -> AppError {
    let refused = AppError::invalid_code(code);
    match found {
        Some((field, problem)) => AppError::with_payload(
            refused.status(),
            code,
            json!({"error": code.as_str(), "field": field, "problem": problem}),
        ),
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
        (Some(path), Some((name, problem))) if path.rsplit('.').next() != Some(name) => {
            (format!("{path}.{name}"), problem)
        }
        (Some(path), Some((_, problem))) => (path.to_owned(), problem),
        (None, Some((name, problem))) => (name.to_owned(), problem),
        (Some(path), None) => (path.to_owned(), FieldProblem::Invalid),
        (None, None) => return None,
    };
    // An unknown field is the caller's own text: only what looks like a name is repeated.
    (field.len() <= FIELD_MAX
        && field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'[' | b']')))
    .then_some((field, problem))
}

/// Reads `body` as `T`, or answers `400 <code>` with the field that does not fit.
pub fn read_fields<T: DeserializeOwned>(body: &Value, code: ErrorCode) -> Result<T, AppError> {
    serde_path_to_error::deserialize(body).map_err(|error| {
        refusal(
            code,
            refused_field(&error.path().to_string(), &error.inner().to_string()),
        )
    })
}

/// `400 invalid_request` for a body axum refused, with the field that does not fit.
pub fn refused_body(rejection: JsonRejection) -> AppError {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&rejection);
    while let Some(error) = source {
        if let Some(error) = error.downcast_ref::<serde_path_to_error::Error<serde_json::Error>>() {
            let found = error
                .inner()
                .is_data()
                .then(|| refused_field(&error.path().to_string(), &error.inner().to_string()))
                .flatten();
            return refusal(ErrorCode::InvalidRequest, found);
        }
        source = error.source();
    }
    AppError::invalid()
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
            refusal(
                ErrorCode::InvalidRequest,
                Some((field.to_owned(), FieldProblem::Invalid)),
            )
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

/// How [`named_fields!`] starts its message, which [`refused_field`] reads.
#[doc(hidden)]
pub const NAMED: &str = "invalid field `";

/// Deserializers for the fields of a struct that others flatten, where serde would lose the name:
/// `named_fields! { applicability: Applicability = "applicability" }`.
#[macro_export]
macro_rules! named_fields {
    ($($(#[$note:meta])* $function:ident: $type:ty = $field:literal),+ $(,)?) => {$(
        $(#[$note])*
        fn $function<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<$type, D::Error> {
            <$type as serde::Deserialize>::deserialize(deserializer).map_err(|_| {
                <D::Error as serde::de::Error>::custom(format_args!(
                    "{}{}`",
                    $crate::invalid_field::NAMED,
                    $field
                ))
            })
        }
    )+};
}
