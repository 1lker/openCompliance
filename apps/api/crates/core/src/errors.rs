//! The single HTTP error type and HTTP response mapping for the API.
//!
//! Every error status, [`ErrorCode`], optional structured error payload, and response header maps
//! to an Axum [`Response`] in one place (`IntoResponse for AppError`).

use axum::{
    Json,
    http::{HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use utoipa::ToSchema;

pub use crate::error_codes::ErrorCode;

/// The standard JSON error body returned by API endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
pub struct ApiError {
    #[schema(value_type = ErrorCode)]
    pub error: &'static str,
}

impl ApiError {
    pub const fn new(code: ErrorCode) -> Self {
        Self {
            error: code.as_str(),
        }
    }
}

/// The API's single HTTP error type.
///
/// Every error response flows through [`AppError::into_response`], which maps the status code,
/// typed [`ErrorCode`] (or structured error body that carries it), and optional response headers
/// such as `WWW-Authenticate` or `Retry-After`.
#[derive(Debug)]
pub struct AppError {
    status: StatusCode,
    code: ErrorCode,
    payload: Option<serde_json::Value>,
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl AppError {
    pub const fn new(status: StatusCode, code: ErrorCode) -> Self {
        Self {
            status,
            code,
            payload: None,
            headers: Vec::new(),
        }
    }

    pub const fn invalid() -> Self {
        Self::new(StatusCode::BAD_REQUEST, ErrorCode::InvalidRequest)
    }

    pub const fn invalid_code(code: ErrorCode) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code)
    }

    pub const fn unauthorized(code: ErrorCode) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code)
    }

    pub const fn forbidden(code: ErrorCode) -> Self {
        Self::new(StatusCode::FORBIDDEN, code)
    }

    pub const fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, ErrorCode::NotFound)
    }

    pub const fn not_found_code(code: ErrorCode) -> Self {
        Self::new(StatusCode::NOT_FOUND, code)
    }

    pub const fn conflict(code: ErrorCode) -> Self {
        Self::new(StatusCode::CONFLICT, code)
    }

    pub const fn payload_too_large(code: ErrorCode) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, code)
    }

    pub const fn unprocessable(code: ErrorCode) -> Self {
        Self::new(StatusCode::UNPROCESSABLE_ENTITY, code)
    }

    pub const fn too_many_requests(code: ErrorCode) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, code)
    }

    pub const fn internal(code: ErrorCode) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, code)
    }

    pub const fn bad_gateway(code: ErrorCode) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, code)
    }

    pub const fn service_unavailable(code: ErrorCode) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, code)
    }

    pub const fn gateway_timeout(code: ErrorCode) -> Self {
        Self::new(StatusCode::GATEWAY_TIMEOUT, code)
    }

    /// Attaches a structured JSON error body (for example conflict details or validation problems)
    /// that carries `code` in its `error` field.
    pub fn with_payload<T: Serialize>(status: StatusCode, code: ErrorCode, body: T) -> Self {
        let payload = serde_json::to_value(body).ok();
        Self {
            status,
            code,
            payload,
            headers: Vec::new(),
        }
    }

    /// Adds a response header (such as `WWW-Authenticate` or `Retry-After`) to the error response.
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.push((name, value));
        self
    }

    /// Maps a database error produced while writing client-supplied input.
    ///
    /// Per PostgreSQL "Appendix A. PostgreSQL Error Codes"
    /// (<https://www.postgresql.org/docs/current/errcodes-appendix.html>), input-caused integrity
    /// constraint violations (Class 23) and data exceptions (Class 22) return 4xx instead of 500:
    /// - `23505` (`unique_violation`), `23P01` (`exclusion_violation`), `23503`
    ///   (`foreign_key_violation`) return `409 Conflict` with [`ErrorCode::Conflict`];
    /// - `23514` (`check_violation`), `22001` (`string_data_right_truncation`), `22003`
    ///   (`numeric_value_out_of_range`), `22007` (`invalid_datetime_format`), `22008`
    ///   (`datetime_field_overflow`), `22P02` (`invalid_text_representation`) return `400 Bad
    ///   Request` with [`ErrorCode::InvalidRequest`].
    ///
    /// `22021` (`character_not_in_repertoire`, a NUL character in text) returns `400 Bad Request`
    /// too, here and in [`Self::database_unavailable`].
    ///
    /// `23502` (`not_null_violation`) is excluded: required request fields are rejected while JSON
    /// is decoded, so a `23502` indicates a server query, binding, or migration defect rather than
    /// client input. It falls through to `500` with `fallback` and logs via `tracing::error!`, as
    /// does any other database error. No free connection in the pool is `503` with
    /// [`ErrorCode::ServerBusy`], and a connection lost on the way is `504` with `fallback`.
    pub fn database_write(error: sqlx::Error, fallback: ErrorCode) -> Self {
        if let Some(mapped) = map_input_constraint_error(&error)
            .or_else(|| unstorable_text(&error, fallback))
            .or_else(|| server_busy(&error))
            .or_else(|| answer_lost(&error, fallback))
        {
            return mapped;
        }
        tracing::error!(code = fallback.as_str(), "Database write operation failed");
        Self::internal(fallback)
    }

    /// Maps an internal server-write or read-side database error to `500` with `fallback` and logs
    /// via `tracing::error!`. Text PostgreSQL cannot take (a NUL character) is `400`. No free connection in the pool is `503` with
    /// [`ErrorCode::ServerBusy`], and a connection lost on the way is `504` with `fallback`.
    pub fn database_unavailable(error: sqlx::Error, fallback: ErrorCode) -> Self {
        if let Some(mapped) = unstorable_text(&error, fallback)
            .or_else(|| server_busy(&error))
            .or_else(|| answer_lost(&error, fallback))
        {
            return mapped;
        }
        tracing::error!(code = fallback.as_str(), "Database operation failed");
        Self::internal(fallback)
    }

    pub const fn status(&self) -> StatusCode {
        self.status
    }

    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    /// Answers a refusal under a route's own `code` instead of `invalid_request`, with the field it
    /// names. Every other error stays as it is.
    #[must_use]
    pub fn invalid_as(mut self, code: ErrorCode) -> Self {
        if self.code == ErrorCode::InvalidRequest && self.status == StatusCode::BAD_REQUEST {
            self.code = code;
            if let Some(payload) = &mut self.payload {
                payload["error"] = code.as_str().into();
            }
        }
        self
    }

    /// `400 invalid_request` that says nothing more.
    pub(crate) fn is_plain_invalid(&self) -> bool {
        self.code == ErrorCode::InvalidRequest
            && self.status == StatusCode::BAD_REQUEST
            && self.payload.is_none()
    }

    pub fn is_not_found(&self) -> bool {
        self.status == StatusCode::NOT_FOUND
    }
}

/// Maps a PostgreSQL SQLSTATE from a client-input write to a 4xx [`AppError`], or returns `None`
/// for non-input/server database failures (including `23502` `not_null_violation`; see PostgreSQL
/// "Appendix A. PostgreSQL Error Codes",
/// <https://www.postgresql.org/docs/current/errcodes-appendix.html>).
pub fn map_input_sqlstate(sqlstate: &str) -> Option<AppError> {
    match sqlstate {
        "23505" | "23P01" | "23503" => Some(AppError::conflict(ErrorCode::Conflict)),
        "23514" | "22001" | "22003" | "22007" | "22008" | "22P02" => Some(AppError::invalid()),
        _ => None,
    }
}

fn map_input_constraint_error(error: &sqlx::Error) -> Option<AppError> {
    let sqlstate = error.as_database_error()?.code()?;
    map_input_sqlstate(sqlstate.as_ref())
}

/// The SQLSTATE `character_not_in_repertoire`: PostgreSQL refuses text that holds a NUL character.
const TEXT_NOT_STORABLE: &str = "22021";

/// `400 invalid_request` when a value holds a NUL character, which PostgreSQL cannot take as
/// text, in a search as well as in a write. It nearly always came with the request, but text
/// another service answered with is stored through here too, so a warning with `fallback` goes
/// to the log, never the text itself. `None` for every other error.
fn unstorable_text(error: &sqlx::Error, fallback: ErrorCode) -> Option<AppError> {
    let code = error.as_database_error()?.code()?;
    if code.as_ref() != TEXT_NOT_STORABLE {
        return None;
    }
    tracing::warn!(
        code = fallback.as_str(),
        "Text with a NUL character was refused by the database"
    );
    Some(AppError::invalid())
}

/// Seconds a client waits before it asks again after [`ErrorCode::ServerBusy`].
const SERVER_BUSY_RETRY_AFTER: HeaderValue = HeaderValue::from_static("5");

/// `503 server_busy` when a request waited its full time and got no database connection, because
/// others held them all or PostgreSQL refused more. Access was not refused, and a later request
/// may succeed. `None` for every other error.
fn server_busy(error: &sqlx::Error) -> Option<AppError> {
    if !no_free_connection(error) {
        return None;
    }
    tracing::warn!("A request found no free database connection");
    Some(server_busy_error())
}

/// Whether a request waited its full time and got no database connection.
pub fn no_free_connection(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::PoolTimedOut)
}

/// The SQLSTATEs of a server that ends the connection itself: `admin_shutdown`, `crash_shutdown`
/// and `cannot_connect_now`.
const CONNECTION_ENDED: [&str; 3] = ["57P01", "57P02", "57P03"];

/// The SQLSTATE class of connection exceptions.
const CONNECTION_EXCEPTION: &str = "08";

/// `504 <fallback>` when the connection was lost before PostgreSQL's answer arrived. A transaction
/// may have been committed by then, so the answer must not read as "nothing was saved", which a
/// `500` does. `None` for every other error: PostgreSQL then said itself that it saved nothing.
fn answer_lost(error: &sqlx::Error, fallback: ErrorCode) -> Option<AppError> {
    let lost = match error {
        // Not `Protocol`: our stores also build it for stored data that fails its checks.
        sqlx::Error::Io(_) | sqlx::Error::Tls(_) | sqlx::Error::WorkerCrashed => true,
        sqlx::Error::Database(database) => database.code().is_some_and(|code| {
            code.starts_with(CONNECTION_EXCEPTION) || CONNECTION_ENDED.contains(&code.as_ref())
        }),
        _ => false,
    };
    if !lost {
        return None;
    }
    tracing::error!(
        code = fallback.as_str(),
        "The database connection was lost before its answer arrived"
    );
    Some(AppError::gateway_timeout(fallback))
}

/// `503 server_busy` with the time to ask again.
pub fn server_busy_error() -> AppError {
    AppError::service_unavailable(ErrorCode::ServerBusy)
        .with_header(header::RETRY_AFTER, SERVER_BUSY_RETRY_AFTER)
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let mut response = match self.payload {
            Some(payload) => (self.status, Json(payload)).into_response(),
            None => (self.status, Json(ApiError::new(self.code))).into_response(),
        };
        for (name, value) in self.headers {
            response.headers_mut().insert(name, value);
        }
        response
    }
}

/// Shared `400 invalid_request` constructor.
pub const fn invalid() -> AppError {
    AppError::invalid()
}

/// Shared `400 <code>` constructor.
pub const fn invalid_code(code: ErrorCode) -> AppError {
    AppError::invalid_code(code)
}

/// Shared `404 not_found` constructor.
pub const fn not_found() -> AppError {
    AppError::not_found()
}

/// Shared `404 <code>` constructor.
pub const fn not_found_code(code: ErrorCode) -> AppError {
    AppError::not_found_code(code)
}

/// Shared `409 <code>` constructor.
pub const fn conflict(code: ErrorCode) -> AppError {
    AppError::conflict(code)
}

/// Shared `403 <code>` constructor.
pub const fn forbidden(code: ErrorCode) -> AppError {
    AppError::forbidden(code)
}

/// Shared `401 <code>` constructor.
pub const fn unauthorized(code: ErrorCode) -> AppError {
    AppError::unauthorized(code)
}

/// Shared `422 <code>` constructor.
pub const fn unprocessable(code: ErrorCode) -> AppError {
    AppError::unprocessable(code)
}

/// Shared database-write error mapper turning input-caused constraint violations into 4xx.
pub fn database_write(error: sqlx::Error, fallback: ErrorCode) -> AppError {
    AppError::database_write(error, fallback)
}

/// Shortcut for [`database_write`] with [`ErrorCode::AccessUnavailable`] as the 500 fallback.
pub fn database_input(error: sqlx::Error) -> AppError {
    AppError::database_write(error, ErrorCode::AccessUnavailable)
}

/// Shared internal/read database error mapper returning `500 access_unavailable`, or `504` when the
/// connection was lost before the answer arrived.
pub fn database_unavailable(error: sqlx::Error) -> AppError {
    AppError::database_unavailable(error, ErrorCode::AccessUnavailable)
}
