//! The single HTTP error type and HTTP response mapping for the API.
//!
//! Every error status, [`ErrorCode`], optional structured error payload, and response header maps
//! to an Axum [`Response`] in one place (`IntoResponse for AppError`).

use axum::{
    Json,
    http::{HeaderName, HeaderValue, StatusCode},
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

/// Transitional tuple alias kept only for the six connector crates migrating in a follow-up PR
/// (`aws`, `azure`, `entra`, `google-cloud`, `google-workspace`, and `slack`).
pub type ApiFailure = (StatusCode, Json<ApiError>);

/// Transitional constructor kept only for the six connector crates migrating in a follow-up PR.
/// New and migrated code constructs [`AppError`] with a typed [`ErrorCode`].
pub fn api_error(status: StatusCode, error: &'static str) -> ApiFailure {
    (status, Json(ApiError { error }))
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
    /// `23502` (`not_null_violation`) is excluded: required request fields are rejected while JSON
    /// is decoded, so a `23502` indicates a server query, binding, or migration defect rather than
    /// client input. It falls through to `500` with `fallback` and logs via `tracing::error!`, as
    /// does any other database error.
    pub fn database_write(error: sqlx::Error, fallback: ErrorCode) -> Self {
        if let Some(mapped) = map_input_constraint_error(&error) {
            return mapped;
        }
        tracing::error!(code = fallback.as_str(), "Database write operation failed");
        Self::internal(fallback)
    }

    /// Maps an internal server-write or read-side database error to `500` with `fallback` and logs
    /// via `tracing::error!`.
    pub fn database_unavailable(_: sqlx::Error, fallback: ErrorCode) -> Self {
        tracing::error!(code = fallback.as_str(), "Database operation failed");
        Self::internal(fallback)
    }

    pub const fn status(&self) -> StatusCode {
        self.status
    }

    pub const fn code(&self) -> ErrorCode {
        self.code
    }

    pub fn is_not_found(&self) -> bool {
        self.status == StatusCode::NOT_FOUND
    }

    /// Converts to the transitional tuple alias used by the six untouched connector crates.
    pub fn into_legacy(self) -> ApiFailure {
        (self.status, Json(ApiError::new(self.code)))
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

impl From<ApiFailure> for AppError {
    fn from((status, Json(ApiError { error })): ApiFailure) -> Self {
        let code = ErrorCode::parse(error).unwrap_or(ErrorCode::AccessUnavailable);
        Self::new(status, code)
    }
}

impl From<AppError> for ApiFailure {
    fn from(error: AppError) -> Self {
        error.into_legacy()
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

/// Shared internal/read database error mapper returning `500 access_unavailable`.
pub fn database_unavailable(error: sqlx::Error) -> AppError {
    AppError::database_unavailable(error, ErrorCode::AccessUnavailable)
}

#[cfg(test)]
mod tests {
    use std::{
        borrow::Cow,
        error::Error as StdError,
        fmt,
        sync::{Arc, Mutex},
    };

    use axum::{body::to_bytes, http::header};
    use serde_json::json;
    use sqlx::error::{DatabaseError, ErrorKind};
    use tracing::{
        Event, Level, Metadata, Subscriber,
        field::{Field, Visit},
        span,
    };

    use super::*;

    #[derive(Debug)]
    struct StubDatabaseError(&'static str);

    impl fmt::Display for StubDatabaseError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }

    impl StdError for StubDatabaseError {}

    impl DatabaseError for StubDatabaseError {
        fn message(&self) -> &str {
            self.0
        }

        fn code(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(self.0))
        }

        fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> ErrorKind {
            ErrorKind::Other
        }
    }

    #[derive(Default)]
    struct CodeVisitor {
        code: Option<String>,
    }

    impl Visit for CodeVisitor {
        fn record_str(&mut self, field: &Field, value: &str) {
            if field.name() == "code" {
                self.code = Some(value.to_owned());
            }
        }

        fn record_debug(&mut self, _field: &Field, _value: &dyn fmt::Debug) {}
    }

    struct ErrorLogCapture {
        codes: Arc<Mutex<Vec<String>>>,
    }

    impl Subscriber for ErrorLogCapture {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
            span::Id::from_u64(1)
        }

        fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

        fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

        fn event(&self, event: &Event<'_>) {
            if *event.metadata().level() != Level::ERROR {
                return;
            }
            let mut visitor = CodeVisitor::default();
            event.record(&mut visitor);
            let mut codes = self.codes.lock().expect("capture lock");
            codes.push(visitor.code.unwrap_or_default());
        }

        fn enter(&self, _span: &span::Id) {}

        fn exit(&self, _span: &span::Id) {}
    }

    #[tokio::test]
    async fn app_error_maps_status_body_and_headers_through_one_response_path() {
        let response = AppError::too_many_requests(ErrorCode::RateLimited)
            .with_header(header::RETRY_AFTER, HeaderValue::from(42))
            .into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "42");
        let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body, json!({"error": "rate_limited"}));
    }

    #[tokio::test]
    async fn app_error_serializes_structured_payload_unchanged() {
        let response = AppError::with_payload(
            StatusCode::CONFLICT,
            ErrorCode::RevisionChanged,
            json!({
                "error": ErrorCode::RevisionChanged,
                "currentRevisionDigest": "sha256:abc",
            }),
        )
        .into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            body,
            json!({"error": "revision_changed", "currentRevisionDigest": "sha256:abc"})
        );
    }

    #[test]
    fn sqlstate_mapping_turns_input_constraint_violations_into_4xx_and_leaves_server_errors_none() {
        for code in ["23505", "23P01", "23503"] {
            let err = map_input_sqlstate(code).expect(code);
            assert_eq!(err.status(), StatusCode::CONFLICT, "{code}");
            assert_eq!(err.code(), ErrorCode::Conflict, "{code}");
        }
        for code in ["23514", "22001", "22003", "22007", "22008", "22P02"] {
            let err = map_input_sqlstate(code).expect(code);
            assert_eq!(err.status(), StatusCode::BAD_REQUEST, "{code}");
            assert_eq!(err.code(), ErrorCode::InvalidRequest, "{code}");
        }
        for code in ["23502", "P0001", "08006", "40001", "42P01", "57014"] {
            assert!(map_input_sqlstate(code).is_none(), "{code}");
        }
        let internal = database_write(sqlx::Error::RowNotFound, ErrorCode::ReviewUnavailable);
        assert_eq!(internal.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(internal.code(), ErrorCode::ReviewUnavailable);
    }

    #[test]
    fn not_null_violation_returns_500_with_fallback_code_and_logs_error() {
        let codes = Arc::new(Mutex::new(Vec::new()));
        let subscriber = ErrorLogCapture {
            codes: Arc::clone(&codes),
        };
        let (not_null, conflict) = tracing::subscriber::with_default(subscriber, || {
            let not_null = database_write(
                sqlx::Error::Database(Box::new(StubDatabaseError("23502"))),
                ErrorCode::ReviewUnavailable,
            );
            let conflict = database_write(
                sqlx::Error::Database(Box::new(StubDatabaseError("23505"))),
                ErrorCode::ReviewUnavailable,
            );
            (not_null, conflict)
        });
        assert_eq!(not_null.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(not_null.code(), ErrorCode::ReviewUnavailable);
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        assert_eq!(conflict.code(), ErrorCode::Conflict);
        let recorded = codes.lock().expect("capture lock");
        assert_eq!(*recorded, vec!["review_unavailable".to_owned()]);
    }

    #[test]
    fn legacy_api_failure_round_trips_through_app_error() {
        let legacy = api_error(StatusCode::BAD_GATEWAY, "aws_region_missing");
        let app = AppError::from(legacy);
        assert_eq!(app.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(app.code(), ErrorCode::AwsRegionMissing);
        let back: ApiFailure = app.into();
        assert_eq!(back.0, StatusCode::BAD_GATEWAY);
        assert_eq!(back.1.0.error, "aws_region_missing");
    }
}
