//! The items every module shares: the application state, the error body and its constructor, and
//! the identifier rule.

use std::{any::Any, sync::Arc};

use axum::{Json, http::StatusCode};
use serde::Serialize;
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::{access::AccessPolicy, evidence_store::EvidenceStore, oidc_provider};

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub evidence_store: Option<EvidenceStore>,
    pub access: AccessPolicy,
    pub oidc: Option<Arc<oidc_provider::Provider>>,
    /// The GitHub connection; `github_routes::connection` reads it.
    pub github: Option<Arc<dyn Any + Send + Sync>>,
}

#[derive(Serialize, ToSchema)]
pub struct ApiError {
    pub error: &'static str,
}

pub type ApiFailure = (StatusCode, Json<ApiError>);

pub fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub fn api_error(status: StatusCode, error: &'static str) -> ApiFailure {
    (status, Json(ApiError { error }))
}
