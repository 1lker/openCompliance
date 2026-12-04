//! The items every module shares: the application state, the error body and its constructor, and
//! the identifier rule.

use std::sync::Arc;

use axum::{Json, http::StatusCode};
use serde::Serialize;
use sqlx::PgPool;
use utoipa::ToSchema;

use crate::{access::AccessPolicy, evidence_store::EvidenceStore, github_routes, oidc_provider};

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) pool: PgPool,
    pub(crate) evidence_store: Option<EvidenceStore>,
    pub(crate) access: AccessPolicy,
    pub(crate) oidc: Option<Arc<oidc_provider::Provider>>,
    pub(crate) github: Option<Arc<github_routes::Connection>>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct ApiError {
    pub(crate) error: &'static str,
}

pub(crate) type ApiFailure = (StatusCode, Json<ApiError>);

pub(crate) fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub(crate) fn api_error(status: StatusCode, error: &'static str) -> ApiFailure {
    (status, Json(ApiError { error }))
}
