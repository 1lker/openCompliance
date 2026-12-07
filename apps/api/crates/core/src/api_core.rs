//! The application state and re-exports of the shared error and identifier primitives.

use std::{any::Any, sync::Arc};

use sqlx::PgPool;

use crate::{access::AccessPolicy, evidence_store::EvidenceStore, oidc_provider};

pub use crate::{
    errors::{ApiError, ApiFailure, AppError, ErrorCode, api_error},
    validation::valid_id,
};

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub evidence_store: Option<EvidenceStore>,
    pub access: AccessPolicy,
    pub oidc: Option<Arc<oidc_provider::Provider>>,
    /// The GitHub connection; `github_routes::connection` reads it.
    pub github: Option<Arc<dyn Any + Send + Sync>>,
}
