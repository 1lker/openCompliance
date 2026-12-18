use std::{
    collections::BTreeSet,
    fs,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Days, NaiveDate};
use open_compliance_core::scratch_database::{ScratchDatabase, ScratchPool};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use url::Url;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::{PRESETS, Preset},
    evidence_store::{self, EvidenceStore},
    github_routes::Connection,
    github_transport::{AppCredentials, GitHubTransport},
};

mod harness;
mod source_checks;
mod token_and_connectors;
