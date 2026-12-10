use std::{
    collections::BTreeSet,
    fs, io,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use chrono::{Datelike, Days, NaiveDate};
use open_compliance_core::scratch_database::{ScratchDatabase, ScratchPool};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;
use url::Url;

use crate::{
    AppState, ErrorCode,
    access::{self, AccessPolicy, Role},
    capabilities::{PRESETS, Preset},
    evidence_store::{self, EvidenceStore},
    github_routes::Connection,
    github_transport::{AppCredentials, GitHubTransport},
    limits,
};

mod harness;
mod input_constraints;
mod internal_errors;
mod source_checks;
mod token_and_connectors;
