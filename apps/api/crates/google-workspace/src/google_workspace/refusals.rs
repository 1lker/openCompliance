//! What Google refused in the collection now running or last run, with the cause Google named.
//!
//! A run's receipt records only that a read was refused. The cause (an API that is not enabled
//! in the OAuth client's project, an account that may not read, a scope that was not granted)
//! is in Google's answer, and the connector's screen needs it to say what to do. It is kept in
//! memory for the screen and is not evidence: it is gone after a restart, and the next
//! collection replaces it.

use std::sync::Mutex;

use serde::Serialize;
use utoipa::ToSchema;

/// Why Google refused a read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = GoogleReadRefusalKind)]
pub enum Kind {
    /// The API is not enabled in the Google Cloud project that holds the OAuth client.
    ApiDisabled,
    /// The granted token lacks a scope the read needs.
    ScopeMissing,
    /// The account that gave the consent may not read this.
    NotAuthorized,
    /// Google gave another reason, or none.
    Other,
}

/// One refused Google service, once per cause.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GoogleReadRefusal)]
pub struct Refusal {
    pub kind: Kind,
    /// The Google service that refused, such as `admin.googleapis.com`.
    pub service: String,
    /// The number of the Google Cloud project Google named, when it named one.
    #[schema(required = true)]
    pub project: Option<String>,
}

const MAX_REFUSALS: usize = 16;

static RECENT: Mutex<Vec<Refusal>> = Mutex::new(Vec::new());

/// Forgets the refusals of the collection before this one.
pub fn begin_collection() {
    RECENT
        .lock()
        .unwrap_or_else(|held| held.into_inner())
        .clear();
}

/// The refusals of the collection now running or last run since the server started.
pub fn recent() -> Vec<Refusal> {
    RECENT
        .lock()
        .unwrap_or_else(|held| held.into_inner())
        .clone()
}

pub(super) fn record(refusal: Refusal) {
    let mut recent = RECENT.lock().unwrap_or_else(|held| held.into_inner());
    if recent.len() < MAX_REFUSALS && !recent.contains(&refusal) {
        recent.push(refusal);
    }
}

/// The cause the reason words of Google's answer name.
pub(super) fn kind(reasons: &[String]) -> Kind {
    let has = |words: &[&str]| {
        reasons
            .iter()
            .any(|reason| words.contains(&reason.as_str()))
    };
    if has(&["SERVICE_DISABLED", "accessNotConfigured"]) {
        Kind::ApiDisabled
    } else if has(&["ACCESS_TOKEN_SCOPE_INSUFFICIENT", "insufficientPermissions"]) {
        Kind::ScopeMissing
    } else if has(&["forbidden", "notAuthorized", "PERMISSION_DENIED"]) {
        Kind::NotAuthorized
    } else {
        Kind::Other
    }
}
