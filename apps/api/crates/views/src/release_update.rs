//! Whether a newer release of Open Compliance is out, for the administrators of an installation.
//!
//! The server asks GitHub's public API for the newest release, at most once every
//! [`FRESH_FOR`], and the request carries nothing about this installation: no identifier, no
//! count and not its own version. `OPEN_COMPLIANCE_UPDATE_CHECK=off` turns it off, for an
//! installation without internet access or one that must not reach out. A shared installation,
//! the public demo and the public example never ask: their workspace administrators do not run
//! the server.

use std::{
    io,
    sync::LazyLock,
    time::{Duration, Instant},
};

use axum::{Json, extract::State, http::HeaderMap};
use chrono::{DateTime, Utc};
use open_compliance_connectors::http_support::{build_hardened_client, read_bounded_body};
use open_compliance_core::{config, http_defaults, release};
use reqwest::header;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use utoipa::ToSchema;

use crate::{ApiError, AppError, AppState, access};

/// Turns the check off with `off`. It is on when unset.
pub const SETTING: &str = "OPEN_COMPLIANCE_UPDATE_CHECK";

/// GitHub's newest published release of this repository: never a draft or a pre-release.
const LATEST_RELEASE: &str = "https://api.github.com/repos/1lker/openCompliance/releases/latest";

/// A release's notes, by its tag. Built here rather than taken from the answer, so the link
/// always leads to this repository.
const RELEASE_NOTES: &str = "https://github.com/1lker/openCompliance/releases/tag/v";

/// How long an answer is used before GitHub is asked again. Releases come out weekly.
const FRESH_FOR: Duration = Duration::from_secs(12 * 60 * 60);

/// How long a failed check waits before GitHub is asked again.
const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);

/// The most of GitHub's answer that is read: a release with long notes is well under this.
const MAX_BYTES: usize = 512 * 1024;

/// Whether to check, from [`SETTING`]'s value. Any other word is refused at start, so a mistyped
/// "off" never lets the server reach out when the operator meant it not to.
pub fn enabled(value: Option<&str>) -> io::Result<bool> {
    match value.map(|raw| raw.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "on" | "true" | "1") => Ok(true),
        Some("off" | "false" | "0") => Ok(false),
        Some(_) => Err(config::invalid_setting(SETTING, "must be on or off")),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    /// A newer release is out.
    Available,
    /// This server runs the newest release.
    Current,
    /// The check is off on this server.
    Off,
    /// Not known: GitHub could not be asked, or this build is not a release (`main-<commit>`,
    /// `dev`) and so cannot be compared.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LatestRelease {
    /// The newest release, such as `0.1.6`.
    version: String,
    /// Its release notes.
    notes_url: String,
    /// When it was published.
    published_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseUpdate {
    status: UpdateStatus,
    /// The release this server runs.
    #[schema(value_type = String)]
    current: &'static str,
    /// The newest release, when it is known.
    latest: Option<LatestRelease>,
}

#[utoipa::path(
    get, path = "/api/release-update", operation_id = "getReleaseUpdate",
    responses(
        (status = 200, description = "Whether a newer release than this server's is out. The server asks GitHub at most twice a day and sends nothing about the installation", body = ReleaseUpdate),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Administrator access is required", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ReleaseUpdate>, AppError> {
    // No transaction: nothing is written, and the request to GitHub is made with none open.
    access::current_member(&state, &headers).await?;
    let current = release::release();
    let policy = &state.access;
    let checks = !policy.multi_workspace
        && !policy.public_demo
        && !policy.read_only
        && enabled(config::environment(SETTING).as_deref()).unwrap_or(false);
    if !checks {
        return Ok(Json(ReleaseUpdate {
            status: UpdateStatus::Off,
            current,
            latest: None,
        }));
    }
    let latest = latest().await;
    let status = match (&latest, version(current)) {
        (Some(latest), Some(running)) => match version(&latest.version) {
            Some(newest) if newest > running => UpdateStatus::Available,
            Some(_) => UpdateStatus::Current,
            None => UpdateStatus::Unknown,
        },
        _ => UpdateStatus::Unknown,
    };
    Ok(Json(ReleaseUpdate {
        status,
        current,
        latest,
    }))
}

/// When GitHub was last asked, and its answer (`None` when the check failed).
type LastAnswer = Option<(Instant, Option<LatestRelease>)>;

/// The last answer. One lock, held through a check, so administrators who open the app at once
/// cause one request.
static LAST: LazyLock<Mutex<LastAnswer>> = LazyLock::new(|| Mutex::new(None));

async fn latest() -> Option<LatestRelease> {
    let mut last = LAST.lock().await;
    if let Some((read_at, answer)) = last.as_ref() {
        let fresh_for = if answer.is_some() {
            FRESH_FOR
        } else {
            RETRY_AFTER
        };
        if read_at.elapsed() < fresh_for {
            return answer.clone();
        }
    }
    let answer = fetch().await;
    if answer.is_none() {
        tracing::info!("Could not read the newest Open Compliance release from GitHub");
    }
    *last = Some((Instant::now(), answer.clone()));
    answer
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    published_at: Option<DateTime<Utc>>,
}

async fn fetch() -> Option<LatestRelease> {
    let client = build_hardened_client(true, http_defaults::REQUEST_TIMEOUT).ok()?;
    let response = client
        .get(LATEST_RELEASE)
        .header(header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .ok()?;
    if !response.status().is_success() {
        return None;
    }
    let deadline = tokio::time::Instant::now() + http_defaults::REQUEST_TIMEOUT;
    let body = read_bounded_body(response, deadline, MAX_BYTES)
        .await
        .ok()?;
    let release: GitHubRelease = serde_json::from_slice(&body).ok()?;
    let name = release.tag_name.strip_prefix('v')?;
    version(name)?;
    Some(LatestRelease {
        version: name.to_owned(),
        notes_url: format!("{RELEASE_NOTES}{name}"),
        published_at: release.published_at,
    })
}

/// A release number `major.minor.patch`, for comparing. Anything else (`main-<commit>`, `dev`, a
/// pre-release) is not one.
fn version(name: &str) -> Option<(u64, u64, u64)> {
    let mut parts = name.split('.').map(|part| {
        (!part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| part.parse::<u64>().ok())
            .flatten()
    });
    let parsed = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(parsed)
}
