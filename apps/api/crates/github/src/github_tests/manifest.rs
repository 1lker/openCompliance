//! Registering the installation's GitHub App from a manifest in one step: the operator reads
//! the shipped manifest, the screen posts it to GitHub, and GitHub returns a one-time code
//! that this route exchanges for the App ID and private key. The key is shown to the operator
//! once for the deployment's settings and is never stored or logged.
//! https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode, access, errors,
    github_routes::{self, denied, source_error},
    github_schedule::PREPARE_TIMEOUT,
    github_transport::{GitHubTransport, SourceError},
};

/// The App manifest shipped in `deploy/github`: read-only permissions, no webhook.
pub const MANIFEST: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../../deploy/github/app-manifest.json"
));
/// GitHub's manifest codes are short alphanumeric strings; anything longer is refused
/// before it reaches GitHub.
const CODE_MAX: usize = 64;
/// The error code when GitHub refuses the code, for example because it was already used or
/// has expired.
pub const CODE_REFUSED: &str = ErrorCode::GithubCodeRefused.as_str();

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubAppManifest)]
pub struct ManifestResponse {
    /// The manifest to post to GitHub, before the screen sets its name and URLs.
    #[schema(value_type = Object)]
    manifest: serde_json::Value,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ConvertGitHubAppManifestRequest)]
pub struct ConversionRequest {
    workspace_id: String,
    member_id: String,
    /// The `code` GitHub returned to the manifest's redirect URL.
    code: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CreatedGitHubApp)]
pub struct CreatedAppResponse {
    /// The numeric App ID, as a decimal string, for `OPEN_COMPLIANCE_GITHUB_APP_ID`.
    app_id: String,
    slug: String,
    name: String,
    html_url: String,
    #[schema(required = true)]
    owner: Option<String>,
    /// The App's private key in PEM. Shown once; Open Compliance does not keep it.
    private_key: String,
}

/// The shipped manifest parses: a broken file stops the API from starting.
pub fn manifest() -> serde_json::Value {
    serde_json::from_str(MANIFEST).expect("the shipped GitHub App manifest is valid JSON")
}

#[utoipa::path(
    get,
    path = "/api/connectors/github/app-manifest",
    operation_id = "getGitHubAppManifest",
    responses(
        (status = 200, description = "The GitHub App manifest with the read-only permissions the GitHub tests need and no webhook", body = ManifestResponse),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Operator access is required", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ManifestResponse>, AppError> {
    access::current_member(&state, &headers).await?;
    Ok(Json(ManifestResponse {
        manifest: manifest(),
    }))
}

fn valid_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= CODE_MAX
        && code.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

#[utoipa::path(
    post,
    path = "/api/connectors/github/app-manifest/conversions",
    operation_id = "convertGitHubAppManifest",
    request_body = ConversionRequest,
    responses(
        (status = 200, description = "The created App's ID and its private key, shown once and not stored", body = CreatedAppResponse),
        (status = 400, description = "Invalid request or code", body = ApiError),
        (status = 401, description = "A current session is required", body = ApiError),
        (status = 403, description = "Scope, role, actor binding, or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError),
        (status = 502, description = "GitHub refused the code (`github_code_refused`), for example because it was already used or expired, or GitHub could not be reached", body = ApiError)
    )
)]
pub async fn convert(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ConversionRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if member.member_id != payload.member_id || member.workspace_id != payload.workspace_id {
        return Err(denied());
    }
    if !valid_code(&payload.code) {
        return Err(errors::invalid());
    }
    let fallback;
    let transport = match github_routes::connection(&state) {
        Some(connection) if connection.transport().server().is_github_com() => {
            connection.transport()
        }
        // The screen registers an App from the manifest on github.com only.
        _ => {
            fallback = GitHubTransport::new()
                .map_err(|_| AppError::bad_gateway(ErrorCode::SourceUnavailable))?;
            &fallback
        }
    };
    let created = tokio::time::timeout(PREPARE_TIMEOUT, transport.convert_manifest(&payload.code))
        .await
        .map_err(|_| AppError::bad_gateway(ErrorCode::SourceTimeout))?;
    // Recheck the operator before disclosing the key.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let created = created.map_err(|error| match error {
        SourceError::ScopeDenied => AppError::bad_gateway(ErrorCode::GithubCodeRefused),
        error => source_error(error),
    })?;
    // `convert_manifest` already refused any App URL that is not GitHub's own and normalized it.
    let mut response = Json(CreatedAppResponse {
        app_id: created.id.to_string(),
        slug: created.slug,
        name: created.name,
        html_url: created.html_url,
        owner: created.owner.map(|owner| owner.login),
        private_key: created.pem,
    })
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = FindGitHubAppInstallationsRequest)]
pub struct InstallationsRequest {
    workspace_id: String,
    member_id: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubAppInstallation)]
pub struct InstallationResponse {
    /// The installation's numeric ID, as a decimal string, for
    /// `OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID`.
    id: String,
    /// The organization or account the App is installed on.
    #[schema(required = true)]
    account: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubAppInstallations)]
pub struct InstallationsResponse {
    /// Whether an App ID and private key are saved, so the App could be asked.
    app_saved: bool,
    /// The App's page on GitHub, such as `https://github.com/apps/<slug>`, when GitHub gave it.
    #[schema(required = true)]
    app_url: Option<String>,
    /// Where the saved App is installed and not suspended. Empty until it is installed.
    installations: Vec<InstallationResponse>,
}

#[utoipa::path(
    post,
    path = "/api/connectors/github/app-installations",
    operation_id = "findGitHubAppInstallations",
    request_body = InstallationsRequest,
    responses(
        (status = 200, description = "Where the saved GitHub App is installed, read from GitHub as the App, so the installation ID is not copied by hand", body = InstallationsResponse),
        (status = 400, description = "Invalid request", body = ApiError),
        (status = 401, description = "A current session is required", body = ApiError),
        (status = 403, description = "Scope, role, actor binding, or request origin was refused", body = ApiError),
        (status = 404, description = "Unavailable in public demo mode", body = ApiError),
        (status = 502, description = "GitHub refused the App's key or could not be reached", body = ApiError)
    )
)]
pub async fn installations(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<InstallationsRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    state.access.require_private_mode()?;
    // The saved App belongs to the one workspace of this server.
    state.access.require_single_workspace()?;
    state.access.require_origin(&headers)?;
    let member = access::current_member(&state, &headers).await?;
    let Json(payload) = payload.map_err(|_| errors::invalid())?;
    if member.member_id != payload.member_id || member.workspace_id != payload.workspace_id {
        return Err(denied());
    }
    let app_id = crate::config::setting("OPEN_COMPLIANCE_GITHUB_APP_ID")
        .and_then(|id| id.parse::<std::num::NonZeroU64>().ok());
    let key = match crate::config::setting("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY") {
        Some(pem) => Some(pem.into_bytes()),
        None => match crate::config::setting("OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE") {
            Some(file) => tokio::fs::read(file).await.ok(),
            None => None,
        },
    };
    let mut app_url = None;
    let found = match (app_id, key) {
        (Some(app_id), Some(key)) => {
            let transport = github_routes::configured_server(&crate::config::setting)
                .map_err(|_| SourceError::Configuration)
                .and_then(|(server, authorities)| GitHubTransport::for_server(server, authorities))
                .map_err(|_| AppError::bad_gateway(ErrorCode::SourceUnavailable))?;
            let (found, page) = tokio::time::timeout(PREPARE_TIMEOUT, async {
                tokio::join!(
                    transport.app_installations(app_id, &key),
                    transport.app_page(app_id, &key)
                )
            })
            .await
            .map_err(|_| AppError::bad_gateway(ErrorCode::SourceTimeout))?;
            app_url = page.ok();
            Some(found)
        }
        _ => None,
    };
    // Recheck the operator before saying where the App is installed.
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(errors::database_unavailable)?;
    access::require_same_member(&mut tx, &state, &headers, &member).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let app_saved = found.is_some();
    let installations = found
        .transpose()
        .map_err(source_error)?
        .unwrap_or_default()
        .into_iter()
        .filter(|installation| installation.suspended_at.is_none())
        .map(|installation| InstallationResponse {
            id: installation.id.to_string(),
            account: installation.account.map(|account| account.login),
        })
        .collect();
    let mut response = Json(InstallationsResponse {
        app_saved,
        app_url,
        installations,
    })
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}
