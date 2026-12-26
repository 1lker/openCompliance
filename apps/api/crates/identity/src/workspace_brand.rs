//! The workspace's brand: its website and its logo. A workspace administrator sets them on
//! Settings (the guided first run asks for the website), and every member reads them. The logo
//! is a small PNG, JPEG or WebP image kept in the workspace row; its type is decided from its
//! leading bytes, never from the client's label, and SVG is refused because it can carry script.

use axum::{
    Json,
    body::Bytes,
    extract::{State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use open_compliance_core::trust_center_is_public_sql;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors, limits, malware_scan,
};

/// The activity event a change of the workspace's website records.
pub(crate) const EVENT_WEBSITE_CHANGED: &str = "workspace_website_changed";
/// The activity event a new or removed logo records.
pub(crate) const EVENT_LOGO_CHANGED: &str = "workspace_logo_changed";
/// The activity event a change of the areas left out of the navigation records.
pub(crate) const EVENT_AREAS_CHANGED: &str = "workspace_areas_changed";
/// The largest logo the server keeps, in bytes.
pub const LOGO_MAX_BYTES: usize = 256 * 1024;
/// What Activity calls a refused logo: the app sends the file without its name.
const LOGO_NAME: &str = "logo";

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceLogo {
    /// `image/png`, `image/jpeg` or `image/webp`, as the server recognised it.
    media_type: String,
    /// When the logo was uploaded; it also tells a client its cached copy is out of date.
    updated_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceBrand {
    #[serde(skip_serializing_if = "Option::is_none")]
    product_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    brand_accent: Option<String>,
    /// The workspace's public website, an `https` address, or null while none is set.
    website: Option<String>,
    /// The logo, or null while none is uploaded. Its image is read from `GET /api/workspace/logo`.
    logo: Option<WorkspaceLogo>,
    /// The areas this workspace does not use. They are left out of the navigation only: their
    /// pages still open by address and their records are kept.
    hidden_areas: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SetWorkspaceWebsite {
    /// An `https` address of up to 2,000 characters, or null to remove it. Surrounding spaces
    /// are dropped, and an empty value removes it too.
    website: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceBrandSaved {
    access: Member,
    brand: WorkspaceBrand,
}

/// The website as stored, or `None` to remove it; `Err` when it is not an `https` address.
pub(crate) fn website_value(value: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(trimmed) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    if trimmed.chars().count() > limits::TEXT_MAX
        || trimmed
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
        || !trimmed
            .get(..8)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
    {
        return Err(errors::invalid());
    }
    let authority = trimmed[8..]
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(errors::invalid());
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| errors::invalid())?;
    if parsed.scheme() != "https" || parsed.host_str().is_none_or(str::is_empty) {
        return Err(errors::invalid());
    }
    Ok(Some(format!("https://{}", &trimmed[8..])))
}

/// The image type of `bytes` from its leading bytes, or `None` when it is no PNG, JPEG or WebP.
pub(crate) fn logo_media_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

async fn read_brand(
    connection: &mut sqlx::PgConnection,
    workspace: &str,
) -> Result<WorkspaceBrand, AppError> {
    let row = sqlx::query_as::<
        _,
        (
            Option<String>,
            Option<String>,
            Option<DateTime<Utc>>,
            Option<String>,
            Option<String>,
            Vec<String>,
        ),
    >(
        "SELECT website, logo_media_type, logo_updated_at, product_name, brand_accent, hidden_areas
         FROM workspaces WHERE id = $1",
    )
    .bind(workspace)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let (website, media_type, updated_at, product_name, brand_accent, hidden_areas) =
        row.unwrap_or_default();
    Ok(WorkspaceBrand {
        product_name,
        brand_accent,
        website,
        logo: media_type
            .zip(updated_at)
            .map(|(media_type, updated_at)| WorkspaceLogo {
                media_type,
                updated_at,
            }),
        hidden_areas,
    })
}

#[utoipa::path(
    get, path = "/api/workspace/brand", operation_id = "readWorkspaceBrand",
    responses(
        (status = 200, description = "The workspace's website and whether it has a logo", body = WorkspaceBrand),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "The request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Unavailable in this mode", body = ApiError),
        (status = 500, description = "The brand could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceBrand>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let brand = read_brand(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(brand))
}

#[utoipa::path(
    put, path = "/api/workspace/website", operation_id = "setWorkspaceWebsite",
    request_body = SetWorkspaceWebsite,
    responses(
        (status = 200, description = "The website saved or removed. Saving the website it already has changes nothing and records no activity.", body = WorkspaceBrandSaved),
        (status = 400, description = "The website is not an https address of up to 2,000 characters", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only workspace administrators set the website, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Unavailable in this mode", body = ApiError),
        (status = 500, description = "The website could not be saved", body = ApiError)
    )
)]
pub async fn set_website(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<SetWorkspaceWebsite>, JsonRejection>,
) -> Result<Json<WorkspaceBrandSaved>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let website = website_value(input.website.as_deref())?;
    let changed = sqlx::query(
        "UPDATE workspaces SET website = $2 WHERE id = $1 AND website IS DISTINCT FROM $2",
    )
    .bind(&member.workspace_id)
    .bind(&website)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .rows_affected()
        > 0;
    if changed {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            EVENT_WEBSITE_CHANGED,
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let brand = read_brand(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(WorkspaceBrandSaved {
        access: member,
        brand,
    }))
}

#[utoipa::path(
    get, path = "/api/workspace/logo", operation_id = "readWorkspaceLogo",
    responses(
        (status = 200, description = "The logo image, as its recognised type", content_type = "image/*", body = Vec<u8>),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "The request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "The workspace has no logo, or unavailable in this mode", body = ApiError),
        (status = 500, description = "The logo could not be read", body = ApiError)
    )
)]
pub async fn read_logo(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let logo = sqlx::query_as::<_, (Vec<u8>, String)>(
        "SELECT logo, logo_media_type FROM workspaces WHERE id = $1 AND logo IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let (bytes, media_type) = logo.ok_or_else(errors::not_found)?;
    let content_type = HeaderValue::from_str(&media_type)
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-cache"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; sandbox"),
            ),
        ],
        bytes,
    )
        .into_response())
}

#[utoipa::path(
    get, path = "/api/workspace/favicon", operation_id = "readWorkspaceFavicon",
    responses(
        (status = 200, description = "The browser tab icon made from the workspace's logo: a 64 px square PNG with the whole logo centred in it", content_type = "image/png", body = Vec<u8>),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "The request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "The workspace has no logo or its logo cannot be read as an image, or unavailable in this mode", body = ApiError),
        (status = 500, description = "The logo could not be read", body = ApiError)
    )
)]
pub async fn read_favicon(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let logo = read_brand(&mut tx, &member.workspace_id)
        .await?
        .logo
        .ok_or_else(errors::not_found)?;
    let icon = open_compliance_core::workspace_logo::tab_icon(
        &mut tx,
        &member.workspace_id,
        logo.updated_at,
    )
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("image/png")),
            // The address the app asks for names the upload time, so the member's browser may keep it.
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, max-age=86400"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; sandbox"),
            ),
        ],
        icon.to_vec(),
    )
        .into_response())
}

#[utoipa::path(
    put, path = "/api/workspace/logo", operation_id = "uploadWorkspaceLogo",
    request_body(content = Vec<u8>, content_type = "application/octet-stream", description = "The image file: a PNG, JPEG or WebP image of at most 256 KiB"),
    responses(
        (status = 200, description = "The logo saved, replacing any earlier one", body = WorkspaceBrandSaved),
        (status = 400, description = "The file is empty, or not a PNG, JPEG or WebP image", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only workspace administrators upload the logo, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Unavailable in this mode", body = ApiError),
        (status = 413, description = "The file is larger than 256 KiB", body = ApiError),
        (status = 422, description = "The malware scanner found something in the file (file_malware_found) or could not look into all of it (file_not_scannable); nothing was stored", body = ApiError),
        (status = 500, description = "The logo could not be saved", body = ApiError),
        (status = 503, description = "The malware scanner did not answer (malware_scanner_unavailable)", body = ApiError)
    )
)]
pub async fn upload_logo(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<WorkspaceBrandSaved>, AppError> {
    let member = access::current_member(&state, &headers).await?;
    if body.len() > LOGO_MAX_BYTES {
        return Err(AppError::payload_too_large(ErrorCode::PayloadTooLarge));
    }
    let media_type = logo_media_type(&body).ok_or_else(errors::invalid)?;
    malware_scan::check(&state.pool, &member, LOGO_NAME, &body).await?;
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    sqlx::query(
        "UPDATE workspaces SET logo = $2, logo_media_type = $3, logo_updated_at = now() WHERE id = $1",
    )
    .bind(&member.workspace_id)
    .bind(body.as_ref())
    .bind(media_type)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        EVENT_LOGO_CHANGED,
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let brand = read_brand(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(WorkspaceBrandSaved {
        access: member,
        brand,
    }))
}

#[utoipa::path(
    delete, path = "/api/workspace/logo", operation_id = "removeWorkspaceLogo",
    responses(
        (status = 200, description = "The logo removed. Removing a logo the workspace does not have changes nothing and records no activity.", body = WorkspaceBrandSaved),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only workspace administrators remove the logo, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Unavailable in this mode", body = ApiError),
        (status = 500, description = "The logo could not be removed", body = ApiError)
    )
)]
pub async fn remove_logo(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceBrandSaved>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let changed = sqlx::query(
        "UPDATE workspaces SET logo = NULL, logo_media_type = NULL, logo_updated_at = NULL
         WHERE id = $1 AND logo IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .rows_affected()
        > 0;
    if changed {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            EVENT_LOGO_CHANGED,
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let brand = read_brand(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(WorkspaceBrandSaved {
        access: member,
        brand,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceIdentity {
    /// Empty clears the product name.
    product_name: String,
    /// One of the workspace's paired light and dark palettes. Empty restores personal preferences.
    brand_accent: String,
}

/// Only paired application palettes with readable text in both modes. No arbitrary CSS.
/// Check the foreground on each accent and the text ink on the two muted surfaces.
fn readable_palette(name: &str) -> bool {
    let (light, dark) = match name {
        "blue" => (0x0050a2, 0xb9d7ff),
        "teal" => (0x006154, 0xb1e0d6),
        "cyan" => (0x005d6e, 0x9ae2f4),
        "pink" => (0x950457, 0xffc0d7),
        "orange" => (0x833a00, 0xffc7a1),
        "amber" => (0x664f00, 0xefd284),
        "monochrome" => (0x1b1b1b, 0xf1f1f1),
        // Green and indigo have separate text tokens and white button text in both modes.
        "green" => {
            return contrast(0x1d6b45, 0xffffff)
                && contrast(0x2a7f57, 0xffffff)
                && contrast(0x1d6b45, 0xf0f1f4)
                && contrast(0x6cc896, 0x1c1e24);
        }
        "indigo" => {
            return contrast(0x5753c9, 0xffffff)
                && contrast(0x6562d8, 0xffffff)
                && contrast(0x5450c4, 0xf0f1f4)
                && contrast(0xb1a9ff, 0x1c1e24);
        }
        _ => return false,
    };
    contrast(light, 0xf0f1f4)
        && contrast(dark, 0x1c1e24)
        && contrast(light, 0xffffff)
        && contrast(dark, 0x111111)
}

fn contrast(foreground: u32, background: u32) -> bool {
    fn luminance(rgb: u32) -> f64 {
        let channel = |shift: u32| {
            let c = f64::from((rgb >> shift) & 255) / 255.0;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(16) + 0.7152 * channel(8) + 0.0722 * channel(0)
    }
    let a = luminance(foreground);
    let b = luminance(background);
    (a.max(b) + 0.05) / (a.min(b) + 0.05) >= 4.5
}

#[utoipa::path(
    put, path = "/api/workspace/brand", operation_id = "setWorkspaceBrand",
    request_body = WorkspaceIdentity,
    responses(
        (status = 200, description = "Workspace product name and accent saved", body = WorkspaceBrandSaved),
        (status = 400, description = "Invalid name or unsupported contrast pair", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Workspace administration required", body = ApiError)
    )
)]
pub async fn set_brand(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<WorkspaceIdentity>, JsonRejection>,
) -> Result<Json<WorkspaceBrandSaved>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let name = if input.product_name.trim().is_empty() {
        None
    } else {
        Some(
            crate::validation::single_line_text(&input.product_name, 64)
                .ok_or_else(errors::invalid)?,
        )
    };
    let accent = (!input.brand_accent.is_empty()).then_some(input.brand_accent);
    if accent
        .as_deref()
        .is_some_and(|value| !readable_palette(value))
    {
        return Err(errors::invalid());
    }
    let changed = sqlx::query(
        "UPDATE workspaces SET product_name=$2, brand_accent=$3
         WHERE id=$1 AND (product_name,brand_accent) IS DISTINCT FROM ($2,$3)",
    )
    .bind(&member.workspace_id)
    .bind(name)
    .bind(accent)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if changed.rows_affected() > 0 {
        access::event(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            "workspace_brand_changed",
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
    }
    let brand = read_brand(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(WorkspaceBrandSaved {
        access: member,
        brand,
    }))
}

/// The optional areas a workspace may switch off, in the navigation's order. Every other area
/// (controls, frameworks, policies, risks, vendors, incidents, access reviews, evidence, tests,
/// connectors, audit engagements) is part of every program and always stays in the navigation.
pub const HIDEABLE_AREAS: &[&str] = &[
    "vulnerabilities",
    "governance",
    "changes",
    "internal-audits",
    "privacy",
    SOC2_DOCUMENTS,
    QUESTIONNAIRES,
    "findings",
    TRUST_CENTER,
];

// The optional areas whose waiting work is on no other screen: see `area_block`.
const SOC2_DOCUMENTS: &str = "soc2-documents";
const QUESTIONNAIRES: &str = "questionnaires";
const TRUST_CENTER: &str = "trust-center";

/// An area's English name, for a file that leaves the app.
pub fn area_name(area: &str) -> &str {
    match area {
        "vulnerabilities" => "Vulnerabilities",
        "governance" => "Governance",
        "changes" => "Changes",
        "internal-audits" => "Internal audits and corrective actions",
        "privacy" => "Privacy",
        SOC2_DOCUMENTS => "SOC 2 documents",
        QUESTIONNAIRES => "Security questionnaires",
        "findings" => "External findings",
        TRUST_CENTER => "Trust Center",
        other => other,
    }
}

/// An area the workspace has switched off, as an audit names it.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HiddenArea {
    /// The area, as `hiddenAreas` names it.
    area: String,
    name: String,
}

/// The areas the workspace has switched off now. Their records are still there and in every export.
pub async fn hidden_area_names(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<HiddenArea>, AppError> {
    let hidden: Vec<String> =
        sqlx::query_scalar("SELECT unnest(hidden_areas) FROM workspaces WHERE id = $1")
            .bind(workspace)
            .fetch_all(connection)
            .await
            .map_err(errors::database_unavailable)?;
    Ok(hidden
        .into_iter()
        .map(|area| HiddenArea {
            name: area_name(&area).to_owned(),
            area,
        })
        .collect())
}

/// Why an area cannot be switched off now.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AreaBlock {
    /// Its page is open to visitors, who could go on asking for documents unseen.
    PublicPage,
    /// It holds requests that wait for a decision and are listed nowhere else.
    WaitingRequests,
    /// It holds a document whose latest revision nobody approved.
    UnapprovedDocuments,
    /// It holds a questionnaire that is not completed.
    OpenQuestionnaires,
    /// Visitors of the public Trust Center may send questionnaires to it.
    VisitorQuestionnaires,
}

/// What stands in the way of switching `area` off: work that no other screen would show any more.
/// Open work of every other area stays in My work and the notices.
pub async fn area_block(
    connection: &mut PgConnection,
    workspace: &str,
    area: &str,
) -> Result<Option<AreaBlock>, AppError> {
    // Whether each reason stands, in the order they are told: the first one that does.
    let (reasons, sql): ([AreaBlock; 2], &'static str) = match area {
        TRUST_CENTER => (
            [AreaBlock::PublicPage, AreaBlock::WaitingRequests],
            concat!(
                "SELECT ",
                trust_center_is_public_sql!("$1"),
                ", EXISTS (SELECT FROM trust_center_access_requests request
                           WHERE request.workspace_id = $1 AND request.status = 'pending')"
            ),
        ),
        QUESTIONNAIRES => (
            [
                AreaBlock::OpenQuestionnaires,
                AreaBlock::VisitorQuestionnaires,
            ],
            "SELECT EXISTS (SELECT FROM security_questionnaires questionnaire
                            WHERE questionnaire.workspace_id = $1 AND questionnaire.completed_at IS NULL),
                    EXISTS (SELECT FROM trust_center_settings settings
                            WHERE settings.workspace_id = $1 AND settings.public_visible
                              AND settings.questionnaire_uploads_enabled)",
        ),
        SOC2_DOCUMENTS => (
            [AreaBlock::UnapprovedDocuments; 2],
            "SELECT EXISTS (
                 SELECT FROM soc2_documents document
                 WHERE document.workspace_id = $1 AND NOT EXISTS (
                     SELECT FROM soc2_document_approvals approval
                     WHERE (approval.workspace_id, approval.document_id) = (document.workspace_id, document.id)
                       AND approval.revision = (
                           SELECT max(latest.revision) FROM soc2_document_revisions latest
                           WHERE (latest.workspace_id, latest.document_id) = (document.workspace_id, document.id)))),
                    FALSE",
        ),
        _ => return Ok(None),
    };
    let (first, second): (bool, bool) = sqlx::query_as(sql)
        .bind(workspace)
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)?;
    Ok(if first {
        Some(reasons[0])
    } else {
        second.then_some(reasons[1])
    })
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkspaceAreas {
    /// The areas to leave out of the navigation; an empty list shows every area.
    hidden: Vec<String>,
    /// The hidden areas as they were read. If someone changed them since, nothing is saved and the answer is
    /// `revision_changed`.
    #[serde(default)]
    expected_hidden: Option<Vec<String>>,
}

/// The hidden areas as stored: known names only, once each, in the navigation's order.
pub(crate) fn hidden_areas_value(hidden: &[String]) -> Result<Vec<String>, AppError> {
    if hidden.len() > HIDEABLE_AREAS.len()
        || hidden
            .iter()
            .any(|area| !HIDEABLE_AREAS.contains(&area.as_str()))
    {
        return Err(errors::invalid());
    }
    Ok(HIDEABLE_AREAS
        .iter()
        .filter(|area| hidden.iter().any(|chosen| chosen == *area))
        .map(|area| (*area).to_owned())
        .collect())
}

/// The areas switched off and on stay with the event, so a change can be traced later.
pub(crate) async fn record_areas_change(
    connection: &mut PgConnection,
    workspace: &str,
    member: &str,
    hidden: &[String],
    shown: &[String],
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, workspace_areas_change)
         VALUES ($1, $2, $3, jsonb_build_object('hidden', $4::text[], 'shown', $5::text[]))",
    )
    .bind(workspace)
    .bind(member)
    .bind(EVENT_AREAS_CHANGED)
    .bind(hidden)
    .bind(shown)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

#[utoipa::path(
    put, path = "/api/workspace/areas", operation_id = "setWorkspaceAreas",
    request_body = WorkspaceAreas,
    responses(
        (status = 200, description = "The areas left out of the navigation saved. Their pages and records stay. Saving the list the workspace already has changes nothing and records no activity.", body = WorkspaceBrandSaved),
        (status = 400, description = "The list names an area that cannot be hidden", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Only workspace administrators choose the areas, or the request origin or session binding is wrong", body = ApiError),
        (status = 404, description = "Unavailable in this mode", body = ApiError),
        (status = 409, description = "The hidden areas changed since expectedHidden (`revision_changed`), or an area is to be switched off while it holds work no other screen shows, such as a public Trust Center or an open questionnaire (`area_in_use`)", body = ApiError),
        (status = 500, description = "The areas could not be saved", body = ApiError)
    )
)]
pub async fn set_areas(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<WorkspaceAreas>, JsonRejection>,
) -> Result<Json<WorkspaceBrandSaved>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let hidden = hidden_areas_value(&input.hidden)?;
    // `guard_locking_workspace` holds the row, so what is read here stands until the commit.
    let current: Vec<String> =
        sqlx::query_scalar("SELECT hidden_areas FROM workspaces WHERE id = $1")
            .bind(&member.workspace_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
    if let Some(read) = input.expected_hidden {
        let read = hidden_areas_value(&read)?;
        if current != hidden && current != read {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
    }
    if current != hidden {
        for area in hidden.iter().filter(|area| !current.contains(area)) {
            if area_block(&mut tx, &member.workspace_id, area)
                .await?
                .is_some()
            {
                return Err(errors::conflict(ErrorCode::AreaInUse));
            }
        }
        let only_in = |these: &[String], those: &[String]| -> Vec<String> {
            these
                .iter()
                .filter(|area| !those.contains(area))
                .cloned()
                .collect()
        };
        sqlx::query("UPDATE workspaces SET hidden_areas = $2 WHERE id = $1")
            .bind(&member.workspace_id)
            .bind(&hidden)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        record_areas_change(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            &only_in(&hidden, &current),
            &only_in(&current, &hidden),
        )
        .await?;
    }
    let brand = read_brand(&mut tx, &member.workspace_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(WorkspaceBrandSaved {
        access: member,
        brand,
    }))
}

#[cfg(test)]
mod tests {
    use super::{logo_media_type, website_value};

    #[test]
    fn website_accepts_https_addresses_only() {
        assert_eq!(
            website_value(Some("  https://northwind.example/about ")).unwrap(),
            Some("https://northwind.example/about".to_owned())
        );
        assert_eq!(
            website_value(Some("HTTPS://northwind.example")).unwrap(),
            Some("https://northwind.example".to_owned())
        );
        assert_eq!(website_value(None).unwrap(), None);
        assert_eq!(website_value(Some("   ")).unwrap(), None);
        for refused in [
            "http://northwind.example",
            "northwind.example",
            "javascript:alert(1)",
            "https://",
            "https://user@northwind.example",
            "https://north wind.example",
            "https://northwind.example/a\nb",
        ] {
            assert!(website_value(Some(refused)).is_err(), "{refused}");
        }
        assert!(website_value(Some(&format!("https://{}", "a".repeat(2000)))).is_err());
    }

    #[test]
    fn logo_type_comes_from_the_leading_bytes() {
        assert_eq!(logo_media_type(b"\x89PNG\r\n\x1a\nIHDR"), Some("image/png"));
        assert_eq!(logo_media_type(b"\xff\xd8\xff\xe0JFIF"), Some("image/jpeg"));
        assert_eq!(logo_media_type(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(
            logo_media_type(b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>"),
            None
        );
        assert_eq!(logo_media_type(b"GIF89a"), None);
        assert_eq!(logo_media_type(b""), None);
    }
}
