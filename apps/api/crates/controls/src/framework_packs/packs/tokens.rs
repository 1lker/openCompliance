//! A workspace's framework choices, without the member, mappings or evidence.
use std::collections::{HashMap, HashSet};

use axum::{
    http::Extensions,
    response::{IntoResponse, Response},
};
use open_compliance_core::{
    api_tokens,
    route_guard::{InternalApi, MANAGE_PROGRAM, record_writes},
};

use super::super::families::{SHIPPED_FAMILIES, family_of};
use super::*;

#[derive(Default, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct FrameworkCoverage {
    mapped: i64,
    no_control: i64,
}

#[derive(Serialize, ToSchema)]
struct TokenFramework {
    id: String,
    name: String,
    edition: String,
    origin: Origin,
    enabled: bool,
    checks: readiness::CheckCounts,
    coverage: FrameworkCoverage,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TokenFrameworkList {
    frameworks: Vec<TokenFramework>,
    #[schema(required = true)]
    next_before: Option<String>,
}

fn identifier(origin: Origin, framework: &str, edition: &str) -> String {
    if let Some(family) = family_of(origin, framework) {
        return family.id.to_owned();
    }
    let prefix = match origin {
        Origin::Shipped => "shipped",
        Origin::Custom => "custom",
    };
    format!("{prefix}:{framework}:{edition}")
}

#[utoipa::path(
    get, path = "/api/v1/frameworks", operation_id = "listTokenFrameworks",
    params(("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Available frameworks and counts for this workspace (read_records)", body = TokenFrameworkList),
        (status = 400, description = "Invalid cursor", body = ApiError),
        (status = 401, description = "Invalid token", body = ApiError),
        (status = 403, description = "Scope or program access denied", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<TokenFrameworkList>, AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    if !MANAGE_PROGRAM.admits(&token.creator) {
        return Err(api_tokens::refuse_out_of_scope(tx, &token).await);
    }
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let (mut packs, next_before) = page(&mut tx, &token.creator, before).await?;
    packs.retain(|p| !p.superseded);
    // The guard resolves the workspace's window for member routes only.
    let window =
        open_compliance_core::due_soon::window(&mut tx, &token.workspace_id, window.map(|w| w.0))
            .await
            .map_err(open_compliance_core::errors::database_unavailable)?;
    let judged = judge_active(&mut tx, &token.creator, &packs, window).await?;
    let mut groups: Vec<TokenFramework> = Vec::new();
    let mut seen = HashMap::<String, HashSet<i64>>::new();
    for pack in packs {
        let id = identifier(pack.origin, &pack.framework, &pack.edition);
        let family = family_of(pack.origin, &pack.framework);
        let entry = if let Some(entry) = groups.iter_mut().find(|entry| entry.id == id) {
            entry
        } else {
            groups.push(TokenFramework {
                id: id.clone(),
                name: family.map_or(pack.name, |f| f.name.to_owned()),
                edition: pack.edition.clone(),
                origin: pack.origin,
                enabled: false,
                checks: Default::default(),
                coverage: Default::default(),
            });
            groups.last_mut().ok_or_else(not_found)?
        };
        if family.is_some_and(|f| f.parts[0] == pack.framework) {
            entry.edition = pack.edition;
        }
        if pack.active {
            entry.enabled = true;
            if let Some(report) = pack.id.and_then(|key| judged.get(&key)) {
                entry.checks.include(report, seen.entry(id).or_default());
            }
            entry.coverage.mapped += pack.mapped_requirement_count;
            entry.coverage.no_control += pack.requirement_count - pack.mapped_requirement_count;
        }
    }
    api_tokens::event(&mut tx, &token, "api_token_records_read")
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(TokenFrameworkList {
        frameworks: groups,
        next_before,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SetTokenFramework {
    enabled: bool,
}

#[derive(Serialize, ToSchema)]
pub struct FrameworkReceipt {
    id: String,
    enabled: bool,
}

// Never interpolate a caller-supplied path. Only canonical slugs may identify
// custom editions, and a shipped family has just one address.
fn activation_path(id: &str) -> Result<String, AppError> {
    if let Some(family) = SHIPPED_FAMILIES.iter().find(|f| f.id == id) {
        let base = catalogue::all()
            .iter()
            .find(|p| p.framework() == family.parts[0])
            .ok_or_else(not_found)?;
        return Ok(format!(
            "/framework-packs/shipped/{}/{}/activation",
            base.framework(),
            base.edition()
        ));
    }
    let (origin, rest) = id.split_once(':').ok_or_else(not_found)?;
    let (framework, edition) = rest.split_once(':').ok_or_else(not_found)?;
    match origin {
        "shipped"
            if family_of(Origin::Shipped, framework).is_none()
                && catalogue::find(framework, edition).is_some() => {}
        "custom"
            if format::slug(framework, format::IDENTIFIER_MAX)
                && format::slug(edition, format::EDITION_MAX) => {}
        _ => return Err(not_found()),
    }
    Ok(format!(
        "/framework-packs/{origin}/{framework}/{edition}/activation"
    ))
}

#[utoipa::path(
    put, path = "/api/v1/frameworks/{id}", operation_id = "setTokenFramework",
    params(("id" = String, Path, description = "ID returned by GET /api/v1/frameworks"),
           ("Idempotency-Key" = String, Header, description = "Unique per token or service account")),
    request_body = SetTokenFramework,
    responses(
        (status = 200, description = "Saved or replayed selection (manage_frameworks)", body = FrameworkReceipt),
        (status = 400, description = "Invalid fields or idempotency key", body = ApiError),
        (status = 401, description = "Invalid token", body = ApiError),
        (status = 403, description = "Scope or program access denied", body = ApiError),
        (status = 404, description = "Framework unavailable", body = ApiError),
        (status = 409, description = "Idempotency key reused", body = ApiError)
    )
)]
pub async fn set(
    State(state): State<AppState>,
    Extension(internal): Extension<InternalApi>,
    extensions: Extensions,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<SetTokenFramework>, JsonRejection>,
) -> Result<Response, AppError> {
    let Path(id) = path.map_err(|_| not_found())?;
    let path = activation_path(&id)?;
    let Json(SetTokenFramework { enabled }) = payload.map_err(|_| invalid())?;
    let response =
        record_writes::set_framework(state, internal, extensions, headers, path, enabled).await?;
    if !response.status().is_success() {
        return Ok(response);
    }
    Ok(Json(FrameworkReceipt { id, enabled }).into_response())
}

pub(super) async fn finish_activation(
    connection: &mut PgConnection,
    member: &Member,
    path: &PackPath,
    active: bool,
    mut changed: bool,
) -> Result<(), AppError> {
    // Like Frameworks, enable only the required category. Disabling also
    // turns off any optional categories, all under the same transaction.
    if !active && let Some(family) = family_of(path.origin, &path.framework) {
        for pack in catalogue::all()
            .iter()
            .filter(|p| family.parts[1..].contains(&p.framework()))
        {
            let part = PackPath {
                origin: Origin::Shipped,
                framework: pack.framework().to_owned(),
                edition: pack.edition().to_owned(),
            };
            let request = crate::access::random_token()
                .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
            changed |= activate(connection, member, &part, false, &request, true).await?;
        }
    }
    let id = identifier(path.origin, &path.framework, &path.edition);
    // Selection has two states instead of a revision number.
    record_writes::finish_with_change(connection, &id, i32::from(active), changed).await
}
