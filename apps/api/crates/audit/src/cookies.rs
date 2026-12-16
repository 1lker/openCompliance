//! Immutable workspace notices and anonymous, origin-bound visitor reports.
use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use url::Url;
use utoipa::ToSchema;

use crate::{
    AppError, AppState, ErrorCode, access,
    errors::{conflict, database_unavailable as db, forbidden, invalid, not_found},
};

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BannerText {
    language: String,
    title: String,
    message: String,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BannerSettings {
    origin: String,
    categories: Vec<String>,
    texts: Vec<BannerText>,
}

// A workspace switch in another tab must not publish this form to the new workspace.
fn check_scope(headers: &HeaderMap, workspace: &str) -> Result<(), AppError> {
    if headers.get("x-workspace-id").and_then(|v| v.to_str().ok()) != Some(workspace) {
        return Err(invalid());
    }
    Ok(())
}

fn subset(items: &[String], allowed: &[&str]) -> bool {
    items.len() <= allowed.len()
        && items
            .iter()
            .enumerate()
            .all(|(i, item)| allowed.contains(&item.as_str()) && !items[..i].contains(item))
}

impl BannerSettings {
    fn valid(&self) -> bool {
        let Ok(url) = Url::parse(&self.origin) else {
            return false;
        };
        let languages: Vec<_> = self.texts.iter().map(|t| t.language.clone()).collect();
        url.scheme() == "https"
            && url.origin().ascii_serialization() == self.origin
            && self.origin.len() <= 255
            && !self.categories.is_empty()
            && subset(&self.categories, &["preferences", "analytics", "marketing"])
            && !languages.is_empty()
            && subset(&languages, &["en", "tr"])
            && self.texts.iter().all(|t| {
                !t.title.trim().is_empty()
                    && t.title.chars().count() <= 100
                    && !t.message.trim().is_empty()
                    && t.message.chars().count() <= 600
            })
    }
}

#[derive(Serialize, FromRow, ToSchema)]
pub struct CookieNotice {
    site_key: String,
    version: i32,
    #[sqlx(json)]
    settings: BannerSettings,
}

#[derive(Serialize, FromRow, ToSchema)]
struct CookieDecision {
    visitor: String,
    version: i32,
    language: String,
    accepted: Vec<String>,
    recorded_at: DateTime<Utc>,
}

#[derive(Serialize, FromRow, ToSchema)]
struct CookieObservation {
    name: String,
    seen_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
pub struct CookieDashboard {
    notice: Option<CookieNotice>,
    decisions: Vec<CookieDecision>,
    observations: Vec<CookieObservation>,
}

async fn latest(conn: &mut PgConnection, site: &str) -> Result<Option<CookieNotice>, AppError> {
    sqlx::query_as(
        "SELECT site_key, version, settings FROM cookie_notices
         WHERE site_key = $1 ORDER BY version DESC LIMIT 1",
    )
    .bind(site)
    .fetch_optional(conn)
    .await
    .map_err(db)
}

#[utoipa::path(
    get,
    path = "/api/cookie-banner",
    operation_id = "cookieDashboard",
    responses((status = 200, description = "Published notice, last 100 choices and current cookie names", body = CookieDashboard))
)]
pub async fn dashboard(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CookieDashboard>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    check_scope(&headers, &member.workspace_id)?;
    let site: Option<String> =
        sqlx::query_scalar("SELECT site_key FROM cookie_sites WHERE workspace_id = $1")
            .bind(member.workspace_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
    let mut data = CookieDashboard {
        notice: None,
        decisions: vec![],
        observations: vec![],
    };
    if let Some(site) = site {
        data.notice = latest(&mut tx, &site).await?;
        data.decisions = sqlx::query_as(
            "SELECT visitor, version, language, accepted, recorded_at FROM cookie_decisions
             WHERE site_key = $1 ORDER BY id DESC LIMIT 100",
        )
        .bind(&site)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        if let Some(notice) = &data.notice {
            data.observations = sqlx::query_as(
                "SELECT name, seen_at FROM cookie_observations
                 WHERE site_key = $1 AND version = $2 ORDER BY name",
            )
            .bind(&site)
            .bind(notice.version)
            .fetch_all(&mut *tx)
            .await
            .map_err(db)?;
        }
    }
    tx.commit().await.map_err(db)?;
    Ok(Json(data))
}

#[derive(Deserialize, ToSchema)]
pub struct PublishBanner {
    version: i32,
    settings: BannerSettings,
}

#[utoipa::path(
    put,
    path = "/api/cookie-banner",
    operation_id = "publishCookieBanner",
    request_body = PublishBanner,
    responses(
        (status = 200, description = "Published notice", body = CookieNotice),
        (status = 409, description = "A newer notice exists")
    )
)]
pub async fn publish(
    State(state): State<AppState>,
    headers: HeaderMap,
    input: Result<Json<PublishBanner>, JsonRejection>,
) -> Result<Json<CookieNotice>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    check_scope(&headers, &member.workspace_id)?;
    let Json(input) = input.map_err(|_| invalid())?;
    if !input.settings.valid() {
        return Err(invalid());
    }
    // Serialize publishers, including simultaneous first publications.
    let site: String = sqlx::query_scalar(
        "INSERT INTO cookie_sites (workspace_id) VALUES ($1)
         ON CONFLICT (workspace_id) DO UPDATE SET workspace_id = excluded.workspace_id
         RETURNING site_key",
    )
    .bind(member.workspace_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db)?;
    let current = latest(&mut tx, &site).await?.map_or(0, |n| n.version);
    if current != input.version {
        return Err(conflict(ErrorCode::StaleRevision));
    }
    let notice = sqlx::query_as(
        "INSERT INTO cookie_notices (site_key, version, settings) VALUES ($1, $2, $3)
         RETURNING site_key, version, settings",
    )
    .bind(site)
    .bind(current + 1)
    .bind(sqlx::types::Json(input.settings))
    .fetch_one(&mut *tx)
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)?;
    Ok(Json(notice))
}

fn allow(headers: &HeaderMap, notice: &CookieNotice) -> Result<HeaderMap, AppError> {
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let origin = origins.next().ok_or_else(invalid)?;
    if origins.next().is_some() {
        return Err(invalid());
    }
    if origin.as_bytes() != notice.settings.origin.as_bytes() {
        return Err(forbidden(ErrorCode::OriginNotAllowed));
    }
    let mut response = HeaderMap::new();
    response.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    response.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

#[utoipa::path(
    get,
    path = "/api/cookie-banner/{site}",
    operation_id = "publishedCookieNotice",
    params(("site" = String, Path, description = "Public site key")),
    responses((status = 200, description = "Current notice for the configured origin", body = CookieNotice))
)]
pub async fn notice(
    State(state): State<AppState>,
    Path(site): Path<String>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    let mut conn = state.pool.acquire().await.map_err(db)?;
    let notice = latest(&mut conn, &site).await?.ok_or_else(not_found)?;
    Ok((allow(&headers, &notice)?, Json(notice)).into_response())
}

#[derive(Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum VisitorReport {
    Scan {
        version: i32,
        names: Vec<String>,
    },
    Choice {
        version: i32,
        visitor: String,
        language: String,
        accepted: Vec<String>,
    },
}

fn cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

#[utoipa::path(
    post,
    path = "/api/cookie-banner/{site}",
    operation_id = "reportCookies",
    params(("site" = String, Path, description = "Public site key")),
    request_body(content = VisitorReport, content_type = "text/plain"),
    responses((status = 204, description = "Recorded"))
)]
pub async fn report(
    State(state): State<AppState>,
    Path(site): Path<String>,
    headers: HeaderMap,
    body: String,
) -> Result<Response, AppError> {
    // A simple cross-origin POST needs no credentials or global OPTIONS policy.
    let report: VisitorReport = serde_json::from_str(&body).map_err(|_| invalid())?;
    let mut tx = state.pool.begin().await.map_err(db)?;
    let locked: Option<String> =
        sqlx::query_scalar("SELECT site_key FROM cookie_sites WHERE site_key = $1 FOR UPDATE")
            .bind(&site)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?;
    let notice = latest(&mut tx, &locked.ok_or_else(not_found)?)
        .await?
        .ok_or_else(not_found)?;
    let cors = allow(&headers, &notice)?;
    let version = match &report {
        VisitorReport::Choice { version, .. } | VisitorReport::Scan { version, .. } => *version,
    };
    if version != notice.version {
        return Ok((cors, StatusCode::CONFLICT).into_response());
    }
    match report {
        VisitorReport::Scan { names, .. } => {
            if names.len() > 100 || !names.iter().all(|name| cookie_name(name)) {
                return Err(invalid());
            }
            sqlx::query(
                "INSERT INTO cookie_observations (site_key, version, name)
                 SELECT $1, $2, n.value FROM unnest($3::text[]) AS n(value)
                 WHERE NOT EXISTS (SELECT 1 FROM cookie_observations o
                     WHERE o.site_key = $1 AND o.version = $2 AND o.name = n.value)
                 LIMIT (SELECT greatest(0, 500 - count(*)) FROM cookie_observations
                        WHERE site_key = $1 AND version = $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&site)
            .bind(version)
            .bind(names)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
        VisitorReport::Choice {
            visitor,
            language,
            accepted,
            ..
        } => {
            let settings = notice.settings;
            let allowed: Vec<_> = settings.categories.iter().map(String::as_str).collect();
            if visitor.len() != 32
                || !visitor.bytes().all(|b| b.is_ascii_hexdigit())
                || !settings.texts.iter().any(|t| t.language == language)
                || !subset(&accepted, &allowed)
            {
                return Err(invalid());
            }
            // The site lock serializes the budget check with each anonymous append.
            let limited: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM cookie_decisions WHERE site_key = $1
                 AND recorded_at > now() - interval '1 minute' OFFSET 599)",
            )
            .bind(&site)
            .fetch_one(&mut *tx)
            .await
            .map_err(db)?;
            if limited {
                return Ok((cors, StatusCode::TOO_MANY_REQUESTS).into_response());
            }
            sqlx::query(
                "INSERT INTO cookie_decisions (site_key, version, visitor, language, accepted)
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind(&site)
            .bind(version)
            .bind(visitor)
            .bind(language)
            .bind(accepted)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        }
    }
    tx.commit().await.map_err(db)?;
    Ok((cors, StatusCode::NO_CONTENT).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_reject_cookie_values_and_unoffered_or_duplicate_choices() {
        assert!(cookie_name("__Host-session"));
        assert!(!cookie_name("session=secret"));
        assert!(!subset(&["marketing".into()], &["analytics"]));
        assert!(!subset(
            &["analytics".into(), "analytics".into()],
            &["analytics"]
        ));
    }
}
