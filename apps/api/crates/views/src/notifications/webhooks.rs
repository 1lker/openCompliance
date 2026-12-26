//! Scoped management of signed workspace webhooks. No raw destination URL is readable.
use super::destinations::{
    self, CreateInput, DestinationKindParam, DestinationTestHooks, NotificationDestination,
    NotificationSeal, UpdateInput,
};
use super::routes::UpdateNotificationDestinationRequest;
use crate::{
    ApiError, AppError, AppState, ErrorCode, api_tokens, errors, limits,
    net_guard::DestinationKind, notification_events::NotificationCategory,
    secret_wipe::wipe_string, validation,
};
use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use errors::database_unavailable as db;
use open_compliance_core::invalid_field::{
    InvalidFieldError, invalid_field, missing_field, refused_body,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::ToSchema;

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateWebhook {
    name: String,
    url: String,
    #[serde(default)]
    events: Vec<NotificationCategory>,
    #[serde(default)]
    record_events: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreatedWebhook {
    destination: NotificationDestination,
    signing_secret: String,
}

impl Drop for CreatedWebhook {
    fn drop(&mut self) {
        wipe_string(&mut self.signing_secret);
    }
}

async fn finish(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    token: &api_tokens::ApiToken,
    write: bool,
) -> Result<(), AppError> {
    api_tokens::event(
        &mut tx,
        token,
        if write {
            "api_token_webhooks_changed"
        } else {
            "api_token_webhooks_read"
        },
    )
    .await
    .map_err(db)?;
    tx.commit().await.map_err(db)
}

async fn require_webhook(
    conn: &mut sqlx::PgConnection,
    workspace: &str,
    id: i64,
) -> Result<(), AppError> {
    if destinations::read_kind(conn, workspace, id)
        .await
        .map_err(db)?
        != Some(DestinationKind::Webhook)
    {
        return Err(errors::not_found());
    }
    Ok(())
}

#[utoipa::path(get,path="/api/v1/webhooks",operation_id="listWebhooks",
    responses((status=200,description="Masked custom webhooks",body=[NotificationDestination]),
    (status=403,description="Requires manage_webhooks",body=ApiError)))]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<NotificationDestination>>, AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    let mut rows = destinations::list(&mut tx, &token.workspace_id)
        .await
        .map_err(db)?;
    rows.retain(|d| d.kind == DestinationKindParam::Webhook);
    finish(tx, &token, false).await?;
    Ok(Json(rows))
}

#[utoipa::path(post,path="/api/v1/webhooks",operation_id="createWebhook",request_body=CreateWebhook,
    responses((status=201,description="Webhook and one-time secret",body=CreatedWebhook),
    (status=400,description="Invalid subscription, which `field` and `problem` name, or URL",body=InvalidFieldError),
    (status=403,description="Requires manage_webhooks",body=ApiError)))]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    seal: Option<Extension<Arc<NotificationSeal>>>,
    hooks: Option<Extension<DestinationTestHooks>>,
    payload: Result<Json<CreateWebhook>, JsonRejection>,
) -> Result<(StatusCode, Json<CreatedWebhook>), AppError> {
    let Json(input) = payload.map_err(refused_body)?;
    let name = validation::single_line_text(&input.name, limits::TITLE_MAX)
        .ok_or_else(|| invalid_field("name"))?;
    if input.events.is_empty() && input.record_events.is_empty() {
        return Err(missing_field("events"));
    }
    let Extension(seal) =
        seal.ok_or_else(|| errors::conflict(ErrorCode::EncryptionNotConfigured))?;
    // Admission already checked the scope. Re-prove it under lock after DNS.
    let target = destinations::validate_and_resolve_url(
        DestinationKind::Webhook,
        &input.url,
        hooks.as_deref(),
    )
    .await?;
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    let (destination, secret) = destinations::insert(
        &mut tx,
        &seal,
        CreateInput {
            workspace: &token.workspace_id,
            actor_member_id: &token.actor_id,
            name: &name,
            kind: DestinationKind::Webhook,
            validated_url: target.url(),
            events: &input.events,
            record_events: &input.record_events,
            enabled: true,
        },
    )
    .await?;
    let signing_secret = secret
        .ok_or_else(|| AppError::internal(ErrorCode::AccessUnavailable))?
        .as_str()
        .to_owned();
    let created = CreatedWebhook {
        destination,
        signing_secret,
    };
    finish(tx, &token, true).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

#[utoipa::path(put,path="/api/v1/webhooks/{id}",operation_id="updateWebhook",params(("id"=String,Path)),request_body=UpdateNotificationDestinationRequest,
    responses((status=200,description="Masked webhook",body=NotificationDestination),
    (status=400,description="Invalid subscription, which `field` and `problem` name, or URL",body=InvalidFieldError),
    (status=403,description="Requires manage_webhooks",body=ApiError),
    (status=404,description="Webhook not found",body=ApiError)))]
pub async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw): Path<String>,
    seal: Option<Extension<Arc<NotificationSeal>>>,
    hooks: Option<Extension<DestinationTestHooks>>,
    payload: Result<Json<UpdateNotificationDestinationRequest>, JsonRejection>,
) -> Result<Json<NotificationDestination>, AppError> {
    let id = validation::positive_id(&raw)?;
    let Json(input) = payload.map_err(refused_body)?;
    let name = input
        .name
        .as_deref()
        .map(|s| {
            validation::single_line_text(s, limits::TITLE_MAX).ok_or_else(|| invalid_field("name"))
        })
        .transpose()?;
    let target = if let Some(url) = input.url {
        Some(
            destinations::validate_and_resolve_url(
                DestinationKind::Webhook,
                &url,
                hooks.as_deref(),
            )
            .await?,
        )
    } else {
        None
    };
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    require_webhook(&mut tx, &token.workspace_id, id).await?;
    let row = destinations::update(
        &mut tx,
        seal.as_deref().map(Arc::as_ref),
        UpdateInput {
            workspace: &token.workspace_id,
            actor_member_id: &token.actor_id,
            id,
            name: name.as_deref(),
            validated_url: target.as_ref().map(|v| v.url()),
            events: input.events.as_deref(),
            record_events: input.record_events.as_deref(),
            enabled: input.enabled,
        },
    )
    .await?
    .ok_or_else(errors::not_found)?;
    if row.events.is_empty() && row.record_events.is_empty() {
        return Err(if input.events.is_some() {
            invalid_field("events")
        } else if input.record_events.is_some() {
            invalid_field("recordEvents")
        } else {
            missing_field("events")
        });
    }
    finish(tx, &token, true).await?;
    Ok(Json(row))
}

#[utoipa::path(delete,path="/api/v1/webhooks/{id}",operation_id="deleteWebhook",params(("id"=String,Path)),
    responses((status=204,description="Webhook removed"),
    (status=403,description="Requires manage_webhooks",body=ApiError),
    (status=404,description="Webhook not found",body=ApiError)))]
pub async fn delete(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw): Path<String>,
) -> Result<StatusCode, AppError> {
    let id = validation::positive_id(&raw)?;
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    require_webhook(&mut tx, &token.workspace_id, id).await?;
    if !destinations::delete(&mut tx, &token.workspace_id, id, &token.actor_id).await? {
        return Err(errors::not_found());
    }
    finish(tx, &token, true).await?;
    Ok(StatusCode::NO_CONTENT)
}
