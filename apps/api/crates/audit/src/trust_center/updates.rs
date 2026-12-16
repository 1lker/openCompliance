//! Publishing is scoped to program managers. The public feed contains only the post itself.
//! Email recipients are snapshotted at publication and removed by unsubscribe.
use axum::extract::{Query, rejection::QueryRejection};

use super::*;

#[derive(Serialize, FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustCenterUpdate {
    pub(super) id: String,
    pub(super) title: String,
    pub(super) body: String,
    pub(super) published_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustCenterUpdatePage {
    access: Member,
    updates: Vec<TrustCenterUpdate>,
    subscriber_count: i64,
    email_enabled: bool,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateQuery {
    before: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublishTrustCenterUpdate {
    workspace_id: String,
    member_id: String,
    request_id: String,
    title: String,
    body: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TrustCenterUpdateResponse {
    access: Member,
    update: TrustCenterUpdate,
}

pub(super) async fn recent(
    connection: &mut PgConnection,
    workspace: &str,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<TrustCenterUpdate>, AppError> {
    sqlx::query_as(
        "SELECT id::text, title, body, published_at FROM trust_center_updates
         WHERE workspace_id = $1 AND ($2::bigint IS NULL OR id < $2)
         ORDER BY trust_center_updates.id DESC LIMIT $3",
    )
    .bind(workspace)
    .bind(before)
    .bind(limit)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get, path = "/api/trust-center/updates", operation_id = "listTrustCenterUpdates",
    params(("before" = Option<String>, Query, description = "nextBefore from the previous page")),
    responses(
        (status = 200, description = "Published updates and the number of confirmed subscribers", body = TrustCenterUpdatePage),
        (status = 400, description = "Invalid cursor", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    mailer: Option<Extension<Mailer>>,
    query: Result<Query<UpdateQuery>, QueryRejection>,
) -> Result<Json<TrustCenterUpdatePage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let mut updates = recent(&mut tx, &member.workspace_id, before, 31).await?;
    let next_before = (updates.len() > 30).then(|| updates[29].id.clone());
    updates.truncate(30);
    let subscriber_count = sqlx::query_scalar(
        "SELECT count(*) FROM trust_center_subscribers WHERE workspace_id = $1 AND confirmed_at IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(TrustCenterUpdatePage {
        access: member,
        updates,
        subscriber_count,
        email_enabled: mailer.is_some(),
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/trust-center/updates", operation_id = "publishTrustCenterUpdate",
    request_body = PublishTrustCenterUpdate,
    responses(
        (status = 201, description = "Published to the public feed, with email queued when configured", body = TrustCenterUpdateResponse),
        (status = 200, description = "Identical request already published", body = TrustCenterUpdateResponse),
        (status = 400, description = "Invalid post", body = ApiError),
        (status = 409, description = "Trust Center hidden or request ID reused", body = ApiError)
    )
)]
pub async fn publish(
    State(state): State<AppState>,
    headers: HeaderMap,
    mailer: Option<Extension<Mailer>>,
    payload: Result<Json<PublishTrustCenterUpdate>, JsonRejection>,
) -> Result<(StatusCode, Json<TrustCenterUpdateResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_actor(&member, &input.workspace_id, &input.member_id)?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let title = crate::validation::single_line_text(&input.title, TITLE_MAX).ok_or_else(invalid)?;
    let body = multiline_text(&input.body, 4000, ErrorCode::InvalidRequest)?;
    let workspace = &member.workspace_id;
    if !is_visible(&mut tx, workspace).await? {
        return Err(conflict(ErrorCode::Conflict));
    }
    let created: Option<i64> = sqlx::query_scalar(
        "INSERT INTO trust_center_updates (workspace_id, published_by_member_id, request_id, title, body)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (workspace_id, request_id) DO NOTHING RETURNING id",
    )
    .bind(workspace)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(&title)
    .bind(&body)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let update = sqlx::query_as(
        "SELECT id::text, title, body, published_at FROM trust_center_updates
         WHERE workspace_id = $1 AND request_id = $2 AND published_by_member_id = $3
           AND title = $4 AND body = $5",
    )
    .bind(workspace)
    .bind(&input.request_id)
    .bind(&member.member_id)
    .bind(title)
    .bind(body)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
    let status = if let Some(id) = created {
        access::event(
            &mut tx,
            workspace,
            &member.member_id,
            "trust_center_update_published",
            None,
        )
        .await
        .map_err(errors::database_unavailable)?;
        if mailer.is_some() {
            sqlx::query(
                "INSERT INTO trust_center_mail (workspace_id, subscriber_id, update_id)
                 SELECT workspace_id, id, $2 FROM trust_center_subscribers
                 WHERE workspace_id = $1 AND confirmed_at IS NOT NULL FOR KEY SHARE",
            )
            .bind(workspace)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
        }
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(TrustCenterUpdateResponse {
            access: member,
            update,
        }),
    ))
}
