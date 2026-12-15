use super::*;

#[derive(Serialize, sqlx::FromRow, ToSchema)]
pub struct MessageTemplate {
    id: String,
    revision: i32,
    title: String,
    message: String,
}

#[derive(Deserialize, ToSchema)]
pub struct CreateMessageTemplate {
    #[serde(flatten)]
    binding: FindingRequestBinding,
    title: String,
    message: String,
}

impl CreateMessageTemplate {
    fn validate(&mut self, member: &Member) -> Result<(), AppError> {
        self.binding.authorize(member)?;
        self.title =
            crate::validation::single_line_text(&self.title, TITLE_MAX).ok_or_else(invalid)?;
        self.message = crate::validation::multiline_text(
            &self.message,
            crate::limits::REVIEW_MESSAGE_MAX,
            ErrorCode::InvalidRequest,
        )?;
        Ok(())
    }
}

#[derive(Deserialize, ToSchema)]
pub struct UpdateMessageTemplate {
    #[serde(flatten)]
    template: CreateMessageTemplate,
    revision: i32,
}

#[derive(Deserialize, ToSchema)]
pub struct DeleteMessageTemplate {
    #[serde(flatten)]
    binding: FindingRequestBinding,
    revision: i32,
}

#[utoipa::path(
    get, path = "/api/external-findings/message-templates", operation_id = "listFindingMessageTemplates",
    responses((status = 200, description = "Workspace reply templates", body = [MessageTemplate]))
)]
pub async fn list_templates(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<MessageTemplate>>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let rows = sqlx::query_as::<_, MessageTemplate>(
        "SELECT id, revision, title, message FROM finding_message_templates
         WHERE workspace_id = $1 AND title IS NOT NULL ORDER BY title",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(rows))
}

#[utoipa::path(
    post, path = "/api/external-findings/message-templates", operation_id = "createFindingMessageTemplate",
    request_body = CreateMessageTemplate,
    responses(
        (status = 201, description = "Saved workspace reply", body = MessageTemplate),
        (status = 200, description = "Previously saved reply", body = MessageTemplate),
        (status = 400, description = "Invalid template or duplicate title", body = ApiError),
        (status = 409, description = "Request ID reused or template changed", body = ApiError)
    )
)]
pub async fn create_template(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateMessageTemplate>, JsonRejection>,
) -> Result<(StatusCode, Json<MessageTemplate>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.validate(&member)?;
    let inserted = sqlx::query_as::<_, MessageTemplate>(
        "INSERT INTO finding_message_templates (workspace_id, created_by_member_id, request_id, title, message)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING RETURNING id, revision, title, message",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .bind(&input.title)
    .bind(&input.message)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_input)?;
    let response = if let Some(saved) = inserted {
        event(&mut tx, &member, "finding_template_created", None).await?;
        (StatusCode::CREATED, Json(saved))
    } else {
        let previous = sqlx::query_as::<_, MessageTemplate>(
            "SELECT id, revision, COALESCE(title, '') AS title, COALESCE(message, '') AS message
             FROM finding_message_templates WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.binding.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_unavailable)?
        .ok_or_else(invalid)?;
        if previous.revision != 1
            || previous.title != input.title
            || previous.message != input.message
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        (StatusCode::OK, Json(previous))
    };
    tx.commit().await.map_err(database_unavailable)?;
    Ok(response)
}

async fn lock_template(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
    revision: i32,
) -> Result<(), AppError> {
    if !valid_id(id) {
        return Err(not_found());
    }
    let current: i32 = sqlx::query_scalar(
        "SELECT revision FROM finding_message_templates
         WHERE workspace_id = $1 AND id = $2 AND title IS NOT NULL FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)?;
    if current != revision {
        return Err(conflict(ErrorCode::StaleRevision));
    }
    Ok(())
}

#[utoipa::path(
    put, path = "/api/external-findings/message-templates/{id}", operation_id = "updateFindingMessageTemplate",
    params(("id" = String, Path)), request_body = UpdateMessageTemplate,
    responses(
        (status = 200, description = "Updated workspace reply", body = MessageTemplate),
        (status = 400, description = "Invalid template or duplicate title", body = ApiError),
        (status = 404, description = "Template not found", body = ApiError),
        (status = 409, description = "Template changed", body = ApiError)
    )
)]
pub async fn update_template(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<UpdateMessageTemplate>, JsonRejection>,
) -> Result<Json<MessageTemplate>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.template.validate(&member)?;
    lock_template(&mut tx, &member, &id, input.revision).await?;
    let saved = sqlx::query_as::<_, MessageTemplate>(
        "UPDATE finding_message_templates SET title = $3, message = $4, revision = revision + 1
         WHERE workspace_id = $1 AND id = $2 RETURNING id, revision, title, message",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(input.template.title)
    .bind(input.template.message)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| {
        if error
            .as_database_error()
            .is_some_and(|e| e.is_unique_violation())
        {
            invalid()
        } else {
            database_input(error)
        }
    })?;
    event(&mut tx, &member, "finding_template_updated", None).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(saved))
}

#[utoipa::path(
    delete, path = "/api/external-findings/message-templates/{id}", operation_id = "deleteFindingMessageTemplate",
    params(("id" = String, Path)), request_body = DeleteMessageTemplate,
    responses(
        (status = 204, description = "Deleted workspace reply"),
        (status = 404, description = "Template not found", body = ApiError),
        (status = 409, description = "Template changed", body = ApiError)
    )
)]
pub async fn delete_template(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<DeleteMessageTemplate>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    lock_template(&mut tx, &member, &id, input.revision).await?;
    sqlx::query(
        "UPDATE finding_message_templates SET title = NULL, message = NULL, revision = revision + 1
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    event(&mut tx, &member, "finding_template_deleted", None).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}
