use super::*;

#[derive(Serialize, Deserialize, PartialEq, sqlx::FromRow, ToSchema)]
pub struct MessageTemplate {
    title: String,
    message: String,
}

#[derive(Deserialize, ToSchema)]
pub struct CreateMessageTemplate {
    #[serde(flatten)]
    binding: FindingRequestBinding,
    #[serde(flatten)]
    template: MessageTemplate,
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
        "SELECT title, message FROM finding_message_templates WHERE workspace_id = $1 ORDER BY title",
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
        (status = 409, description = "Request ID reused", body = ApiError)
    )
)]
pub async fn create_template(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateMessageTemplate>, JsonRejection>,
) -> Result<(StatusCode, Json<MessageTemplate>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let template = MessageTemplate {
        title: crate::validation::single_line_text(&input.template.title, TITLE_MAX)
            .ok_or_else(invalid)?,
        message: crate::validation::multiline_text(
            &input.template.message,
            1000,
            ErrorCode::InvalidRequest,
        )?,
    };
    let inserted = sqlx::query(
        "INSERT INTO finding_message_templates (workspace_id, created_by_member_id, request_id, title, message)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.binding.request_id)
    .bind(&template.title)
    .bind(&template.message)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;
    let status = if inserted.rows_affected() == 1 {
        StatusCode::CREATED
    } else {
        let previous = sqlx::query_as::<_, MessageTemplate>(
            "SELECT title, message FROM finding_message_templates
             WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
        )
        .bind(&member.workspace_id)
        .bind(&member.member_id)
        .bind(&input.binding.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_unavailable)?
        .ok_or_else(invalid)?;
        if previous != template {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    };
    tx.commit().await.map_err(database_unavailable)?;
    Ok((status, Json(template)))
}
