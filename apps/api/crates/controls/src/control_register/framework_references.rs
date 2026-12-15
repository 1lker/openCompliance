use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{
    ControlActivity, ControlQuery, PAGE_SIZE, record_activity,
    retirement::{require_active_control, require_not_retired},
    revisions::{current_revision, require_control},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, forbidden, invalid, not_found},
    validation::positive_id,
};

const FIELDS: &str = "id::text AS id, control_revision, framework, edition, reference_code, mapped_at, mapped_by_member_id";

#[derive(Clone, Copy, Deserialize, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "control_framework", rename_all = "snake_case")]
pub(crate) enum Framework {
    Soc2,
    Iso27001,
    NistCsf,
    CisControls,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttachFrameworkReference {
    workspace_id: String,
    member_id: String,
    expected_revision: i32,
    framework: Framework,
    /// Operator-supplied edition identifier, stored in lowercase.
    #[schema(
        min_length = 1,
        max_length = 32,
        pattern = "^[A-Za-z0-9]+([._-][A-Za-z0-9]+)*$"
    )]
    edition: String,
    /// Citation identifier within the edition, stored in uppercase.
    #[schema(
        min_length = 1,
        max_length = 64,
        pattern = "^[A-Za-z0-9]+([._-][A-Za-z0-9]+)*$"
    )]
    reference_code: String,
}

impl AttachFrameworkReference {
    fn normalize(&mut self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(forbidden(ErrorCode::SessionBindingMismatch));
        }
        if self.expected_revision < 1
            || !valid_identifier(&self.edition, 32)
            || !valid_identifier(&self.reference_code, 64)
        {
            return Err(invalid());
        }
        self.edition.make_ascii_lowercase();
        self.reference_code.make_ascii_uppercase();
        Ok(())
    }
}

fn valid_identifier(value: &str, max_length: usize) -> bool {
    value.len() <= max_length
        && value.split(['.', '_', '-']).all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|character| character.is_ascii_alphanumeric())
        })
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct FrameworkReference {
    id: String,
    control_revision: i32,
    framework: Framework,
    edition: String,
    reference_code: String,
    mapped_at: DateTime<Utc>,
    mapped_by_member_id: String,
}

#[derive(Serialize, ToSchema)]
pub struct FrameworkReferenceResponse {
    access: Member,
    reference: FrameworkReference,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkReferencePage {
    access: Member,
    references: Vec<FrameworkReference>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/controls/{id}/framework-references", operation_id = "listControlFrameworkReferences",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 citation references across control revisions, newest first", body = FrameworkReferencePage),
        (status = 400, description = "Invalid control ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Framework references could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<FrameworkReferencePage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let mut references = sqlx::query_as::<_, FrameworkReference>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM control_framework_references
         WHERE workspace_id=$1 AND control_id=$2 AND ($3::bigint IS NULL OR control_framework_references.id < $3)
         ORDER BY control_framework_references.id DESC LIMIT $4"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if references.len() > PAGE_SIZE {
        references.truncate(PAGE_SIZE);
        references.last().map(|reference| reference.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(FrameworkReferencePage {
        access: member,
        references,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/controls/{id}/framework-references", operation_id = "attachControlFrameworkReference",
    params(("id" = String, Path, description = "Control ID")), request_body = AttachFrameworkReference,
    responses(
        (status = 200, description = "The canonical reference already exists on the requested revision", body = FrameworkReferenceResponse),
        (status = 201, description = "Citation recorded on the current control revision", body = FrameworkReferenceResponse),
        (status = 400, description = "Invalid control, framework edition or reference code", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 409, description = "The current control revision changed", body = ApiError),
        (status = 500, description = "The reference could not be stored", body = ApiError)
    )
)]
pub async fn attach(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AttachFrameworkReference>, JsonRejection>,
) -> Result<(StatusCode, Json<FrameworkReferenceResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| invalid())?;
    input.normalize(&member)?;
    require_control(&mut tx, &member, id, true).await?;
    require_not_retired(&mut tx, &member, id).await?;

    let existing = sqlx::query_as::<_, FrameworkReference>(sqlx::AssertSqlSafe(format!(
        "SELECT {FIELDS} FROM control_framework_references
         WHERE workspace_id=$1 AND control_id=$2 AND control_revision=$3
           AND framework=$4 AND edition=$5 AND reference_code=$6"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(input.expected_revision)
    .bind(input.framework)
    .bind(&input.edition)
    .bind(&input.reference_code)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let (status, reference) = if let Some(reference) = existing {
        (StatusCode::OK, reference)
    } else {
        if current_revision(&mut tx, &member, id).await? != input.expected_revision {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        let reference = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "INSERT INTO control_framework_references
                (workspace_id,control_id,control_revision,framework,edition,reference_code,mapped_by_member_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING {FIELDS}"
        )))
        .bind(&member.workspace_id)
        .bind(id)
        .bind(input.expected_revision)
        .bind(input.framework)
        .bind(&input.edition)
        .bind(&input.reference_code)
        .bind(&member.member_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        (StatusCode::CREATED, reference)
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(FrameworkReferenceResponse {
            access: member,
            reference,
        }),
    ))
}

#[utoipa::path(
    delete, path = "/api/controls/{id}/framework-references/{reference_id}",
    operation_id = "removeControlFrameworkReference",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("reference_id" = String, Path, description = "External framework reference ID")
    ),
    responses(
        (status = 200, description = "External framework reference removed from the control", body = FrameworkReferenceResponse),
        (status = 400, description = "Invalid control or reference ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Control or external reference unavailable in this scope", body = ApiError),
        (status = 409, description = "Control is retired", body = ApiError),
        (status = 500, description = "The reference could not be removed", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    Path((id, reference_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<FrameworkReferenceResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let reference_id = positive_id(&reference_id)?;
    require_active_control(&mut tx, &member, id).await?;
    let reference = sqlx::query_as::<_, FrameworkReference>(sqlx::AssertSqlSafe(format!(
        "DELETE FROM control_framework_references
         WHERE workspace_id = $1 AND control_id = $2 AND id = $3
         RETURNING {FIELDS}"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(reference_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let revision = current_revision(&mut tx, &member, id).await?;
    record_activity(
        &mut tx,
        &member,
        id,
        revision,
        ControlActivity::FrameworkRequirementUnmapped,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(FrameworkReferenceResponse {
        access: member,
        reference,
    }))
}
