//! The workspace's GDPR role (`PUT /api/gdpr/profile`): controller, processor or both, the data
//! protection officer and the representative in the Union where there is one, and the lead
//! supervisory authority. The GDPR overview reads it and, for a processor-only workspace, hides the
//! obligations only a controller has. No row means nothing is recorded yet.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    access::Member,
    errors::{self, invalid},
    limits::{TEXT_MAX, TITLE_MAX},
    people::{PersonRef, person_sql},
    validation::single_line_text,
};

/// Whether the organisation acts as a controller, a processor, or both (GDPR Articles 4(7), 4(8)).
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "gdpr_workspace_role", rename_all = "snake_case")]
pub enum GdprWorkspaceRole {
    Controller,
    Processor,
    ControllerAndProcessor,
}

impl GdprWorkspaceRole {
    /// True when the organisation decides the purposes of some processing itself.
    pub fn is_controller(self) -> bool {
        !matches!(self, Self::Processor)
    }
}

#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GdprProfile {
    pub role: GdprWorkspaceRole,
    /// The data protection officer's name and contact, when one is designated (Article 37).
    #[schema(required = true)]
    pub dpo_contact: Option<String>,
    /// The representative in the Union, when one is designated (Article 27).
    #[schema(required = true)]
    pub representative_contact: Option<String>,
    /// The lead supervisory authority (Article 56), when known.
    #[schema(required = true)]
    pub lead_supervisory_authority: Option<String>,
    #[sqlx(json)]
    pub updated_by: PersonRef,
    pub updated_at: DateTime<Utc>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateGdprProfile {
    pub workspace_id: String,
    pub member_id: String,
    pub role: GdprWorkspaceRole,
    #[serde(default)]
    pub dpo_contact: Option<String>,
    #[serde(default)]
    pub representative_contact: Option<String>,
    #[serde(default)]
    pub lead_supervisory_authority: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct GdprProfileResponse {
    pub access: Member,
    pub profile: GdprProfile,
}

/// Body limit for the profile: three texts of at most 2,000 characters in UTF-8, with room.
pub const PROFILE_BODY_LIMIT: usize = 32 * 1024;

fn optional_line(value: Option<&str>, maximum: usize) -> Result<Option<String>, AppError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(value) => single_line_text(value, maximum)
            .map(Some)
            .ok_or_else(invalid),
    }
}

/// Reads the workspace's GDPR role, or `None` when nothing is recorded.
pub async fn read(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Option<GdprProfile>, AppError> {
    sqlx::query_as::<_, GdprProfile>(concat!(
        "SELECT p.role, p.dpo_contact, p.representative_contact, p.lead_supervisory_authority, ",
        person_sql!("p.workspace_id", "p.updated_by_member_id"),
        " AS updated_by, p.updated_at
         FROM gdpr_workspace_profiles p
         WHERE p.workspace_id = $1"
    ))
    .bind(workspace_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    put,
    path = "/api/gdpr/profile",
    operation_id = "updateGdprProfile",
    request_body = UpdateGdprProfile,
    responses(
        (status = 200, description = "The workspace's GDPR role was recorded", body = GdprProfileResponse),
        (status = 400, description = "Invalid role or text", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Another workspace", body = ApiError),
        (status = 500, description = "The GDPR role could not be recorded", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<UpdateGdprProfile>, JsonRejection>,
) -> Result<Json<GdprProfileResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    crate::data_subject_requests::types::bind_actor(
        &member,
        &input.workspace_id,
        &input.member_id,
    )?;
    let dpo_contact = optional_line(input.dpo_contact.as_deref(), TEXT_MAX)?;
    let representative_contact = optional_line(input.representative_contact.as_deref(), TEXT_MAX)?;
    let lead_supervisory_authority =
        optional_line(input.lead_supervisory_authority.as_deref(), TITLE_MAX)?;

    sqlx::query(
        "INSERT INTO gdpr_workspace_profiles
             (workspace_id, role, dpo_contact, representative_contact, lead_supervisory_authority,
              updated_by_member_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (workspace_id) DO UPDATE
         SET role = EXCLUDED.role,
             dpo_contact = EXCLUDED.dpo_contact,
             representative_contact = EXCLUDED.representative_contact,
             lead_supervisory_authority = EXCLUDED.lead_supervisory_authority,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(input.role)
    .bind(dpo_contact)
    .bind(representative_contact)
    .bind(lead_supervisory_authority)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    access::event(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        "gdpr_profile_updated",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    let profile = read(&mut tx, &member.workspace_id)
        .await?
        .ok_or_else(|| AppError::internal(ErrorCode::AccessUnavailable))?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(GdprProfileResponse {
        access: member,
        profile,
    }))
}
