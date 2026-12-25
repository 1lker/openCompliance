//! Public intake uses the same deadline, audit and retention paths as the private register.
//! Only the restricted requester record may contain the visitor's address and free text.

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::StatusCode,
};
use serde::Deserialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    AppError, AppState, ErrorCode,
    data_subject_requests::{
        DsrIntakeChannel, DsrProcessingRole, DsrRequesterType, DsrRightType, DsrVerificationStatus,
        RequesterDetailsInput, store, types,
    },
    errors::{self, invalid, not_found},
    people::PersonRef,
    route_guard::PRIVACY,
    valid_id,
    validation::{multiline_text, valid_mailbox},
};

/// The colon keeps this actor outside the namespace of real member IDs.
pub const TRUST_CENTER_ACTOR: &str = "system:trust-center";

/// The Trust Center is neither the operator assigned to the request nor a former member.
pub fn identify_actor(person: &mut PersonRef) {
    if person.id == TRUST_CENTER_ACTOR {
        person.display_name = super::DEFAULT_TITLE.to_owned();
        person.active = None;
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreatePrivacyRequest {
    /// A new client-generated ID for this submission, reused only on retry.
    request_id: String,
    email: String,
    request_type: DsrRightType,
    /// Message for privacy staff, up to 2,000 characters.
    details: String,
}

/// Both the public page and the write require an explicit opt-in and an eligible assignee.
/// An absent settings row keeps intake closed, even in workspaces with a privacy holder.
/// The register rechecks their permission under a row lock before inserting the request.
async fn owner(connection: &mut PgConnection, slug: &str) -> Result<Option<String>, AppError> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT m.member_id FROM workspace_members m
         JOIN trust_center_settings s ON s.workspace_id = m.workspace_id
         WHERE m.workspace_id = $1 AND s.public_visible AND s.privacy_requests_enabled AND {}
         ORDER BY m.member_id LIMIT 1",
        PRIVACY.member_sql("m")
    )))
    .bind(slug)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(super) async fn available(connection: &mut PgConnection, slug: &str) -> Result<bool, AppError> {
    Ok(owner(connection, slug).await?.is_some())
}

#[utoipa::path(
    post, path = "/api/public/trust-center/{slug}/privacy-requests",
    operation_id = "requestTrustCenterPrivacy",
    params(("slug" = String, Path, description = "Trust Center workspace slug")),
    request_body = CreatePrivacyRequest,
    responses(
        (status = 201, description = "Privacy request received, pending identity verification"),
        (status = 200, description = "This submission was already received"),
        (status = 400, description = "Invalid privacy request", body = crate::ApiError),
        (status = 404, description = "Privacy intake unavailable", body = crate::ApiError),
        (status = 409, description = "Submission ID reused with different content", body = crate::ApiError),
        (status = 429, description = "Too many requests wait for an identity check, arrived at this workspace in the last hour, or came from this address in the last hour or day", body = crate::ApiError),
        (status = 500, description = "Privacy request could not be saved", body = crate::ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    visitor: super::Visitor,
    payload: Result<Json<CreatePrivacyRequest>, JsonRejection>,
) -> Result<StatusCode, AppError> {
    let mut tx = super::public_intake(&state, &slug).await?;
    let owner_member_id = owner(&mut tx, &slug).await?.ok_or_else(not_found)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let email = valid_mailbox(&input.email).ok_or_else(invalid)?;
    let details = multiline_text(
        &input.details,
        types::IDENTIFYING_NOTES_MAX,
        ErrorCode::InvalidRequest,
    )?;
    // Only the submitted fields participate in replay detection. The date and eligible
    // assignee can change between a successful submission and a retry.
    let request_digest = types::request_digest(&(&email, &details, input.request_type))?;
    super::limit_intake(&mut tx, &slug, super::IntakeForm::Privacy, &visitor).await?;
    // Serialized by the counter's row above. A request someone began to verify no longer counts.
    let waiting: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM data_subject_requests
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND closed_at IS NULL
           AND identity_verification_status = 'pending' AND request_id <> $3",
    )
    .bind(&slug)
    .bind(TRUST_CENTER_ACTOR)
    .bind(&input.request_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if waiting >= super::access_requests::MAX_PENDING_REQUESTS {
        return Err(AppError::too_many_requests(ErrorCode::RateLimited));
    }
    let received_on = store::today_utc(&mut tx).await?;
    let (status, _) = store::create(
        &mut tx,
        store::Intake::TrustCenter(&slug),
        store::CreateParams {
            request_id: input.request_id,
            request_digest,
            requester_ref: None,
            received_on,
            intake_channel: DsrIntakeChannel::WebForm,
            processing_role: DsrProcessingRole::Controller,
            requester_type: DsrRequesterType::Other,
            request_types: vec![input.request_type],
            summary: super::DEFAULT_TITLE.to_owned(),
            owner_member_id,
            identity_verification_status: DsrVerificationStatus::Pending,
            identity_verification_method: None,
            affected_system_ids: Vec::new(),
            requester_details: Some(RequesterDetailsInput {
                contact_email: Some(email),
                identifying_notes: Some(details),
                ..Default::default()
            }),
        },
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(status)
}
