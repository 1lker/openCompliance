//! The control review action. It lives here because a "needs work" review opens a remediation task
//! through [`store::open`]; the review itself is recorded by the control register.

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use serde::Deserialize;
use utoipa::ToSchema;

use super::{Severity, SourceKind, store, store_error};
use crate::{
    ApiError, AppError, AppState, access,
    config::DueSoonWindow,
    control_register::reviews::{
        self, ControlReviewInput, ControlReviewOutcome, ControlReviewResponse,
    },
    errors, valid_id,
    validation::positive_id,
};

/// The remediation task a "needs work" review opens.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ControlReviewRemediation {
    /// An operator in the same workspace.
    owner_member_id: String,
    /// How urgent the work is; the task is due on the severity's default date.
    severity: Severity,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RecordControlReview {
    #[serde(flatten)]
    review: ControlReviewInput,
    /// For "needs work" only: the remediation task the review opens.
    #[serde(default)]
    remediation: Option<ControlReviewRemediation>,
}

#[utoipa::path(
    post, path = "/api/controls/{id}/reviews", operation_id = "recordControlReview",
    params(("id" = String, Path, description = "Control ID")),
    request_body = RecordControlReview,
    responses(
        (status = 200, description = "Original review for an exact retry", body = ControlReviewResponse),
        (status = 201, description = "Review recorded, with the revision or remediation task its outcome made", body = ControlReviewResponse),
        (status = 400, description = "Invalid review, definition or remediation", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or operator role refused", body = ApiError),
        (status = 404, description = "Control or the requested operator owner unavailable in this scope", body = ApiError),
        (status = 409, description = "Reviewed revision is stale, the outcome does not apply, the request ID belongs to a different review, or a next review date was given for a control that has a review interval", body = ApiError),
        (status = 500, description = "Review could not be recorded", body = ApiError)
    )
)]
pub async fn record(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<RecordControlReview>, JsonRejection>,
) -> Result<(StatusCode, Json<ControlReviewResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(mut input) = payload.map_err(|_| errors::invalid())?;
    let needs_work = input.review.outcome() == ControlReviewOutcome::NeedsWork;
    match &input.remediation {
        Some(remediation) if needs_work && valid_id(&remediation.owner_member_id) => {}
        None if !needs_work => {}
        _ => return Err(errors::invalid()),
    }
    let recorded = reviews::record(&mut tx, &member, id, &mut input.review).await?;
    if let Some(remediation) = input.remediation {
        store::open(
            &mut tx,
            &member,
            store::Opening {
                request_id: input.review.request_id().to_owned(),
                source_kind: SourceKind::ControlReview,
                source_id: recorded.review_id.to_string(),
                owner_member_id: remediation.owner_member_id,
                severity: Some(remediation.severity),
                due_on: None,
                due_reason: None,
                expected_owner_member_id: None,
                automatic: false,
            },
            None,
        )
        .await
        .map_err(store_error)?;
    }
    let status = if recorded.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let response = reviews::response(&mut tx, member, id, recorded.review_id, window).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((status, Json(response)))
}
