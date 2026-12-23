//! Keeping several accounts of a review at once, all or none.

use std::collections::HashSet;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::Deserialize;
use utoipa::ToSchema;

use super::{AccessReviewDetail, bound_to_session, lock_open_review, read_detail, reviewer_scope};
use crate::{ApiError, AppError, AppState, ErrorCode, access, errors, validation};

/// The most accounts one call keeps; their IDs fit the route's body limit.
const KEEP_ACCOUNTS_MAX: usize = 1000;

/// Keeps the access of several undecided accounts.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeepAccessAccounts {
    pub workspace_id: String,
    pub member_id: String,
    /// Each account once, at most 1,000.
    #[schema(min_items = 1, max_items = 1000)]
    pub account_ids: Vec<String>,
}

#[utoipa::path(
    post,
    path = "/api/access-reviews/{id}/decisions/keep",
    operation_id = "keepAccessReviewAccounts",
    params(("id" = String, Path, description = "Access review ID")),
    request_body = KeepAccessAccounts,
    responses(
        (status = 200, description = "Every account is kept; the review as it stands now", body = AccessReviewDetail),
        (status = 400, description = "No account, more than 1,000, or an account named twice", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "One is the viewer's own account (access_review_own_account), or the session does not match; nothing is kept", body = ApiError),
        (status = 404, description = "Access review or an account unavailable in this scope; nothing is kept", body = ApiError),
        (status = 409, description = "The review is signed off (access_review_completed), or an account is already decided (access_review_account_decided); nothing is kept", body = ApiError),
        (status = 500, description = "Decisions could not be stored", body = ApiError)
    )
)]
pub async fn keep(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<KeepAccessAccounts>, JsonRejection>,
) -> Result<Json<AccessReviewDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    if input.account_ids.is_empty() || input.account_ids.len() > KEEP_ACCOUNTS_MAX {
        return Err(errors::invalid());
    }
    let accounts = input
        .account_ids
        .iter()
        .map(|account| validation::positive_id(account))
        .collect::<Result<Vec<i64>, _>>()?;
    if accounts.iter().collect::<HashSet<_>>().len() != accounts.len() {
        return Err(errors::invalid());
    }
    lock_open_review(&mut tx, &member, id).await?;
    let found: Vec<(bool, bool)> = sqlx::query_as(
        "SELECT (account.member_id IS NOT DISTINCT FROM $4 OR $4 = ANY(account.linked_members)),
                account.decision IS NOT NULL
         FROM access_review_accounts account
         JOIN access_reviews review
           ON (review.workspace_id, review.id) = (account.workspace_id, account.review_id)
         WHERE account.workspace_id = $1 AND account.review_id = $2 AND account.id = ANY($3)
           AND ($5::text IS NULL
                OR COALESCE(account.reviewer_member_id, review.reviewer_member_id) = $5)
         ORDER BY account.id
         FOR UPDATE OF account",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&accounts)
    .bind(&member.member_id)
    .bind(reviewer_scope(&member))
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    if found.len() != accounts.len() {
        return Err(errors::not_found());
    }
    if found.iter().any(|(own, _)| *own) {
        return Err(errors::forbidden(ErrorCode::AccessReviewOwnAccount));
    }
    if found.iter().any(|(_, decided)| *decided) {
        return Err(errors::conflict(ErrorCode::AccessReviewAccountDecided));
    }
    sqlx::query(
        "UPDATE access_review_accounts
         SET decision = 'keep', reason = NULL, decided_by_member_id = $4,
             decided_at = statement_timestamp()
         WHERE workspace_id = $1 AND review_id = $2 AND id = ANY($3)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&accounts)
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let detail = read_detail(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}
