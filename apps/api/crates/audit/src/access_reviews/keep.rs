//! Deciding several accounts of a review at once, all or none.

use std::collections::HashSet;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::Deserialize;
use sqlx::{Postgres, Transaction};
use utoipa::ToSchema;

use super::{
    AccessDecision, AccessReviewDetail, TEXT_MAX, bound_to_session, departures, lock_open_review,
    read_detail, reviewer_scope, work,
};
use crate::{ApiError, AppError, AppState, ErrorCode, access, access::Member, errors, validation};

/// The most accounts one call decides; their IDs fit the routes' body limit.
const DECIDE_ACCOUNTS_MAX: usize = 1000;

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

/// One decision, with one reason, for several undecided accounts. Changes and revocations require a reason.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecideAccessAccounts {
    pub workspace_id: String,
    pub member_id: String,
    /// Each account once, at most 1,000.
    #[schema(min_items = 1, max_items = 1000)]
    pub account_ids: Vec<String>,
    pub decision: AccessDecision,
    #[serde(default)]
    #[schema(required = false)]
    pub reason: Option<String>,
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
        (status = 409, description = "The review is signed off (access_review_completed), an account is already decided (access_review_account_decided), or one of several to keep belongs to somebody who left (access_review_person_left) or one is marked as leaving (revision_changed); nothing is kept", body = ApiError),
        (status = 500, description = "Decisions could not be stored", body = ApiError)
    )
)]
pub async fn keep(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<KeepAccessAccounts>, JsonRejection>,
) -> Result<Json<AccessReviewDetail>, AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    decide_undecided(
        tx,
        &member,
        id,
        &input.account_ids,
        AccessDecision::Keep,
        None,
    )
    .await
}

#[utoipa::path(
    post,
    path = "/api/access-reviews/{id}/decisions/several",
    operation_id = "decideAccessReviewAccounts",
    description = "Records one decision and one reason on several undecided accounts, all or none; each account keeps them as its own. \
        The web app offers this only for accounts without a warning. The server refuses an account marked as left or leaving, which is decided on its own; it judges no other risk.",
    params(("id" = String, Path, description = "Access review ID")),
    request_body = DecideAccessAccounts,
    responses(
        (status = 200, description = "Every account is decided; the review as it stands now", body = AccessReviewDetail),
        (status = 400, description = "No account, more than 1,000, an account named twice, or a change or revoke without a reason", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "One is the viewer's own account (access_review_own_account), or the session does not match; nothing is decided", body = ApiError),
        (status = 404, description = "Access review or an account unavailable in this scope; nothing is decided", body = ApiError),
        (status = 409, description = "The review is signed off (access_review_completed), an account is already decided (access_review_account_decided), or one of several to keep belongs to somebody who left (access_review_person_left) or one is marked as left or leaving (revision_changed); nothing is decided", body = ApiError),
        (status = 500, description = "Decisions could not be stored", body = ApiError)
    )
)]
pub async fn several(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<DecideAccessAccounts>, JsonRejection>,
) -> Result<Json<AccessReviewDetail>, AppError> {
    let (tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let id = validation::positive_id(&id)?;
    bound_to_session(&input.workspace_id, &input.member_id, &member)?;
    let reason = validation::optional_text(input.reason.as_deref(), TEXT_MAX)?;
    if input.decision != AccessDecision::Keep && reason.is_none() {
        return Err(errors::invalid());
    }
    decide_undecided(tx, &member, id, &input.account_ids, input.decision, reason).await
}

/// Records the same decision on every account named, or on none when one of them can't take it.
async fn decide_undecided(
    mut tx: Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
    account_ids: &[String],
    decision: AccessDecision,
    reason: Option<String>,
) -> Result<Json<AccessReviewDetail>, AppError> {
    if account_ids.is_empty() || account_ids.len() > DECIDE_ACCOUNTS_MAX {
        return Err(errors::invalid());
    }
    let accounts = account_ids
        .iter()
        .map(|account| validation::positive_id(account))
        .collect::<Result<Vec<i64>, _>>()?;
    if accounts.iter().collect::<HashSet<_>>().len() != accounts.len() {
        return Err(errors::invalid());
    }
    lock_open_review(&mut tx, member, id).await?;
    // An account that needs a second person counts as undecided for everybody but who decided it.
    let again = work::read_decide_again(&mut tx, &member.workspace_id, id)
        .await
        .map_err(errors::database_unavailable)?;
    let found: Vec<(bool, bool)> = sqlx::query_as(
        "SELECT (account.member_id IS NOT DISTINCT FROM $4 OR $4 = ANY(account.linked_members)),
                account.decision IS NOT NULL
                    AND (account.decided_by_member_id = $4 OR account.id <> ALL($6))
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
    .bind(reviewer_scope(member))
    .bind(&again)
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
    let departures = departures::read(&mut tx, member, id)
        .await
        .map_err(errors::database_unavailable)?;
    if decision == AccessDecision::Keep
        && accounts.len() > 1
        && accounts
            .iter()
            .any(|account| departures.gone(&account.to_string()))
    {
        return Err(errors::conflict(ErrorCode::AccessReviewPersonLeft));
    }
    // Nobody says here which marks they read, so an account that has one is decided on its own.
    if accounts
        .iter()
        .any(|account| !departures.is_shown(&account.to_string(), None))
    {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    // A mark that an account decided again had before stays with that earlier decision.
    sqlx::query(
        "UPDATE access_review_accounts account
         SET decision = $5, reason = $6, decided_by_member_id = $4,
             decided_at = statement_timestamp(), departure_state = NULL,
             departure_last_day = NULL, departure_hr_only = NULL, departure_hr_active = NULL
         WHERE account.workspace_id = $1 AND account.review_id = $2 AND account.id = ANY($3)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&accounts)
    .bind(&member.member_id)
    .bind(decision)
    .bind(&reason)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let detail = read_detail(&mut tx, member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}
