use axum::{
    Json,
    extract::{Path, Query, State, rejection::QueryRejection},
    http::HeaderMap,
};

pub mod constants;
pub mod coverage;
mod mutations;
mod queries;
pub mod readiness;
pub mod retest;
mod types;
pub mod undecidable;

pub use mutations::{__path_decide, __path_propose, __path_withdraw, decide, propose, withdraw};
pub use queries::{on_revision, owns_control};
pub use types::{
    CheckException, DecideException, EXCEPTION_STATE, EarlierExceptionPage, EarlierQuery,
    ExceptionQuery, ExceptionResponse, ProposeException, WithdrawException, of_subject,
};

pub(crate) use queries::refused;
pub(crate) use types::{ExceptionState, exception_state_sql};

use constants::EXCEPTION_MAX_MONTHS;
use mutations::validate;
use queries::{
    by_revision, current_eligible, earlier_page, eligible, newest_of_subject, refusal,
    require_current, respond,
};
use types::{EXCEPTION_SELECT, ExceptionDecisionKind, ExpiryBounds};

use super::{
    ReviewErrorBody, authorize, database_error, evidence_revision, store as reviews, store_error,
    valid_revision,
};
use crate::{
    AppError, AppState,
    errors::{invalid, not_found},
    people,
    validation::positive_id,
};

#[utoipa::path(
    get, path = "/api/checks/{id}/exceptions", operation_id = "getCheckRevisionException",
    params(("id" = String, Path, description = "Workspace check ID"),
           ("evidenceRevisionDigest" = String, Query, description = "Exact evidence revision digest")),
    responses(
        (status = 200, description = "Eligibility and the saved exception for the selected revision", body = ExceptionResponse),
        (status = 400, description = "Invalid evidence revision", body = ReviewErrorBody),
        (status = 401, description = "Sign-in required", body = ReviewErrorBody),
        (status = 404, description = "Check or revision unavailable in scope", body = ReviewErrorBody),
        (status = 500, description = "Exception unavailable", body = ReviewErrorBody)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ExceptionQuery>, QueryRejection>,
) -> Result<Json<ExceptionResponse>, AppError> {
    let (mut tx, member) = authorize(&state, &headers, &id, false).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let digest = query.evidence_revision_digest;
    if !valid_revision(&digest) {
        return Err(invalid());
    }
    let exception = by_revision(&mut tx, &member, &id, &digest).await?;
    let (current, past_deciding) = if exception.is_some() {
        reviews::receipt(&mut tx, &member, &id, &digest)
            .await
            .map_err(store_error)?;
        let verdict = require_current(&state, &mut tx, &member.workspace_id, &id, &digest).await;
        (verdict.is_ok(), verdict.as_ref().is_err_and(refused))
    } else {
        let revision = evidence_revision(&state, &mut tx, &member, &id).await?;
        if revision.digest != digest {
            return Err(not_found());
        }
        (eligible(&state, &member.workspace_id, &revision), false)
    };
    let newest = exception
        .as_ref()
        .map(|newest| positive_id(&newest.id))
        .transpose()?;
    let (mut earlier, earlier_next_before) =
        earlier_page(&state, &mut tx, &member, &id, newest).await?;
    // The listed earlier exceptions are settled: one whose evidence cannot be read now is still
    // pending, as it is wherever else pending exceptions are listed.
    let waits_for = match newest_of_subject(&mut tx, &member, &id).await? {
        Some(newest) if newest.check_id != id => {
            let newest = newest.id.to_string();
            earlier
                .iter()
                .any(|item| item.id == newest && matches!(item.state, ExceptionState::Pending))
                .then_some(newest)
        }
        _ => None,
    };
    let bounds = ExpiryBounds::read(&mut tx).await?;
    people::as_seen_by(member.role, &mut earlier);
    let mut out = respond(tx, member, id, digest, current, exception).await?;
    // A read says what a write could not have known: the exception's evidence has moved on.
    if let Some(pending) = out
        .exception
        .as_mut()
        .filter(|pending| matches!(pending.state, ExceptionState::Pending) && past_deciding)
    {
        pending.state = ExceptionState::Undecidable;
    }
    out.earlier = earlier;
    out.earlier_next_before = earlier_next_before;
    out.proposal_waits_for = waits_for;
    out.latest_expires_at = Some(bounds.latest);
    out.maximum_months = Some(EXCEPTION_MAX_MONTHS);
    Ok(Json(out))
}

#[utoipa::path(
    get, path = "/api/checks/{id}/exceptions/earlier", operation_id = "listEarlierCheckExceptions",
    params(("id" = String, Path, description = "Workspace check ID"),
           ("before" = Option<String>, Query, description = "Use earlierNextBefore from the check's exceptions, or nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 earlier exceptions of the check's rule and target, newest first", body = EarlierExceptionPage),
        (status = 400, description = "Invalid page cursor", body = ReviewErrorBody),
        (status = 401, description = "Sign-in required", body = ReviewErrorBody),
        (status = 404, description = "Check unavailable in scope", body = ReviewErrorBody),
        (status = 500, description = "Earlier exceptions unavailable", body = ReviewErrorBody)
    )
)]
pub async fn earlier(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<EarlierQuery>, QueryRejection>,
) -> Result<Json<EarlierExceptionPage>, AppError> {
    let (mut tx, member) = authorize(&state, &headers, &id, false).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let (mut earlier, next_before) = earlier_page(&state, &mut tx, &member, &id, before).await?;
    tx.commit().await.map_err(database_error)?;
    people::as_seen_by(member.role, &mut earlier);
    Ok(Json(EarlierExceptionPage {
        access: member,
        earlier,
        next_before,
    }))
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};

    use super::ExpiryBounds;
    use crate::ErrorCode;

    #[test]
    fn an_expiry_is_judged_against_one_reading_of_the_clock() {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 9, 0, 0).unwrap();
        let latest = Utc.with_ymd_and_hms(2027, 12, 4, 9, 0, 0).unwrap();
        let bounds = ExpiryBounds { now, latest };
        let tick = Duration::microseconds(1);
        assert_eq!(bounds.refusal(now), Some(ErrorCode::InvalidExpiry));
        assert_eq!(bounds.refusal(now + tick), None);
        assert_eq!(bounds.refusal(latest), None);
        assert_eq!(
            bounds.refusal(latest + tick),
            Some(ErrorCode::ExpiryBeyondMaximum)
        );
    }
}
