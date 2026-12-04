//! The audit team's access window: its documented maximum length and the checks a new or
//! extended window must pass.

use std::io;

use chrono::NaiveDate;
use sqlx::PgConnection;

use crate::{ApiFailure, access, api_error, oidc_routes::setting};

/// Longest access window, in days including both ends, that the deployment allows.
pub(crate) const MAX_WINDOW_SETTING: &str = "OPEN_COMPLIANCE_AUDIT_ACCESS_MAX_DAYS";

/// Free-text reasons for an extension or a reopening share the limit of other audit notes.
pub(crate) const REASON_MAX_CHARS: usize = crate::check_review::FOLLOW_UP_TEXT_LIMIT;

/// The deployment's maximum access window. When it is not set, a window is limited only by the
/// end date the operator chooses.
#[derive(Clone, Copy)]
pub(crate) struct MaxAccessWindow(u32);

pub(crate) fn configure() -> io::Result<Option<MaxAccessWindow>> {
    setting(MAX_WINDOW_SETTING)
        .map(|value| {
            value
                .parse::<u32>()
                .ok()
                .filter(|days| *days > 0)
                .map(MaxAccessWindow)
                .ok_or_else(|| {
                    io::Error::other(format!(
                        "{MAX_WINDOW_SETTING} must be a whole number of days greater than zero"
                    ))
                })
        })
        .transpose()
}

#[cfg(test)]
impl MaxAccessWindow {
    pub(crate) fn days(days: u32) -> Self {
        Self(days)
    }
}

/// A window starts no later than it ends. This does not depend on today's date, so a request that
/// breaks it is refused before anything is written.
pub(crate) fn ordered(starts_on: NaiveDate, ends_on: NaiveDate) -> Result<(), ApiFailure> {
    if starts_on > ends_on {
        return Err(api_error(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_access_window",
        ));
    }
    Ok(())
}

/// A window is ordered, has not already ended on the database's UTC date and stays within the
/// deployment's maximum.
pub(crate) async fn check(
    connection: &mut PgConnection,
    starts_on: NaiveDate,
    ends_on: NaiveDate,
    maximum: Option<MaxAccessWindow>,
) -> Result<(), ApiFailure> {
    ordered(starts_on, ends_on)?;
    let today = sqlx::query_scalar::<_, NaiveDate>("SELECT (now() AT TIME ZONE 'UTC')::date")
        .fetch_one(connection)
        .await
        .map_err(access::unavailable)?;
    if ends_on < today {
        return Err(api_error(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_access_window",
        ));
    }
    let too_long = maximum
        .is_some_and(|MaxAccessWindow(days)| (ends_on - starts_on).num_days() >= i64::from(days));
    if too_long {
        return Err(api_error(
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "access_window_too_long",
        ));
    }
    Ok(())
}

/// A required reason, trimmed, within the shared note limit.
pub(crate) fn reason(value: &str) -> Result<String, ApiFailure> {
    let value = value.trim();
    if value.is_empty()
        || value.chars().count() > REASON_MAX_CHARS
        || value.chars().any(|c| c.is_control() && c != '\n')
    {
        return Err(api_error(
            axum::http::StatusCode::BAD_REQUEST,
            "reason_required",
        ));
    }
    Ok(value.to_owned())
}
