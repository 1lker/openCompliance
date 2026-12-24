//! The audit team's access window: its documented maximum length and the checks a new or
//! extended window must pass.

use std::io;

use chrono::NaiveDate;
use sqlx::PgConnection;

use crate::{
    AppError, ErrorCode,
    config::{invalid_setting, setting},
    errors, workspace_periods,
};

/// Longest access window, in days including both ends, that the deployment allows.
pub(crate) const MAX_WINDOW_SETTING: &str = "OPEN_COMPLIANCE_AUDIT_ACCESS_MAX_DAYS";

/// Free-text reasons for an extension or a reopening share the limit of other audit notes.
pub(crate) const REASON_MAX_CHARS: usize = crate::limits::FOLLOW_UP_TEXT_LIMIT;

/// The deployment's maximum access window. When it is not set, a window is limited only by the
/// end date the operator chooses.
#[derive(Clone, Copy)]
pub struct MaxAccessWindow(u32);

pub fn configure() -> io::Result<Option<MaxAccessWindow>> {
    setting(MAX_WINDOW_SETTING)
        .map(|value| {
            value
                .parse::<u32>()
                .ok()
                .filter(|days| *days > 0)
                .map(MaxAccessWindow)
                .ok_or_else(|| {
                    invalid_setting(
                        MAX_WINDOW_SETTING,
                        "must be a whole number of days greater than zero",
                    )
                })
        })
        .transpose()
}

#[cfg(any(test, feature = "test-support"))]
impl MaxAccessWindow {
    pub fn days(days: u32) -> Self {
        Self(days)
    }
}

/// A window starts no later than it ends. This does not depend on today's date, so a request that
/// breaks it is refused before anything is written.
pub(crate) fn ordered(starts_on: NaiveDate, ends_on: NaiveDate) -> Result<(), AppError> {
    if starts_on > ends_on {
        return Err(errors::invalid_code(ErrorCode::InvalidAccessWindow));
    }
    Ok(())
}

/// A window is ordered, has not already ended on the database's UTC date and stays within the
/// workspace's and the deployment's maximum.
pub(crate) async fn check(
    connection: &mut PgConnection,
    workspace: &str,
    starts_on: NaiveDate,
    ends_on: NaiveDate,
    maximum: Option<MaxAccessWindow>,
) -> Result<(), AppError> {
    ordered(starts_on, ends_on)?;
    let today = sqlx::query_scalar::<_, NaiveDate>("SELECT (now() AT TIME ZONE 'UTC')::date")
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    if ends_on < today {
        return Err(errors::invalid_code(ErrorCode::InvalidAccessWindow));
    }
    let own = workspace_periods::read(connection, workspace)
        .await
        .map_err(errors::database_unavailable)?
        .auditor_access_max_days;
    let longest = maximum
        .map(|MaxAccessWindow(days)| i64::from(days))
        .into_iter()
        .chain(own.map(i64::from))
        .min();
    let too_long = longest.is_some_and(|days| (ends_on - starts_on).num_days() >= days);
    if too_long {
        return Err(errors::unprocessable(ErrorCode::AccessWindowTooLong));
    }
    Ok(())
}

/// A required reason, trimmed, within the shared note limit.
pub(crate) fn reason(value: &str) -> Result<String, AppError> {
    let value = value.trim();
    if value.is_empty()
        || value.chars().count() > REASON_MAX_CHARS
        || value.chars().any(|c| c.is_control() && c != '\n')
    {
        return Err(errors::invalid_code(ErrorCode::ReasonRequired));
    }
    Ok(value.to_owned())
}
