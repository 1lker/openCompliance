//! Statutory calendar deadline arithmetic for GDPR Articles 12(3) and 12(4) data subject requests.
//!
//! # Statutory rule (GDPR Art. 12(3), Regulation (EEC, Euratom) No 1182/71 Art. 3(2)(c), EDPB Guidelines 01/2022 v2.1)
//!
//! 1. **Base statutory deadline:** `received_on + 1 calendar month`. If the target month has fewer
//!    calendar days than the day of receipt, the deadline is clamped to the last day of that target
//!    month (for example: 31 January -> 28 February in a non-leap year, 29 February in a leap year;
//!    31 March -> 30 April).
//! 2. **Extension:** Allowed at most once, for 1 or 2 additional calendar months (total of 2 or 3
//!    calendar months from `received_on`, clamped to the end of that target month), ONLY when both
//!    a written `extension_reason` and `extension_notified_on` are recorded, and
//!    `extension_notified_on` falls on or before the initial one-month deadline (adjusted for any
//!    completed identity-verification wait pause days).
//! 3. **Identity-verification pause:** Allowed ONLY for a recorded identity-verification wait
//!    (`EDPB Guidelines 01/2022`). Each completed pause interval `(paused_on, resumed_on)` extends
//!    the statutory deadline by `resumed_on - paused_on` calendar days using checked arithmetic.
//!    While a pause is active on `today`, open pause days `max(0, today - paused_on)` are included
//!    in the live effective deadline projection until resumed.
//! 4. **Permanent late flag:** When closed with `responded_on`, `answered_late = responded_on > effective_due_on`.
//!    Once set, `answered_late` remains permanently true after closure and after anonymisation.

use chrono::{Datelike, Days, NaiveDate};

use super::types::DsrQueueState;
use crate::config::DueSoonWindow;

/// Minimum configurable retention days (positive day count, matching `DueSoonWindow`).
pub const MIN_RETENTION_DAYS: u16 = 1;

/// Maximum configurable retention days, importing the `u16` day bound of `DueSoonWindow(pub u16)`
/// (`core::config`) and `TestParameterValue::Days { days: u16 }` (`connectors::test_settings`).
pub const MAX_RETENTION_DAYS: u16 = DueSoonWindow(u16::MAX).days();

/// Maximum statutory extension in calendar months under GDPR Art. 12(3).
pub const MAX_EXTENSION_MONTHS: i32 = 2;

/// Human-readable summary of the calendar rule shown on every DSR record.
pub const DEADLINE_RULE_SUMMARY: &str = "GDPR Art. 12(3) & EDPB Guidelines 01/2022: 1 calendar month from receipt (clamped to month-end), extendable once by up to 2 further calendar months with notice inside month 1, plus recorded identity-verification wait days.";

/// Errors returned by pure deadline and extension validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeadlineError {
    DateOutOfRange,
    InvalidExtensionMonths,
    ExtensionReasonRequired,
    ExtensionNotificationDateRequired,
    ExtensionNoticeOutsideInitialMonth,
    ExtensionAlreadyApplied,
    PauseOverflow,
    NegativePauseInterval,
}

/// Validates that a calendar date lies within the database's supported year range (`0001..=9999`).
pub fn valid_calendar_date(date: NaiveDate) -> bool {
    (1..=9999).contains(&date.year())
}

/// Gregorian leap-year rule: divisible by 4, except centuries unless divisible by 400.
pub fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Number of calendar days in `(year, month)` for `month` in `1..=12`.
pub fn days_in_month(year: i32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Adds `months` calendar months to `date`, clamping to the last valid day of the target month
/// per Regulation (EEC, Euratom) No 1182/71 Art. 3(2)(c) and EDPB Guidelines 01/2022.
///
/// Uses checked integer arithmetic throughout and returns `None` if the resulting year exceeds
/// `9999` or any arithmetic overflows.
pub fn add_calendar_months(date: NaiveDate, months: u32) -> Option<NaiveDate> {
    if !valid_calendar_date(date) {
        return None;
    }
    let zero_based_month = date.month0();
    let total_months = zero_based_month.checked_add(months)?;
    let added_years = i32::try_from(total_months / 12).ok()?;
    let target_year = date.year().checked_add(added_years)?;
    if !(1..=9999).contains(&target_year) {
        return None;
    }
    let target_month = (total_months % 12).checked_add(1)?;
    let max_day = days_in_month(target_year, target_month)?;
    let target_day = date.day().min(max_day);
    NaiveDate::from_ymd_opt(target_year, target_month, target_day)
}

/// Computes the initial 1-calendar-month statutory due date from `received_on` (GDPR Art. 12(3)).
pub fn compute_initial_due_on(received_on: NaiveDate) -> Result<NaiveDate, DeadlineError> {
    add_calendar_months(received_on, 1).ok_or(DeadlineError::DateOutOfRange)
}

/// Computes the extended statutory due date (`1 + additional_months` calendar months from
/// `received_on`, where `additional_months` is `1` or `2`).
pub fn compute_extended_due_on(
    received_on: NaiveDate,
    additional_months: i32,
) -> Result<NaiveDate, DeadlineError> {
    if !(1..=MAX_EXTENSION_MONTHS).contains(&additional_months) {
        return Err(DeadlineError::InvalidExtensionMonths);
    }
    let total_months = 1u32
        .checked_add(
            u32::try_from(additional_months).map_err(|_| DeadlineError::InvalidExtensionMonths)?,
        )
        .ok_or(DeadlineError::DateOutOfRange)?;
    add_calendar_months(received_on, total_months).ok_or(DeadlineError::DateOutOfRange)
}

/// Adds verified pause days to a base statutory date using checked arithmetic.
pub fn add_pause_days(base_due_on: NaiveDate, pause_days: i64) -> Result<NaiveDate, DeadlineError> {
    if pause_days < 0 {
        return Err(DeadlineError::NegativePauseInterval);
    }
    let days = u64::try_from(pause_days).map_err(|_| DeadlineError::PauseOverflow)?;
    let result = base_due_on
        .checked_add_days(Days::new(days))
        .ok_or(DeadlineError::DateOutOfRange)?;
    if !valid_calendar_date(result) {
        return Err(DeadlineError::DateOutOfRange);
    }
    Ok(result)
}

/// Computes the exact non-negative calendar days of a single pause interval `[paused_on, resumed_on]`.
pub fn pause_interval_days(
    paused_on: NaiveDate,
    resumed_on: NaiveDate,
) -> Result<i64, DeadlineError> {
    if !valid_calendar_date(paused_on) || !valid_calendar_date(resumed_on) {
        return Err(DeadlineError::DateOutOfRange);
    }
    let days = resumed_on.signed_duration_since(paused_on).num_days();
    if days < 0 {
        return Err(DeadlineError::NegativePauseInterval);
    }
    Ok(days)
}

/// Sums pause day counts using checked arithmetic, refusing negative counts or integer overflow.
pub fn sum_pause_days(intervals: impl IntoIterator<Item = i64>) -> Result<i64, DeadlineError> {
    let mut total: i64 = 0;
    for days in intervals {
        if days < 0 {
            return Err(DeadlineError::NegativePauseInterval);
        }
        total = total
            .checked_add(days)
            .ok_or(DeadlineError::PauseOverflow)?;
    }
    Ok(total)
}

/// Validates a GDPR Art. 12(3) deadline extension and returns the new extended base due date.
pub fn validate_extension(
    received_on: NaiveDate,
    initial_due_on: NaiveDate,
    already_extended: bool,
    completed_pause_days: i64,
    additional_months: i32,
    extension_reason: Option<&str>,
    extension_notified_on: Option<NaiveDate>,
) -> Result<NaiveDate, DeadlineError> {
    if already_extended {
        return Err(DeadlineError::ExtensionAlreadyApplied);
    }
    if !(1..=MAX_EXTENSION_MONTHS).contains(&additional_months) {
        return Err(DeadlineError::InvalidExtensionMonths);
    }
    let reason = extension_reason
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if reason.is_none() {
        return Err(DeadlineError::ExtensionReasonRequired);
    }
    let notified_on =
        extension_notified_on.ok_or(DeadlineError::ExtensionNotificationDateRequired)?;
    if !valid_calendar_date(notified_on) {
        return Err(DeadlineError::DateOutOfRange);
    }
    let notice_deadline = add_pause_days(initial_due_on, completed_pause_days)?;
    if notified_on < received_on || notified_on > notice_deadline {
        return Err(DeadlineError::ExtensionNoticeOutsideInitialMonth);
    }
    compute_extended_due_on(received_on, additional_months)
}

/// Computes the effective statutory deadline including any extension and pause days.
pub fn compute_effective_due_on(
    initial_due_on: NaiveDate,
    extended_due_on: Option<NaiveDate>,
    completed_pause_days: i64,
    active_pause_started_on: Option<NaiveDate>,
    today: NaiveDate,
) -> Result<(NaiveDate, i64), DeadlineError> {
    let base = extended_due_on.unwrap_or(initial_due_on);
    let live_pause_days = match active_pause_started_on {
        Some(paused_on) if today > paused_on => pause_interval_days(paused_on, today)?,
        _ => 0,
    };
    let total_pause_days = completed_pause_days
        .checked_add(live_pause_days)
        .ok_or(DeadlineError::PauseOverflow)?;
    let effective = add_pause_days(base, total_pause_days)?;
    Ok((effective, total_pause_days))
}

/// Computes whether a response date is permanently late relative to `effective_due_on`.
pub fn is_answered_late(responded_on: NaiveDate, effective_due_on: NaiveDate) -> bool {
    responded_on > effective_due_on
}

/// Computes the queue state for a DSR on `today` (UTC) given the optional server `due_soon_days`
/// window (`OPEN_COMPLIANCE_DUE_SOON_DAYS`). When unset, open requests are either overdue or on track.
pub fn compute_queue_state(
    closed: bool,
    answered_late: bool,
    effective_due_on: NaiveDate,
    today: NaiveDate,
    due_soon_days: Option<u16>,
) -> Result<DsrQueueState, DeadlineError> {
    if closed {
        return Ok(if answered_late {
            DsrQueueState::ClosedLate
        } else {
            DsrQueueState::ClosedOnTime
        });
    }
    if effective_due_on < today {
        return Ok(DsrQueueState::Overdue);
    }
    if let Some(days) = due_soon_days {
        let due_soon_cutoff = today
            .checked_add_days(Days::new(u64::from(days)))
            .ok_or(DeadlineError::DateOutOfRange)?;
        if effective_due_on <= due_soon_cutoff {
            return Ok(DsrQueueState::DueSoon);
        }
    }
    Ok(DsrQueueState::OnTrack)
}

/// Computes the retention cutoff date (`today - retention_days`) using checked arithmetic.
pub fn retention_cutoff_date(
    today: NaiveDate,
    retention_days: u16,
) -> Result<NaiveDate, DeadlineError> {
    if !valid_calendar_date(today) || retention_days < MIN_RETENTION_DAYS {
        return Err(DeadlineError::DateOutOfRange);
    }
    let cutoff = today
        .checked_sub_days(Days::new(u64::from(retention_days)))
        .ok_or(DeadlineError::DateOutOfRange)?;
    if !valid_calendar_date(cutoff) {
        return Err(DeadlineError::DateOutOfRange);
    }
    Ok(cutoff)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(y: i32, m: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, day).unwrap()
    }

    #[test]
    fn month_end_clamping_covers_january_31_non_leap_and_leap_years() {
        // Non-leap year: 31 Jan 2026 -> 28 Feb 2026
        assert_eq!(compute_initial_due_on(d(2026, 1, 31)), Ok(d(2026, 2, 28)));
        assert_eq!(compute_initial_due_on(d(2026, 1, 30)), Ok(d(2026, 2, 28)));
        assert_eq!(compute_initial_due_on(d(2026, 1, 29)), Ok(d(2026, 2, 28)));
        assert_eq!(compute_initial_due_on(d(2026, 1, 28)), Ok(d(2026, 2, 28)));

        // Leap year: 31 Jan 2024 -> 29 Feb 2024
        assert_eq!(compute_initial_due_on(d(2024, 1, 31)), Ok(d(2024, 2, 29)));
        assert_eq!(compute_initial_due_on(d(2024, 1, 30)), Ok(d(2024, 2, 29)));
        assert_eq!(compute_initial_due_on(d(2024, 1, 29)), Ok(d(2024, 2, 29)));
        assert_eq!(compute_initial_due_on(d(2024, 1, 28)), Ok(d(2024, 2, 28)));

        // Century non-leap year 2100 vs 400-year leap year 2000
        assert!(!is_leap_year(2100));
        assert!(is_leap_year(2000));
        assert_eq!(compute_initial_due_on(d(2100, 1, 31)), Ok(d(2100, 2, 28)));
        assert_eq!(compute_initial_due_on(d(2000, 1, 31)), Ok(d(2000, 2, 29)));
    }

    #[test]
    fn month_end_clamping_covers_31_day_to_30_day_months_and_year_rollover() {
        assert_eq!(compute_initial_due_on(d(2026, 3, 31)), Ok(d(2026, 4, 30)));
        assert_eq!(compute_initial_due_on(d(2026, 5, 31)), Ok(d(2026, 6, 30)));
        assert_eq!(compute_initial_due_on(d(2026, 8, 31)), Ok(d(2026, 9, 30)));
        assert_eq!(compute_initial_due_on(d(2026, 10, 31)), Ok(d(2026, 11, 30)));
        assert_eq!(compute_initial_due_on(d(2026, 12, 31)), Ok(d(2027, 1, 31)));
        assert_eq!(compute_initial_due_on(d(2026, 12, 15)), Ok(d(2027, 1, 15)));
        assert_eq!(compute_initial_due_on(d(2024, 2, 29)), Ok(d(2024, 3, 29)));
    }

    #[test]
    fn extension_adds_one_or_two_further_calendar_months_from_receipt_and_requires_reason_and_notice_date()
     {
        let received = d(2026, 1, 31);
        let initial = compute_initial_due_on(received).unwrap();
        assert_eq!(initial, d(2026, 2, 28));

        // Refused without reason
        assert_eq!(
            validate_extension(received, initial, false, 0, 2, None, Some(d(2026, 2, 15))),
            Err(DeadlineError::ExtensionReasonRequired)
        );
        assert_eq!(
            validate_extension(
                received,
                initial,
                false,
                0,
                2,
                Some("   "),
                Some(d(2026, 2, 15))
            ),
            Err(DeadlineError::ExtensionReasonRequired)
        );

        // Refused without notification date
        assert_eq!(
            validate_extension(
                received,
                initial,
                false,
                0,
                2,
                Some("Complex cross-system archive"),
                None
            ),
            Err(DeadlineError::ExtensionNotificationDateRequired)
        );

        // Refused if notice sent after initial 1-month window or before receipt
        assert_eq!(
            validate_extension(
                received,
                initial,
                false,
                0,
                2,
                Some("Complex"),
                Some(d(2026, 3, 1))
            ),
            Err(DeadlineError::ExtensionNoticeOutsideInitialMonth)
        );
        assert_eq!(
            validate_extension(
                received,
                initial,
                false,
                0,
                2,
                Some("Complex"),
                Some(d(2026, 1, 30))
            ),
            Err(DeadlineError::ExtensionNoticeOutsideInitialMonth)
        );

        // Refused for invalid months (0 or 3) or second extension
        assert_eq!(
            validate_extension(
                received,
                initial,
                false,
                0,
                3,
                Some("Complex"),
                Some(d(2026, 2, 20))
            ),
            Err(DeadlineError::InvalidExtensionMonths)
        );
        assert_eq!(
            validate_extension(
                received,
                initial,
                true,
                0,
                1,
                Some("Second try"),
                Some(d(2026, 2, 20))
            ),
            Err(DeadlineError::ExtensionAlreadyApplied)
        );

        // Valid +1 month from 31 Jan -> 31 Mar; valid +2 months from 31 Jan -> 30 Apr
        assert_eq!(
            validate_extension(
                received,
                initial,
                false,
                0,
                1,
                Some("Numerous records"),
                Some(d(2026, 2, 28))
            ),
            Ok(d(2026, 3, 31))
        );
        assert_eq!(
            validate_extension(
                received,
                initial,
                false,
                0,
                2,
                Some("Complex multi-system retrieval"),
                Some(d(2026, 2, 15))
            ),
            Ok(d(2026, 4, 30))
        );

        // Year rollover with +2 months across leap February
        let dec_received = d(2023, 12, 31);
        let dec_initial = compute_initial_due_on(dec_received).unwrap();
        assert_eq!(
            validate_extension(
                dec_received,
                dec_initial,
                false,
                0,
                1,
                Some("Complex"),
                Some(d(2024, 1, 20))
            ),
            Ok(d(2024, 2, 29))
        );
    }

    #[test]
    fn identity_verification_pauses_extend_effective_deadline_and_refuse_overflow() {
        let received = d(2026, 1, 31);
        let initial = compute_initial_due_on(received).unwrap(); // 2026-02-28

        let pause1 = pause_interval_days(d(2026, 2, 2), d(2026, 2, 7)).unwrap();
        assert_eq!(pause1, 5);
        assert_eq!(
            pause_interval_days(d(2026, 2, 7), d(2026, 2, 2)),
            Err(DeadlineError::NegativePauseInterval)
        );

        let total = sum_pause_days([pause1, 3]).unwrap();
        assert_eq!(total, 8);
        assert_eq!(
            sum_pause_days([i64::MAX, 1]),
            Err(DeadlineError::PauseOverflow)
        );
        assert_eq!(
            sum_pause_days([-1]),
            Err(DeadlineError::NegativePauseInterval)
        );

        // 2026-02-28 + 8 pause days = 2026-03-08
        let (effective, days) =
            compute_effective_due_on(initial, None, total, None, d(2026, 2, 20)).unwrap();
        assert_eq!(effective, d(2026, 3, 8));
        assert_eq!(days, 8);

        // Active pause adds live wait days up to today
        let (live_effective, live_days) =
            compute_effective_due_on(initial, None, 5, Some(d(2026, 2, 10)), d(2026, 2, 14))
                .unwrap();
        assert_eq!(live_days, 9);
        assert_eq!(live_effective, d(2026, 3, 9));

        // Year 9999 boundary does not overflow/panic
        assert_eq!(add_calendar_months(d(9999, 12, 15), 1), None);
        assert_eq!(
            add_pause_days(d(9999, 12, 30), 10),
            Err(DeadlineError::DateOutOfRange)
        );
    }

    #[test]
    fn queue_states_and_permanent_late_determination() {
        let due = d(2026, 3, 10);
        assert!(!is_answered_late(d(2026, 3, 10), due));
        assert!(is_answered_late(d(2026, 3, 11), due));

        // Open states with unset due-soon window show overdue and on-track only (no 7-day default)
        assert_eq!(
            compute_queue_state(false, false, due, d(2026, 3, 9), None),
            Ok(DsrQueueState::OnTrack)
        );
        assert_eq!(
            compute_queue_state(false, false, due, d(2026, 3, 10), None),
            Ok(DsrQueueState::OnTrack)
        );
        assert_eq!(
            compute_queue_state(false, false, due, d(2026, 3, 11), None),
            Ok(DsrQueueState::Overdue)
        );

        // Open states with configured 7-day and 45-day due-soon windows
        assert_eq!(
            compute_queue_state(false, false, due, d(2026, 3, 2), Some(7)),
            Ok(DsrQueueState::OnTrack)
        );
        assert_eq!(
            compute_queue_state(false, false, due, d(2026, 3, 3), Some(7)),
            Ok(DsrQueueState::DueSoon)
        );
        assert_eq!(
            compute_queue_state(false, false, due, d(2026, 3, 10), Some(7)),
            Ok(DsrQueueState::DueSoon)
        );
        assert_eq!(
            compute_queue_state(false, false, due, d(2026, 3, 11), Some(7)),
            Ok(DsrQueueState::Overdue)
        );
        assert_eq!(
            compute_queue_state(false, false, due, d(2026, 1, 25), Some(45)),
            Ok(DsrQueueState::DueSoon)
        );

        // Closed states preserve late flag permanently
        assert_eq!(
            compute_queue_state(true, false, due, d(2026, 6, 1), Some(7)),
            Ok(DsrQueueState::ClosedOnTime)
        );
        assert_eq!(
            compute_queue_state(true, true, due, d(2026, 6, 1), None),
            Ok(DsrQueueState::ClosedLate)
        );
    }
}
