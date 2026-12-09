//! Pure server-side computation of the statutory 72-hour GDPR Art. 33(1) notification deadline
//! and breach clock states in UTC.

use chrono::{DateTime, Duration, Utc};

use super::{
    constants::GDPR_AUTHORITY_DEADLINE_HOURS,
    types::{BreachClockState, NotificationDecision},
};

/// Computes the exact UTC supervisory authority notification deadline: `aware_at + 72 hours`
/// (GDPR Regulation (EU) 2016/679, Article 33(1)).
pub(crate) fn notification_deadline(aware_at: DateTime<Utc>) -> DateTime<Utc> {
    aware_at + Duration::hours(GDPR_AUTHORITY_DEADLINE_HOURS)
}

/// Computes the server-side `BreachClockState` at `now` (UTC).
///
/// Rules:
/// - No `aware_at` -> `Unstarted`.
/// - `authority_notified_at <= deadline` -> `NotifiedOnTime`.
/// - `authority_notified_at > deadline` -> `NotifiedLate` (stays marked late permanently).
/// - Unnotified + `authority_decision == NotRequired` -> `NotRequired`.
/// - Unnotified + `now > deadline` -> `PastDeadline`.
/// - Unnotified + `due_soon_hours` set and `now >= deadline - due_soon_hours` -> `DueSoon`.
/// - Otherwise -> `Pending`.
pub(crate) fn compute_clock_state(
    aware_at: Option<DateTime<Utc>>,
    authority_decision: NotificationDecision,
    authority_notified_at: Option<DateTime<Utc>>,
    due_soon_hours: Option<i32>,
    now: DateTime<Utc>,
) -> (Option<DateTime<Utc>>, BreachClockState) {
    let Some(aware) = aware_at else {
        return (None, BreachClockState::Unstarted);
    };
    let deadline = notification_deadline(aware);
    if let Some(notified_at) = authority_notified_at {
        let state = if notified_at > deadline {
            BreachClockState::NotifiedLate
        } else {
            BreachClockState::NotifiedOnTime
        };
        return (Some(deadline), state);
    }
    if authority_decision == NotificationDecision::NotRequired {
        return (Some(deadline), BreachClockState::NotRequired);
    }
    if now > deadline {
        return (Some(deadline), BreachClockState::PastDeadline);
    }
    if let Some(hours) = due_soon_hours.filter(|&h| (1..=71).contains(&h)) {
        let warning_at = deadline - Duration::hours(i64::from(hours));
        if now >= warning_at {
            return (Some(deadline), BreachClockState::DueSoon);
        }
    }
    (Some(deadline), BreachClockState::Pending)
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
    }

    #[test]
    fn awareness_at_10_utc_sets_deadline_three_days_later_at_10_utc_and_past_deadline_after() {
        let aware = utc(2026, 12, 1, 10, 0, 0);
        let expected_deadline = utc(2026, 12, 4, 10, 0, 0);

        let (deadline, before) = compute_clock_state(
            Some(aware),
            NotificationDecision::Pending,
            None,
            Some(24),
            utc(2026, 12, 2, 9, 59, 59),
        );
        assert_eq!(deadline, Some(expected_deadline));
        assert_eq!(before, BreachClockState::Pending);
        assert!(!before.is_late());

        // Entering the 24h due-soon window exactly at deadline - 24h.
        let (_, due_soon) = compute_clock_state(
            Some(aware),
            NotificationDecision::Pending,
            None,
            Some(24),
            utc(2026, 12, 3, 10, 0, 0),
        );
        assert_eq!(due_soon, BreachClockState::DueSoon);
        assert!(!due_soon.is_late());

        // Exactly at the 72h mark is not yet past deadline ("not later than 72 hours").
        let (_, at_boundary) = compute_clock_state(
            Some(aware),
            NotificationDecision::Notify,
            None,
            Some(24),
            expected_deadline,
        );
        assert_eq!(at_boundary, BreachClockState::DueSoon);
        assert!(!at_boundary.is_late());

        // One second after the 72h mark is past deadline.
        let (_, past) = compute_clock_state(
            Some(aware),
            NotificationDecision::Notify,
            None,
            Some(24),
            utc(2026, 12, 4, 10, 0, 1),
        );
        assert_eq!(past, BreachClockState::PastDeadline);
        assert!(past.is_late());
    }

    #[test]
    fn notified_on_time_and_notified_late_stay_permanent() {
        let aware = utc(2026, 12, 1, 10, 0, 0);
        let deadline = utc(2026, 12, 4, 10, 0, 0);

        // Notified exactly at deadline -> on time even when checked weeks later.
        let (_, on_time) = compute_clock_state(
            Some(aware),
            NotificationDecision::Notify,
            Some(deadline),
            Some(24),
            utc(2026, 12, 30, 0, 0, 0),
        );
        assert_eq!(on_time, BreachClockState::NotifiedOnTime);
        assert!(!on_time.is_late());

        // Notified 1 second after deadline -> late permanently.
        let (_, late) = compute_clock_state(
            Some(aware),
            NotificationDecision::Notify,
            Some(utc(2026, 12, 4, 10, 0, 1)),
            Some(24),
            utc(2026, 12, 30, 0, 0, 0),
        );
        assert_eq!(late, BreachClockState::NotifiedLate);
        assert!(late.is_late());
    }

    #[test]
    fn due_soon_disabled_when_setting_is_none() {
        let aware = utc(2026, 12, 1, 10, 0, 0);
        let (_, state) = compute_clock_state(
            Some(aware),
            NotificationDecision::Pending,
            None,
            None,
            utc(2026, 12, 4, 9, 59, 59),
        );
        assert_eq!(state, BreachClockState::Pending);
    }

    #[test]
    fn not_required_clears_active_countdown_unless_actually_notified() {
        let aware = utc(2026, 12, 1, 10, 0, 0);
        let (_, state) = compute_clock_state(
            Some(aware),
            NotificationDecision::NotRequired,
            None,
            Some(24),
            utc(2026, 12, 10, 0, 0, 0),
        );
        assert_eq!(state, BreachClockState::NotRequired);
        assert!(!state.is_late());
    }
}
