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
mod tests {}
