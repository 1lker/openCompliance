//! Non-code change management register (IAN-122): tracks changes made outside a code host
//! (cloud consoles, IAM, IdP/SSO, DNS/TLS, SaaS security settings, manual production database
//! operations, and endpoint MDM/EDR policies) with independent approval, emergency post-hoc
//! approval tracking, implementation records with linked evidence documents, period filtering,
//! previewed idempotent CSV imports, and an automation API route.

pub mod automation;
pub mod csv_import;
pub mod model;
pub mod routes;
mod store;

pub use model::{
    CHECKLIST_LEN, CHECKLIST_STEPS, ChangeCategory, ChangeEvidenceDocument, ChangeHistoryAction,
    ChangeHistoryEvent, ChangeOutcome, ChangeRecord, ChangeSettings, ChangeSource, ChangeState,
    ChangeSystemChoice, ChangeSystemKind, ChangeType, EMERGENCY_WINDOW_MIN_HOURS,
    EmergencyApprovalStatus,
};

/// Largest JSON body a change record create/edit/transition write accepts.
pub const BODY_LIMIT: usize = crate::limits::BODY_LIMIT_64K;

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};

    use super::model::emergency_due_at;

    #[test]
    fn emergency_deadline_uses_checked_arithmetic_and_rejects_out_of_range_windows() {
        let implemented = Utc.with_ymd_and_hms(2026, 12, 6, 10, 0, 0).unwrap();
        let due_24h = emergency_due_at(implemented, 24)
            .expect("24-hour emergency window should compute deadline");
        assert_eq!(
            due_24h,
            Utc.with_ymd_and_hms(2026, 12, 7, 10, 0, 0).unwrap()
        );

        // Windows above 720 hours (e.g. 840 hours = 35 days) have no arbitrary upper cap.
        let due_840h = emergency_due_at(implemented, 840)
            .expect("840-hour emergency window should compute deadline");
        assert_eq!(
            due_840h,
            Utc.with_ymd_and_hms(2027, 1, 10, 10, 0, 0).unwrap()
        );

        assert!(emergency_due_at(implemented, 0).is_err());
        assert!(emergency_due_at(implemented, -1).is_err());

        // Overflow past year 9999 is refused cleanly instead of wrapping or panicking.
        let end_of_time = Utc.with_ymd_and_hms(9999, 12, 31, 20, 0, 0).unwrap();
        assert!(emergency_due_at(end_of_time, 24).is_err());
        assert!(emergency_due_at(implemented, i32::MAX).is_err());
    }
}
