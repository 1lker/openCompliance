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

pub use csv_import::CSV_BODY_LIMIT;
pub use model::{
    CHECKLIST_LEN, CHECKLIST_STEPS, ChangeCategory, ChangeEvidenceDocument, ChangeHistoryAction,
    ChangeHistoryEvent, ChangeOutcome, ChangeRecord, ChangeSettings, ChangeSource, ChangeState,
    ChangeSystemChoice, ChangeSystemKind, ChangeType, EMERGENCY_WINDOW_DEFAULT_HOURS,
    EMERGENCY_WINDOW_MAX_HOURS, EMERGENCY_WINDOW_MIN_HOURS, EmergencyApprovalStatus,
};

/// Largest JSON body a change record create/edit/transition write accepts.
pub const BODY_LIMIT: usize = 64 * 1024;

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};

    use super::{
        csv_import::{
            compute_dedup_key, parse_category, parse_change_type, parse_flexible_timestamp,
            parse_outcome,
        },
        model::{
            CHECKLIST_LEN, ChangeCategory, ChangeOutcome, ChangeType,
            EMERGENCY_WINDOW_DEFAULT_HOURS, EMERGENCY_WINDOW_MAX_HOURS, emergency_due_at,
            validate_checklist,
        },
    };

    #[test]
    fn emergency_deadline_uses_checked_arithmetic_and_rejects_out_of_range_windows() {
        let implemented = Utc.with_ymd_and_hms(2026, 12, 6, 10, 0, 0).unwrap();
        let due = emergency_due_at(implemented, EMERGENCY_WINDOW_DEFAULT_HOURS)
            .ok()
            .expect("default emergency window should compute deadline");
        assert_eq!(due, Utc.with_ymd_and_hms(2026, 12, 8, 10, 0, 0).unwrap());

        assert!(emergency_due_at(implemented, 0).is_err());
        assert!(emergency_due_at(implemented, -1).is_err());
        assert!(emergency_due_at(implemented, EMERGENCY_WINDOW_MAX_HOURS + 1).is_err());

        // Overflow past year 9999 is refused cleanly instead of wrapping or panicking.
        let end_of_time = Utc.with_ymd_and_hms(9999, 12, 31, 20, 0, 0).unwrap();
        assert!(emergency_due_at(end_of_time, 48).is_err());
    }

    #[test]
    fn category_and_type_parsers_normalize_canonical_ids_and_shorthands() {
        assert_eq!(
            parse_category("cloud-console-and-iam"),
            Some(ChangeCategory::CloudConsoleAndIam)
        );
        assert_eq!(
            parse_category("  Firewall and Network "),
            Some(ChangeCategory::CloudConsoleAndIam)
        );
        assert_eq!(
            parse_category("Identity provider and SSO"),
            Some(ChangeCategory::IdpAndSsoPolicies)
        );
        assert_eq!(
            parse_category("SaaS security settings"),
            Some(ChangeCategory::SaasSecurityConfiguration)
        );
        assert_eq!(
            parse_category("DNS and TLS"),
            Some(ChangeCategory::DnsTlsAndEmailAuth)
        );
        assert_eq!(
            parse_category("Database and backup"),
            Some(ChangeCategory::ProductionDatabaseManual)
        );
        assert_eq!(
            parse_category("endpoint-mdm-and-edr-policies"),
            Some(ChangeCategory::EndpointMdmAndEdrPolicies)
        );
        assert_eq!(parse_category("unknown-bucket"), None);

        assert_eq!(parse_change_type("Standard"), Some(ChangeType::Standard));
        assert_eq!(parse_change_type("NORMAL"), Some(ChangeType::Normal));
        assert_eq!(parse_change_type("emergency"), Some(ChangeType::Emergency));
        assert_eq!(parse_change_type("urgent"), None);

        assert_eq!(
            parse_outcome("rolled back"),
            Some(ChangeOutcome::RolledBack)
        );
        assert_eq!(parse_outcome("Successful"), Some(ChangeOutcome::Successful));
        assert_eq!(parse_outcome("failed"), Some(ChangeOutcome::Failed));
        assert_eq!(parse_outcome("maybe"), None);
    }

    #[test]
    fn dedup_keys_are_deterministic_and_normalized_across_casing_and_whitespace() {
        let a = compute_dedup_key(
            "  Jira Service Management ",
            Some(" CHG-1042 "),
            None,
            "Rotate DNS TXT record",
            ChangeCategory::DnsTlsAndEmailAuth,
            ChangeType::Normal,
            None,
            None,
            None,
            "",
        );
        let b = compute_dedup_key(
            "jira   service management",
            Some("chg-1042"),
            None,
            "Different title on re-export",
            ChangeCategory::DnsTlsAndEmailAuth,
            ChangeType::Normal,
            None,
            None,
            None,
            "",
        );
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);

        // Without external_ref, content fields determine identity.
        let planned = parse_flexible_timestamp("2026-12-06").unwrap();
        let c = compute_dedup_key(
            "ServiceNow",
            None,
            None,
            " Update   IAM Role ",
            ChangeCategory::CloudConsoleAndIam,
            ChangeType::Normal,
            Some(7),
            Some(planned),
            None,
            "Tighten S3 policy",
        );
        let d = compute_dedup_key(
            "servicenow",
            None,
            None,
            "update iam role",
            ChangeCategory::CloudConsoleAndIam,
            ChangeType::Normal,
            Some(7),
            Some(planned),
            None,
            "tighten s3 policy",
        );
        assert_eq!(c, d);
    }

    #[test]
    fn checklist_validation_enforces_exact_six_steps() {
        assert_eq!(
            validate_checklist(None)
                .ok()
                .expect("default checklist should succeed"),
            vec![false; CHECKLIST_LEN]
        );
        assert_eq!(
            validate_checklist(Some(vec![true, false, true, false, true, false]))
                .ok()
                .expect("six-item checklist should succeed"),
            vec![true, false, true, false, true, false]
        );
        assert!(validate_checklist(Some(vec![true; 5])).is_err());
        assert!(validate_checklist(Some(vec![true; 7])).is_err());
    }
}
