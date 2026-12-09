use chrono::{DateTime, TimeDelta, Utc};
use open_compliance_google_workspace::alert_center::{
    ALERT_CENTER_SCOPE, Alert, AlertCenterError, AlertCenterReading, AlertMetadata,
};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    connector_contract::{
        CoverageReason, CoverageState, Outcome,
        portable::{self, Bundle, FORMAT},
    },
    test_settings::{Settings, Value},
};

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn run<'a>() -> Run<'a> {
    let finished_at = now();
    Run {
        workspace: "northwind",
        customer: "C01abc",
        granted: &[],
        started_at: finished_at - TimeDelta::seconds(5),
        finished_at,
    }
}

fn make_alert(
    id: &str,
    hours_ago: i64,
    minutes_ago: i64,
    status: &str,
    severity: &str,
    deleted: bool,
) -> Alert {
    let created = now() - TimeDelta::hours(hours_ago) - TimeDelta::minutes(minutes_ago);
    Alert {
        customer_id: Some("C01abc".to_owned()),
        alert_id: id.to_owned(),
        create_time: Some(created.to_rfc3339()),
        update_time: Some(created.to_rfc3339()),
        source: Some("Gmail phishing".to_owned()),
        alert_type: Some("User reported phishing".to_owned()),
        deleted,
        metadata: Some(AlertMetadata {
            status: Some(status.to_owned()),
            severity: Some(severity.to_owned()),
            assignee: Some("soc@northwind.example".to_owned()),
            update_time: Some(created.to_rfc3339()),
        }),
    }
}

fn configured_medium_settings() -> Settings {
    default_settings()
        .with_for(
            PARAMETERS.parameters,
            MIN_SEVERITY.key,
            Value::Label {
                label: "MEDIUM".to_owned(),
            },
        )
        .with_for(
            PARAMETERS.parameters,
            HIGH_SEVERITY_TRIAGE_SLA_HOURS.key,
            Value::Label {
                label: "4".to_owned(),
            },
        )
        .with_for(
            PARAMETERS.parameters,
            MEDIUM_SEVERITY_TRIAGE_SLA_HOURS.key,
            Value::Label {
                label: "24".to_owned(),
            },
        )
}

fn replay(result: &CheckResult) -> Outcome {
    let bundle = portable::export("northwind", result).unwrap();
    bundle
        .replay_judged([ALERT_CENTER_ALERTS_TRIAGED], &[JUDGE])
        .unwrap()
        .outcome
}

fn edited(result: &CheckResult, edit: impl FnOnce(&mut serde_json::Value)) -> Bundle {
    let mut document = result.document().unwrap();
    edit(&mut document);
    document.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&document).unwrap());
    Bundle {
        format: FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: format!("{}-{digest:x}", ALERT_CENTER_ALERTS_TRIAGED.check_prefix),
        record: document,
    }
}

#[test]
fn catalog_and_parameters_declare_no_invented_defaults_and_validate_bounds() {
    assert_eq!(
        ALERT_CENTER_ALERTS_TRIAGED.id,
        "google-workspace.alert-center-alerts-triaged"
    );
    assert_eq!(
        ALERT_CENTER_ALERTS_TRIAGED.version,
        "google-workspace.alert-center-alerts-triaged@1"
    );
    assert_eq!(
        ALERT_CENTER_ALERTS_TRIAGED.permissions,
        &[ALERT_CENTER_SCOPE]
    );
    assert_eq!(
        ALERT_CENTER_ALERTS_TRIAGED_CATALOG.versions[0].version,
        ALERT_CENTER_ALERTS_TRIAGED.version
    );
    assert_eq!(PARAMETERS.rule_id, ALERT_CENTER_ALERTS_TRIAGED.id);
    assert_eq!(PARAMETERS.parameters.len(), 6);
    assert_eq!(PARAMETER_INPUTS.len(), 6);
    for param in PARAMETERS.parameters {
        assert!(
            param.default.is_none(),
            "{} must have no invented default",
            param.key
        );
    }
    assert!(valid_min_severity("HIGH"));
    assert!(valid_min_severity("medium"));
    assert!(valid_min_severity("low"));
    assert!(!valid_min_severity("critical"));
    assert!(valid_empty_severity_policy("treat-as-high"));
    assert!(valid_empty_severity_policy("EXCLUDE"));
    assert!(valid_empty_severity_policy("insufficient-evidence"));
    assert!(!valid_empty_severity_policy("ignore"));
}

#[test]
fn passes_when_slas_configured_and_all_in_scope_alerts_within_sla_and_ignores_deleted() {
    let reading = AlertCenterReading::Attempted(Ok(vec![
        // HIGH NOT_STARTED at exact 4h00m boundary -> compliant (not strictly older than 4h).
        make_alert("a-high-boundary", 4, 0, "NOT_STARTED", "HIGH", false),
        // MEDIUM IN_PROGRESS older than 24h, optional max_in_progress_hours unset -> compliant.
        make_alert("a-med-ip", 48, 0, "IN_PROGRESS", "MEDIUM", false),
        // LOW NOT_STARTED very old, below min_severity=medium -> out of scope.
        make_alert("a-low-old", 500, 0, "NOT_STARTED", "LOW", false),
        // HIGH CLOSED very old -> compliant.
        make_alert("a-high-closed", 200, 0, "CLOSED", "HIGH", false),
        // Deleted HIGH NOT_STARTED very old -> ignored.
        make_alert("a-deleted-old", 999, 0, "NOT_STARTED", "HIGH", true),
        // Closed alert with empty severity does not require empty_severity_policy.
        make_alert("a-empty-closed", 50, 0, "CLOSED", "", false),
    ]));
    let result = alert_center_result(&run(), &reading, &configured_medium_settings());
    assert_eq!(result.outcome(), Outcome::Passed);
    assert_eq!(
        result.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(result.blocking_settings().is_empty());
    assert_eq!(replay(&result), Outcome::Passed);

    // Zero alerts in Alert Center also passes when SLAs are configured.
    let empty_reading = AlertCenterReading::Attempted(Ok(Vec::new()));
    let empty_result = alert_center_result(&run(), &empty_reading, &configured_medium_settings());
    assert_eq!(empty_result.outcome(), Outcome::Passed);
    assert_eq!(replay(&empty_result), Outcome::Passed);
}

#[test]
fn fails_on_overdue_not_started_and_optional_in_progress_cap() {
    // 1. HIGH alert at 4h 01m fails a 4h SLA (no hour-truncation false pass).
    let reading = AlertCenterReading::Attempted(Ok(vec![make_alert(
        "a-high-overdue",
        4,
        1,
        "NOT_STARTED",
        "HIGH",
        false,
    )]));
    let result = alert_center_result(&run(), &reading, &configured_medium_settings());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(
        result
            .observations()
            .iter()
            .any(|o| o.key.starts_with("alert-overdue-") && o.detail.contains("a-high-overdue"))
    );
    assert_eq!(replay(&result), Outcome::Failed);

    // 2. IN_PROGRESS alert older than optional max_in_progress_hours fails once configured.
    let ip_reading = AlertCenterReading::Attempted(Ok(vec![make_alert(
        "a-ip-overdue",
        48,
        1,
        "IN_PROGRESS",
        "MEDIUM",
        false,
    )]));
    let without_cap = alert_center_result(&run(), &ip_reading, &configured_medium_settings());
    assert_eq!(without_cap.outcome(), Outcome::Passed);
    assert_eq!(replay(&without_cap), Outcome::Passed);

    let with_cap_settings = configured_medium_settings().with_for(
        PARAMETERS.parameters,
        MAX_IN_PROGRESS_HOURS.key,
        Value::Label {
            label: "48".to_owned(),
        },
    );
    let with_cap = alert_center_result(&run(), &ip_reading, &with_cap_settings);
    assert_eq!(with_cap.outcome(), Outcome::Failed);
    assert_eq!(replay(&with_cap), Outcome::Failed);
}

#[test]
fn handles_empty_metadata_severity_across_all_operator_policies() {
    let reading = AlertCenterReading::Attempted(Ok(vec![make_alert(
        "a-empty-open",
        10,
        0,
        "NOT_STARTED",
        "",
        false,
    )]));

    // 1. Unset policy -> insufficient_evidence with SettingNotSet blocking on empty_severity_policy.
    let unset = alert_center_result(&run(), &reading, &configured_medium_settings());
    assert_eq!(unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        unset.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(unset.blocking_settings(), [EMPTY_SEVERITY_POLICY.key]);
    assert_eq!(replay(&unset), Outcome::InsufficientEvidence);

    // 2. treat-as-high (4h SLA) -> 10h old alert FAILS.
    let as_high = configured_medium_settings().with_for(
        PARAMETERS.parameters,
        EMPTY_SEVERITY_POLICY.key,
        Value::Label {
            label: "treat-as-high".to_owned(),
        },
    );
    let high_res = alert_center_result(&run(), &reading, &as_high);
    assert_eq!(high_res.outcome(), Outcome::Failed);
    assert_eq!(replay(&high_res), Outcome::Failed);

    // 3. treat-as-medium (24h SLA) -> 10h old alert PASSES.
    let as_med = configured_medium_settings().with_for(
        PARAMETERS.parameters,
        EMPTY_SEVERITY_POLICY.key,
        Value::Label {
            label: "treat-as-medium".to_owned(),
        },
    );
    let med_res = alert_center_result(&run(), &reading, &as_med);
    assert_eq!(med_res.outcome(), Outcome::Passed);
    assert_eq!(replay(&med_res), Outcome::Passed);

    // 4. exclude -> PASSES.
    let excluded = configured_medium_settings().with_for(
        PARAMETERS.parameters,
        EMPTY_SEVERITY_POLICY.key,
        Value::Label {
            label: "exclude".to_owned(),
        },
    );
    let excl_res = alert_center_result(&run(), &reading, &excluded);
    assert_eq!(excl_res.outcome(), Outcome::Passed);
    assert_eq!(replay(&excl_res), Outcome::Passed);

    // 5. insufficient-evidence -> InsufficientEvidence with SourceUnavailable (not SettingNotSet).
    let explicit_ie = configured_medium_settings().with_for(
        PARAMETERS.parameters,
        EMPTY_SEVERITY_POLICY.key,
        Value::Label {
            label: "insufficient-evidence".to_owned(),
        },
    );
    let ie_res = alert_center_result(&run(), &reading, &explicit_ie);
    assert_eq!(ie_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        ie_res.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(ie_res.blocking_settings().is_empty());
    assert_eq!(replay(&ie_res), Outcome::InsufficientEvidence);
}

#[test]
fn unset_slas_missing_sa_scope_rate_limit_and_pagination_gap_never_pass() {
    // 1. All settings unset -> InsufficientEvidence + SettingNotSet.
    let ok_reading = AlertCenterReading::Attempted(Ok(Vec::new()));
    let unset = alert_center_result(&run(), &ok_reading, &default_settings());
    assert_eq!(unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        unset.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert!(
        unset
            .blocking_settings()
            .contains(&MIN_SEVERITY.key.to_owned())
    );
    assert_eq!(replay(&unset), Outcome::InsufficientEvidence);

    // 2. min_severity=low without low SLA blocks specifically on low_severity_triage_sla_hours.
    let missing_low = configured_medium_settings().with_for(
        PARAMETERS.parameters,
        MIN_SEVERITY.key,
        Value::Label {
            label: "low".to_owned(),
        },
    );
    let low_res = alert_center_result(&run(), &ok_reading, &missing_low);
    assert_eq!(low_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        low_res.blocking_settings(),
        [LOW_SEVERITY_TRIAGE_SLA_HOURS.key]
    );
    assert_eq!(replay(&low_res), Outcome::InsufficientEvidence);

    // 3. NotConfigured, ScopeDenied, RateLimited, PaginationGap, InvalidResponse.
    for (reading, expected_reason) in [
        (
            AlertCenterReading::NotConfigured,
            CoverageReason::MissingPermission,
        ),
        (
            AlertCenterReading::Attempted(Err(AlertCenterError::ScopeDenied)),
            CoverageReason::MissingPermission,
        ),
        (
            AlertCenterReading::Attempted(Err(AlertCenterError::RateLimited)),
            CoverageReason::RateLimit,
        ),
        (
            AlertCenterReading::Attempted(Err(AlertCenterError::PaginationGap)),
            CoverageReason::PaginationGap,
        ),
        (
            AlertCenterReading::Attempted(Err(AlertCenterError::InvalidResponse)),
            CoverageReason::SourceUnavailable,
        ),
    ] {
        let res = alert_center_result(&run(), &reading, &configured_medium_settings());
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(res.collection().coverage.reasons(), &[expected_reason]);
        assert!(res.blocking_settings().is_empty());
        assert_eq!(replay(&res), Outcome::InsufficientEvidence);
    }

    // 4. Future createTime or unknown status fails closed as InsufficientEvidence.
    let mut future_alert = make_alert("a-future", 0, 0, "NOT_STARTED", "HIGH", false);
    future_alert.create_time = Some((now() + TimeDelta::hours(2)).to_rfc3339());
    let future_res = alert_center_result(
        &run(),
        &AlertCenterReading::Attempted(Ok(vec![future_alert])),
        &configured_medium_settings(),
    );
    assert_eq!(future_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replay(&future_res), Outcome::InsufficientEvidence);
}

#[test]
fn large_overdue_alert_set_trims_within_export_limit_and_replay_rejects_tampering() {
    let alerts: Vec<Alert> = (0..500)
        .map(|i| {
            make_alert(
                &format!("overdue-alert-{i:04}"),
                48,
                0,
                "NOT_STARTED",
                "HIGH",
                false,
            )
        })
        .collect();
    let result = alert_center_result(
        &run(),
        &AlertCenterReading::Attempted(Ok(alerts)),
        &configured_medium_settings(),
    );
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(portable::fits("northwind", &result));
    assert!(
        result
            .observations()
            .iter()
            .any(|o| o.key == "alerts-not-listed")
    );
    assert_eq!(replay(&result), Outcome::Failed);

    // Tampering with recorded outcome fails offline replay verification.
    let tampered_outcome = edited(&result, |doc| {
        doc["outcome"] = json!("passed");
    });
    assert!(
        tampered_outcome
            .replay_judged([ALERT_CENTER_ALERTS_TRIAGED], &[JUDGE])
            .is_err()
    );

    // Tampering with inconsistent judged counts (sum != totalAlerts) fails offline replay.
    let tampered_counts = edited(&result, |doc| {
        doc["judged"]["totalAlerts"] = json!(1);
    });
    assert!(
        tampered_counts
            .replay_judged([ALERT_CENTER_ALERTS_TRIAGED], &[JUDGE])
            .is_err()
    );
}
