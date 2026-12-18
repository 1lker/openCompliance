use chrono::{DateTime, TimeDelta, Utc};
use open_compliance_core::canonical_json::hex_lower;
use open_compliance_google_workspace::alert_center::{
    Alert, AlertCenterError, AlertCenterReading, AlertMetadata,
};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    connector_contract::{
        CoverageReason, Outcome,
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
        customer_id: Some("01abc".to_owned()),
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
        check_id: format!(
            "{}-{}",
            ALERT_CENTER_ALERTS_TRIAGED.check_prefix,
            hex_lower(digest)
        ),
        record: document,
    }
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
            CoverageReason::SourceUnavailable,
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
    let overdue = |id| make_alert(id, 48, 0, "NOT_STARTED", "HIGH", false);
    let pair = |id| {
        alert_center_result(
            &run(),
            &AlertCenterReading::Attempted(Ok(vec![overdue("first"), overdue(id)])),
            &configured_medium_settings(),
        )
    };
    assert_eq!(pair("second").failing_resources().len(), 2);
    assert!(pair("invalid/id").failing_resources().is_empty());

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
    assert!(result.failing_resources().is_empty());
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
