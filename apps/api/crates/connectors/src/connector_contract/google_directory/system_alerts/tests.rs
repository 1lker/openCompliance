use chrono::{DateTime, Utc};
use open_compliance_core::canonical_json::hex_lower;
use open_compliance_google_workspace::{
    POLICY_SCOPE, SCOPES, SourceError,
    system_alerts::{
        AlertCenterStatus, AlertRuleState, SETTING, SystemAlertPolicy, SystemAlertsReading,
    },
};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{
    APPROVED_RECIPIENTS, REQUIRED_ALERT_RULES, SYSTEM_ALERT_NOTIFICATIONS,
    SYSTEM_ALERT_NOTIFICATIONS_JUDGE, SYSTEM_ALERT_NOTIFICATIONS_PARAMETERS,
    system_alert_notifications_result,
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome,
        google_directory::Run,
        portable::{self, Bundle, FORMAT},
    },
    test_settings::{Settings, Value},
};

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .unwrap()
        .with_timezone(&Utc)
}

fn granted() -> Vec<String> {
    SCOPES.iter().map(ToString::to_string).collect()
}

fn run(granted: &[String]) -> Run<'_> {
    Run {
        workspace: "northwind",
        customer: "Cfixture",
        granted,
        started_at: at("2026-12-09T10:00:00Z"),
        finished_at: at("2026-12-09T10:00:05Z"),
    }
}

fn policy(
    name: &str,
    display_name: &str,
    state: AlertRuleState,
    alert_center_status: AlertCenterStatus,
    severity: Option<&str>,
    recipients: Option<Vec<&str>>,
) -> SystemAlertPolicy {
    SystemAlertPolicy {
        name: format!("policies/{name}"),
        setting_type: format!("settings/{SETTING}"),
        display_name: display_name.to_owned(),
        description: Some(format!("Alerts for {display_name}")),
        state,
        alert_center_status,
        alert_center_severity: severity.map(ToString::to_string),
        recipients: recipients.map(|list| list.into_iter().map(ToString::to_string).collect()),
        unreadable: false,
    }
}

fn settings(required: Option<&[&str]>, approved: Option<&[&str]>) -> Settings {
    let params = SYSTEM_ALERT_NOTIFICATIONS_PARAMETERS.parameters;
    let mut s = Settings::defaults(params);
    if let Some(rules) = required {
        s = s.with_for(
            params,
            REQUIRED_ALERT_RULES.key,
            Value::Names {
                names: rules.iter().map(|item| (*item).to_owned()).collect(),
            },
        );
    }
    if let Some(recipients) = approved {
        s = s.with_for(
            params,
            APPROVED_RECIPIENTS.key,
            Value::Names {
                names: recipients.iter().map(|item| (*item).to_owned()).collect(),
            },
        );
    }
    s
}

fn replay(result: &CheckResult) -> Outcome {
    let bundle = portable::export("northwind", result).unwrap();
    let verification = bundle
        .replay_judged(
            [SYSTEM_ALERT_NOTIFICATIONS],
            &[SYSTEM_ALERT_NOTIFICATIONS_JUDGE],
        )
        .unwrap();
    assert_eq!(verification.outcome, result.outcome());
    verification.outcome
}

fn readdressed(result: &CheckResult, edit: impl FnOnce(&mut serde_json::Value)) -> Bundle {
    let mut document = result.document().unwrap();
    edit(&mut document);
    document.sort_all_objects();
    let address = Sha256::digest(serde_json::to_vec(&document).unwrap());
    Bundle {
        format: FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: format!(
            "{}-{}",
            SYSTEM_ALERT_NOTIFICATIONS.check_prefix,
            hex_lower(address)
        ),
        record: document,
    }
}

#[test]
fn permission_refusal_unset_rules_rate_limit_and_invalid_response_are_insufficient_evidence() {
    let granted = granted();
    let without_policy_scope: Vec<String> = SCOPES
        .iter()
        .filter(|scope| **scope != POLICY_SCOPE)
        .map(ToString::to_string)
        .collect();
    let configured = settings(Some(&["Suspicious login"]), None);

    // Missing POLICY_SCOPE -> InsufficientEvidence naming POLICY_SCOPE.
    let missing_scope = system_alert_notifications_result(
        &run(&without_policy_scope),
        &SystemAlertsReading::unread(SourceError::ScopeDenied),
        &configured,
    );
    assert_eq!(missing_scope.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        missing_scope.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    let gap = missing_scope
        .observations()
        .iter()
        .find(|obs| obs.key == "evidence-gap-policies")
        .unwrap();
    assert!(gap.detail.contains(POLICY_SCOPE), "{}", gap.detail);
    assert_eq!(replay(&missing_scope), Outcome::InsufficientEvidence);

    // Granted POLICY_SCOPE + 403 super-admin refusal -> InsufficientEvidence.
    let refused = system_alert_notifications_result(
        &run(&granted),
        &SystemAlertsReading::unread(SourceError::ScopeDenied),
        &configured,
    );
    assert_eq!(refused.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        refused.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    let gap = refused
        .observations()
        .iter()
        .find(|obs| obs.key == "evidence-gap-policies")
        .unwrap();
    assert!(
        gap.detail
            .contains("Only a super administrator can read policies"),
        "{}",
        gap.detail
    );
    assert_eq!(replay(&refused), Outcome::InsufficientEvidence);

    // HTTP 429 past retry budget -> RateLimit + InsufficientEvidence.
    let rate_limited = system_alert_notifications_result(
        &run(&granted),
        &SystemAlertsReading::unread(SourceError::RateLimited),
        &configured,
    );
    assert_eq!(rate_limited.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        rate_limited.collection().coverage.reasons(),
        [CoverageReason::RateLimit]
    );
    assert_eq!(replay(&rate_limited), Outcome::InsufficientEvidence);

    // Cross-customer / truncated pagination -> SourceUnavailable + InsufficientEvidence.
    let invalid = system_alert_notifications_result(
        &run(&granted),
        &SystemAlertsReading::unread(SourceError::InvalidResponse),
        &configured,
    );
    assert_eq!(invalid.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        invalid.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
    assert_eq!(replay(&invalid), Outcome::InsufficientEvidence);

    // Unset and confirmed-empty required_alert_rules -> InsufficientEvidence with SettingNotSet.
    let ok_reading = SystemAlertsReading {
        policies: Ok(vec![policy(
            "rule-login",
            "Suspicious login",
            AlertRuleState::Active,
            AlertCenterStatus::Enabled,
            Some("HIGH"),
            Some(vec!["ciso@northwind.example"]),
        )]),
    };
    for unset_settings in [settings(None, None), settings(Some(&[]), None)] {
        let result =
            system_alert_notifications_result(&run(&granted), &ok_reading, &unset_settings);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet]
        );
        assert_eq!(result.blocking_settings(), [REQUIRED_ALERT_RULES.key]);
        assert_eq!(replay(&result), Outcome::InsufficientEvidence);
    }
}

#[test]
fn replay_rejects_tampered_outcome_unnormalized_settings_and_inconsistent_inputs() {
    let granted = granted();
    let reading = SystemAlertsReading {
        policies: Ok(vec![policy(
            "rule-login",
            "Suspicious login",
            AlertRuleState::Inactive,
            AlertCenterStatus::Enabled,
            Some("HIGH"),
            Some(vec!["ciso@northwind.example"]),
        )]),
    };
    let failed = system_alert_notifications_result(
        &run(&granted),
        &reading,
        &settings(Some(&["Suspicious login"]), None),
    );
    assert_eq!(failed.outcome(), Outcome::Failed);

    assert_eq!(failed.failing_resources()[0].id, "policies/rule-login");
    // Flipping outcome from failed to passed must fail replay.
    let forged_pass = readdressed(&failed, |doc| {
        doc["outcome"] = json!("passed");
    });
    assert!(
        forged_pass
            .replay_judged(
                [SYSTEM_ALERT_NOTIFICATIONS],
                &[SYSTEM_ALERT_NOTIFICATIONS_JUDGE],
            )
            .is_err()
    );

    // Unnormalized setting (mixed case) must fail replay.
    let unnormalized = readdressed(&failed, |doc| {
        doc["settings"][0]["value"]["names"] = json!(["Suspicious Login"]);
    });
    assert!(
        unnormalized
            .replay_judged(
                [SYSTEM_ALERT_NOTIFICATIONS],
                &[SYSTEM_ALERT_NOTIFICATIONS_JUDGE],
            )
            .is_err()
    );

    // Impossible judged count (policies.len() > totalPolicies) must fail replay.
    let inconsistent = readdressed(&failed, |doc| {
        doc["judged"]["totalPolicies"] = json!(0);
    });
    assert!(
        inconsistent
            .replay_judged(
                [SYSTEM_ALERT_NOTIFICATIONS],
                &[SYSTEM_ALERT_NOTIFICATIONS_JUDGE],
            )
            .is_err()
    );
}

#[test]
fn unidentifiable_policies_yield_insufficient_evidence_and_replay_offline() {
    let granted = granted();
    let compliant = policy(
        "rule-1",
        "Suspicious login",
        AlertRuleState::Active,
        AlertCenterStatus::Enabled,
        Some("HIGH"),
        Some(vec!["ciso@northwind.example"]),
    );
    let mut unidentifiable = policy(
        "rule-2",
        "",
        AlertRuleState::Unknown("missing".to_owned()),
        AlertCenterStatus::Unknown("missing".to_owned()),
        None,
        None,
    );
    unidentifiable.unreadable = true;

    // 1. Only unidentifiable policy returned -> InsufficientEvidence (NOT false Failed/Missing),
    // replays offline as InsufficientEvidence, and tampering to Failed is rejected.
    let only_bad = system_alert_notifications_result(
        &run(&granted),
        &SystemAlertsReading {
            policies: Ok(vec![unidentifiable.clone()]),
        },
        &settings(Some(&["Suspicious login"]), None),
    );
    assert_eq!(only_bad.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        only_bad.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        only_bad.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        !only_bad
            .observations()
            .iter()
            .any(|obs| obs.key.starts_with("missing-rule-"))
    );
    assert!(
        only_bad
            .observations()
            .iter()
            .any(|obs| obs.key == "unverified-rule-0")
    );
    assert_eq!(replay(&only_bad), Outcome::InsufficientEvidence);

    let forged_fail = readdressed(&only_bad, |doc| {
        doc["outcome"] = json!("failed");
    });
    assert!(
        forged_fail
            .replay_judged(
                [SYSTEM_ALERT_NOTIFICATIONS],
                &[SYSTEM_ALERT_NOTIFICATIONS_JUDGE],
            )
            .is_err()
    );

    // 2. Compliant matching policy alongside an unidentifiable policy -> InsufficientEvidence
    // (NOT false Passed), replays offline as InsufficientEvidence, and tampering to Passed fails.
    let with_compliant = system_alert_notifications_result(
        &run(&granted),
        &SystemAlertsReading {
            policies: Ok(vec![compliant, unidentifiable]),
        },
        &settings(Some(&["Suspicious login"]), None),
    );
    assert_eq!(with_compliant.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        with_compliant.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        with_compliant.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert_eq!(replay(&with_compliant), Outcome::InsufficientEvidence);

    let forged_pass = readdressed(&with_compliant, |doc| {
        doc["outcome"] = json!("passed");
    });
    assert!(
        forged_pass
            .replay_judged(
                [SYSTEM_ALERT_NOTIFICATIONS],
                &[SYSTEM_ALERT_NOTIFICATIONS_JUDGE],
            )
            .is_err()
    );
}
