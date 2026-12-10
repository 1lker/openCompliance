use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::Query,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde_json::{Value, json};

use super::{
    AlertCenterStatus, AlertRuleState, RuleFindingKind, SETTING, SystemAlertPolicy, decode_policy,
    evaluate, recipient_matches_approved, valid_recipient_or_domain, valid_required_rule_name,
};
use crate::google_workspace::{
    Outcome, POLICY_SCOPE, READ_SCOPE, SCOPES, SourceError, policy::Policy,
    tests::directory_serving,
};

const POLICIES: &str = "/v1/policies";

fn all_scopes() -> Vec<String> {
    SCOPES.iter().map(ToString::to_string).collect()
}

fn alert_policy_json(
    name: &str,
    display_name: &str,
    state: &str,
    alert_center_status: &str,
    severity: Option<&str>,
    recipients: Option<Vec<&str>>,
) -> Value {
    let mut config = json!({ "status": alert_center_status });
    if let Some(sev) = severity {
        config["severity"] = json!(sev);
    }
    let mut alert_center_action = json!({ "alertCenterConfig": config });
    if let Some(list) = recipients {
        alert_center_action["recipients"] = json!(list);
    }
    json!({
        "name": format!("policies/{name}"),
        "customer": "customers/Cfixture",
        "type": "SYSTEM",
        "setting": {
            "type": format!("settings/{SETTING}"),
            "value": {
                "display_name": display_name,
                "description": format!("Alerts for {display_name}"),
                "state": state,
                "action": {
                    "alertCenterAction": alert_center_action
                }
            }
        }
    })
}

fn decoded(value: Value) -> SystemAlertPolicy {
    let policy: Policy = serde_json::from_value(value).unwrap();
    decode_policy(&policy)
}

#[tokio::test]
async fn lists_every_page_with_documented_cel_filter_and_retries_429() {
    let limited = Arc::new(AtomicUsize::new(0));
    let counter = limited.clone();
    let app = Router::new().route(
        POLICIES,
        get(
            async move |Query(query): Query<HashMap<String, String>>, headers: HeaderMap| {
                assert_eq!(headers["authorization"], "Bearer fixture-access");
                assert_eq!(
                    query["filter"],
                    r#"customer == "customers/Cfixture" && setting.type.matches('^(settings/)?rule\\.system_defined_alerts$')"#
                );
                assert_eq!(query["pageSize"], "100");
                assert!(query["fields"].starts_with("policies("));
                match query.get("pageToken").map(String::as_str) {
                    None => Json(json!({
                        "policies": [alert_policy_json(
                            "rule-a",
                            "Suspicious login",
                            "ACTIVE",
                            "ENABLED",
                            Some("HIGH"),
                            Some(vec!["SOC@Northwind.Example"]),
                        )],
                        "nextPageToken": "empty-page"
                    }))
                    .into_response(),
                    Some("empty-page") => {
                        Json(json!({ "nextPageToken": "last-page" })).into_response()
                    }
                    Some("last-page") => {
                        if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                            return StatusCode::TOO_MANY_REQUESTS.into_response();
                        }
                        Json(json!({
                            "policies": [alert_policy_json(
                                "rule-b",
                                "Leaked password",
                                "ACTIVE",
                                "ENABLED",
                                Some("HIGH"),
                                Some(vec!["ciso@northwind.example"]),
                            )]
                        }))
                        .into_response()
                    }
                    _ => StatusCode::BAD_REQUEST.into_response(),
                }
            },
        ),
    );
    let directory = directory_serving(app)
        .await
        .with_backoff_unit(Duration::from_millis(1));
    let reading = directory
        .read_system_alert_policies("Cfixture", &[POLICY_SCOPE.to_owned()], "fixture-access")
        .await;
    let policies = reading.policies.unwrap();
    assert_eq!(policies.len(), 2);
    assert_eq!(policies[0].name, "policies/rule-a");
    assert_eq!(policies[0].display_name, "Suspicious login");
    assert_eq!(policies[0].state, AlertRuleState::Active);
    assert_eq!(policies[0].alert_center_status, AlertCenterStatus::Enabled);
    assert_eq!(policies[0].alert_center_severity.as_deref(), Some("HIGH"));
    assert_eq!(
        policies[0].recipients,
        Some(vec!["soc@northwind.example".to_owned()])
    );
    assert_eq!(policies[1].name, "policies/rule-b");
    assert_eq!(limited.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn missing_policy_scope_refuses_without_calling_google() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let app = Router::new().route(
        POLICIES,
        get(async move || {
            counter.fetch_add(1, Ordering::SeqCst);
            StatusCode::OK
        }),
    );
    let directory = directory_serving(app).await;
    let reading = directory
        .read_system_alert_policies("Cfixture", &[READ_SCOPE.to_owned()], "fixture-access")
        .await;
    assert_eq!(reading.policies, Err(SourceError::ScopeDenied));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn truncated_pagination_403_429_and_cyclic_tokens_return_errors_never_partial_policies() {
    for (status, expected) in [
        (StatusCode::FORBIDDEN, SourceError::ScopeDenied),
        (StatusCode::UNAUTHORIZED, SourceError::Authentication),
        (StatusCode::TOO_MANY_REQUESTS, SourceError::RateLimited),
        (StatusCode::INTERNAL_SERVER_ERROR, SourceError::Unavailable),
    ] {
        let app = Router::new().route(
            POLICIES,
            get(async move |Query(query): Query<HashMap<String, String>>| {
                if query.contains_key("pageToken") {
                    return status.into_response();
                }
                Json(json!({
                    "policies": [alert_policy_json(
                        "rule-a",
                        "Suspicious login",
                        "ACTIVE",
                        "ENABLED",
                        Some("HIGH"),
                        Some(vec!["ciso@northwind.example"]),
                    )],
                    "nextPageToken": "page-2"
                }))
                .into_response()
            }),
        );
        let directory = directory_serving(app)
            .await
            .with_backoff_unit(Duration::from_millis(1));
        let reading = directory
            .read_system_alert_policies("Cfixture", &all_scopes(), "fixture-access")
            .await;
        assert_eq!(reading.policies, Err(expected), "{status}");
    }

    // Cyclic nextPageToken must abort pagination with InvalidResponse.
    let cyclic = Router::new().route(
        POLICIES,
        get(async move || {
            Json(json!({
                "policies": [alert_policy_json(
                    "rule-a",
                    "Suspicious login",
                    "ACTIVE",
                    "ENABLED",
                    Some("HIGH"),
                    Some(vec!["ciso@northwind.example"]),
                )],
                "nextPageToken": "loop-token"
            }))
        }),
    );
    let directory = directory_serving(cyclic).await;
    let reading = directory
        .read_system_alert_policies("Cfixture", &all_scopes(), "fixture-access")
        .await;
    assert_eq!(reading.policies, Err(SourceError::InvalidResponse));
}

#[tokio::test]
async fn cross_customer_or_wrong_setting_type_is_rejected() {
    let mut wrong_customer = alert_policy_json(
        "rule-a",
        "Suspicious login",
        "ACTIVE",
        "ENABLED",
        Some("HIGH"),
        Some(vec!["ciso@northwind.example"]),
    );
    wrong_customer["customer"] = json!("customers/Cother");

    let mut wrong_setting = alert_policy_json(
        "rule-b",
        "Suspicious login",
        "ACTIVE",
        "ENABLED",
        Some("HIGH"),
        Some(vec!["ciso@northwind.example"]),
    );
    wrong_setting["setting"]["type"] = json!("settings/security.two_step_verification_enforcement");

    for payload in [wrong_customer, wrong_setting] {
        let app = Router::new().route(
            POLICIES,
            get(async move || Json(json!({ "policies": [payload] }))),
        );
        let directory = directory_serving(app).await;
        let reading = directory
            .read_system_alert_policies("Cfixture", &all_scopes(), "fixture-access")
            .await;
        assert_eq!(reading.policies, Err(SourceError::InvalidResponse));
    }

    let directory = directory_serving(Router::new()).await;
    assert_eq!(
        directory
            .read_system_alert_policies("my_customer", &all_scopes(), "fixture-access")
            .await
            .policies,
        Err(SourceError::Configuration)
    );
}

#[test]
fn evaluates_all_acceptance_outcomes_for_active_inactive_disabled_recipients_and_allowlist() {
    let active_ciso = decoded(alert_policy_json(
        "suspicious-login-id",
        "Suspicious login",
        "ACTIVE",
        "ENABLED",
        Some("HIGH"),
        Some(vec!["CISO@Northwind.Example", "ops@northwind.example"]),
    ));
    let active_other = decoded(alert_policy_json(
        "leaked-password-id",
        "Leaked password",
        "ACTIVE",
        "ENABLED",
        Some("HIGH"),
        Some(vec!["helpdesk@other.example"]),
    ));
    let inactive = decoded(alert_policy_json(
        "inactive-id",
        "User suspended",
        "INACTIVE",
        "ENABLED",
        Some("MEDIUM"),
        Some(vec!["ciso@northwind.example"]),
    ));
    let disabled_ac = decoded(alert_policy_json(
        "disabled-ac-id",
        "Government-backed attack",
        "ACTIVE",
        "DISABLED",
        Some("HIGH"),
        Some(vec!["ciso@northwind.example"]),
    ));
    let empty_recipients = decoded(alert_policy_json(
        "empty-rec-id",
        "Admin settings changed",
        "ACTIVE",
        "ENABLED",
        Some("MEDIUM"),
        Some(vec![]),
    ));
    let omitted_recipients = decoded(alert_policy_json(
        "omitted-rec-id",
        "Primary admin changed",
        "ACTIVE",
        "ENABLED",
        Some("HIGH"),
        None,
    ));

    let all = vec![
        active_ciso,
        active_other,
        inactive,
        disabled_ac,
        empty_recipients,
        omitted_recipients,
    ];

    // (1a) Active + Alert Center ENABLED + non-empty recipients, allowlist omitted -> Passed.
    let pass_no_allowlist = evaluate(
        &all,
        Some(&[
            "Suspicious login".to_owned(),
            "leaked-password-id".to_owned(),
        ]),
        None,
    );
    assert_eq!(pass_no_allowlist.outcome, Outcome::Passed);

    // (1a) Matching by display_name and policies/<id> with approved email / domain -> Passed.
    let pass_with_allowlist = evaluate(
        &all,
        Some(&[
            "suspicious login".to_owned(),
            "policies/suspicious-login-id".to_owned(),
        ]),
        Some(&["ciso@northwind.example".to_owned()]),
    );
    assert_eq!(pass_with_allowlist.outcome, Outcome::Passed);

    let pass_with_domain = evaluate(
        &all,
        Some(&["Suspicious login".to_owned()]),
        Some(&["@northwind.example".to_owned()]),
    );
    assert_eq!(pass_with_domain.outcome, Outcome::Passed);

    // (1b) Required rule INACTIVE -> Failed.
    let fail_inactive = evaluate(&all, Some(&["User suspended".to_owned()]), None);
    assert_eq!(fail_inactive.outcome, Outcome::Failed);
    assert_eq!(
        fail_inactive.assessments[0].issues,
        vec![RuleFindingKind::Inactive]
    );

    // (1c) Alert Center delivery DISABLED -> Failed.
    let fail_disabled = evaluate(&all, Some(&["Government-backed attack".to_owned()]), None);
    assert_eq!(fail_disabled.outcome, Outcome::Failed);
    assert_eq!(
        fail_disabled.assessments[0].issues,
        vec![RuleFindingKind::AlertCenterDisabled]
    );

    // (1d) Empty recipients (explicit [] and proto3-omitted) -> Failed.
    let fail_empty = evaluate(
        &all,
        Some(&[
            "Admin settings changed".to_owned(),
            "Primary admin changed".to_owned(),
        ]),
        None,
    );
    assert_eq!(fail_empty.outcome, Outcome::Failed);
    assert!(
        fail_empty
            .assessments
            .iter()
            .all(|assessment| assessment.issues == vec![RuleFindingKind::EmptyRecipients])
    );

    // (1e) Recipients present but missing operator-required CISO/security address -> Failed.
    let fail_unapproved = evaluate(
        &all,
        Some(&["Leaked password".to_owned()]),
        Some(&["ciso@northwind.example".to_owned()]),
    );
    assert_eq!(fail_unapproved.outcome, Outcome::Failed);
    assert_eq!(
        fail_unapproved.assessments[0].issues,
        vec![RuleFindingKind::MissingApprovedRecipient]
    );

    // Required rule missing from complete listing -> Failed.
    let fail_missing = evaluate(&all, Some(&["Nonexistent alert rule".to_owned()]), None);
    assert_eq!(fail_missing.outcome, Outcome::Failed);
    assert_eq!(
        fail_missing.assessments[0].issues,
        vec![RuleFindingKind::Missing]
    );

    // Unset or empty required rules -> InsufficientEvidence.
    let unset = evaluate(&all, None, None);
    assert_eq!(unset.outcome, Outcome::InsufficientEvidence);
    assert!(unset.required_rules_unset);

    let empty_req = evaluate(&all, Some(&[]), None);
    assert_eq!(empty_req.outcome, Outcome::InsufficientEvidence);
    assert!(empty_req.required_rules_unset);
}

#[test]
fn malformed_or_unknown_policy_fields_never_pass() {
    let unknown_state = decoded(alert_policy_json(
        "rule-1",
        "Suspicious login",
        "PAUSED",
        "ENABLED",
        Some("HIGH"),
        Some(vec!["ciso@northwind.example"]),
    ));
    let res = evaluate(
        &[unknown_state],
        Some(&["Suspicious login".to_owned()]),
        None,
    );
    assert_eq!(res.outcome, Outcome::InsufficientEvidence);
    assert_eq!(res.assessments[0].issues, vec![RuleFindingKind::Unreadable]);

    let malformed_recipients = decoded(json!({
        "name": "policies/rule-2",
        "customer": "customers/Cfixture",
        "setting": {
            "type": format!("settings/{SETTING}"),
            "value": {
                "display_name": "Suspicious login",
                "state": "ACTIVE",
                "action": {
                    "alertCenterAction": {
                        "alertCenterConfig": { "status": "ENABLED", "severity": "HIGH" },
                        "recipients": "not-an-array"
                    }
                }
            }
        }
    }));
    let res = evaluate(
        &[malformed_recipients],
        Some(&["Suspicious login".to_owned()]),
        None,
    );
    assert_eq!(res.outcome, Outcome::InsufficientEvidence);
    assert_eq!(res.assessments[0].issues, vec![RuleFindingKind::Unreadable]);
}

#[test]
fn recipient_validation_and_domain_matching_prevent_spoofing() {
    assert!(valid_required_rule_name("Suspicious login"));
    assert!(!valid_required_rule_name("   "));
    assert!(!valid_required_rule_name("Bad\nRule"));

    for ok in [
        "ciso@northwind.example",
        "SOC+Alerts@sub.northwind.example",
        "northwind.example",
        "@northwind.example",
    ] {
        assert!(valid_recipient_or_domain(ok), "{ok}");
    }
    for bad in [
        "",
        "   ",
        "localhost",
        "@localhost",
        "user@",
        "@",
        "a@@b.example",
        "user@-bad.example",
        "user@bad-.example",
        "user@bad..example",
        "bad email@northwind.example",
        ".lead@northwind.example",
        "trail.@northwind.example",
        "two..dots@northwind.example",
        "bad\n@northwind.example",
    ] {
        assert!(!valid_recipient_or_domain(bad), "{bad}");
    }

    assert!(recipient_matches_approved(
        "CISO@Northwind.Example",
        &["ciso@northwind.example".to_owned()]
    ));
    assert!(recipient_matches_approved(
        "soc@northwind.example",
        &["northwind.example".to_owned()]
    ));
    assert!(recipient_matches_approved(
        "soc@northwind.example",
        &["@northwind.example".to_owned()]
    ));
    assert!(!recipient_matches_approved(
        "soc@evil-northwind.example",
        &["northwind.example".to_owned()]
    ));
    assert!(!recipient_matches_approved(
        "soc@sub.northwind.example",
        &["@northwind.example".to_owned()]
    ));
}

#[tokio::test]
async fn unidentifiable_setting_value_or_display_name_fails_closed_at_listing_and_evaluation() {
    let cases = [
        (
            "null setting.value",
            json!({
                "name": "policies/rule-null-value",
                "customer": "customers/Cfixture",
                "setting": { "type": format!("settings/{SETTING}"), "value": null }
            }),
        ),
        (
            "non-object setting.value",
            json!({
                "name": "policies/rule-scalar-value",
                "customer": "customers/Cfixture",
                "setting": { "type": format!("settings/{SETTING}"), "value": "unexpected" }
            }),
        ),
        (
            "missing display_name",
            json!({
                "name": "policies/rule-missing-name",
                "customer": "customers/Cfixture",
                "setting": {
                    "type": format!("settings/{SETTING}"),
                    "value": {
                        "state": "ACTIVE",
                        "action": {
                            "alertCenterAction": {
                                "alertCenterConfig": { "status": "ENABLED", "severity": "HIGH" },
                                "recipients": ["ciso@northwind.example"]
                            }
                        }
                    }
                }
            }),
        ),
        (
            "empty display_name",
            alert_policy_json(
                "rule-empty-name",
                "   ",
                "ACTIVE",
                "ENABLED",
                Some("HIGH"),
                Some(vec!["ciso@northwind.example"]),
            ),
        ),
        (
            "non-string display_name",
            json!({
                "name": "policies/rule-int-name",
                "customer": "customers/Cfixture",
                "setting": {
                    "type": format!("settings/{SETTING}"),
                    "value": {
                        "display_name": 123,
                        "state": "ACTIVE",
                        "action": {
                            "alertCenterAction": {
                                "alertCenterConfig": { "status": "ENABLED", "severity": "HIGH" },
                                "recipients": ["ciso@northwind.example"]
                            }
                        }
                    }
                }
            }),
        ),
    ];

    let compliant = decoded(alert_policy_json(
        "rule-login",
        "Suspicious login",
        "ACTIVE",
        "ENABLED",
        Some("HIGH"),
        Some(vec!["ciso@northwind.example"]),
    ));

    for (label, raw) in cases {
        // 1. Live listing rejects unidentifiable policies as InvalidResponse.
        let payload = raw.clone();
        let app = Router::new().route(
            POLICIES,
            get(async move || Json(json!({ "policies": [payload] }))),
        );
        let directory = directory_serving(app).await;
        let reading = directory
            .read_system_alert_policies("Cfixture", &all_scopes(), "fixture-access")
            .await;
        assert_eq!(
            reading.policies,
            Err(SourceError::InvalidResponse),
            "list_system_alert_policies: {label}"
        );

        // 2. Decoded policy marks unreadable + unidentifiable.
        let bad = decoded(raw);
        assert!(bad.unreadable, "decode_policy unreadable: {label}");
        assert!(bad.is_unidentifiable(), "is_unidentifiable: {label}");

        // 3. Evaluator with only the unidentifiable policy returns InsufficientEvidence (NOT
        // false Failed/Missing).
        let only_bad = evaluate(
            std::slice::from_ref(&bad),
            Some(&["Suspicious login".to_owned()]),
            None,
        );
        assert_eq!(
            only_bad.outcome,
            Outcome::InsufficientEvidence,
            "only unidentifiable: {label}"
        );
        assert_eq!(
            only_bad.assessments[0].issues,
            vec![RuleFindingKind::Unreadable],
            "must not emit Missing: {label}"
        );

        // 4. Evaluator with a compliant required policy alongside the unidentifiable policy
        // returns InsufficientEvidence (NOT false Passed).
        let with_compliant = evaluate(
            &[compliant.clone(), bad],
            Some(&["Suspicious login".to_owned()]),
            None,
        );
        assert_eq!(
            with_compliant.outcome,
            Outcome::InsufficientEvidence,
            "compliant + unidentifiable: {label}"
        );
        assert_eq!(with_compliant.unidentifiable_policies, 1, "{label}");
    }
}

#[test]
fn non_email_empty_or_control_char_recipients_fail_closed_as_unreadable() {
    for bad_recipient in [
        "",
        "   ",
        "not-an-email",
        "user@localhost",
        "bad\nrecipient@northwind.example",
        "ciso@northwind.example\n",
        "bad email@northwind.example",
    ] {
        let policy = decoded(alert_policy_json(
            "rule-bad-rec",
            "Suspicious login",
            "ACTIVE",
            "ENABLED",
            Some("HIGH"),
            Some(vec![bad_recipient]),
        ));
        assert!(
            policy.unreadable,
            "expected unreadable for {bad_recipient:?}"
        );
        assert_eq!(
            policy.recipients, None,
            "expected None recipients for {bad_recipient:?}"
        );
        let res = evaluate(&[policy], Some(&["Suspicious login".to_owned()]), None);
        assert_eq!(
            res.outcome,
            Outcome::InsufficientEvidence,
            "must never pass on {bad_recipient:?}"
        );
        assert_eq!(res.assessments[0].issues, vec![RuleFindingKind::Unreadable]);
    }
}
