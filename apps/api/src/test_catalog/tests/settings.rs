use super::*;

async fn put(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    put_raw(app, path, cookie, body.to_string()).await
}

async fn put_raw(app: &Router, path: &str, cookie: &str, raw_body: String) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::put(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(raw_body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn essential_eight_test_settings_routes_enforce_provider_bounds_roles_and_not_found() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let app = app(&pool, None);

    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let reviewer = sign_in(&pool, &app, &workspace, "reviewer", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let other_operator = sign_in(&pool, &app, &other_workspace, "other", Role::Operator).await;

    let too_many_securityhub_products: Vec<String> =
        (1..=21).map(|index| format!("Product{index:02}")).collect();

    // Provider-documented out-of-range and invalid inputs across AWS, Google Cloud, and Azure
    // (including out-of-u16 JsonDataError values -1 and 70000) return HTTP 400 naming the
    // parameter in both `parameter` and `detail`.
    let refused_cases: [(&str, &str, Value); 30] = [
        // Out-of-u16 JsonDataError -> must still return invalid_test_setting naming the parameter.
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            json!({"state": "operator", "value": {"kind": "days", "days": -1}}),
        ),
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 70000}}),
        ),
        // AWS provider bounds
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
        ),
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 31}}),
        ),
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
        ),
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36501}}),
        ),
        (
            "aws-s3-object-lock-compliance",
            "s3_object_lock_min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
        ),
        (
            "aws-s3-object-lock-compliance",
            "s3_object_lock_min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36501}}),
        ),
        (
            "aws-backup-vault-security-and-resilience",
            "backup_resilience_mode",
            json!({"state": "operator", "value": {"kind": "label", "label": "cross_region"}}),
        ),
        (
            "aws-backup-vault-security-and-resilience",
            "backup_resilience_mode",
            json!({"state": "operator", "value": {"kind": "label", "label": "invalid"}}),
        ),
        (
            "aws-backup-vault-security-and-resilience",
            "backup_require_cmk",
            json!({"state": "operator", "value": {"kind": "label", "label": "maybe"}}),
        ),
        (
            "aws-cloudwatch-app-control-event-logging",
            "cw_app_control_event_window_hours",
            json!({"state": "operator", "value": {"kind": "label", "label": "0"}}),
        ),
        (
            "aws-ssm-app-control-compliance",
            "app_control_association",
            json!({
                "state": "operator",
                "value": {"kind": "label", "label": "arn:aws:ssm:us-east-1:111122223333:document/MyDoc"}
            }),
        ),
        (
            "aws-account-security-contact",
            "approved_security_contacts",
            json!({"state": "operator", "value": {"kind": "names", "names": ["not-an-email"]}}),
        ),
        (
            "aws-cloudtrail-log-protection",
            "min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36501}}),
        ),
        (
            "aws-cloudwatch-log-group-protection",
            "min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 3654}}),
        ),
        (
            "aws-cloudwatch-server-log-forwarding-and-alerts",
            "siem_destination_arns",
            json!({"state": "operator", "value": {"kind": "names", "names": ["arn:aws:firehose:::*"]}}),
        ),
        (
            "aws-inspector-scanning-coverage",
            "require_ec2_hybrid_discovery",
            json!({"state": "operator", "value": {"kind": "label", "label": "maybe"}}),
        ),
        (
            "aws-security-findings-timely-triage",
            "min_severity",
            json!({"state": "operator", "value": {"kind": "label", "label": "severe"}}),
        ),
        (
            "aws-security-findings-timely-triage",
            "high_triage_sla_hours",
            json!({"state": "operator", "value": {"kind": "label", "label": "0"}}),
        ),
        (
            "aws-security-findings-timely-triage",
            "securityhub_threat_products",
            json!({
                "state": "operator",
                "value": {"kind": "names", "names": too_many_securityhub_products}
            }),
        ),
        // Google Cloud provider bounds
        (
            "google-cloud.backupdr-plan-coverage-and-jobs",
            "min_backup_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
        ),
        (
            "google-cloud.backupdr-plan-coverage-and-jobs",
            "min_backup_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36136}}),
        ),
        (
            "google-cloud.storage-bucket-lock-immutability",
            "min_backup_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
        ),
        (
            "google-cloud.storage-bucket-lock-immutability",
            "min_backup_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36526}}),
        ),
        // Azure provider bounds
        (
            "azure-backup-vault-security-and-resilience",
            "backup_soft_delete_min_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 13}}),
        ),
        (
            "azure-backup-vault-security-and-resilience",
            "backup_soft_delete_min_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 181}}),
        ),
        (
            "azure-backup-vault-security-and-resilience",
            "backup_required_redundancy",
            json!({"state": "operator", "value": {"kind": "names", "names": ["LocallyRedundant"]}}),
        ),
        (
            "azure-backup-vault-immutability-lock",
            "require_backup_mua",
            json!({"state": "operator", "value": {"kind": "label", "label": "yes"}}),
        ),
        (
            "google-cloud.unsupported-online-service-runtimes",
            "support_date_overrides",
            json!({
                "state": "operator",
                "value": {
                    "kind": "names",
                    "names": ["cloudfunctions:python310=2028-01-01"]
                }
            }),
        ),
    ];

    for (rule_id, key, payload) in refused_cases {
        let path = format!("/api/test-catalog/{rule_id}/settings/{key}");
        let (status, body) = put(&app, &path, &operator, payload.clone()).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{rule_id}.{key} {payload}: {body}"
        );
        assert_eq!(
            body["error"], "invalid_test_setting",
            "{rule_id}.{key}: {body}"
        );
        assert_eq!(body["parameter"], key, "{rule_id}.{key}: {body}");
        let detail = body["detail"].as_str().unwrap_or("");
        assert!(
            detail.to_ascii_lowercase().contains(key),
            "{rule_id}.{key} detail must name the parameter: {detail}"
        );
    }

    // IAN-442 support_date_overrides rejects conflicting duplicate keys and invalid calendar dates.
    for payload in [
        json!({
            "state": "operator",
            "value": {
                "kind": "names",
                "names": ["ubuntu:22.04=2027-04-30", "Ubuntu:22.04=2030-04-30"]
            }
        }),
        json!({
            "state": "operator",
            "value": {
                "kind": "names",
                "names": ["ubuntu:22.04=2026-02-30"]
            }
        }),
    ] {
        let path = "/api/test-catalog/aws-ssm-os-version-and-eol/settings/support_date_overrides";
        let (status, body) = put(&app, path, &operator, payload.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}: {body}");
        assert_eq!(body["error"], "invalid_test_setting", "{body}");
        assert_eq!(body["parameter"], "support_date_overrides", "{body}");
        assert!(body["detail"].as_str().is_some(), "{body}");
    }

    // Malformed JSON syntax still returns 400 invalid_request (ApiError shape, no parameter/detail).
    let (status, body) = put_raw(
        &app,
        "/api/test-catalog/aws-backup-plan-coverage-and-jobs/settings/backup_max_job_age_days",
        &operator,
        "{not valid json".to_owned(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request", "{body}");
    assert!(body.get("parameter").is_none(), "{body}");
    assert!(body.get("detail").is_none(), "{body}");

    let max_securityhub_products: Vec<String> =
        (1..=20).map(|index| format!("Product{index:02}")).collect();

    // Boundary valid values succeed with HTTP 200 and normalize canonical forms.
    let accepted_cases: [(&str, &str, Value, Value); 22] = [
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 1}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 1}}),
        ),
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 30}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 30}}),
        ),
        (
            "aws-backup-plan-coverage-and-jobs",
            "backup_min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36500}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 36500}}),
        ),
        (
            "aws-backup-vault-security-and-resilience",
            "backup_resilience_mode",
            json!({"state": "operator", "value": {"kind": "label", "label": "Cross-Region"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "cross-region"}}),
        ),
        (
            "aws-backup-vault-security-and-resilience",
            "backup_require_cmk",
            json!({"state": "operator", "value": {"kind": "label", "label": "TRUE"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
        ),
        (
            "google-cloud.backupdr-plan-coverage-and-jobs",
            "min_backup_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36135}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 36135}}),
        ),
        (
            "google-cloud.storage-bucket-lock-immutability",
            "min_backup_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36525}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 36525}}),
        ),
        (
            "azure-backup-vault-security-and-resilience",
            "backup_soft_delete_min_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
        ),
        (
            "azure-backup-vault-security-and-resilience",
            "backup_soft_delete_min_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 180}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 180}}),
        ),
        (
            "azure-backup-vault-immutability-lock",
            "require_backup_mua",
            json!({"state": "operator", "value": {"kind": "label", "label": "false"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "false"}}),
        ),
        (
            "aws-ssm-os-version-and-eol",
            "support_date_overrides",
            json!({"state": "operator", "value": {"kind": "names", "names": ["Amazon Linux:2023=2031-06-30"]}}),
            json!({"state": "operator", "value": {"kind": "names", "names": ["amazon linux:2023=2031-06-30"]}}),
        ),
        (
            "aws-account-security-contact",
            "approved_security_contacts",
            json!({"state": "operator", "value": {"kind": "names", "names": ["SecOps@Example.COM", "@Corp.Example"]}}),
            json!({"state": "operator", "value": {"kind": "names", "names": ["@corp.example", "secops@example.com"]}}),
        ),
        (
            "aws-cloudtrail-log-protection",
            "min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 36500}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 36500}}),
        ),
        (
            "aws-cloudtrail-log-protection",
            "approved_log_admin_principals",
            json!({"state": "operator", "value": {"kind": "names", "names": ["arn:aws:iam::111122223333:role/LogAdmin"]}}),
            json!({"state": "operator", "value": {"kind": "names", "names": ["arn:aws:iam::111122223333:role/logadmin"]}}),
        ),
        (
            "aws-cloudwatch-log-group-protection",
            "min_retention_days",
            json!({"state": "operator", "value": {"kind": "days", "days": 3653}}),
            json!({"state": "operator", "value": {"kind": "days", "days": 3653}}),
        ),
        (
            "aws-cloudwatch-log-group-protection",
            "allow_never_expire",
            json!({"state": "operator", "value": {"kind": "label", "label": "FALSE"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "false"}}),
        ),
        (
            "aws-cloudwatch-server-log-forwarding-and-alerts",
            "required_metric_filter_alarms",
            json!({"state": "operator", "value": {"kind": "names", "names": ["prod:ssh-brute-force", "cis:root*login"]}}),
            json!({"state": "operator", "value": {"kind": "names", "names": ["cis:root*login", "prod:ssh-brute-force"]}}),
        ),
        (
            "aws-cloudwatch-server-log-forwarding-and-alerts",
            "verify_ssm_manage_agent",
            json!({"state": "operator", "value": {"kind": "label", "label": "TRUE"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
        ),
        (
            "aws-inspector-scanning-coverage",
            "require_ec2_hybrid_discovery",
            json!({"state": "operator", "value": {"kind": "label", "label": "TRUE"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "true"}}),
        ),
        (
            "aws-security-findings-timely-triage",
            "min_severity",
            json!({"state": "operator", "value": {"kind": "label", "label": "HIGH"}}),
            json!({"state": "operator", "value": {"kind": "label", "label": "high"}}),
        ),
        (
            "aws-security-findings-timely-triage",
            "securityhub_threat_products",
            json!({"state": "operator", "value": {"kind": "names", "names": max_securityhub_products}}),
            json!({"state": "operator", "value": {"kind": "names", "names": max_securityhub_products}}),
        ),
        (
            "aws-security-findings-timely-triage",
            "securityhub_threat_products",
            json!({"state": "operator", "value": {"kind": "names", "names": ["Inspector", "GuardDuty"]}}),
            json!({"state": "operator", "value": {"kind": "names", "names": ["GuardDuty", "Inspector"]}}),
        ),
    ];

    for (rule_id, key, payload, expected_current) in accepted_cases {
        let path = format!("/api/test-catalog/{rule_id}/settings/{key}");
        let (status, body) = put(&app, &path, &operator, payload).await;
        assert_eq!(status, StatusCode::OK, "{rule_id}.{key}: {body}");
        let setting = body["settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["key"] == key)
            .unwrap_or_else(|| panic!("{rule_id}.{key} missing from response: {body}"));
        assert_eq!(setting["current"], expected_current, "{rule_id}.{key}");
    }

    // Another workspace remains unaffected (still unset) while workspace A sees its saved value.
    let (status, other_detail) = get(
        &app,
        "/api/test-catalog/aws-backup-plan-coverage-and-jobs",
        &other_operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{other_detail}");
    let other_age = other_detail["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["key"] == "backup_max_job_age_days")
        .unwrap();
    assert_eq!(other_age["current"], json!({"state": "unset"}));

    // Unauthorized roles are refused with 403 role_not_allowed.
    for (role_label, cookie) in [
        ("reviewer", &reviewer),
        ("tester", &tester),
        ("participant", &participant),
    ] {
        let (status, body) = put(
            &app,
            "/api/test-catalog/aws-backup-plan-coverage-and-jobs/settings/backup_max_job_age_days",
            cookie,
            json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{role_label}: {body}");
        assert_eq!(body["error"], "role_not_allowed", "{role_label}: {body}");
    }

    // Unknown rule and unknown parameter return 404.
    for path in [
        "/api/test-catalog/aws-does-not-exist/settings/backup_max_job_age_days",
        "/api/test-catalog/aws-backup-plan-coverage-and-jobs/settings/no_such_parameter",
    ] {
        let (status, _) = put(&app, path, &operator, json!({"state": "cleared"})).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[test]
fn test_setting_parameter_inputs_match_validators_and_catalog() {
    use open_compliance_connectors::test_settings::{
        Bounds, Control, Kind, MAX_DAYS, SUPPORT_DATE_OVERRIDES_KEY, TestParameterValue,
    };

    let registered: BTreeMap<(&str, &str), &open_compliance_connectors::test_settings::Parameter> =
        super::rule_parameters()
            .flat_map(|rule| {
                rule.parameters
                    .iter()
                    .map(move |parameter| ((rule.rule_id, parameter.key), parameter))
            })
            .collect();

    // Every explicit RuleParameterInput resolves to a real registered parameter with no duplicates.
    let mut seen_inputs = BTreeSet::new();
    for entry in super::rule_parameter_inputs() {
        assert!(
            seen_inputs.insert((entry.rule_id, entry.key)),
            "duplicate RuleParameterInput for {}.{}",
            entry.rule_id,
            entry.key
        );
        assert!(
            registered.contains_key(&(entry.rule_id, entry.key)),
            "RuleParameterInput {}.{} does not match any registered rule parameter",
            entry.rule_id,
            entry.key
        );
    }

    // Every registered parameter across all connectors has input metadata consistent with its Kind
    // and Parameter::accepts validator.
    for (&(rule_id, key), parameter) in &registered {
        let input = super::parameter_input(rule_id, parameter);
        let max_days = u32::from(MAX_DAYS);
        match input.control {
            Control::Days => {
                assert_eq!(parameter.kind, Kind::Days, "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
                let bounds = input
                    .bounds
                    .unwrap_or_else(|| panic!("{rule_id}.{key} days control must declare bounds"));
                let max = bounds
                    .max
                    .unwrap_or_else(|| panic!("{rule_id}.{key} days control must declare max"));
                assert!(bounds.min <= max && max <= max_days, "{rule_id}.{key}");
                assert!(
                    parameter.accepts(&TestParameterValue::Days {
                        days: u16::try_from(bounds.min).unwrap(),
                    }),
                    "{rule_id}.{key} must accept min {}",
                    bounds.min
                );
                if bounds.min > 0 {
                    assert!(
                        !parameter.accepts(&TestParameterValue::Days {
                            days: u16::try_from(bounds.min - 1).unwrap(),
                        }),
                        "{rule_id}.{key} must reject min - 1 ({})",
                        bounds.min - 1
                    );
                }
                assert!(
                    parameter.accepts(&TestParameterValue::Days {
                        days: u16::try_from(max).unwrap(),
                    }),
                    "{rule_id}.{key} must accept max {max}"
                );
                if max < max_days {
                    assert!(
                        !parameter.accepts(&TestParameterValue::Days {
                            days: u16::try_from(max + 1).unwrap(),
                        }),
                        "{rule_id}.{key} must reject max + 1 ({})",
                        max + 1
                    );
                }
            }
            Control::Count => {
                assert_eq!(parameter.kind, Kind::Count, "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
                let bounds = input
                    .bounds
                    .unwrap_or_else(|| panic!("{rule_id}.{key} count control must declare bounds"));
                let max = bounds
                    .max
                    .unwrap_or_else(|| panic!("{rule_id}.{key} count control must declare max"));
                assert!(bounds.min <= max, "{rule_id}.{key}");
                assert!(
                    parameter.accepts(&TestParameterValue::Count { count: bounds.min }),
                    "{rule_id}.{key} must accept min {}",
                    bounds.min
                );
                assert!(
                    parameter.accepts(&TestParameterValue::Count { count: max }),
                    "{rule_id}.{key} must accept max {max}"
                );
            }
            Control::Hours => {
                assert_eq!(parameter.kind, Kind::Label, "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
                let bounds = input
                    .bounds
                    .unwrap_or_else(|| panic!("{rule_id}.{key} hours control must declare bounds"));
                assert!(
                    parameter.accepts(&TestParameterValue::Label {
                        label: bounds.min.to_string(),
                    }),
                    "{rule_id}.{key} must accept min {}",
                    bounds.min
                );
                if bounds.min > 0 {
                    assert!(
                        !parameter.accepts(&TestParameterValue::Label {
                            label: (bounds.min - 1).to_string(),
                        }),
                        "{rule_id}.{key} must reject min - 1"
                    );
                }
                assert!(
                    !parameter.accepts(&TestParameterValue::Label {
                        label: "1.5".to_owned(),
                    }),
                    "{rule_id}.{key} must reject fractional hours"
                );
                if let Some(max) = bounds.max {
                    assert!(bounds.min <= max, "{rule_id}.{key}");
                    assert!(
                        parameter.accepts(&TestParameterValue::Label {
                            label: max.to_string(),
                        }),
                        "{rule_id}.{key} must accept max {max}"
                    );
                    if max < u32::MAX {
                        assert!(
                            !parameter.accepts(&TestParameterValue::Label {
                                label: (max + 1).to_string(),
                            }),
                            "{rule_id}.{key} must reject max + 1"
                        );
                    }
                } else {
                    assert!(
                        parameter.accepts(&TestParameterValue::Label {
                            label: u32::MAX.to_string(),
                        }),
                        "{rule_id}.{key} unbounded hours must accept u32::MAX"
                    );
                }
            }
            Control::Boolean => {
                assert_eq!(parameter.kind, Kind::Label, "{rule_id}.{key}");
                assert!(input.bounds.is_none(), "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
                assert!(parameter.accepts(&TestParameterValue::Label {
                    label: "true".to_owned(),
                }));
                assert!(parameter.accepts(&TestParameterValue::Label {
                    label: "false".to_owned(),
                }));
                assert!(!parameter.accepts(&TestParameterValue::Label {
                    label: "maybe".to_owned(),
                }));
            }
            Control::Choice => {
                assert_eq!(parameter.kind, Kind::Label, "{rule_id}.{key}");
                assert!(input.bounds.is_none(), "{rule_id}.{key}");
                assert!(!input.options.is_empty(), "{rule_id}.{key}");
                for option in input.options {
                    assert!(
                        parameter.accepts(&TestParameterValue::Label {
                            label: (*option).to_owned(),
                        }),
                        "{rule_id}.{key} must accept option {option}"
                    );
                }
                assert!(!parameter.accepts(&TestParameterValue::Label {
                    label: "invalid".to_owned(),
                }));
            }
            Control::MultiChoice => {
                assert_eq!(parameter.kind, Kind::Names, "{rule_id}.{key}");
                assert!(input.bounds.is_none(), "{rule_id}.{key}");
                assert!(!input.options.is_empty(), "{rule_id}.{key}");
                for option in input.options {
                    assert!(
                        parameter.accepts(&TestParameterValue::Names {
                            names: vec![(*option).to_owned()],
                        }),
                        "{rule_id}.{key} must accept option {option}"
                    );
                }
                assert!(!parameter.accepts(&TestParameterValue::Names {
                    names: vec!["invalid".to_owned()],
                }));
            }
            Control::SupportDateOverrides => {
                assert_eq!(parameter.kind, Kind::Names, "{rule_id}.{key}");
                assert_eq!(parameter.key, SUPPORT_DATE_OVERRIDES_KEY, "{rule_id}.{key}");
                assert!(input.bounds.is_none(), "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
                assert!(!parameter.accepts(&TestParameterValue::Names {
                    names: vec!["not-a-date".to_owned()],
                }));
            }
            Control::Names => {
                assert_eq!(parameter.kind, Kind::Names, "{rule_id}.{key}");
                assert!(input.bounds.is_none(), "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
            }
            Control::Range => {
                assert_eq!(parameter.kind, Kind::Range, "{rule_id}.{key}");
                assert_eq!(
                    input.bounds,
                    Some(Bounds {
                        min: 0,
                        max: Some(max_days),
                    }),
                    "{rule_id}.{key}"
                );
                assert!(input.options.is_empty(), "{rule_id}.{key}");
            }
            Control::Label => {
                assert_eq!(parameter.kind, Kind::Label, "{rule_id}.{key}");
                assert!(input.bounds.is_none(), "{rule_id}.{key}");
                assert!(input.options.is_empty(), "{rule_id}.{key}");
            }
        }
    }

    // Explicitly verify all 40 Essential Eight parameters with specialized controls, bounds, or
    // allowed options across AWS, Google Cloud, Azure, Microsoft Entra ID, and Google Workspace.
    struct ExpectedInput(
        &'static str,
        &'static str,
        Control,
        Option<Bounds>,
        &'static [&'static str],
    );
    let expected_e8_inputs: [ExpectedInput; 46] = [
        // AWS (19)
        ExpectedInput(
            "aws-inspector-scanning-coverage",
            "require_ec2_hybrid_discovery",
            Control::Boolean,
            None,
            &[],
        ),
        ExpectedInput(
            "aws-ssm-os-version-and-eol",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        ExpectedInput(
            "aws-backup-plan-coverage-and-jobs",
            "backup_min_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_500),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-backup-plan-coverage-and-jobs",
            "backup_max_job_age_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(30),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-backup-vault-lock-immutability",
            "backup_min_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_500),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-backup-restore-testing",
            "restore_test_interval_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(u32::from(MAX_DAYS)),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-backup-vault-security-and-resilience",
            "backup_resilience_mode",
            Control::Choice,
            None,
            &[
                "cross-region",
                "cross-account",
                "air-gapped",
                "cross-region-or-account",
            ],
        ),
        ExpectedInput(
            "aws-backup-vault-security-and-resilience",
            "backup_require_cmk",
            Control::Boolean,
            None,
            &[],
        ),
        ExpectedInput(
            "aws-cloudwatch-app-control-event-logging",
            "cw_app_control_event_window_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "aws-s3-object-lock-compliance",
            "s3_object_lock_min_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_500),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-cloudtrail-log-protection",
            "min_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_500),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-cloudwatch-log-group-protection",
            "min_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(3_653),
            }),
            &[],
        ),
        ExpectedInput(
            "aws-cloudwatch-log-group-protection",
            "allow_never_expire",
            Control::Boolean,
            None,
            &[],
        ),
        ExpectedInput(
            "aws-cloudwatch-server-log-forwarding-and-alerts",
            "verify_ssm_manage_agent",
            Control::Boolean,
            None,
            &[],
        ),
        ExpectedInput(
            "aws-security-findings-timely-triage",
            "min_severity",
            Control::Choice,
            None,
            &["critical", "high", "medium", "low"],
        ),
        ExpectedInput(
            "aws-security-findings-timely-triage",
            "critical_triage_sla_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "aws-security-findings-timely-triage",
            "high_triage_sla_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "aws-security-findings-timely-triage",
            "medium_triage_sla_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "aws-security-findings-timely-triage",
            "low_triage_sla_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        // Google Cloud (15)
        ExpectedInput(
            "google-cloud.vm-os-version-and-eol",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        ExpectedInput(
            "google-cloud.backupdr-plan-coverage-and-jobs",
            "min_backup_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_135),
            }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.backupdr-plan-coverage-and-jobs",
            "max_backup_age_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.backupdr-restore-operations",
            "restore_test_interval_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(u32::from(MAX_DAYS)),
            }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.backupdr-vault-immutability-lock",
            "min_backup_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_135),
            }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.backupdr-vault-security-and-resilience",
            "require_backup_vault_cmek",
            Control::Boolean,
            None,
            &[],
        ),
        ExpectedInput(
            "google-cloud.cloud-logging-app-control-events",
            "app_control_log_window_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.storage-bucket-lock-immutability",
            "min_backup_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_525),
            }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.unsupported-online-service-runtimes",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        ExpectedInput(
            "google-cloud.scc-threat-findings-triaged",
            "min_severity",
            Control::Choice,
            None,
            &["critical", "high", "medium", "low"],
        ),
        ExpectedInput(
            "google-cloud.scc-threat-findings-triaged",
            "critical_triage_sla_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.scc-threat-findings-triaged",
            "high_triage_sla_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.scc-threat-findings-triaged",
            "medium_triage_sla_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.scc-threat-findings-triaged",
            "low_triage_sla_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "google-cloud.logging-bucket-and-sink-immutability",
            "min_log_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(3650),
            }),
            &[],
        ),
        // Azure (9)
        ExpectedInput(
            "azure-vm-os-version-and-eol",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        ExpectedInput(
            "azure-unsupported-online-service-runtimes",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        ExpectedInput(
            "azure-backup-coverage-and-jobs",
            "backup_min_retention_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(36_135),
            }),
            &[],
        ),
        ExpectedInput(
            "azure-backup-coverage-and-jobs",
            "backup_max_age_hours",
            Control::Hours,
            Some(Bounds { min: 1, max: None }),
            &[],
        ),
        ExpectedInput(
            "azure-backup-restore-jobs",
            "backup_restore_test_interval_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(u32::from(MAX_DAYS)),
            }),
            &[],
        ),
        ExpectedInput(
            "azure-backup-restore-jobs",
            "backup_job_history_days",
            Control::Days,
            Some(Bounds {
                min: 1,
                max: Some(u32::from(MAX_DAYS)),
            }),
            &[],
        ),
        ExpectedInput(
            "azure-backup-vault-immutability-lock",
            "require_backup_mua",
            Control::Boolean,
            None,
            &[],
        ),
        ExpectedInput(
            "azure-backup-vault-security-and-resilience",
            "backup_required_redundancy",
            Control::MultiChoice,
            None,
            &[
                "GeoRedundant",
                "ZoneRedundant",
                "ReadAccessGeoRedundant",
                "ReadAccessGeoZoneRedundant",
            ],
        ),
        ExpectedInput(
            "azure-backup-vault-security-and-resilience",
            "backup_soft_delete_min_days",
            Control::Days,
            Some(Bounds {
                min: 14,
                max: Some(180),
            }),
            &[],
        ),
        // Microsoft Entra ID (1)
        ExpectedInput(
            "microsoft-entra-id-device-os-version-inventory",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        // Google Workspace (2)
        ExpectedInput(
            "google-workspace.chromeos-mobile-os-eol",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
        ExpectedInput(
            "google-workspace.chrome-browser-version-extensions",
            "support_date_overrides",
            Control::SupportDateOverrides,
            None,
            &[],
        ),
    ];

    for ExpectedInput(rule_id, key, control, bounds, options) in expected_e8_inputs {
        let parameter = registered
            .get(&(rule_id, key))
            .unwrap_or_else(|| panic!("missing registered parameter {rule_id}.{key}"));
        let input = super::parameter_input(rule_id, parameter);
        assert_eq!(input.control, control, "{rule_id}.{key} control");
        assert_eq!(input.bounds, bounds, "{rule_id}.{key} bounds");
        assert_eq!(input.options, options, "{rule_id}.{key} options");
    }

    // OpenAPI contract declares TestParameterControl, TestParameterBounds, and optional
    // bounds/options alongside required control on TestSettingView.
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();
    let schemas = &contract["components"]["schemas"];
    assert_eq!(
        schemas["TestParameterControl"]["enum"],
        json!([
            "days",
            "count",
            "hours",
            "boolean",
            "choice",
            "multi_choice",
            "support_date_overrides",
            "names",
            "range",
            "label",
        ])
    );
    assert_eq!(schemas["TestParameterBounds"]["required"], json!(["min"]));
    let view_required: BTreeSet<&str> = schemas["TestSettingView"]["required"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(view_required.contains("control"));
    assert!(!view_required.contains("bounds"));
    assert!(!view_required.contains("options"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn test_catalog_get_serializes_setting_control_bounds_and_options() {
    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;

    let find_setting = |body: &Value, key: &str| -> Value {
        body["settings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["key"] == key)
            .unwrap_or_else(|| panic!("missing setting {key} in {body}"))
            .clone()
    };

    // AWS: bounded days
    let (status, body) = get(
        &app,
        "/api/test-catalog/aws-backup-plan-coverage-and-jobs",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let retention = find_setting(&body, "backup_min_retention_days");
    assert_eq!(retention["control"], "days");
    assert_eq!(retention["bounds"], json!({"min": 1, "max": 36500}));
    assert!(retention.get("options").is_none());
    let job_age = find_setting(&body, "backup_max_job_age_days");
    assert_eq!(job_age["control"], "days");
    assert_eq!(job_age["bounds"], json!({"min": 1, "max": 30}));
    assert!(job_age.get("options").is_none());

    // AWS: choice + boolean
    let (status, body) = get(
        &app,
        "/api/test-catalog/aws-backup-vault-security-and-resilience",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mode = find_setting(&body, "backup_resilience_mode");
    assert_eq!(mode["control"], "choice");
    assert!(mode.get("bounds").is_none());
    assert_eq!(
        mode["options"],
        json!([
            "cross-region",
            "cross-account",
            "air-gapped",
            "cross-region-or-account",
        ])
    );
    let cmk = find_setting(&body, "backup_require_cmk");
    assert_eq!(cmk["control"], "boolean");
    assert!(cmk.get("bounds").is_none());
    assert!(cmk.get("options").is_none());

    // AWS: label + hours (no upper bound)
    let (status, body) = get(
        &app,
        "/api/test-catalog/aws-cloudwatch-app-control-event-logging",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cw_param = find_setting(&body, "cw_app_control_parameter");
    assert_eq!(cw_param["control"], "label");
    assert!(cw_param.get("bounds").is_none());
    assert!(cw_param.get("options").is_none());
    let cw_hours = find_setting(&body, "cw_app_control_event_window_hours");
    assert_eq!(cw_hours["control"], "hours");
    assert_eq!(cw_hours["bounds"], json!({"min": 1}));
    assert!(cw_hours.get("options").is_none());

    // AWS: support_date_overrides
    let (status, body) = get(
        &app,
        "/api/test-catalog/aws-ssm-os-version-and-eol",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let overrides = find_setting(&body, "support_date_overrides");
    assert_eq!(overrides["control"], "support_date_overrides");
    assert!(overrides.get("bounds").is_none());
    assert!(overrides.get("options").is_none());

    // Google Cloud: bounded days + hours + boolean + names + support_date_overrides
    let (status, body) = get(
        &app,
        "/api/test-catalog/google-cloud.backupdr-plan-coverage-and-jobs",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let gcp_retention = find_setting(&body, "min_backup_retention_days");
    assert_eq!(gcp_retention["control"], "days");
    assert_eq!(gcp_retention["bounds"], json!({"min": 1, "max": 36135}));
    let gcp_hours = find_setting(&body, "max_backup_age_hours");
    assert_eq!(gcp_hours["control"], "hours");
    assert_eq!(gcp_hours["bounds"], json!({"min": 1}));

    let (status, body) = get(
        &app,
        "/api/test-catalog/google-cloud.storage-bucket-lock-immutability",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let gcs_buckets = find_setting(&body, "backup_buckets");
    assert_eq!(gcs_buckets["control"], "names");
    assert!(gcs_buckets.get("bounds").is_none());
    assert!(gcs_buckets.get("options").is_none());
    let gcs_retention = find_setting(&body, "min_backup_retention_days");
    assert_eq!(gcs_retention["control"], "days");
    assert_eq!(gcs_retention["bounds"], json!({"min": 1, "max": 36525}));

    // Azure: multi_choice + soft-delete bounded days + PUT response preserves metadata
    let (status, body) = get(
        &app,
        "/api/test-catalog/azure-backup-vault-security-and-resilience",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let redundancy = find_setting(&body, "backup_required_redundancy");
    assert_eq!(redundancy["control"], "multi_choice");
    assert!(redundancy.get("bounds").is_none());
    assert_eq!(
        redundancy["options"],
        json!([
            "GeoRedundant",
            "ZoneRedundant",
            "ReadAccessGeoRedundant",
            "ReadAccessGeoZoneRedundant",
        ])
    );
    let soft_delete = find_setting(&body, "backup_soft_delete_min_days");
    assert_eq!(soft_delete["control"], "days");
    assert_eq!(soft_delete["bounds"], json!({"min": 14, "max": 180}));
    assert!(soft_delete.get("options").is_none());

    let (status, put_body) = put(
        &app,
        "/api/test-catalog/azure-backup-vault-security-and-resilience/settings/backup_soft_delete_min_days",
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 30}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{put_body}");
    let put_soft_delete = find_setting(&put_body, "backup_soft_delete_min_days");
    assert_eq!(put_soft_delete["control"], "days");
    assert_eq!(put_soft_delete["bounds"], json!({"min": 14, "max": 180}));
    let put_redundancy = find_setting(&put_body, "backup_required_redundancy");
    assert_eq!(put_redundancy["control"], "multi_choice");
    assert_eq!(
        put_redundancy["options"],
        json!([
            "GeoRedundant",
            "ZoneRedundant",
            "ReadAccessGeoRedundant",
            "ReadAccessGeoZoneRedundant",
        ])
    );

    // Non-E8 rule uses ParameterInput::default_for (names + range 0..=65535)
    let (status, body) = get(
        &app,
        "/api/test-catalog/google-workspace.super-admin-count",
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let break_glass = find_setting(&body, "break_glass_accounts");
    assert_eq!(break_glass["control"], "names");
    assert!(break_glass.get("bounds").is_none());
    assert!(break_glass.get("options").is_none());
    let range = find_setting(&body, "super_admin_range");
    assert_eq!(range["control"], "range");
    assert_eq!(range["bounds"], json!({"min": 0, "max": 65535}));
    assert!(range.get("options").is_none());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unset_test_setting_records_setting_not_set_names_setting_and_preserves_roster_and_earlier_records()
 {
    use chrono::NaiveDate;
    use open_compliance_connectors::{
        hr_roster::{Person, Recorded, Roster, Status},
        test_settings::{Settings, Value as SettingValue},
    };
    use open_compliance_google_workspace::{
        Reading, SCOPES,
        admins::{Administrator, Collection as AdminCollection, Difference, DifferenceKind},
        users::User,
    };

    use crate::{
        connector_contract::{
            google_directory::{
                Run as DirectoryRun,
                leavers::{
                    self, LEAVER_GRACE_DAYS, LEAVERS_PARAMETERS, LEAVERS_SUSPENDED,
                    MAX_ROSTER_AGE_DAYS,
                },
            },
            portable,
        },
        github_tests::code_security,
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    configure_google(&pool, &workspace).await;

    // 1. New run with `leaver_grace_days` unset records `setting_not_set` (never `unconfirmed_roster`)
    // and exposes the missing setting label on both `/api/checks/{id}` and `/api/test-catalog`.
    let started = time("2026-12-02T09:00:00Z");
    let finished = time("2026-12-02T09:00:05Z");
    let granted: Vec<String> = SCOPES.iter().map(ToString::to_string).collect();
    let dir_run = DirectoryRun {
        workspace: &workspace,
        customer: "C0123456",
        granted: &granted,
        started_at: started,
        finished_at: finished,
    };
    let roster = Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: finished,
            complete: true,
            people: vec![Person {
                id: "w-ana".to_owned(),
                status: Status::Leaver,
                source_status: "TERMINATED".to_owned(),
                start_date: Some(NaiveDate::from_ymd_opt(2024, 1, 1).unwrap()),
                end_date: Some(NaiveDate::from_ymd_opt(2026, 11, 1).unwrap()),
                work_email: Some("ana@northwind.example".to_owned()),
                manager_id: None,
                department: None,
                title: None,
                sources: Vec::new(),
                country: None,
                candidate_id: None,
                screening: None,
            }],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    };
    let ana_user: User = serde_json::from_value(json!({
        "id": "u-ana",
        "customerId": "C0123456",
        "primaryEmail": "ana@northwind.example",
        "name": {"fullName": "Ana Rivera"},
        "isAdmin": false,
        "suspended": false,
        "archived": false,
        "isEnrolledIn2Sv": true,
        "isEnforcedIn2Sv": true,
        "orgUnitPath": "/Sales"
    }))
    .unwrap();
    let reading = Reading {
        users: Ok(vec![ana_user]),
        policies: Ok(Vec::new()),
    };
    let leaver_result = leavers::leavers_result(
        &dir_run,
        &reading,
        Some(&roster),
        &Settings::defaults(LEAVERS_PARAMETERS.parameters),
    );
    let leaver_check_id = {
        let mut conn = pool.acquire().await.unwrap();
        store::record(&mut conn, &workspace, &leaver_result)
            .await
            .unwrap()
    };

    let (status, check_detail) =
        get(&app, &format!("/api/checks/{leaver_check_id}"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{check_detail}");
    assert_eq!(check_detail["check"]["status"], "insufficient_evidence");
    assert_eq!(
        check_detail["check"]["source"]["ruleId"],
        LEAVERS_SUSPENDED.id
    );
    assert_eq!(
        check_detail["check"]["source"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        check_detail["check"]["source"]["unsetSettings"],
        json!([LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label])
    );

    let (status, catalog) = get(&app, "/api/test-catalog", &operator).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    let leaver_scope = &entry(&catalog, LEAVERS_SUSPENDED.id)["scopes"][0];
    assert_eq!(leaver_scope["coverageReasons"], json!(["setting_not_set"]));
    assert_eq!(
        leaver_scope["unsetSettings"],
        json!([LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label])
    );

    let (status, detail) = get(
        &app,
        &format!("/api/test-catalog/{}", LEAVERS_SUSPENDED.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(
        detail["entry"]["scopes"][0]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        detail["entry"]["scopes"][0]["unsetSettings"],
        json!([LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label])
    );
    assert_eq!(
        detail["runs"][0]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        detail["runs"][0]["unsetSettings"],
        json!([LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label])
    );

    // 2. An earlier stored record with `unconfirmed_roster` stays unchanged in PostgreSQL,
    // reads back as `unconfirmed_roster` without `unsetSettings`, and replays cleanly offline.
    let earlier_finished = time("2026-12-01T09:00:05Z");
    let earlier_run = DirectoryRun {
        workspace: &workspace,
        customer: "C0123456",
        granted: &granted,
        started_at: time("2026-12-01T09:00:00Z"),
        finished_at: earlier_finished,
    };
    let earlier_result = leavers::leavers_result(
        &earlier_run,
        &reading,
        Some(&roster),
        &Settings::defaults(LEAVERS_PARAMETERS.parameters),
    );
    let earlier_export = portable::export(&workspace, &earlier_result).unwrap();
    let mut earlier_doc = earlier_export.record;
    earlier_doc["coverage"]["reasons"] = json!(["unconfirmed_roster"]);
    earlier_doc
        .as_object_mut()
        .unwrap()
        .remove("blockingSettings");
    earlier_doc.sort_all_objects();
    let earlier_digest = {
        use sha2::{Digest, Sha256};
        open_compliance_core::canonical_json::hex_lower(Sha256::digest(
            serde_json::to_vec(&earlier_doc).unwrap(),
        ))
    };
    let earlier_check_id = format!("{}-{earlier_digest}", LEAVERS_SUSPENDED.check_prefix);
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, $3, $4, $5, $6, 'insufficient_evidence'::check_status, $7)",
    )
    .bind(&workspace)
    .bind(&earlier_check_id)
    .bind(LEAVERS_SUSPENDED.title)
    .bind(earlier_result.description())
    .bind("Google Workspace C0123456")
    .bind(earlier_finished)
    .bind(LEAVERS_SUSPENDED.statement)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_check_records
             (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
              coverage, coverage_reasons, record)
         VALUES ($1, $2, 'google_workspace', $3, $4, 'C0123456', 'Google Workspace C0123456',
                 'partial', ARRAY['unconfirmed_roster']::text[], $5)",
    )
    .bind(&workspace)
    .bind(&earlier_check_id)
    .bind(LEAVERS_SUSPENDED.id)
    .bind(LEAVERS_SUSPENDED.version)
    .bind(sqlx::types::Json(&earlier_doc))
    .execute(&pool)
    .await
    .unwrap();

    let (status, earlier_check) =
        get(&app, &format!("/api/checks/{earlier_check_id}"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{earlier_check}");
    assert_eq!(
        earlier_check["check"]["source"]["coverageReasons"],
        json!(["unconfirmed_roster"])
    );
    assert!(
        earlier_check["check"]["source"]
            .get("unsetSettings")
            .is_none()
    );

    let (status, detail_with_history) = get(
        &app,
        &format!("/api/test-catalog/{}", LEAVERS_SUSPENDED.id),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail_with_history}");
    let runs = detail_with_history["runs"].as_array().unwrap();
    let newest_run = runs
        .iter()
        .find(|r| r["checkId"] == leaver_check_id)
        .unwrap();
    let older_run = runs
        .iter()
        .find(|r| r["checkId"] == earlier_check_id)
        .unwrap();
    assert_eq!(newest_run["coverageReasons"], json!(["setting_not_set"]));
    assert_eq!(
        newest_run["unsetSettings"],
        json!([LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label])
    );
    assert_eq!(older_run["coverageReasons"], json!(["unconfirmed_roster"]));
    assert!(older_run.get("unsetSettings").is_none());

    // 3. Confirmed-empty required-nonempty setting (`state: "none"`) still extracts the label.
    let none_settings = Settings::defaults(code_security::PARAMETERS.parameters).with(
        code_security::REQUIRED_FEATURES.key,
        SettingValue::Names { names: Vec::new() },
    );
    let code_sec_facts = code_security::CodeSecurityFacts {
        defaults: Ok(Vec::new()),
        configurations: Ok(Vec::new()),
        attachments: Ok(Vec::new()),
    };
    let code_sec_result = code_security::result(
        &workspace,
        Target {
            id: "org-1".to_owned(),
            name: "northwind".to_owned(),
        },
        &code_sec_facts,
        &[],
        &none_settings,
        started,
        finished,
    );
    let code_sec_id = {
        let mut conn = pool.acquire().await.unwrap();
        store::record(&mut conn, &workspace, &code_sec_result)
            .await
            .unwrap()
    };
    let (status, code_sec_check) =
        get(&app, &format!("/api/checks/{code_sec_id}"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{code_sec_check}");
    assert_eq!(
        code_sec_check["check"]["source"]["coverageReasons"],
        json!(["setting_not_set"])
    );
    assert_eq!(
        code_sec_check["check"]["source"]["unsetSettings"],
        json!([code_security::REQUIRED_FEATURES.label])
    );

    // 4. Real roster difference (`google-workspace.selected-super-admin-2sv`) still records
    // `unconfirmed_roster` and omits `unsetSettings`.
    let admin_collection = AdminCollection {
        administrators: Ok(vec![Administrator {
            user_id: "101".to_owned(),
            super_admin: true,
            delegated: false,
            via_group: false,
        }]),
        accounts: Ok(vec![account("101")]),
    };
    let roster_diff_assessment = google::admin_result(
        "C03northwind",
        &["101".to_owned()],
        &admin_collection,
        &[Difference {
            user_id: "102".to_owned(),
            kind: DifferenceKind::New,
        }],
        started,
        finished,
    );
    let roster_diff_id = {
        let mut conn = pool.acquire().await.unwrap();
        store::record(&mut conn, &workspace, &roster_diff_assessment.result)
            .await
            .unwrap()
    };
    let (status, roster_check) =
        get(&app, &format!("/api/checks/{roster_diff_id}"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{roster_check}");
    assert_eq!(
        roster_check["check"]["source"]["coverageReasons"],
        json!(["unconfirmed_roster"])
    );
    assert!(
        roster_check["check"]["source"]
            .get("unsetSettings")
            .is_none()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn blocking_settings_ignore_optional_params_cover_partial_lists_and_stay_immutable() {
    use std::path::PathBuf;

    use chrono::NaiveDate;
    use open_compliance_connectors::{
        hr_roster::{Person, Recorded, Roster, Status},
        test_settings::{Settings, Value as SettingValue},
    };
    use open_compliance_google_workspace::{
        EssentialEightReading, Reading, SCOPES,
        devices::{DeviceReading, MobileDevice},
        users::User,
    };

    use crate::{
        connector_contract::google_directory::{
            Run as DirectoryRun,
            essential_eight::{
                self, CHROMEOS_MOBILE_OS_EOL, EssentialEightTestSettings, MAX_SYNC_AGE_DAYS,
                OS_SUPPORT_DATE_OVERRIDES,
            },
            leavers::{
                self, LEAVER_GRACE_DAYS, LEAVERS_PARAMETERS, LEAVERS_SUSPENDED, MAX_ROSTER_AGE_DAYS,
            },
        },
        entra::Credentials,
        intune::{
            self,
            rules::{
                ANTIMALWARE_POLICY, ANTIMALWARE_POLICY_PARAMETERS, DEFENDER_PROTECTION_STATE,
                DEFENDER_TAMPER_PROTECTION, DISK_ENCRYPTION, EXCLUDED_DEVICE_IDS,
                INCLUDED_OWNER_TYPES, INCLUDED_PLATFORMS, MAX_DAYS_SINCE_LAST_SYNC, RuleSettings,
                SELECTED_COMPLIANCE_POLICY_IDS,
            },
            test_support::{CLIENT_ID, TENANT_ID, configured_settings, passing_graph},
        },
        jamf_pro::{
            self,
            rules::{
                ANTIMALWARE_PARAMETERS, ANTIMALWARE_RULE, APPROVED_ANTIMALWARE_APPLICATIONS,
                EXCLUDED_COMPUTER_GROUP_IDS, FILEVAULT_PARAMETERS, FILEVAULT_RULE,
                MAX_DAYS_SINCE_INVENTORY_REPORT,
            },
            test_support::{FakeJamfPro, secret_file},
        },
    };

    async fn assert_unset_across_endpoints(
        app: &Router,
        cookie: &str,
        rule_id: &str,
        expected: &[&str],
    ) -> String {
        let expected_json = json!(expected);
        let (status, catalog) = get(app, "/api/test-catalog", cookie).await;
        assert_eq!(status, StatusCode::OK, "{catalog}");
        let scope = &entry(&catalog, rule_id)["scopes"][0];
        assert_eq!(
            scope["coverageReasons"],
            json!(["setting_not_set"]),
            "{rule_id}: {scope}"
        );
        assert_eq!(scope["unsetSettings"], expected_json, "{rule_id}: {scope}");
        let check_id = scope["checkId"].as_str().unwrap().to_owned();

        let (status, check_detail) = get(app, &format!("/api/checks/{check_id}"), cookie).await;
        assert_eq!(status, StatusCode::OK, "{check_detail}");
        assert_eq!(check_detail["check"]["status"], "insufficient_evidence");
        assert_eq!(check_detail["check"]["source"]["ruleId"], rule_id);
        assert_eq!(
            check_detail["check"]["source"]["coverageReasons"],
            json!(["setting_not_set"])
        );
        assert_eq!(
            check_detail["check"]["source"]["unsetSettings"],
            expected_json
        );

        let (status, rule_detail) = get(app, &format!("/api/test-catalog/{rule_id}"), cookie).await;
        assert_eq!(status, StatusCode::OK, "{rule_detail}");
        assert_eq!(
            rule_detail["entry"]["scopes"][0]["coverageReasons"],
            json!(["setting_not_set"])
        );
        assert_eq!(
            rule_detail["entry"]["scopes"][0]["unsetSettings"],
            expected_json
        );
        assert_eq!(
            rule_detail["runs"][0]["coverageReasons"],
            json!(["setting_not_set"])
        );
        assert_eq!(rule_detail["runs"][0]["unsetSettings"], expected_json);

        check_id
    }

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    configure_google(&pool, &workspace).await;

    // Scenario 1a: Optional unset `excluded_device_ids` never hijacks or appears when required
    // `selected_compliance_policy_ids` is confirmed empty (`State::None`).
    let now = Utc::now();
    let mut intune_settings = configured_settings();
    intune_settings.antimalware_policy =
        Settings::defaults(ANTIMALWARE_POLICY_PARAMETERS.parameters)
            .with(MAX_DAYS_SINCE_LAST_SYNC.key, SettingValue::Days { days: 7 })
            .with(
                INCLUDED_OWNER_TYPES.key,
                SettingValue::Names {
                    names: vec!["company".to_owned()],
                },
            )
            .with(
                SELECTED_COMPLIANCE_POLICY_IDS.key,
                SettingValue::Names { names: Vec::new() },
            );
    let intune_collected =
        intune::observe_with_fetch(&passing_graph(now), TENANT_ID, &intune_settings).await;
    let intune_config = intune::Config::fixture(
        &workspace,
        TENANT_ID,
        Credentials::ClientSecret {
            client_id: CLIENT_ID.to_owned(),
            file: PathBuf::from("/nonexistent"),
        },
    );
    {
        let mut tx = pool.begin().await.unwrap();
        intune::store_run(
            &mut tx,
            &intune_config,
            intune::Trigger::Scheduled,
            None,
            intune_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert_unset_across_endpoints(
        &app,
        &operator,
        ANTIMALWARE_POLICY.id,
        &[SELECTED_COMPLIANCE_POLICY_IDS.label],
    )
    .await;

    // Scenario 1b: Fresh workspace with all Intune and Jamf Pro defaults unset never lists
    // optional `Excluded device IDs` or `Excluded computer groups`.
    let fresh_workspace = access::random_token().unwrap();
    let fresh_operator = sign_in(&pool, &app, &fresh_workspace, "operator", Role::Operator).await;
    let fresh_intune =
        intune::observe_with_fetch(&passing_graph(now), TENANT_ID, &RuleSettings::defaults()).await;
    let fresh_intune_config = intune::Config::fixture(
        &fresh_workspace,
        TENANT_ID,
        Credentials::ClientSecret {
            client_id: CLIENT_ID.to_owned(),
            file: PathBuf::from("/nonexistent"),
        },
    );
    {
        let mut tx = pool.begin().await.unwrap();
        intune::store_run(
            &mut tx,
            &fresh_intune_config,
            intune::Trigger::Scheduled,
            None,
            fresh_intune,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert_unset_across_endpoints(
        &app,
        &fresh_operator,
        DISK_ENCRYPTION.id,
        &[
            MAX_DAYS_SINCE_LAST_SYNC.label,
            INCLUDED_OWNER_TYPES.label,
            INCLUDED_PLATFORMS.label,
        ],
    )
    .await;
    assert_unset_across_endpoints(
        &app,
        &fresh_operator,
        ANTIMALWARE_POLICY.id,
        &[
            SELECTED_COMPLIANCE_POLICY_IDS.label,
            MAX_DAYS_SINCE_LAST_SYNC.label,
            INCLUDED_OWNER_TYPES.label,
        ],
    )
    .await;
    assert_unset_across_endpoints(
        &app,
        &fresh_operator,
        DEFENDER_PROTECTION_STATE.id,
        &[MAX_DAYS_SINCE_LAST_SYNC.label, INCLUDED_OWNER_TYPES.label],
    )
    .await;
    assert_unset_across_endpoints(
        &app,
        &fresh_operator,
        DEFENDER_TAMPER_PROTECTION.id,
        &[MAX_DAYS_SINCE_LAST_SYNC.label, INCLUDED_OWNER_TYPES.label],
    )
    .await;

    let fake_jamf = FakeJamfPro::start().await;
    fake_jamf.all_passing();
    let (_fresh_jamf_dir, fresh_jamf_secret) = secret_file();
    let fresh_jamf_config = jamf_pro::Config::fixture(
        &fresh_workspace,
        fake_jamf.origin.clone(),
        fresh_jamf_secret,
    );
    let fresh_jamf = jamf_pro::observe(
        &fresh_jamf_config,
        &Settings::defaults(FILEVAULT_PARAMETERS.parameters),
        &Settings::defaults(ANTIMALWARE_PARAMETERS.parameters),
        jamf_pro::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        jamf_pro::store_run(
            &mut tx,
            &fresh_jamf_config,
            jamf_pro::Trigger::Scheduled,
            None,
            fresh_jamf,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert_unset_across_endpoints(
        &app,
        &fresh_operator,
        FILEVAULT_RULE.id,
        &[MAX_DAYS_SINCE_INVENTORY_REPORT.label],
    )
    .await;
    assert_unset_across_endpoints(
        &app,
        &fresh_operator,
        ANTIMALWARE_RULE.id,
        &[
            MAX_DAYS_SINCE_INVENTORY_REPORT.label,
            APPROVED_ANTIMALWARE_APPLICATIONS.label,
        ],
    )
    .await;

    // Scenario 2: Confirmed-empty optional `excluded_computer_group_ids` (`State::None`) is never
    // blamed alongside confirmed-empty required `approved_antimalware_applications`.
    let (_jamf_dir, jamf_secret) = secret_file();
    let jamf_config = jamf_pro::Config::fixture(&workspace, fake_jamf.origin.clone(), jamf_secret);
    let fv_settings = Settings::defaults(FILEVAULT_PARAMETERS.parameters)
        .with(
            EXCLUDED_COMPUTER_GROUP_IDS.key,
            SettingValue::Names { names: Vec::new() },
        )
        .with(
            MAX_DAYS_SINCE_INVENTORY_REPORT.key,
            SettingValue::Days { days: 7 },
        );
    let am_settings = Settings::defaults(ANTIMALWARE_PARAMETERS.parameters)
        .with(
            EXCLUDED_COMPUTER_GROUP_IDS.key,
            SettingValue::Names { names: Vec::new() },
        )
        .with(
            MAX_DAYS_SINCE_INVENTORY_REPORT.key,
            SettingValue::Days { days: 7 },
        )
        .with(
            APPROVED_ANTIMALWARE_APPLICATIONS.key,
            SettingValue::Names { names: Vec::new() },
        );
    let jamf_collected = jamf_pro::observe(
        &jamf_config,
        &fv_settings,
        &am_settings,
        jamf_pro::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        jamf_pro::store_run(
            &mut tx,
            &jamf_config,
            jamf_pro::Trigger::Scheduled,
            None,
            jamf_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    assert_unset_across_endpoints(
        &app,
        &operator,
        ANTIMALWARE_RULE.id,
        &[APPROVED_ANTIMALWARE_APPLICATIONS.label],
    )
    .await;
    assert_ne!(
        APPROVED_ANTIMALWARE_APPLICATIONS.label,
        EXCLUDED_COMPUTER_GROUP_IDS.label
    );
    assert_ne!(
        SELECTED_COMPLIANCE_POLICY_IDS.label,
        EXCLUDED_DEVICE_IDS.label
    );

    // Scenario 3: Configured optional `os_support_date_overrides` while required
    // `max_sync_age_days` stays unset names only `max_sync_age_days` across all 3 endpoints.
    let started = time("2026-12-02T09:00:00Z");
    let finished = time("2026-12-02T09:00:05Z");
    let granted: Vec<String> = SCOPES.iter().map(ToString::to_string).collect();
    let dir_run = DirectoryRun {
        workspace: &workspace,
        customer: "C0123456",
        granted: &granted,
        started_at: started,
        finished_at: finished,
    };
    let android_device = MobileDevice {
        resource_id: "mob-1".to_owned(),
        device_id: Some("android-1".to_owned()),
        status: Some("APPROVED".to_owned()),
        last_sync: Some("2026-12-02T08:00:00Z".to_owned()),
        os: Some("Android 15".to_owned()),
        release_version: Some("15".to_owned()),
        build_number: None,
        security_patch_level: None,
        device_type: Some("ANDROID".to_owned()),
    };
    let e8_reading = EssentialEightReading {
        chrome_policies: Err(SourceError::ScopeDenied),
        devices: DeviceReading {
            chromeos: Ok(Vec::new()),
            mobile: Ok(vec![android_device]),
        },
        chrome_reports: Err(SourceError::ScopeDenied),
    };
    let mut e8_settings = EssentialEightTestSettings::defaults();
    e8_settings.device_os_eol = e8_settings.device_os_eol.with(
        OS_SUPPORT_DATE_OVERRIDES.key,
        OS_SUPPORT_DATE_OVERRIDES.normalized(SettingValue::Names {
            names: vec!["android:15=2028-06-01".to_owned()],
        }),
    );
    let [_, os_eol_result, _, _] = essential_eight::results(&dir_run, &e8_reading, &e8_settings);
    keep(&pool, &workspace, &os_eol_result).await;
    assert_unset_across_endpoints(
        &app,
        &operator,
        CHROMEOS_MOBILE_OS_EOL.id,
        &[MAX_SYNC_AGE_DAYS.label],
    )
    .await;

    // Scenario 4: Post-PUT immutability — configuring `leaver_grace_days` afterwards leaves the
    // historical run's `unsetSettings` and `evidenceRevisionDigest` completely unchanged.
    let roster = Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: finished,
            complete: true,
            people: vec![Person {
                id: "w-ana".to_owned(),
                status: Status::Leaver,
                source_status: "TERMINATED".to_owned(),
                start_date: Some(NaiveDate::from_ymd_opt(2024, 1, 1).unwrap()),
                end_date: Some(NaiveDate::from_ymd_opt(2026, 11, 1).unwrap()),
                work_email: Some("ana@northwind.example".to_owned()),
                manager_id: None,
                department: None,
                title: None,
                sources: Vec::new(),
                country: None,
                candidate_id: None,
                screening: None,
            }],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    };
    let ana_user: User = serde_json::from_value(json!({
        "id": "u-ana",
        "customerId": "C0123456",
        "primaryEmail": "ana@northwind.example",
        "name": {"fullName": "Ana Rivera"},
        "isAdmin": false,
        "suspended": false,
        "archived": false,
        "isEnrolledIn2Sv": true,
        "isEnforcedIn2Sv": true,
        "orgUnitPath": "/Sales"
    }))
    .unwrap();
    let reading = Reading {
        users: Ok(vec![ana_user]),
        policies: Ok(Vec::new()),
    };
    let leaver_result = leavers::leavers_result(
        &dir_run,
        &reading,
        Some(&roster),
        &Settings::defaults(LEAVERS_PARAMETERS.parameters),
    );
    let leaver_check_id = keep(&pool, &workspace, &leaver_result).await;
    let checked = assert_unset_across_endpoints(
        &app,
        &operator,
        LEAVERS_SUSPENDED.id,
        &[LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label],
    )
    .await;
    assert_eq!(checked, leaver_check_id);

    let (status, review_before) = get(
        &app,
        &format!("/api/checks/{leaver_check_id}/review"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review_before}");
    let initial_digest = review_before["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(initial_digest.starts_with("sha256:"), "{initial_digest}");

    let (status, put_body) = put(
        &app,
        "/api/test-catalog/google-workspace.leavers-suspended/settings/leaver_grace_days",
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 3}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{put_body}");

    let rechecked = assert_unset_across_endpoints(
        &app,
        &operator,
        LEAVERS_SUSPENDED.id,
        &[LEAVER_GRACE_DAYS.label, MAX_ROSTER_AGE_DAYS.label],
    )
    .await;
    assert_eq!(rechecked, leaver_check_id);

    let (status, review_after) = get(
        &app,
        &format!("/api/checks/{leaver_check_id}/review"),
        &operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review_after}");
    assert_eq!(
        review_after["evidenceRevisionDigest"].as_str().unwrap(),
        initial_digest
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rippling_intune_jamf_pro_unset_settings_keep_runs_complete() {
    use std::path::PathBuf;

    use open_compliance_connectors::test_settings::Settings;

    use crate::{
        entra::Credentials,
        intune::{
            self,
            rules::RuleSettings,
            test_support::{CLIENT_ID, TENANT_ID, passing_graph},
        },
        jamf_pro::{
            self,
            rules::{ANTIMALWARE_PARAMETERS, FILEVAULT_PARAMETERS},
            test_support::{FakeJamfPro, secret_file},
        },
        rippling::{
            self,
            rules::PARAMETERS as RIPPLING_PARAMETERS,
            test_support::{FakeRippling, token_file},
        },
    };

    let pool = database().await;
    let workspace = access::random_token().unwrap();
    let app = app(&pool, None);
    let _operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;

    // 1. Rippling with all test settings unset records `rippling_runs.complete = true`.
    let fake_rippling = FakeRippling::start().await;
    fake_rippling.only_encrypted();
    let (_rippling_dir, rippling_token) = token_file();
    let rippling_config =
        rippling::Config::fixture(&workspace, fake_rippling.origin.clone(), rippling_token);
    let rippling_collected = rippling::observe(
        &rippling_config,
        &Settings::defaults(RIPPLING_PARAMETERS.parameters),
        rippling::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        rippling::store_run(
            &mut tx,
            &rippling_config,
            rippling::Trigger::Scheduled,
            None,
            rippling_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let rippling_complete: bool = sqlx::query_scalar(
        "SELECT complete FROM rippling_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(rippling_complete);

    // 2. Intune with all test settings unset records `intune_runs.complete = true`.
    let intune_collected = intune::observe_with_fetch(
        &passing_graph(Utc::now()),
        TENANT_ID,
        &RuleSettings::defaults(),
    )
    .await;
    let intune_config = intune::Config::fixture(
        &workspace,
        TENANT_ID,
        Credentials::ClientSecret {
            client_id: CLIENT_ID.to_owned(),
            file: PathBuf::from("/nonexistent"),
        },
    );
    {
        let mut tx = pool.begin().await.unwrap();
        intune::store_run(
            &mut tx,
            &intune_config,
            intune::Trigger::Scheduled,
            None,
            intune_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let intune_complete: bool = sqlx::query_scalar(
        "SELECT complete FROM intune_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(intune_complete);

    // 3. Jamf Pro with all test settings unset records `jamf_pro_runs.complete = true`.
    let fake_jamf = FakeJamfPro::start().await;
    fake_jamf.all_passing();
    let (_jamf_dir, jamf_secret) = secret_file();
    let jamf_config = jamf_pro::Config::fixture(&workspace, fake_jamf.origin.clone(), jamf_secret);
    let jamf_collected = jamf_pro::observe(
        &jamf_config,
        &Settings::defaults(FILEVAULT_PARAMETERS.parameters),
        &Settings::defaults(ANTIMALWARE_PARAMETERS.parameters),
        jamf_pro::deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        jamf_pro::store_run(
            &mut tx,
            &jamf_config,
            jamf_pro::Trigger::Scheduled,
            None,
            jamf_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let jamf_complete: bool = sqlx::query_scalar(
        "SELECT complete FROM jamf_pro_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(jamf_complete);

    for provider in [Provider::Rippling, Provider::Intune, Provider::JamfPro] {
        let state = health::current(&mut pool.acquire().await.unwrap(), &workspace, provider)
            .await
            .unwrap();
        assert_eq!(state, HealthState::Verified, "{provider:?}");
    }
}
