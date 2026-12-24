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

    // Two owners chosen for a test that had none: the later choice does not replace the earlier.
    sign_in(&pool, &app, &workspace, "successor", Role::Operator).await;
    let owner_path = "/api/test-catalog/aws-backup-plan-coverage-and-jobs/owner";
    let choose = |owner| json!({"ownerMemberId": owner, "expectedOwnerMemberId": ""});
    let (a, b) = tokio::join!(
        put(&app, owner_path, &operator, choose("operator")),
        put(&app, owner_path, &operator, choose("successor")),
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);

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

    // The same settings contract on an Anthropic receipt. Exercise real pagination against
    // loopback, then replay without a server and verify neither export carries the secret.
    {
        use crate::{anthropic, connector_contract::portable};
        use anthropic::rules::{JUDGES, Outcome, PARAMETERS, RULES};
        use open_compliance_connectors::hr_roster::Latest;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("key");
        let synthetic = format!("sk-ant-admin-{}", access::random_token().unwrap());
        std::fs::write(&path, &synthetic).unwrap();
        let config = anthropic::Config::fixture(&fresh_workspace, address, path);
        let server = tokio::spawn(async move {
            let page = |data: Value| json!({"data":data,"has_more":false});
            for (endpoint, body) in [
                ("me", json!({"id":"org_example","type":"organization"})),
                (
                    "users?",
                    json!({"data":[{"id":"usr_1","email":"admin@example.org","role":"admin"}],"last_id":"usr_1","has_more":true}),
                ),
                (
                    "users?limit=100&after_id=usr_1",
                    page(json!([{"id":"usr_2","email":"dev@example.org","role":"developer"}])),
                ),
                (
                    "invites?",
                    page(
                        json!([{"id":"inv_1","email":"ANA@northwind.example","role":"user","status":"pending","expires_at":"2099-01-01T00:00:00Z"}]),
                    ),
                ),
                (
                    "api_keys?",
                    page(
                        json!([{"id":"key_1","created_at":"2020-01-01T00:00:00Z","created_by":null,"status":"active","principal":{"type":"user_actor","user_id":"usr_1"},"partial_key_hint":"excluded-hint"}]),
                    ),
                ),
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut lines = BufReader::new(&mut socket).lines();
                let line = lines.next_line().await.unwrap().unwrap();
                assert!(line.starts_with(&format!("GET /v1/organizations/{endpoint}")));
                while !lines.next_line().await.unwrap().unwrap().is_empty() {}
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.to_string().len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let mut snapshot = roster.clone();
        snapshot.roster.as_of = chrono::Utc::now();
        snapshot.roster.people[0].end_date = Some(NaiveDate::from_ymd_opt(2020, 1, 1).unwrap());
        let settings = [
            Settings::defaults(PARAMETERS[0].parameters)
                .with("leaver_grace_days", SettingValue::Days { days: 1 })
                .with("max_roster_age_days", SettingValue::Days { days: 7 }),
            Settings::defaults(PARAMETERS[1].parameters),
        ];
        let start = chrono::Utc::now();
        let collected = anthropic::observe(
            &config,
            settings,
            Latest::One(snapshot),
            anthropic::deadline(),
        )
        .await;
        assert!(collected.receipt.inputs.source_error.is_none());
        server.await.unwrap();
        let encoded = serde_json::to_string(&collected.receipt).unwrap();
        assert!(!encoded.contains(&synthetic) && !encoded.contains("excluded-hint"));
        let mut replay: anthropic::rules::Receipt = serde_json::from_str(&encoded).unwrap();
        let [access, keys] = replay.replay().unwrap();
        assert_eq!(access.outcome, Outcome::Failed);
        assert_eq!(access.failing_resources[0].id, "invite/inv_1");
        assert_eq!(keys.outcome, Outcome::InsufficientEvidence);
        assert_eq!(keys.missing_parameters, ["max_key_age_days"]);
        for (i, settings) in collected.settings.iter().enumerate() {
            let check = replay
                .inputs
                .result(&fresh_workspace, i, settings.clone(), start);
            let bytes =
                serde_json::to_vec(&portable::export(&fresh_workspace, &check).unwrap()).unwrap();
            assert!(!String::from_utf8_lossy(&bytes).contains(&synthetic));
            portable::verify_judged(
                bytes.as_slice(),
                &open_compliance_google_workspace::portable::digest(&bytes),
                RULES,
                &JUDGES,
            )
            .unwrap();
        }
        replay.inputs.parameters.max_key_age_days = Some(30);
        assert_eq!(
            replay.inputs.assessment(1).failing_resources[0].id,
            "api-key/key_1"
        );
        replay.inputs.data.keys[0].created_at = start;
        assert_eq!(replay.inputs.assessment(1).outcome, Outcome::Passed);
        replay.inputs.source_error = Some(anthropic::rules::SourceError::PaginationGap);
        assert_eq!(
            replay.inputs.assessment(1).outcome,
            Outcome::InsufficientEvidence
        );
        replay.inputs.source_error = None;
        replay.inputs.data.keys[0].principal = None;
        assert_eq!(replay.inputs.assessment(1).outcome, Outcome::Failed);
        replay.inputs.data.keys.clear();
        assert_eq!(
            replay.inputs.assessment(1).outcome,
            Outcome::InsufficientEvidence
        );
        let mut tx = pool.begin().await.unwrap();
        anthropic::store_run(
            &mut tx,
            &config,
            anthropic::Trigger::Scheduled,
            None,
            collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_unset_across_endpoints(
            &app,
            &fresh_operator,
            RULES[1].id,
            &[PARAMETERS[1].parameters[0].label],
        )
        .await;
    }
}
