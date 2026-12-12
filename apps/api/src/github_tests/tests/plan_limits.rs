//! GitHub 403 refusal kinds (plan limits, disabled features, real permission refusals) and
//! Dependabot-off alert test explanations, using GitHub's real REST API response bodies.

use super::*;
use crate::github_tests::rules::{
    BRANCH_PROTECTED, CODE_SCANNING, CODE_SCANNING_CRITICAL_HIGH,
    DEFAULT_CODE_SECURITY_CONFIGURATION, DEPENDABOT_ALERTS, DEPENDABOT_CRITICAL, DEPENDABOT_HIGH,
    DEPENDABOT_MEDIUM_LOW, REPOSITORY_RULES, SECRET_ALERTS_RESOLVED,
};

const BRANCH_RULE_IDS: [&str; 6] = [
    REPOSITORY_RULES[0].id,
    REPOSITORY_RULES[1].id,
    REPOSITORY_RULES[2].id,
    REPOSITORY_RULES[3].id,
    REPOSITORY_RULES[4].id,
    REPOSITORY_RULES[5].id,
];

const PROTECTION_PATH: &str = "/repos/northwind/payments-api/branches/main/protection";
const RULES_PATH: &str = "/repos/northwind/payments-api/rules/branches/main?page=1";
const DEFAULT_SETUP_PATH: &str = "/repos/northwind/payments-api/code-scanning/default-setup";
const ANALYSES_PATH: &str = "/repos/northwind/payments-api/code-scanning/analyses";
const DEPENDABOT_ALERTS_PATH: &str =
    "/repos/northwind/payments-api/dependabot/alerts?state=open&after=";
const VULNERABILITY_ALERTS_PATH: &str = "/repos/northwind/payments-api/vulnerability-alerts";
const CODE_SCANNING_ALERTS_PATH: &str =
    "/repos/northwind/payments-api/code-scanning/alerts?state=open&ref=refs/heads/main";
const SECRET_SCANNING_ALERTS_PATH: &str =
    "/repos/northwind/payments-api/secret-scanning/alerts?state=open&hide_secret=true";
const ORG_CODE_SECURITY_DEFAULTS_PATH: &str =
    "/orgs/northwind/code-security/configurations/defaults?page=1";

fn plan_limit_body(plan: &str, documentation_url: &str) -> Value {
    json!({
        "message": format!("Upgrade to {plan} or make this repository public to enable this feature."),
        "documentation_url": documentation_url,
        "status": "403"
    })
}

fn code_scanning_disabled_body(documentation_url: &str) -> Value {
    json!({
        "message": "Code scanning is not enabled for this repository",
        "documentation_url": documentation_url,
        "status": "403"
    })
}

fn advanced_security_required_body(documentation_url: &str) -> Value {
    json!({
        "message": "Advanced Security must be enabled for this repository to use code scanning.",
        "documentation_url": documentation_url,
        "status": "403"
    })
}

fn permission_refused_body(message: &str, documentation_url: &str) -> Value {
    json!({
        "message": message,
        "documentation_url": documentation_url,
        "status": "403"
    })
}

fn refuse_with_body(github: &mut GitHub, path: &str, status: StatusCode, body: Value) {
    github.refused.insert(path.to_owned(), status);
    github.refused_bodies.insert(path.to_owned(), body);
}

fn repository_test(report: &Value, rule_id: &str) -> Value {
    report["repositories"][0]["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["ruleId"] == rule_id)
        .cloned()
        .unwrap_or_else(|| panic!("rule {rule_id} missing from report: {report}"))
}

async fn observations_of(test: &Harness, check_id: &str) -> Vec<(String, String)> {
    let response = send(
        &test.router,
        &test.operator,
        Method::POST,
        &format!("/api/checks/{check_id}/connector-record"),
        Some(json!({"workspaceId": test.workspace})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK, "{check_id}");
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    let receipt: Value = serde_json::from_slice(&bytes).unwrap();
    receipt["record"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|fact| {
            (
                fact["key"].as_str().unwrap().to_owned(),
                fact["detail"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn observation_detail<'a>(observations: &'a [(String, String)], key: &str) -> &'a str {
    observations
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, detail)| detail.as_str())
        .unwrap_or_else(|| panic!("observation {key} missing from {observations:?}"))
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn plan_limit_403_fails_branch_tests_and_keeps_connection_healthy() {
    for plan in ["GitHub Pro", "GitHub Team"] {
        let source = Synthetic::new(&EVERY);
        source.with(|github| {
            refuse_with_body(
                github,
                PROTECTION_PATH,
                StatusCode::FORBIDDEN,
                plan_limit_body(
                    plan,
                    "https://docs.github.com/rest/branches/branch-protection#get-branch-protection",
                ),
            );
            refuse_with_body(
                github,
                RULES_PATH,
                StatusCode::FORBIDDEN,
                plan_limit_body(
                    plan,
                    "https://docs.github.com/rest/repos/rules#get-rules-for-a-branch",
                ),
            );
        });
        let test = harness(&source).await;
        let (status, report) = test
            .run_now(&test.operator, "operator", &test.workspace)
            .await;
        assert_eq!(status, StatusCode::OK, "{plan}: {report}");
        assert_eq!(report["missingPermissions"], json!([]), "{plan}: {report}");
        assert_eq!(
            github_inventory_health(&test.router, &test.operator).await,
            ("healthy".to_owned(), Value::Null),
            "{plan}"
        );

        for rule_id in BRANCH_RULE_IDS {
            let entry = repository_test(&report, rule_id);
            assert_eq!(entry["outcome"], "failed", "{plan} {rule_id}: {entry}");
            assert_eq!(entry["coverage"], "complete", "{plan} {rule_id}: {entry}");
            assert_eq!(
                entry["coverageReasons"],
                json!([]),
                "{plan} {rule_id}: {entry}"
            );
            assert_eq!(
                entry["missingPermissions"],
                json!([]),
                "{plan} {rule_id}: {entry}"
            );
            let check_id = entry["checkId"].as_str().unwrap();
            let observations = observations_of(&test, check_id).await;
            for key in ["classic-protection", "rulesets"] {
                let detail = observation_detail(&observations, key);
                assert!(
                    detail.contains("not available on this GitHub plan for private repositories"),
                    "{plan} {rule_id} {key}: {detail}"
                );
                assert!(
                    detail.contains("Upgrade the plan or make the repository public"),
                    "{plan} {rule_id} {key}: {detail}"
                );
                assert!(
                    !detail.to_ascii_lowercase().contains("missing permission"),
                    "{plan} {rule_id} {key}: {detail}"
                );
            }
        }
        test.server.abort();
    }
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn code_scanning_not_enabled_403_fails_as_off_and_keeps_connection_healthy() {
    for body in [
        code_scanning_disabled_body(
            "https://docs.github.com/rest/code-scanning/code-scanning#get-a-code-scanning-default-setup-configuration",
        ),
        advanced_security_required_body(
            "https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-analyses-for-a-repository",
        ),
    ] {
        let source = Synthetic::new(&EVERY);
        source.with(|github| {
            refuse_with_body(
                github,
                DEFAULT_SETUP_PATH,
                StatusCode::FORBIDDEN,
                body.clone(),
            );
            refuse_with_body(github, ANALYSES_PATH, StatusCode::FORBIDDEN, body.clone());
        });
        let test = harness(&source).await;
        let (status, report) = test
            .run_now(&test.operator, "operator", &test.workspace)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}: {report}");
        assert_eq!(report["missingPermissions"], json!([]), "{body}: {report}");
        assert_eq!(
            github_inventory_health(&test.router, &test.operator).await,
            ("healthy".to_owned(), Value::Null),
            "{body}"
        );

        let enabled = repository_test(&report, CODE_SCANNING.id);
        assert_eq!(enabled["outcome"], "failed", "{body}: {enabled}");
        assert_eq!(enabled["coverage"], "complete", "{body}: {enabled}");
        assert_eq!(enabled["coverageReasons"], json!([]), "{body}: {enabled}");
        let observations = observations_of(&test, enabled["checkId"].as_str().unwrap()).await;
        for key in ["code-scanning-default-setup", "code-scanning-analyses"] {
            let detail = observation_detail(&observations, key);
            assert!(
                detail.contains("Code scanning is off"),
                "{body} {key}: {detail}"
            );
            assert!(
                !detail.to_ascii_lowercase().contains("missing permission"),
                "{body} {key}: {detail}"
            );
        }

        // Because code scanning is known to be off, the alerts listing is skipped and the SLA
        // test records that code scanning is off without blaming permissions.
        source.with(|github| {
            assert!(
                !github
                    .requests
                    .iter()
                    .any(|path| path.contains("/code-scanning/alerts")),
                "{body}: {:?}",
                github.requests
            );
        });
        let sla = repository_test(&report, CODE_SCANNING_CRITICAL_HIGH.id);
        assert_eq!(sla["outcome"], "insufficient_evidence", "{body}: {sla}");
        assert_eq!(sla["coverage"], "complete", "{body}: {sla}");
        assert_eq!(sla["coverageReasons"], json!([]), "{body}: {sla}");
        let sla_obs = observations_of(&test, sla["checkId"].as_str().unwrap()).await;
        assert!(
            observation_detail(&sla_obs, "code-scanning-feature").contains("Code scanning is off"),
            "{body}: {sla_obs:?}"
        );
        assert!(
            observation_detail(&sla_obs, "code-scanning-alerts").contains("Code scanning is off"),
            "{body}: {sla_obs:?}"
        );

        test.server.abort();
    }
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn dependabot_alerts_off_fails_enabled_test_and_explains_the_three_sla_tests() {
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.dependabot_alerts = false;
    });
    let test = harness(&source).await;
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("healthy".to_owned(), Value::Null)
    );

    let enabled = repository_test(&report, DEPENDABOT_ALERTS.id);
    assert_eq!(enabled["outcome"], "failed", "{enabled}");
    assert_eq!(enabled["coverage"], "complete", "{enabled}");
    assert_eq!(enabled["coverageReasons"], json!([]), "{enabled}");

    for rule_id in [
        DEPENDABOT_CRITICAL.id,
        DEPENDABOT_HIGH.id,
        DEPENDABOT_MEDIUM_LOW.id,
    ] {
        let sla = repository_test(&report, rule_id);
        assert_eq!(sla["outcome"], "insufficient_evidence", "{rule_id}: {sla}");
        assert_eq!(sla["coverage"], "complete", "{rule_id}: {sla}");
        assert_eq!(sla["coverageReasons"], json!([]), "{rule_id}: {sla}");
        let observations = observations_of(&test, sla["checkId"].as_str().unwrap()).await;
        assert!(
            observation_detail(&observations, "dependabot-feature")
                .contains("Dependabot alerts are off"),
            "{rule_id}: {observations:?}"
        );
        assert!(
            observation_detail(&observations, "dependabot-alerts")
                .contains("Dependabot alerts are off"),
            "{rule_id}: {observations:?}"
        );
    }

    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn real_permission_refusal_403_marks_missing_permission_and_degrades_health() {
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        refuse_with_body(
            github,
            PROTECTION_PATH,
            StatusCode::FORBIDDEN,
            permission_refused_body(
                "Resource not accessible by integration",
                "https://docs.github.com/rest/branches/branch-protection#get-branch-protection",
            ),
        );
        refuse_with_body(
            github,
            RULES_PATH,
            StatusCode::FORBIDDEN,
            permission_refused_body(
                "Resource not accessible by integration",
                "https://docs.github.com/rest/repos/rules#get-rules-for-a-branch",
            ),
        );
        refuse_with_body(
            github,
            DEFAULT_SETUP_PATH,
            StatusCode::FORBIDDEN,
            permission_refused_body(
                "Must have admin rights to Repository.",
                "https://docs.github.com/rest/code-scanning/code-scanning#get-a-code-scanning-default-setup-configuration",
            ),
        );
        refuse_with_body(
            github,
            ANALYSES_PATH,
            StatusCode::FORBIDDEN,
            permission_refused_body(
                "Resource not accessible by integration",
                "https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-analyses-for-a-repository",
            ),
        );
    });
    let test = harness(&source).await;
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("degraded".to_owned(), json!("missing_permission"))
    );

    for rule_id in [BRANCH_PROTECTED.id, CODE_SCANNING.id] {
        let entry = repository_test(&report, rule_id);
        assert_eq!(
            entry["outcome"], "insufficient_evidence",
            "{rule_id}: {entry}"
        );
        assert_eq!(
            entry["coverageReasons"],
            json!(["missing_permission"]),
            "{rule_id}: {entry}"
        );
        let observations = observations_of(&test, entry["checkId"].as_str().unwrap()).await;
        assert!(
            observations
                .iter()
                .all(|(_, detail)| detail == "Not read: missing permission."),
            "{rule_id}: {observations:?}"
        );
    }

    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn github_free_private_repo_records_plan_and_disabled_without_permission_error() {
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.account = json!({"id": 9001, "login": "northwind", "type": "User"});
        github.visibility = "private";
        github.codeowners_at = None;
        github.dependabot_alerts = false;
        github.security_and_analysis = Value::Null;
        github.configuration = None;
        refuse_with_body(
            github,
            PROTECTION_PATH,
            StatusCode::FORBIDDEN,
            plan_limit_body(
                "GitHub Pro",
                "https://docs.github.com/rest/branches/branch-protection#get-branch-protection",
            ),
        );
        refuse_with_body(
            github,
            RULES_PATH,
            StatusCode::FORBIDDEN,
            plan_limit_body(
                "GitHub Pro",
                "https://docs.github.com/rest/repos/rules#get-rules-for-a-branch",
            ),
        );
        refuse_with_body(
            github,
            DEFAULT_SETUP_PATH,
            StatusCode::FORBIDDEN,
            code_scanning_disabled_body(
                "https://docs.github.com/rest/code-scanning/code-scanning#get-a-code-scanning-default-setup-configuration",
            ),
        );
        refuse_with_body(
            github,
            ANALYSES_PATH,
            StatusCode::FORBIDDEN,
            code_scanning_disabled_body(
                "https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-analyses-for-a-repository",
            ),
        );
        github
            .refused
            .insert(CODE_SCANNING_ALERTS_PATH.to_owned(), StatusCode::FORBIDDEN);
        github
            .refused
            .insert(SECRET_SCANNING_ALERTS_PATH.to_owned(), StatusCode::NOT_FOUND);
    });
    let test = harness(&source).await;
    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(report["missingPermissions"], json!([]), "{report}");
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("healthy".to_owned(), Value::Null)
    );

    // No test on the GitHub Free private repository blames a missing permission.
    for entry in report["repositories"][0]["tests"].as_array().unwrap() {
        let reasons = entry["coverageReasons"].as_array().unwrap();
        assert!(
            !reasons.iter().any(|r| r == "missing_permission"),
            "unexpected missing_permission on {}: {entry}",
            entry["ruleId"]
        );
    }

    for failed_rule in BRANCH_RULE_IDS
        .into_iter()
        .chain([DEPENDABOT_ALERTS.id, CODE_SCANNING.id])
    {
        assert_eq!(
            repository_test(&report, failed_rule)["outcome"],
            "failed",
            "{failed_rule}"
        );
    }

    for off_sla_rule in [
        DEPENDABOT_CRITICAL.id,
        DEPENDABOT_HIGH.id,
        DEPENDABOT_MEDIUM_LOW.id,
        CODE_SCANNING_CRITICAL_HIGH.id,
    ] {
        let entry = repository_test(&report, off_sla_rule);
        assert_eq!(entry["outcome"], "insufficient_evidence", "{off_sla_rule}");
        assert_eq!(entry["coverageReasons"], json!([]), "{off_sla_rule}");
    }

    test.server.abort();
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn alert_listing_and_code_security_403_bodies_classify_disabled_and_permission_refusals() {
    // 1. Secret scanning disabled 403 on /secret-scanning/alerts keeps connection healthy and
    //    records source_unavailable rather than missing_permission.
    {
        let source = Synthetic::new(&EVERY);
        source.with(|github| {
            github.account = json!({"id": 9001, "login": "northwind", "type": "User"});
            github.security_and_analysis = Value::Null;
            github.configuration = None;
            refuse_with_body(
                github,
                SECRET_SCANNING_ALERTS_PATH,
                StatusCode::FORBIDDEN,
                json!({
                    "message": "Secret scanning is disabled on this repository.",
                    "documentation_url": "https://docs.github.com/rest/secret-scanning/secret-scanning#list-secret-scanning-alerts-for-a-repository",
                    "status": "403"
                }),
            );
        });
        let test = harness(&source).await;
        let (status, report) = test
            .run_now(&test.operator, "operator", &test.workspace)
            .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(
            github_inventory_health(&test.router, &test.operator).await,
            ("healthy".to_owned(), Value::Null)
        );
        let secret_sla = repository_test(&report, SECRET_ALERTS_RESOLVED.id);
        assert_eq!(secret_sla["outcome"], "insufficient_evidence");
        assert_eq!(secret_sla["coverageReasons"], json!(["source_unavailable"]));
        let obs = observations_of(&test, secret_sla["checkId"].as_str().unwrap()).await;
        assert!(
            observation_detail(&obs, "secret-scanning-alerts").contains("Secret scanning is off"),
            "{obs:?}"
        );
        test.server.abort();
    }

    // 2. Dependabot alerts disabled 403 on /dependabot/alerts (when /vulnerability-alerts cannot
    //    determine status) records source_unavailable instead of missing_permission.
    {
        let source = Synthetic::new(&EVERY);
        source.with(|github| {
            github.account = json!({"id": 9001, "login": "northwind", "type": "User"});
            github.refused.insert(
                VULNERABILITY_ALERTS_PATH.to_owned(),
                StatusCode::INTERNAL_SERVER_ERROR,
            );
            refuse_with_body(
                github,
                DEPENDABOT_ALERTS_PATH,
                StatusCode::FORBIDDEN,
                json!({
                    "message": "Dependabot alerts are disabled for this repository.",
                    "documentation_url": "https://docs.github.com/rest/dependabot/alerts#list-dependabot-alerts-for-a-repository",
                    "status": "403"
                }),
            );
        });
        let test = harness(&source).await;
        let (status, report) = test
            .run_now(&test.operator, "operator", &test.workspace)
            .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        for rule_id in [
            DEPENDABOT_CRITICAL.id,
            DEPENDABOT_HIGH.id,
            DEPENDABOT_MEDIUM_LOW.id,
        ] {
            let entry = repository_test(&report, rule_id);
            assert_eq!(entry["outcome"], "insufficient_evidence", "{rule_id}");
            assert_eq!(
                entry["coverageReasons"],
                json!(["source_unavailable"]),
                "{rule_id}: {entry}"
            );
            let obs = observations_of(&test, entry["checkId"].as_str().unwrap()).await;
            assert!(
                observation_detail(&obs, "dependabot-alerts")
                    .contains("Dependabot alerts are off"),
                "{rule_id}: {obs:?}"
            );
        }
        test.server.abort();
    }

    // 3. Genuine permission refusal 403 on /code-scanning/alerts MUST fail closed as
    //    missing_permission and degrade connection health rather than pretending GHAS is off.
    {
        let source = Synthetic::new(&EVERY);
        source.with(|github| {
            refuse_with_body(
                github,
                CODE_SCANNING_ALERTS_PATH,
                StatusCode::FORBIDDEN,
                permission_refused_body(
                    "Resource not accessible by integration",
                    "https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-alerts-for-a-repository",
                ),
            );
        });
        let test = harness(&source).await;
        let (status, report) = test
            .run_now(&test.operator, "operator", &test.workspace)
            .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(
            github_inventory_health(&test.router, &test.operator).await,
            ("degraded".to_owned(), json!("missing_permission"))
        );
        let code_sla = repository_test(&report, CODE_SCANNING_CRITICAL_HIGH.id);
        assert_eq!(code_sla["outcome"], "insufficient_evidence");
        assert_eq!(code_sla["coverageReasons"], json!(["missing_permission"]));
        let obs = observations_of(&test, code_sla["checkId"].as_str().unwrap()).await;
        assert_eq!(
            observation_detail(&obs, "code-scanning-alerts"),
            "Not read: missing permission."
        );
        test.server.abort();
    }

    // 4. Plan-limit 403 on /orgs/{org}/code-security/configurations/defaults records
    //    out_of_licence and keeps connection health healthy.
    {
        let source = Synthetic::new(&EVERY);
        source.with(|github| {
            refuse_with_body(
                github,
                ORG_CODE_SECURITY_DEFAULTS_PATH,
                StatusCode::FORBIDDEN,
                plan_limit_body(
                    "GitHub Enterprise",
                    "https://docs.github.com/rest/code-security/configurations#get-default-code-security-configurations",
                ),
            );
        });
        let test = harness(&source).await;
        let (status, report) = test
            .run_now(&test.operator, "operator", &test.workspace)
            .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        assert_eq!(
            github_inventory_health(&test.router, &test.operator).await,
            ("healthy".to_owned(), Value::Null)
        );
        let org_rule = report["organization"]["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["ruleId"] == DEFAULT_CODE_SECURITY_CONFIGURATION.id)
            .unwrap();
        assert_eq!(org_rule["outcome"], "insufficient_evidence");
        assert_eq!(org_rule["coverageReasons"], json!(["out_of_licence"]));
        test.server.abort();
    }
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn off_alert_sla_tests_stay_undecided_and_not_covered_in_connector_coverage() {
    let source = Synthetic::new(&EVERY);
    source.with(|github| {
        github.account = json!({"id": 9001, "login": "northwind", "type": "User"});
        github.visibility = "private";
        github.codeowners_at = None;
        github.dependabot_alerts = false;
        github.security_and_analysis = Value::Null;
        github.configuration = None;
        refuse_with_body(
            github,
            PROTECTION_PATH,
            StatusCode::FORBIDDEN,
            plan_limit_body(
                "GitHub Pro",
                "https://docs.github.com/rest/branches/branch-protection#get-branch-protection",
            ),
        );
        refuse_with_body(
            github,
            RULES_PATH,
            StatusCode::FORBIDDEN,
            plan_limit_body(
                "GitHub Pro",
                "https://docs.github.com/rest/repos/rules#get-rules-for-a-branch",
            ),
        );
        refuse_with_body(
            github,
            DEFAULT_SETUP_PATH,
            StatusCode::FORBIDDEN,
            advanced_security_required_body(
                "https://docs.github.com/rest/code-scanning/code-scanning#get-a-code-scanning-default-setup-configuration",
            ),
        );
        refuse_with_body(
            github,
            ANALYSES_PATH,
            StatusCode::FORBIDDEN,
            advanced_security_required_body(
                "https://docs.github.com/rest/code-scanning/code-scanning#list-code-scanning-analyses-for-a-repository",
            ),
        );
        refuse_with_body(
            github,
            SECRET_SCANNING_ALERTS_PATH,
            StatusCode::FORBIDDEN,
            json!({
                "message": "Secret scanning is disabled on this repository.",
                "documentation_url": "https://docs.github.com/rest/secret-scanning/secret-scanning#list-secret-scanning-alerts-for-a-repository",
                "status": "403"
            }),
        );
    });
    let test = harness(&source).await;
    let activate = send(
        &test.router,
        &test.operator,
        Method::POST,
        "/api/framework-packs/shipped/aicpa-soc2-security/2017/activation",
        Some(json!({
            "workspaceId": test.workspace,
            "memberId": "operator",
            "requestId": access::random_token().unwrap(),
            "active": true
        })),
    )
    .await;
    assert_eq!(activate.status(), StatusCode::OK);

    let (status, report) = test
        .run_now(&test.operator, "operator", &test.workspace)
        .await;
    assert_eq!(status, StatusCode::OK, "{report}");
    assert_eq!(
        github_inventory_health(&test.router, &test.operator).await,
        ("healthy".to_owned(), Value::Null)
    );

    let response = send(
        &test.router,
        &test.operator,
        Method::GET,
        "/api/connector-coverage",
        None,
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = to_bytes(response.into_body(), 1 << 21).await.unwrap();
    let coverage: Value = serde_json::from_slice(&bytes).unwrap();
    let github_conn = coverage["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "github")
        .unwrap();
    assert_eq!(github_conn["state"], "healthy");
    let tests = github_conn["tests"].as_array().unwrap();
    let find_test = |rule_id: &str| {
        tests
            .iter()
            .find(|item| item["ruleId"] == rule_id)
            .unwrap_or_else(|| panic!("{rule_id} missing from connector-coverage"))
    };

    // Undecided feature-off alert-SLA tests must never count as covered.
    for rule_id in [
        DEPENDABOT_CRITICAL.id,
        DEPENDABOT_HIGH.id,
        DEPENDABOT_MEDIUM_LOW.id,
        CODE_SCANNING_CRITICAL_HIGH.id,
        SECRET_ALERTS_RESOLVED.id,
    ] {
        let entry = repository_test(&report, rule_id);
        assert_eq!(entry["outcome"], "insufficient_evidence", "{rule_id}");
        let cov = find_test(rule_id);
        assert_eq!(
            cov["covers"], false,
            "undecided off alert-SLA rule {rule_id} must not cover: {cov}"
        );
    }

    // Decided Failed checks remain decided and covered (failing control/framework readiness).
    for rule_id in [BRANCH_PROTECTED.id, DEPENDABOT_ALERTS.id, CODE_SCANNING.id] {
        let entry = repository_test(&report, rule_id);
        assert_eq!(entry["outcome"], "failed", "{rule_id}");
        let cov = find_test(rule_id);
        assert_eq!(
            cov["covers"], true,
            "decided Failed check {rule_id} must remain covered: {cov}"
        );
    }

    test.server.abort();
}
