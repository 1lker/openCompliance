//! Unit tests for the Vercel client, rules, receipt replay and portable export verification
//! against a synthetic Vercel API. No test calls Vercel.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;

use super::{
    Config, Failure,
    client::{Token, retry_after},
    observe,
    rules::{
        self, AUDIT_LOG_DRAIN, DRAIN_READ, ENV_NO_READABLE_SECRETS, GIT_FORK_PROTECTION,
        IP_BLOCKING_READ, LEAVER_GRACE_DAYS, LEAVERS_REMOVED, MIN_CERT_DAYS_REMAINING,
        OWNER_COUNT_RANGE, Outcome, PARAMETERS, PREVIEW_DEPLOYMENT_PROTECTION,
        PRODUCTION_SECRETS_SEPARATED, PROJECT_DOMAIN_READ, PROJECT_ENV_READ,
        PUBLIC_PREVIEW_PROJECTS, Receipt, RuleSettings, SAML_CONFIG_READ, SAML_SSO_ENFORCED,
        SHARED_ENV_READ, SourceError, TEAM_OWNER_COUNT, TLS_CERTIFICATES_VALID, WAF_ENABLED,
    },
    test_support::{
        FakeVercel, PROJECT_API, PROJECT_WEB, Page, TEAM_ID, TOKEN, TRAP_SECRET, active_saml_json,
        cert_json, configured_settings, env_json, hr_roster_active_leaver,
        hr_roster_removed_leaver, member_json, project_json, team_json, token_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, health::HealthState, portable,
    },
    test_settings::{Settings, Value as SettingValue},
};

const WORKSPACE: &str = "northwind";

fn result_for<'a>(results: &'a [CheckResult], rule_id: &str) -> &'a CheckResult {
    results
        .iter()
        .find(|result| result.collection().rule.id == rule_id)
        .unwrap_or_else(|| panic!("missing result for {rule_id}"))
}

fn verify_all_portable(results: &[CheckResult]) {
    assert_eq!(results.len(), rules::ALL.len());
    for result in results {
        let bundle = portable::export(WORKSPACE, result).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let digest = open_compliance_google_workspace::portable::digest(&bytes);
        let verified =
            portable::verify_judged(&bytes[..], &digest, rules::ALL, &rules::JUDGES).unwrap();
        assert_eq!(
            verified.outcome,
            result.outcome(),
            "{}",
            result.collection().rule.id
        );
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains(TOKEN), "token leaked into portable bundle");
        assert!(
            !text.contains(TRAP_SECRET),
            "secret env/drain value leaked into portable bundle"
        );
    }
}

#[tokio::test]
async fn all_ten_rules_pass_on_healthy_enterprise_team_and_replay_offline_without_leaking_secrets()
{
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();
    let roster = hr_roster_removed_leaver();

    let collected = observe(&config, &settings, Some(&roster), super::deadline()).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);

    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    for result in &results {
        assert_eq!(
            result.outcome(),
            Outcome::Passed.contract(),
            "rule {} failed unexpectedly: {:?}",
            result.collection().rule.id,
            result.observations()
        );
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete,
            "{}",
            result.collection().rule.id
        );
    }

    // Strictly HTTP GET only, and every project env request passes decrypt=false.
    assert!(fake.methods().iter().all(|method| method == "GET"));
    let project_env_uris: Vec<String> = fake
        .uris()
        .into_iter()
        .filter(|uri| uri.contains("/v10/projects/") && uri.contains("/env"))
        .collect();
    assert_eq!(project_env_uris.len(), 2);
    for uri in &project_env_uris {
        assert!(uri.contains("decrypt=false"), "{uri}");
        assert!(!uri.contains("decrypt=true"), "{uri}");
    }

    // Offline Receipt::replay ignores stored outcomes and reproduces all ten verdicts.
    let mut stored: Receipt =
        serde_json::from_value(serde_json::to_value(&collected.receipt).unwrap()).unwrap();
    for outcome in stored.outcomes.values_mut() {
        *outcome = Outcome::Failed;
    }
    assert_eq!(stored.replay(), Some(collected.receipt.outcomes.clone()));
    let mut unknown = stored.clone();
    unknown.collector_version = "vercel-collector@0".to_owned();
    assert_eq!(unknown.replay(), None);

    // Portable export & verify_judged succeed for every rule and leak zero secrets.
    verify_all_portable(&results);

    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    assert!(!receipt_json.contains(TOKEN));
    assert!(!receipt_json.contains(TRAP_SECRET));
    let token_debug = format!("{:?}", Token::new(TOKEN).unwrap());
    assert_eq!(token_debug, "Token(..)");
    let config_debug = format!("{config:?}");
    assert!(!config_debug.contains(TOKEN));
    assert!(!config_debug.contains("vercel-token"));
}

#[tokio::test]
async fn plan_gating_on_hobby_and_pro_always_evaluates_to_insufficient_evidence_out_of_licence() {
    // Pro without SAML add-on: Audit Log Drain and SAML are OutOfLicence, never Failed.
    let fake = FakeVercel::start().await;
    fake.pro_without_saml();
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();
    let roster = hr_roster_removed_leaver();

    let collected = observe(&config, &settings, Some(&roster), super::deadline()).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(
        fake.hits(&format!(
            "/v1/drains?includeDeliveryStats=true&teamId={TEAM_ID}"
        )),
        0
    );
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    for rule_id in [AUDIT_LOG_DRAIN.id, SAML_SSO_ENFORCED.id] {
        let check = result_for(&results, rule_id);
        assert_eq!(
            check.outcome(),
            Outcome::InsufficientEvidence.contract(),
            "{rule_id}"
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::OutOfLicence],
            "{rule_id}"
        );
    }
    verify_all_portable(&results);

    // Hobby plan: team RBAC, leavers, SAML and Audit Log Drain are all OutOfLicence.
    fake.hobby_plan();
    let collected = observe(&config, &settings, Some(&roster), super::deadline()).await;
    assert_eq!(collected.health.state, HealthState::Verified);
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    for rule_id in [
        TEAM_OWNER_COUNT.id,
        LEAVERS_REMOVED.id,
        SAML_SSO_ENFORCED.id,
        AUDIT_LOG_DRAIN.id,
    ] {
        let check = result_for(&results, rule_id);
        assert_eq!(
            check.outcome(),
            Outcome::InsufficientEvidence.contract(),
            "{rule_id}"
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::OutOfLicence],
            "{rule_id}"
        );
    }
    verify_all_portable(&results);
}

#[tokio::test]
async fn team_owner_count_checks_unset_below_min_above_max_and_in_range() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);

    for (range, expected) in [
        (None, Outcome::InsufficientEvidence),
        (Some((3, 5)), Outcome::Failed),
        (Some((1, 1)), Outcome::Failed),
        (Some((2, 2)), Outcome::Passed),
    ] {
        let mut settings = configured_settings();
        settings.owner_count = match range {
            Some((min, max)) => Settings::defaults(PARAMETERS[0].parameters)
                .with(OWNER_COUNT_RANGE.key, SettingValue::Range { min, max }),
            None => Settings::defaults(PARAMETERS[0].parameters),
        };
        let collected = observe(&config, &settings, None, super::deadline()).await;
        let results = rules::evaluate_all(
            WORKSPACE,
            &collected.receipt.inputs,
            &collected.settings,
            collected.started_at,
        );
        assert_eq!(
            result_for(&results, TEAM_OWNER_COUNT.id).outcome(),
            expected.contract(),
            "{range:?}"
        );
        verify_all_portable(&results);
    }
}

#[tokio::test]
async fn leavers_removed_handles_active_leaver_pending_invite_missing_roster_and_unset_grace() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();

    // Missing HR roster -> InsufficientEvidence.
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, LEAVERS_REMOVED.id).outcome(),
        Outcome::InsufficientEvidence.contract()
    );
    verify_all_portable(&results);

    // Active leaver past grace -> Failed.
    let active = hr_roster_active_leaver();
    let collected = observe(&config, &settings, Some(&active), super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, LEAVERS_REMOVED.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);

    // Active leaver with unset leaver_grace_days -> InsufficientEvidence.
    let mut unset_grace = configured_settings();
    unset_grace.leavers = Settings::defaults(PARAMETERS[1].parameters);
    let collected = observe(&config, &unset_grace, Some(&active), super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, LEAVERS_REMOVED.id).outcome(),
        Outcome::InsufficientEvidence.contract()
    );
    verify_all_portable(&results);

    // Unexpired email invite for a leaver -> Failed.
    let removed = hr_roster_removed_leaver();
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
        vec![Page::ok(json!({
            "members": [
                member_json("usr_ana", "ana@northwind.example", "OWNER", true),
                member_json("usr_ben", "ben@northwind.example", "OWNER", true),
            ],
            "emailInviteCodes": [
                {
                    "id": "inv_cleo",
                    "email": "CLEO@northwind.example",
                    "role": "DEVELOPER",
                    "expired": false
                }
            ],
            "pagination": { "hasNext": false, "next": null }
        }))],
    );
    let collected = observe(&config, &settings, Some(&removed), super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, LEAVERS_REMOVED.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);
}

#[tokio::test]
async fn saml_sso_enforced_handles_hidden_viewer_field_and_enforced_false() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();

    // Enterprise with saml omitted (Viewer RBAC) -> InsufficientEvidence naming samlConfig:read.
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(team_json("enterprise", None))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let saml = result_for(&results, SAML_SSO_ENFORCED.id);
    assert_eq!(saml.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(
        saml.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        saml.observations()
            .iter()
            .any(|obs| obs.detail.contains(SAML_CONFIG_READ))
    );
    verify_all_portable(&results);

    // Enterprise with saml.enforced=false -> Failed.
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(team_json(
            "enterprise",
            Some(active_saml_json(false)),
        ))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, SAML_SSO_ENFORCED.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);

    // SAML-enabled Pro with enforced=true -> Passed.
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(team_json("pro", Some(active_saml_json(true))))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, SAML_SSO_ENFORCED.id).outcome(),
        Outcome::Passed.contract()
    );
    verify_all_portable(&results);
}

#[tokio::test]
async fn audit_log_drain_fails_when_missing_or_failing_and_names_permission_on_403() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();
    let drains_path = format!("/v1/drains?includeDeliveryStats=true&teamId={TEAM_ID}");

    // 403 -> InsufficientEvidence with MissingPermission naming drain:list,read.
    fake.set(&drains_path, vec![Page::status(StatusCode::FORBIDDEN)]);
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let drain = result_for(&results, AUDIT_LOG_DRAIN.id);
    assert_eq!(drain.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(
        drain.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        drain
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(DRAIN_READ))
    );
    verify_all_portable(&results);

    // Failing delivery stats -> Failed.
    fake.set(
        &drains_path,
        vec![Page::ok(json!({
            "drains": [{
                "id": "drn_failing",
                "name": "SIEM",
                "status": "enabled",
                "schemas": { "audit_log": { "version": "v1" } },
                "delivery": { "type": "http" },
                "deliveryStats": { "state": "failing", "attempts": 10, "failures": 10 }
            }]
        }))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, AUDIT_LOG_DRAIN.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);
}

#[tokio::test]
async fn waf_preview_protection_and_git_fork_protection_detect_failures_and_403_permissions() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);

    // 403 on active firewall (VIEWER_FOR_PLUS) names ipBlocking:list,read.
    fake.set(
        &format!("/v1/security/firewall/config/active?projectId={PROJECT_WEB}&teamId={TEAM_ID}"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    // Unprotected preview deployment on PROJECT_WEB and gitForkProtection=false on PROJECT_API.
    fake.set(
        &format!("/v10/projects?teamId={TEAM_ID}&limit=100"),
        vec![Page::ok(json!({
            "projects": [
                project_json(PROJECT_WEB, "web-app", Some(true), None),
                project_json(PROJECT_API, "api-service", Some(false), Some("all")),
            ],
            "pagination": { "count": 2, "next": null, "prev": null }
        }))],
    );

    // With Public preview projects unset, unprotected preview stays InsufficientEvidence.
    let mut unset_preview = configured_settings();
    unset_preview.preview_protection = Settings::defaults(PARAMETERS[2].parameters);
    let collected = observe(&config, &unset_preview, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let waf = result_for(&results, WAF_ENABLED.id);
    assert_eq!(waf.outcome(), Outcome::InsufficientEvidence.contract());
    assert!(
        waf.observations()
            .iter()
            .any(|obs| obs.detail.contains(IP_BLOCKING_READ))
    );
    assert_eq!(
        result_for(&results, PREVIEW_DEPLOYMENT_PROTECTION.id).outcome(),
        Outcome::InsufficientEvidence.contract()
    );
    assert_eq!(
        result_for(&results, GIT_FORK_PROTECTION.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);

    // With Public preview projects confirmed none -> Failed; with normalized "WEB-APP" -> Passed.
    let failed_settings = configured_settings();
    let collected = observe(&config, &failed_settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, PREVIEW_DEPLOYMENT_PROTECTION.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);

    let mut exempt_settings = configured_settings();
    exempt_settings.preview_protection = Settings::defaults(PARAMETERS[2].parameters).with(
        PUBLIC_PREVIEW_PROJECTS.key,
        PUBLIC_PREVIEW_PROJECTS.normalized(SettingValue::Names {
            names: vec![" WEB-APP ".to_owned(), "web-app".to_owned()],
        }),
    );
    let collected = observe(&config, &exempt_settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, PREVIEW_DEPLOYMENT_PROTECTION.id).outcome(),
        Outcome::Passed.contract()
    );
    verify_all_portable(&results);

    // WAF disabled -> Failed.
    fake.set(
        &format!("/v1/security/firewall/config/active?projectId={PROJECT_WEB}&teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "id": "fw_disabled",
            "version": 2,
            "firewallEnabled": false,
            "rules": [],
            "ips": []
        }))],
    );
    let collected = observe(&config, &exempt_settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, WAF_ENABLED.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);
}

#[tokio::test]
async fn tls_certificates_detect_expired_expiring_within_window_and_missing_cert() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);

    // Cert expiring in 10 days: passes when min_cert_days_remaining unset, fails when set to 14.
    fake.set(
        &format!("/v8/certs?teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "certs": [cert_json("cert_10d", &["*.northwind.example"], 10, true)],
            "pagination": { "count": 1, "next": null, "prev": null }
        }))],
    );
    let mut unset_days = configured_settings();
    unset_days.tls_certs = Settings::defaults(PARAMETERS[3].parameters);
    let collected = observe(&config, &unset_days, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, TLS_CERTIFICATES_VALID.id).outcome(),
        Outcome::Passed.contract()
    );
    verify_all_portable(&results);

    let with_14_days = configured_settings();
    let collected = observe(&config, &with_14_days, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, TLS_CERTIFICATES_VALID.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);

    // Expired cert fails even with min_cert_days_remaining unset.
    fake.set(
        &format!("/v8/certs?teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "certs": [cert_json("cert_exp", &["*.northwind.example"], -2, false)],
            "pagination": { "count": 1, "next": null, "prev": null }
        }))],
    );
    let collected = observe(&config, &unset_days, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, TLS_CERTIFICATES_VALID.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);

    // Missing cert for verified custom domain -> Failed.
    fake.set(
        &format!("/v8/certs?teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "certs": [],
            "pagination": { "count": 0, "next": null, "prev": null }
        }))],
    );
    let collected = observe(&config, &unset_days, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, TLS_CERTIFICATES_VALID.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);
}

#[tokio::test]
async fn env_secret_checks_flag_readable_or_shared_prod_secrets_and_degrade_on_403_or_hidden() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();

    // Readable secret + shared prod/preview secret -> both env rules fail without leaking values.
    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?decrypt=false&teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "envs": [
                env_json(
                    "env_plain",
                    "STRIPE_API_KEY",
                    "encrypted",
                    Some("config"),
                    &["production"],
                    &["readable-secret"],
                ),
                env_json(
                    "env_shared",
                    "JWT_SECRET",
                    "sensitive",
                    Some("secret"),
                    &["production", "preview"],
                    &[],
                ),
            ],
            "hiddenProductionEnvCount": 0,
            "pagination": { "count": 2, "next": null, "prev": null }
        }))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, ENV_NO_READABLE_SECRETS.id).outcome(),
        Outcome::Failed.contract()
    );
    assert_eq!(
        result_for(&results, PRODUCTION_SECRETS_SEPARATED.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);

    // Viewer RBAC 403 on project/shared env vars -> InsufficientEvidence naming both permissions.
    for project_id in [PROJECT_WEB, PROJECT_API] {
        fake.set(
            &format!("/v10/projects/{project_id}/env?decrypt=false&teamId={TEAM_ID}"),
            vec![Page::status(StatusCode::FORBIDDEN)],
        );
    }
    fake.set(
        &format!("/v1/env?teamId={TEAM_ID}"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    for rule_id in [ENV_NO_READABLE_SECRETS.id, PRODUCTION_SECRETS_SEPARATED.id] {
        let check = result_for(&results, rule_id);
        assert_eq!(
            check.outcome(),
            Outcome::InsufficientEvidence.contract(),
            "{rule_id}"
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission],
            "{rule_id}"
        );
        let text: String = check
            .observations()
            .iter()
            .map(|obs| obs.detail.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(text.contains(PROJECT_ENV_READ), "{rule_id}: {text}");
        assert!(text.contains(SHARED_ENV_READ), "{rule_id}: {text}");
    }
    verify_all_portable(&results);

    // hiddenProductionEnvCount > 0 -> InsufficientEvidence naming projectEnvVars:list,read.
    fake.enterprise_healthy();
    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?decrypt=false&teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "envs": [],
            "hiddenProductionEnvCount": 2,
            "pagination": { "count": 0, "next": null, "prev": null }
        }))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    for rule_id in [ENV_NO_READABLE_SECRETS.id, PRODUCTION_SECRETS_SEPARATED.id] {
        let check = result_for(&results, rule_id);
        assert_eq!(
            check.outcome(),
            Outcome::InsufficientEvidence.contract(),
            "{rule_id}"
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission],
            "{rule_id}"
        );
    }
    verify_all_portable(&results);
}

#[tokio::test]
async fn auth_rate_limit_pagination_gap_and_token_unreadable_classify_accurately() {
    // Revoked token -> HTTP 401 -> TokenRefused, HealthState::Revoked, stops further reads.
    let fake = FakeVercel::start().await;
    fake.revoke();
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file.clone());
    let settings = configured_settings();
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(collected.failure, Some(Failure::TokenRefused));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(
        fake.hits(&format!("/v10/projects?teamId={TEAM_ID}&limit=100")),
        0
    );

    // Missing token file -> TokenUnreadable, zero HTTP calls.
    let fake = FakeVercel::start().await;
    let missing_dir = tempfile::tempdir().unwrap();
    let missing = Config::fixture(
        WORKSPACE,
        TEAM_ID,
        fake.origin.clone(),
        missing_dir.path().join("missing"),
    );
    let collected = observe(&missing, &settings, None, super::deadline()).await;
    assert_eq!(collected.failure, Some(Failure::TokenUnreadable));
    assert_eq!(fake.hits(&format!("/v2/teams/{TEAM_ID}")), 0);

    // 429 with Retry-After: 0 retries and passes; bare 429 stops as RateLimited.
    let fake = FakeVercel::start().await;
    fake.set(
        &format!("/v8/certs?teamId={TEAM_ID}"),
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
            Page::ok(json!({
                "certs": [cert_json("cert_ok", &["*.northwind.example"], 60, true)],
                "pagination": { "count": 1, "next": null, "prev": null }
            })),
        ],
    );
    let fast = Config::fixture_with_backoff(
        WORKSPACE,
        TEAM_ID,
        fake.origin.clone(),
        file.clone(),
        Duration::from_millis(5),
    );
    let collected = observe(&fast, &settings, None, super::deadline()).await;
    assert_eq!(collected.receipt.inputs.certs_error, None);
    assert_eq!(fake.hits(&format!("/v8/certs?teamId={TEAM_ID}")), 2);

    fake.set(
        &format!("/v8/certs?teamId={TEAM_ID}"),
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
    );
    let collected = observe(&fast, &settings, None, super::deadline()).await;
    assert_eq!(
        collected.receipt.inputs.certs_error,
        Some(SourceError::RateLimited)
    );
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, TLS_CERTIFICATES_VALID.id)
            .collection()
            .coverage
            .reasons(),
        &[CoverageReason::RateLimit]
    );

    // Pagination failure on page 2 of members -> PaginationGap, never passes.
    let fake = FakeVercel::start().await;
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100&until=1700000001000"),
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)],
    );
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(
        collected.receipt.inputs.members_error,
        Some(SourceError::PaginationGap)
    );
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let owners = result_for(&results, TEAM_OWNER_COUNT.id);
    assert_eq!(owners.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(
        owners.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
    verify_all_portable(&results);
}

#[test]
fn deployment_settings_validate_workspace_team_id_oidc_and_demo_mode() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let lookup = |pairs: &[(&str, &str)]| {
        let entries: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| {
            entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.clone())
        }
    };
    assert!(
        Config::from_settings(&policy, true, lookup(&[]))
            .unwrap()
            .is_none()
    );
    let valid = [
        ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind-1"),
        ("OPEN_COMPLIANCE_VERCEL_TOKEN_FILE", "/run/secrets/vercel"),
    ];
    let config = Config::from_settings(&policy, true, lookup(&valid))
        .unwrap()
        .unwrap();
    assert_eq!(config.workspace(), "northwind");
    assert_eq!(config.target(), "team_northwind-1");
    assert!(!format!("{config:?}").contains("/run/secrets"));

    assert!(Config::from_settings(&policy, false, lookup(&valid)).is_err());
    let demo = AccessPolicy::new("http://localhost:3000", true, true).unwrap();
    assert!(Config::from_settings(&demo, true, lookup(&valid)).is_err());

    let bad_workspace = [
        ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "demo"),
        ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team_northwind"),
        ("OPEN_COMPLIANCE_VERCEL_TOKEN_FILE", "/run/secrets/vercel"),
    ];
    assert!(Config::from_settings(&policy, true, lookup(&bad_workspace)).is_err());

    let bad_team = [
        ("OPEN_COMPLIANCE_VERCEL_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_VERCEL_TEAM_ID", "team/invalid"),
        ("OPEN_COMPLIANCE_VERCEL_TOKEN_FILE", "/run/secrets/vercel"),
    ];
    assert!(Config::from_settings(&policy, true, lookup(&bad_team)).is_err());
}

#[tokio::test]
async fn portable_replay_refuses_tampered_settings_or_judged_inputs() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let owner_check = result_for(&results, TEAM_OWNER_COUNT.id);
    let mut bundle = portable::export(WORKSPACE, owner_check).unwrap();

    // Tamper with settings so range no longer matches the recorded Passed outcome.
    let mut tampered = bundle.record.clone();
    tampered["settings"][0]["value"] = json!({"kind": "range", "min": 5, "max": 10});
    let mut canonical = tampered.clone();
    canonical.sort_all_objects();
    let digest = open_compliance_google_workspace::portable::digest(
        &serde_json::to_vec(&canonical).unwrap(),
    );
    let hex = digest.strip_prefix("sha256:").unwrap();
    bundle.record = tampered;
    bundle.check_id = format!("{}-{hex}", TEAM_OWNER_COUNT.check_prefix);
    assert!(bundle.replay_judged(rules::ALL, &rules::JUDGES).is_err());

    // Removing judged from a parameterized rule fails replay.
    let mut missing_judged = portable::export(WORKSPACE, owner_check).unwrap();
    missing_judged
        .record
        .as_object_mut()
        .unwrap()
        .remove("judged");
    let mut canonical = missing_judged.record.clone();
    canonical.sort_all_objects();
    let digest = open_compliance_google_workspace::portable::digest(
        &serde_json::to_vec(&canonical).unwrap(),
    );
    missing_judged.check_id = format!(
        "{}-{}",
        TEAM_OWNER_COUNT.check_prefix,
        digest.strip_prefix("sha256:").unwrap()
    );
    assert!(
        missing_judged
            .replay_judged(rules::ALL, &rules::JUDGES)
            .is_err()
    );

    // Adding stray judged inputs to an unparameterized rule fails replay.
    let waf_check = result_for(&results, WAF_ENABLED.id);
    let mut extra_judged = portable::export(WORKSPACE, waf_check).unwrap();
    extra_judged.record["judged"] = json!({"unexpected": true});
    let mut canonical = extra_judged.record.clone();
    canonical.sort_all_objects();
    let digest = open_compliance_google_workspace::portable::digest(
        &serde_json::to_vec(&canonical).unwrap(),
    );
    extra_judged.check_id = format!(
        "{}-{}",
        WAF_ENABLED.check_prefix,
        digest.strip_prefix("sha256:").unwrap()
    );
    assert!(
        extra_judged
            .replay_judged(rules::ALL, &rules::JUDGES)
            .is_err()
    );

    // Ensure every parameterized setting starts with no invented default.
    for rule_params in PARAMETERS {
        for param in rule_params.parameters {
            assert!(
                param.default.is_none(),
                "{} must have no invented default",
                param.key
            );
        }
    }
    let unset = RuleSettings::defaults();
    assert!(unset.owner_count.conforms(PARAMETERS[0].parameters));
    assert!(unset.leavers.conforms(PARAMETERS[1].parameters));
    assert!(unset.preview_protection.conforms(PARAMETERS[2].parameters));
    assert!(unset.tls_certs.conforms(PARAMETERS[3].parameters));
    assert!(MIN_CERT_DAYS_REMAINING.accepts(&SettingValue::Days { days: 14 }));
    assert!(LEAVER_GRACE_DAYS.accepts(&SettingValue::Days { days: 0 }));
}

#[tokio::test]
async fn plan_gate_error_codes_retry_after_dates_and_large_bounded_403_exports_work() {
    let now = chrono::DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    assert_eq!(retry_after("15", now), Some(Duration::from_secs(15)));
    assert_eq!(
        retry_after("Mon, 01 Jun 2026 12:00:30 GMT", now),
        Some(Duration::from_secs(30))
    );
    assert_eq!(retry_after("not-a-date", now), None);

    // HTTP 403 with `enterprise_required` classifies as PlanGated / OutOfLicence, never Failed.
    let fake = FakeVercel::start().await;
    fake.set(
        &format!("/v1/drains?includeDeliveryStats=true&teamId={TEAM_ID}"),
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({"error": {"code": "enterprise_required", "message": "Enterprise only"}}),
        )],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(
        collected.receipt.inputs.drains_error,
        Some(SourceError::PlanGated)
    );
    assert_eq!(collected.health.state, HealthState::Verified);
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let drain = result_for(&results, AUDIT_LOG_DRAIN.id);
    assert_eq!(drain.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(
        drain.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    verify_all_portable(&results);

    // 350 projects all returning HTTP 403 stay within the 64 KiB portable export limit and keep
    // exact missing permission names.
    let mut big = collected.receipt.inputs.clone();
    big.drains_error = None;
    big.projects = (0..350)
        .map(|idx| rules::Project {
            id: format!("prj_{idx:04}"),
            name: format!("service-{idx:04}"),
            tier: Some("standard".to_owned()),
            git_repo: Some(format!("northwind/service-{idx:04}")),
            git_fork_protection: Some(true),
            sso_protection_type: Some("all".to_owned()),
            password_protection_type: None,
            passport_protection_type: None,
            trusted_ips_protection_type: None,
            security_firewall_enabled: Some(true),
        })
        .collect();
    big.firewalls = big
        .projects
        .iter()
        .map(|project| rules::ProjectFirewallRead {
            project_id: project.id.clone(),
            project_name: project.name.clone(),
            config: None,
            error: Some(SourceError::PermissionDenied),
        })
        .collect();
    big.project_domains = big
        .projects
        .iter()
        .map(|project| rules::ProjectDomainsRead {
            project_id: project.id.clone(),
            project_name: project.name.clone(),
            domains: Vec::new(),
            error: Some(SourceError::PermissionDenied),
        })
        .collect();
    big.project_envs = big
        .projects
        .iter()
        .map(|project| rules::ProjectEnvRead {
            project_id: project.id.clone(),
            project_name: project.name.clone(),
            envs: Vec::new(),
            hidden_production_env_count: 0,
            error: Some(SourceError::PermissionDenied),
        })
        .collect();
    let results = rules::evaluate_all(WORKSPACE, &big, &settings, collected.started_at);
    for (rule_id, perm) in [
        (WAF_ENABLED.id, IP_BLOCKING_READ),
        (TLS_CERTIFICATES_VALID.id, PROJECT_DOMAIN_READ),
        (ENV_NO_READABLE_SECRETS.id, PROJECT_ENV_READ),
        (PRODUCTION_SECRETS_SEPARATED.id, PROJECT_ENV_READ),
    ] {
        let check = result_for(&results, rule_id);
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence.contract());
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.detail.contains(perm)),
            "{rule_id} missing permission name {perm}"
        );
    }
    verify_all_portable(&results);
}
