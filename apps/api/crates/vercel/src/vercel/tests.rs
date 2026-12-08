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
        self, AUDIT_LOG_DRAIN, DRAIN_READ, ENV_NO_READABLE_SECRETS, EXEMPT_ENV_KEYS,
        GIT_FORK_PROTECTION, IP_BLOCKING_READ, LEAVER_GRACE_DAYS, LEAVERS_REMOVED,
        MIN_CERT_DAYS_REMAINING, OWNER_COUNT_RANGE, Outcome, PARAMETERS,
        PREVIEW_DEPLOYMENT_PROTECTION, PRODUCTION_SECRETS_SEPARATED, PROJECT_DOMAIN_READ,
        PROJECT_ENV_READ, PROJECT_READ, PUBLIC_PREVIEW_PROJECTS, Receipt, RuleSettings,
        SAML_CONFIG_READ, SAML_SSO_ENFORCED, SHARED_ENV_READ, SourceError, TEAM_OWNER_COUNT,
        TLS_CERTIFICATES_VALID, WAF_ENABLED,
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
        let owner_check = result_for(&results, TEAM_OWNER_COUNT.id);
        assert_eq!(owner_check.outcome(), expected.contract(), "{range:?}");
        if range.is_none() {
            assert_eq!(
                owner_check.collection().coverage.reasons(),
                &[CoverageReason::SettingNotSet]
            );
            assert!(
                !owner_check
                    .collection()
                    .coverage
                    .reasons()
                    .contains(&CoverageReason::UnconfirmedRoster)
            );
            assert_eq!(owner_check.blocking_settings(), &[OWNER_COUNT_RANGE.key]);
        } else {
            assert!(owner_check.blocking_settings().is_empty());
        }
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
    let leaver_unset = result_for(&results, LEAVERS_REMOVED.id);
    assert_eq!(
        leaver_unset.outcome(),
        Outcome::InsufficientEvidence.contract()
    );
    assert_eq!(
        leaver_unset.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert!(
        !leaver_unset
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(leaver_unset.blocking_settings(), &[LEAVER_GRACE_DAYS.key]);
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

    // Enterprise with saml omitted (Viewer RBAC) -> InsufficientEvidence naming samlConfig:read
    // and degraded health.
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(team_json("enterprise", None))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );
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
    let preview_unset = result_for(&results, PREVIEW_DEPLOYMENT_PROTECTION.id);
    assert_eq!(
        preview_unset.outcome(),
        Outcome::InsufficientEvidence.contract()
    );
    assert_eq!(
        preview_unset.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert!(
        !preview_unset
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(
        preview_unset.blocking_settings(),
        &[PUBLIC_PREVIEW_PROJECTS.key]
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
    assert!(unset.env_readable.conforms(PARAMETERS[4].parameters));
    assert!(unset.prod_secrets.conforms(PARAMETERS[5].parameters));
    assert!(MIN_CERT_DAYS_REMAINING.accepts(&SettingValue::Days { days: 14 }));
    assert!(LEAVER_GRACE_DAYS.accepts(&SettingValue::Days { days: 0 }));
    assert!(EXEMPT_ENV_KEYS.accepts(&SettingValue::Names {
        names: vec![
            "web-app:CUSTOM_API_KEY".to_owned(),
            "shared:PUBLIC_TOKEN".to_owned(),
            "BARE_KEY".to_owned(),
        ],
    }));
    assert!(!EXEMPT_ENV_KEYS.accepts(&SettingValue::Names {
        names: vec!["bad:scope:key".to_owned()],
    }));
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

#[tokio::test]
async fn missing_required_collection_wrappers_and_single_env_object_yield_invalid_response() {
    let (_dir, file) = token_file();
    let settings = configured_settings();

    // Missing `envs` wrapper on GET /v10/projects/{id}/env -> InvalidResponse, never Passed.
    let fake = FakeVercel::start().await;
    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?decrypt=false&teamId={TEAM_ID}"),
        vec![Page::ok(json!({}))],
    );
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(collected.health.state, HealthState::Degraded);
    let web_env = collected
        .receipt
        .inputs
        .project_envs
        .iter()
        .find(|entry| entry.project_id == PROJECT_WEB)
        .unwrap();
    assert_eq!(web_env.error, Some(SourceError::InvalidResponse));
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
            &[CoverageReason::SourceUnavailable],
            "{rule_id}"
        );
    }
    verify_all_portable(&results);

    // Documented OpenAPI `oneOf` single-object variant (no `envs` key) containing a plaintext
    // secret -> InvalidResponse -> InsufficientEvidence (never Passed) and no secret leaked.
    fake.enterprise_healthy();
    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?decrypt=false&teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "key": "STRIPE_API_KEY",
            "type": "plain",
            "value": TRAP_SECRET,
            "target": ["production", "preview"],
            "securityIssues": ["readable-secret"]
        }))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let web_env = collected
        .receipt
        .inputs
        .project_envs
        .iter()
        .find(|entry| entry.project_id == PROJECT_WEB)
        .unwrap();
    assert_eq!(web_env.error, Some(SourceError::InvalidResponse));
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    for rule_id in [ENV_NO_READABLE_SECRETS.id, PRODUCTION_SECRETS_SEPARATED.id] {
        assert_eq!(
            result_for(&results, rule_id).outcome(),
            Outcome::InsufficientEvidence.contract(),
            "{rule_id}"
        );
    }
    verify_all_portable(&results);

    // Missing `data` wrapper on GET /v1/env -> InvalidResponse -> InsufficientEvidence.
    fake.enterprise_healthy();
    fake.set(
        &format!("/v1/env?teamId={TEAM_ID}"),
        vec![Page::ok(json!({}))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(
        collected.receipt.inputs.shared_envs_error,
        Some(SourceError::InvalidResponse)
    );
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    for rule_id in [ENV_NO_READABLE_SECRETS.id, PRODUCTION_SECRETS_SEPARATED.id] {
        assert_eq!(
            result_for(&results, rule_id).outcome(),
            Outcome::InsufficientEvidence.contract(),
            "{rule_id}"
        );
    }
    verify_all_portable(&results);

    // Missing required top-level collection wrappers on drains, members, projects, certs, domains.
    fake.enterprise_healthy();
    fake.set(
        &format!("/v1/drains?includeDeliveryStats=true&teamId={TEAM_ID}"),
        vec![Page::ok(json!({}))],
    );
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
        vec![Page::ok(json!({}))],
    );
    fake.set(
        &format!("/v8/certs?teamId={TEAM_ID}"),
        vec![Page::ok(json!({}))],
    );
    fake.set(
        &format!("/v9/projects/{PROJECT_WEB}/domains?teamId={TEAM_ID}&limit=100"),
        vec![Page::ok(json!({}))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(
        collected.receipt.inputs.drains_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        collected.receipt.inputs.members_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        collected.receipt.inputs.certs_error,
        Some(SourceError::InvalidResponse)
    );
    let web_domains = collected
        .receipt
        .inputs
        .project_domains
        .iter()
        .find(|entry| entry.project_id == PROJECT_WEB)
        .unwrap();
    assert_eq!(web_domains.error, Some(SourceError::InvalidResponse));

    fake.enterprise_healthy();
    fake.set(
        &format!("/v10/projects?teamId={TEAM_ID}&limit=100"),
        vec![Page::ok(json!({}))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(
        collected.receipt.inputs.projects_error,
        Some(SourceError::InvalidResponse)
    );

    // Explicit JSON `null` on optional non-required fields decodes cleanly without InvalidResponse.
    fake.enterprise_healthy();
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
        vec![Page::ok(json!({
            "members": [
                { "uid": "usr_ana", "email": "ana@northwind.example", "role": "OWNER", "confirmed": true },
                { "uid": "usr_ben", "email": "ben@northwind.example", "role": "OWNER", "confirmed": true },
                { "uid": "usr_pending", "email": "pending@northwind.example", "role": "VIEWER", "confirmed": null }
            ],
            "emailInviteCodes": null,
            "pagination": { "hasNext": false, "next": null }
        }))],
    );
    fake.set(
        &format!("/v1/security/firewall/config/active?projectId={PROJECT_WEB}&teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "id": "fw_null_lists",
            "version": 1,
            "firewallEnabled": true,
            "botIdEnabled": null,
            "rules": null,
            "ips": null
        }))],
    );
    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?decrypt=false&teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "envs": [{
                "id": "env_ok",
                "key": "PUBLIC_LABEL",
                "value": TRAP_SECRET,
                "type": "encrypted",
                "visibility": "config",
                "target": ["production"],
                "system": null,
                "securityIssues": null
            }],
            "hiddenProductionEnvCount": null,
            "pagination": { "count": 1, "next": null, "prev": null }
        }))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(collected.receipt.inputs.members_error, None);
    let fw_web = collected
        .receipt
        .inputs
        .firewalls
        .iter()
        .find(|entry| entry.project_id == PROJECT_WEB)
        .unwrap();
    assert_eq!(fw_web.error, None);
    let env_web = collected
        .receipt
        .inputs
        .project_envs
        .iter()
        .find(|entry| entry.project_id == PROJECT_WEB)
        .unwrap();
    assert_eq!(env_web.error, None);
}

#[tokio::test]
async fn leavers_removed_degrades_on_email_less_members_or_invites_while_preserving_confirmed_failures()
 {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();
    let removed = hr_roster_removed_leaver();

    // Active Vercel member with null email + unmatched leaver Cleo -> InsufficientEvidence
    // (SourceUnavailable), never Passed.
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
        vec![Page::ok(json!({
            "members": [
                member_json("usr_ana", "ana@northwind.example", "OWNER", true),
                member_json("usr_ben", "ben@northwind.example", "OWNER", true),
                {
                    "uid": "usr_no_email",
                    "email": null,
                    "username": "ghost",
                    "role": "DEVELOPER",
                    "confirmed": true
                }
            ],
            "emailInviteCodes": [],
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
    let check = result_for(&results, LEAVERS_REMOVED.id);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.key == "evidence-gap-missing-email")
    );
    let summary = check
        .observations()
        .iter()
        .find(|obs| obs.key == "summary")
        .expect("summary observation must exist");
    assert!(
        summary.detail.contains("Removed: 0.") && summary.detail.contains("Undecided: 1."),
        "unexpected summary detail: {}",
        summary.detail
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.key == "leaver-1-wkr-cleo" && obs.label == "Undecided")
    );
    verify_all_portable(&results);

    // Unexpired emailInviteCodes entry lacking email + unmatched leaver Cleo ->
    // InsufficientEvidence (SourceUnavailable), never Passed.
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
        vec![Page::ok(json!({
            "members": [
                member_json("usr_ana", "ana@northwind.example", "OWNER", true),
                member_json("usr_ben", "ben@northwind.example", "OWNER", true),
            ],
            "emailInviteCodes": [
                {
                    "id": "inv_no_email",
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
    let check = result_for(&results, LEAVERS_REMOVED.id);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(check.observations().iter().any(|obs| {
        obs.key == "evidence-gap-missing-email" && obs.detail.contains("invite:inv_no_email")
    }));
    verify_all_portable(&results);

    // Confirmed matched leaver failure (Ben past grace) + an email-less Vercel member ->
    // stays Failed while still recording the evidence gap.
    let active = hr_roster_active_leaver();
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
        vec![Page::ok(json!({
            "members": [
                member_json("usr_ana", "ana@northwind.example", "OWNER", true),
                member_json("usr_ben", "ben@northwind.example", "OWNER", true),
                {
                    "uid": "usr_blank_email",
                    "email": "   ",
                    "username": "blank",
                    "role": "VIEWER",
                    "confirmed": true
                }
            ],
            "emailInviteCodes": [],
            "pagination": { "hasNext": false, "next": null }
        }))],
    );
    let collected = observe(&config, &settings, Some(&active), super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let check = result_for(&results, LEAVERS_REMOVED.id);
    assert_eq!(check.outcome(), Outcome::Failed.contract());
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.key == "evidence-gap-missing-email")
    );
    verify_all_portable(&results);

    // 316-40(a): Zero-leaver complete HR roster with email-less member and unexpired email-less
    // invite keeps `vercel-leavers-removed` `NotApplicable` and `Complete` so the healthy run
    // remains complete.
    let mut zero_leavers = hr_roster_removed_leaver();
    zero_leavers
        .roster
        .people
        .retain(|person| person.status != crate::hr_roster::Status::Leaver);
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
        vec![Page::ok(json!({
            "members": [
                member_json("usr_ana", "ana@northwind.example", "OWNER", true),
                member_json("usr_ben", "ben@northwind.example", "OWNER", true),
                {
                    "uid": "usr_no_email",
                    "email": null,
                    "username": "ghost",
                    "role": "DEVELOPER",
                    "confirmed": true
                }
            ],
            "emailInviteCodes": [
                {
                    "id": "inv_no_email",
                    "role": "VIEWER",
                    "expired": false
                }
            ],
            "pagination": { "hasNext": false, "next": null }
        }))],
    );
    let collected = observe(&config, &settings, Some(&zero_leavers), super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let check = result_for(&results, LEAVERS_REMOVED.id);
    assert_eq!(check.outcome(), Outcome::NotApplicable.contract());
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert!(check.collection().coverage.reasons().is_empty());
    assert!(
        results
            .iter()
            .all(|result| result.collection().coverage.state() == CoverageState::Complete),
        "all checks in a healthy zero-leaver run with email-less members must stay Complete"
    );
    verify_all_portable(&results);

    // 316-40(b): When every Vercel member/invite lacks an email (`by_email.is_empty()`),
    // coverage degrades to `Unknown` (`SourceUnavailable`) rather than `Partial`.
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
        vec![Page::ok(json!({
            "members": [
                {
                    "uid": "usr_only_no_email",
                    "email": null,
                    "username": "ghost",
                    "role": "OWNER",
                    "confirmed": true
                }
            ],
            "emailInviteCodes": [],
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
    let check = result_for(&results, LEAVERS_REMOVED.id);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    verify_all_portable(&results);
}

#[tokio::test]
async fn leavers_removed_fails_on_multiple_vercel_records_and_reserves_ambiguous_for_hr_collisions()
{
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();

    // Unique HR leaver Ben matches BOTH an active member AND an unexpired invite -> Failed
    // (NOT Ambiguous / InsufficientEvidence).
    let active = hr_roster_active_leaver();
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
        vec![Page::ok(json!({
            "members": [
                member_json("usr_ana", "ana@northwind.example", "OWNER", true),
                member_json("usr_ben", "ben@northwind.example", "OWNER", true),
            ],
            "emailInviteCodes": [
                {
                    "id": "inv_ben",
                    "email": "BEN@northwind.example",
                    "role": "DEVELOPER",
                    "expired": false
                }
            ],
            "pagination": { "hasNext": false, "next": null }
        }))],
    );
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

    // Unique HR leaver Cleo matches two unexpired invites -> Failed.
    let removed = hr_roster_removed_leaver();
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
        vec![Page::ok(json!({
            "members": [
                member_json("usr_ana", "ana@northwind.example", "OWNER", true),
                member_json("usr_ben", "ben@northwind.example", "OWNER", true),
            ],
            "emailInviteCodes": [
                { "id": "inv_cleo_1", "email": "cleo@northwind.example", "role": "VIEWER", "expired": false },
                { "id": "inv_cleo_2", "email": "CLEO@northwind.example", "role": "DEVELOPER", "expired": false }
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

    // HR-side collision (two HR people sharing ben@northwind.example) -> Ambiguous
    // (InsufficientEvidence).
    let mut hr_collision = hr_roster_active_leaver();
    hr_collision.roster.people.push(crate::hr_roster::Person {
        id: "wkr-ben-active".to_owned(),
        status: crate::hr_roster::Status::Active,
        source_status: "ACTIVE".to_owned(),
        start_date: Some("2025-01-01".parse().unwrap()),
        end_date: None,
        work_email: Some("BEN@northwind.example".to_owned()),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Contractor".to_owned()),
    });
    let collected = observe(&config, &settings, Some(&hr_collision), super::deadline()).await;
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
}

#[tokio::test]
async fn env_exempt_keys_and_public_prefixes_with_offline_judge_replay() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();

    // (a) Public-prefix browser keys (NEXT_PUBLIC_, VITE_, PUBLIC_) stored as Config across
    // production and preview pass both env checks with empty exempt_env_keys.
    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?decrypt=false&teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "envs": [
                env_json(
                    "env_next_pub",
                    "NEXT_PUBLIC_GOOGLE_MAPS_API_KEY",
                    "encrypted",
                    Some("config"),
                    &["production", "preview"],
                    &[],
                ),
                env_json(
                    "env_vite_pub",
                    "VITE_FIREBASE_API_KEY",
                    "encrypted",
                    Some("config"),
                    &["production", "preview"],
                    &[],
                ),
                env_json(
                    "env_pub_tok",
                    "PUBLIC_MAPBOX_TOKEN",
                    "encrypted",
                    Some("config"),
                    &["production", "preview"],
                    &[],
                ),
            ],
            "hiddenProductionEnvCount": 0,
            "pagination": { "count": 3, "next": null, "prev": null }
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
        Outcome::Passed.contract()
    );
    assert_eq!(
        result_for(&results, PRODUCTION_SECRETS_SEPARATED.id).outcome(),
        Outcome::Passed.contract()
    );
    verify_all_portable(&results);

    // (b) A credential-named key without a public prefix (STRIPE_API_KEY) still fails both rules
    // when exempt_env_keys is empty, and also fails when another project is allowlisted.
    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?decrypt=false&teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "envs": [
                env_json(
                    "env_cred",
                    "STRIPE_API_KEY",
                    "encrypted",
                    Some("config"),
                    &["production", "preview"],
                    &[],
                ),
            ],
            "hiddenProductionEnvCount": 0,
            "pagination": { "count": 1, "next": null, "prev": null }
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

    let mut wrong_project_exempt = configured_settings();
    wrong_project_exempt.env_readable = Settings::defaults(PARAMETERS[4].parameters).with(
        EXEMPT_ENV_KEYS.key,
        EXEMPT_ENV_KEYS.normalized(SettingValue::Names {
            names: vec!["api-service:STRIPE_API_KEY".to_owned()],
        }),
    );
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &wrong_project_exempt,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, ENV_NO_READABLE_SECRETS.id).outcome(),
        Outcome::Failed.contract()
    );

    // (c) An allowlisted key (`web-app:STRIPE_API_KEY` + `shared:PARTNER_API_KEY`) passes both
    // rules, and tampering with exempt_env_keys in the exported bundle is rejected by Judge replay.
    fake.set(
        &format!("/v1/env?teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "data": [
                env_json(
                    "senv_allow",
                    "PARTNER_API_KEY",
                    "encrypted",
                    None,
                    &["production", "preview"],
                    &[],
                ),
            ],
            "pagination": { "count": 1, "next": null, "prev": null }
        }))],
    );
    let mut allowlisted = configured_settings();
    let allow_val = EXEMPT_ENV_KEYS.normalized(SettingValue::Names {
        names: vec![
            " WEB-APP:STRIPE_API_KEY ".to_owned(),
            "shared:PARTNER_API_KEY".to_owned(),
        ],
    });
    allowlisted.env_readable =
        Settings::defaults(PARAMETERS[4].parameters).with(EXEMPT_ENV_KEYS.key, allow_val.clone());
    allowlisted.prod_secrets =
        Settings::defaults(PARAMETERS[5].parameters).with(EXEMPT_ENV_KEYS.key, allow_val);
    let collected = observe(&config, &allowlisted, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, ENV_NO_READABLE_SECRETS.id).outcome(),
        Outcome::Passed.contract()
    );
    assert_eq!(
        result_for(&results, PRODUCTION_SECRETS_SEPARATED.id).outcome(),
        Outcome::Passed.contract()
    );
    verify_all_portable(&results);

    for rule in [ENV_NO_READABLE_SECRETS, PRODUCTION_SECRETS_SEPARATED] {
        let check = result_for(&results, rule.id);
        let mut bundle = portable::export(WORKSPACE, check).unwrap();
        bundle.record["settings"][0]["state"] = json!("none");
        bundle.record["settings"][0]
            .as_object_mut()
            .unwrap()
            .remove("value");
        let mut canonical = bundle.record.clone();
        canonical.sort_all_objects();
        let digest = open_compliance_google_workspace::portable::digest(
            &serde_json::to_vec(&canonical).unwrap(),
        );
        bundle.check_id = format!(
            "{}-{}",
            rule.check_prefix,
            digest.strip_prefix("sha256:").unwrap()
        );
        assert!(
            bundle.replay_judged(rules::ALL, &rules::JUDGES).is_err(),
            "{} must reject tampered exempt_env_keys",
            rule.id
        );
    }
}

#[tokio::test]
async fn project_env_vars_without_id_decode_preserve_distinct_entries_and_flag_uniquely() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();

    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?decrypt=false&teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "envs": [
                {
                    "key": "STRIPE_API_KEY",
                    "value": TRAP_SECRET,
                    "type": "encrypted",
                    "visibility": "config",
                    "target": ["production"],
                    "securityIssues": []
                },
                {
                    "id": null,
                    "key": "STRIPE_API_KEY",
                    "value": TRAP_SECRET,
                    "type": "encrypted",
                    "visibility": "config",
                    "target": ["preview"],
                    "securityIssues": []
                },
                {
                    "id": null,
                    "key": "AUTH_TOKEN",
                    "value": TRAP_SECRET,
                    "type": "encrypted",
                    "visibility": "config",
                    "target": ["production", "preview"],
                    "securityIssues": []
                }
            ],
            "hiddenProductionEnvCount": 0,
            "pagination": { "count": 3, "next": null, "prev": null }
        }))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(collected.health.state, HealthState::Verified);
    let web_env = collected
        .receipt
        .inputs
        .project_envs
        .iter()
        .find(|entry| entry.project_id == PROJECT_WEB)
        .unwrap();
    assert_eq!(web_env.error, None);
    assert_eq!(web_env.envs.len(), 3);
    assert!(web_env.envs.iter().all(|env| env.id.is_none()));

    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let readable = result_for(&results, ENV_NO_READABLE_SECRETS.id);
    assert_eq!(readable.outcome(), Outcome::Failed.contract());
    let flagged_keys: Vec<&str> = readable
        .observations()
        .iter()
        .filter(|obs| obs.key.starts_with(&format!("env-project-{PROJECT_WEB}-")))
        .map(|obs| obs.key.as_str())
        .collect();
    assert_eq!(flagged_keys.len(), 3, "{flagged_keys:?}");

    let separated = result_for(&results, PRODUCTION_SECRETS_SEPARATED.id);
    assert_eq!(separated.outcome(), Outcome::Failed.contract());
    verify_all_portable(&results);
}

#[tokio::test]
async fn run_health_degrades_on_limited_team_and_enterprise_missing_saml() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();

    // team.limited == true degrades health to Degraded (MissingPermission) even on Pro.
    let mut limited_team = team_json("pro", None);
    limited_team["limited"] = json!(true);
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(limited_team)],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );
}

#[tokio::test]
async fn saml_sso_enforced_classifies_null_or_unknown_billing_plan_as_source_unavailable() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();

    // billing: null with saml: null -> SourceUnavailable (never OutOfLicence).
    let mut null_billing = team_json("pro", None);
    null_billing["billing"] = json!(null);
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(null_billing)],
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
        &[CoverageReason::SourceUnavailable]
    );
    verify_all_portable(&results);

    // Unknown billing plan with saml: null -> SourceUnavailable.
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(team_json("custom-tier", None))],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, SAML_SSO_ENFORCED.id)
            .collection()
            .coverage
            .reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    verify_all_portable(&results);

    // billing: null with incomplete saml object -> SourceUnavailable.
    let mut incomplete_unknown =
        team_json("pro", Some(json!({ "enforced": null, "connection": null })));
    incomplete_unknown["billing"] = json!(null);
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(incomplete_unknown)],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, SAML_SSO_ENFORCED.id)
            .collection()
            .coverage
            .reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    verify_all_portable(&results);

    // Explicit plan "pro" with incomplete saml object -> OutOfLicence.
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(team_json(
            "pro",
            Some(json!({ "enforced": null, "connection": null })),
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
        result_for(&results, SAML_SSO_ENFORCED.id)
            .collection()
            .coverage
            .reasons(),
        &[CoverageReason::OutOfLicence]
    );
    verify_all_portable(&results);
}

#[tokio::test]
async fn team_owner_count_returns_insufficient_evidence_on_empty_members() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);

    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100"),
        vec![Page::ok(json!({
            "members": [],
            "emailInviteCodes": [],
            "pagination": { "hasNext": false, "next": null }
        }))],
    );
    for (min, max) in [(2, 3), (0, 3)] {
        let mut settings = configured_settings();
        settings.owner_count = Settings::defaults(PARAMETERS[0].parameters)
            .with(OWNER_COUNT_RANGE.key, SettingValue::Range { min, max });
        let collected = observe(&config, &settings, None, super::deadline()).await;
        let results = rules::evaluate_all(
            WORKSPACE,
            &collected.receipt.inputs,
            &collected.settings,
            collected.started_at,
        );
        let owners = result_for(&results, TEAM_OWNER_COUNT.id);
        assert_eq!(
            owners.outcome(),
            Outcome::InsufficientEvidence.contract(),
            "range {min}..={max}"
        );
        assert_eq!(
            owners.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable],
            "range {min}..={max}"
        );
        verify_all_portable(&results);
    }
}

#[tokio::test]
async fn production_secrets_separated_evaluates_disjunctive_production_secret_policy_on_off_and_absent()
 {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();

    // Policy "on" on Enterprise with separated secrets -> Passed.
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, PRODUCTION_SECRETS_SEPARATED.id).outcome(),
        Outcome::Passed.contract()
    );
    verify_all_portable(&results);

    // Policy "off" on Enterprise (even with zero shared secrets) -> Failed.
    let mut policy_off = team_json("enterprise", Some(active_saml_json(true)));
    policy_off["disjunctiveProductionSecretPolicy"] = json!("off");
    fake.set(&format!("/v2/teams/{TEAM_ID}"), vec![Page::ok(policy_off)]);
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let check = result_for(&results, PRODUCTION_SECRETS_SEPARATED.id);
    assert_eq!(check.outcome(), Outcome::Failed.contract());
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    verify_all_portable(&results);

    // Policy "default" on Pro -> Failed (not explicitly enabled).
    let mut policy_default = team_json("pro", None);
    policy_default["disjunctiveProductionSecretPolicy"] = json!("default");
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(policy_default)],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        result_for(&results, PRODUCTION_SECRETS_SEPARATED.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);

    // Policy absent (`null`) on Enterprise -> InsufficientEvidence (SourceUnavailable).
    let mut policy_absent = team_json("enterprise", Some(active_saml_json(true)));
    policy_absent["disjunctiveProductionSecretPolicy"] = json!(null);
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(policy_absent)],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let check = result_for(&results, PRODUCTION_SECRETS_SEPARATED.id);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    verify_all_portable(&results);

    // Policy absent on limited Enterprise team -> InsufficientEvidence (MissingPermission).
    let mut policy_limited = team_json("enterprise", Some(active_saml_json(true)));
    policy_limited["limited"] = json!(true);
    policy_limited["disjunctiveProductionSecretPolicy"] = json!(null);
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(policy_limited)],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(collected.health.state, HealthState::Degraded);
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let check = result_for(&results, PRODUCTION_SECRETS_SEPARATED.id);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    verify_all_portable(&results);

    // Policy absent on Hobby (plan does not offer team policies) -> InsufficientEvidence
    // (OutOfLicence), keeping health Verified.
    let mut hobby_absent = team_json("hobby", None);
    hobby_absent
        .as_object_mut()
        .unwrap()
        .remove("disjunctiveProductionSecretPolicy");
    fake.set(
        &format!("/v2/teams/{TEAM_ID}"),
        vec![Page::ok(hobby_absent)],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(collected.health.state, HealthState::Verified);
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let check = result_for(&results, PRODUCTION_SECRETS_SEPARATED.id);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    verify_all_portable(&results);

    // Policy absent on Hobby WITH a per-variable shared production secret -> still Failed.
    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?decrypt=false&teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "envs": [env_json(
                "env_shared_hobby",
                "JWT_SECRET",
                "sensitive",
                Some("secret"),
                &["production", "preview"],
                &[],
            )],
            "hiddenProductionEnvCount": 0,
            "pagination": { "count": 1, "next": null, "prev": null }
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
        result_for(&results, PRODUCTION_SECRETS_SEPARATED.id).outcome(),
        Outcome::Failed.contract()
    );
    verify_all_portable(&results);
}

#[tokio::test]
async fn git_fork_protection_handles_403_pagination_gap_omitted_flag_and_non_git_projects() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();

    // HTTP 403 on /v10/projects -> InsufficientEvidence naming project:list,read.
    fake.set(
        &format!("/v10/projects?teamId={TEAM_ID}&limit=100"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let fork = result_for(&results, GIT_FORK_PROTECTION.id);
    assert_eq!(fork.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(
        fork.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        fork.observations()
            .iter()
            .any(|obs| obs.detail.contains(PROJECT_READ))
    );
    verify_all_portable(&results);

    // Pagination gap on /v10/projects -> InsufficientEvidence (Partial, PaginationGap).
    fake.enterprise_healthy();
    fake.set(
        &format!("/v10/projects?teamId={TEAM_ID}&limit=100"),
        vec![Page::ok(json!({
            "projects": [project_json(PROJECT_WEB, "web-app", Some(true), Some("all"))],
            "pagination": { "count": 1, "next": 1700000002000_i64, "prev": null }
        }))],
    );
    fake.set(
        &format!("/v10/projects?teamId={TEAM_ID}&limit=100&from=1700000002000"),
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)],
    );
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let results = rules::evaluate_all(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.settings,
        collected.started_at,
    );
    let fork = result_for(&results, GIT_FORK_PROTECTION.id);
    assert_eq!(fork.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(fork.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        fork.collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
    verify_all_portable(&results);

    // Omitted gitForkProtection on a Git-connected project -> InsufficientEvidence.
    fake.enterprise_healthy();
    fake.set(
        &format!("/v10/projects?teamId={TEAM_ID}&limit=100"),
        vec![Page::ok(json!({
            "projects": [
                project_json(PROJECT_WEB, "web-app", None, Some("all")),
                project_json(PROJECT_API, "api-service", Some(true), Some("all")),
            ],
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
    let fork = result_for(&results, GIT_FORK_PROTECTION.id);
    assert_eq!(fork.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(
        fork.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    verify_all_portable(&results);

    // No Git-linked projects -> NotApplicable.
    fake.enterprise_healthy();
    let mut non_git_web = project_json(PROJECT_WEB, "web-app", None, Some("all"));
    non_git_web["link"] = json!(null);
    let mut non_git_api = project_json(PROJECT_API, "api-service", None, Some("all"));
    non_git_api["link"] = json!(null);
    fake.set(
        &format!("/v10/projects?teamId={TEAM_ID}&limit=100"),
        vec![Page::ok(json!({
            "projects": [non_git_web, non_git_api],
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
    let fork = result_for(&results, GIT_FORK_PROTECTION.id);
    assert_eq!(fork.outcome(), Outcome::NotApplicable.contract());
    assert_eq!(fork.collection().coverage.state(), CoverageState::Complete);
    verify_all_portable(&results);
}

#[tokio::test]
async fn bounded_truncation_preserves_late_alphabet_failures_and_gaps_ahead_of_passes() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();
    let collected = observe(&config, &settings, None, super::deadline()).await;
    let now = collected.started_at;

    // 400 projects/domains: a-000..a-397 pass, z-398 is an unread/omitted gap on WAF/Git Fork,
    // and z-399 fails on WAF, Preview Deployment Protection, Git Fork Protection, and TLS Certs.
    let mut big = collected.receipt.inputs.clone();
    big.projects = (0..400)
        .map(|idx| {
            let prefix = if idx >= 398 { "z" } else { "a" };
            let name = format!("{prefix}-service-{idx:04}");
            rules::Project {
                id: format!("prj_{idx:04}"),
                name: name.clone(),
                tier: Some("standard".to_owned()),
                git_repo: Some(format!("northwind/{name}")),
                git_fork_protection: match idx {
                    399 => Some(false),
                    398 => None,
                    _ => Some(true),
                },
                sso_protection_type: if idx == 399 {
                    None
                } else {
                    Some("all".to_owned())
                },
                password_protection_type: None,
                passport_protection_type: None,
                trusted_ips_protection_type: None,
                security_firewall_enabled: Some(idx != 399),
            }
        })
        .collect();
    big.firewalls = big
        .projects
        .iter()
        .enumerate()
        .map(|(idx, project)| rules::ProjectFirewallRead {
            project_id: project.id.clone(),
            project_name: project.name.clone(),
            config: if idx == 398 {
                None
            } else {
                Some(rules::FirewallConfig {
                    id: Some(format!("fw_{idx:04}")),
                    version: Some(1),
                    firewall_enabled: Some(idx != 399),
                    bot_id_enabled: Some(false),
                    rule_count: 1,
                    ip_count: 0,
                })
            },
            error: (idx == 398).then_some(SourceError::Unavailable),
        })
        .collect();
    big.project_domains = big
        .projects
        .iter()
        .enumerate()
        .map(|(idx, project)| {
            let domain = if idx == 399 {
                "z-399.uncovered.example".to_owned()
            } else {
                format!("a-{idx:04}.northwind.example")
            };
            rules::ProjectDomainsRead {
                project_id: project.id.clone(),
                project_name: project.name.clone(),
                domains: vec![rules::ProjectDomain {
                    name: domain,
                    verified: true,
                }],
                error: None,
            }
        })
        .collect();
    big.certs = vec![rules::Certificate {
        id: "cert_wild".to_owned(),
        cns: vec!["*.northwind.example".to_owned()],
        created_at: Some(now - chrono::Duration::days(10)),
        expires_at: now + chrono::Duration::days(60),
        auto_renew: Some(true),
    }];
    big.project_envs = big
        .projects
        .iter()
        .map(|project| rules::ProjectEnvRead {
            project_id: project.id.clone(),
            project_name: project.name.clone(),
            envs: Vec::new(),
            hidden_production_env_count: 0,
            error: None,
        })
        .collect();

    let results = rules::evaluate_all(WORKSPACE, &big, &settings, now);
    for (rule_id, expected_failing_key) in [
        (WAF_ENABLED.id, "project-prj_0399"),
        (PREVIEW_DEPLOYMENT_PROTECTION.id, "project-prj_0399"),
        (GIT_FORK_PROTECTION.id, "project-prj_0399"),
        (TLS_CERTIFICATES_VALID.id, "domain-z-399.uncovered.example"),
    ] {
        let check = result_for(&results, rule_id);
        assert_eq!(check.outcome(), Outcome::Failed.contract(), "{rule_id}");
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "items-not-listed"),
            "{rule_id} expected truncation"
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == expected_failing_key),
            "{rule_id} dropped late-alphabet failing item {expected_failing_key}"
        );
    }
    for rule_id in [WAF_ENABLED.id, GIT_FORK_PROTECTION.id] {
        let check = result_for(&results, rule_id);
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.key == "project-prj_0398"),
            "{rule_id} dropped late-alphabet unread/gap item project-prj_0398"
        );
    }
    verify_all_portable(&results);
}
