//! Unit tests for the Vercel client, rules, receipt replay and portable export verification
//! against a synthetic Vercel API. No test calls Vercel.

use axum::http::StatusCode;
use serde_json::json;

use super::{
    Config,
    client::Token,
    observe,
    rules::{
        self, ENV_NO_READABLE_SECRETS, Outcome, PRODUCTION_SECRETS_SEPARATED, PROJECT_ENV_READ,
        Receipt, SHARED_ENV_READ,
    },
    test_support::{
        FakeVercel, PROJECT_API, PROJECT_WEB, Page, TEAM_ID, TOKEN, TRAP_SECRET, active_saml_json,
        configured_settings, env_json, hr_roster_removed_leaver, member_json, project_json,
        team_json, token_file,
    },
};
use crate::connector_contract::{
    CheckResult, CoverageReason, CoverageState, health::HealthState, portable,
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
    assert!(
        result_for(&results, "vercel-leavers-removed")
            .observations()
            .iter()
            .any(|obs| obs.key == "who-left-3-wkr-cleo")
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

    // Strictly HTTP GET only, and project env requests omit the deprecated decrypt parameter.
    assert!(fake.methods().iter().all(|method| method == "GET"));
    let project_env_uris: Vec<String> = fake
        .uris()
        .into_iter()
        .filter(|uri| uri.contains("/v10/projects/") && uri.contains("/env"))
        .collect();
    assert_eq!(project_env_uris.len(), 2);
    for uri in &project_env_uris {
        assert!(!uri.contains("decrypt="), "{uri}");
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

    // An Owner whose membership Vercel leaves unstated is not left out of the count.
    let mut owner = member_json("usr_eve", "eve@northwind.example", "OWNER", true);
    owner.as_object_mut().unwrap().remove("confirmed");
    fake.set(
        &format!("/v3/teams/{TEAM_ID}/members?limit=100&until=1700000001000"),
        vec![Page::ok(json!({
            "members": [owner],
            "emailInviteCodes": [],
            "pagination": { "hasNext": false, "next": null }
        }))],
    );
    let unstated = observe(&config, &settings, Some(&roster), super::deadline()).await;
    let unstated_results = rules::evaluate_all(
        WORKSPACE,
        &unstated.receipt.inputs,
        &settings,
        unstated.started_at,
    );
    verify_all_portable(&unstated_results);
    let owners = result_for(&unstated_results, rules::TEAM_OWNER_COUNT.id);
    assert_eq!(owners.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(
        owners.collection().coverage.reasons(),
        &[CoverageReason::NotStated]
    );

    // A full team response need not include SAML. Both project listings
    // also have array variants, with no pagination envelope.
    let mut team = team_json("enterprise", None);
    team.as_object_mut().unwrap().remove("saml");
    fake.set(&format!("/v2/teams/{TEAM_ID}"), vec![Page::ok(team)]);
    let projects_path = format!("/v10/projects?teamId={TEAM_ID}&limit=100");
    let project = project_json(PROJECT_WEB, "web-app", Some(true), Some("preview"));
    fake.set(&projects_path, vec![Page::ok(json!([project]))]);
    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?teamId={TEAM_ID}"),
        vec![Page::ok(json!([env_json(
            "env_1",
            "PUBLIC_URL",
            "plain",
            Some("config"),
            &["production"],
            &[]
        )]))],
    );
    let array = observe(&config, &settings, Some(&roster), super::deadline()).await;
    assert_eq!(array.health.state, HealthState::Verified);
    let data = &array.receipt.inputs;
    assert_eq!(data.projects.len(), 1);
    assert_eq!(data.project_envs[0].error, None);
    assert_eq!(data.project_envs[0].envs.len(), 1);
    assert!(!serde_json::to_string(data).unwrap().contains(TRAP_SECRET));
    assert!(rules::permission_states(data).contains(&(rules::SAML_CONFIG_READ, None)));
    let array_results = rules::evaluate_all(WORKSPACE, data, &settings, array.started_at);
    let saml = result_for(&array_results, rules::SAML_SSO_ENFORCED.id);
    assert_eq!(saml.outcome(), Outcome::InsufficientEvidence.contract());
    assert_eq!(
        saml.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    fake.set(
        &projects_path,
        vec![Page::ok(json!({"projects": [project]}))],
    );
    let partial = observe(&config, &settings, Some(&roster), super::deadline()).await;
    let partial_results = rules::evaluate_all(
        WORKSPACE,
        &partial.receipt.inputs,
        &settings,
        partial.started_at,
    );
    assert_eq!(
        result_for(&partial_results, rules::GIT_FORK_PROTECTION.id).outcome(),
        Outcome::InsufficientEvidence.contract()
    );

    // A two-project failure must not let an exception for one hide the other.
    let mut inputs = stored.inputs;
    for project in &mut inputs.projects {
        project.git_fork_protection = Some(false);
        project.sso_protection_type = None;
    }
    for read in &mut inputs.firewalls {
        read.config.as_mut().unwrap().firewall_enabled = Some(false);
    }
    let member = inputs
        .members
        .iter_mut()
        .find(|m| m.uid == "usr_dev")
        .unwrap();
    member.email = Some("cleo@northwind.example".to_owned());
    inputs.certs[0].expires_at = inputs.observed_at;
    inputs.drains[0].status = Some("disabled".to_owned());
    let evaluate = |inputs: &rules::Inputs| {
        rules::evaluate_all(WORKSPACE, inputs, &collected.settings, collected.started_at)
    };
    let failed = evaluate(&inputs);
    verify_all_portable(&failed);
    let ids = |rule: &str| {
        result_for(&failed, rule)
            .failing_resources()
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>()
    };
    for rule in [
        rules::WAF_ENABLED,
        rules::PREVIEW_DEPLOYMENT_PROTECTION,
        rules::GIT_FORK_PROTECTION,
    ] {
        assert_eq!(ids(rule.id), ["project/prj_api", "project/prj_web"]);
    }
    assert_eq!(ids(rules::LEAVERS_REMOVED.id), ["member/usr_dev"]);
    assert_eq!(
        ids(rules::TLS_CERTIFICATES_VALID.id),
        ["certificate/cert_wild"]
    );
    assert_eq!(ids(rules::AUDIT_LOG_DRAIN.id), ["drain/drn_audit_1"]);

    let remaining = &inputs.projects[1].id;
    inputs
        .firewalls
        .retain(|read| &read.project_id == remaining);
    inputs.projects[0].git_fork_protection = None;
    inputs.projects[0].id = "invalid/id".to_owned();
    let partial = evaluate(&inputs);
    for rule in [
        rules::WAF_ENABLED,
        rules::GIT_FORK_PROTECTION,
        rules::PREVIEW_DEPLOYMENT_PROTECTION,
    ] {
        let check = result_for(&partial, rule.id);
        assert_eq!(check.outcome(), Outcome::Failed.contract());
        assert!(check.failing_resources().is_empty());
    }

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
async fn env_secret_checks_flag_readable_or_shared_prod_secrets_and_degrade_on_403_or_hidden() {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();

    // Readable secret + shared prod/preview secret -> both env rules fail without leaking values.
    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?teamId={TEAM_ID}"),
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

    for (rule, expected) in [
        (ENV_NO_READABLE_SECRETS, "project-env/prj_web/env_plain"),
        (
            PRODUCTION_SECRETS_SEPARATED,
            "project-env/prj_web/env_shared",
        ),
    ] {
        let resources = result_for(&results, rule.id).failing_resources();
        assert_eq!(resources.len(), 1);
        assert_eq!(resources[0].id, expected);
    }

    // Viewer RBAC 403 on project/shared env vars -> InsufficientEvidence naming both permissions.
    for project_id in [PROJECT_WEB, PROJECT_API] {
        fake.set(
            &format!("/v10/projects/{project_id}/env?teamId={TEAM_ID}"),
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
        &format!("/v10/projects/{PROJECT_WEB}/env?teamId={TEAM_ID}"),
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
        &format!("/v10/projects/{PROJECT_WEB}/env?teamId={TEAM_ID}"),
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
async fn env_no_readable_secrets_v2_allows_non_sensitive_and_public_plain_config_while_failing_secrets_and_unscoped_plain()
 {
    let fake = FakeVercel::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, TEAM_ID, fake.origin.clone(), file);
    let settings = configured_settings();

    // Non-sensitive Config vars and browser-public prefixes with `type: "plain"` (including
    // whitespace/casing variations) pass when `securityIssues` is empty.
    fake.set(
        &format!("/v10/projects/{PROJECT_WEB}/env?teamId={TEAM_ID}"),
        vec![Page::ok(json!({
            "envs": [
                env_json(
                    "env_pub_padded",
                    "NEXT_PUBLIC_API_URL",
                    " plain ",
                    Some(" config "),
                    &["production", "preview"],
                    &[],
                ),
                env_json(
                    "env_region",
                    "APP_REGION",
                    "plain",
                    Some("config"),
                    &["production"],
                    &[],
                ),
                env_json(
                    "env_vite",
                    "VITE_APP_URL",
                    "plain",
                    None,
                    &["production", "preview"],
                    &[],
                ),
                env_json(
                    "env_astro",
                    "PUBLIC_SITE_URL",
                    "plain",
                    None,
                    &["production"],
                    &[],
                ),
            ],
            "hiddenProductionEnvCount": 0,
            "pagination": { "count": 4, "next": null, "prev": null }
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
    verify_all_portable(&results);

    // Every case that must still fail under @2:
    // 1. Browser-public Config var flagged by Vercel `securityIssues: ["readable-secret"]`
    // 2. Sensitive-named key stored with `type: "plain"` even with `visibility: "config"`
    // 3. Non-sensitive non-public key with `type: "plain"` and `visibility: None`
    // 4. Non-sensitive non-public key with `type: "plain"` and `visibility: "secret"`
    for (case_name, env) in [
        (
            "public-prefix-with-readable-secret-issue",
            env_json(
                "env_issue",
                "NEXT_PUBLIC_API_URL",
                "plain",
                Some("config"),
                &["production"],
                &["readable-secret"],
            ),
        ),
        (
            "sensitive-key-plain-config",
            env_json(
                "env_stripe",
                "STRIPE_API_KEY",
                "plain",
                Some("config"),
                &["production"],
                &[],
            ),
        ),
        (
            "non-public-plain-without-visibility",
            env_json(
                "env_unscoped_plain",
                "APP_CONFIG",
                "plain",
                None,
                &["production"],
                &[],
            ),
        ),
        (
            "non-public-plain-secret-visibility",
            env_json(
                "env_plain_secret_vis",
                "APP_CONFIG",
                "plain",
                Some("secret"),
                &["production"],
                &[],
            ),
        ),
    ] {
        fake.set(
            &format!("/v10/projects/{PROJECT_WEB}/env?teamId={TEAM_ID}"),
            vec![Page::ok(json!({
                "envs": [env],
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
            Outcome::Failed.contract(),
            "case {case_name} must fail"
        );
        verify_all_portable(&results);
    }
}
