//! Unit tests for the Netlify connector client, configuration, all ten rules, plan gating,
//! secret exclusion, and offline replay via `Receipt::replay` and `portable::verify_judged`.
//! No test calls Netlify.

use std::{collections::BTreeMap, time::Duration};

use axum::http::{HeaderMap, header};
use chrono::{TimeZone, Utc};
use open_compliance_google_workspace::portable::digest;
use serde_json::json;

use super::{
    Config, Failure,
    client::{Token, next_link, rate_limit_reset, retry_after},
    observe,
    rules::{
        self, ALL, ENV_MARKED_SECRET_PARAMETERS, ENV_PRODUCTION_ISOLATED_PARAMETERS,
        ENV_PRODUCTION_SECRETS_ISOLATED, ENV_SENSITIVE_VARS_MARKED_SECRET, JUDGES,
        NON_SECRET_KEY_ALLOWLIST, PARAMETERS, PlanTier, SECRETS_SCANNING_NOT_DISABLED,
        domain_covered, is_netlify_documented_public_prefix, is_sensitive_key,
    },
    test_support::{
        ACCOUNT_ID, ACCOUNT_SLUG, FakeNetlify, LEGACY_SECRET_CANARY, Page, SECRET_CANARY,
        SITE_APP_ID, SITE_DOCS_ID, TOKEN, env_var_json, full_settings, sample_hr_roster, site_json,
        token_file,
    },
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, FailingResource, Outcome, health::HealthState,
        portable, untested::passes_once_stopped,
    },
    hr_roster::Recorded,
    test_settings::{Settings, Value as SettingValue},
};

const WORKSPACE: &str = "northwind";

fn verify_all_portable(results: &[CheckResult]) {
    assert_eq!(results.len(), ALL.len());
    for result in results {
        let bundle = portable::export(WORKSPACE, result).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let hash = digest(&bytes);
        let verified = portable::verify_judged(&bytes[..], &hash, ALL, &JUDGES).unwrap();
        assert_eq!(
            verified.outcome,
            result.outcome(),
            "portable replay mismatch for {}",
            result.collection().rule.id
        );
    }
}

fn by_rule(results: &[CheckResult]) -> BTreeMap<&'static str, &CheckResult> {
    results
        .iter()
        .map(|result| (result.collection().rule.id, result))
        .collect()
}

async fn run_fixture(
    fake: &FakeNetlify,
    settings: &BTreeMap<String, Settings>,
    roster: Option<Recorded>,
) -> super::Collected {
    let (_directory, file) = token_file();
    let config = Config::fixture(WORKSPACE, ACCOUNT_SLUG, fake.origin.clone(), file);
    observe(&config, settings, roster, super::deadline()).await
}

#[tokio::test]
async fn pro_passing_workspace_passes_all_ten_rules_replays_offline_and_leaks_no_secrets() {
    let fake = FakeNetlify::start().await;
    let settings = full_settings();
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;

    assert!(collected.failure.is_none());
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(fake.non_get_hits(), 0);

    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);

    assert!(
        by_rule(&results)["netlify-leavers-removed"]
            .observations()
            .iter()
            .any(|obs| obs.key == "who-left-3-wkr-cleo")
    );
    for result in &results {
        assert_eq!(
            result.outcome(),
            Outcome::Passed,
            "expected Passed for {}, got {:?} ({:?})",
            result.collection().rule.id,
            result.outcome(),
            result.observations(),
        );
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );
    }

    assert_eq!(
        collected.receipt.replay(),
        Some(collected.receipt.outcomes.clone())
    );

    let serialized_receipt = serde_json::to_string(&collected.receipt).unwrap();
    let serialized_results = serde_json::to_string(&results).unwrap();
    let debug_receipt = format!("{:?}", collected.receipt);
    for text in [&serialized_receipt, &serialized_results, &debug_receipt] {
        assert!(!text.contains(TOKEN), "API token leaked");
        assert!(!text.contains(SECRET_CANARY), "env var secret value leaked");
        assert!(
            !text.contains(LEGACY_SECRET_CANARY),
            "legacy env var secret value leaked"
        );
    }

    let mut inputs = collected.receipt.inputs;

    // Disabling a site is no proof that what failed on it was fixed.
    let mut in_use = inputs.clone();
    let mut old = in_use.sites[0].clone();
    old.id = "site-old".to_owned();
    old.force_ssl = Some(false);
    in_use.sites.push(old);
    in_use
        .site_certificates
        .insert("site-old".to_owned(), rules::CertificateRead::Missing);
    in_use.site_databases.insert(
        "site-old".to_owned(),
        rules::DatabaseRead::Provisioned { snapshots: vec![] },
    );
    let mut env = in_use.site_env[SITE_APP_ID].clone();
    env.vars.push(rules::EnvVar {
        key: "STRIPE_API_TOKEN".to_owned(),
        is_secret: false,
        scopes: Vec::new(),
        contexts: vec![rules::EnvContext {
            context: "all".to_owned(),
            context_parameter: None,
            value_id: None,
        }],
        updated_at: None,
        updated_by_email: None,
    });
    env.scan_overrides.scan_disabled_contexts = vec!["production".to_owned()];
    in_use.site_env.insert("site-old".to_owned(), env);
    let mut disabled = in_use.clone();
    disabled.sites.last_mut().unwrap().state = Some("disabled".to_owned());
    let stopped = passes_once_stopped(
        &rules::results(WORKSPACE, &in_use, collected.started_at),
        &rules::results(WORKSPACE, &disabled, collected.started_at),
    );
    assert_eq!(stopped.len(), 6, "{stopped:?}");

    let owner = inputs
        .members
        .iter_mut()
        .find(|m| m.id == "mem-ben")
        .unwrap();
    owner.email = Some("cleo@northwind.example".to_owned());
    for site in &mut inputs.sites {
        site.force_ssl = Some(false);
    }
    inputs
        .site_certificates
        .insert(SITE_APP_ID.to_owned(), rules::CertificateRead::Missing);
    inputs.site_databases.insert(
        SITE_APP_ID.to_owned(),
        rules::DatabaseRead::Provisioned { snapshots: vec![] },
    );
    let results = rules::results(WORKSPACE, &inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    for rule in [rules::OWNER_ROSTER_APPROVED, rules::LEAVERS_REMOVED] {
        assert_eq!(
            map[rule.id].failing_resources(),
            &[FailingResource::new(
                "member/mem-ben",
                "cleo@northwind.example"
            )]
        );
    }
    let app = FailingResource::new(format!("site/{SITE_APP_ID}"), "northwind-app");
    for rule in [
        rules::SITE_TLS_CERTIFICATE_VALID,
        rules::DATABASE_BACKUPS_CURRENT,
    ] {
        assert_eq!(map[rule.id].failing_resources(), std::slice::from_ref(&app));
    }
    let https = rules::SITE_HTTPS_ENFORCED.id;
    assert_eq!(
        map[https].failing_resources(),
        &[
            app,
            FailingResource::new("site/site-docs-02", "northwind-docs")
        ]
    );

    // A known failure still fails when another site is undecided or cannot be named.
    for (id, force_ssl) in [("unknown", None), ("bad/id", Some(false))] {
        inputs.sites[0].id = id.to_owned();
        inputs.sites[0].force_ssl = force_ssl;
        let results = rules::results(WORKSPACE, &inputs, collected.started_at);
        let check = by_rule(&results)[https];
        assert_eq!(check.outcome(), Outcome::Failed);
        assert!(check.failing_resources().is_empty());
    }

    // A site deleted between two pages moves one that was not read yet onto the first page. The
    // second look at that page finds it, and its failure counts.
    let first = format!("/api/v1/{ACCOUNT_SLUG}/sites?page=1&per_page=100");
    let second = format!("/api/v1/{ACCOUNT_SLUG}/sites?page=2&per_page=100");
    let site = |id: &str, force| site_json(id, id, Some("a.northwind.example"), force, true, None);
    let next = format!("<{}>; rel=\"next\"", fake.link(&second));
    let page = |sites| Page::ok(sites).header("link", &next);
    fake.set(
        &first,
        vec![
            page(json!([site(SITE_APP_ID, true), site("site-gone", true)])),
            page(json!([site(SITE_APP_ID, true), site("site-moved", false)])),
        ],
    );
    fake.set(&second, vec![Page::ok(json!([site(SITE_DOCS_ID, true)]))]);
    let moved = run_fixture(&fake, &full_settings(), Some(sample_hr_roster())).await;
    let inputs = &moved.receipt.inputs;
    assert_eq!(inputs.sites_error, Some(rules::SourceError::PaginationGap));
    let results = rules::results(WORKSPACE, inputs, moved.started_at);
    assert_eq!(by_rule(&results)[https].outcome(), Outcome::Failed);
}

#[tokio::test]
async fn env_secret_marking_isolation_and_scanning_catch_violations_without_leaking_values() {
    let fake = FakeNetlify::start().await;
    let settings = full_settings();

    // Legacy build_settings.env + unmasked secret + team-shared secret + context "all" + disabled scanning.
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/sites?page=1&per_page=100"),
        vec![Page::ok(json!([site_json(
            SITE_APP_ID,
            "northwind-app",
            Some("app.northwind.example"),
            true,
            true,
            Some(json!({ "LEGACY_API_TOKEN": LEGACY_SECRET_CANARY }))
        )]))],
    );
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?page=1&per_page=100"),
        vec![Page::ok(json!([env_var_json(
            "SHARED_SIGNING_SECRET",
            true,
            &[("all", SECRET_CANARY)]
        )]))],
    );
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([
            env_var_json("STRIPE_API_TOKEN", false, &[("all", SECRET_CANARY)]),
            env_var_json("SECRETS_SCAN_ENABLED", false, &[("production", "false")])
        ]))],
    );

    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(
        map[ENV_SENSITIVE_VARS_MARKED_SECRET.id].outcome(),
        Outcome::Failed
    );
    assert_eq!(
        map[ENV_PRODUCTION_SECRETS_ISOLATED.id].outcome(),
        Outcome::Failed
    );
    assert_eq!(
        map[SECRETS_SCANNING_NOT_DISABLED.id].outcome(),
        Outcome::Failed
    );

    let site = FailingResource::new(format!("site/{SITE_APP_ID}"), "northwind-app");
    for rule in [
        ENV_SENSITIVE_VARS_MARKED_SECRET,
        SECRETS_SCANNING_NOT_DISABLED,
    ] {
        assert_eq!(
            map[rule.id].failing_resources(),
            std::slice::from_ref(&site)
        );
    }
    // A team-wide finding prevents accepting the site alone.
    assert!(
        map[ENV_PRODUCTION_SECRETS_ISOLATED.id]
            .failing_resources()
            .is_empty()
    );
    let mut inputs = collected.receipt.inputs.clone();
    inputs.team_env.clear();
    let site_only = rules::results(WORKSPACE, &inputs, collected.started_at);
    assert_eq!(
        by_rule(&site_only)[ENV_PRODUCTION_SECRETS_ISOLATED.id].failing_resources(),
        &[site]
    );
    inputs.sites_error = Some(rules::SourceError::PaginationGap);
    let partial = rules::results(WORKSPACE, &inputs, collected.started_at);
    assert!(
        partial
            .iter()
            .all(|result| result.failing_resources().is_empty())
    );

    // Canary values must NEVER appear anywhere in receipt or results.
    let serialized = format!(
        "{}{}",
        serde_json::to_string(&collected.receipt).unwrap(),
        serde_json::to_string(&results).unwrap()
    );
    assert!(!serialized.contains(SECRET_CANARY));
    assert!(!serialized.contains(LEGACY_SECRET_CANARY));
    assert!(!serialized.contains(TOKEN));
}

#[tokio::test]
async fn revoked_token_returns_token_refused_and_missing_file_returns_token_unreadable() {
    let fake = FakeNetlify::start().await;
    fake.revoke();
    let settings = full_settings();
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    assert_eq!(collected.failure, Some(Failure::TokenRefused));
    assert_eq!(collected.health.state, HealthState::Revoked);
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    for result in &results {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    }

    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("does-not-exist");
    let config = Config::fixture(WORKSPACE, ACCOUNT_SLUG, fake.origin.clone(), missing);
    let unreadable = observe(&config, &settings, None, super::deadline()).await;
    assert_eq!(unreadable.failure, Some(Failure::TokenUnreadable));
    assert_eq!(unreadable.health.state, HealthState::Revoked);
}

#[test]
fn token_debug_redacts_secret_and_helpers_parse_links_domains_plans_and_dates() {
    let token = Token::new(TOKEN).unwrap();
    assert_eq!(format!("{token:?}"), "Token(..)");
    assert!(!format!("{token:?}").contains(TOKEN));
    assert!(Token::new("   ").is_none());

    let mut headers = HeaderMap::new();
    headers.insert(
        header::LINK,
        "<https://api.netlify.com/api/v1/team/sites?page=2&per_page=100>; rel=\"next\", <https://api.netlify.com/api/v1/team/sites?page=5>; rel=\"last\""
            .parse()
            .unwrap(),
    );
    assert_eq!(
        next_link(&headers).as_deref(),
        Some("https://api.netlify.com/api/v1/team/sites?page=2&per_page=100")
    );

    assert!(domain_covered(
        "app.example.com",
        &["*.example.com".to_owned()]
    ));
    assert!(!domain_covered(
        "example.com",
        &["*.example.com".to_owned()]
    ));
    assert!(!domain_covered(
        "a.b.example.com",
        &["*.example.com".to_owned()]
    ));
    assert!(domain_covered(
        "APP.EXAMPLE.COM.",
        &["app.example.com".to_owned()]
    ));

    assert!(is_sensitive_key("STRIPE_API_KEY"));
    assert!(is_sensitive_key("DATABASE_URL"));
    assert!(is_sensitive_key("VITE_MAPS_API_KEY"));
    assert!(is_sensitive_key("PUBLIC_MAPBOX_TOKEN"));
    assert!(is_netlify_documented_public_prefix(
        "NEXT_PUBLIC_GOOGLE_MAPS_API_KEY"
    ));
    assert!(!is_sensitive_key("NEXT_PUBLIC_GOOGLE_MAPS_API_KEY"));
    assert!(!is_sensitive_key("REACT_APP_MAPS_API_KEY"));
    assert!(!is_sensitive_key("GATSBY_API_TOKEN"));
    assert!(!is_sensitive_key("NUXT_ENV_API_KEY"));
    assert!(!is_sensitive_key("VUE_APP_PUBLIC_TOKEN"));
    assert!(!is_sensitive_key("SECRETS_SCAN_ENABLED"));
    assert!(!is_sensitive_key("SECRETS_SCAN_SMART_DETECTION_ENABLED"));
    assert!(!is_sensitive_key("NODE_ENV"));

    assert_eq!(
        PlanTier::classify(Some("free"), Some("Free"), Some("free")),
        PlanTier::Free
    );
    assert_eq!(
        PlanTier::classify(Some("personal"), Some("Personal"), None),
        PlanTier::Personal
    );
    assert_eq!(
        PlanTier::classify(None, Some("Starter"), Some("starter")),
        PlanTier::LegacyStarter
    );
    assert_eq!(
        PlanTier::classify(Some("pro"), Some("Legacy Pro"), Some("legacy-pro")),
        PlanTier::LegacyPro
    );
    assert_eq!(PlanTier::classify(Some("pro"), None, None), PlanTier::Pro);
    assert_eq!(
        PlanTier::classify(Some("enterprise"), None, None),
        PlanTier::Enterprise
    );
    // "Nonprofit" and "Pro Trial" must NEVER classify as Pro via substring matching.
    assert_eq!(
        PlanTier::classify(Some("nonprofit"), Some("Nonprofit"), Some("nonprofit")),
        PlanTier::Unknown
    );
    assert_eq!(
        PlanTier::classify(None, Some("Pro Trial"), Some("pro-trial")),
        PlanTier::Unknown
    );

    let now = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    assert_eq!(retry_after("45", now), Some(Duration::from_secs(45)));
    assert_eq!(
        rate_limit_reset(&(now.timestamp() + 30).to_string(), now),
        Some(Duration::from_secs(30))
    );
    assert_eq!(PARAMETERS.len(), 9);
    assert_eq!(PARAMETERS.len(), JUDGES.len());
    assert_eq!(ALL.len(), 10);
    assert_eq!(rules::CATALOG.len(), 10);
}

#[tokio::test]
async fn env_non_secret_key_allowlist_and_documented_public_prefixes_replay_offline() {
    let fake = FakeNetlify::start().await;
    let base_settings = full_settings();

    // (a) Netlify-documented public client prefix (`NEXT_PUBLIC_*`) passes Rules 7 & 8 even with
    // an empty allowlist.
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?page=1&per_page=100"),
        vec![Page::ok(json!([env_var_json(
            "NEXT_PUBLIC_GOOGLE_MAPS_API_KEY",
            false,
            &[("all", "public-maps-key")]
        )]))],
    );
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([env_var_json(
            "NEXT_PUBLIC_PUBLISHABLE_TOKEN",
            false,
            &[("all", "pk_live_public")]
        )]))],
    );
    let collected = run_fixture(&fake, &base_settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(
        map[ENV_SENSITIVE_VARS_MARKED_SECRET.id].outcome(),
        Outcome::Passed
    );
    assert_eq!(
        map[ENV_PRODUCTION_SECRETS_ISOLATED.id].outcome(),
        Outcome::Passed
    );

    // (b) `VITE_FIREBASE_API_KEY` and `PUBLIC_MAPBOX_TOKEN` are NOT listed in Netlify's framework
    // prefix docs, so they fail when `non_secret_key_allowlist` is empty/unset, and pass once
    // explicitly allowlisted by the operator (with offline Judge replay).
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?page=1&per_page=100"),
        vec![Page::ok(json!([env_var_json(
            "PUBLIC_MAPBOX_TOKEN",
            false,
            &[("all", "pk.public-mapbox")]
        )]))],
    );
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([env_var_json(
            "VITE_FIREBASE_API_KEY",
            false,
            &[("all", "AIzaPublicKey")]
        )]))],
    );
    let collected = run_fixture(&fake, &base_settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(
        map[ENV_SENSITIVE_VARS_MARKED_SECRET.id].outcome(),
        Outcome::Failed
    );
    assert_eq!(
        map[ENV_PRODUCTION_SECRETS_ISOLATED.id].outcome(),
        Outcome::Failed
    );

    let mut allowlisted_settings = base_settings.clone();
    let allowlist_value = NON_SECRET_KEY_ALLOWLIST.normalized(SettingValue::Names {
        names: vec![
            "VITE_FIREBASE_API_KEY".to_owned(),
            "PUBLIC_MAPBOX_TOKEN".to_owned(),
        ],
    });
    allowlisted_settings.insert(
        ENV_SENSITIVE_VARS_MARKED_SECRET.id.to_owned(),
        Settings::defaults(ENV_MARKED_SECRET_PARAMETERS.parameters)
            .with(NON_SECRET_KEY_ALLOWLIST.key, allowlist_value.clone()),
    );
    allowlisted_settings.insert(
        ENV_PRODUCTION_SECRETS_ISOLATED.id.to_owned(),
        Settings::defaults(ENV_PRODUCTION_ISOLATED_PARAMETERS.parameters)
            .with(NON_SECRET_KEY_ALLOWLIST.key, allowlist_value),
    );
    let collected = run_fixture(&fake, &allowlisted_settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        collected.receipt.replay(),
        Some(collected.receipt.outcomes.clone())
    );
    let map = by_rule(&results);
    assert_eq!(
        map[ENV_SENSITIVE_VARS_MARKED_SECRET.id].outcome(),
        Outcome::Passed
    );
    assert_eq!(
        map[ENV_PRODUCTION_SECRETS_ISOLATED.id].outcome(),
        Outcome::Passed
    );

    // (c) A credential-named key (`STRIPE_API_KEY`) outside the allowlist STILL fails both rules.
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([
            env_var_json("VITE_FIREBASE_API_KEY", false, &[("all", "AIzaPublicKey")]),
            env_var_json("STRIPE_API_KEY", false, &[("all", SECRET_CANARY)])
        ]))],
    );
    let collected = run_fixture(&fake, &allowlisted_settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(
        map[ENV_SENSITIVE_VARS_MARKED_SECRET.id].outcome(),
        Outcome::Failed
    );
    assert_eq!(
        map[ENV_PRODUCTION_SECRETS_ISOLATED.id].outcome(),
        Outcome::Failed
    );

    // A variable explicitly marked `is_secret: true` with context `"all"` still fails Rule 8 even
    // if its key is listed in `non_secret_key_allowlist`.
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([env_var_json(
            "VITE_FIREBASE_API_KEY",
            true,
            &[("all", SECRET_CANARY)]
        )]))],
    );
    let collected = run_fixture(&fake, &allowlisted_settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(
        map[ENV_SENSITIVE_VARS_MARKED_SECRET.id].outcome(),
        Outcome::Passed
    );
    assert_eq!(
        map[ENV_PRODUCTION_SECRETS_ISOLATED.id].outcome(),
        Outcome::Failed
    );
}

#[tokio::test]
async fn secrets_scanning_smart_detection_redacted_control_keys_and_env_dedup() {
    let fake = FakeNetlify::start().await;
    let settings = full_settings();

    // 316-26: SECRETS_SCAN_SMART_DETECTION_ENABLED=false fails on Pro.
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([env_var_json(
            "SECRETS_SCAN_SMART_DETECTION_ENABLED",
            false,
            &[("all", "false")]
        )]))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[SECRETS_SCANNING_NOT_DISABLED.id].outcome(),
        Outcome::Failed
    );

    // 316-35(b): SECRETS_SCAN_ENABLED marked `is_secret: true` with redacted `null` value ->
    // InsufficientEvidence (SourceUnavailable), never Passed.
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([{
            "key": "SECRETS_SCAN_ENABLED",
            "is_secret": true,
            "scopes": ["builds"],
            "values": [{ "id": "val-redacted", "context": "all", "value": null }]
        }]))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let scan = by_rule(&results)[SECRETS_SCANNING_NOT_DISABLED.id];
    assert_eq!(scan.outcome(), Outcome::InsufficientEvidence);
    assert!(
        scan.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::NotStated)
    );

    // 316-35(a): Duplicate env var keys in team_env and site_env.vars deduplicate by key so
    // observation keys stay unique and pass portable export verification.
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?page=1&per_page=100"),
        vec![Page::ok(json!([
            {
                "key": "TEAM_API_TOKEN",
                "is_secret": false,
                "scopes": ["builds"],
                "values": [{ "id": "v1", "context": "all", "value": SECRET_CANARY }]
            },
            {
                "key": "TEAM_API_TOKEN",
                "is_secret": false,
                "scopes": ["builds", "functions"],
                "values": [{ "id": "v2", "context": "all", "value": SECRET_CANARY }]
            }
        ]))],
    );
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([
            {
                "key": "SITE_API_TOKEN",
                "is_secret": false,
                "scopes": ["builds"],
                "values": [{ "id": "v3", "context": "all", "value": SECRET_CANARY }]
            },
            {
                "key": "SITE_API_TOKEN",
                "is_secret": false,
                "scopes": ["runtime"],
                "values": [{ "id": "v4", "context": "all", "value": SECRET_CANARY }]
            }
        ]))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(
        map[ENV_SENSITIVE_VARS_MARKED_SECRET.id].outcome(),
        Outcome::Failed
    );
    assert_eq!(
        map[ENV_PRODUCTION_SECRETS_ISOLATED.id].outcome(),
        Outcome::Failed
    );
}

#[tokio::test]
async fn secrets_scanning_observations_and_catalog_disclose_netlify_toml_and_omit_value_limits() {
    // Catalog metadata stays @1 and explicitly narrows the claim to Netlify-managed env vars.
    assert_eq!(
        SECRETS_SCANNING_NOT_DISABLED.version,
        "netlify-secrets-scanning-not-disabled@1"
    );
    assert!(
        SECRETS_SCANNING_NOT_DISABLED
            .statement
            .contains("netlify.toml")
    );
    let catalog_entry = &rules::CATALOG[8];
    assert_eq!(catalog_entry.rule.id, SECRETS_SCANNING_NOT_DISABLED.id);
    assert!(catalog_entry.resource_scope.contains("netlify.toml"));
    assert!(catalog_entry.how_to_fix.contains("netlify.toml"));
    assert_eq!(catalog_entry.versions.len(), 1);
    let version = &catalog_entry.versions[0];
    assert!(version.checks.contains("netlify.toml"));
    assert!(version.checks.contains("SECRETS_SCAN_OMIT_PATHS"));
    assert!(version.checks.contains("SECRETS_SCAN_OMIT_KEYS"));
    assert!(
        version
            .checks
            .contains("SECRETS_SCAN_SMART_DETECTION_OMIT_VALUES")
    );
    assert!(version.passes_when.contains("netlify.toml"));

    let fake = FakeNetlify::start().await;
    let settings = full_settings();

    // 1) Passing run without omission variables still discloses the netlify.toml scope boundary in
    //    its recorded summary observation.
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        collected.receipt.replay(),
        Some(collected.receipt.outcomes.clone())
    );
    let scan = by_rule(&results)[SECRETS_SCANNING_NOT_DISABLED.id];
    assert_eq!(scan.outcome(), Outcome::Passed);
    let summary = scan
        .observations()
        .iter()
        .find(|obs| obs.key == "summary")
        .expect("summary observation must be recorded");
    assert!(
        summary.detail.contains("netlify.toml"),
        "passing summary must disclose netlify.toml scope boundary: {}",
        summary.detail
    );

    // 2) Passing run with omission keys records `bypass-flags` naming all present omission keys,
    //    warns that values are not inspected/stored, and never leaks the omission values.
    let omit_path_canary = "omit-path-canary-build-dir";
    let omit_key_canary = "OMIT_KEY_CANARY_NAME";
    let omit_value_canary = "omit-value-canary-secret-token";
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([
            env_var_json("SECRETS_SCAN_ENABLED", false, &[("all", "true")]),
            env_var_json(
                "SECRETS_SCAN_OMIT_PATHS",
                false,
                &[("all", omit_path_canary)]
            ),
            env_var_json("SECRETS_SCAN_OMIT_KEYS", false, &[("all", omit_key_canary)]),
            env_var_json(
                "SECRETS_SCAN_SMART_DETECTION_OMIT_VALUES",
                false,
                &[("all", omit_value_canary)]
            )
        ]))],
    );
    let with_omissions = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(
        WORKSPACE,
        &with_omissions.receipt.inputs,
        with_omissions.started_at,
    );
    verify_all_portable(&results);
    assert_eq!(
        with_omissions.receipt.replay(),
        Some(with_omissions.receipt.outcomes.clone())
    );
    let scan = by_rule(&results)[SECRETS_SCANNING_NOT_DISABLED.id];
    assert_eq!(scan.outcome(), Outcome::Passed);
    let summary = scan
        .observations()
        .iter()
        .find(|obs| obs.key == "summary")
        .expect("summary observation must be recorded");
    assert!(summary.detail.contains("netlify.toml"));
    let bypass = scan
        .observations()
        .iter()
        .find(|obs| obs.key == "bypass-flags")
        .expect("bypass-flags observation must be recorded when omission keys exist");
    assert!(bypass.detail.contains("SECRETS_SCAN_OMIT_PATHS"));
    assert!(bypass.detail.contains("SECRETS_SCAN_OMIT_KEYS"));
    assert!(
        bypass
            .detail
            .contains("SECRETS_SCAN_SMART_DETECTION_OMIT_VALUES")
    );
    assert!(
        bypass.detail.to_ascii_lowercase().contains("not inspected"),
        "bypass-flags must warn that omission values are not inspected: {}",
        bypass.detail
    );

    let serialized = format!(
        "{}{}",
        serde_json::to_string(&with_omissions.receipt).unwrap(),
        serde_json::to_string(&results).unwrap()
    );
    for canary in [omit_path_canary, omit_key_canary, omit_value_canary] {
        assert!(
            !serialized.contains(canary),
            "omission variable value leaked: {canary}"
        );
    }
}
