//! Unit tests for the Netlify connector client, configuration, all ten rules, plan gating,
//! secret exclusion, and offline replay via `Receipt::replay` and `portable::verify_judged`.
//! No test calls Netlify.

use std::{collections::BTreeMap, time::Duration};

use axum::http::{HeaderMap, StatusCode, header};
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use open_compliance_google_workspace::portable::digest;
use serde_json::json;

use super::{
    Config, Failure,
    client::{Netlify, Token, next_link, rate_limit_reset, retry_after},
    observe,
    rules::{
        self, ACCOUNT_AUDIT_LOG_ACTIVE, ALL, APPROVED_OWNER_EMAILS, DATABASE_BACKUPS_CURRENT,
        DATABASE_BACKUPS_PARAMETERS, ENV_PRODUCTION_SECRETS_ISOLATED,
        ENV_SENSITIVE_VARS_MARKED_SECRET, EXCLUDED_SITE_IDS, JUDGES, LEAVER_GRACE_DAYS,
        LEAVERS_REMOVED, MIN_SNAPSHOT_RETENTION_DAYS, OWNER_COUNT, OWNER_COUNT_RANGE,
        OWNER_ROSTER_APPROVED, PARAMETERS, PERM_AUDIT_READ, PERM_ENV_READ, PERM_MEMBERS_READ,
        PlanTier, SECRETS_SCANNING_NOT_DISABLED, SITE_HTTPS_ENFORCED, SITE_TLS_CERTIFICATE_VALID,
        domain_covered, is_sensitive_key,
    },
    test_support::{
        ACCOUNT_ID, ACCOUNT_SLUG, FakeNetlify, LEGACY_SECRET_CANARY, Page, SECRET_CANARY,
        SITE_APP_ID, SITE_DOCS_ID, TOKEN, cert_json, env_var_json, full_settings, member_json,
        sample_hr_roster, site_json, snapshot_json, token_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, health::HealthState, portable,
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
}

#[tokio::test]
async fn owner_count_and_owner_roster_handle_unset_pass_fail_and_single_owner_plan() {
    let fake = FakeNetlify::start().await;

    // Unset settings -> InsufficientEvidence on owner-count and owner-roster.
    let empty_settings = BTreeMap::new();
    let collected = run_fixture(&fake, &empty_settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(map[OWNER_COUNT.id].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        map[OWNER_ROSTER_APPROVED.id].outcome(),
        Outcome::InsufficientEvidence
    );

    // Owner count exceeds max (2 Owners, range 1..=1) and unapproved Owner -> both fail.
    let mut strict = full_settings();
    strict.insert(
        OWNER_COUNT.id.to_owned(),
        Settings::defaults(rules::OWNER_COUNT_PARAMETERS.parameters).with(
            OWNER_COUNT_RANGE.key,
            SettingValue::Range { min: 1, max: 1 },
        ),
    );
    strict.insert(
        OWNER_ROSTER_APPROVED.id.to_owned(),
        Settings::defaults(rules::OWNER_ROSTER_PARAMETERS.parameters).with(
            APPROVED_OWNER_EMAILS.key,
            APPROVED_OWNER_EMAILS.normalized(SettingValue::Names {
                names: vec!["ana@northwind.example".to_owned()],
            }),
        ),
    );
    let collected = run_fixture(&fake, &strict, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(map[OWNER_COUNT.id].outcome(), Outcome::Failed);
    assert_eq!(map[OWNER_ROSTER_APPROVED.id].outcome(), Outcome::Failed);

    // Free single-owner plan with minOwners = 2 -> OutOfLicence InsufficientEvidence, NEVER Failed.
    fake.set_plan("Free", "free", &["mem-ana"]);
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
        vec![Page::ok(json!([member_json(
            "mem-ana",
            "Ana Lin",
            "ana@northwind.example",
            "Owner"
        )]))],
    );
    let mut min_two = full_settings();
    min_two.insert(
        OWNER_COUNT.id.to_owned(),
        Settings::defaults(rules::OWNER_COUNT_PARAMETERS.parameters).with(
            OWNER_COUNT_RANGE.key,
            SettingValue::Range { min: 2, max: 5 },
        ),
    );
    let collected = run_fixture(&fake, &min_two, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(map[OWNER_COUNT.id].outcome(), Outcome::InsufficientEvidence);
    assert!(
        map[OWNER_COUNT.id]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
}

#[tokio::test]
async fn leavers_removed_fails_past_grace_waits_when_unset_and_needs_complete_roster() {
    let fake = FakeNetlify::start().await;
    let settings = full_settings();

    // No HR roster -> InsufficientEvidence.
    let collected = run_fixture(&fake, &settings, None).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[LEAVERS_REMOVED.id].outcome(),
        Outcome::InsufficientEvidence
    );

    // Incomplete HR roster -> InsufficientEvidence.
    let mut incomplete = sample_hr_roster();
    incomplete.roster.complete = false;
    incomplete.roster.people.clear();
    let collected = run_fixture(&fake, &settings, Some(incomplete)).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[LEAVERS_REMOVED.id].outcome(),
        Outcome::InsufficientEvidence
    );

    // Leaver `cleo@northwind.example` still present in Netlify 10 days after end_date.
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
        vec![Page::ok(json!([
            member_json("mem-ana", "Ana Lin", "ana@northwind.example", "Owner"),
            member_json("mem-cleo", "Cleo Wu", "CLEO@northwind.example", "Developer")
        ]))],
    );
    // With grace unset -> InsufficientEvidence.
    let mut unset_grace = settings.clone();
    unset_grace.remove(LEAVERS_REMOVED.id);
    let collected = run_fixture(&fake, &unset_grace, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[LEAVERS_REMOVED.id].outcome(),
        Outcome::InsufficientEvidence
    );

    // With grace = 1 day -> Failed.
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[LEAVERS_REMOVED.id].outcome(),
        Outcome::Failed
    );

    // With grace = 30 days -> NotApplicable (leaver not due yet, no other leavers).
    let mut long_grace = settings.clone();
    long_grace.insert(
        LEAVERS_REMOVED.id.to_owned(),
        Settings::defaults(rules::LEAVERS_PARAMETERS.parameters)
            .with(LEAVER_GRACE_DAYS.key, SettingValue::Days { days: 30 }),
    );
    let collected = run_fixture(&fake, &long_grace, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[LEAVERS_REMOVED.id].outcome(),
        Outcome::NotApplicable
    );
}

#[tokio::test]
async fn plan_gating_marks_free_audit_and_legacy_db_out_of_licence_never_failed() {
    let fake = FakeNetlify::start().await;
    let settings = full_settings();

    // Free plan: audit log -> OutOfLicence, smart secret detection disabled -> NOT failed.
    fake.set_plan("Free", "free", &["mem-ana"]);
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
        vec![Page::ok(json!([member_json(
            "mem-ana",
            "Ana Lin",
            "ana@northwind.example",
            "Owner"
        )]))],
    );
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([env_var_json(
            "SECRETS_SCAN_SMART_DETECTION_ENABLED",
            false,
            &[("all", "false")]
        )]))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    assert_eq!(collected.health.state, HealthState::Verified);
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(
        map[ACCOUNT_AUDIT_LOG_ACTIVE.id].outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        map[ACCOUNT_AUDIT_LOG_ACTIVE.id]
            .collection()
            .coverage
            .reasons(),
        &[CoverageReason::OutOfLicence]
    );
    assert_eq!(
        map[SECRETS_SCANNING_NOT_DISABLED.id].outcome(),
        Outcome::Passed
    );

    // Legacy Pro plan: Netlify DB -> OutOfLicence, NEVER Failed.
    let legacy_fake = FakeNetlify::start().await;
    legacy_fake.set_plan("Legacy Pro", "legacy-pro", &["mem-ana", "mem-ben"]);
    let collected = run_fixture(&legacy_fake, &settings, Some(sample_hr_roster())).await;
    assert_eq!(collected.health.state, HealthState::Verified);
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(
        map[DATABASE_BACKUPS_CURRENT.id].outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        map[DATABASE_BACKUPS_CURRENT.id]
            .collection()
            .coverage
            .reasons(),
        &[CoverageReason::OutOfLicence]
    );
    assert_eq!(
        legacy_fake.hits(&format!("/api/v1/sites/{SITE_APP_ID}/database/snapshots")),
        0
    );
}

#[tokio::test]
async fn audit_log_fails_when_empty_or_stale_on_pro() {
    let fake = FakeNetlify::start().await;
    let settings = full_settings();

    // Empty audit log on Pro -> Failed.
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/audit?page=1&per_page=100"),
        vec![Page::ok(json!([]))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[ACCOUNT_AUDIT_LOG_ACTIVE.id].outcome(),
        Outcome::Failed
    );

    // Stale audit log (15 days old vs max_silent_days = 7) -> Failed; unset max_silent_days -> Passed.
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/audit?page=1&per_page=100"),
        vec![Page::ok(json!([{
            "id": "aud-old",
            "payload": {
                "action": "member invited",
                "log_type": "team",
                "timestamp": (Utc::now() - ChronoDuration::days(15)).to_rfc3339()
            }
        }]))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[ACCOUNT_AUDIT_LOG_ACTIVE.id].outcome(),
        Outcome::Failed
    );

    let mut no_max_silent = settings.clone();
    no_max_silent.remove(ACCOUNT_AUDIT_LOG_ACTIVE.id);
    let collected = run_fixture(&fake, &no_max_silent, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[ACCOUNT_AUDIT_LOG_ACTIVE.id].outcome(),
        Outcome::Passed
    );
}

#[tokio::test]
async fn site_https_and_tls_certificate_rules_catch_failures_and_exclusions() {
    let fake = FakeNetlify::start().await;
    let mut settings = full_settings();

    // Site docs has force_ssl = false -> fails HTTPS until excluded.
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/sites?page=1&per_page=100"),
        vec![Page::ok(json!([
            site_json(
                SITE_APP_ID,
                "northwind-app",
                Some("app.northwind.example"),
                true,
                true,
                None
            ),
            site_json(SITE_DOCS_ID, "northwind-docs", None, true, false, None)
        ]))],
    );
    // Expiring cert (5 days left vs min 14 days).
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/ssl"),
        vec![Page::ok(cert_json(
            "provisioned",
            &["app.northwind.example"],
            5,
        ))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(map[SITE_HTTPS_ENFORCED.id].outcome(), Outcome::Failed);
    assert_eq!(
        map[SITE_TLS_CERTIFICATE_VALID.id].outcome(),
        Outcome::Failed
    );

    // Exclude docs site and clear min_cert_days_remaining -> both pass (5 days left > 0).
    settings.insert(
        SITE_HTTPS_ENFORCED.id.to_owned(),
        Settings::defaults(rules::SITE_HTTPS_PARAMETERS.parameters).with(
            EXCLUDED_SITE_IDS.key,
            EXCLUDED_SITE_IDS.normalized(SettingValue::Names {
                names: vec![SITE_DOCS_ID.to_owned()],
            }),
        ),
    );
    settings.remove(SITE_TLS_CERTIFICATE_VALID.id);
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(map[SITE_HTTPS_ENFORCED.id].outcome(), Outcome::Passed);
    assert_eq!(
        map[SITE_TLS_CERTIFICATE_VALID.id].outcome(),
        Outcome::Passed
    );

    // Cert missing custom domain coverage -> Failed.
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/ssl"),
        vec![Page::ok(cert_json("provisioned", &["other.example"], 60))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[SITE_TLS_CERTIFICATE_VALID.id].outcome(),
        Outcome::Failed
    );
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
async fn database_backups_handles_not_applicable_stale_and_plan_retention_ceiling() {
    let fake = FakeNetlify::start().await;
    let mut settings = full_settings();

    // No site has Netlify DB -> NotApplicable.
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/database/snapshots"),
        vec![Page::status(StatusCode::NOT_FOUND)],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[DATABASE_BACKUPS_CURRENT.id].outcome(),
        Outcome::NotApplicable
    );

    // Stale snapshot (72 hours old vs 1 day limit) -> Failed.
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/database/snapshots"),
        vec![Page::ok(json!({
            "snapshots": [snapshot_json("snap-old", 72, 30)]
        }))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[DATABASE_BACKUPS_CURRENT.id].outcome(),
        Outcome::Failed
    );

    // Current snapshot on Free plan (3d cap) with operator asking for 14d retention -> OutOfLicence.
    fake.set_plan("Free", "free", &["mem-ana"]);
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/database/snapshots"),
        vec![Page::ok(json!({
            "snapshots": [snapshot_json("snap-fresh", 4, 3)]
        }))],
    );
    settings.insert(
        DATABASE_BACKUPS_CURRENT.id.to_owned(),
        Settings::defaults(DATABASE_BACKUPS_PARAMETERS.parameters).with(
            MIN_SNAPSHOT_RETENTION_DAYS.key,
            SettingValue::Days { days: 14 },
        ),
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let db = by_rule(&results)[DATABASE_BACKUPS_CURRENT.id];
    assert_eq!(db.outcome(), Outcome::InsufficientEvidence);
    assert!(
        db.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
}

#[tokio::test]
async fn developer_token_403_degrades_gracefully_and_names_missing_permissions() {
    let fake = FakeNetlify::start().await;
    fake.set_developer_403();
    let settings = full_settings();
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;

    assert!(collected.failure.is_none());
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );

    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);

    // Site HTTPS and TLS checks still pass with Developer token.
    assert_eq!(map[SITE_HTTPS_ENFORCED.id].outcome(), Outcome::Passed);
    assert_eq!(
        map[SITE_TLS_CERTIFICATE_VALID.id].outcome(),
        Outcome::Passed
    );

    // Team Owner endpoints record InsufficientEvidence naming the exact missing permission.
    for (rule_id, expected_perm) in [
        (OWNER_COUNT.id, PERM_MEMBERS_READ),
        (ACCOUNT_AUDIT_LOG_ACTIVE.id, PERM_AUDIT_READ),
        (ENV_SENSITIVE_VARS_MARKED_SECRET.id, PERM_ENV_READ),
    ] {
        let check = map[rule_id];
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{rule_id}");
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission),
            "{rule_id}"
        );
        let text = serde_json::to_string(check.observations()).unwrap();
        assert!(
            text.contains(expected_perm),
            "{rule_id} missing permission label {expected_perm}: {text}"
        );
    }

    let granted: BTreeMap<_, _> = rules::granted(&collected.receipt.inputs)
        .into_iter()
        .collect();
    assert_eq!(granted[PERM_MEMBERS_READ], Some(false));
    assert_eq!(granted[PERM_AUDIT_READ], Some(false));
    assert_eq!(granted[PERM_ENV_READ], Some(false));
    assert_eq!(granted[rules::PERM_SITES_READ], Some(true));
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

#[tokio::test]
async fn pagination_follows_link_next_and_records_pagination_gap_on_page_two_failure() {
    let fake = FakeNetlify::start().await;
    let page2 = fake.link(&format!("/api/v1/{ACCOUNT_SLUG}/sites?page=2&per_page=100"));
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/sites?page=1&per_page=100"),
        vec![
            Page::ok(json!([site_json(
                SITE_APP_ID,
                "northwind-app",
                Some("app.northwind.example"),
                true,
                true,
                None
            )]))
            .header("Link", &format!("<{page2}>; rel=\"next\"")),
        ],
    );
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/sites?page=2&per_page=100"),
        vec![Page::ok(json!([site_json(
            SITE_DOCS_ID,
            "northwind-docs",
            None,
            true,
            true,
            None
        )]))],
    );
    let settings = full_settings();
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    assert_eq!(collected.receipt.inputs.sites.len(), 2);
    assert!(collected.receipt.inputs.sites_error.is_none());

    // Page 2 returns 502 -> PaginationGap, site HTTPS must NOT pass on partial data.
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/sites?page=2&per_page=100"),
        vec![Page::status(StatusCode::BAD_GATEWAY)],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    assert_eq!(
        collected.receipt.inputs.sites_error,
        Some(rules::SourceError::PaginationGap)
    );
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let https = by_rule(&results)[SITE_HTTPS_ENFORCED.id];
    assert_eq!(https.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(https.collection().coverage.state(), CoverageState::Partial);
    assert!(
        https
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::PaginationGap)
    );
}

#[tokio::test]
async fn rate_limit_429_retries_with_retry_after_and_respects_limit() {
    let fake = FakeNetlify::start().await;
    fake.set(
        "/api/v1/accounts?page=1&per_page=100",
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("Retry-After", "0"),
            Page::ok(json!([super::test_support::account_json(
                "Pro",
                "pro",
                &["mem-ana", "mem-ben"]
            )])),
        ],
    );
    let client = Netlify::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = Token::new(TOKEN).unwrap();
    let listing = client.accounts(&token, super::deadline()).await;
    assert!(listing.error.is_none());
    assert_eq!(listing.items.len(), 1);
    assert_eq!(fake.hits("/api/v1/accounts?page=1&per_page=100"), 2);
}

#[test]
fn config_refuses_public_demo_missing_oidc_demo_workspace_and_invalid_slug() {
    let normal = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://localhost:3000", true, true).unwrap();

    // Unconfigured -> Ok(None).
    assert!(
        Config::from_settings(&normal, true, |_| None)
            .unwrap()
            .is_none()
    );

    let valid_env = |key: &str| match key {
        "OPEN_COMPLIANCE_NETLIFY_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG" => Some("northwind-web_1".to_owned()),
        "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE" => Some("/run/secrets/netlify-token".to_owned()),
        _ => None,
    };

    assert!(Config::from_settings(&demo, true, valid_env).is_err());
    assert!(Config::from_settings(&normal, false, valid_env).is_err());
    let loaded = Config::from_settings(&normal, true, valid_env)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.workspace(), "northwind");
    assert_eq!(loaded.target(), "northwind-web_1");
    assert_eq!(loaded.token_file(), "/run/secrets/netlify-token");

    // Demo workspace refused.
    assert!(
        Config::from_settings(&normal, true, |key| match key {
            "OPEN_COMPLIANCE_NETLIFY_WORKSPACE" => Some("demo".to_owned()),
            other => valid_env(other),
        })
        .is_err()
    );

    // Invalid slug with path traversal refused.
    assert!(
        Config::from_settings(&normal, true, |key| match key {
            "OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG" => Some("../evil".to_owned()),
            other => valid_env(other),
        })
        .is_err()
    );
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
    assert!(!is_sensitive_key("SECRETS_SCAN_ENABLED"));
    assert!(!is_sensitive_key("SECRETS_SCAN_SMART_DETECTION_ENABLED"));
    assert!(!is_sensitive_key("NODE_ENV"));

    assert_eq!(
        PlanTier::classify(Some("Free"), Some("free"), None),
        PlanTier::Free
    );
    assert_eq!(
        PlanTier::classify(Some("Starter"), Some("starter"), None),
        PlanTier::LegacyStarter
    );
    assert_eq!(
        PlanTier::classify(Some("Legacy Pro"), Some("legacy-pro"), None),
        PlanTier::LegacyPro
    );
    assert_eq!(
        PlanTier::classify(Some("Pro"), Some("pro"), None),
        PlanTier::Pro
    );
    assert_eq!(
        PlanTier::classify(Some("Enterprise"), Some("enterprise"), None),
        PlanTier::Enterprise
    );

    let now = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    assert_eq!(retry_after("45", now), Some(Duration::from_secs(45)));
    assert_eq!(
        rate_limit_reset(&(now.timestamp() + 30).to_string(), now),
        Some(Duration::from_secs(30))
    );
    assert_eq!(PARAMETERS.len(), JUDGES.len());
    assert_eq!(ALL.len(), 10);
    assert_eq!(rules::CATALOG.len(), 10);
}
