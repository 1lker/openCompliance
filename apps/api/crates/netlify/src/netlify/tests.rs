//! Unit tests for the Netlify connector client, configuration, all ten rules, plan gating,
//! secret exclusion, and offline replay via `Receipt::replay` and `portable::verify_judged`.
//! No test calls Netlify.

use std::{collections::BTreeMap, time::Duration};

use axum::http::{HeaderMap, StatusCode, header};
use chrono::{Duration as ChronoDuration, NaiveDate, TimeZone, Utc};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, portable::digest};
use serde_json::json;
use tokio::time::Instant;

use super::{
    Config, Failure,
    client::{Netlify, Token, next_link, rate_limit_reset, retry_after},
    observe,
    rules::{
        self, ACCOUNT_AUDIT_LOG_ACTIVE, ALL, APPROVED_OWNER_EMAILS, DATABASE_BACKUPS_CURRENT,
        DATABASE_BACKUPS_PARAMETERS, DatabaseRead, ENV_MARKED_SECRET_PARAMETERS,
        ENV_PRODUCTION_ISOLATED_PARAMETERS, ENV_PRODUCTION_SECRETS_ISOLATED,
        ENV_SENSITIVE_VARS_MARKED_SECRET, EXCLUDED_SITE_IDS, JUDGES, LEAVER_GRACE_DAYS,
        LEAVERS_REMOVED, MIN_SNAPSHOT_RETENTION_DAYS, NON_SECRET_KEY_ALLOWLIST, OWNER_COUNT,
        OWNER_COUNT_RANGE, OWNER_ROSTER_APPROVED, PARAMETERS, PERM_AUDIT_READ, PERM_ENV_READ,
        PERM_MEMBERS_READ, PERM_TLS_READ, PlanTier, SECRETS_SCANNING_NOT_DISABLED,
        SITE_HTTPS_ENFORCED, SITE_TLS_CERTIFICATE_VALID, SourceError, domain_covered,
        is_netlify_documented_public_prefix, is_sensitive_key,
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
    hr_roster::{Person, Recorded, Status},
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
        map[OWNER_COUNT.id].collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert!(
        !map[OWNER_COUNT.id]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(
        map[OWNER_COUNT.id].blocking_settings(),
        &[OWNER_COUNT_RANGE.key]
    );
    assert_eq!(
        map[OWNER_ROSTER_APPROVED.id].outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        map[OWNER_ROSTER_APPROVED.id]
            .collection()
            .coverage
            .reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert!(
        !map[OWNER_ROSTER_APPROVED.id]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(
        map[OWNER_ROSTER_APPROVED.id].blocking_settings(),
        &[APPROVED_OWNER_EMAILS.key]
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
    // With grace unset -> InsufficientEvidence with SettingNotSet (never UnconfirmedRoster).
    let mut unset_grace = settings.clone();
    unset_grace.remove(LEAVERS_REMOVED.id);
    let collected = run_fixture(&fake, &unset_grace, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    let leaver_unset = map[LEAVERS_REMOVED.id];
    assert_eq!(leaver_unset.outcome(), Outcome::InsufficientEvidence);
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
async fn leavers_removed_supports_multi_hr_provenance_conflicts_and_all_conflicting_roster() {
    use crate::{connector_contract::Provider, hr_roster::Roster};

    let fake = FakeNetlify::start().await;
    let settings = full_settings();
    let now = Utc::now() - ChronoDuration::hours(1);
    let past = Utc::now().date_naive() - ChronoDuration::days(10);
    let mk_person = |id: &str, status: Status, end: Option<NaiveDate>, email: &str| Person {
        id: id.to_owned(),
        status,
        source_status: format!("{status:?}"),
        start_date: None,
        end_date: end,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    };

    // 1. Two active HR sources (BambooHR + Deel): per-person provenance + active-overrides-leaver -> Pass
    let composed = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("b-ana", Status::Active, None, "ana@northwind.example"),
                    mk_person(
                        "b-gone",
                        Status::Leaver,
                        Some(past),
                        "b-gone@northwind.example",
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("d-ana", Status::Leaver, Some(past), "ana@northwind.example"),
                    mk_person(
                        "d-gone",
                        Status::Leaver,
                        Some(past),
                        "d-gone@northwind.example",
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let collected = run_fixture(&fake, &settings, composed.into_parts().0).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let check = by_rule(&results)[LEAVERS_REMOVED.id];
    assert_eq!(check.outcome(), Outcome::Passed);
    assert!(
        check
            .observations()
            .iter()
            .any(|o| o.key == "roster" && o.detail.contains("BambooHR and Deel"))
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|o| o.detail.contains("b-gone@northwind.example") && o.source.contains("BambooHR"))
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|o| o.detail.contains("d-gone@northwind.example") && o.source.contains("Deel"))
    );

    // 2. Conflicting person between sources emits hr-roster-conflict-0, prevents false Pass ->
    //    InsufficientEvidence, and preserves Failed when a non-conflicting leaver still has access.
    let conflicted = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person(
                        "b-gone",
                        Status::Leaver,
                        Some(past),
                        "b-gone@northwind.example",
                    ),
                    mk_person("b-carol", Status::Active, None, "carol@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-carol",
                    Status::NotStarted,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let collected_conf = run_fixture(&fake, &settings, conflicted.into_parts().0).await;
    let results_conf = rules::results(
        WORKSPACE,
        &collected_conf.receipt.inputs,
        collected_conf.started_at,
    );
    verify_all_portable(&results_conf);
    let check_conf = by_rule(&results_conf)[LEAVERS_REMOVED.id];
    assert_eq!(check_conf.outcome(), Outcome::InsufficientEvidence);
    assert!(
        check_conf.observations().iter().any(
            |o| o.key == "hr-roster-conflict-0" && o.detail.contains("carol@northwind.example")
        )
    );

    let conflicted_fail = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("b-ana", Status::Leaver, Some(past), "ana@northwind.example"),
                    mk_person("b-carol", Status::Active, None, "carol@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-carol",
                    Status::NotStarted,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let collected_fail = run_fixture(&fake, &settings, conflicted_fail.into_parts().0).await;
    let results_fail = rules::results(
        WORKSPACE,
        &collected_fail.receipt.inputs,
        collected_fail.started_at,
    );
    verify_all_portable(&results_fail);
    assert_eq!(
        by_rule(&results_fail)[LEAVERS_REMOVED.id].outcome(),
        Outcome::Failed
    );

    // 3. All-conflicting roster (people.is_empty() && !conflicts.is_empty()) -> InsufficientEvidence
    //    with hr-roster-conflict-0 (not NotApplicable / nobody-left).
    let all_conflicted = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "b-carol",
                    Status::Active,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-carol",
                    Status::NotStarted,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let collected_all = run_fixture(&fake, &settings, all_conflicted.into_parts().0).await;
    let results_all = rules::results(
        WORKSPACE,
        &collected_all.receipt.inputs,
        collected_all.started_at,
    );
    verify_all_portable(&results_all);
    let check_all = by_rule(&results_all)[LEAVERS_REMOVED.id];
    assert_eq!(check_all.outcome(), Outcome::InsufficientEvidence);
    assert!(
        check_all
            .observations()
            .iter()
            .any(|o| o.key == "hr-roster-conflict-0")
    );
    assert!(
        !check_all
            .observations()
            .iter()
            .any(|o| o.key == "summary-nobody-left")
    );

    // 4. Incomplete source in multi-HR composition names the incomplete HR system.
    let partial = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "b-ana",
                    Status::Active,
                    None,
                    "ana@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            false,
            Roster {
                as_of: now,
                complete: false,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let collected_partial = run_fixture(&fake, &settings, partial.into_parts().0).await;
    let results_partial = rules::results(
        WORKSPACE,
        &collected_partial.receipt.inputs,
        collected_partial.started_at,
    );
    verify_all_portable(&results_partial);
    let check_partial = by_rule(&results_partial)[LEAVERS_REMOVED.id];
    assert_eq!(check_partial.outcome(), Outcome::InsufficientEvidence);
    assert!(
        check_partial
            .observations()
            .iter()
            .any(|o| o.key == "evidence-gap-roster"
                && o.detail.contains("BambooHR and Deel")
                && o.detail.contains("Deel"))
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
async fn non_owner_http_200_omitted_shared_env_degrades_all_three_env_rules_and_permissions() {
    let fake = FakeNetlify::start().await;
    fake.set_developer_200_omitted_shared_env();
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
    assert_eq!(
        collected.receipt.replay(),
        Some(collected.receipt.outcomes.clone())
    );
    let map = by_rule(&results);

    // Site HTTPS and TLS checks still pass.
    assert_eq!(map[SITE_HTTPS_ENFORCED.id].outcome(), Outcome::Passed);
    assert_eq!(
        map[SITE_TLS_CERTIFICATE_VALID.id].outcome(),
        Outcome::Passed
    );

    // All three env rules degrade to InsufficientEvidence with MissingPermission naming PERM_ENV_READ.
    for rule_id in [
        ENV_SENSITIVE_VARS_MARKED_SECRET.id,
        ENV_PRODUCTION_SECRETS_ISOLATED.id,
        SECRETS_SCANNING_NOT_DISABLED.id,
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
            text.contains(PERM_ENV_READ),
            "{rule_id} missing {PERM_ENV_READ}: {text}"
        );
    }

    let granted: BTreeMap<_, _> = rules::granted(&collected.receipt.inputs)
        .into_iter()
        .collect();
    assert_eq!(granted[PERM_ENV_READ], Some(false));

    // When GET /api/v1/user fails so Team Owner status cannot be confirmed, all three env rules
    // also degrade to InsufficientEvidence and PERM_ENV_READ is not granted.
    fake.set(
        "/api/v1/user",
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)],
    );
    let unconfirmed = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    assert_eq!(unconfirmed.health.state, HealthState::Degraded);
    let results = rules::results(
        WORKSPACE,
        &unconfirmed.receipt.inputs,
        unconfirmed.started_at,
    );
    verify_all_portable(&results);
    let map = by_rule(&results);
    for rule_id in [
        ENV_SENSITIVE_VARS_MARKED_SECRET.id,
        ENV_PRODUCTION_SECRETS_ISOLATED.id,
        SECRETS_SCANNING_NOT_DISABLED.id,
    ] {
        assert_eq!(
            map[rule_id].outcome(),
            Outcome::InsufficientEvidence,
            "unconfirmed /user {rule_id}"
        );
        assert!(
            map[rule_id]
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission),
            "{rule_id}"
        );
    }
    let granted: BTreeMap<_, _> = rules::granted(&unconfirmed.receipt.inputs)
        .into_iter()
        .collect();
    assert_eq!(granted[PERM_ENV_READ], Some(false));

    // Confirmed site-level failure still fails even when Team Owner status is unconfirmed.
    fake.set_developer_200_omitted_shared_env();
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([env_var_json(
            "STRIPE_API_KEY",
            false,
            &[("production", SECRET_CANARY)]
        )]))],
    );
    let with_finding = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(
        WORKSPACE,
        &with_finding.receipt.inputs,
        with_finding.started_at,
    );
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(
        map[ENV_SENSITIVE_VARS_MARKED_SECRET.id].outcome(),
        Outcome::Failed
    );
    assert_eq!(
        map[SECRETS_SCANNING_NOT_DISABLED.id].outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn tls_certs_accept_issued_ready_fail_expired_any_state_and_insufficient_cases() {
    let fake = FakeNetlify::start().await;
    let settings = full_settings();

    // Active Netlify states `"issued"` and `"ready"` pass.
    for active_state in ["issued", "ready"] {
        fake.set(
            &format!("/api/v1/sites/{SITE_APP_ID}/ssl"),
            vec![Page::ok(cert_json(
                active_state,
                &["app.northwind.example"],
                60,
            ))],
        );
        let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
        let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
        verify_all_portable(&results);
        assert_eq!(
            by_rule(&results)[SITE_TLS_CERTIFICATE_VALID.id].outcome(),
            Outcome::Passed,
            "state {active_state} should pass"
        );
    }

    // Expired certs MUST fail regardless of state (including non-"provisioned" states).
    for state in ["issued", "ready", "pending"] {
        fake.set(
            &format!("/api/v1/sites/{SITE_APP_ID}/ssl"),
            vec![Page::ok(cert_json(state, &["app.northwind.example"], -2))],
        );
        let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
        let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
        verify_all_portable(&results);
        assert_eq!(
            by_rule(&results)[SITE_TLS_CERTIFICATE_VALID.id].outcome(),
            Outcome::Failed,
            "expired cert in state {state} must fail"
        );
    }

    // Soon-expiring cert (+5d vs min_cert_days_remaining=14) in non-"provisioned" state fails.
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/ssl"),
        vec![Page::ok(cert_json(
            "pending",
            &["app.northwind.example"],
            5,
        ))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[SITE_TLS_CERTIFICATE_VALID.id].outcome(),
        Outcome::Failed
    );

    // Unrecognized state with healthy future expiry (+60d) -> InsufficientEvidence.
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/ssl"),
        vec![Page::ok(cert_json(
            "pending",
            &["app.northwind.example"],
            60,
        ))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[SITE_TLS_CERTIFICATE_VALID.id].outcome(),
        Outcome::InsufficientEvidence
    );

    // Missing `expires_at` -> InsufficientEvidence.
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/ssl"),
        vec![Page::ok(json!({
            "state": "provisioned",
            "domains": ["app.northwind.example"],
            "expires_at": null
        }))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[SITE_TLS_CERTIFICATE_VALID.id].outcome(),
        Outcome::InsufficientEvidence
    );

    // HTTP 404 missing cert -> Failed.
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/ssl"),
        vec![Page::status(StatusCode::NOT_FOUND)],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[SITE_TLS_CERTIFICATE_VALID.id].outcome(),
        Outcome::Failed
    );

    // HTTP 403 on SSL endpoint -> InsufficientEvidence naming PERM_TLS_READ.
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/ssl"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let tls = by_rule(&results)[SITE_TLS_CERTIFICATE_VALID.id];
    assert_eq!(tls.outcome(), Outcome::InsufficientEvidence);
    assert!(
        tls.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    assert!(
        serde_json::to_string(tls.observations())
            .unwrap()
            .contains(PERM_TLS_READ)
    );
    let granted: BTreeMap<_, _> = rules::granted(&collected.receipt.inputs)
        .into_iter()
        .collect();
    assert_eq!(granted[PERM_TLS_READ], Some(false));

    // HTTP 500 on SSL endpoint -> InsufficientEvidence (SourceUnavailable).
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/ssl"),
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let tls = by_rule(&results)[SITE_TLS_CERTIFICATE_VALID.id];
    assert_eq!(tls.outcome(), Outcome::InsufficientEvidence);
    assert!(
        tls.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );
}

#[tokio::test]
async fn leavers_emailless_members_duplicate_entries_hr_collisions_and_partial() {
    let fake = FakeNetlify::start().await;
    let settings = full_settings();

    // 316-8(a): Unmatched leaver + active Netlify member lacking email -> InsufficientEvidence
    // with SourceUnavailable (never Passed).
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
        vec![Page::ok(json!([
            member_json("mem-ana", "Ana Lin", "ana@northwind.example", "Owner"),
            { "id": "mem-noemail", "full_name": "Ghost User", "email": null, "role": "Developer" },
            { "id": "mem-blank", "full_name": "Blank User", "email": "   ", "role": "Developer" }
        ]))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let leavers = by_rule(&results)[LEAVERS_REMOVED.id];
    assert_eq!(leavers.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        leavers.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        leavers.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        leavers
            .observations()
            .iter()
            .any(|o| o.key == "evidence-gap-emailless-members")
    );
    let summary = leavers
        .observations()
        .iter()
        .find(|o| o.key == "summary")
        .expect("summary observation must exist");
    assert!(
        summary.detail.contains("Removed: 0.") && summary.detail.contains("Undecided: 1."),
        "summary must count unmatched leavers as undecided when email-less members exist: {}",
        summary.detail
    );
    let cleo_obs = leavers
        .observations()
        .iter()
        .find(|o| o.key == "who-left-1-wkr-cleo")
        .expect("unmatched leaver must use order-1 undecided key");
    assert_eq!(cleo_obs.label, "Undecided");
    assert!(
        cleo_obs.detail.contains("cleo@northwind.example")
            && cleo_obs.detail.contains("no email address"),
        "unexpected per-leaver detail: {}",
        cleo_obs.detail
    );
    assert!(
        !leavers
            .observations()
            .iter()
            .any(|o| o.key == "who-left-3-wkr-cleo")
    );

    // 316-39: Unmatched leaver with email-less member (`order == 1`, Undecided) sorts ahead of
    // a `NotDue` leaver (`order == 2`) and summary counts both accurately.
    let mut mixed_not_due = sample_hr_roster();
    mixed_not_due.roster.people[0].status = Status::Leaver;
    mixed_not_due.roster.people[0].end_date = Some(Utc::now().date_naive());
    let collected = run_fixture(&fake, &settings, Some(mixed_not_due)).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let leavers = by_rule(&results)[LEAVERS_REMOVED.id];
    assert_eq!(leavers.outcome(), Outcome::InsufficientEvidence);
    let summary = leavers
        .observations()
        .iter()
        .find(|o| o.key == "summary")
        .expect("summary observation must exist");
    assert!(
        summary.detail.contains("Removed: 0.")
            && summary.detail.contains("Not due yet: 1.")
            && summary.detail.contains("Undecided: 1."),
        "unexpected summary detail: {}",
        summary.detail
    );
    let undecided_pos = leavers
        .observations()
        .iter()
        .position(|o| o.key == "who-left-1-wkr-cleo" && o.label == "Undecided")
        .expect("undecided leaver observation missing");
    let not_due_pos = leavers
        .observations()
        .iter()
        .position(|o| o.key == "who-left-2-wkr-ana" && o.label == "Not due yet")
        .expect("not-due leaver observation missing");
    assert!(
        undecided_pos < not_due_pos,
        "undecided leaver must sort ahead of not-due leaver"
    );

    // 316-40(a): Zero-leaver HR roster with an email-less Netlify member keeps leavers
    // `NotApplicable` and `Complete` so the whole healthy run stays complete.
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
        vec![Page::ok(json!([
            member_json("mem-ana", "Ana Lin", "ana@northwind.example", "Owner"),
            member_json("mem-ben", "Ben Park", "ben@northwind.example", "Owner"),
            { "id": "mem-noemail", "full_name": "Ghost User", "email": null, "role": "Developer" }
        ]))],
    );
    let mut zero_leavers = sample_hr_roster();
    zero_leavers
        .roster
        .people
        .retain(|person| person.status != Status::Leaver);
    let collected = run_fixture(&fake, &settings, Some(zero_leavers)).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let leavers = by_rule(&results)[LEAVERS_REMOVED.id];
    assert_eq!(leavers.outcome(), Outcome::NotApplicable);
    assert_eq!(
        leavers.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(leavers.collection().coverage.reasons().is_empty());
    assert!(
        results
            .iter()
            .all(|result| result.collection().coverage.state() == CoverageState::Complete),
        "all checks in a healthy zero-leaver run with an email-less member must stay Complete"
    );

    // 316-40(b): When every Netlify member lacks an email (`by_email.is_empty()`), coverage
    // reports `Unknown` (`SourceUnavailable`) rather than `Partial`.
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
        vec![Page::ok(json!([
            { "id": "mem-only-noemail", "full_name": "Ghost User", "email": null, "role": "Developer" }
        ]))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let leavers = by_rule(&results)[LEAVERS_REMOVED.id];
    assert_eq!(leavers.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        leavers.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_eq!(
        leavers.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );

    // 316-8(b): Confirmed matched leaver failure STILL fails even when email-less members exist.
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
        vec![Page::ok(json!([
            member_json("mem-ana", "Ana Lin", "ana@northwind.example", "Owner"),
            member_json("mem-cleo", "Cleo Wu", "cleo@northwind.example", "Developer"),
            { "id": "mem-noemail", "full_name": "Ghost User", "email": null, "role": "Developer" }
        ]))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[LEAVERS_REMOVED.id].outcome(),
        Outcome::Failed
    );

    // 316-9(a): Single HR leaver matching multiple Netlify member entries -> Failed past grace
    // (NOT Ambiguous).
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
        vec![Page::ok(json!([
            member_json("mem-ana", "Ana Lin", "ana@northwind.example", "Owner"),
            member_json(
                "mem-cleo-1",
                "Cleo Wu",
                "cleo@northwind.example",
                "Developer"
            ),
            member_json(
                "mem-cleo-2",
                "Cleo Wu SSO",
                "CLEO@northwind.example",
                "Reviewer"
            )
        ]))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[LEAVERS_REMOVED.id].outcome(),
        Outcome::Failed
    );

    // 316-9(b): HR-side email collision (two HR people share one email) -> Ambiguous / InsufficientEvidence.
    let mut collided_roster = sample_hr_roster();
    collided_roster.roster.people.push(Person {
        id: "wkr-cleo-active".to_owned(),
        status: Status::Active,
        source_status: "ACTIVE".to_owned(),
        start_date: Some(NaiveDate::from_ymd_opt(2025, 1, 1).unwrap()),
        end_date: None,
        work_email: Some("cleo@northwind.example".to_owned()),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Contractor".to_owned()),
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    });
    let collected = run_fixture(&fake, &settings, Some(collided_roster)).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[LEAVERS_REMOVED.id].outcome(),
        Outcome::InsufficientEvidence
    );

    // 316-36(a): Mid-pagination failure on `/members` after page 1 returns members -> Partial coverage.
    let page2 = fake.link(&format!(
        "/api/v1/{ACCOUNT_SLUG}/members?page=2&per_page=100"
    ));
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
        vec![
            Page::ok(json!([member_json(
                "mem-ana",
                "Ana Lin",
                "ana@northwind.example",
                "Owner"
            )]))
            .header("Link", &format!("<{page2}>; rel=\"next\"")),
        ],
    );
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=2&per_page=100"),
        vec![Page::status(StatusCode::BAD_GATEWAY)],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let leavers = by_rule(&results)[LEAVERS_REMOVED.id];
    assert_eq!(leavers.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        leavers.collection().coverage.state(),
        CoverageState::Partial
    );
    assert!(
        leavers
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::PaginationGap)
    );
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
async fn nullable_wire_fields_nonprofit_plan_type_only_account_and_missing_snapshots_wrapper() {
    let fake = FakeNetlify::start().await;
    let settings = full_settings();

    // 316-24: Explicit JSON `null` on all seven optional array/bool fields decodes cleanly without
    // returning `SourceError::InvalidResponse`.
    let null_account = json!({
        "id": ACCOUNT_ID,
        "slug": ACCOUNT_SLUG,
        "name": "Northwind Web",
        "type": "pro",
        "owner_ids": null,
        "roles_allowed": null
    });
    fake.set(
        "/api/v1/accounts?page=1&per_page=100",
        vec![Page::ok(json!([null_account.clone()]))],
    );
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}"),
        vec![Page::ok(null_account)],
    );
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/sites?page=1&per_page=100"),
        vec![Page::ok(json!([{
            "id": SITE_APP_ID,
            "name": "northwind-app",
            "state": "current",
            "custom_domain": "app.northwind.example",
            "domain_aliases": null,
            "ssl": true,
            "force_ssl": true,
            "url": "https://northwind-app.netlify.app",
            "ssl_url": "https://northwind-app.netlify.app",
            "managed_dns": true
        }]))],
    );
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/ssl"),
        vec![Page::ok(json!({
            "state": "provisioned",
            "domains": null,
            "expires_at": (Utc::now() + ChronoDuration::days(60)).to_rfc3339()
        }))],
    );
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?page=1&per_page=100"),
        vec![Page::ok(json!([{
            "key": "PUBLIC_THEME",
            "is_secret": null,
            "scopes": null,
            "values": null
        }]))],
    );
    fake.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([]))],
    );
    // 316-3 list wrapper audit: `{}` missing `"snapshots"` MUST yield `InvalidResponse`.
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/database/snapshots"),
        vec![Page::ok(json!({}))],
    );

    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let inputs = &collected.receipt.inputs;
    assert!(inputs.account_error.is_none());
    assert_eq!(inputs.plan_tier(), PlanTier::Pro); // 316-25: `type`-only payload classified as Pro
    assert!(inputs.sites_error.is_none());
    assert!(inputs.team_env_error.is_none());
    assert_eq!(inputs.team_env.len(), 1);
    assert!(!inputs.team_env[0].is_secret);
    assert!(inputs.team_env[0].scopes.is_empty());
    assert!(matches!(
        inputs.site_databases.get(SITE_APP_ID),
        Some(DatabaseRead::Error {
            error: SourceError::InvalidResponse
        })
    ));
    let results = rules::results(WORKSPACE, inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(map[SITE_HTTPS_ENFORCED.id].outcome(), Outcome::Passed);
    assert_eq!(
        map[DATABASE_BACKUPS_CURRENT.id].outcome(),
        Outcome::InsufficientEvidence
    );

    // 316-25: "Nonprofit" plan MUST NOT classify as Pro (stays Unknown).
    let nonprofit = FakeNetlify::start().await;
    nonprofit.set_plan("Nonprofit", "nonprofit", &["mem-ana", "mem-ben"]);
    nonprofit.set(
        &format!("/api/v1/accounts/{ACCOUNT_ID}/env?site_id={SITE_APP_ID}&page=1&per_page=100"),
        vec![Page::ok(json!([env_var_json(
            "SECRETS_SCAN_SMART_DETECTION_ENABLED",
            false,
            &[("all", "false")]
        )]))],
    );
    let collected = run_fixture(&nonprofit, &settings, Some(sample_hr_roster())).await;
    assert_eq!(collected.receipt.inputs.plan_tier(), PlanTier::Unknown);
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let scan = by_rule(&results)[SECRETS_SCANNING_NOT_DISABLED.id];
    assert_eq!(scan.outcome(), Outcome::InsufficientEvidence);
    assert!(
        scan.observations()
            .iter()
            .any(|o| o.key == "unknown-plan-smart-detection")
    );
}

#[tokio::test]
async fn rate_limit_429_exhaustion_deadline_overflow_missing_headers_and_x_ratelimit_reset() {
    let fake = FakeNetlify::start().await;
    let client = Netlify::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = Token::new(TOKEN).unwrap();

    // (1) Retry exhaustion past BACKOFF_DOUBLINGS.
    fake.set(
        "/api/v1/accounts?page=1&per_page=100",
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS).header("Retry-After", "0")],
    );
    let listing = client.accounts(&token, super::deadline()).await;
    assert_eq!(listing.error, Some(SourceError::RateLimited));
    assert_eq!(
        fake.hits("/api/v1/accounts?page=1&per_page=100"),
        BACKOFF_DOUBLINGS as usize + 2
    );

    // (2) Deadline overflow: Retry-After exceeds remaining deadline -> immediate RateLimited.
    let overflow_fake = FakeNetlify::start().await;
    overflow_fake.set(
        "/api/v1/accounts?page=1&per_page=100",
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS).header("Retry-After", "3600")],
    );
    let overflow_client = Netlify::new(overflow_fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let short_deadline = Instant::now() + Duration::from_secs(5);
    let listing = overflow_client.accounts(&token, short_deadline).await;
    assert_eq!(listing.error, Some(SourceError::RateLimited));
    assert_eq!(
        overflow_fake.hits("/api/v1/accounts?page=1&per_page=100"),
        1
    );

    // (3) Missing wait headers (neither Retry-After nor X-RateLimit-Reset) -> immediate RateLimited.
    let no_hdr_fake = FakeNetlify::start().await;
    no_hdr_fake.set(
        "/api/v1/accounts?page=1&per_page=100",
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
    );
    let no_hdr_client = Netlify::new(no_hdr_fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let listing = no_hdr_client.accounts(&token, super::deadline()).await;
    assert_eq!(listing.error, Some(SourceError::RateLimited));
    assert_eq!(no_hdr_fake.hits("/api/v1/accounts?page=1&per_page=100"), 1);

    // (4) Live X-RateLimit-Reset (without Retry-After): current epoch succeeds on retry;
    // far-future epoch overflows deadline immediately after 1 hit.
    let reset_fake = FakeNetlify::start().await;
    let reset_now = Utc::now().timestamp().to_string();
    reset_fake.set(
        "/api/v1/accounts?page=1&per_page=100",
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("X-RateLimit-Reset", &reset_now),
            Page::ok(json!([super::test_support::account_json(
                "Pro",
                "pro",
                &["mem-ana", "mem-ben"]
            )])),
        ],
    );
    let reset_client = Netlify::new(reset_fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let listing = reset_client.accounts(&token, super::deadline()).await;
    assert!(listing.error.is_none());
    assert_eq!(listing.items.len(), 1);
    assert_eq!(reset_fake.hits("/api/v1/accounts?page=1&per_page=100"), 2);

    let reset_far_fake = FakeNetlify::start().await;
    let reset_far = (Utc::now().timestamp() + 3600).to_string();
    reset_far_fake.set(
        "/api/v1/accounts?page=1&per_page=100",
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS).header("X-RateLimit-Reset", &reset_far)],
    );
    let reset_far_client = Netlify::new(reset_far_fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let listing = reset_far_client
        .accounts(&token, Instant::now() + Duration::from_secs(5))
        .await;
    assert_eq!(listing.error, Some(SourceError::RateLimited));
    assert_eq!(
        reset_far_fake.hits("/api/v1/accounts?page=1&per_page=100"),
        1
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
            .contains(&CoverageReason::SourceUnavailable)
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
async fn database_backups_short_retention_zero_snapshots_and_free_zero_db_not_applicable() {
    let fake = FakeNetlify::start().await;
    let mut settings = full_settings();
    settings.insert(
        DATABASE_BACKUPS_CURRENT.id.to_owned(),
        Settings::defaults(DATABASE_BACKUPS_PARAMETERS.parameters)
            .with(
                super::rules::MAX_SNAPSHOT_AGE_DAYS.key,
                SettingValue::Days { days: 1 },
            )
            .with(
                MIN_SNAPSHOT_RETENTION_DAYS.key,
                SettingValue::Days { days: 14 },
            ),
    );

    // 316-26: Short retention (5d < 14d on Pro plan supporting 30d) -> Failed.
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/database/snapshots"),
        vec![Page::ok(json!({
            "snapshots": [snapshot_json("snap-short", 4, 5)]
        }))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[DATABASE_BACKUPS_CURRENT.id].outcome(),
        Outcome::Failed
    );

    // 316-26: Provisioned DB with zero snapshots -> Failed.
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/database/snapshots"),
        vec![Page::ok(json!({ "snapshots": [] }))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(
        by_rule(&results)[DATABASE_BACKUPS_CURRENT.id].outcome(),
        Outcome::Failed
    );

    // 316-36(b): Free plan (3d cap) with min_snapshot_retention_days=14 and ZERO DB sites ->
    // NotApplicable with Complete coverage (never OutOfLicence / InsufficientEvidence).
    fake.set_plan("Free", "free", &["mem-ana"]);
    fake.set(
        &format!("/api/v1/sites/{SITE_APP_ID}/database/snapshots"),
        vec![Page::status(StatusCode::NOT_FOUND)],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let db = by_rule(&results)[DATABASE_BACKUPS_CURRENT.id];
    assert_eq!(db.outcome(), Outcome::NotApplicable);
    assert_eq!(db.collection().coverage.state(), CoverageState::Complete);
}

#[tokio::test]
async fn owner_count_below_min_mismatch_and_owner_roster_unlisted_ids() {
    let fake = FakeNetlify::start().await;
    let mut settings = full_settings();

    // 316-26: Pro plan with 1 Owner and min=2 -> OWNER_COUNT Failed.
    fake.set_plan("Pro", "pro", &["mem-ana"]);
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
        vec![Page::ok(json!([
            member_json("mem-ana", "Ana Lin", "ana@northwind.example", "Owner"),
            member_json("mem-dev", "Dev Roy", "dev@northwind.example", "Developer")
        ]))],
    );
    settings.insert(
        OWNER_COUNT.id.to_owned(),
        Settings::defaults(rules::OWNER_COUNT_PARAMETERS.parameters).with(
            OWNER_COUNT_RANGE.key,
            SettingValue::Range { min: 2, max: 5 },
        ),
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    assert_eq!(by_rule(&results)[OWNER_COUNT.id].outcome(), Outcome::Failed);

    // 316-26: owner_ids contains an ID not in members ("mem-ghost") while observed Owner count
    // falls within 1..=5 -> OWNER_COUNT InsufficientEvidence (owner_ids_mismatch) and
    // OWNER_ROSTER_APPROVED Failed (unlisted_owner_ids).
    let settings = full_settings();
    fake.set_plan("Pro", "pro", &["mem-ana", "mem-ghost"]);
    fake.set(
        &format!("/api/v1/{ACCOUNT_SLUG}/members?page=1&per_page=100"),
        vec![Page::ok(json!([
            member_json("mem-ana", "Ana Lin", "ana@northwind.example", "Owner"),
            member_json("mem-ben", "Ben Park", "ben@northwind.example", "Owner")
        ]))],
    );
    let collected = run_fixture(&fake, &settings, Some(sample_hr_roster())).await;
    let results = rules::results(WORKSPACE, &collected.receipt.inputs, collected.started_at);
    verify_all_portable(&results);
    let map = by_rule(&results);
    assert_eq!(map[OWNER_COUNT.id].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(map[OWNER_ROSTER_APPROVED.id].outcome(), Outcome::Failed);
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
