//! Unit tests for the Supabase collector, client, config, all 11 rules, plan gating,
//! permissions, rate limits and offline replay. No test calls live Supabase.

use std::{collections::BTreeMap, time::Duration};

use axum::http::StatusCode;
use serde_json::json;

use super::{
    Config, Failure, RunSettings,
    client::{Token, rate_limit_reset, retry_after},
    observe,
    rules::{
        self, ADVISORS_READ, ALL, AUTH_CONFIG_READ, AUTH_MFA_ENABLED, BACKUPS_READ,
        DATABASE_BACKUPS_ENABLED, DATABASE_PITR_ENABLED, INTENTIONALLY_PUBLIC_BUCKETS, JUDGES,
        LEAVER_GRACE_DAYS, MEMBERS_READ, MemberRoleProject, NETWORK_RESTRICTIONS_APPLIED,
        NETWORK_RESTRICTIONS_READ, ORG_ADMINS_MFA, ORG_LEAVERS_REMOVED, ORG_MEMBERS_MFA,
        ORGANIZATION_ADMIN_READ, ORGANIZATION_PROJECTS_READ, Receipt,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS, SECURITY_ADVISOR_NO_CRITICAL_FINDINGS_V1,
        SECURITY_ADVISOR_RLS_PROTECTED, SECURITY_ADVISOR_RLS_PROTECTED_V1, SSL_CONFIG_READ,
        SSL_ENFORCEMENT_ENABLED, STORAGE_BUCKETS_NOT_PUBLIC, STORAGE_READ, SourceError, V1_RULES,
    },
    test_support::{
        BRANCH_PROJECT, FakeSupabase, ORG_SLUG, PROD_PROJECT, Page, TOKEN, auth_config_payload,
        healthy_backups, hr_person, hr_roster_recorded, member_v2, member_v2_custom, project_entry,
        run_settings, token_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, health::HealthState, portable,
    },
    hr_roster::Status as HrStatus,
    test_settings::Value as SettingValue,
};

const WORKSPACE: &str = "northwind";

fn by_rule(results: &[CheckResult]) -> BTreeMap<&'static str, &CheckResult> {
    results
        .iter()
        .map(|result| (result.collection().rule.id, result))
        .collect()
}

fn verify_all_portable(results: &[CheckResult]) {
    assert_eq!(results.len(), ALL.len());
    for result in results {
        let bundle = portable::export(WORKSPACE, result).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let digest = open_compliance_google_workspace::portable::digest(&bytes);
        let verified =
            portable::verify_judged(&bytes[..], &digest, ALL, &JUDGES).unwrap_or_else(|err| {
                panic!(
                    "{} failed portable replay: {err}",
                    result.collection().rule.id
                )
            });
        assert_eq!(verified.outcome, result.outcome());
        assert_eq!(verified.check_id, bundle.check_id);
    }
}

fn default_hr_roster() -> crate::hr_roster::Recorded {
    hr_roster_recorded(
        vec![
            hr_person("w1", HrStatus::Active, None, Some("ana@northwind.example")),
            hr_person("w2", HrStatus::Active, None, Some("ben@northwind.example")),
            hr_person(
                "w3",
                HrStatus::Leaver,
                Some("2025-06-01"),
                Some("cleo@northwind.example"),
            ),
        ],
        true,
    )
}

#[tokio::test]
async fn healthy_pro_org_passes_all_11_rules_replays_offline_and_leaks_no_secrets() {
    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let settings = run_settings(Some(7), Some(vec![]));
    let collected = observe(
        &config,
        Some(default_hr_roster()),
        &settings,
        super::deadline(),
    )
    .await;

    assert!(collected.failure.is_none());
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(fake.non_get_hits(), 0);
    // Preview branch must never be queried.
    assert_eq!(
        fake.hits(&format!(
            "/v1/projects/{BRANCH_PROJECT}/network-restrictions"
        )),
        0
    );
    assert_eq!(
        fake.hits(&format!("/v1/projects/{BRANCH_PROJECT}/storage/buckets")),
        0
    );

    for result in &collected.results {
        assert_eq!(
            result.outcome(),
            Outcome::Passed,
            "{} did not pass: {:?}",
            result.collection().rule.id,
            result.observations()
        );
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );
    }

    let granted = rules::granted(&collected.receipt.inputs);
    assert!(granted.iter().all(|(_, state)| *state == Some(true)));

    // Offline replay via Receipt::replay reproduces exact CheckResults and check IDs.
    let stored_json = serde_json::to_string(&collected.receipt).unwrap();
    let roundtrip: Receipt = serde_json::from_str(&stored_json).unwrap();
    let replayed = roundtrip.replay(WORKSPACE).expect("receipt must replay");
    assert_eq!(replayed.len(), collected.results.len());
    for (orig, rep) in collected.results.iter().zip(&replayed) {
        assert_eq!(orig.outcome(), rep.outcome());
        assert_eq!(orig.collection(), rep.collection());
        assert_eq!(orig.observations(), rep.observations());
        let orig_bundle = portable::export(WORKSPACE, orig).unwrap();
        let rep_bundle = portable::export(WORKSPACE, rep).unwrap();
        assert_eq!(orig_bundle.check_id, rep_bundle.check_id);
    }

    // Portable verification across all 11 rules (judged + non-judged).
    verify_all_portable(&collected.results);

    // No token or auth config secrets anywhere in receipt or exports.
    for secret in [
        TOKEN,
        "must-never-be-read-jwt-secret",
        "must-never-be-read-smtp-pass",
    ] {
        assert!(!stored_json.contains(secret), "receipt leaked {secret}");
        for result in &collected.results {
            let exported =
                serde_json::to_string(&portable::export(WORKSPACE, result).unwrap()).unwrap();
            assert!(!exported.contains(secret), "export leaked {secret}");
        }
    }

    // Unknown receipt version refuses replay.
    let mut unknown = roundtrip.clone();
    unknown.collector_version = "supabase-collector@0".to_owned();
    assert!(unknown.replay(WORKSPACE).is_none());
}

#[tokio::test]
async fn org_mfa_checks_enforce_mfa_for_sso_admins_support_v1_fallback_and_catch_pagination_gaps() {
    // 1) SSO Owner with mfa_enabled: false must FAIL (6 Dec PO decision).
    let fake = FakeSupabase::start().await;
    fake.set(
        &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"),
        vec![Page::ok(json!({
            "data": [
                member_v2(
                    "usr-sso-owner",
                    "sso-owner@northwind.example",
                    Some(false),
                    true,
                    &["Owner"],
                ),
                member_v2("usr-dev", "dev@northwind.example", Some(true), false, &["developer"]),
            ],
            "links": { "next": null }
        }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let map = by_rule(&collected.results);
    assert_eq!(map[ORG_ADMINS_MFA.id].outcome(), Outcome::Failed);
    assert_eq!(map[ORG_MEMBERS_MFA.id].outcome(), Outcome::Failed);
    verify_all_portable(&collected.results);

    // 2) V2 returns 404 -> falls back cleanly to V1 unpaginated array.
    let fake_v1 = FakeSupabase::start().await;
    fake_v1.remove(&format!(
        "/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"
    ));
    fake_v1.set(
        &format!("/v1/organizations/{ORG_SLUG}/members"),
        vec![Page::ok(json!([
            {
                "user_id": "usr-v1-owner",
                "user_name": "ana",
                "email": "ana@northwind.example",
                "role_name": "Owner",
                "mfa_enabled": true
            },
            {
                "user_id": "usr-v1-dev",
                "user_name": "ben",
                "email": "ben@northwind.example",
                "role_name": "Developer",
                "mfa_enabled": false
            }
        ]))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake_v1.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let map = by_rule(&collected.results);
    assert_eq!(map[ORG_ADMINS_MFA.id].outcome(), Outcome::Passed);
    assert_eq!(map[ORG_MEMBERS_MFA.id].outcome(), Outcome::Failed);
    verify_all_portable(&collected.results);

    // 3) V2 pagination fails on page 2 -> PaginationGap -> InsufficientEvidence (never passes!).
    let fake_gap = FakeSupabase::start().await;
    fake_gap.set(
        &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"),
        vec![Page::ok(json!({
            "data": [
                member_v2("usr-ana", "ana@northwind.example", Some(true), false, &["owner"]),
            ],
            "links": {
                "next": fake_gap.link(&format!(
                    "/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100&page%5Bafter%5D=c2"
                ))
            }
        }))],
    );
    fake_gap.set(
        &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100&page%5Bafter%5D=c2"),
        vec![Page::status(StatusCode::BAD_GATEWAY)],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake_gap.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        collected.receipt.inputs.members_error,
        Some(SourceError::PaginationGap)
    );
    let map = by_rule(&collected.results);
    assert_eq!(
        map[ORG_ADMINS_MFA.id].outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        map[ORG_ADMINS_MFA.id].collection().coverage.reasons(),
        &[CoverageReason::PaginationGap]
    );
    assert_eq!(
        map[ORG_MEMBERS_MFA.id].outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    verify_all_portable(&collected.results);

    // 4) Cross-origin links.next is refused and never followed.
    let fake_xorigin = FakeSupabase::start().await;
    fake_xorigin.set(
        &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"),
        vec![Page::ok(json!({
            "data": [
                member_v2("usr-ana", "ana@northwind.example", Some(true), false, &["owner"]),
            ],
            "links": { "next": "https://evil.example/steal-token" }
        }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake_xorigin.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        collected.receipt.inputs.members_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        by_rule(&collected.results)[ORG_ADMINS_MFA.id].outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn leavers_check_handles_duplicate_sso_accounts_ambiguous_hr_and_unset_grace_days() {
    // 1) Duplicate SSO + non-SSO accounts in Supabase sharing a leaver's email -> Failed!
    let fake = FakeSupabase::start().await;
    fake.set(
        &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"),
        vec![Page::ok(json!({
            "data": [
                member_v2("usr-ana", "ana@northwind.example", Some(true), false, &["owner"]),
                member_v2(
                    "usr-cleo-local",
                    "cleo@northwind.example",
                    Some(true),
                    false,
                    &["developer"],
                ),
                member_v2(
                    "usr-cleo-sso",
                    "CLEO@northwind.example",
                    Some(true),
                    true,
                    &["developer"],
                ),
            ],
            "links": { "next": null }
        }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let roster = default_hr_roster();

    // Unset grace days -> InsufficientEvidence.
    let unset = observe(
        &config,
        Some(roster.clone()),
        &RunSettings::defaults(),
        super::deadline(),
    )
    .await;
    let leaver_unset = by_rule(&unset.results)[ORG_LEAVERS_REMOVED.id];
    assert_eq!(leaver_unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        leaver_unset.collection().coverage.reasons(),
        &[CoverageReason::SettingNotSet]
    );
    assert_eq!(leaver_unset.blocking_settings(), &[LEAVER_GRACE_DAYS.key]);
    verify_all_portable(&unset.results);

    // Grace days = 7 -> Failed, mentioning BOTH Supabase accounts!
    let failed = observe(
        &config,
        Some(roster),
        &run_settings(Some(7), None),
        super::deadline(),
    )
    .await;
    let leaver_failed = by_rule(&failed.results)[ORG_LEAVERS_REMOVED.id];
    assert_eq!(leaver_failed.outcome(), Outcome::Failed);
    let obs_text = serde_json::to_string(leaver_failed.observations()).unwrap();
    assert!(obs_text.contains("usr-cleo-local"));
    assert!(obs_text.contains("usr-cleo-sso"));
    verify_all_portable(&failed.results);

    // 2) Two distinct HR people sharing one email -> Ambiguous -> InsufficientEvidence.
    let ambiguous_roster = hr_roster_recorded(
        vec![
            hr_person(
                "w3",
                HrStatus::Leaver,
                Some("2025-06-01"),
                Some("dup@northwind.example"),
            ),
            hr_person("w4", HrStatus::Active, None, Some("DUP@northwind.example")),
        ],
        true,
    );
    let ambiguous = observe(
        &config,
        Some(ambiguous_roster),
        &run_settings(Some(7), None),
        super::deadline(),
    )
    .await;
    assert_eq!(
        by_rule(&ambiguous.results)[ORG_LEAVERS_REMOVED.id].outcome(),
        Outcome::InsufficientEvidence
    );
    verify_all_portable(&ambiguous.results);

    // 3) No HR roster or incomplete HR roster -> InsufficientEvidence.
    let no_roster = observe(
        &config,
        None,
        &run_settings(Some(7), None),
        super::deadline(),
    )
    .await;
    assert_eq!(
        by_rule(&no_roster.results)[ORG_LEAVERS_REMOVED.id].outcome(),
        Outcome::InsufficientEvidence
    );
    verify_all_portable(&no_roster.results);

    let incomplete_roster = hr_roster_recorded(vec![], false);
    let incomplete = observe(
        &config,
        Some(incomplete_roster),
        &run_settings(Some(7), None),
        super::deadline(),
    )
    .await;
    assert_eq!(
        by_rule(&incomplete.results)[ORG_LEAVERS_REMOVED.id].outcome(),
        Outcome::InsufficientEvidence
    );
    verify_all_portable(&incomplete.results);
}

#[tokio::test]
async fn leavers_check_supports_multi_hr_provenance_conflicts_and_all_conflicting_roster() {
    use chrono::Utc;

    use crate::{
        connector_contract::Provider,
        hr_roster::{self, Roster},
    };

    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let now = Utc::now();

    // 1. Two active HR sources (BambooHR + Deel): per-person provenance + active-overrides-leaver -> Pass
    let composed = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    hr_person(
                        "b-ana",
                        HrStatus::Active,
                        None,
                        Some("ana@northwind.example"),
                    ),
                    hr_person(
                        "b-gone",
                        HrStatus::Leaver,
                        Some("2025-01-10"),
                        Some("b-gone@northwind.example"),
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
                    hr_person(
                        "d-ana",
                        HrStatus::Leaver,
                        Some("2025-01-10"),
                        Some("ana@northwind.example"),
                    ),
                    hr_person(
                        "d-gone",
                        HrStatus::Leaver,
                        Some("2025-01-10"),
                        Some("d-gone@northwind.example"),
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let collected = observe(
        &config,
        composed.into_parts().0,
        &run_settings(Some(7), None),
        super::deadline(),
    )
    .await;
    let check = by_rule(&collected.results)[ORG_LEAVERS_REMOVED.id];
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
    verify_all_portable(&collected.results);

    // 2. Conflicting person between sources emits hr-roster-conflict-0, prevents false Pass ->
    //    InsufficientEvidence, and preserves Failed when a non-conflicting leaver still holds access.
    let conflicted = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    hr_person(
                        "b-gone",
                        HrStatus::Leaver,
                        Some("2025-01-10"),
                        Some("b-gone@northwind.example"),
                    ),
                    hr_person(
                        "b-carol",
                        HrStatus::Active,
                        None,
                        Some("carol@northwind.example"),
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
                people: vec![hr_person(
                    "d-carol",
                    HrStatus::NotStarted,
                    None,
                    Some("carol@northwind.example"),
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let conf_run = observe(
        &config,
        conflicted.into_parts().0,
        &run_settings(Some(7), None),
        super::deadline(),
    )
    .await;
    let conf_check = by_rule(&conf_run.results)[ORG_LEAVERS_REMOVED.id];
    assert_eq!(conf_check.outcome(), Outcome::InsufficientEvidence);
    assert!(
        conf_check.observations().iter().any(
            |o| o.key == "hr-roster-conflict-0" && o.detail.contains("carol@northwind.example")
        )
    );
    verify_all_portable(&conf_run.results);

    let conflicted_fail = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    hr_person(
                        "b-ana",
                        HrStatus::Leaver,
                        Some("2025-01-10"),
                        Some("ana@northwind.example"),
                    ),
                    hr_person(
                        "b-carol",
                        HrStatus::Active,
                        None,
                        Some("carol@northwind.example"),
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
                people: vec![hr_person(
                    "d-carol",
                    HrStatus::NotStarted,
                    None,
                    Some("carol@northwind.example"),
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let fail_run = observe(
        &config,
        conflicted_fail.into_parts().0,
        &run_settings(Some(7), None),
        super::deadline(),
    )
    .await;
    assert_eq!(
        by_rule(&fail_run.results)[ORG_LEAVERS_REMOVED.id].outcome(),
        Outcome::Failed
    );
    verify_all_portable(&fail_run.results);

    // 3. All-conflicting roster (people.is_empty() && !conflicts.is_empty()) -> InsufficientEvidence
    //    with hr-roster-conflict-0 (not NotApplicable / nobody-left).
    let all_conflicted = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![hr_person(
                    "b-carol",
                    HrStatus::Active,
                    None,
                    Some("carol@northwind.example"),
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
                people: vec![hr_person(
                    "d-carol",
                    HrStatus::NotStarted,
                    None,
                    Some("carol@northwind.example"),
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let all_run = observe(
        &config,
        all_conflicted.into_parts().0,
        &run_settings(Some(7), None),
        super::deadline(),
    )
    .await;
    let all_check = by_rule(&all_run.results)[ORG_LEAVERS_REMOVED.id];
    assert_eq!(all_check.outcome(), Outcome::InsufficientEvidence);
    assert!(
        all_check
            .observations()
            .iter()
            .any(|o| o.key == "hr-roster-conflict-0")
    );
    assert!(
        !all_check
            .observations()
            .iter()
            .any(|o| o.key == "summary-nobody-left")
    );
    verify_all_portable(&all_run.results);

    // 4. Incomplete source in multi-HR composition names the incomplete HR system.
    let partial = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![hr_person(
                    "b-ana",
                    HrStatus::Active,
                    None,
                    Some("ana@northwind.example"),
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
    let partial_run = observe(
        &config,
        partial.into_parts().0,
        &run_settings(Some(7), None),
        super::deadline(),
    )
    .await;
    let partial_check = by_rule(&partial_run.results)[ORG_LEAVERS_REMOVED.id];
    assert_eq!(partial_check.outcome(), Outcome::InsufficientEvidence);
    assert!(
        partial_check
            .observations()
            .iter()
            .any(|o| o.key == "gap-roster"
                && o.detail.contains("BambooHR and Deel")
                && o.detail.contains("Deel"))
    );
    verify_all_portable(&partial_run.results);
}

#[tokio::test]
async fn free_plan_gates_produce_insufficient_evidence_out_of_licence_and_never_fail() {
    let fake = FakeSupabase::start().await;
    fake.seed_free_plan();
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let collected = observe(
        &config,
        Some(default_hr_roster()),
        &run_settings(Some(7), Some(vec![])),
        super::deadline(),
    )
    .await;

    // Plan gating must NOT degrade connection health!
    assert_eq!(collected.health.state, HealthState::Verified);
    let map = by_rule(&collected.results);
    for rule_id in [
        NETWORK_RESTRICTIONS_APPLIED.id,
        SSL_ENFORCEMENT_ENABLED.id,
        DATABASE_BACKUPS_ENABLED.id,
        DATABASE_PITR_ENABLED.id,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id,
    ] {
        let check = map[rule_id];
        assert_eq!(
            check.outcome(),
            Outcome::InsufficientEvidence,
            "{rule_id} must be InsufficientEvidence on Free plan, never Failed"
        );
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::OutOfLicence),
            "{rule_id} must report OutOfLicence: {:?}",
            check.collection().coverage.reasons()
        );
    }
    // Non-plan-gated checks still pass on Free plan!
    assert_eq!(map[ORG_ADMINS_MFA.id].outcome(), Outcome::Passed);
    assert_eq!(map[ORG_MEMBERS_MFA.id].outcome(), Outcome::Passed);
    assert_eq!(
        map[SECURITY_ADVISOR_RLS_PROTECTED.id].outcome(),
        Outcome::Passed
    );
    assert_eq!(
        map[STORAGE_BUCKETS_NOT_PUBLIC.id].outcome(),
        Outcome::Passed
    );
    assert_eq!(map[AUTH_MFA_ENABLED.id].outcome(), Outcome::Passed);
    verify_all_portable(&collected.results);
}

#[tokio::test]
async fn project_level_checks_evaluate_failures_and_edge_cases() {
    let fake = FakeSupabase::start().await;

    // 1) Network restrictions empty CIDRs + applied = PASS (restrict-all-access mode).
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
        vec![Page::ok(json!({
            "entitlement": "allowed",
            "status": "applied",
            "config": { "dbAllowedCidrs": [], "dbAllowedCidrsV6": [] }
        }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&collected.results)[NETWORK_RESTRICTIONS_APPLIED.id].outcome(),
        Outcome::Passed
    );

    // 2) Network restrictions 0.0.0.0/0, SSL disabled, daily backups failed, RLS ERROR lint,
    //    public bucket unapproved, Auth MFA disabled -> all FAIL.
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
        vec![Page::ok(json!({
            "entitlement": "allowed",
            "status": "applied",
            "config": { "dbAllowedCidrs": ["0.0.0.0/0"], "dbAllowedCidrsV6": [] }
        }))],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/ssl-enforcement"),
        vec![Page::ok(json!({
            "currentConfig": { "database": false },
            "appliedSuccessfully": true
        }))],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/database/backups"),
        vec![Page::ok(json!({
            "region": "us-east-1",
            "walg_enabled": false,
            "pitr_enabled": false,
            "physical_backup_data": null,
            "backups": [
                { "id": 1, "status": "COMPLETED", "inserted_at": "2026-12-05T03:00:00Z" },
                { "id": 2, "status": "FAILED", "inserted_at": "2026-12-06T03:00:00Z" }
            ]
        }))],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({
            "lints": [
                {
                    "name": "rls_disabled_in_public",
                    "title": "RLS Disabled in Public",
                    "level": "ERROR",
                    "categories": ["SECURITY"],
                    "metadata": { "schema": "public", "name": "customers" }
                },
                {
                    "name": "future_unknown_lint_2027",
                    "title": "Future Lint",
                    "level": "WARN",
                    "categories": ["SECURITY"]
                }
            ]
        }))],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/storage/buckets"),
        vec![Page::ok(json!([
            { "id": "avatars", "name": "avatars", "public": true }
        ]))],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/config/auth"),
        vec![Page::ok(auth_config_payload(false, false, 10))],
    );

    // With intentionally_public_buckets unset -> storage check is InsufficientEvidence.
    let unset = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let map = by_rule(&unset.results);
    assert_eq!(
        map[NETWORK_RESTRICTIONS_APPLIED.id].outcome(),
        Outcome::Failed
    );
    assert_eq!(map[SSL_ENFORCEMENT_ENABLED.id].outcome(), Outcome::Failed);
    assert_eq!(map[DATABASE_BACKUPS_ENABLED.id].outcome(), Outcome::Failed);
    assert_eq!(
        map[DATABASE_PITR_ENABLED.id].outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        map[DATABASE_PITR_ENABLED.id]
            .collection()
            .coverage
            .reasons(),
        &[CoverageReason::OutOfLicence]
    );
    assert_eq!(
        map[SECURITY_ADVISOR_RLS_PROTECTED.id].outcome(),
        Outcome::Failed
    );
    assert_eq!(
        map[SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id].outcome(),
        Outcome::Failed
    );
    assert_eq!(
        map[STORAGE_BUCKETS_NOT_PUBLIC.id].outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(map[AUTH_MFA_ENABLED.id].outcome(), Outcome::Failed);
    verify_all_portable(&unset.results);

    // With intentionally_public_buckets confirmed none -> storage check FAILS.
    let none_approved = observe(
        &config,
        None,
        &run_settings(None, Some(vec![])),
        super::deadline(),
    )
    .await;
    assert_eq!(
        by_rule(&none_approved.results)[STORAGE_BUCKETS_NOT_PUBLIC.id].outcome(),
        Outcome::Failed
    );
    verify_all_portable(&none_approved.results);

    // With intentionally_public_buckets approving prod project/avatars -> storage check PASSES!
    let approved = observe(
        &config,
        None,
        &run_settings(None, Some(vec!["PROJ-PROD-01/Avatars"])),
        super::deadline(),
    )
    .await;
    assert_eq!(
        by_rule(&approved.results)[STORAGE_BUCKETS_NOT_PUBLIC.id].outcome(),
        Outcome::Passed
    );
    verify_all_portable(&approved.results);

    // 3) Daily backups healthy on Pro without PITR -> backups PASS, PITR OutOfLicence!
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/database/backups"),
        vec![Page::ok(healthy_backups(false))],
    );
    let daily_only = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let map = by_rule(&daily_only.results);
    assert_eq!(map[DATABASE_BACKUPS_ENABLED.id].outcome(), Outcome::Passed);
    assert_eq!(
        map[DATABASE_PITR_ENABLED.id].outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        map[DATABASE_PITR_ENABLED.id]
            .collection()
            .coverage
            .reasons(),
        &[CoverageReason::OutOfLicence]
    );
    verify_all_portable(&daily_only.results);
}

#[tokio::test]
async fn permissions_revoked_token_unreadable_file_and_rate_limits_classify_accurately() {
    // 1) Missing specific permissions (HTTP 403) name the exact FGA permission in observations.
    let fake = FakeSupabase::start().await;
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/storage/buckets"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/config/auth"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert!(collected.failure.is_none());
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        collected.receipt.inputs.missing_permissions,
        vec![
            ADVISORS_READ.to_owned(),
            AUTH_CONFIG_READ.to_owned(),
            STORAGE_READ.to_owned()
        ]
    );
    let granted: BTreeMap<&str, Option<bool>> = rules::granted(&collected.receipt.inputs)
        .into_iter()
        .collect();
    assert_eq!(granted[ADVISORS_READ], Some(false));
    assert_eq!(granted[STORAGE_READ], Some(false));
    assert_eq!(granted[AUTH_CONFIG_READ], Some(false));
    assert_eq!(granted[MEMBERS_READ], Some(true));

    let map = by_rule(&collected.results);
    for (rule_id, perm) in [
        (SECURITY_ADVISOR_RLS_PROTECTED.id, ADVISORS_READ),
        (STORAGE_BUCKETS_NOT_PUBLIC.id, STORAGE_READ),
        (AUTH_MFA_ENABLED.id, AUTH_CONFIG_READ),
    ] {
        let check = map[rule_id];
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission]
        );
        let text = serde_json::to_string(check.observations()).unwrap();
        assert!(text.contains(perm), "{rule_id} must name {perm}: {text}");
    }
    verify_all_portable(&collected.results);

    // 2) HTTP 401 -> TokenRefused (NOT PermissionDenied), health Revoked, skips project calls.
    let fake_revoked = FakeSupabase::start().await;
    fake_revoked.revoke();
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake_revoked.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(collected.failure, Some(Failure::TokenRefused));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(
        fake_revoked.hits(&format!("/v1/projects/{PROD_PROJECT}/config/auth")),
        0
    );
    verify_all_portable(&collected.results);

    // 3) Missing token file -> TokenUnreadable, zero HTTP calls.
    let fake_uncalled = FakeSupabase::start().await;
    let dir = tempfile::tempdir().unwrap();
    let config = Config::fixture(
        WORKSPACE,
        ORG_SLUG,
        fake_uncalled.origin.clone(),
        dir.path().join("missing-token"),
    );
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(collected.failure, Some(Failure::TokenUnreadable));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(
        fake_uncalled.hits(&format!("/v1/organizations/{ORG_SLUG}")),
        0
    );

    // 4) HTTP 429 with Retry-After: 0 retries and succeeds; without header stops as RateLimited.
    let fake_429 = FakeSupabase::start().await;
    fake_429.set(
        &format!("/v1/projects/{PROD_PROJECT}/config/auth"),
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
            Page::ok(auth_config_payload(true, true, 10)),
        ],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        ORG_SLUG,
        fake_429.origin.clone(),
        file,
        Duration::from_millis(1),
    );
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&collected.results)[AUTH_MFA_ENABLED.id].outcome(),
        Outcome::Passed
    );
    assert_eq!(
        fake_429.hits(&format!("/v1/projects/{PROD_PROJECT}/config/auth")),
        2
    );

    fake_429.set(
        &format!("/v1/projects/{PROD_PROJECT}/config/auth"),
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
    );
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let auth_check = by_rule(&collected.results)[AUTH_MFA_ENABLED.id];
    assert_eq!(auth_check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        auth_check.collection().coverage.reasons(),
        &[CoverageReason::RateLimit]
    );
}

#[tokio::test]
async fn projects_offset_pagination_and_tampered_judged_settings_are_enforced() {
    let fake = FakeSupabase::start().await;
    fake.set(
        &format!("/v1/organizations/{ORG_SLUG}/projects?offset=0&limit=100"),
        vec![Page::ok(json!({
            "projects": [project_entry(PROD_PROJECT, "Production", "ACTIVE_HEALTHY", false)],
            "pagination": { "count": 2, "limit": 100, "offset": 0 }
        }))],
    );
    fake.set(
        &format!("/v1/organizations/{ORG_SLUG}/projects?offset=1&limit=100"),
        vec![Page::ok(json!({
            "projects": [project_entry(BRANCH_PROJECT, "Preview", "ACTIVE_HEALTHY", true)],
            "pagination": { "count": 2, "limit": 100, "offset": 1 }
        }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let collected = observe(
        &config,
        Some(default_hr_roster()),
        &run_settings(Some(7), Some(vec!["proj-prod-01/public-assets"])),
        super::deadline(),
    )
    .await;
    assert!(collected.receipt.inputs.projects_error.is_none());
    assert_eq!(collected.receipt.inputs.projects.len(), 2);
    verify_all_portable(&collected.results);

    // Tampering with recorded judged settings must fail portable::verify_judged!
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/storage/buckets"),
        vec![Page::ok(json!([
            { "id": "public-assets", "name": "public-assets", "public": true }
        ]))],
    );
    let collected = observe(
        &config,
        Some(default_hr_roster()),
        &run_settings(Some(7), Some(vec!["proj-prod-01/public-assets"])),
        super::deadline(),
    )
    .await;
    let storage_result = by_rule(&collected.results)[STORAGE_BUCKETS_NOT_PUBLIC.id];
    assert_eq!(storage_result.outcome(), Outcome::Passed);
    let mut tampered = portable::export(WORKSPACE, storage_result).unwrap();
    // Change recorded setting to "none" while leaving outcome as "passed", re-addressing check_id.
    tampered.record["settings"][0] = json!({
        "key": INTENTIONALLY_PUBLIC_BUCKETS.key,
        "label": INTENTIONALLY_PUBLIC_BUCKETS.label,
        "state": "none"
    });
    let mut canonical = tampered.record.clone();
    canonical.sort_all_objects();
    let digest = open_compliance_google_workspace::portable::digest(
        &serde_json::to_vec(&canonical).unwrap(),
    );
    let hex = digest.strip_prefix("sha256:").unwrap();
    tampered.check_id = format!("{}-{hex}", STORAGE_BUCKETS_NOT_PUBLIC.check_prefix);
    assert!(tampered.replay_judged(ALL, &JUDGES).is_err());
}

fn env_reader(values: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let entries: Vec<(String, String)> = values
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key| {
        entries
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
    }
}

#[test]
fn config_validates_env_vars_refuses_demo_and_unshared_oidc_and_hides_secrets() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let valid = [
        ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
        ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
        (
            "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE",
            "/run/secrets/supabase-pat",
        ),
    ];

    assert!(
        Config::from_settings(&policy, true, env_reader(&[]))
            .unwrap()
            .is_none()
    );
    let config = Config::from_settings(&policy, true, env_reader(&valid))
        .unwrap()
        .unwrap();
    assert_eq!(config.workspace(), "northwind");
    assert_eq!(config.target(), "northwind-org");
    assert_eq!(config.token_file(), "/run/secrets/supabase-pat");

    // Debug never leaks token file path.
    let debug = format!("{config:?}");
    assert!(!debug.contains("/run/secrets"));
    assert!(debug.contains("northwind-org"));

    // Token Debug prints Token(..) and never prints raw secret.
    let token = Token::new(TOKEN).unwrap();
    assert_eq!(format!("{token:?}"), "Token(..)");
    assert!(!format!("{token:?}").contains(TOKEN));
    assert!(Token::new("   ").is_none());

    // Refuses !shared_oidc and public_demo and demo workspace and bad org slug.
    assert!(Config::from_settings(&policy, false, env_reader(&valid)).is_err());
    let demo = AccessPolicy::new("http://localhost:3000", true, true).unwrap();
    assert!(Config::from_settings(&demo, true, env_reader(&valid)).is_err());
    assert!(
        Config::from_settings(
            &policy,
            true,
            env_reader(&[
                ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "demo"),
                ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", "northwind-org"),
                ("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE", "/run/secrets/pat"),
            ])
        )
        .is_err()
    );
    for bad_slug in ["", "../escape", "bad/slug", "has space", &"a".repeat(129)] {
        assert!(
            Config::from_settings(
                &policy,
                true,
                env_reader(&[
                    ("OPEN_COMPLIANCE_SUPABASE_WORKSPACE", "northwind"),
                    ("OPEN_COMPLIANCE_SUPABASE_ORG_SLUG", bad_slug),
                    ("OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE", "/run/secrets/pat"),
                ])
            )
            .is_err(),
            "slug {bad_slug:?} must be refused"
        );
    }

    // Parameter validation & normalization.
    assert!(LEAVER_GRACE_DAYS.default.is_none());
    assert!(INTENTIONALLY_PUBLIC_BUCKETS.default.is_none());
    assert!(INTENTIONALLY_PUBLIC_BUCKETS.accepts(&SettingValue::Names {
        names: vec!["proj-1/avatars".into(), "public-assets".into()]
    }));
    assert!(!INTENTIONALLY_PUBLIC_BUCKETS.accepts(&SettingValue::Names {
        names: vec!["../escape".into()]
    }));
    assert!(!INTENTIONALLY_PUBLIC_BUCKETS.accepts(&SettingValue::Names {
        names: vec!["a/b/c".into()]
    }));
    assert_eq!(
        INTENTIONALLY_PUBLIC_BUCKETS.normalized(SettingValue::Names {
            names: vec![
                " Proj-1/Avatars ".into(),
                "proj-1/avatars".into(),
                "Assets".into(),
            ]
        }),
        SettingValue::Names {
            names: vec!["assets".into(), "proj-1/avatars".into()]
        }
    );

    // Retry-After and X-RateLimit-Reset parse delay-seconds, Unix epochs and HTTP dates cleanly.
    let now = chrono::Utc::now();
    assert_eq!(retry_after("15", now), Some(Duration::from_secs(15)));
    assert_eq!(retry_after("invalid", now), None);
    let future_epoch = (now.timestamp() + 30).to_string();
    let reset_wait = rate_limit_reset(&future_epoch, now).unwrap();
    assert!(reset_wait <= Duration::from_secs(30) && reset_wait >= Duration::from_secs(28));
    assert_eq!(rate_limit_reset("10", now), Some(Duration::from_secs(10)));

    // Check every constant permission is declared in PERMISSIONS and covered by rules.
    assert_eq!(rules::PERMISSIONS.len(), 9);
    assert_eq!(rules::CATALOG.len(), 11);
    assert!(rules::PERMISSIONS.contains(&ORGANIZATION_ADMIN_READ));
    assert!(!rules::PERMISSIONS.contains(&"organizations_read"));
    assert!(rules::PERMISSIONS.contains(&ORGANIZATION_PROJECTS_READ));
    assert!(rules::PERMISSIONS.contains(&BACKUPS_READ));
    assert!(
        DATABASE_BACKUPS_ENABLED
            .permissions
            .contains(&ORGANIZATION_ADMIN_READ)
    );
    assert!(
        DATABASE_PITR_ENABLED
            .permissions
            .contains(&ORGANIZATION_ADMIN_READ)
    );
    assert!(
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS
            .permissions
            .contains(&ORGANIZATION_ADMIN_READ)
    );
    assert!(
        super::routes::PERMISSION_PURPOSES
            .iter()
            .any(|(perm, _)| *perm == ORGANIZATION_ADMIN_READ)
    );
    assert!(
        super::routes::PERMISSION_PURPOSES
            .iter()
            .all(|(perm, _)| *perm != "organizations_read")
    );
}

#[tokio::test]
async fn v2_members_project_scoped_role_objects_decode_and_evaluate_admin_mfa() {
    // 1) Project-scoped administrator role with `{ref, name}` project objects matching
    //    https://api.supabase.com/api/v2-json (`v2-list-organization-members`) decodes cleanly and
    //    fails admin MFA when `mfa_enabled` is false.
    let fake = FakeSupabase::start().await;
    let project_admin_roles = vec![json!({
        "name": "administrator",
        "scope": "project",
        "projects": [
            { "ref": PROD_PROJECT, "name": "Production" }
        ]
    })];
    fake.set(
        &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"),
        vec![Page::ok(json!({
            "data": [
                member_v2("usr-ana", "ana@northwind.example", Some(true), false, &["owner"]),
                member_v2_custom(
                    "usr-proj-admin",
                    Some("proj-admin@northwind.example"),
                    Some(false),
                    false,
                    project_admin_roles.clone(),
                ),
            ],
            "links": { "next": null }
        }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let collected = observe(
        &config,
        Some(default_hr_roster()),
        &run_settings(Some(7), Some(vec![])),
        super::deadline(),
    )
    .await;

    assert!(collected.receipt.inputs.members_error.is_none());
    assert_eq!(collected.health.state, HealthState::Verified);
    let proj_admin = collected
        .receipt
        .inputs
        .members
        .iter()
        .find(|member| member.id == "usr-proj-admin")
        .expect("project-scoped admin must be decoded");
    assert_eq!(
        proj_admin.roles[0].projects,
        vec![MemberRoleProject {
            ref_id: PROD_PROJECT.to_owned(),
            name: "Production".to_owned(),
        }]
    );
    let map = by_rule(&collected.results);
    assert_eq!(map[ORG_ADMINS_MFA.id].outcome(), Outcome::Failed);
    assert_eq!(map[ORG_MEMBERS_MFA.id].outcome(), Outcome::Failed);
    assert_eq!(map[ORG_LEAVERS_REMOVED.id].outcome(), Outcome::Passed);
    let roundtrip: Receipt =
        serde_json::from_str(&serde_json::to_string(&collected.receipt).unwrap()).unwrap();
    assert!(roundtrip.replay(WORKSPACE).is_some());
    verify_all_portable(&collected.results);

    // 2) Enabling MFA on the project-scoped admin passes both MFA checks.
    fake.set(
        &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"),
        vec![Page::ok(json!({
            "data": [
                member_v2("usr-ana", "ana@northwind.example", Some(true), false, &["owner"]),
                member_v2_custom(
                    "usr-proj-admin",
                    Some("proj-admin@northwind.example"),
                    Some(true),
                    false,
                    project_admin_roles,
                ),
            ],
            "links": { "next": null }
        }))],
    );
    let passed = observe(
        &config,
        Some(default_hr_roster()),
        &run_settings(Some(7), Some(vec![])),
        super::deadline(),
    )
    .await;
    assert_eq!(
        by_rule(&passed.results)[ORG_ADMINS_MFA.id].outcome(),
        Outcome::Passed
    );
    assert_eq!(
        by_rule(&passed.results)[ORG_MEMBERS_MFA.id].outcome(),
        Outcome::Passed
    );
    verify_all_portable(&passed.results);

    // 3) Legacy string-shaped `projects: ["proj-prod-01"]` is rejected as InvalidResponse.
    fake.set(
        &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"),
        vec![Page::ok(json!({
            "data": [
                member_v2_custom(
                    "usr-bad",
                    Some("bad@northwind.example"),
                    Some(true),
                    false,
                    vec![json!({
                        "name": "administrator",
                        "scope": "project",
                        "projects": [PROD_PROJECT]
                    })],
                ),
            ],
            "links": { "next": null }
        }))],
    );
    let invalid = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        invalid.receipt.inputs.members_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        by_rule(&invalid.results)[ORG_ADMINS_MFA.id].outcome(),
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn organization_endpoint_403_reports_organization_admin_read() {
    let fake = FakeSupabase::start().await;
    fake.set(
        &format!("/v1/organizations/{ORG_SLUG}"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;

    assert!(collected.failure.is_none());
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        collected.receipt.inputs.missing_permissions,
        vec![ORGANIZATION_ADMIN_READ.to_owned()]
    );
    let granted: BTreeMap<&str, Option<bool>> = rules::granted(&collected.receipt.inputs)
        .into_iter()
        .collect();
    assert_eq!(granted[ORGANIZATION_ADMIN_READ], Some(false));
    assert_eq!(granted[MEMBERS_READ], Some(true));

    let map = by_rule(&collected.results);
    for rule_id in [DATABASE_BACKUPS_ENABLED.id, DATABASE_PITR_ENABLED.id] {
        let check = map[rule_id];
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission]
        );
        let text = serde_json::to_string(check.observations()).unwrap();
        assert!(
            text.contains(ORGANIZATION_ADMIN_READ),
            "{rule_id} must name {ORGANIZATION_ADMIN_READ}: {text}"
        );
        assert!(
            !text.contains("organizations_read"),
            "{rule_id} must not name organizations_read: {text}"
        );
    }
    verify_all_portable(&collected.results);
}

#[tokio::test]
async fn leavers_check_degrades_on_email_less_members_while_preserving_confirmed_failures() {
    // 1) Unmatched leaver + email-less Supabase member (`primary_email: null` or blank) must settle
    //    to InsufficientEvidence (`source_unavailable`) with an evidence-gap observation, never
    //    Passed.
    let fake = FakeSupabase::start().await;
    let dev_roles = vec![json!({ "name": "developer", "scope": "organization", "projects": [] })];
    fake.set(
        &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"),
        vec![Page::ok(json!({
            "data": [
                member_v2("usr-ana", "ana@northwind.example", Some(true), false, &["owner"]),
                member_v2_custom("usr-no-email", None, Some(true), false, dev_roles.clone()),
                member_v2_custom(
                    "usr-blank-email",
                    Some("   "),
                    Some(true),
                    false,
                    dev_roles.clone(),
                ),
            ],
            "links": { "next": null }
        }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let collected = observe(
        &config,
        Some(default_hr_roster()),
        &run_settings(Some(7), None),
        super::deadline(),
    )
    .await;
    let check = by_rule(&collected.results)[ORG_LEAVERS_REMOVED.id];
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    let gap = check
        .observations()
        .iter()
        .find(|obs| obs.key == "gap-members-missing-email")
        .expect("evidence-gap observation must be recorded for email-less members");
    assert!(gap.detail.contains("usr-no-email"));
    assert!(gap.detail.contains("usr-blank-email"));
    verify_all_portable(&collected.results);

    // 2) Confirmed matched leaver failure alongside an email-less member remains Failed.
    fake.set(
        &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"),
        vec![Page::ok(json!({
            "data": [
                member_v2("usr-ana", "ana@northwind.example", Some(true), false, &["owner"]),
                member_v2("usr-ben", "ben@northwind.example", Some(true), false, &["developer"]),
                member_v2_custom("usr-no-email", None, Some(true), false, dev_roles.clone()),
            ],
            "links": { "next": null }
        }))],
    );
    let mixed_roster = hr_roster_recorded(
        vec![
            hr_person("w1", HrStatus::Active, None, Some("ana@northwind.example")),
            hr_person(
                "w2",
                HrStatus::Leaver,
                Some("2025-06-01"),
                Some("ben@northwind.example"),
            ),
            hr_person(
                "w3",
                HrStatus::Leaver,
                Some("2025-06-01"),
                Some("cleo@northwind.example"),
            ),
        ],
        true,
    );
    let confirmed_fail = observe(
        &config,
        Some(mixed_roster),
        &run_settings(Some(7), None),
        super::deadline(),
    )
    .await;
    let failed_check = by_rule(&confirmed_fail.results)[ORG_LEAVERS_REMOVED.id];
    assert_eq!(failed_check.outcome(), Outcome::Failed);
    assert!(
        failed_check
            .observations()
            .iter()
            .any(|obs| obs.key == "gap-members-missing-email")
    );
    verify_all_portable(&confirmed_fail.results);

    // 3) All Supabase members lacking email -> Unknown coverage with SourceUnavailable.
    fake.set(
        &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"),
        vec![Page::ok(json!({
            "data": [
                member_v2_custom("usr-only-no-email", None, Some(true), false, dev_roles),
            ],
            "links": { "next": null }
        }))],
    );
    let all_missing = observe(
        &config,
        Some(default_hr_roster()),
        &run_settings(Some(7), None),
        super::deadline(),
    )
    .await;
    let unknown_check = by_rule(&all_missing.results)[ORG_LEAVERS_REMOVED.id];
    assert_eq!(unknown_check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        unknown_check.collection().coverage.state(),
        CoverageState::Unknown
    );
    assert_eq!(
        unknown_check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    verify_all_portable(&all_missing.results);
}

#[tokio::test]
async fn pitr_fails_when_walg_disabled_or_physical_backup_timestamps_missing_or_invalid() {
    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);

    // 1) pitr_enabled: true with walg_enabled: false -> Failed.
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/database/backups"),
        vec![Page::ok(json!({
            "region": "us-east-1",
            "walg_enabled": false,
            "pitr_enabled": true,
            "physical_backup_data": {
                "earliest_physical_backup_date_unix": 1764000000,
                "latest_physical_backup_date_unix": 1764900000
            },
            "backups": []
        }))],
    );
    let walg_off = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let map = by_rule(&walg_off.results);
    assert_eq!(map[DATABASE_PITR_ENABLED.id].outcome(), Outcome::Failed);
    assert_eq!(map[DATABASE_BACKUPS_ENABLED.id].outcome(), Outcome::Failed);
    verify_all_portable(&walg_off.results);

    // 2) pitr_enabled: true with physical_backup_data: null -> Failed.
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/database/backups"),
        vec![Page::ok(json!({
            "region": "us-east-1",
            "walg_enabled": true,
            "pitr_enabled": true,
            "physical_backup_data": null,
            "backups": []
        }))],
    );
    let missing_ts = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let map = by_rule(&missing_ts.results);
    assert_eq!(map[DATABASE_PITR_ENABLED.id].outcome(), Outcome::Failed);
    assert_eq!(map[DATABASE_BACKUPS_ENABLED.id].outcome(), Outcome::Failed);
    verify_all_portable(&missing_ts.results);

    // 3) pitr_enabled: true with inverted timestamps (latest < earliest) -> Failed.
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/database/backups"),
        vec![Page::ok(json!({
            "region": "us-east-1",
            "walg_enabled": true,
            "pitr_enabled": true,
            "physical_backup_data": {
                "earliest_physical_backup_date_unix": 1764900000,
                "latest_physical_backup_date_unix": 1764000000
            },
            "backups": []
        }))],
    );
    let inverted_ts = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&inverted_ts.results)[DATABASE_PITR_ENABLED.id].outcome(),
        Outcome::Failed
    );
    verify_all_portable(&inverted_ts.results);

    // 4) pitr_enabled: true with zero earliest timestamp -> Failed.
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/database/backups"),
        vec![Page::ok(json!({
            "region": "us-east-1",
            "walg_enabled": true,
            "pitr_enabled": true,
            "physical_backup_data": {
                "earliest_physical_backup_date_unix": 0,
                "latest_physical_backup_date_unix": 1764900000
            },
            "backups": []
        }))],
    );
    let zero_ts = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&zero_ts.results)[DATABASE_PITR_ENABLED.id].outcome(),
        Outcome::Failed
    );
    verify_all_portable(&zero_ts.results);
}

#[tokio::test]
async fn security_advisor_plan_gated_lints_degrade_when_eligibility_unverified() {
    let lint = |name: &str| {
        json!({
            "name": name,
            "title": name,
            "level": "ERROR",
            "categories": ["SECURITY"],
            "detail": format!("Finding {name}")
        })
    };

    // 1) Organization endpoint 403 (`PlanTier::Unknown`) + `auth_leaked_password_protection` ->
    //    InsufficientEvidence (`missing_permission` naming `organization_admin_read`), NEVER
    //    Failed.
    let fake = FakeSupabase::start().await;
    fake.set(
        &format!("/v1/organizations/{ORG_SLUG}"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({
            "lints": [lint("auth_leaked_password_protection")]
        }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let check = by_rule(&collected.results)[SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id];
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    let obs_text = serde_json::to_string(check.observations()).unwrap();
    assert!(
        obs_text.contains(ORGANIZATION_ADMIN_READ),
        "must name {ORGANIZATION_ADMIN_READ}: {obs_text}"
    );
    verify_all_portable(&collected.results);

    // 2) Pro org with `backups_read` 403 + `pitr_not_enabled` -> InsufficientEvidence
    //    (`missing_permission` naming `backups_read`), NEVER Failed.
    let fake_pitr = FakeSupabase::start().await;
    fake_pitr.set(
        &format!("/v1/projects/{PROD_PROJECT}/database/backups"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake_pitr.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({ "lints": [lint("pitr_not_enabled")] }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake_pitr.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let check = by_rule(&collected.results)[SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id];
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    let obs_text = serde_json::to_string(check.observations()).unwrap();
    assert!(obs_text.contains(BACKUPS_READ), "{obs_text}");
    verify_all_portable(&collected.results);

    // 3) Free plan org with `ssl_not_enforced` -> InsufficientEvidence (`out_of_licence`).
    let fake_free = FakeSupabase::start().await;
    fake_free.seed_free_plan();
    fake_free.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({ "lints": [lint("ssl_not_enforced")] }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake_free.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let check = by_rule(&collected.results)[SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id];
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    verify_all_portable(&collected.results);

    // 4) Pro org with `/ssl-enforcement` 403 + `ssl_not_enforced` -> InsufficientEvidence
    //    (`missing_permission` naming `database_ssl_config_read`), NEVER Failed; and with
    //    `/network-restrictions` 403 + `network_restrictions_not_set` -> names
    //    `database_network_restrictions_read`.
    let fake_ssl = FakeSupabase::start().await;
    fake_ssl.set(
        &format!("/v1/projects/{PROD_PROJECT}/ssl-enforcement"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake_ssl.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({ "lints": [lint("ssl_not_enforced")] }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake_ssl.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let check = by_rule(&collected.results)[SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id];
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        serde_json::to_string(check.observations())
            .unwrap()
            .contains(SSL_CONFIG_READ)
    );

    fake_ssl.seed_healthy_pro();
    fake_ssl.set(
        &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake_ssl.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({
            "lints": [lint("network_restrictions_not_set")]
        }))],
    );
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let check = by_rule(&collected.results)[SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id];
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        serde_json::to_string(check.observations())
            .unwrap()
            .contains(NETWORK_RESTRICTIONS_READ)
    );

    // 5) Non-plan-gated ERROR lint (`rls_disabled_in_public`) STILL fails even when org is 403,
    //    and `ssl_not_enforced` fails when confirmed eligible on a paid org with readable SSL.
    fake_ssl.seed_healthy_pro();
    fake_ssl.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({ "lints": [lint("ssl_not_enforced")] }))],
    );
    let eligible_fail = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&eligible_fail.results)[SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id].outcome(),
        Outcome::Failed
    );

    fake_ssl.set(
        &format!("/v1/organizations/{ORG_SLUG}"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake_ssl.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(
            json!({ "lints": [lint("rls_disabled_in_public")] }),
        )],
    );
    let non_gated_fail = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&non_gated_fail.results)[SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id].outcome(),
        Outcome::Failed
    );
    verify_all_portable(&non_gated_fail.results);
}

#[tokio::test]
async fn http_400_and_404_error_mapping_restricts_plan_gated_to_documented_refusals() {
    // 1) HTTP 400 on `/advisors/security` and `/database/backups` (paid org), and HTTP 404 on
    //    `/network-restrictions` and `/ssl-enforcement`, MUST map to `SourceError::Unavailable`
    //    (`source_unavailable`) and degrade health — NEVER `PlanGated` (`out_of_licence`).
    let fake = FakeSupabase::start().await;
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::status_body(
            StatusCode::BAD_REQUEST,
            json!({ "message": "Database is restarting" }),
        )],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/database/backups"),
        vec![Page::status_body(
            StatusCode::BAD_REQUEST,
            json!({ "message": "Invalid backup query" }),
        )],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
        vec![Page::status(StatusCode::NOT_FOUND)],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/ssl-enforcement"),
        vec![Page::status(StatusCode::NOT_FOUND)],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let collected = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;

    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
    let snapshot = &collected.receipt.inputs.project_snapshots[PROD_PROJECT];
    assert_eq!(
        snapshot.security_advisors_error,
        Some(SourceError::Unavailable)
    );
    assert_eq!(snapshot.backups_error, Some(SourceError::Unavailable));
    assert_eq!(
        snapshot.network_restrictions_error,
        Some(SourceError::Unavailable)
    );
    assert_eq!(
        snapshot.ssl_enforcement_error,
        Some(SourceError::Unavailable)
    );
    let map = by_rule(&collected.results);
    for rule_id in [
        NETWORK_RESTRICTIONS_APPLIED.id,
        SSL_ENFORCEMENT_ENABLED.id,
        DATABASE_BACKUPS_ENABLED.id,
        DATABASE_PITR_ENABLED.id,
        SECURITY_ADVISOR_RLS_PROTECTED.id,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id,
    ] {
        let check = map[rule_id];
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{rule_id}");
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable],
            "{rule_id}"
        );
    }
    verify_all_portable(&collected.results);

    // 2) Arbitrary HTTP 400 on `/network-restrictions` and `/ssl-enforcement` -> Unavailable.
    fake.seed_healthy_pro();
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
        vec![Page::status_body(
            StatusCode::BAD_REQUEST,
            json!({ "message": "Unexpected parameter" }),
        )],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/ssl-enforcement"),
        vec![Page::status_body(
            StatusCode::BAD_REQUEST,
            json!({ "message": "Malformed request" }),
        )],
    );
    let arbitrary_400 = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(arbitrary_400.health.state, HealthState::Degraded);
    let snapshot = &arbitrary_400.receipt.inputs.project_snapshots[PROD_PROJECT];
    assert_eq!(
        snapshot.network_restrictions_error,
        Some(SourceError::Unavailable)
    );
    assert_eq!(
        snapshot.ssl_enforcement_error,
        Some(SourceError::Unavailable)
    );

    // 3) Documented HTTP 400 plan/HA refusals and HTTP 402 -> PlanGated (`out_of_licence`),
    //    keeping connection health Verified.
    fake.seed_healthy_pro();
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
        vec![Page::status_body(
            StatusCode::BAD_REQUEST,
            json!({ "message": "Project is not allowed to set up network restrictions" }),
        )],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/ssl-enforcement"),
        vec![Page::status_body(
            StatusCode::BAD_REQUEST,
            json!({ "message": "SSL enforcement cannot be modified on High Availability projects" }),
        )],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/database/backups"),
        vec![Page::status(StatusCode::PAYMENT_REQUIRED)],
    );
    let documented = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(documented.health.state, HealthState::Verified);
    let snapshot = &documented.receipt.inputs.project_snapshots[PROD_PROJECT];
    assert_eq!(
        snapshot.network_restrictions_error,
        Some(SourceError::PlanGated)
    );
    assert_eq!(snapshot.ssl_enforcement_error, Some(SourceError::PlanGated));
    assert_eq!(snapshot.backups_error, Some(SourceError::PlanGated));
    let map = by_rule(&documented.results);
    for rule_id in [
        NETWORK_RESTRICTIONS_APPLIED.id,
        SSL_ENFORCEMENT_ENABLED.id,
        DATABASE_BACKUPS_ENABLED.id,
        DATABASE_PITR_ENABLED.id,
    ] {
        assert_eq!(
            map[rule_id].collection().coverage.reasons(),
            &[CoverageReason::OutOfLicence],
            "{rule_id}"
        );
    }
    verify_all_portable(&documented.results);
}

#[tokio::test]
async fn auth_mfa_nullable_flags_degrade_unless_every_factor_is_explicitly_disabled() {
    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);

    // 1) TOTP flags null while paid Phone & WebAuthn factors are false -> InsufficientEvidence
    //    (NEVER Failed).
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/config/auth"),
        vec![Page::ok(json!({
            "mfa_totp_enroll_enabled": null,
            "mfa_totp_verify_enabled": true,
            "mfa_phone_enroll_enabled": false,
            "mfa_phone_verify_enabled": false,
            "mfa_web_authn_enroll_enabled": false,
            "mfa_web_authn_verify_enabled": false,
            "mfa_max_enrolled_factors": 10
        }))],
    );
    let totp_null = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let check = by_rule(&totp_null.results)[AUTH_MFA_ENABLED.id];
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    verify_all_portable(&totp_null.results);

    // 2) TOTP disabled, Phone disabled, WebAuthn null -> InsufficientEvidence (WebAuthn unknown).
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/config/auth"),
        vec![Page::ok(json!({
            "mfa_totp_enroll_enabled": false,
            "mfa_totp_verify_enabled": false,
            "mfa_phone_enroll_enabled": false,
            "mfa_phone_verify_enabled": false,
            "mfa_web_authn_enroll_enabled": null,
            "mfa_web_authn_verify_enabled": null,
            "mfa_max_enrolled_factors": 10
        }))],
    );
    let webauthn_null = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&webauthn_null.results)[AUTH_MFA_ENABLED.id].outcome(),
        Outcome::InsufficientEvidence
    );

    // 3) Every factor explicitly disabled (enroll OR verify false on each) -> Failed.
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/config/auth"),
        vec![Page::ok(json!({
            "mfa_totp_enroll_enabled": true,
            "mfa_totp_verify_enabled": false,
            "mfa_phone_enroll_enabled": false,
            "mfa_phone_verify_enabled": true,
            "mfa_web_authn_enroll_enabled": false,
            "mfa_web_authn_verify_enabled": false,
            "mfa_max_enrolled_factors": 10
        }))],
    );
    let all_disabled = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&all_disabled.results)[AUTH_MFA_ENABLED.id].outcome(),
        Outcome::Failed
    );

    // 4) mfa_max_enrolled_factors < 1 fails even if factor flags are null.
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/config/auth"),
        vec![Page::ok(json!({
            "mfa_totp_enroll_enabled": null,
            "mfa_totp_verify_enabled": null,
            "mfa_phone_enroll_enabled": null,
            "mfa_phone_verify_enabled": null,
            "mfa_web_authn_enroll_enabled": null,
            "mfa_web_authn_verify_enabled": null,
            "mfa_max_enrolled_factors": 0
        }))],
    );
    let zero_factors = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&zero_factors.results)[AUTH_MFA_ENABLED.id].outcome(),
        Outcome::Failed
    );
    verify_all_portable(&zero_factors.results);
}

#[tokio::test]
async fn paused_projects_advisor_markers_network_rate_limit_reset_and_wrappers() {
    // 1) Paused (`INACTIVE`) non-branch project is not queried and degrades all 8 project checks
    //    to InsufficientEvidence (`source_unavailable`), while decoding `inserted_at`.
    let fake = FakeSupabase::start().await;
    let paused_ref = "proj-paused-02";
    fake.set(
        &format!("/v1/organizations/{ORG_SLUG}/projects?offset=0&limit=100"),
        vec![Page::ok(json!({
            "projects": [project_entry(paused_ref, "Staging Paused", "INACTIVE", false)],
            "pagination": { "count": 1, "limit": 100, "offset": 0 }
        }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        ORG_SLUG,
        fake.origin.clone(),
        file,
        Duration::from_millis(1),
    );
    let paused = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        paused.receipt.inputs.projects[0].inserted_at.as_deref(),
        Some("2025-01-10T00:00:00Z")
    );
    assert_eq!(
        fake.hits(&format!("/v1/projects/{paused_ref}/network-restrictions")),
        0
    );
    assert_eq!(
        fake.hits(&format!("/v1/projects/{paused_ref}/advisors/security")),
        0
    );
    let map = by_rule(&paused.results);
    for rule_id in [
        NETWORK_RESTRICTIONS_APPLIED.id,
        SSL_ENFORCEMENT_ENABLED.id,
        DATABASE_BACKUPS_ENABLED.id,
        SECURITY_ADVISOR_RLS_PROTECTED.id,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id,
        STORAGE_BUCKETS_NOT_PUBLIC.id,
        DATABASE_PITR_ENABLED.id,
        AUTH_MFA_ENABLED.id,
    ] {
        let check = map[rule_id];
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{rule_id}");
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::SourceUnavailable],
            "{rule_id}"
        );
    }
    verify_all_portable(&paused.results);

    // 2) Security Advisor `advisor_check_unavailable` and `project_not_active` markers ->
    //    InsufficientEvidence (`source_unavailable`).
    fake.seed_healthy_pro();
    for marker in ["advisor_check_unavailable", "project_not_active"] {
        fake.set(
            &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
            vec![Page::ok(json!({
                "lints": [{
                    "name": marker,
                    "title": marker,
                    "level": "INFO",
                    "categories": null
                }]
            }))],
        );
        let marked = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
        let map = by_rule(&marked.results);
        for rule_id in [
            SECURITY_ADVISOR_RLS_PROTECTED.id,
            SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id,
        ] {
            let check = map[rule_id];
            assert_eq!(
                check.outcome(),
                Outcome::InsufficientEvidence,
                "{marker} / {rule_id}"
            );
            assert_eq!(
                check.collection().coverage.reasons(),
                &[CoverageReason::SourceUnavailable],
                "{marker} / {rule_id}"
            );
        }
    }

    // 3) Network restrictions: `status: "stored"` -> Failed; `::/0` -> Failed; `dbAllowedCidrsV6:
    //    null` -> Passed; empty `config: {}` (no CIDR lists) -> InsufficientEvidence.
    fake.seed_healthy_pro();
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
        vec![Page::ok(json!({
            "entitlement": "allowed",
            "status": "stored",
            "config": { "dbAllowedCidrs": ["203.0.113.0/24"], "dbAllowedCidrsV6": [] }
        }))],
    );
    let stored = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&stored.results)[NETWORK_RESTRICTIONS_APPLIED.id].outcome(),
        Outcome::Failed
    );

    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
        vec![Page::ok(json!({
            "entitlement": "allowed",
            "status": "applied",
            "config": { "dbAllowedCidrs": ["203.0.113.0/24"], "dbAllowedCidrsV6": ["::/0"] }
        }))],
    );
    let open_v6 = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&open_v6.results)[NETWORK_RESTRICTIONS_APPLIED.id].outcome(),
        Outcome::Failed
    );

    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
        vec![Page::ok(json!({
            "entitlement": "allowed",
            "status": "applied",
            "config": { "dbAllowedCidrs": ["203.0.113.0/24"], "dbAllowedCidrsV6": null }
        }))],
    );
    let null_v6 = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&null_v6.results)[NETWORK_RESTRICTIONS_APPLIED.id].outcome(),
        Outcome::Passed
    );

    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/network-restrictions"),
        vec![Page::ok(json!({
            "entitlement": "allowed",
            "status": "applied",
            "config": {}
        }))],
    );
    let empty_cfg = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&empty_cfg.results)[NETWORK_RESTRICTIONS_APPLIED.id].outcome(),
        Outcome::InsufficientEvidence
    );

    // 4) End-to-end 429 retry honoring `X-RateLimit-Reset` (without `Retry-After`) and stopping
    //    when wait exceeds deadline.
    let fake_rl = FakeSupabase::start().await;
    fake_rl.set(
        &format!("/v1/projects/{PROD_PROJECT}/config/auth"),
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("x-ratelimit-reset", "0"),
            Page::ok(auth_config_payload(true, true, 10)),
        ],
    );
    let (_dir, file_rl) = token_file();
    let config_rl = Config::fixture_with_backoff(
        WORKSPACE,
        ORG_SLUG,
        fake_rl.origin.clone(),
        file_rl,
        Duration::from_millis(1),
    );
    let retried = observe(
        &config_rl,
        None,
        &RunSettings::defaults(),
        super::deadline(),
    )
    .await;
    assert_eq!(
        by_rule(&retried.results)[AUTH_MFA_ENABLED.id].outcome(),
        Outcome::Passed
    );
    assert_eq!(
        fake_rl.hits(&format!("/v1/projects/{PROD_PROJECT}/config/auth")),
        2
    );

    let fake_rl_over = FakeSupabase::start().await;
    fake_rl_over.set(
        &format!("/v1/projects/{PROD_PROJECT}/config/auth"),
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS).header("x-ratelimit-reset", "99999")],
    );
    let (_dir, file_rl_over) = token_file();
    let config_rl_over = Config::fixture_with_backoff(
        WORKSPACE,
        ORG_SLUG,
        fake_rl_over.origin.clone(),
        file_rl_over,
        Duration::from_millis(1),
    );
    let over_deadline = observe(
        &config_rl_over,
        None,
        &RunSettings::defaults(),
        super::deadline(),
    )
    .await;
    let auth_rl = by_rule(&over_deadline.results)[AUTH_MFA_ENABLED.id];
    assert_eq!(auth_rl.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        auth_rl.collection().coverage.reasons(),
        &[CoverageReason::RateLimit]
    );
    assert_eq!(
        fake_rl_over.hits(&format!("/v1/projects/{PROD_PROJECT}/config/auth")),
        1
    );

    // 5) Missing required list wrappers (`data`/`links`, `projects`, `lints`, `backups`) decode as
    //    `SourceError::InvalidResponse` -> InsufficientEvidence, NEVER Passed or Failed.
    let fake_wrap = FakeSupabase::start().await;
    fake_wrap.set(
        &format!("/v2/organizations/{ORG_SLUG}/members?page%5Bsize%5D=100"),
        vec![Page::ok(json!({ "data": [] }))],
    );
    fake_wrap.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({}))],
    );
    fake_wrap.set(
        &format!("/v1/projects/{PROD_PROJECT}/database/backups"),
        vec![Page::ok(json!({
            "region": "us-east-1",
            "walg_enabled": false,
            "pitr_enabled": false,
            "physical_backup_data": null
        }))],
    );
    let (_dir, file_wrap) = token_file();
    let config_wrap = Config::fixture(WORKSPACE, ORG_SLUG, fake_wrap.origin.clone(), file_wrap);
    let bad_wrap = observe(
        &config_wrap,
        None,
        &RunSettings::defaults(),
        super::deadline(),
    )
    .await;
    assert_eq!(
        bad_wrap.receipt.inputs.members_error,
        Some(SourceError::InvalidResponse)
    );
    let snap = &bad_wrap.receipt.inputs.project_snapshots[PROD_PROJECT];
    assert_eq!(
        snap.security_advisors_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(snap.backups_error, Some(SourceError::InvalidResponse));
    let map = by_rule(&bad_wrap.results);
    for rule_id in [
        ORG_ADMINS_MFA.id,
        ORG_MEMBERS_MFA.id,
        SECURITY_ADVISOR_RLS_PROTECTED.id,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id,
        DATABASE_BACKUPS_ENABLED.id,
        DATABASE_PITR_ENABLED.id,
    ] {
        assert_eq!(
            map[rule_id].outcome(),
            Outcome::InsufficientEvidence,
            "{rule_id}"
        );
    }
    verify_all_portable(&bad_wrap.results);
}

fn verify_portable_with_v1(result: &CheckResult, expected_rule_version: &str) {
    let bundle = portable::export(WORKSPACE, result).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let digest = open_compliance_google_workspace::portable::digest(&bytes);
    let verified = portable::verify_judged(
        &bytes[..],
        &digest,
        ALL.into_iter().chain(V1_RULES),
        &JUDGES,
    )
    .unwrap_or_else(|err| {
        panic!(
            "{} ({expected_rule_version}) failed portable replay: {err}",
            result.collection().rule.id
        )
    });
    assert_eq!(verified.outcome, result.outcome());
    assert_eq!(verified.check_id, bundle.check_id);
    assert_eq!(
        serde_json::to_value(&verified).unwrap()["ruleVersion"],
        expected_rule_version
    );
}

#[tokio::test]
async fn security_advisor_rls_v2_catches_queue_and_always_true_and_replays_v1() {
    let lint = |name: &str, level: &str| {
        json!({
            "name": name,
            "title": name,
            "level": level,
            "categories": ["SECURITY"],
            "metadata": { "schema": "public", "name": "jobs_queue" }
        })
    };

    // Catalog and V1_RULES metadata invariants for @2 and @1, plus Studio MFA navigation label.
    assert_eq!(
        SECURITY_ADVISOR_RLS_PROTECTED.version,
        "supabase-security-advisor-rls-protected@2"
    );
    assert_eq!(
        SECURITY_ADVISOR_RLS_PROTECTED_V1.version,
        "supabase-security-advisor-rls-protected@1"
    );
    assert!(V1_RULES.contains(&SECURITY_ADVISOR_RLS_PROTECTED_V1));
    assert_eq!(
        rules::CATALOG[6].rule.version,
        SECURITY_ADVISOR_RLS_PROTECTED.version
    );
    assert_eq!(rules::CATALOG[6].versions.len(), 2);
    assert_eq!(
        rules::CATALOG[6].versions[0].version,
        SECURITY_ADVISOR_RLS_PROTECTED.version
    );
    assert_eq!(
        rules::CATALOG[6].versions[1].version,
        SECURITY_ADVISOR_RLS_PROTECTED_V1.version
    );
    assert!(
        rules::CATALOG[10]
            .how_to_fix
            .contains("Project -> Authentication -> Multi-Factor")
    );
    assert!(
        !rules::CATALOG[10]
            .how_to_fix
            .contains("Multi-Factor Authentication")
    );

    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);

    // 1) ERROR-level `insecure_queue_exposed_in_api` fails @2 RLS check, while historical @1
    //    Receipt::replay preserves @1 semantics (Passed) and both @1 and @2 portable bundles
    //    verify offline.
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({
            "lints": [lint("insecure_queue_exposed_in_api", "ERROR")]
        }))],
    );
    let queue_run = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let queue_rls = by_rule(&queue_run.results)[SECURITY_ADVISOR_RLS_PROTECTED.id];
    assert_eq!(
        queue_rls.collection().rule.version,
        SECURITY_ADVISOR_RLS_PROTECTED.version
    );
    assert_eq!(queue_rls.outcome(), Outcome::Failed);
    let obs_text = serde_json::to_string(queue_rls.observations()).unwrap();
    assert!(obs_text.contains("insecure_queue_exposed_in_api"));
    verify_portable_with_v1(queue_rls, SECURITY_ADVISOR_RLS_PROTECTED.version);
    verify_all_portable(&queue_run.results);

    let mut v1_receipt = queue_run.receipt.clone();
    v1_receipt.rule_versions.insert(
        SECURITY_ADVISOR_RLS_PROTECTED.id.to_owned(),
        SECURITY_ADVISOR_RLS_PROTECTED_V1.version.to_owned(),
    );
    let replayed_v1 = v1_receipt
        .replay(WORKSPACE)
        .expect("@1 RLS receipt must replay");
    let replayed_rls_v1 = by_rule(&replayed_v1)[SECURITY_ADVISOR_RLS_PROTECTED.id];
    assert_eq!(
        replayed_rls_v1.collection().rule.version,
        SECURITY_ADVISOR_RLS_PROTECTED_V1.version
    );
    assert_eq!(replayed_rls_v1.outcome(), Outcome::Passed);
    verify_portable_with_v1(replayed_rls_v1, SECURITY_ADVISOR_RLS_PROTECTED_V1.version);

    let mut unknown_receipt = queue_run.receipt.clone();
    unknown_receipt.rule_versions.insert(
        SECURITY_ADVISOR_RLS_PROTECTED.id.to_owned(),
        "supabase-security-advisor-rls-protected@99".to_owned(),
    );
    assert!(unknown_receipt.replay(WORKSPACE).is_none());

    // 2) Real WARN-level `rls_policy_always_true` fails @2 RLS check (without mislabelling it
    //    ERROR-level), leaves critical findings ERROR-only, replays as Passed under @1, and
    //    other RLS lints at WARN level continue to pass @2.
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({
            "lints": [lint("rls_policy_always_true", "WARN")]
        }))],
    );
    let warn_policy = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let warn_map = by_rule(&warn_policy.results);
    let warn_rls = warn_map[SECURITY_ADVISOR_RLS_PROTECTED.id];
    assert_eq!(warn_rls.outcome(), Outcome::Failed);
    let warn_project_key = format!("project-{PROD_PROJECT}");
    let warn_project_obs = warn_rls
        .observations()
        .iter()
        .find(|obs| obs.key == warn_project_key)
        .expect("failing project observation must be present");
    assert!(
        warn_project_obs.detail.contains("rls_policy_always_true"),
        "observation must name rls_policy_always_true: {}",
        warn_project_obs.detail
    );
    assert!(
        !warn_project_obs.detail.contains("ERROR-level"),
        "WARN-level finding must not be labelled ERROR-level: {}",
        warn_project_obs.detail
    );
    assert_eq!(
        warn_map[SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id].outcome(),
        Outcome::Passed
    );
    verify_all_portable(&warn_policy.results);

    let mut warn_v1_receipt = warn_policy.receipt.clone();
    warn_v1_receipt.rule_versions.insert(
        SECURITY_ADVISOR_RLS_PROTECTED.id.to_owned(),
        SECURITY_ADVISOR_RLS_PROTECTED_V1.version.to_owned(),
    );
    let replayed_warn_results = warn_v1_receipt
        .replay(WORKSPACE)
        .expect("@1 RLS receipt with WARN rls_policy_always_true must replay");
    let replayed_warn_v1 = by_rule(&replayed_warn_results)[SECURITY_ADVISOR_RLS_PROTECTED.id];
    assert_eq!(
        replayed_warn_v1.collection().rule.version,
        SECURITY_ADVISOR_RLS_PROTECTED_V1.version
    );
    assert_eq!(replayed_warn_v1.outcome(), Outcome::Passed);
    verify_portable_with_v1(replayed_warn_v1, SECURITY_ADVISOR_RLS_PROTECTED_V1.version);

    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({
            "lints": [
                lint("rls_disabled_in_public", "WARN"),
                lint("insecure_queue_exposed_in_api", "WARN")
            ]
        }))],
    );
    let other_warn = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&other_warn.results)[SECURITY_ADVISOR_RLS_PROTECTED.id].outcome(),
        Outcome::Passed
    );
    verify_all_portable(&other_warn.results);

    // 3) Doc slug `permissive_rls_policy` is no longer matched by @2 RLS check, while historical
    //    @1 Receipt::replay still matches it.
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({
            "lints": [lint("permissive_rls_policy", "ERROR")]
        }))],
    );
    let slug_run = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&slug_run.results)[SECURITY_ADVISOR_RLS_PROTECTED.id].outcome(),
        Outcome::Passed
    );
    let mut slug_v1_receipt = slug_run.receipt.clone();
    slug_v1_receipt.rule_versions.insert(
        SECURITY_ADVISOR_RLS_PROTECTED.id.to_owned(),
        SECURITY_ADVISOR_RLS_PROTECTED_V1.version.to_owned(),
    );
    let replayed_slug_v1 = slug_v1_receipt
        .replay(WORKSPACE)
        .expect("@1 RLS receipt with permissive_rls_policy must replay");
    assert_eq!(
        by_rule(&replayed_slug_v1)[SECURITY_ADVISOR_RLS_PROTECTED.id].outcome(),
        Outcome::Failed
    );
}

#[tokio::test]
async fn security_advisor_critical_v2_fails_no_backup_admin_on_free_plan_and_replays_v1() {
    let no_backup_admin = json!({
        "name": "no_backup_admin",
        "title": "No Backup Admin Detected",
        "level": "ERROR",
        "categories": ["SECURITY"],
        "detail": "Add a second Owner or Admin to the organization."
    });

    // Catalog and V1_RULES metadata invariants for @2 and @1.
    assert_eq!(
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.version,
        "supabase-security-advisor-no-critical-findings@2"
    );
    assert_eq!(
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS_V1.version,
        "supabase-security-advisor-no-critical-findings@1"
    );
    assert!(V1_RULES.contains(&SECURITY_ADVISOR_NO_CRITICAL_FINDINGS_V1));
    assert_eq!(
        rules::CATALOG[7].rule.version,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.version
    );
    assert_eq!(rules::CATALOG[7].versions.len(), 2);
    assert_eq!(
        rules::CATALOG[7].versions[0].version,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.version
    );
    assert_eq!(
        rules::CATALOG[7].versions[1].version,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS_V1.version
    );

    // 1) ERROR-level `no_backup_admin` on a Free-plan org returns Outcome::Failed under @2 (NEVER
    //    InsufficientEvidence / out_of_licence).
    let fake = FakeSupabase::start().await;
    fake.seed_free_plan();
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({ "lints": [no_backup_admin.clone()] }))],
    );
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);
    let free_run = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let critical_v2 = by_rule(&free_run.results)[SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id];
    assert_eq!(
        critical_v2.collection().rule.version,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.version
    );
    assert_eq!(critical_v2.outcome(), Outcome::Failed);
    assert_eq!(
        critical_v2.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(critical_v2.collection().coverage.reasons().is_empty());
    assert!(
        serde_json::to_string(critical_v2.observations())
            .unwrap()
            .contains("no_backup_admin")
    );
    verify_portable_with_v1(critical_v2, SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.version);
    verify_all_portable(&free_run.results);

    // 2) Historical @1 Receipt::replay on the same Free-plan receipt (with both bumped rules
    //    recorded at @1, matching receipts stored before @2) preserves @1 semantics
    //    (InsufficientEvidence with CoverageReason::OutOfLicence), and @1 portable bundles
    //    verify offline.
    let mut v1_receipt = free_run.receipt.clone();
    v1_receipt.rule_versions.insert(
        SECURITY_ADVISOR_RLS_PROTECTED.id.to_owned(),
        SECURITY_ADVISOR_RLS_PROTECTED_V1.version.to_owned(),
    );
    v1_receipt.rule_versions.insert(
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id.to_owned(),
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS_V1.version.to_owned(),
    );
    let replayed_v1 = v1_receipt
        .replay(WORKSPACE)
        .expect("@1 historical receipt must replay");
    let replayed_v1_map = by_rule(&replayed_v1);
    assert_eq!(
        replayed_v1_map[SECURITY_ADVISOR_RLS_PROTECTED.id]
            .collection()
            .rule
            .version,
        SECURITY_ADVISOR_RLS_PROTECTED_V1.version
    );
    let critical_v1 = replayed_v1_map[SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id];
    assert_eq!(
        critical_v1.collection().rule.version,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS_V1.version
    );
    assert_eq!(critical_v1.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        critical_v1.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    verify_portable_with_v1(
        replayed_v1_map[SECURITY_ADVISOR_RLS_PROTECTED.id],
        SECURITY_ADVISOR_RLS_PROTECTED_V1.version,
    );
    verify_portable_with_v1(
        critical_v1,
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS_V1.version,
    );

    // 3) Unknown rule version returns None on Receipt::replay.
    let mut unknown_receipt = free_run.receipt.clone();
    unknown_receipt.rule_versions.insert(
        SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id.to_owned(),
        "supabase-security-advisor-no-critical-findings@0".to_owned(),
    );
    assert!(unknown_receipt.replay(WORKSPACE).is_none());

    // 4) Even when organization plan is unreadable (403 -> PlanTier::Unknown), `no_backup_admin`
    //    still fails under @2 because it is remediable on every plan.
    fake.seed_healthy_pro();
    fake.set(
        &format!("/v1/organizations/{ORG_SLUG}"),
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake.set(
        &format!("/v1/projects/{PROD_PROJECT}/advisors/security"),
        vec![Page::ok(json!({ "lints": [no_backup_admin] }))],
    );
    let unknown_plan = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    assert_eq!(
        by_rule(&unknown_plan.results)[SECURITY_ADVISOR_NO_CRITICAL_FINDINGS.id].outcome(),
        Outcome::Failed
    );
    verify_all_portable(&unknown_plan.results);
}

#[tokio::test]
async fn security_advisor_rls_title_updated_for_v2_and_pinned_for_v1() {
    let v2_title = SECURITY_ADVISOR_RLS_PROTECTED.title;
    let v1_title = SECURITY_ADVISOR_RLS_PROTECTED_V1.title;

    assert_eq!(
        v2_title,
        "Row Level Security and Data API exposure checks have no ERROR or always-true policy findings"
    );
    assert_eq!(
        v1_title,
        "Row Level Security and Data API exposure checks have no ERROR findings"
    );
    assert_eq!(rules::CATALOG[6].rule.title, v2_title);

    let fake = FakeSupabase::start().await;
    let (_dir, file) = token_file();
    let config = Config::fixture(WORKSPACE, ORG_SLUG, fake.origin.clone(), file);

    let run = observe(&config, None, &RunSettings::defaults(), super::deadline()).await;
    let rls_v2 = by_rule(&run.results)[SECURITY_ADVISOR_RLS_PROTECTED.id];
    assert_eq!(rls_v2.collection().rule.title, v2_title);
    assert_eq!(
        rls_v2.collection().rule.version,
        SECURITY_ADVISOR_RLS_PROTECTED.version
    );
    let summary_v2 = run
        .receipt
        .checks
        .iter()
        .find(|check| check.rule_id == SECURITY_ADVISOR_RLS_PROTECTED.id)
        .expect("RLS check summary must be recorded in receipt");
    assert_eq!(summary_v2.title, v2_title);
    verify_portable_with_v1(rls_v2, SECURITY_ADVISOR_RLS_PROTECTED.version);

    let mut v1_receipt = run.receipt.clone();
    v1_receipt.rule_versions.insert(
        SECURITY_ADVISOR_RLS_PROTECTED.id.to_owned(),
        SECURITY_ADVISOR_RLS_PROTECTED_V1.version.to_owned(),
    );
    let replayed_v1 = v1_receipt
        .replay(WORKSPACE)
        .expect("@1 RLS receipt must replay");
    let rls_v1 = by_rule(&replayed_v1)[SECURITY_ADVISOR_RLS_PROTECTED.id];
    assert_eq!(rls_v1.collection().rule.title, v1_title);
    assert_eq!(
        rls_v1.collection().rule.version,
        SECURITY_ADVISOR_RLS_PROTECTED_V1.version
    );
    verify_portable_with_v1(rls_v1, SECURITY_ADVISOR_RLS_PROTECTED_V1.version);
}
