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
        LEAVER_GRACE_DAYS, MEMBERS_READ, NETWORK_RESTRICTIONS_APPLIED, ORG_ADMINS_MFA,
        ORG_LEAVERS_REMOVED, ORG_MEMBERS_MFA, ORGANIZATION_PROJECTS_READ, ORGANIZATIONS_READ,
        Receipt, SECURITY_ADVISOR_NO_CRITICAL_FINDINGS, SECURITY_ADVISOR_RLS_PROTECTED,
        SSL_ENFORCEMENT_ENABLED, STORAGE_BUCKETS_NOT_PUBLIC, STORAGE_READ, SourceError,
    },
    test_support::{
        BRANCH_PROJECT, FakeSupabase, ORG_SLUG, PROD_PROJECT, Page, TOKEN, auth_config_payload,
        healthy_backups, hr_person, hr_roster_recorded, member_v2, project_entry, run_settings,
        token_file,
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
        &[CoverageReason::UnconfirmedRoster]
    );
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
            "pitr_addon_provisioned": true,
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
    assert_eq!(map[DATABASE_PITR_ENABLED.id].outcome(), Outcome::Failed);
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
    assert!(rules::PERMISSIONS.contains(&ORGANIZATIONS_READ));
    assert!(rules::PERMISSIONS.contains(&ORGANIZATION_PROJECTS_READ));
    assert!(rules::PERMISSIONS.contains(&BACKUPS_READ));
}
